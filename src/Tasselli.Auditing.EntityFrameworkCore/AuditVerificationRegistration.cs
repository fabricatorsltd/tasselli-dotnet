using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Auditing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Erasure;

namespace Tasselli.Auditing.EntityFrameworkCore;

/// <summary>How verifications in the background are run and kept.</summary>
public sealed class AuditVerificationWorkerOptions
{
    /// <summary>Whether this process does the work; on by default.</summary>
    public bool Execute { get; set; } = true;

    /// <summary>The longest one attempt may take; 1 hour by default, 1 minute to 12 hours.</summary>
    public TimeSpan MaximumDuration { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How long a row is kept, from the start and again from each attempt and the end; 24 hours by default, MaximumDuration to 7 days.</summary>
    public TimeSpan Retention { get; set; } = TimeSpan.FromHours(24);

    internal bool IsValid() =>
        MaximumDuration >= TimeSpan.FromMinutes(1)
        && MaximumDuration <= TimeSpan.FromHours(12)
        && Retention >= MaximumDuration
        && Retention <= TimeSpan.FromDays(7);
}

/// <summary>Registers verifications in the background.</summary>
public static class AuditVerificationRegistration
{
    /// <summary>
    /// Registers IAuditVerifications over TContext, the context that records
    /// the audit inspections and maps ApplyTasselliAuditVerifications, the
    /// worker that runs one verification at a time in this process, and the
    /// subject erasure participant of the table. Requires an
    /// IDbContextFactory of TContext; the host does not start without the
    /// mapping, AddTasselliAuditExport and an IAuditInspectionRecorder.
    /// </summary>
    public static IServiceCollection AddTasselliAuditVerifications<TContext>(
        this IServiceCollection services,
        Action<AuditVerificationWorkerOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<AuditVerificationWorkerOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.IsValid(),
                "Invalid audit verification configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<
            IAuditVerifications,
            EfAuditVerifications<TContext>
        >();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                AuditVerificationStartCheck<TContext>
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                AuditVerificationWorker<TContext>
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureParticipant,
                AuditVerificationErasure<TContext>
            >()
        );
        return services;
    }
}

internal sealed class AuditVerificationStartCheck<TContext>(
    IServiceProvider services
) : IHostedLifecycleService
    where TContext : DbContext
{
    // After the hosted services of the host, one of which may still have to
    // load what the context needs.
    public async Task StartedAsync(CancellationToken cancellationToken)
    {
        IServiceProviderIsService registered =
            services.GetRequiredService<IServiceProviderIsService>();
        if (
            !registered.IsService(typeof(IAuditExporter))
            || !registered.IsService(typeof(IAuditInspectionRecorder))
        )
        {
            throw new InvalidOperationException(
                "AddTasselliAuditVerifications requires AddTasselliAuditExport and an IAuditInspectionRecorder."
            );
        }
        await using TContext context = await services
            .GetRequiredService<IDbContextFactory<TContext>>()
            .CreateDbContextAsync(cancellationToken);
        if (
            context.Model.FindEntityType(typeof(AuditVerificationRecord))
            is null
        )
        {
            throw new InvalidOperationException(
                "AddTasselliAuditVerifications requires ApplyTasselliAuditVerifications in the context's model."
            );
        }
    }

    public Task StartingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StartAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;
}

// Deletes the rows where the subject, or an actor key of the request, is the
// person or the impersonated account.
internal sealed class AuditVerificationErasure<TContext>(
    IDbContextFactory<TContext> factory
) : ISubjectErasureParticipant
    where TContext : DbContext
{
    private const string Store = "audit_verifications";
    private const int Chunk = 500;

    public string Name => "tasselli.audit-verifications";

    public SubjectErasureStage Stage => SubjectErasureStage.Product;

    public ImmutableArray<string> Stores => [Store];

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        string[] keys =
        [
            InboxRealtimeGroups.SubjectKey(context.Request.Subject),
            .. context.Request.ActorKeys,
        ];
        var named = new HashSet<string>(keys, StringComparer.Ordinal);
        await using TContext db = await factory.CreateDbContextAsync(
            cancellationToken
        );
        DbSet<AuditVerificationRecord> set = db.Set<AuditVerificationRecord>();
        Guid[] ids = [.. (
                await set.AsNoTracking()
                    .Where(row =>
                        keys.Contains(row.PersonKey)
                        || keys.Contains(row.OnBehalfOfKey!)
                    )
                    .Select(row => new
                    {
                        row.Id,
                        row.PersonKey,
                        row.OnBehalfOfKey,
                    })
                    .ToListAsync(cancellationToken)
            ).Where(row => named.Contains(row.PersonKey) || row.OnBehalfOfKey is { } account && named.Contains(account)).Select(row => row.Id)];
        int deleted = 0;
        foreach (Guid[] chunk in ids.Chunk(Chunk))
        {
            deleted += await set.Where(row => chunk.Contains(row.Id))
                .ExecuteDeleteAsync(cancellationToken);
        }
        return
        [
            new(Name, Store, SubjectErasureOutcome.Done) { Deleted = deleted },
        ];
    }

    public override string ToString() => "[audit verification erasure]";
}
