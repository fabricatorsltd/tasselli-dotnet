using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>
/// The mail outbox operations on one tenant database, for a host that writes
/// outbox rows outside the tenant request, such as a job.
/// </summary>
public interface ITenantMailOutbox
{
    /// <summary>
    /// Every IMailOutbox operation on one database, EnqueueAndSaveAsync
    /// included: it saves in a context the router opens on that database.
    /// </summary>
    IMailOutbox For(TenantDatabase database);
}

public static class MailOutboxTenantRegistration
{
    /// <summary>
    /// Registers the hosted tenant dispatcher on top of AddTasselliMailOutbox:
    /// it passes every database of the ITenantDatabaseRouter, except those of
    /// a suspended tenant, with TenantDatabasePasses, one bounded batch per
    /// pass, and the work hint that passes a database at once after a TContext
    /// save commits outbox rows. It also registers ITenantMailOutbox and
    /// requires MailOutboxOptions.DefaultFrom. Start fails when
    /// AddTasselliMailOutboxDispatcher is registered as well, since the router
    /// lists the account database too.
    /// </summary>
    public static IServiceCollection AddTasselliTenantMailOutboxDispatcher<TContext>(
        this IServiceCollection services,
        Action<MailOutboxTenantDispatcherOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<MailOutboxTenantDispatcherOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate<IOptions<MailOutboxOptions>>(
                (options, mail) => options.IsValid(mail.Value.PollInterval),
                "Invalid tenant mail outbox dispatcher configuration."
            )
            .ValidateOnStart();
        services
            .AddOptions<MailOutboxOptions>()
            .Validate<IOptions<MailAttachmentOptions>>(
                (options, attachments) =>
                    options.IsValidForDispatch(attachments.Value.SourceTimeout),
                "The mail outbox dispatcher needs a valid DefaultFrom."
            )
            .ValidateOnStart();
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Application);
        services.TryAddMailOutboxProtector();
        services.AddSingleton(new MailDispatcherKind(true));
        services.AddMailRecoveryWorker(
            "AddTasselliTenantMailOutboxDispatcher",
            provider =>
                token =>
                {
                    ITenantDatabaseRouter router =
                        provider.GetRequiredService<ITenantDatabaseRouter>();
                    return router.OpenAsync(
                        router.AccountDatabase,
                        TenantDatabaseAccess.Application,
                        token
                    );
                }
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                MailDispatcherStartCheck
            >()
        );
        services.TryAddSingleton<MailOutboxTenantDispatcher>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                MailOutboxTenantDispatcher
            >(provider =>
                provider.GetRequiredService<MailOutboxTenantDispatcher>()
            )
        );
        services.TryAddSingleton(
            provider => new TenantDatabaseWorkHintInterceptor<MailOutboxRecord>(
                provider.GetRequiredService<ITenantDatabaseRouter>(),
                provider.GetRequiredService<MailOutboxTenantDispatcher>().Passes
            )
        );
        services.TryAddSingleton<ITenantMailOutbox, TenantMailOutbox>();
        return services.AddTasselliTenantMailOutboxWorkHint<TContext>();
    }

    /// <summary>
    /// Attaches the outbox work hint to another context type, such as an
    /// account database whose DbContext differs from the tenant one: a save
    /// that commits outbox rows on it passes its database at once. Call it
    /// after AddTasselliTenantMailOutboxDispatcher. For options built by
    /// hand, add the registered MailOutboxWorkHintForwarder as an interceptor
    /// instead.
    /// </summary>
    public static IServiceCollection AddTasselliTenantMailOutboxWorkHint<TOtherContext>(
        this IServiceCollection services
    )
        where TOtherContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<MailOutboxWorkHintForwarder>();
        services.ConfigureDbContext<TOtherContext>(
            (provider, options) =>
                options.AddInterceptors(
                    provider.GetRequiredService<MailOutboxWorkHintForwarder>()
                )
        );
        return services;
    }
}

// Marks which outbox dispatcher, or mail erasure, a registration added, so
// the start check can refuse both: the router lists the account database too,
// and two loops would pass it, two erasures would erase it twice. A tenant
// dispatcher with the single-database erasure would leave tenant mail unerased.
internal sealed record MailDispatcherKind(bool Tenant);

internal sealed record MailErasureKind(bool Tenant);

internal sealed class MailDispatcherStartCheck(
    IEnumerable<MailDispatcherKind> kinds,
    IEnumerable<MailErasureKind> erasures
) : IHostedLifecycleService
{
    public Task StartingAsync(CancellationToken cancellationToken)
    {
        MailDispatcherKind[] registered = [.. kinds];
        if (
            registered.Any(kind => kind.Tenant)
            && registered.Any(kind => !kind.Tenant)
        )
        {
            throw new InvalidOperationException(
                "Register either AddTasselliMailOutboxDispatcher or AddTasselliTenantMailOutboxDispatcher, not both: the tenant dispatcher also passes the account database."
            );
        }
        MailErasureKind[] erasing = [.. erasures];
        if (
            erasing.Any(kind => kind.Tenant)
            && erasing.Any(kind => !kind.Tenant)
        )
        {
            throw new InvalidOperationException(
                "Register either AddTasselliMailErasure or AddTasselliTenantMailErasure, not both: the tenant erasure also erases the account database."
            );
        }
        if (
            registered.Any(kind => kind.Tenant)
            && erasing.Any(kind => !kind.Tenant)
        )
        {
            throw new InvalidOperationException(
                "Register AddTasselliTenantMailErasure with AddTasselliTenantMailOutboxDispatcher: AddTasselliMailErasure erases one database and leaves the other tenant databases."
            );
        }
        return Task.CompletedTask;
    }

    public Task StartAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;
}

internal sealed class TenantMailOutbox(
    ITenantDatabaseRouter router,
    IMailOutboxWriter writer,
    IOptions<MailOutboxOptions> options,
    [FromKeyedServices(MailOutboxRegistration.ProtectorKey)]
        IBinarySecretProtector protector,
    TimeProvider clock
) : ITenantMailOutbox
{
    public IMailOutbox For(TenantDatabase database)
    {
        ArgumentNullException.ThrowIfNull(database);
        return new MailOutboxStore(
            cancellationToken =>
                router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Application,
                    cancellationToken
                ),
            writer,
            options,
            protector,
            clock
        );
    }
}

/// <summary>
/// The tenant mail outbox work hint as an EF Core interceptor, registered by
/// AddTasselliTenantMailOutboxDispatcher; add it to context options built by
/// hand. It resolves the hint at the first save, so a router that needs the
/// context's own factory is not resolved while the options are built.
/// </summary>
public sealed class MailOutboxWorkHintForwarder(IServiceProvider services)
    : SaveChangesInterceptor,
        IDbTransactionInterceptor
{
    private readonly Lazy<
        TenantDatabaseWorkHintInterceptor<MailOutboxRecord>
    > _inner = new(() =>
        services.GetRequiredService<
            TenantDatabaseWorkHintInterceptor<MailOutboxRecord>
        >()
    );

    public override InterceptionResult<int> SavingChanges(
        DbContextEventData eventData,
        InterceptionResult<int> result
    ) => _inner.Value.SavingChanges(eventData, result);

    public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    ) => _inner.Value.SavingChangesAsync(eventData, result, cancellationToken);

    public override int SavedChanges(
        SaveChangesCompletedEventData eventData,
        int result
    ) => _inner.Value.SavedChanges(eventData, result);

    public override ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    ) => _inner.Value.SavedChangesAsync(eventData, result, cancellationToken);

    public override void SaveChangesFailed(DbContextErrorEventData eventData) =>
        _inner.Value.SaveChangesFailed(eventData);

    public override Task SaveChangesFailedAsync(
        DbContextErrorEventData eventData,
        CancellationToken cancellationToken = default
    ) => _inner.Value.SaveChangesFailedAsync(eventData, cancellationToken);

    public void TransactionCommitted(
        DbTransaction transaction,
        TransactionEndEventData eventData
    ) => _inner.Value.TransactionCommitted(transaction, eventData);

    public Task TransactionCommittedAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    ) =>
        _inner.Value.TransactionCommittedAsync(
            transaction,
            eventData,
            cancellationToken
        );

    public void TransactionRolledBack(
        DbTransaction transaction,
        TransactionEndEventData eventData
    ) => _inner.Value.TransactionRolledBack(transaction, eventData);

    public Task TransactionRolledBackAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    ) =>
        _inner.Value.TransactionRolledBackAsync(
            transaction,
            eventData,
            cancellationToken
        );

    public void TransactionFailed(
        DbTransaction transaction,
        TransactionErrorEventData eventData
    ) => _inner.Value.TransactionFailed(transaction, eventData);

    public Task TransactionFailedAsync(
        DbTransaction transaction,
        TransactionErrorEventData eventData,
        CancellationToken cancellationToken = default
    ) =>
        _inner.Value.TransactionFailedAsync(
            transaction,
            eventData,
            cancellationToken
        );
}
