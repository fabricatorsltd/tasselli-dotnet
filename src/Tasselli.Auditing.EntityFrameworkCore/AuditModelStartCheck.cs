using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Auditing.EntityFrameworkCore;

// Checks the audited types of TContext and their rules when the host starts,
// as every save does. A missing protector is a warning, because a host that
// only seals or exports never encrypts. It reads the model only. The save
// stays the one check of a context that cannot be built here: one that needs a
// request or a tenant and that no router opens, one that only code of the host
// creates, one of another type than the router opens, one whose model EF
// refuses, and one not built in time.
internal sealed class AuditModelStartCheck<TContext>(IServiceProvider services)
    : IHostedLifecycleService
    where TContext : DbContext
{
    // How long building the context may hold up the start.
    internal TimeSpan Patience { get; init; } = TimeSpan.FromSeconds(10);

    // After the hosted services of the host, because a factory and a pool keep
    // the options of their first context: one of those services may still have
    // to load the connection string.
    public async Task StartedAsync(CancellationToken cancellationToken)
    {
        ILogger logger = services.GetRequiredService<
            ILogger<AuditModelStartCheck<TContext>>
        >();
        if (await ModelAsync(cancellationToken) is not { } model)
        {
            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.LogDebug(
                    "The audit model of {Context} is not checked at the start, because no context could be built. The first save checks it.",
                    typeof(TContext).Name
                );
            }
            return;
        }
        var audited = AuditModel.For(
            model,
            services.GetRequiredService<IOptions<AuditTrailOptions>>().Value
        );
        foreach (
            (IEntityType type, AuditedRecordSettings settings) in audited.Types
        )
        {
            if (
                Encrypting(type, settings) is { } rule
                && services
                    .GetService<IServiceProviderIsService>()
                    ?.IsService(typeof(ISecretProtector)) == false
            )
            {
                logger.LogWarning(
                    "{EntityType}: Protect of {Path} needs an ISecretProtector. Without one, a save that writes an entry of this type fails; register one, for example with AddTasselliDataProtection, unless this host only seals or exports.",
                    type.DisplayName(),
                    rule.Path
                );
            }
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

    // A Protect that a stricter rule covers whole encrypts nothing.
    private static AuditCaptureRule? Encrypting(
        IEntityType type,
        AuditedRecordSettings settings
    )
    {
        if (settings.Rules.IsEmpty)
        {
            return null;
        }
        string[] hidden =
        [
            .. AuditModelSnapshot
                .Paths(type)
                .Select(item => item.Path)
                .Where(path =>
                    settings.Capture(path) == AuditFieldCapture.Protected
                ),
        ];
        return settings.Rules.FirstOrDefault(rule =>
            rule.Capture == AuditFieldCapture.Protected
            && hidden.Any(rule.Covers)
        );
    }

    // Null when the context cannot be built, whatever the reason: a host that
    // started without this check still starts. On another thread, because a
    // factory or a constructor can wait without giving this one back.
    private async Task<IModel?> ModelAsync(CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limit.CancelAfter(Patience);
        CancellationToken token = limit.Token;
        try
        {
            return await Task.Run(() => BuildAsync(token), token)
                .WaitAsync(token);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    // The first way that builds the context. One that fails says nothing about
    // the next: beside a context of a request there can be a router.
    private async Task<IModel?> BuildAsync(CancellationToken cancellationToken)
    {
        Func<IServiceProvider, CancellationToken, Task<IModel?>>[] ways =
        [
            FromFactoryAsync,
            FromScopeAsync,
            FromRouterAsync,
        ];
        foreach (
            Func<IServiceProvider, CancellationToken, Task<IModel?>> way in ways
        )
        {
            try
            {
                await using AsyncServiceScope scope =
                    services.CreateAsyncScope();
                if (
                    await way(scope.ServiceProvider, cancellationToken) is
                    { } model
                )
                {
                    return model;
                }
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // The next way, or the first save.
            }
        }
        return null;
    }

    private static async Task<IModel?> FromFactoryAsync(
        IServiceProvider provider,
        CancellationToken cancellationToken
    )
    {
        if (
            provider.GetService<IDbContextFactory<TContext>>()
            is not { } factory
        )
        {
            return null;
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return context.Model;
    }

    private static Task<IModel?> FromScopeAsync(
        IServiceProvider provider,
        CancellationToken cancellationToken
    ) => Task.FromResult(provider.GetService<TContext>()?.Model);

    private static async Task<IModel?> FromRouterAsync(
        IServiceProvider provider,
        CancellationToken cancellationToken
    )
    {
        if (provider.GetService<ITenantDatabaseRouter>() is not { } router)
        {
            return null;
        }
        // The account database can have a model of its own.
        TenantDatabase? database = null;
        await foreach (
            TenantDatabase listed in router.AllAsync(cancellationToken)
        )
        {
            // One left out of the host's list never opens.
            if (listed.LeftOut)
            {
                continue;
            }
            database = listed;
            if (listed.Index != router.AccountDatabase.Index)
            {
                break;
            }
        }
        if (database is null)
        {
            return null;
        }
        await using DbContext context = await router.OpenAsync(
            database,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        return context is TContext ? context.Model : null;
    }
}
