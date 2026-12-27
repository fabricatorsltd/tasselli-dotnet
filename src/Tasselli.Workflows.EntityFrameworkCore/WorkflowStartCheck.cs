using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Workflows.EntityFrameworkCore;

// A context that AddTasselliWorkflowStore was called for.
internal interface IWorkflowStoreContext
{
    string Name { get; }

    Task<DbContext> CreateAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    );
}

internal sealed class WorkflowStoreContext<TContext> : IWorkflowStoreContext
    where TContext : DbContext
{
    public string Name => typeof(TContext).Name;

    public async Task<DbContext> CreateAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    ) =>
        services.GetService<IDbContextFactory<TContext>>() is { } factory
            ? await factory
                .CreateDbContextAsync(cancellationToken)
                .ConfigureAwait(false)
            : services.GetRequiredService<TContext>();
}

// Stops the start while a kind cannot work. It builds the models and opens no connection.
internal sealed class WorkflowStartCheck(
    IServiceScopeFactory scopes,
    IServiceProviderIsService registered,
    WorkflowKinds kinds,
    WorkflowModels models,
    IEnumerable<IWorkflowStoreContext> contexts,
    ILogger<WorkflowStartCheck> logger
) : IHostedLifecycleService
{
    public async Task StartingAsync(CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        CheckPermissions(scope.ServiceProvider);
        var mapped = new HashSet<WorkflowKind>();
        bool every = true;
        foreach (IWorkflowStoreContext store in contexts)
        {
            DbContext context;
            try
            {
                context = await store
                    .CreateAsync(scope.ServiceProvider, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception exception)
                when (!cancellationToken.IsCancellationRequested)
            {
                every = false;
                if (logger.IsEnabled(LogLevel.Information))
                {
                    logger.LogInformation(
                        "The workflow kinds of {Context} are not checked at the start, because the context could not be built ({Error}). Its first use checks them.",
                        store.Name,
                        exception.GetType().Name
                    );
                }
                continue;
            }
            await using (context.ConfigureAwait(false))
            {
                foreach (WorkflowKindModel kind in models.Of(context).Kinds)
                {
                    if (mapped.Add(kind.Kind) && !kind.HasVersion)
                    {
                        logger.LogWarning(
                            "The entity of the workflow kind {Kind} has no row version. A field that a condition read can then change before the move is saved.",
                            kind.Kind.Key
                        );
                    }
                }
            }
        }
        string[] missing =
        [
            .. kinds
                .All.Where(kind => !mapped.Contains(kind))
                .Select(kind => kind.Key),
        ];
        if (every && missing.Length > 0)
        {
            throw new InvalidOperationException(
                "No context of AddTasselliWorkflowStore maps the entity of these workflow kinds: "
                    + string.Join(", ", missing)
                    + "."
            );
        }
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

    // PermissionChecker denies an unknown id without a word, so a typo would hide a button for good.
    private void CheckPermissions(IServiceProvider services)
    {
        string[] declared =
        [
            .. kinds
                .All.SelectMany(kind =>
                    kind.Info.Permissions.Concat(
                        kind.Info.Actions.Select(action => action.Permission)
                            .OfType<string>()
                    )
                )
                .Distinct(StringComparer.Ordinal),
        ];
        if (declared.Length == 0)
        {
            return;
        }
        if (
            !registered.IsService(typeof(PermissionChecker))
            || services.GetService<PermissionCatalog>() is not { } catalog
        )
        {
            throw new InvalidOperationException(
                "Workflow kinds that declare permissions need AddTasselliAuthorization."
            );
        }
        string[] unknown =
        [
            .. declared.Where(permission => catalog.Find(permission) is null),
        ];
        if (unknown.Length > 0)
        {
            throw new InvalidOperationException(
                "Workflow kinds declare permissions that are not in the PermissionCatalog: "
                    + string.Join(", ", unknown)
                    + "."
            );
        }
    }
}
