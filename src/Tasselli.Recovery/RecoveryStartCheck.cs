using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery;

// Stops the start on a database that went back in time or belongs to another
// environment. The host calls every StartingAsync before the first StartAsync,
// so no worker has run and no request was answered.
internal sealed class RecoveryStartCheck(
    IServiceScopeFactory scopes,
    IOptions<RecoveryOptions> options,
    ILogger<RecoveryStartCheck> logger
) : IHostedLifecycleService
{
    public async Task StartingAsync(CancellationToken cancellationToken)
    {
        RecoveryOptions expected = options.Value;
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        IServiceProvider services = scope.ServiceProvider;
        // Every process needs one: a missing step can run from any of them.
        if (
            !expected.WithoutHistory
            && services.GetService<IRecoveryHistory>() is null
        )
        {
            throw RecoveryRules.Refused(RecoveryRunner.NoHistory);
        }
        IRecoveryStateStore store =
            services.GetRequiredService<IRecoveryStateStore>();
        RecoverySteps steps = await RecoverySteps.LoadAsync(
            services.GetServices<IRecoveryStep>(),
            cancellationToken
        );
        RecoveryState state = await store.ReadAsync(cancellationToken)
            ?? await FirstAsync(store, expected, cancellationToken);
        if (RecoveryRules.StopsStart(state, expected, steps) is { } reason)
        {
            throw RecoveryRules.Refused(reason);
        }
        // Last, because a worker can open its context through the router, and
        // the store refuses the one of a catalog.
        if (
            await steps.UncoveredAsync(
                services.GetServices<RecoveryWorker>(),
                services,
                cancellationToken
            ) is
            { } uncovered
        )
        {
            throw RecoveryRules.Refused(uncovered);
        }
        if (state.Generation > expected.Generation)
        {
            RecoveryLog.Newer(
                logger,
                state.Generation,
                expected.Generation!.Value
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

    // A database without the row is new, or a backup older than the table. The
    // number tells them apart.
    private static async Task<RecoveryState> FirstAsync(
        IRecoveryStateStore store,
        RecoveryOptions expected,
        CancellationToken cancellationToken
    )
    {
        if (expected.Generation > 0)
        {
            throw RecoveryRules.Refused(
                $"The database has no recovery generation and this host expects {expected.Generation}. Run the recovery with its SourceEnvironment."
            );
        }
        var first = new RecoveryState { Environment = expected.Environment };
        // Another process can be first, with other values.
        return await store.AddAsync(first, cancellationToken)
            ? first
            : await store.ReadAsync(cancellationToken)
                ?? throw RecoveryRules.Refused(
                    "The recovery state changed during the start."
                );
    }
}
