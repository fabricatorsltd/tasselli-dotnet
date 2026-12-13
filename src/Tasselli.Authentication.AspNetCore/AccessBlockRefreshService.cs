using System.Collections.Concurrent;
using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// Loads the runtime blocks into the one AccessPolicySnapshot of
// AddTasselliAccess at start and every 30 seconds, and stops with the host.
// The store is resolved from a scope at each read, so a store of any
// lifetime works and one that fails to resolve counts as a failed read.
internal sealed class AccessBlockRefreshService(IServiceProvider services)
    : IHostedService,
        IDisposable
{
    // Block ids already named in a log: once per id per process.
    private static readonly ConcurrentDictionary<string, byte> Reported = new(
        StringComparer.Ordinal
    );

    private AccessBlockRefresher? _refresher;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _refresher?.Dispose();
        ILogger? logger = services
            .GetService<ILoggerFactory>()
            ?.CreateLogger("Tasselli.Authentication.Access");
        _refresher = new AccessBlockRefresher(
            ListAsync,
            services.GetRequiredService<AccessPolicySnapshot>(),
            services.GetService<TimeProvider>() ?? TimeProvider.System,
            logger is null
                ? null
                : error =>
                    AccessBlockRefreshLog.Failed(logger, error.GetType().Name),
            logger is null ? null : ids => ReportOverlaps(logger, ids)
        );
        return _refresher.StartAsync(cancellationToken);
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _refresher?.Dispose();
        return Task.CompletedTask;
    }

    public void Dispose() => _refresher?.Dispose();

    private static void ReportOverlaps(
        ILogger logger,
        IReadOnlyList<string> ids
    )
    {
        foreach (string id in ids)
        {
            if (Reported.TryAdd(id, 0))
            {
                AccessBlockRefreshLog.Overlap(logger, id);
            }
        }
    }

    private async Task<ImmutableArray<SourceBlock>> ListAsync(
        CancellationToken cancellationToken
    )
    {
        await using AsyncServiceScope scope = services.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<IAccessPolicyStore>()
            .ListBlocksAsync(cancellationToken);
    }
}

internal static partial class AccessBlockRefreshLog
{
    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The runtime source blocks could not be refreshed ({ErrorType}); the previous list stays in force."
    )]
    internal static partial void Failed(ILogger logger, string errorType);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The runtime block {BlockId} overlaps a host zone, a BFF peer or the infrastructure networks, so the whole runtime block list is refused and the previous one stays; 5 minutes after the last good list the block lookup turns unavailable and anonymous routes answer 503. Delete the block or change its networks."
    )]
    internal static partial void Overlap(ILogger logger, string blockId);
}
