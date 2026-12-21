using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

/// <summary>Pace and size of the background session pruning.</summary>
public sealed class SessionPruningOptions
{
    /// <summary>Time between two runs of an instance, plus a random part of up to a quarter; 1 minute to 1 day, default 15 minutes.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>The most rows of each kind one batch deletes; 1 to 1000, default 500.</summary>
    public int BatchSize { get; set; } = 500;

    /// <summary>The most batches of one run; the rest waits for the next one; 1 to 1000, default 100.</summary>
    public int MaximumBatches { get; set; } = 100;

    internal bool IsValid() =>
        Interval >= TimeSpan.FromMinutes(1)
        && Interval <= TimeSpan.FromDays(1)
        && BatchSize is >= 1 and <= 1000
        && MaximumBatches is >= 1 and <= 1000;
}

// One run of the background pruning, in batches. Two instances that prune at once delete each row once; the database decides
// which.
internal sealed class SessionPruningWork(
    IServiceScopeFactory scopes,
    IOptions<SessionPruningOptions> options,
    TimeProvider clock
)
{
    internal async Task<int> PruneOnceAsync(CancellationToken cancellationToken)
    {
        SessionPruningOptions settings = options.Value;
        int total = 0;
        for (int batch = 0; batch < settings.MaximumBatches; batch++)
        {
            int deleted;
            AsyncServiceScope scope = scopes.CreateAsyncScope();
            await using (scope.ConfigureAwait(false))
            {
                deleted = await scope
                    .ServiceProvider.GetRequiredService<IInteractiveSessionStore>()
                    .PruneSessionsAsync(
                        clock.GetUtcNow(),
                        settings.BatchSize,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            total += deleted;
            // No kind filled a batch. What this misses, such as retry receipts,
            // which are cleared and not counted, waits for the next run.
            if (deleted < settings.BatchSize)
            {
                break;
            }
        }
        return total;
    }
}
