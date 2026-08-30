using Fabricators.Application.Security;

namespace Fabricators.Infrastructure.Security;

/// <summary>Refresh and audit-flush operations used by the host lifecycle.</summary>
public sealed class ApiKeyMaintenance(
    ApiKeySnapshotCache cache,
    ChannelApiKeyUsageSink usageSink,
    IApiConsumerStore store,
    ApiKeyProviderOptions options)
{
    public Task InitializeAsync(CancellationToken cancellationToken = default) =>
        cache.InitializeAsync(cancellationToken);

    public Task RefreshAsync(CancellationToken cancellationToken = default) =>
        cache.RefreshAsync(cancellationToken);

    public async Task FlushUsageAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyDictionary<string, DateTimeOffset> observations =
            usageSink.Drain(options.UsageBatchSize);
        try
        {
            await store.UpdateLastUsedAsync(observations, cancellationToken);
        }
        catch
        {
            usageSink.Requeue(observations);
            throw;
        }
    }

    public async Task RunOnceAsync(CancellationToken cancellationToken = default)
    {
        await RefreshAsync(cancellationToken);
        await FlushUsageAsync(cancellationToken);
    }
}
