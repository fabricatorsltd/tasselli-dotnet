namespace Fabricators.Application.Security;

public interface IApiConsumerStore
{
    Task<ApiConsumer?> GetConsumerAsync(string consumerId, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ApiKeyRecord>> GetKeysAsync(
        string consumerId,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ApiKeySnapshotEntry>> LoadSnapshotAsync(
        CancellationToken cancellationToken = default);

    Task AddConsumerAsync(ApiConsumer consumer, CancellationToken cancellationToken = default);

    Task<bool> TryAddKeyAsync(
        ApiKeyRecord key,
        int maximumActiveKeys,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken = default);

    Task<bool> RevokeKeyAsync(
        string keyId,
        DateTimeOffset revokedUtc,
        CancellationToken cancellationToken = default);

    Task UpdateLastUsedAsync(
        IReadOnlyDictionary<string, DateTimeOffset> observations,
        CancellationToken cancellationToken = default);
}
