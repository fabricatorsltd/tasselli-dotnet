using Microsoft.Extensions.Logging;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security.Persistence;
using Tasselli.Kernel.Common;

namespace Tasselli.Infrastructure.Security;

public sealed class ApiKeyManager(
    IApiConsumerStore store,
    IApiKeyGenerator generator,
    IApiKeyHasher hasher,
    IApiKeyCacheInvalidator cacheInvalidator,
    ApiKeyProviderOptions options,
    TimeProvider timeProvider,
    ILogger<ApiKeyManager> logger) : IApiKeyManager
{
    public async Task<Result<IssuedApiKey>> IssueAsync(
        string consumerId,
        string consumerPrefix,
        DateTimeOffset expiresUtc,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(consumerId) || string.IsNullOrWhiteSpace(consumerPrefix))
        {
            return Result.Failure<IssuedApiKey>(
                Error.Validation(
                    "ApiKeys.InvalidConsumer",
                    "Consumer id and key prefix are required."));
        }

        ApiConsumer? consumer = await store.GetConsumerAsync(consumerId, cancellationToken);
        if (consumer is null)
        {
            return Result.Failure<IssuedApiKey>(
                Error.NotFound("ApiKeys.ConsumerNotFound", "The API consumer does not exist."));
        }

        if (!consumer.Enabled)
        {
            return Result.Failure<IssuedApiKey>(
                Error.Conflict("ApiKeys.ConsumerDisabled", "The API consumer is disabled."));
        }

        DateTimeOffset nowUtc = timeProvider.GetUtcNow();
        if (expiresUtc <= nowUtc)
        {
            return Result.Failure<IssuedApiKey>(
                Error.Validation("ApiKeys.InvalidExpiry", "The API key expiry must be in the future."));
        }

        if (expiresUtc - nowUtc > options.MaximumKeyLifetime)
        {
            return Result.Failure<IssuedApiKey>(
                Error.Validation(
                    "ApiKeys.LifetimeTooLong",
                    "The API key expiry exceeds the configured maximum lifetime."));
        }

        GeneratedApiKey generated = generator.Generate(consumerPrefix);
        string keyId = Guid.NewGuid().ToString("N");
        ApiKeyRecord record = new(
            keyId,
            consumerId,
            hasher.Hash(generated.Plaintext),
            generated.Prefix,
            nowUtc,
            expiresUtc);

        bool added;
        try
        {
            added = await store.TryAddKeyAsync(
                record,
                options.MaximumActiveKeysPerConsumer,
                nowUtc,
                cancellationToken);
        }
        catch (Exception error) when (ApiKeyRace.Lost(error))
        {
            return Result.Failure<IssuedApiKey>(
                Error.Conflict(
                    "ApiKeys.IssuedConcurrently",
                    "Too many keys are being issued for this consumer at once. Nothing was created: try again."));
        }

        if (!added)
        {
            return Result.Failure<IssuedApiKey>(
                Error.Conflict(
                    "ApiKeys.ActiveKeyLimitReached",
                    "Revoke an existing key before issuing another one."));
        }

        bool snapshotSynchronized = true;
        try
        {
            await cacheInvalidator.InvalidateAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            // The plaintext cannot be recovered later, so issuance must still
            // return it after the durable insert. The bounded-staleness cache
            // will retry through its normal refresh lifecycle.
            snapshotSynchronized = false;
            logger.LogWarning(
                ex,
                "API key {KeyId} was issued but the local snapshot refresh failed.",
                record.Id);
        }

        return Result.Success(new IssuedApiKey(
            record.Id,
            record.ConsumerId,
            generated.Plaintext,
            record.Prefix,
            record.CreatedUtc,
            record.ExpiresUtc,
            snapshotSynchronized));
    }

    public async Task<Result> RevokeAsync(
        string keyId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Result.Failure(
                Error.Validation("ApiKeys.InvalidKeyId", "The API key id is required."));
        }

        bool revoked = await store.RevokeKeyAsync(
            keyId,
            timeProvider.GetUtcNow(),
            cancellationToken);
        if (!revoked)
        {
            return Result.Failure(
                Error.NotFound("ApiKeys.KeyNotFound", "The API key does not exist."));
        }

        await cacheInvalidator.InvalidateAsync(cancellationToken);
        return Result.Success();
    }
}
