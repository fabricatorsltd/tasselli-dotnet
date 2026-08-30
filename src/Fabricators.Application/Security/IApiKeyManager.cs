using Fabricators.Kernel.Common;

namespace Fabricators.Application.Security;

public interface IApiKeyManager
{
    Task<Result<IssuedApiKey>> IssueAsync(
        string consumerId,
        string consumerPrefix,
        DateTimeOffset expiresUtc,
        CancellationToken cancellationToken = default);

    Task<Result> RevokeAsync(
        string keyId,
        CancellationToken cancellationToken = default);
}
