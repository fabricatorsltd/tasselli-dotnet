using Tasselli.Kernel.Common;

namespace Tasselli.Application.Security;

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
