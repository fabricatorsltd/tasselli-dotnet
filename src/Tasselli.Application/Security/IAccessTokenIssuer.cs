using Fabricators.Kernel.Security;

namespace Fabricators.Application.Security;

/// <summary>
/// Signs a short-lived access token for a human principal. Issuance is
/// synchronous by contract: implementations sign locally and must never perform
/// network or database I/O, so the identity arrives fully resolved, including
/// the version read from <see cref="IUserSessionStore.GetSessionVersionAsync"/>.
///
/// The token must carry <see cref="UserIdentity.SessionVersion"/> under
/// <see cref="FabricatorsClaimTypes.SessionVersion"/>, and the user and roles
/// under their matching constants. Without that claim the counter cannot be
/// compared on the request path and revocation stops working inside the TTL;
/// without the shared names the issuer and the validator agree only by
/// convention.
/// </summary>
public interface IAccessTokenIssuer
{
    IssuedAccessToken Issue(UserIdentity identity);
}
