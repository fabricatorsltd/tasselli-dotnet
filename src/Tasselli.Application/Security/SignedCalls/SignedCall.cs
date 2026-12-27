using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.SignedCalls;

/// <summary>A verified call of another service: the service that made it, the id of the request, and the person and the account it is made for. Nothing has checked yet that the person belongs to the account. ToString shows the caller and the request id only.</summary>
public sealed record SignedCall(
    string Caller,
    string RequestId,
    AuthenticationSubject Subject,
    string AccountId
)
{
    /// <summary>The caller and the request id only.</summary>
    public override string ToString() => $"[signed call {Caller} {RequestId}]";
}
