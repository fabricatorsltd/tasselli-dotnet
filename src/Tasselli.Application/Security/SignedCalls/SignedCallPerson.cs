using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.SignedCalls;

/// <summary>For whom a call is made. GetSignedCallPerson builds it; only a test builds one by hand. ToString shows neither member.</summary>
public sealed record SignedCallPerson(
    AuthenticationSubject Subject,
    string AccountId
)
{
    public override string ToString() => "[signed call person]";
}
