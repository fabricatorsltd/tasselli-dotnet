using System.Collections.Immutable;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

public sealed record ExternalLoginTestRequest(
    ExternalProviderKey Key,
    string Owner,
    string ReturnPath
)
{
    public override string ToString() => "[external login test request]";
}

/// <summary>Exactly one of the two is set.</summary>
public sealed record ExternalLoginTestStart(
    Uri? AuthorizationUrl,
    ExternalLoginTest? Failed
)
{
    public override string ToString() => "[external login test start]";
}

public sealed record ExternalLoginTest(
    ExternalProviderKey Key,
    string Revision,
    DateTimeOffset FinishedAt,
    ExternalLoginTestFailure? Failure
)
{
    /// <summary>The error code of the provider, such as invalid_client; null when it sent none.</summary>
    public string? ProviderError { get; init; }
    public string? Email { get; init; }

    /// <summary>False also when the provider does not say.</summary>
    public bool EmailVerified { get; init; }
    public string? DisplayName { get; init; }

    /// <summary>The signed amr claim, text of the provider for display only: never a proof of a second factor here.</summary>
    public ImmutableArray<string> Methods { get; init; } = [];

    public override string ToString() => "[external login test]";
}

public enum ExternalLoginTestFailure
{
    Configuration,
    Discovery,
    Issuer,
    Refused,
    Credentials,
    Exchange,
    IdToken,
    Profile,
    Other,
}

// Sealed in the state of the flow, where its presence marks a test.
internal sealed record ExternalLoginTestState(
    string FlowId,
    string BrowserHash,
    string Owner,
    string ReturnPath
);

// What one request does with a provider: a sign-in, or the test below.
internal class ExternalLoginRun
{
    // The step reached so far: the reason if the request ends here.
    internal ExternalLoginTestFailure Step { get; set; } =
        ExternalLoginTestFailure.Other;
}

// The test one request runs. What it read stays here, out of the reach of a
// completion.
internal sealed class ExternalLoginTestRun(
    ExternalProviderKey key,
    string revision,
    ExternalLoginTestState state
) : ExternalLoginRun
{
    internal ExternalProviderKey Key { get; } = key;
    internal string Revision { get; } = revision;
    internal ExternalLoginTestState State { get; } = state;
    internal ExternalLoginIdentity? Identity { get; set; }
    internal ImmutableArray<string> Methods { get; set; } = [];
}
