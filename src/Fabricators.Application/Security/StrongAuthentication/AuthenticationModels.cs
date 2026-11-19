using System.Collections.Immutable;
using Fabricators.Kernel.Common;

namespace Fabricators.Application.Security.StrongAuthentication;

[Flags]
public enum StrongAuthenticationMethods
{
    None = 0,
    Passkey = 1,
    Totp = 2,
    Recovery = 4,
    Primary = 8,
}

public enum AuthenticationAssurance
{
    None,
    Primary,
    Recovery,
    MultiFactor,
    PhishingResistant,
}

public enum AuthenticationPurpose
{
    PasskeyEnrollment,
    TotpEnrollment,
    Login,
    StepUp,
}

public enum AuthenticationOperation
{
    Login,
    StepUp,
    EnrollFactor,
    RemoveFactor,
    RegenerateRecovery,
}

public enum FactorChangeSessionEffect
{
    Preserve,
    RevokeAll,
}

public sealed record AuthenticationSubject(string Authority, string UserId);

[Flags]
public enum FactorResetScope
{
    None = 0,
    Totp = 1,
    Passkeys = 2,
    Recovery = 4,
    All = Totp | Passkeys | Recovery,
}

/// <summary>A trusted, idempotent factor reset keyed by a stable event ID; never built from caller input.</summary>
public sealed record AuthenticationFactorReset(
    AuthenticationSubject Subject,
    Guid EventId,
    FactorResetScope Scope,
    string ActorKey,
    DateTimeOffset Now
);

// Created by the host from verified primary/session identity, never bound from JSON.
public sealed record AuthenticationActor(
    AuthenticationSubject? Subject,
    string SessionBinding,
    DateTimeOffset? AuthenticatedAt,
    AuthenticationAssurance Assurance,
    long? SecurityVersion
)
{
    /// <summary>The session's elevation window, copied by the host from the session it validated. Never fold it into AuthenticatedAt or Assurance.</summary>
    public SessionElevation? Elevation { get; init; }

    public override string ToString() => "[authentication actor]";
}

public sealed record AuthenticationPolicy(
    StrongAuthenticationMethods Methods,
    AuthenticationAssurance RequiredAssurance,
    bool RequireEnrolledFactor,
    bool AllowBootstrapEnrollment,
    TimeSpan MaximumAuthenticationAge,
    string ApplicationId
)
{
    /// <summary>
    /// Allows a currently admitted session to start a fresh factor step-up
    /// even when its primary authentication is old. The host must validate
    /// the session on each request; enrollment still requires fresh identity.
    /// </summary>
    public bool AllowStepUpFromExistingSession { get; init; }

    public FactorChangeSessionEffect SessionEffect { get; init; } =
        FactorChangeSessionEffect.Preserve;
}

public sealed record PasskeyCredential(
    string Id,
    string Name,
    string PublicKey,
    DateTimeOffset CreatedAt,
    uint SignCount,
    ImmutableArray<string> Transports,
    bool IsUserVerified,
    bool IsBackupEligible,
    bool IsBackedUp,
    string AttestationObject,
    string ClientDataJson
);

public sealed record TotpCredential(
    string Id,
    string Name,
    string Secret,
    long LastAcceptedStep,
    DateTimeOffset CreatedAt
)
{
    public override string ToString() => "[TOTP credential]";
}

public sealed record AuthenticationCompletion(
    string TokenHash,
    StrongAuthenticationMethods Method,
    string ApplicationId,
    string SessionBinding,
    AuthenticationPurpose Purpose,
    AuthenticationAssurance Assurance,
    DateTimeOffset AuthenticatedAt,
    DateTimeOffset ExpiresAt,
    long SecurityVersion,
    long SessionVersion = 0
)
{
    public override string ToString() => "[authentication completion]";
}

public sealed record AuthenticationAccount(
    AuthenticationSubject Subject,
    long Version,
    long SecurityVersion,
    ImmutableArray<PasskeyCredential> Passkeys,
    TotpCredential? Totp,
    ImmutableArray<string> RecoveryHashes,
    ImmutableArray<AuthenticationCompletion> Completions,
    long SessionVersion = 0
)
{
    public long CredentialVersion { get; init; }

    public override string ToString() => "[authentication account]";
}

public sealed record AuthenticationChallenge(
    string Id,
    string Authority,
    AuthenticationSubject? Subject,
    string ApplicationId,
    string SessionBinding,
    AuthenticationPurpose Purpose,
    StrongAuthenticationMethods Method,
    AuthenticationAssurance RequiredAssurance,
    long? SecurityVersion,
    string VerifierState,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    long Version,
    int Attempts,
    string? ClaimToken = null
)
{
    public long? CredentialVersion { get; init; }

    public override string ToString() => "[authentication challenge]";
}

public sealed record AuthenticationCommit(
    AuthenticationAccount Account,
    long ExpectedAccountVersion,
    AuthenticationChallenge? Challenge,
    DateTimeOffset Now,
    int MaximumAttempts,
    string EventCode
)
{
    /// <summary>Opaque key of the trusted operator or service that triggered the change, never an email or name.</summary>
    public string? ActorKey { get; init; }
}

public sealed record AuthenticationOptions(
    string ChallengeId,
    string PublicKeyJson,
    DateTimeOffset ExpiresAt
);

public sealed record TotpEnrollment(
    string ChallengeId,
    string SharedSecret,
    Uri ProvisioningUri,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[TOTP enrollment]";
}

public sealed record AuthenticationTicket(
    string Token,
    AuthenticationSubject Subject,
    AuthenticationAssurance Assurance,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[authentication ticket]";
}

public sealed record VerifiedAuthentication(
    AuthenticationSubject Subject,
    AuthenticationAssurance Assurance,
    DateTimeOffset AuthenticatedAt,
    long SecurityVersion
);

public sealed record AuthenticationFactor(
    string Id,
    string Name,
    StrongAuthenticationMethods Method,
    DateTimeOffset CreatedAt
);

/// <summary>Non-secret factor state for directory views, read from summary columns rather than the protected account payload.</summary>
public sealed record AuthenticationFactorSummary(
    string UserId,
    bool HasTotp,
    int PasskeyCount,
    bool HasRecovery,
    long CredentialVersion
)
{
    public const int MaximumBatchSize = 500;
}

public sealed record PasskeyOptions(string PublicKeyJson, string State);

public sealed record VerifiedPasskey(
    AuthenticationAccount Account,
    PasskeyCredential Credential
);

public sealed class StrongAuthenticationException(string code)
    : Exception(code),
        IClientErrorException
{
    public string Code { get; } = code;

    /// <summary>403 for Authentication.SessionRestricted and 401 for Authentication.StepUpRequired wherever thrown, as on the session endpoints; null for every other code.</summary>
    public Error? ClientError =>
        Code switch
        {
            "Authentication.SessionRestricted" => Error.Forbidden(
                Code,
                "The session is restricted."
            ),
            "Authentication.StepUpRequired" => Error.Unauthorized(
                Code,
                "A stronger authentication is required."
            ),
            _ => null,
        };
}
