using System.Collections.Immutable;
using System.Text.Json.Serialization;
using Tasselli.Application.Security.Passwords;
using Tasselli.Kernel.Common;

namespace Tasselli.Application.Security.StrongAuthentication;

[Flags]
public enum StrongAuthenticationMethods
{
    None = 0,
    Passkey = 1,
    Totp = 2,
    Recovery = 4,
    Primary = 8,

    /// <summary>A P-256 key the native app holds in secure hardware; MultiFactor, on its owning client only.</summary>
    DeviceKey = 16,

    /// <summary>A browser request approved from the native app with its device key; MultiFactor, never phishing resistant, for a browser session only.</summary>
    DeviceKeyApproval = 32,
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
    DeviceKeyEnrollment,

    /// <summary>An approval a browser asks for and the native app signs, and the row that names a browser's current one.</summary>
    DeviceKeyApproval,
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

    /// <summary>Password change only: revokes every other session of the subject in the write transaction, keeping PasswordWrite.KeepSessionId; no security version bump.</summary>
    RevokeOthers,
}

/// <summary>
/// A user under one authority. UserId is the product's immutable user id,
/// never Guid.Empty; Tasselli keys every row by a hash of the authority and
/// its lowercase "D" text, so a rename never moves a reference.
/// </summary>
public sealed record AuthenticationSubject(string Authority, Guid UserId);

[Flags]
public enum FactorResetScope
{
    None = 0,
    Totp = 1,
    Passkeys = 2,
    Recovery = 4,

    /// <summary>The device key factor.</summary>
    DeviceKeys = 8,
    All = Totp | Passkeys | Recovery | DeviceKeys,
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

    /// <summary>The staff actor of an impersonation session, copied by the host from the session; step-up and factor management are then refused.</summary>
    public SessionActor? Impersonator { get; init; }

    /// <summary>The native client id of the session, copied by the host from the request; null for the browser profile. Device keys count only on the client that owns them.</summary>
    public string? ClientId { get; init; }

    /// <summary>The endpoint carries AllowImpersonation(): assurance checks run normally in an impersonation session instead of answering Impersonation.ActorRefused.</summary>
    public bool ImpersonationAllowed { get; init; }

    /// <summary>The id of the session the host validated, copied from it. A Recovery-level factor replacement keeps this session and revokes the subject's others; without it every session ends.</summary>
    public Guid? SessionId { get; init; }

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
)
{
    /// <summary>When this factor last completed a sign-in or a step-up; null when never.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public DateTimeOffset? LastUsedAt { get; init; }

    /// <summary>The level of the proof that enrolled this factor, lowered along a chain of enrollments within a cooldown; null when no account change proof enrolled it.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuthenticationAssurance? EnrollmentAssurance { get; init; }

    /// <summary>When the recent factor cooldown of this factor started; null when no account change proof enrolled it, which counts as outside any cooldown.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? CooldownStartsAt { get; init; }
}

public sealed record TotpCredential(
    string Id,
    string Name,
    string Secret,
    long LastAcceptedStep,
    DateTimeOffset CreatedAt
)
{
    /// <summary>When this factor last completed a sign-in or a step-up; null when never.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public DateTimeOffset? LastUsedAt { get; init; }

    /// <summary>The level of the proof that enrolled this factor, lowered along a chain of enrollments within a cooldown; null when no account change proof enrolled it.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuthenticationAssurance? EnrollmentAssurance { get; init; }

    /// <summary>When the recent factor cooldown of this factor started; null when no account change proof enrolled it, which counts as outside any cooldown.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? CooldownStartsAt { get; init; }

    public override string ToString() => "[TOTP credential]";
}

/// <summary>A P-256 key registered from a native client; PublicKey is the base64url SubjectPublicKeyInfo DER and Id its SHA-256, 43 characters.</summary>
public sealed record DeviceKeyCredential(
    string Id,
    string Name,
    string PublicKey,
    string Algorithm,
    string ClientId,
    DateTimeOffset CreatedAt
)
{
    /// <summary>When this key last completed a step-up; null when never.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public DateTimeOffset? LastUsedAt { get; init; }

    /// <summary>The attestation verdict of the enrollment; null when none was presented.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DeviceKeyAttestationResult? Attestation { get; init; }

    /// <summary>The level of the proof that enrolled this factor, lowered along a chain of enrollments within a cooldown; null when no account change proof enrolled it.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuthenticationAssurance? EnrollmentAssurance { get; init; }

    /// <summary>When the recent factor cooldown of this factor started; null when no account change proof enrolled it, which counts as outside any cooldown.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? CooldownStartsAt { get; init; }

    /// <summary>What wakes the phone of this key when an approval waits for it, 43 base64url characters; null when the app set none. A secret: whoever has it can wake the phone.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PushHandle { get; init; }

    /// <summary>The session that stored PushHandle: the handle wakes the phone only while that session is live.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? PushSessionId { get; init; }

    public override string ToString() => "[device key credential]";
}

/// <summary>What the host's attestation verifier said about a key at enrollment.</summary>
public sealed record DeviceKeyAttestationResult(
    string Format,
    string Verdict,
    DateTimeOffset VerifiedAt
);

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
    /// <summary>The session of the actor the proof was minted for, when the actor named one; null otherwise.</summary>
    public Guid? SessionId { get; init; }

    /// <summary>A Primary proof from a provider reauthentication that accepted a recent provider session (RecentSession) instead of a fresh login.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool RecentProviderSession { get; init; }

    /// <summary>A login proof minted from a remembered factor; the session start copies it into SessionAuthentication.RememberedFactorId.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? RememberedFactorId { get; init; }

    /// <summary>The host zone of the remembered factor; set exactly when RememberedFactorId is.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RememberedFactorZoneId { get; init; }

    /// <summary>The fingerprint of that zone's networks at issue.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RememberedFactorZoneFingerprint { get; init; }

    /// <summary>The expiry of the remembered factor; the session it starts never outlives it.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? RememberedFactorExpiresAt { get; init; }

    /// <summary>The action challenge a device key proof was signed for; the proof is accepted only by the verification of that challenge.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ActionChallengeId { get; init; }

    /// <summary>A step-up proof begun with the accountChange purpose: only an account change route redeems it, and every other consumer refuses it unspent.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool AccountChange { get; init; }

    /// <summary>The id of the factor that produced an account change proof; null for a Primary or Recovery proof.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? FactorId { get; init; }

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

    /// <summary>A payload written without device keys reads as empty.</summary>
    public ImmutableArray<DeviceKeyCredential> DeviceKeys { get; init; } = [];

    /// <summary>When the current recovery codes were issued by an account change proof; null for codes issued otherwise, which count as old.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? RecoveryIssuedAt { get; init; }

    /// <summary>The level that issued the current recovery codes, lowered as a factor's EnrollmentAssurance is; null when RecoveryIssuedAt is.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuthenticationAssurance? RecoveryIssueAssurance { get; init; }

    /// <summary>When the recent factor cooldown of the current recovery codes started; null when RecoveryIssuedAt is.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? RecoveryCooldownStartsAt { get; init; }

    /// <summary>Until when no approval wakes a phone of this account, after the person said that one was not theirs; null when never.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? PushPausedUntil { get; init; }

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

    /// <summary>Set by the service on a factor enrollment begun under a redeemed step-up proof; its completion accepts it instead of a new proof. Stores keep it as they keep the rest of the challenge.</summary>
    public ChallengeStepUp? StepUp { get; init; }

    /// <summary>A step-up challenge begun with the accountChange purpose; its proof is an account change proof.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool AccountChange { get; init; }

    public override string ToString() => "[authentication challenge]";
}

/// <summary>The step-up proof an enrollment challenge was begun under, with the account's security and session versions at that time.</summary>
public sealed record ChallengeStepUp(
    AuthenticationAssurance Assurance,
    DateTimeOffset AuthenticatedAt,
    long SecurityVersion,
    long SessionVersion
)
{
    /// <summary>The method of the recorded proof; None when the challenge recorded none.</summary>
    public StrongAuthenticationMethods Method { get; init; }

    /// <summary>The session the recorded proof was minted for; null when its actor named none.</summary>
    public Guid? SessionId { get; init; }

    /// <summary>The recorded proof is an account change proof.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool AccountChange { get; init; }

    /// <summary>The id of the factor that produced the recorded account change proof; null for a Primary proof.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? FactorId { get; init; }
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

    /// <summary>Set only for a store with SupportsRevokeOthers. The commit revokes every other session of the subject in its transaction and keeps this one.</summary>
    public Guid? KeepSessionId { get; init; }

    /// <summary>Further event codes the commit also records, one audit row each in the same transaction after EventCode's, in this order.</summary>
    public ImmutableArray<string> FollowedBy { get; init; } = [];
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
)
{
    /// <summary>The method of the redeemed proof: Primary for a password reauthentication or CompletePrimaryStepUpAsync. None when built by code that does not set it.</summary>
    public StrongAuthenticationMethods Method { get; init; }

    /// <summary>The session the redeemed proof was minted for; null when its actor named none.</summary>
    public Guid? SessionId { get; init; }

    /// <summary>The redeemed proof came from a provider reauthentication that accepted a recent provider session instead of a fresh login.</summary>
    public bool RecentProviderSession { get; init; }
}

/// <summary>
/// Endpoint metadata whose Requirement, when set, is enforced before the
/// handler runs (fresh step-up). Lets packages that cannot reference the
/// authentication routes check that an endpoint demands a step-up.
/// </summary>
public interface IAssuranceRequirementMetadata
{
    AssuranceRequirement? Requirement { get; }
}

/// <summary>
/// Request feature set by the Tasselli assurance wrapper only after the
/// request met Requirement, the folded requirement of its endpoint. Packages
/// that cannot reference the authentication routes read it to check what was
/// enforced rather than what an endpoint declares; request input never sets it.
/// </summary>
public interface IAssuranceVerifiedFeature
{
    AssuranceRequirement Requirement { get; }
}

/// <summary>
/// An endpoint's assurance floor, applied on top of the host policy: both
/// levels must be met and the shorter age wins, so it can only tighten the
/// policy. Level is Primary, MultiFactor or PhishingResistant; MaximumAge is
/// 10 seconds to 1 day.
/// </summary>
public sealed record AssuranceRequirement
{
    public AuthenticationAssurance Level { get; }
    public TimeSpan MaximumAge { get; }

    public AssuranceRequirement(
        AuthenticationAssurance level,
        TimeSpan maximumAge
    )
    {
        if (
            level
            is not (
                AuthenticationAssurance.Primary
                or AuthenticationAssurance.MultiFactor
                or AuthenticationAssurance.PhishingResistant
            )
        )
        {
            throw new ArgumentOutOfRangeException(nameof(level));
        }
        if (
            maximumAge < TimeSpan.FromSeconds(10)
            || maximumAge > TimeSpan.FromDays(1)
        )
        {
            throw new ArgumentOutOfRangeException(nameof(maximumAge));
        }
        Level = level;
        MaximumAge = maximumAge;
    }
}

public sealed record AuthenticationFactor(
    string Id,
    string Name,
    StrongAuthenticationMethods Method,
    DateTimeOffset CreatedAt
)
{
    /// <summary>When this factor last completed a sign-in or a step-up; null when never.</summary>
    public DateTimeOffset? LastUsedAt { get; init; }

    /// <summary>Device keys only: the owning native client.</summary>
    public string? ClientId { get; init; }

    /// <summary>Device keys only: the attestation verdict; null when none was presented.</summary>
    public string? Attestation { get; init; }
}

/// <summary>Non-secret factor state for directory views, read from summary columns rather than the protected account payload.</summary>
public sealed record AuthenticationFactorSummary(
    Guid UserId,
    bool HasTotp,
    int PasskeyCount,
    bool HasRecovery,
    long CredentialVersion
)
{
    public const int MaximumBatchSize = 500;

    /// <summary>A password login found the password below a RequireChangeAtLogin policy; cleared by the next set, reset or changing import.</summary>
    public bool PasswordChangeRequired { get; init; }

    /// <summary>The device keys of the account, on every client; never a factor for compliance, which is client scoped.</summary>
    public int DeviceKeyCount { get; init; }
}

public sealed record PasskeyOptions(string PublicKeyJson, string State);

public sealed record VerifiedPasskey(
    AuthenticationAccount Account,
    PasskeyCredential Credential
);

public class StrongAuthenticationException : Exception, IRetryAfterException
{
    public string Code { get; }

    /// <summary>Set with Authentication.AttemptsExceeded; UseTasselliExceptionHandler sends it as Retry-After.</summary>
    public int? RetryAfterSeconds { get; init; }

    // Set by a Tasselli check that answers an existing code with a status
    // (the tenant check's AccessDenied and an access policy Deny), so that
    // code keeps its 0.24 mapping wherever else it is thrown.
    internal Error? MappedError { get; init; }

    /// <summary>
    /// 403 for Authentication.SessionRestricted and 401 for
    /// Authentication.StepUpRequired wherever thrown, as on the session
    /// endpoints; 400 for Authentication.InvalidCredentials, 422 for
    /// Authentication.PasswordPolicy, 429 for
    /// Authentication.AttemptsExceeded, 401 for
    /// Authentication.MfaLoginRequired and 403 for
    /// Authentication.MfaSetupRequired; 401 for
    /// Authentication.ReauthenticationRequired, 400 for
    /// Authentication.InvalidProof, 409 for Authentication.Conflict, 403 for
    /// Authentication.AccountBlocked (an AccountBlockedError) and
    /// Authentication.AccountNotLinked, 409 for
    /// Authentication.LastLoginMethod, 409 for
    /// Authentication.PasswordWriteRefused; 403 for Authentication.AccessDenied
    /// from the tenant MFA check and an access policy Deny only, and 503 for
    /// Authentication.AccessPolicyUnavailable (an AccessPolicyUnavailableError);
    /// 401 for Authentication.AccountChangeProofRequired (an
    /// AccountChangeProofRequiredError) and 409 for
    /// Authentication.RecentFactorCooldown (a RecentFactorCooldownError);
    /// 403 for Authentication.MethodUnavailable,
    /// Authentication.ClientRejected and Authentication.CsrfRejected, as on
    /// the Tasselli routes; null for every other code.
    /// </summary>
    public Error? ClientError =>
        MappedError
        ?? Code switch
        {
            "Authentication.SessionRestricted" => Error.Forbidden(
                Code,
                "The session is restricted."
            ),
            "Authentication.StepUpRequired" => Error.Unauthorized(
                Code,
                "A stronger authentication is required."
            ),
            "Authentication.InvalidCredentials" => Error.Failure(
                Code,
                "The credentials are invalid."
            ),
            "Authentication.PasswordPolicy" => Error.Validation(
                Code,
                "The password does not meet the password policy."
            ),
            "Authentication.AttemptsExceeded" => new RetryAfterError(
                Code,
                "Too many attempts.",
                RetryAfterSeconds ?? 1
            ),
            "Authentication.MfaLoginRequired" => Error.Unauthorized(
                Code,
                "Sign in again with a second factor."
            ),
            "Authentication.MfaSetupRequired" => Error.Forbidden(
                Code,
                "A second factor must be set up."
            ),
            "Authentication.ReauthenticationRequired" => Error.Unauthorized(
                Code,
                "A more recent authentication is required."
            ),
            "Authentication.InvalidProof" => Error.Failure(
                Code,
                "The proof is invalid or expired."
            ),
            "Authentication.Conflict" => Error.Conflict(
                Code,
                "The request conflicts with the current state."
            ),
            "Authentication.AccountBlocked" => new AccountBlockedError(null),
            AccessPolicyUnavailableError.DefaultCode =>
                new AccessPolicyUnavailableError(),
            "Authentication.AccountNotLinked" => Error.Forbidden(
                Code,
                "The external account is not linked."
            ),
            "Authentication.LastLoginMethod" => Error.Conflict(
                Code,
                "The last sign-in method cannot be removed."
            ),
            "Authentication.PasswordWriteRefused" => Error.Conflict(
                Code,
                "The password could not be written; nothing changed."
            ),
            AccountChangeProofRequiredError.DefaultCode => Error.Unauthorized(
                Code,
                "Confirm it is you to change your account."
            ),
            RecentFactorCooldownError.DefaultCode => Error.Conflict(
                Code,
                "A recently enrolled factor cannot remove this factor yet."
            ),
            "Authentication.MethodUnavailable"
            or "Authentication.ClientRejected"
            or "Authentication.CsrfRejected" => Error.Forbidden(
                Code,
                "The request is not allowed."
            ),
            _ => null,
        };

    public StrongAuthenticationException(string code)
        : base(code) => Code = code;

    /// <summary>The same exception, with the exception that caused it as InnerException.</summary>
    public StrongAuthenticationException(string code, Exception? innerException)
        : base(code, innerException) => Code = code;

    // Authentication.MfaSetupRequired; with factorElsewhere the client error
    // says the subject's factor is a device key of another client.
    internal static StrongAuthenticationException MfaSetupRequired(
        bool factorElsewhere
    ) =>
        factorElsewhere
            ? new(MfaSetupRequiredError.DefaultCode)
            {
                MappedError = new MfaSetupRequiredError(true),
            }
            : new(MfaSetupRequiredError.DefaultCode);

    // An account change without an account change proof that meets level
    // (401), naming the step-up methods that can give one.
    internal static StrongAuthenticationException AccountChangeProofRequired(
        string level,
        IReadOnlyList<string> methods
    ) =>
        new(AccountChangeProofRequiredError.DefaultCode)
        {
            MappedError = new AccountChangeProofRequiredError(level, methods),
        };

    // A removal by a factor still within its recent factor cooldown (409).
    internal static StrongAuthenticationException RecentFactorCooldown(
        DateTimeOffset availableAt
    ) =>
        new(RecentFactorCooldownError.DefaultCode)
        {
            MappedError = new RecentFactorCooldownError(availableAt),
        };

    // A Tasselli operation refused in an impersonation session (409).
    internal static StrongAuthenticationException ImpersonationRefused(
        string action
    ) =>
        new(ImpersonationRefusedError.DefaultCode)
        {
            MappedError = new ImpersonationRefusedError(action, null),
        };
}
