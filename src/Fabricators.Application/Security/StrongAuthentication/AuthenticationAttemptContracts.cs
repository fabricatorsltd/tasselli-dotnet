namespace Fabricators.Application.Security.StrongAuthentication;

/// <summary>The login or staff path an AuthenticationAttempt came from.</summary>
public enum AuthenticationAttemptMethod
{
    /// <summary>A password login.</summary>
    Password = 1,

    /// <summary>A second factor after a primary login.</summary>
    SecondFactor = 2,

    /// <summary>A request for an email login link.</summary>
    EmailLinkRequest = 3,

    /// <summary>A redeemed email login link.</summary>
    EmailLinkComplete = 4,

    /// <summary>A self-service password reset request.</summary>
    ResetRequest = 5,

    /// <summary>A password reset issued by staff.</summary>
    StaffReset = 6,

    /// <summary>A staff impersonation start.</summary>
    Impersonation = 7,

    /// <summary>An external provider (OIDC) login.</summary>
    ExternalProvider = 8,

    /// <summary>A discoverable passkey login.</summary>
    Passkey = 9,

    /// <summary>A presented API credential.</summary>
    ApiCredential = 10,

    /// <summary>A session start from a login proof.</summary>
    SessionStart = 11,

    /// <summary>A redeemed password reset link.</summary>
    ResetComplete = 12,
}

/// <summary>How far an attempt got before it was answered.</summary>
public enum AuthenticationAttemptOutcome
{
    /// <summary>The proof was wrong or the attempt was refused.</summary>
    Rejected = 1,

    /// <summary>The proof was correct.</summary>
    ProofVerified = 2,

    /// <summary>A link or reset was requested; no proof was presented.</summary>
    Requested = 3,
}

/// <summary>
/// Before or instead of a session. Not a committed write; carries no password,
/// code, token or secret. ToString is redacted.
/// </summary>
public sealed record AuthenticationAttempt(
    AuthenticationAttemptMethod Method,
    AuthenticationAttemptOutcome Outcome,
    DateTimeOffset OccurredAt
)
{
    /// <summary>The subject the attempt resolved to, when it resolved to one.</summary>
    public AuthenticationSubject? Subject { get; init; }

    /// <summary>True when the subject, login or credential is a decoy.</summary>
    public bool Decoy { get; init; }

    /// <summary>The matched decoy registry entry.</summary>
    public Guid? DecoyEntryId { get; init; }

    /// <summary>The client network partition; personal data for IPv4.</summary>
    public string? NetworkPartition { get; init; }

    /// <summary>Staff paths: the actor key the service received.</summary>
    public string? ActorKey { get; init; }

    /// <summary>Credentials: true when the presented secret matched.</summary>
    public bool SecretMatched { get; init; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[authentication attempt]";
}

/// <summary>
/// Called on the request path; must not perform I/O (hand work to a queue).
/// Register it as a singleton. Exceptions are counted on
/// fabricators.authentication.attempt_observer_failures and swallowed.
/// Phase 1 calls it on decoy matches only.
/// </summary>
public interface IAuthenticationAttemptObserver
{
    /// <summary>Receives one attempt; returns without awaiting anything.</summary>
    void OnAttempt(AuthenticationAttempt attempt);
}
