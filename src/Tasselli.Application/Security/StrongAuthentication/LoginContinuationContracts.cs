using System.Text.Json;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;

namespace Tasselli.Application.Security.StrongAuthentication;

/// <summary>The account versions read before the primary was verified; every later step re-checks them.</summary>
public sealed record LoginEpoch(
    long SecurityVersion,
    long SessionVersion,
    long CredentialVersion
);

/// <summary>The access decision of a login, as primitives: the strictest decision of the steps so far and the host zone those steps share. A continuation without one was stored before access policy existed.</summary>
/// <param name="Outcome">The AccessOutcome of the strictest decision as its integer value (0 Allow, 1 RequireMultiFactor, 2 RequireFreshStepUp, 3 Deny).</param>
/// <param name="RuleId">The rule that decided, or null.</param>
/// <param name="StepUpMaximumAgeTicks">The RequireFreshStepUp age in ticks, or null for any other outcome.</param>
/// <param name="HostZoneId">The host zone every step so far was inside; null once a step was outside every host zone or the steps disagreed.</param>
/// <param name="RelaxationZoneId">The listed remembered factor zone every step so far was inside; null once a step was outside every listed zone or the steps disagreed, and for a continuation stored before the remembered factor existed, which can therefore never issue one.</param>
/// <param name="StepUpZoneId">The listed ZoneStepUp zone every step so far was inside; null once a step was outside every listed zone or the steps disagreed, and for a continuation stored before the longer step-up existed.</param>
public sealed record LoginAccessState(
    int Outcome,
    string? RuleId,
    long? StepUpMaximumAgeTicks,
    string? HostZoneId,
    string? RelaxationZoneId = null,
    string? StepUpZoneId = null
);

/// <summary>Server-side state between a verified primary authentication and the session.</summary>
public sealed record LoginContinuation(
    Guid Id,
    string TokenHash,
    AuthenticationSubject Subject,
    string ApplicationId,
    string BindingHash,
    LoginMethods PrimaryMethod,
    DateTimeOffset VerifiedAt,
    LoginEpoch Epoch,
    StrongAuthenticationMethods Methods,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt
)
{
    public long Version { get; init; }

    public int Attempts { get; init; }

    /// <summary>Challenge of the attempt in progress; "primary" for a finish that needs no second factor.</summary>
    public string? ChallengeId { get; init; }

    /// <summary>Digest of the requestId that reserved the attempt in progress; null for a passkey begin.</summary>
    public string? ReserveRequestHash { get; init; }

    public DateTimeOffset? ReservedAt { get; init; }

    public bool Persistent { get; init; } = true;

    /// <summary>Opaque client input, 4 KB or less; untrusted.</summary>
    public JsonElement? ProductContext { get; init; }

    public OidcExternalIdentity? ExternalIdentity { get; init; }

    public string? EmailLinkLogin { get; init; }

    /// <summary>Blocked is answered only after every factor succeeded. The Address of the resolution is dropped here, so no store ever holds it.</summary>
    public AccountResolution? Resolution
    {
        get;
        init =>
            field = value?.Address is null
                ? value
                : value with
                {
                    Address = null,
                };
    }

    /// <summary>Created by LoginFlowService.StartDeferredAsync; FinishAsync replaces it with one that carries the finish request's options.</summary>
    public bool Deferred { get; init; }

    public DateTimeOffset? ConsumedAt { get; init; }

    public string? ReceiptRequestHash { get; init; }

    /// <summary>Proof minted at consumption; the store protects it at rest.</summary>
    public string? ReceiptProof { get; init; }

    public DateTimeOffset? ReceiptUntil { get; init; }

    /// <summary>The strictest access decision of the steps so far. Null for a continuation stored before access policy existed, or by a store that does not keep it; the next step is then judged alone.</summary>
    public LoginAccessState? Access { get; init; }

    public override string ToString() => "[login continuation]";
}

/// <summary>
/// Durable and shared across instances; there is no in-memory production
/// fallback. Every Try method is one conditional write that returns false or
/// null for every loser. FindAsync returns every field as created, including
/// ExternalIdentity.ExternalAccount: without it the runtime provider recheck
/// before the session is skipped. Access is written once with the other
/// immutable fields; a store that drops it makes the next step judged alone.
/// </summary>
public interface ILoginContinuationStore
{
    /// <summary>Inserts the continuation; the immutable fields are written once.</summary>
    Task CreateAsync(
        LoginContinuation continuation,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// The stored continuation, or null for an unknown id. The read has no
    /// side effect and returns the current Attempts and ConsumedAt and the
    /// full ExternalIdentity.ExternalAccount: TasselliOidcRegistration.PeekAsync
    /// decides on them alone, while a redeem also makes a conditional write.
    /// </summary>
    Task<LoginContinuation?> FindAsync(
        Guid id,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// On Version, unconsumed, unexpired and Attempts below maximumAttempts:
    /// Attempts + 1, ChallengeId = challengeId, ReserveRequestHash =
    /// requestHash, ReservedAt = now, Version + 1, and returns the new state;
    /// otherwise null. The caller refuses a second reserve with the same
    /// request hash while the first is in flight (Authentication.Conflict).
    /// </summary>
    Task<LoginContinuation?> TryReserveAttemptAsync(
        Guid id,
        long version,
        string challengeId,
        string? requestHash,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    );

    /// <summary>After a failed factor: clears ReserveRequestHash while Version == version and the continuation is unconsumed, so the same requestId may be submitted again. False when the condition failed.</summary>
    Task<bool> TryReleaseRequestAsync(
        Guid id,
        long version,
        CancellationToken cancellationToken
    );

    /// <summary>On ChallengeId == challengeId, unconsumed and unexpired: ConsumedAt = now and the receipt fields. The store protects receiptProof at rest.</summary>
    Task<bool> TryConsumeAsync(
        Guid id,
        string challengeId,
        string receiptRequestHash,
        string receiptProof,
        DateTimeOffset receiptUntil,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    /// <summary>Consumes without a receipt (epoch mismatch, blocked, exhausted). Idempotent.</summary>
    Task DiscardAsync(
        Guid id,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    /// <summary>Deletes continuations expired before expiredBefore whose receipt window has also ended.</summary>
    Task<int> PurgeAsync(
        DateTimeOffset expiredBefore,
        CancellationToken cancellationToken
    );
}
