using System.Buffers;
using System.Buffers.Text;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.ActionConfirmation;

/// <summary>
/// Durable action confirmations: challenges, their limits, tickets and the
/// consume. Issuance, verification, the ticket lookup and the purge use
/// their own connection; the consume runs on the host's scoped context and
/// joins its transaction, so the store itself is scoped.
/// </summary>
public interface IActionConfirmationStore
{
    /// <summary>
    /// Issues a challenge in its own committed transaction, or answers a
    /// limit: a lock of the subject and action younger than Cooldown, or
    /// ChallengesPerWindow challenges created within ChallengeWindow.
    /// </summary>
    Task<ActionIssueOutcome> IssueAsync(
        ActionChallengeRequest request,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// The open, unexpired challenge of this subject and session with
    /// attempts left; null for an unknown, foreign, expired, verified or
    /// locked one. Carries the remaining cooldown of the subject and action.
    /// </summary>
    Task<ActionChallenge?> FindChallengeAsync(
        string challengeId,
        AuthenticationSubject subject,
        Guid sessionId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Spends one attempt with a conditional update; the last one locks the
    /// challenge, starts the cooldown and writes
    /// Authentication.ActionConfirmationLocked.
    /// </summary>
    Task<ActionMismatchOutcome> RecordMismatchAsync(
        ActionChallenge challenge,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Marks the challenge verified with one conditional update (open,
    /// unexpired, attempts left) and writes Authentication.ActionConfirmed;
    /// null when the challenge changed meanwhile.
    /// </summary>
    Task<ActionTicket?> VerifyAsync(
        ActionChallenge challenge,
        ActionVerification verification,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Reads a ticket by its selector without writing anything.</summary>
    Task<ActionTicketLookup> FindTicketAsync(
        string ticket,
        AuthenticationSubject subject,
        Guid sessionId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Writes Authentication.ActionTicketRejected for a Foreign lookup in its
    /// own transaction, so a rollback of the request keeps it.
    /// </summary>
    Task RecordRejectedTicketAsync(
        ActionTicketLookup lookup,
        AuthenticationSubject subject,
        Guid sessionId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Spends the ticket with one conditional update on the host's context,
    /// in its current transaction or in one of its own, and writes
    /// Authentication.ActionTicketConsumed there. Throws
    /// ActionAlreadyCompletedException when this request already consumed
    /// it and ActionConfirmationException for anything else.
    /// </summary>
    Task<ActionConsumption> ConsumeAsync(
        ActionConsumeRequest request,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Deletes in batches every row Retention after the latest of its ticket
    /// or challenge expiry, its lock plus Cooldown and its creation plus
    /// ChallengeWindow. Returns the count.
    /// </summary>
    Task<int> PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );
}

/// <summary>The lifetimes and limits the store applies; the host binds them from its action confirmation options.</summary>
public sealed class ActionConfirmationStoreOptions
{
    /// <summary>How long a challenge can be verified; 5 minutes by default, 1 to 15 minutes.</summary>
    public TimeSpan ChallengeLifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>How long a ticket can be consumed; 2 minutes by default, 30 seconds to 10 minutes.</summary>
    public TimeSpan TicketLifetime { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>Phrase mismatches per challenge; the last one locks it. 5 by default, 1 to 10.</summary>
    public int MaximumAttempts { get; set; } = 5;

    /// <summary>Challenges per subject and action within ChallengeWindow; 20 by default, 1 to 200.</summary>
    public int ChallengesPerWindow { get; set; } = 20;

    /// <summary>The window of ChallengesPerWindow; 15 minutes by default, 1 minute to 1 day.</summary>
    public TimeSpan ChallengeWindow { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>How long a lock refuses new challenges and verifications of the subject and action; 15 minutes by default, 1 minute to 1 day.</summary>
    public TimeSpan Cooldown { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>How long a row is kept after the last limit that reads it; 1 day by default, 1 hour to 30 days.</summary>
    public TimeSpan Retention { get; set; } = TimeSpan.FromDays(1);

    /// <summary>True when every value is within its bounds.</summary>
    public bool IsValid() =>
        ChallengeLifetime >= TimeSpan.FromMinutes(1)
        && ChallengeLifetime <= TimeSpan.FromMinutes(15)
        && TicketLifetime >= TimeSpan.FromSeconds(30)
        && TicketLifetime <= TimeSpan.FromMinutes(10)
        && MaximumAttempts is >= 1 and <= 10
        && ChallengesPerWindow is >= 1 and <= 200
        && ChallengeWindow >= TimeSpan.FromMinutes(1)
        && ChallengeWindow <= TimeSpan.FromDays(1)
        && Cooldown >= TimeSpan.FromMinutes(1)
        && Cooldown <= TimeSpan.FromDays(1)
        && Retention >= TimeSpan.FromHours(1)
        && Retention <= TimeSpan.FromDays(30);
}

/// <summary>
/// A challenge to issue: who asks, in which session and selected context,
/// for which action, with both digests. The phrase is digested with the
/// challenge id and never stored.
/// </summary>
public sealed record ActionChallengeRequest(
    AuthenticationSubject Subject,
    Guid SessionId,
    string? ContextId,
    string Action,
    string RequestDigest,
    string StateDigest
)
{
    /// <summary>The admitted tenant, at most 128 characters.</summary>
    public string? TenantId { get; init; }

    /// <summary>The phrase the person must type, 1 to 200 characters of plain text; null when none.</summary>
    public string? Phrase { get; init; }

    /// <summary>Compares the phrase without case folding.</summary>
    public bool PhraseCaseSensitive { get; init; }

    /// <summary>The effective assurance requirement; null when no fresh authentication is required.</summary>
    public AssuranceRequirement? Assurance { get; init; }

    /// <summary>An elevation window may meet the requirement.</summary>
    public bool AllowElevation { get; init; }

    /// <summary>The account security version of the session.</summary>
    public long SecurityVersion { get; init; }

    public override string ToString() => "[action challenge request]";
}

/// <summary>What issuance answered.</summary>
public enum ActionIssueStatus
{
    /// <summary>The challenge was stored.</summary>
    Issued = 0,

    /// <summary>A lock of the subject and action is younger than Cooldown.</summary>
    Cooldown = 1,

    /// <summary>ChallengesPerWindow challenges were created within ChallengeWindow.</summary>
    WindowExceeded = 2,
}

/// <summary>An issued challenge, or the limit that refused it with the time to wait.</summary>
public sealed record ActionIssueOutcome(ActionIssueStatus Status)
{
    /// <summary>The challenge id (the 22-character selector); null when refused.</summary>
    public string? ChallengeId { get; init; }

    /// <summary>When the challenge expires; null when refused.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>Phrase attempts left on the new challenge.</summary>
    public int AttemptsLeft { get; init; }

    /// <summary>How long to wait before asking again; null when issued.</summary>
    public TimeSpan? RetryAfter { get; init; }

    public override string ToString() => "[action issue outcome]";
}

/// <summary>An open challenge loaded for verification.</summary>
public sealed record ActionChallenge
{
    /// <summary>The row id; its base64url text is ChallengeId.</summary>
    public Guid Id { get; }

    /// <summary>The 22-character challenge id.</summary>
    public string ChallengeId => ActionTickets.Selector(Id);

    /// <summary>The session the challenge belongs to.</summary>
    public Guid SessionId { get; }

    /// <summary>The selected context of the session; null for none.</summary>
    public string? ContextId { get; init; }

    /// <summary>The tenant the action's Resolve admitted when the challenge was issued; null for none.</summary>
    public string? TenantId { get; init; }

    /// <summary>The action name.</summary>
    public required string Action { get; init; }

    /// <summary>The request digest recorded at issuance.</summary>
    public required string RequestDigest { get; init; }

    /// <summary>The state digest recorded at issuance.</summary>
    public required string StateDigest { get; init; }

    /// <summary>The person must type a phrase.</summary>
    public bool PhraseRequired => PhraseDigest.Length > 0;

    /// <summary>The assurance requirement recorded at issuance; null for none.</summary>
    public AssuranceRequirement? Assurance { get; init; }

    /// <summary>An elevation window may meet the requirement.</summary>
    public bool AllowElevation { get; init; }

    /// <summary>Phrase attempts left.</summary>
    public int AttemptsLeft { get; init; }

    /// <summary>When the challenge expires.</summary>
    public DateTimeOffset ExpiresAt { get; init; }

    /// <summary>The remaining cooldown of the subject and action; null when none.</summary>
    public TimeSpan? CooldownRemaining { get; init; }

    internal string AccountKey { get; }
    internal string AuthorityHash { get; }
    internal string PhraseDigest { get; }
    internal bool PhraseCaseSensitive { get; init; }
    internal int Attempts { get; init; }

    internal ActionChallenge(
        Guid id,
        string accountKey,
        string authorityHash,
        Guid sessionId,
        string phraseDigest
    )
    {
        Id = id;
        AccountKey = accountKey;
        AuthorityHash = authorityHash;
        SessionId = sessionId;
        PhraseDigest = phraseDigest;
    }

    /// <summary>
    /// Compares a typed phrase with the stored digest in constant time,
    /// after removing the invisible characters, one space for every run of
    /// white space, NFC, trimming and, unless case sensitive, invariant case
    /// folding.
    /// Without a required phrase only a null or empty one matches.
    /// </summary>
    public bool PhraseMatches(string? phrase)
    {
        if (!PhraseRequired)
        {
            return string.IsNullOrEmpty(phrase);
        }
        return phrase is not null
            && CanonicalJson.IsValidUtf16(phrase)
            && CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(PhraseDigest),
                Encoding.ASCII.GetBytes(
                    ActionDigests.PhraseDigest(
                        ChallengeId,
                        phrase,
                        PhraseCaseSensitive
                    )
                )
            );
    }

    public override string ToString() => "[action challenge]";
}

/// <summary>What a phrase mismatch did.</summary>
public enum ActionMismatchStatus
{
    /// <summary>An attempt was spent and some are left.</summary>
    Mismatch = 0,

    /// <summary>The last attempt locked the challenge and started the cooldown.</summary>
    Locked = 1,

    /// <summary>The challenge is no longer open: expired, verified or locked meanwhile.</summary>
    Expired = 2,
}

/// <summary>The answer to a phrase mismatch.</summary>
public sealed record ActionMismatchOutcome(ActionMismatchStatus Status)
{
    /// <summary>Attempts left after this one.</summary>
    public int AttemptsLeft { get; init; }

    /// <summary>The cooldown to wait after a lock; null otherwise.</summary>
    public TimeSpan? RetryAfter { get; init; }
}

/// <summary>How the person met the assurance requirement at verification.</summary>
public sealed record ActionVerification(
    DateTimeOffset AuthenticatedAt,
    AuthenticationAssurance Level,
    long SecurityVersion
)
{
    /// <summary>The step-up method used (for example "passkey", "totp", "deviceKey", "primary"), at most 32 characters of [A-Za-z0-9.-]; null when the session's own authentication met it.</summary>
    public string? Method { get; init; }
}

/// <summary>A ticket: the challenge id, a dot and a secret. Sensitive; its text is never logged.</summary>
public sealed record ActionTicket(string Value, DateTimeOffset ExpiresAt)
{
    public override string ToString() => "[action ticket]";
}

/// <summary>What a ticket lookup found.</summary>
public enum ActionTicketStatus
{
    /// <summary>Malformed, or no row with that selector.</summary>
    Unknown = 0,

    /// <summary>A known selector with a wrong secret.</summary>
    WrongSecret = 1,

    /// <summary>A matching secret of another session or subject.</summary>
    Foreign = 2,

    /// <summary>Verified, but its ticket expired.</summary>
    Unusable = 3,

    /// <summary>Verified, unexpired and not consumed.</summary>
    Usable = 4,

    /// <summary>Already consumed; ConsumedAt and RequestDigest say when and for which request.</summary>
    Consumed = 5,
}

/// <summary>A ticket read by its selector, before Resolve runs.</summary>
public sealed record ActionTicketLookup(ActionTicketStatus Status)
{
    /// <summary>The challenge id; null when Unknown.</summary>
    public string? ConfirmationId { get; init; }

    /// <summary>The action of the row; null unless the secret matched.</summary>
    public string? Action { get; init; }

    /// <summary>The request digest of the row; null unless the secret matched.</summary>
    public string? RequestDigest { get; init; }

    /// <summary>The state digest of the row; null unless the secret matched.</summary>
    public string? StateDigest { get; init; }

    /// <summary>The authentication instant recorded at verification.</summary>
    public DateTimeOffset? AuthenticatedAt { get; init; }

    /// <summary>The assurance requirement recorded at issuance; null for none.</summary>
    public AssuranceRequirement? Assurance { get; init; }

    /// <summary>When the ticket expires.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>When the ticket was consumed.</summary>
    public DateTimeOffset? ConsumedAt { get; init; }

    internal Guid Id { get; init; }
    internal string? OwnerKey { get; init; }
    internal string? OwnerAuthority { get; init; }

    public override string ToString() => "[action ticket lookup]";
}

/// <summary>
/// The consume of one ticket: the presented ticket, the session it arrived
/// in, the action, its targets and operation key for the audit detail, and
/// both digests recomputed for this request.
/// </summary>
public sealed record ActionConsumeRequest(
    string Ticket,
    AuthenticationSubject Subject,
    Guid SessionId,
    string? ContextId,
    string Action,
    ImmutableArray<ActionTarget> Targets,
    string RequestDigest,
    string StateDigest
)
{
    /// <summary>The operation key, when the request carried one.</summary>
    public string? OperationKey { get; init; }

    public override string ToString() => "[action consume request]";
}

/// <summary>A consumed ticket.</summary>
public sealed record ActionConsumption(
    string ConfirmationId,
    DateTimeOffset ConsumedAt
);

/// <summary>Why a ticket could not be consumed.</summary>
public enum ActionConfirmationReason
{
    /// <summary>Unknown, foreign, expired, never verified or consumed for another request.</summary>
    Expired = 0,

    /// <summary>The request or the state no longer matches the confirmation.</summary>
    Changed = 1,

    /// <summary>The authentication is older than the requirement allows.</summary>
    Stale = 2,
}

/// <summary>The ticket was not consumed; the filter answers a fresh challenge with Reason.</summary>
public sealed class ActionConfirmationException(ActionConfirmationReason reason)
    : Exception("The action confirmation is no longer valid.")
{
    /// <summary>Why the ticket was not consumed.</summary>
    public ActionConfirmationReason Reason { get; } = reason;
}

/// <summary>This request already consumed the ticket; the filter answers 409 Authentication.ActionAlreadyCompleted.</summary>
public sealed class ActionAlreadyCompletedException(
    string confirmationId,
    DateTimeOffset consumedAt
) : Exception("The action was already completed.")
{
    /// <summary>The challenge id of the consumed ticket.</summary>
    public string ConfirmationId { get; } = confirmationId;

    /// <summary>When the ticket was consumed.</summary>
    public DateTimeOffset ConsumedAt { get; } = consumedAt;
}

// The ticket format of OneTimeIntentService: the row Guid as base64url (22
// characters, also the challenge id), a dot and a 43-character secret. Only
// the secret is stored, under its own purpose prefix.
internal static class ActionTickets
{
    internal static string Selector(Guid id) =>
        Base64Url.EncodeToString(id.ToByteArray());

    internal static bool TryParseSelector(string? value, out Guid id)
    {
        id = Guid.Empty;
        Span<byte> bytes = stackalloc byte[16];
        if (
            value is not { Length: 22 }
            || !value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
            || Base64Url.DecodeFromChars(value, bytes, out _, out int written)
                != OperationStatus.Done
            || written != 16
            || Base64Url.EncodeToString(bytes) != value
        )
        {
            return false;
        }
        id = new Guid(bytes);
        return id != Guid.Empty;
    }

    internal static bool TryParse(
        string? ticket,
        out Guid id,
        out string secret
    ) => OneTimeIntentService.TryParse(ticket, out id, out secret);

    internal static string SecretDigest(string secret) =>
        AuthenticationRules.Hash("action-ticket:" + secret);

    internal static bool SecretMatches(string stored, string secret) =>
        stored.Length == 64
        && CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(stored),
            Encoding.ASCII.GetBytes(SecretDigest(secret))
        );

    internal static string TargetDigests(
        ImmutableArray<ActionTarget> targets
    ) =>
        string.Join(
            ',',
            ActionDigests
                .Sorted(targets)
                .Select(target =>
                    AuthenticationRules.Hash("action-target:" + target.Id)
                )
        );

    internal static string OperationDigest(string operationKey) =>
        AuthenticationRules.Hash("action-operation:" + operationKey);

    internal static bool IsDigest(string? value) =>
        value is { Length: 64 }
        && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
