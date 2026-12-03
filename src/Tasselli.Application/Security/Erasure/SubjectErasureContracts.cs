using System.Collections.Immutable;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.Erasure;

/// <summary>Error codes of the subject erasure.</summary>
public static class SubjectErasureErrors
{
    /// <summary>The request is invalid, or its ErasureId belongs to another event.</summary>
    public const string InvalidRequest = "Erasure.InvalidRequest";

    /// <summary>A participant failed; the run is Incomplete and can be retried with the same ErasureId.</summary>
    public const string ParticipantFailed = "Erasure.ParticipantFailed";

    /// <summary>The registered gate did not confirm a committed claim for this exact subject and ErasureId.</summary>
    public const string NotConfirmed = "Erasure.NotConfirmed";

    /// <summary>A legacy erasure named a canonical user id; current subjects are erased through ISubjectEraser.</summary>
    public const string NotLegacy = "Erasure.NotLegacy";

    /// <summary>A registered store keeps its rows where the identity stage cannot reach them (another context, or not an EF store); the run stays Incomplete until the identity erasure context maps that table.</summary>
    public const string StoreUnreachable = "Erasure.StoreUnreachable";

    /// <summary>A participant returned no entry for one of its declared stores; that store is Failed and the run Incomplete.</summary>
    public const string StoreNotReported = "Erasure.StoreNotReported";

    /// <summary>A product participant was not run because an earlier participant failed and SubjectErasureOptions.StopProductsAfterFailure is on; its stores are Skipped with this code and the run Incomplete.</summary>
    public const string ParticipantNotRun = "Erasure.ParticipantNotRun";
}

/// <summary>
/// Erases or redacts what Tasselli stores about one data subject. A library
/// call with no route: the product authorizes the caller, takes the subject
/// from its own records and makes the subject unknown to its resolver and
/// principal source before it calls.
/// </summary>
public interface ISubjectEraser
{
    /// <summary>Runs every registered participant and the identity stage; never throws for a participant failure.</summary>
    Task<SubjectErasureReport> EraseAsync(
        SubjectErasureRequest request,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// What to erase. Every field comes from the product's own records of the
/// subject, never from the request body of the person asking. ToString is
/// redacted.
/// </summary>
public sealed record SubjectErasureRequest(
    AuthenticationSubject Subject,
    string ActorKey
)
{
    /// <summary>Reuse the id of an incomplete run to finish it; a new id is a new erasure.</summary>
    public Guid ErasureId { get; init; } = Guid.NewGuid();

    /// <summary>Login texts the subject used (username, email); finds login-keyed attempt limits. At most 16, 256 characters each. A login the account resolver maps to another account is skipped and counted in SubjectErasureReport.LoginsSkipped.</summary>
    public ImmutableArray<string> Logins { get; init; } = [];

    /// <summary>Exact recipient spellings the product mailed the subject at. At most 16, 320 characters each.</summary>
    public ImmutableArray<string> MailAddresses { get; init; } = [];

    /// <summary>Deduplication marker keys the product used for the subject's mail. At most 64.</summary>
    public ImmutableArray<string> MailMarkerKeys { get; init; } = [];

    /// <summary>Actor keys the subject used as staff, when they differ from its subject key. At most 16.</summary>
    public ImmutableArray<string> ActorKeys { get; init; } = [];

    /// <summary>User id in the legacy RefreshSessions and UserSessionCounters tables, when the host maps them. Must equal Subject.UserId, else the request is refused.</summary>
    public Guid? LegacyTokenUserId { get; init; }

    /// <summary>Display names or other free texts of the subject to replace in existing mail previews and in the texts of notifications the subject wrote or is named in. At most 8, up to 200 characters each; a text of 1 or 2 characters is not replaced and is counted in SubjectErasureReport.PreviewTextsSkipped.</summary>
    public ImmutableArray<string> PreviewTexts { get; init; } = [];

    /// <summary>Redacted.</summary>
    public override string ToString() => "[subject erasure request]";
}

/// <summary>Order of execution; Identity is reserved for Tasselli and runs last.</summary>
public enum SubjectErasureStage
{
    /// <summary>Mail rows; runs first and again after the identity stage.</summary>
    Mail = 100,

    /// <summary>Notification rows in every database the tenant database router lists; runs again after the identity stage.</summary>
    Notifications = 150,

    /// <summary>Detection signals.</summary>
    Detection = 200,

    /// <summary>Legacy token sessions.</summary>
    Legacy = 300,

    /// <summary>Product stores.</summary>
    Product = 400,

    /// <summary>Tasselli's identity tables and the erasure event; reserved.</summary>
    Identity = 900,
}

/// <summary>What a participant receives. ToString is redacted.</summary>
public sealed record SubjectErasureContext(
    SubjectErasureRequest Request,
    DateTimeOffset Now
)
{
    /// <summary>The store reports of this run before this call, in report order: Tasselli stores and participants alike. In the second pass after the identity stage it holds the first pass and the identity stage too.</summary>
    public ImmutableArray<SubjectErasureStoreReport> EarlierStores { get; init; } =
    [];

    /// <summary>Redacted.</summary>
    public override string ToString() => "[subject erasure context]";
}

/// <summary>One product store's part of an erasure.</summary>
public interface ISubjectErasureParticipant
{
    /// <summary>Stable name for the report, for example "product.users".</summary>
    string Name { get; }

    /// <summary>Order of execution; Identity is refused at startup.</summary>
    SubjectErasureStage Stage { get; }

    /// <summary>
    /// The stores this participant reports, in report order. Return one entry
    /// per declared store on every run, zeros included, so a run with nothing
    /// to erase has the same shape as any other. A declared store left out is
    /// reported Failed with Erasure.StoreNotReported.
    /// </summary>
    ImmutableArray<string> Stores { get; }

    /// <summary>
    /// Idempotent per ErasureId: a second call changes nothing more. Never
    /// throws for "nothing found"; throws on failure, and the run records it
    /// as Failed and goes on. Reports every declared store and only those.
    /// </summary>
    Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureContext context,
        CancellationToken cancellationToken
    );
}

/// <summary>How an erasure run ended.</summary>
public enum SubjectErasureStatus
{
    /// <summary>Every store finished, no rerun is owed and the account row is gone.</summary>
    Completed = 1,

    /// <summary>A store failed, was partial or was not run, rows were in flight or unreadable, a rerun is owed (RerunAfter) or the account row exists again; run again with the same ErasureId.</summary>
    Incomplete = 2,

    /// <summary>Nothing was touched: an invalid request or a gate that did not confirm.</summary>
    Refused = 3,
}

/// <summary>How one store's part ended.</summary>
public enum SubjectErasureOutcome
{
    /// <summary>The store's part finished.</summary>
    Done = 1,

    /// <summary>The store's part threw.</summary>
    Failed = 2,

    /// <summary>The host does not map the store; with ErrorCode Erasure.ParticipantNotRun, the participant was not run and the run is Incomplete.</summary>
    Skipped = 3,

    /// <summary>Some rows were left for a retry.</summary>
    Partial = 4,
}

/// <summary>Counts only: no keys, ids, addresses or texts. ToString is redacted.</summary>
public sealed record SubjectErasureReport(
    Guid ErasureId,
    SubjectErasureStatus Status,
    DateTimeOffset StartedAt,
    DateTimeOffset FinishedAt,
    ImmutableArray<SubjectErasureStoreReport> Stores
)
{
    /// <summary>False on a retry whose event already exists, and on a refusal.</summary>
    public bool EventWritten { get; init; }

    /// <summary>True when the account row exists again after the identity stage; the run is then Incomplete.</summary>
    public bool AccountRecreated { get; init; }

    /// <summary>Run the erasure again with the same ErasureId after this delay: the longest RerunAfter of any store. A rerun after the delay returns null.</summary>
    public TimeSpan? RerunAfter { get; init; }

    /// <summary>Distinct PreviewTexts of 1 or 2 characters that were not replaced anywhere: too short to replace safely. Mask them yourself or accept them.</summary>
    public int PreviewTextsSkipped { get; init; }

    /// <summary>Distinct Logins whose attempt limits were kept because the account resolver maps them to another account now, or failed to answer (the run is then Incomplete).</summary>
    public int LoginsSkipped { get; init; }

    /// <summary>Refused runs only: Erasure.InvalidRequest, Erasure.NotConfirmed or Erasure.NotLegacy.</summary>
    public string? ErrorCode { get; init; }

    /// <summary>Legacy erasure only: false when neither access chain rows nor a partition resolver could confirm the tenant.</summary>
    public bool? TenantVerified { get; init; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[subject erasure report]";
}

/// <summary>One store's counts. ToString is redacted.</summary>
public sealed record SubjectErasureStoreReport(
    string Participant,
    string Store,
    SubjectErasureOutcome Outcome
)
{
    /// <summary>Rows deleted.</summary>
    public int Deleted { get; init; }

    /// <summary>Rows kept with the subject's data removed.</summary>
    public int Redacted { get; init; }

    /// <summary>Rows found and kept by rule, such as the subject's audit events.</summary>
    public int Kept { get; init; }

    /// <summary>Rows in flight; retry.</summary>
    public int Pending { get; init; }

    /// <summary>Rows that failed to decrypt and were left.</summary>
    public int Unreadable { get; init; }

    /// <summary>Rows of Deleted and Redacted that the subject's account key found, whatever their spelling.</summary>
    public int MatchedBySubjectKey { get; init; }

    /// <summary>Rows of Deleted and Redacted that a request text found and that carry no account key.</summary>
    public int MatchedByText { get; init; }

    /// <summary>Rows a request text matched that carry another subject's account key; left untouched and not the subject's to erase.</summary>
    public int Protected { get; init; }

    /// <summary>Run the erasure again with the same ErasureId after this delay.</summary>
    public TimeSpan? RerunAfter { get; init; }

    /// <summary>The failure code of a Failed store, or Erasure.ParticipantNotRun on a Skipped store whose participant was not run.</summary>
    public string? ErrorCode { get; init; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[subject erasure store report]";
}

/// <summary>Technical bounds of the erasure.</summary>
public sealed class SubjectErasureOptions
{
    /// <summary>How long the erasure waits for the gate; 10 seconds by default, 1 second to 5 minutes.</summary>
    public TimeSpan GateTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Off by default: every stage runs even after a failure. When on, the
    /// first participant with a Failed store stops the Product participants
    /// not yet run; their stores are Skipped with Erasure.ParticipantNotRun
    /// and a rerun with the same ErasureId runs them. Tasselli stores, the
    /// identity stage and the second notification and mail pass always run.
    /// </summary>
    public bool StopProductsAfterFailure { get; set; }

    /// <summary>True when the bounds are valid.</summary>
    public bool IsValid() =>
        GateTimeout >= TimeSpan.FromSeconds(1)
        && GateTimeout <= TimeSpan.FromMinutes(5);

    /// <summary>Redacted.</summary>
    public override string ToString() => "[subject erasure options]";
}

/// <summary>
/// Product port for products that queue erasure. Reads the product's
/// committed erasure claim in its own short read; never creates, advances
/// or cancels it.
/// </summary>
public interface ISubjectErasureGate
{
    /// <summary>The committed claim for this erasure id, or null when none is committed.</summary>
    Task<SubjectErasureClaim?> FindClaimAsync(
        AuthenticationSubject subject,
        Guid erasureId,
        CancellationToken cancellationToken
    );
}

/// <summary>A committed claim; the erasure confirms only an exact match. ToString is redacted.</summary>
public sealed record SubjectErasureClaim(
    string Authority,
    Guid UserId,
    Guid ErasureId,
    SubjectErasureClaimState State
)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[subject erasure claim]";
}

/// <summary>Only post-claim states: a pending, cancellable request cannot be expressed as a claim.</summary>
public enum SubjectErasureClaimState
{
    /// <summary>Claimed; recovery is closed.</summary>
    Erasing = 1,

    /// <summary>Erased; reruns with the same id are allowed.</summary>
    Erased = 2,
}

/// <summary>
/// Erases the rows a subject left under its pre-0.29 user id text after the
/// product re-enrolled it under a Guid. Product migration code only; no route.
/// </summary>
public interface ILegacySubjectEraser
{
    /// <summary>Checks every binding before any write; any failed check refuses with nothing written.</summary>
    Task<SubjectErasureReport> EraseLegacyAsync(
        LegacySubjectErasureRequest request,
        CancellationToken cancellationToken
    );
}

/// <summary>A legacy erasure. ToString is redacted.</summary>
public sealed record LegacySubjectErasureRequest(
    string Authority,
    string LegacyUserId,
    Guid ReplacementUserId,
    string? TenantPartition,
    string ActorKey
)
{
    /// <summary>Reuse the id of an incomplete run to finish it.</summary>
    public Guid ErasureId { get; init; } = Guid.NewGuid();

    /// <summary>Login texts the subject used; at most 16.</summary>
    public ImmutableArray<string> Logins { get; init; } = [];

    /// <summary>Exact recipient spellings; at most 16, 320 characters each.</summary>
    public ImmutableArray<string> MailAddresses { get; init; } = [];

    /// <summary>Deduplication marker keys of the subject's mail; at most 64.</summary>
    public ImmutableArray<string> MailMarkerKeys { get; init; } = [];

    /// <summary>Actor keys the subject used as staff; at most 16.</summary>
    public ImmutableArray<string> ActorKeys { get; init; } = [];

    /// <summary>Display names to replace in existing mail previews; at most 8, up to 200 characters each; a text of 1 or 2 characters is not replaced and is counted in SubjectErasureReport.PreviewTextsSkipped.</summary>
    public ImmutableArray<string> PreviewTexts { get; init; } = [];

    /// <summary>Redacted.</summary>
    public override string ToString() => "[legacy subject erasure request]";
}

/// <summary>
/// Required product port of the legacy erasure: confirms the exact tuple from
/// the product's committed re-enrolment record.
/// </summary>
public interface ILegacySubjectErasureAuthorizer
{
    /// <summary>True only for the exact Authority, LegacyUserId, ReplacementUserId, TenantPartition and ErasureId.</summary>
    Task<bool> ConfirmAsync(
        LegacySubjectErasureRequest request,
        CancellationToken cancellationToken
    );
}
