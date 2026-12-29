using System.Collections.Immutable;

namespace Tasselli.Application.Recovery;

/// <summary>
/// One part of a recovery after a restore: what has to happen to the rows of
/// one store once its database went back in time. Each Tasselli store
/// registers its own. A product registers one in BeforeErasure or Product.
/// </summary>
public interface IRecoveryStep
{
    /// <summary>A unique name that never changes, such as "product.reminders". The recovery records it when the step is done; names that start with "tasselli." are reserved.</summary>
    string Name { get; }

    /// <summary>When the step runs.</summary>
    RecoveryStage Stage { get; }

    /// <summary>False when this process cannot use the store, such as a table its context does not map. Asked at every start of the host too, so it reads the model and opens no connection.</summary>
    ValueTask<bool> AppliesAsync(CancellationToken cancellationToken) =>
        new(true);

    /// <summary>
    /// Runs the step. Without Request.Apply it counts, writes nothing and
    /// answers WouldChange. It must be correct when it runs again after a
    /// failure at any point. An exception fails the run.
    /// </summary>
    Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    );

    /// <summary>The newest creation instant in the rows of this step, or null when it has none or cannot say.</summary>
    Task<DateTimeOffset?> NewestRowAsync(CancellationToken cancellationToken) =>
        Task.FromResult<DateTimeOffset?>(null);
}

/// <summary>The order of the steps of a recovery.</summary>
public enum RecoveryStage
{
    /// <summary>Checks that protected values can still be read. Writes nothing; a copy skips it.</summary>
    Keys = 0,

    /// <summary>Ends sessions, links and credentials that came back.</summary>
    Access = 1,

    /// <summary>Holds or ends mail, notifications, webhooks and other work that leaves the host.</summary>
    Outgoing = 2,

    /// <summary>For the product: makes the erased people unknown again. A copy skips it.</summary>
    BeforeErasure = 3,

    /// <summary>Repeats the erasures of the history. A copy skips it.</summary>
    Erasure = 4,

    /// <summary>For the other steps of the product.</summary>
    Product = 5,

    /// <summary>Records the recovery in the audit trail.</summary>
    Audit = 6,
}

/// <summary>What a step receives from the run it belongs to.</summary>
public abstract class RecoveryContext
{
    /// <summary>The id of the run. A run that is resumed keeps it.</summary>
    public abstract Guid RunId { get; }

    /// <summary>The request of the run, with StoppedAt always set.</summary>
    public abstract RecoveryRequest Request { get; }

    /// <summary>StoppedAt plus the clock skew: work that was due later cannot have left the old system.</summary>
    public abstract DateTimeOffset HoldUntil { get; }

    /// <summary>True when the host said that it has no history.</summary>
    public abstract bool WithoutHistory { get; }

    /// <summary>The events since the restore point less the clock skew, read again at each call. An event can come twice. Empty without a history and in a copy.</summary>
    public abstract IAsyncEnumerable<RecoveryEvent> HistoryAsync(
        CancellationToken cancellationToken
    );

    /// <summary>Renews the lease of the run, or throws when another run has it. Call it before each page and each call to other code, and let the exception pass. It does nothing without Request.Apply.</summary>
    public abstract Task ContinueAsync(CancellationToken cancellationToken);
}

/// <summary>Whether the restored database goes on as the original or is a copy of it.</summary>
public enum RecoveryPurpose
{
    /// <summary>The same environment goes on from the restored database.</summary>
    Production = 0,

    /// <summary>Another environment uses the data: nothing may leave it.</summary>
    Copy = 1,
}

/// <summary>What to recover from. ToString is redacted.</summary>
/// <param name="RestorePoint">The instant the data went back to.</param>
/// <param name="ActorKey">Who runs the recovery, for the audit trail.</param>
public sealed record RecoveryRequest(
    DateTimeOffset RestorePoint,
    string ActorKey
)
{
    /// <summary>The instant the old system stopped sending. The start of the run when it is null, which can only hold too much.</summary>
    public DateTimeOffset? StoppedAt { get; init; }

    /// <summary>Off by default: the run counts what it would change and writes nothing.</summary>
    public bool Apply { get; init; }

    /// <summary>Production by default.</summary>
    public RecoveryPurpose Purpose { get; init; } = RecoveryPurpose.Production;

    /// <summary>The environment the data comes from. Needed when the database does not say it.</summary>
    public string? SourceEnvironment { get; init; }

    /// <summary>Begins the run in progress again with the values of this request.</summary>
    public bool Restart { get; init; }

    /// <summary>Goes on when the database holds rows newer than the restore point. Set it only when their cause is known.</summary>
    public bool AcceptNewerRows { get; init; }

    /// <summary>Goes on when the protected values of a store cannot be read, because their keys are lost.</summary>
    public bool AcceptUnreadableKeys { get; init; }

    /// <summary>Goes on when an erasure is incomplete only because the provider of the grants, of the connected mailboxes or of the connected calendars did not answer.</summary>
    public bool AcceptIncompleteErasures { get; init; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[recovery request]";
}

/// <summary>How a step ended.</summary>
public enum RecoveryOutcome
{
    /// <summary>The step finished.</summary>
    Done = 0,

    /// <summary>The run did not apply: the counts say what would change.</summary>
    WouldChange = 1,

    /// <summary>The step could not finish. The run stops here.</summary>
    Failed = 2,

    /// <summary>This process cannot use the store of the step.</summary>
    NotApplicable = 3,
}

/// <summary>What a step answered.</summary>
/// <param name="Outcome">How it ended.</param>
/// <param name="Counts">Counts by name. The report shows both, so a name holds no address, subject or key.</param>
public sealed record RecoveryStepResult(
    RecoveryOutcome Outcome,
    ImmutableDictionary<string, long> Counts
);
