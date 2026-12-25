using System.Collections.Immutable;
using System.Text.Json;
using Tasselli.Kernel.Common;

namespace Tasselli.Application.Auditing;

/// <summary>Value 4 is reserved for a later signature action.</summary>
public enum AuditAction
{
    Created = 1,
    Modified = 2,
    Deleted = 3,
    Annotated = 5,
}

public enum AuditActorKind
{
    User = 1,
    Service = 2,
    System = 3,
}

/// <summary>A chain is identified by Stream + ":" + partition key.</summary>
public enum AuditStream
{
    Records = 1,
    Access = 2,
}

public enum AuditFieldCapture
{
    Plain = 0,
    Protected = 1,
    Excluded = 2,
}

/// <summary>
/// How a reader should present a field's values. Optional: a field without a
/// format is shown as its raw JSON value.
/// </summary>
public enum AuditValueFormat
{
    Text = 1,
    Number = 2,

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Naming",
        "CA1720:Identifier contains type name",
        Justification = "The format name is the wire contract."
    )]
    Decimal = 3,
    Boolean = 4,
    Date = 5,
    DateTime = 6,
    Enum = 7,
    Reference = 8,
}

/// <summary>The human or system principal that performed the change.</summary>
public sealed record AuditActor(string SubjectKey, AuditActorKind Kind)
{
    /// <summary>Impersonation: the subject whose session was used. SubjectKey is always the human present.</summary>
    public string? OnBehalfOfKey { get; init; }

    public Guid? SessionId { get; init; }

    /// <summary>Name snapshot at the time of the change, stored plain so it can never be shredded.</summary>
    public string? DisplayName { get; init; }

    /// <summary>The actor's selected context (session context); the partition context match reads it.</summary>
    public string? ContextKey { get; init; }

    public override string ToString() => "[audit actor]";
}

/// <summary>Why the change was made. Code from a product catalogue (max 100), text free (max 2000).</summary>
public sealed record AuditReason(string Code, string? Text = null)
{
    public const int MaximumCodeLength = 100;
    public const int MaximumTextLength = 2000;

    public override string ToString() => "[audit reason]";
}

/// <summary>The innermost open audit scope.</summary>
public sealed record AuditScopeState(
    AuditReason? Reason,
    string? Authority,
    string? CorrelationId,
    bool CrossPartition
)
{
    /// <summary>Set by RunAs for jobs; null means the registered IAuditActorSource decides.</summary>
    public AuditActor? Actor { get; init; }

    /// <summary>Set by BeginPartition: every entry in the flow goes to this partition.</summary>
    public string? Partition { get; init; }

    /// <summary>The product decision that admitted the flow into Partition; the entry authority when no other is given.</summary>
    public string? PartitionAuthority { get; init; }

    public override string ToString() => "[audit scope]";
}

/// <summary>
/// The product opens a scope around a use case; the interceptor reads it.
/// Scopes follow the async flow, so nested and parallel use cases each see
/// their own.
/// </summary>
public interface IAuditScope
{
    AuditReason? CurrentReason { get; }

    AuditScopeState? Current { get; }

    /// <summary>crossPartition requires authority and is not an authorization: the product decides first.</summary>
    IDisposable Begin(
        AuditReason? reason = null,
        string? authority = null,
        string? correlationId = null,
        bool crossPartition = false
    );

    /// <summary>Runs the enclosed work as the given actor (jobs and services).</summary>
    IDisposable RunAs(AuditActor actor);

    /// <summary>
    /// Sends every entry of the enclosed flow to partition. Open it after the
    /// product's own authorization (tenant and company membership); authority
    /// names that decision. A nested call with another partition throws
    /// unless the outer scope is cross-partition. The default implementation
    /// throws NotSupportedException.
    /// </summary>
    IDisposable BeginPartition(string partition, string authority) =>
        throw new NotSupportedException();
}

/// <summary>
/// Decides per partition and entity type whether the interceptor and
/// IAuditTrail write entries. A disabled entry resolves no actor and writes
/// nothing. Register at most one; without one every entry is written.
/// </summary>
public interface IAuditCapturePolicy
{
    ValueTask<bool> IsEnabledAsync(
        string partition,
        string entityType,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Resolves who acts. Registered as a singleton: read request data through an
/// async-flow accessor, never from a captured scope.
/// </summary>
public interface IAuditActorSource
{
    ValueTask<AuditActor?> GetCurrentAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Resolves the partition of an entry. Default: "default" (one partition).
/// Records stream: derive it from the record's own values, never from the
/// actor's context. The result must match [a-z0-9._-]{1,128}.
/// </summary>
public interface IAuditPartitionResolver
{
    ValueTask<string> ResolveAsync(
        AuditPartitionRequest request,
        CancellationToken cancellationToken
    );

    /// <summary>The partition the actor's selected context belongs to, or null when it has none.</summary>
    ValueTask<string?> ResolveActorPartitionAsync(
        AuditActor actor,
        string? actorContextKey,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<string?>(null);
}

public sealed record AuditPartitionRequest(
    AuditStream Stream,
    string? SubjectKey
)
{
    public string? EntityType { get; init; }

    /// <summary>Records stream: current values (old values for Deleted) by property name; read-only.</summary>
    public IReadOnlyDictionary<string, object?>? Values { get; init; }

    /// <summary>The actor's selected context, for the access stream and for the mismatch check.</summary>
    public string? ActorContextKey { get; init; }

    public override string ToString() => "[audit partition request]";
}

/// <summary>Explicit entries for changes the interceptor cannot see (files, external stores, bulk writes).</summary>
public sealed record AuditEntryDraft(
    AuditAction Action,
    string EntityType,
    string EntityKey
)
{
    public ImmutableArray<AuditFieldChange> Changes { get; init; } = [];

    public AuditReason? Reason { get; init; }

    /// <summary>Permission or role that admitted the change; opaque.</summary>
    public string? Authority { get; init; }

    /// <summary>Annotated entries: the earlier entry the note refers to.</summary>
    public Guid? TargetEntryId { get; init; }

    /// <summary>Partition resolver input; null resolves with no record values.</summary>
    public IReadOnlyDictionary<string, object?>? PartitionValues { get; init; }

    public override string ToString() => "[audit entry draft]";
}

/// <summary>Protected values are plaintext JSON here; the writer encrypts them.</summary>
public sealed record AuditFieldChange(
    string Name,
    JsonElement? OldValue,
    JsonElement? NewValue,
    AuditFieldCapture Capture
)
{
    /// <summary>Presentation hint. Any hint writes the entry as payload format 2.</summary>
    public AuditValueFormat? Format { get; init; }

    /// <summary>Enum format, Plain fields only: the product's stable member key, never translated text.</summary>
    public string? OldLabel { get; init; }

    public string? NewLabel { get; init; }

    /// <summary>Reference format: the stable entity type key the value points to.</summary>
    public string? ReferenceType { get; init; }

    public override string ToString() => "[audit field change]";
}

/// <summary>Marks an entity type as an electronic record; IsAuditedRecord is the runtime switch.</summary>
[AttributeUsage(AttributeTargets.Class, Inherited = false)]
public sealed class AuditedRecordAttribute : Attribute;

public static class AuditErrorCodes
{
    public const string ActorMissing = "Audit.ActorMissing";
    public const string ReasonRequired = "Audit.ReasonRequired";
    public const string DisconnectedUpdate = "Audit.DisconnectedUpdate";
    public const string TransactionRequired = "Audit.TransactionRequired";
    public const string PayloadTooLarge = "Audit.PayloadTooLarge";
    public const string InvalidPartition = "Audit.InvalidPartition";
    public const string PartitionChanged = "Audit.PartitionChanged";
    public const string InvalidValue = "Audit.InvalidValue";
    public const string VerificationBusy = "Audit.VerificationBusy";
    public const string VerificationTimedOut = "Audit.VerificationTimedOut";
    public const string VerificationFailed = "Audit.VerificationFailed";
}

/// <summary>A save or append refused by the audit trail; nothing was written.</summary>
public sealed class AuditException(string code)
    : Exception(code),
        IClientErrorException
{
    public string Code { get; } = code;

    /// <summary>Input problems answer 422; configuration problems stay unexpected.</summary>
    public Error? ClientError =>
        Code
            is AuditErrorCodes.ReasonRequired
                or AuditErrorCodes.PayloadTooLarge
                or AuditErrorCodes.InvalidValue
            ? Error.Validation(Code, "The change cannot be audited.")
            : null;
}
