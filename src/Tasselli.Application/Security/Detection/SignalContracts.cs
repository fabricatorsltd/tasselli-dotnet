using System.Collections.Immutable;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.Detection;

/// <summary>How urgent a signal or alert is.</summary>
public enum SecuritySeverity
{
    /// <summary>Informational.</summary>
    Info = 0,

    /// <summary>Low.</summary>
    Low = 1,

    /// <summary>Medium.</summary>
    Medium = 2,

    /// <summary>High.</summary>
    High = 3,

    /// <summary>Critical.</summary>
    Critical = 4,
}

/// <summary>One detection; evidence with its own retention. ToString is redacted.</summary>
public sealed record SecuritySignal(
    Guid Id,
    string Rule,
    SecuritySeverity Severity,
    DateTimeOffset OccurredAt
)
{
    /// <summary>The placement of the decoy or product object involved.</summary>
    public string? PlacementKey { get; init; }

    /// <summary>The client network partition.</summary>
    public string? SourcePartition { get; init; }

    /// <summary>The account key of the subject involved.</summary>
    public string? SubjectKey { get; init; }

    /// <summary>Staff paths: the actor key.</summary>
    public string? ActorKey { get; init; }

    /// <summary>The matched decoy registry entry.</summary>
    public Guid? DecoyEntryId { get; init; }

    /// <summary>At most 400 UTF-8 bytes, no secrets; TryWrite truncates longer values at a UTF-8 boundary.</summary>
    public string? Detail { get; init; }

    /// <summary>True for a drill run.</summary>
    public bool Drill { get; init; }

    /// <summary>The drill run id.</summary>
    public Guid? DrillRunId { get; init; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[security signal]";
}

/// <summary>Non-blocking. Products call it for their own rules (outside the reserved prefixes).</summary>
public interface ISecuritySignalWriter
{
    /// <summary>Queues the signal; false when the queue for its severity is full (counted).</summary>
    bool TryWrite(SecuritySignal signal);
}

/// <summary>Erasure of a subject's detection signals.</summary>
public interface ISecuritySignalEraser
{
    /// <summary>
    /// Real subject: deletes its signals after redacting source and detail in
    /// the deliveries of their alerts. Decoy subject: keeps every signal with
    /// its rule, severity and time and removes source, detail and actor only,
    /// so intrusion evidence survives. In both cases removes the given actor
    /// keys from other signals. Throws Detection.DecoyCheckUnavailable before
    /// any write when the decoy catalog cannot confirm the subject.
    /// </summary>
    Task<SecuritySignalErasure> EraseSubjectAsync(
        AuthenticationSubject subject,
        ImmutableArray<string> actorKeys,
        CancellationToken cancellationToken
    );
}

/// <summary>Rows deleted, rows redacted (signals and deliveries) and rows that failed to decrypt.</summary>
public sealed record SecuritySignalErasure(
    int Deleted,
    int Redacted,
    int Unreadable
);

/// <summary>What a sink receives: signals collapsed by deduplication key and window. ToString is redacted.</summary>
public sealed record SecurityAlert(
    Guid Id,
    string Rule,
    SecuritySeverity Severity,
    DateTimeOffset FirstSeenAt,
    DateTimeOffset LastSeenAt,
    int Count
)
{
    /// <summary>A later count for an alert already delivered.</summary>
    public bool Update { get; init; }

    /// <summary>The placement of the decoy or product object involved.</summary>
    public string? PlacementKey { get; init; }

    /// <summary>The client address or partition, when the sink includes it.</summary>
    public string? SourceAddress { get; init; }

    /// <summary>The signal detail.</summary>
    public string? Detail { get; init; }

    /// <summary>True for a drill run.</summary>
    public bool Drill { get; init; }

    /// <summary>The drill run id.</summary>
    public Guid? DrillRunId { get; init; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[security alert]";
}

/// <summary>
/// A named alert destination. Each sink is registered as one singleton
/// ISecurityAlertSink; the dispatcher and the default router read every
/// registered sink and match Name ordinally.
/// </summary>
public interface ISecurityAlertSink
{
    /// <summary>The unique sink name: 1 to 64 characters of [a-z0-9._-].</summary>
    string Name { get; }

    /// <summary>
    /// Delivers one alert. AlertDeliveryRetryException asks for a retry; any
    /// other exception is permanent.
    /// </summary>
    Task DeliverAsync(SecurityAlert alert, CancellationToken cancellationToken);
}

/// <summary>
/// Chooses the sinks of an alert; the default routes to every sink. The
/// router runs inside the flush transaction and must do no I/O and not block.
/// </summary>
public interface ISecurityAlertRouter
{
    /// <summary>The names of the sinks that receive the alert.</summary>
    ValueTask<ImmutableArray<string>> RouteAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    );
}
