using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;

namespace Fabricators.Detection.Signals;

// The fields of a decoy signal as the request path has them. The observer
// queues this instead of a SecuritySignal, so the signal id, the subject key
// hash and the clipping happen when the flush drains the queue, not inside a
// login. The subject is kept as text and hashed by ToSignal.
internal readonly struct RawSignal(
    string rule,
    SecuritySeverity severity,
    DateTimeOffset occurredAt
)
{
    public string Rule { get; } = rule;

    public SecuritySeverity Severity { get; } = severity;

    public DateTimeOffset OccurredAt { get; } = occurredAt;

    public string? PlacementKey { get; init; }

    public string? SourcePartition { get; init; }

    // The subject whose account key the signal carries; no key without both.
    public string? SubjectAuthority { get; init; }

    public string? SubjectUserId { get; init; }

    public string? ActorKey { get; init; }

    public Guid? DecoyEntryId { get; init; }

    // Set only by the drill's writer; a signal with a run is a drill signal.
    public Guid? DrillRunId { get; init; }

    // The signal, with the account key of the subject or none when the
    // subject is not valid authentication text.
    public SecuritySignal ToSignal(Guid id) =>
        new(id, Rule, Severity, OccurredAt)
        {
            PlacementKey = PlacementKey,
            SourcePartition = SourcePartition,
            SubjectKey = SubjectKey(),
            ActorKey = ActorKey,
            DecoyEntryId = DecoyEntryId,
            Drill = DrillRunId is not null,
            DrillRunId = DrillRunId,
        };

    private string? SubjectKey()
    {
        if (SubjectAuthority is null || SubjectUserId is null)
        {
            return null;
        }
        try
        {
            return AuthenticationRules.SubjectKey(
                new(SubjectAuthority, SubjectUserId)
            );
        }
        catch (StrongAuthenticationException)
        {
            return null;
        }
    }
}

// Queues a RawSignal without building the signal. SecuritySignalWriter and
// DrillSignalWriter implement it; the observer builds a SecuritySignal for
// any other ISecuritySignalWriter.
internal interface IRawSignalWriter
{
    bool TryWriteRaw(in RawSignal signal);
}
