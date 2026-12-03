using System.Collections.Immutable;

namespace Tasselli.Application.Security.Erasure;

// What Tasselli's own stores erase, for a current subject or a legacy key.
// The stores receive the account key and the subject texts, never the
// replacement subject of a legacy erasure, so no store can reach rows of
// the re-enrolled user. Probe runs every lookup and writes nothing: a decoy
// run reports what a subject with nothing to erase reports.
internal sealed record SubjectErasureScope(
    Guid ErasureId,
    string Authority,
    string UserIdText,
    string AccountKey,
    DateTimeOffset Now
)
{
    public bool Probe { get; init; }
    public ImmutableArray<string> Logins { get; init; } = [];
    public ImmutableArray<string> MailAddresses { get; init; } = [];
    public ImmutableArray<string> MailMarkerKeys { get; init; } = [];
    public ImmutableArray<string> ActorKeys { get; init; } = [];
    public ImmutableArray<string> PreviewTexts { get; init; } = [];
    public Guid? LegacyTokenUserId { get; init; }

    // Distinct preview texts of 1 or 2 characters left out of the scope:
    // too short to replace without destroying unrelated text.
    public int PreviewTextsSkipped { get; init; }

    // When this erasure's event was written by an earlier run with the
    // same ErasureId; null on the first run.
    public DateTimeOffset? EventAt { get; init; }

    // The validated request product participants receive; null for a
    // legacy erasure, which runs no product participant.
    public SubjectErasureRequest? Request { get; init; }

    public override string ToString() => "[subject erasure scope]";
}

// A Tasselli store's part of an erasure; registered by the Add*Erasure
// methods. Product participants use ISubjectErasureParticipant.
internal interface ISubjectErasureStore
{
    string Name { get; }

    SubjectErasureStage Stage { get; }

    Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    );
}
