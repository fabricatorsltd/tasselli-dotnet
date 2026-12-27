using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery;

// The one row of recovery_state. A run is in progress while RunId has a value,
// also after it failed or its process died: the lease only says whether
// somebody works on it now.
internal sealed record RecoveryState
{
    // The mark of a run in progress that had an attempt without a history. It
    // is there from the claim of that attempt to the end of the run, whatever
    // happens to the marks of the steps. No step can have a blank name.
    private const string WithoutHistory = "";

    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    )
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters =
        {
            new JsonStringEnumConverter(JsonNamingPolicy.CamelCase),
        },
    };

    // Environment and Generation are those of the last completed recovery.
    public required string Environment { get; init; }

    public int Generation { get; init; }

    // The values of the last recovery, written when it starts. Null in a
    // database that never had one.
    public DateTimeOffset? RestorePoint { get; init; }

    public DateTimeOffset? StoppedAt { get; init; }

    public RecoveryPurpose? Purpose { get; init; }

    // The text as it is stored, so that a write can compare it.
    public string Steps { get; init; } = "{}";

    public Guid? RunId { get; init; }

    public Guid? LeaseToken { get; init; }

    public DateTimeOffset? LeaseExpires { get; init; }

    public bool HadNoHistory => Marks().ContainsKey(WithoutHistory);

    public ImmutableSortedDictionary<string, RecoveryStepMark> Marks() =>
        JsonSerializer
            .Deserialize<Dictionary<string, RecoveryStepMark>>(Steps, Json)!
            .ToImmutableSortedDictionary(StringComparer.Ordinal);

    public RecoveryState Mark(
        IEnumerable<string> names,
        RecoveryStepMark mark
    ) =>
        this with
        {
            Steps = JsonSerializer.Serialize(
                Marks()
                    .SetItems(
                        names.Select(name => KeyValuePair.Create(name, mark))
                    ),
                Json
            ),
        };

    public RecoveryState NoteNoHistory() =>
        Mark([WithoutHistory], new(RecoveryStepState.Done));

    public RecoveryState DropNote() =>
        HadNoHistory ? Without([WithoutHistory]) : this;

    // Leaves out what the run in progress did without a history. A mark of an
    // earlier run stays: that recovery is complete.
    public RecoveryState ForgetWithoutHistory()
    {
        ImmutableSortedDictionary<string, RecoveryStepMark> marks = Marks();
        string[] names =
        [
            .. marks
                .Where(mark =>
                    RunId is not null && mark.Value.WithoutHistory == RunId
                )
                .Select(mark => mark.Key),
        ];
        return names.Length == 0 ? this : Without(names);
    }

    public override string ToString() => "[recovery state]";

    private RecoveryState Without(IEnumerable<string> names) =>
        this with
        {
            Steps = JsonSerializer.Serialize(Marks().RemoveRange(names), Json),
        };
}

internal enum RecoveryStepState
{
    Done = 0,

    // A copy does not run the step.
    Skipped = 1,

    // An operator said that its rows need nothing.
    Acknowledged = 2,
}

// WithoutHistory is the run that did the step without a history. It has to be
// the id: once that run is complete, nothing repeats its steps.
internal sealed record RecoveryStepMark(
    RecoveryStepState State,
    string? By = null,
    Guid? WithoutHistory = null
);

// Where the row is. Every call first makes sure that the host has one
// database, that the context maps the table and that the table answers.
internal interface IRecoveryStateStore
{
    // Null when there is no row.
    Task<RecoveryState?> ReadAsync(CancellationToken cancellationToken);

    // False when there is a row already.
    Task<bool> AddAsync(
        RecoveryState next,
        CancellationToken cancellationToken
    );

    // Writes the whole row while it is still as it was seen, in one statement
    // whose affected count decides.
    Task<bool> ReplaceAsync(
        RecoveryState seen,
        RecoveryState next,
        CancellationToken cancellationToken
    );

    // Writes the whole row while it holds the token. The time of the lease does
    // not matter: a run that is late still has it until another one takes it.
    Task<bool> WriteAsync(
        Guid token,
        RecoveryState next,
        CancellationToken cancellationToken
    );
}
