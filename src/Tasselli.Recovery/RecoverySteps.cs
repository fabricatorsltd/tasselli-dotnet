using System.Collections.Immutable;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery;

// The erasure step. It works for every erasure store and participant of the
// process, and the row records each of them: a process whose names are not all
// there runs the step again.
internal interface IRecoveryErasureStep : IRecoveryStep
{
    // The names of the stores, and those of the participants with a prefix, so
    // that one name for both is two parts. The runner records each as the name
    // of the step, a slash and this name.
    IReadOnlyCollection<string> Parts { get; }

    // The ErasureId of each erasure that the last RunAsync left incomplete, for
    // the report, whatever the outcome of the step.
    IReadOnlyCollection<Guid> Incomplete { get; }
}

// The steps this process registers, in the order in which they run.
internal sealed class RecoverySteps
{
    public const string Erasure = "tasselli.erasure";

    // Their package is not a reference of this one.
    public const string Mailboxes = "tasselli.mailbox-grants";
    public const string Calendars = "tasselli.calendar-grants";

    public ImmutableArray<RecoveryStepEntry> Entries { get; }

    // Whether this process can repeat an erasure.
    public bool Erases =>
        Entries.Any(entry => entry.Applies && entry.Step.Name == Erasure);

    private RecoverySteps(ImmutableArray<RecoveryStepEntry> entries) =>
        Entries = entries;

    public static async Task<RecoverySteps> LoadAsync(
        IEnumerable<IRecoveryStep> steps,
        CancellationToken cancellationToken
    )
    {
        var entries = new List<RecoveryStepEntry>();
        // The order of the registrations holds inside a stage.
        foreach (IRecoveryStep step in steps.OrderBy(step => step.Stage))
        {
            if (
                string.IsNullOrWhiteSpace(step.Name)
                || step.Name.Any(char.IsControl)
                || !Enum.IsDefined(step.Stage)
            )
            {
                throw new InvalidOperationException(
                    "The recovery step "
                        + step.GetType().Name
                        + " has no valid name or stage."
                );
            }
            bool applies = await step.AppliesAsync(cancellationToken);
            string[] parts =
                applies && step is IRecoveryErasureStep erasure
                    ? [.. erasure.Parts.Select(part => step.Name + "/" + part)]
                    : [];
            string[] tables =
                applies && step is IRecoveryTables work
                    ?
                    [
                        .. (await work.TablesAsync(cancellationToken))
                            .Distinct(StringComparer.Ordinal)
                            .Select(table => step.Name + "/" + table),
                    ]
                    : [];
            entries.Add(
                new(
                    step,
                    applies,
                    [
                        step.Name,
                        .. parts.Distinct(StringComparer.Ordinal),
                        .. tables,
                    ],
                    [.. tables]
                )
            );
        }
        // One of them would count for both, and the other would never run.
        string[] repeated =
        [
            .. entries
                .SelectMany(entry => entry.Names)
                .GroupBy(name => name, StringComparer.Ordinal)
                .Where(group => group.Skip(1).Any())
                .Select(group => group.Key),
        ];
        return repeated.Length == 0
            ? new([.. entries])
            : throw new InvalidOperationException(
                "Two recovery steps have the same name: "
                    + string.Join(", ", repeated)
                    + "."
            );
    }

    // The names this process asks for and the row does not have. A step that
    // never ran stands for its tables too; one that ran on other tables is
    // missing with the names of those it did not reach.
    public ImmutableArray<string> Missing(RecoveryState state)
    {
        ImmutableSortedDictionary<string, RecoveryStepMark> marks =
            state.Marks();
        return
        [
            .. Entries
                .Where(entry => entry.Applies)
                .SelectMany(entry =>
                    marks.ContainsKey(entry.Step.Name)
                        ? entry.Names
                        : entry.Names.Except(entry.Tables)
                )
                .Where(name => !marks.ContainsKey(name)),
        ];
    }

    // What one of the missing names stands for.
    public ImmutableArray<string> Covered(string name) =>
        [
            name,
            .. Entries
                .Where(entry => entry.Applies && entry.Step.Name == name)
                .SelectMany(entry => entry.Tables),
        ];

    // Why a worker of this process would send rows that no step holds back, or
    // null. A process has one step of each name, for the first context that
    // registered it.
    public async Task<string?> UncoveredAsync(
        IEnumerable<RecoveryWorker> workers,
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        foreach (RecoveryWorker worker in workers)
        {
            if (
                await worker.TableAsync(services, cancellationToken)
                    is { } table
                && !Entries.Any(entry =>
                    entry.Tables.Contains(worker.Step + "/" + table)
                )
            )
            {
                return $"The worker of {worker.Name} takes its work from the table '{table}', which the step '{worker.Step}' of this process does not reach: a process has one step for each store, on the first context registered. Register the store and its worker with the same context, or give both contexts the same schema, and keep a second table in a process of its own.";
            }
        }
        return null;
    }
}

// Names is all that the row records for the step; Tables is the part of it
// that says where it worked.
internal sealed record RecoveryStepEntry(
    IRecoveryStep Step,
    bool Applies,
    ImmutableArray<string> Names,
    ImmutableArray<string> Tables
)
{
    // The keys of production are not in the environment of a copy.
    public bool SkippedBy(RecoveryPurpose purpose) =>
        purpose == RecoveryPurpose.Copy
        && Step.Stage
            is RecoveryStage.Keys
                or RecoveryStage.BeforeErasure
                or RecoveryStage.Erasure;
}
