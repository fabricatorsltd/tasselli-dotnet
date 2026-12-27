using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery;

/// <summary>
/// Runs the recovery after a restore. The host calls it from a command of its
/// own, with every process stopped; there is no route and nothing starts it.
/// </summary>
public interface IRecoveryRunner
{
    /// <summary>Runs the steps that are not done yet, and those of the keys each time, in the order of their stages, and stops at the first one that fails. Without Apply it writes nothing. Throws when the request does not fit the database.</summary>
    Task<RecoveryReport> RunAsync(
        RecoveryRequest request,
        CancellationToken cancellationToken = default
    );

    /// <summary>Records a step that the last recovery did not know, such as one of a later version, without running it. Only for a step whose rows need nothing.</summary>
    Task AcknowledgeStepAsync(
        string stepName,
        string actorKey,
        CancellationToken cancellationToken = default
    );
}

/// <summary>What one step answered.</summary>
/// <param name="Name">The name of the step.</param>
/// <param name="Result">Its outcome and counts.</param>
public sealed record RecoveryStepReport(string Name, RecoveryStepResult Result);

/// <summary>What a run did, or would do. It holds no address, subject or key.</summary>
/// <param name="RunId">The id of the run.</param>
/// <param name="Purpose">The purpose of the request.</param>
/// <param name="Applied">Whether the run could write, as the request said with Apply. When it is false nothing was written and the hosts still do not start.</param>
/// <param name="Succeeded">Whether no step failed, in a run without Apply too. The recovery is complete when Applied is true as well.</param>
/// <param name="NewestRow">The newest row the steps found before the run, or null when none could say.</param>
/// <param name="Steps">The steps in the order they ran.</param>
/// <param name="IncompleteErasures">The ErasureId of each erasure to call again.</param>
public sealed record RecoveryReport(
    Guid RunId,
    RecoveryPurpose Purpose,
    bool Applied,
    bool Succeeded,
    DateTimeOffset? NewestRow,
    ImmutableArray<RecoveryStepReport> Steps,
    ImmutableArray<Guid> IncompleteErasures
)
{
    /// <summary>The events that the history returned, repeated ones included; null without a history and in a copy, which reads none.</summary>
    public long? HistoryEvents { get; init; }

    /// <summary>The newest entry of the history, or null when it cannot say.</summary>
    public DateTimeOffset? NewestHistoryEntry { get; init; }

    // The line that comes before the rest, or null.
    internal string? First { get; init; }

    // Why the history can have lost its end, or null.
    internal string? Short { get; init; }

    // What the restored database cannot show, for ToText.
    internal ImmutableArray<string> Unknown { get; init; } = [];

    /// <summary>The report as text for a person: whether the recovery is complete, failed or was a dry run, one line for each step, then what the restored database cannot show and an operator has to check. The format can change.</summary>
    public string ToText()
    {
        CultureInfo culture = CultureInfo.InvariantCulture;
        StringBuilder text = new StringBuilder()
            .Append(culture, $"Recovery {RunId:D}, purpose {Purpose}")
            .AppendLine(
                (Applied, Succeeded) switch
                {
                    (true, true) => ": succeeded",
                    (true, false) => ": failed",
                    // Never the word for a recovery that is complete.
                    (false, true) =>
                        ", dry run: nothing was written, no step failed",
                    (false, false) =>
                        ", dry run: nothing was written, a step failed",
                }
            );
        if (First is not null)
        {
            text.AppendLine(First);
        }
        if (Short is not null)
        {
            text.AppendLine(Short);
        }
        if (HistoryEvents is { } events)
        {
            text.Append(culture, $"History: {events} events, newest entry ")
                .AppendLine(
                    NewestHistoryEntry?.UtcDateTime.ToString("u", culture)
                        ?? "not known"
                );
        }
        text.Append("Newest row: ")
            .AppendLine(
                NewestRow?.UtcDateTime.ToString("u", culture) ?? "not known"
            );
        foreach (RecoveryStepReport step in Steps.IsDefault ? [] : Steps)
        {
            text.Append(culture, $"{step.Name}: {step.Result.Outcome}");
            string counts = string.Join(
                ", ",
                step.Result.Counts.OrderBy(
                        item => item.Key,
                        StringComparer.Ordinal
                    )
                    .Select(item =>
                        string.Create(culture, $"{item.Key} {item.Value}")
                    )
            );
            if (counts.Length > 0)
            {
                text.Append(culture, $" ({counts})");
            }
            text.AppendLine();
        }
        if (!IncompleteErasures.IsDefaultOrEmpty)
        {
            text.Append("Incomplete erasures: ")
                .AppendJoin(", ", IncompleteErasures)
                .AppendLine();
        }
        if (!Unknown.IsDefaultOrEmpty)
        {
            text.AppendLine("The database cannot show this, check it by hand:");
            foreach (string line in Unknown)
            {
                text.Append("- ").AppendLine(line);
            }
        }
        return text.ToString();
    }
}
