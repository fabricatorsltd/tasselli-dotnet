using System.Collections.Immutable;
using System.Globalization;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery;

// What a run read of the history before its first step.
internal sealed record RecoveryHistoryReading(
    long Events,
    DateTimeOffset? Newest
);

// What the report says besides the steps: a database that went back does not
// show what it lost, so an operator checks it by hand.
internal static class RecoveryNotes
{
    private static readonly ImmutableArray<string> Always =
    [
        "Recovery codes used after the restore point work again.",
        "An API consumer disabled since is enabled, and its scopes are the old ones.",
        "Access rules, runtime blocks, notification preferences, unsubscribes and opt-outs from usage are those of the restore point.",
        "A refresh token of an external provider may have been replaced, and its next use then fails. A grant received since is still valid at the provider and unknown here.",
        "A Data Protection key revoked since is valid again.",
        "Webhook receipts are gone: a provider that repeats a delivery is accepted, and the effects of the first one are gone too.",
        "A webhook signing secret rotated since is the old one again.",
        "Compare the decoy registry with its export.",
        "External login providers and mailbox connections that the host manages at run time went back too.",
    ];

    private const string Unnamed =
        "Passwords and factors replaced, removed or reset after the restore point work again for each person that the history does not name, a stolen passkey included.";

    private const string NoEvents =
        "The history has no event since the restore point. That is right only when no person was erased and no password, factor, API key, webhook subscription or mailbox was changed or removed since.";

    private const string NoEventsWithCalendars =
        "The history has no event since the restore point. That is right only when no person was erased and no password, factor, API key, webhook subscription, mailbox or calendar connection was changed or removed since.";

    // Longer than a quiet night, and than the interval at which the guide has
    // the host write to the log.
    private static readonly TimeSpan Gap = TimeSpan.FromDays(1);

    private static readonly ImmutableArray<string> NoHistory =
    [
        "Passwords and factors replaced, removed or reset after the restore point: the old ones work again.",
        "API keys revoked after the restore point work again.",
        "Webhook subscriptions withdrawn after the restore point are back, disabled like all the others: confirm each endpoint before you enable it.",
    ];

    // The next three only where mailboxes are connected by consent.
    private const string NoHistoryOfMailboxes =
        "Mailboxes disconnected after the restore point are connected again and can send, and those changed to small messages have the larger permission again. Before you start the processes, compare the host's list of mailboxes with what you know, and disable and disconnect those that should not be there. At Microsoft the old token still works.";

    private const string Mailboxes =
        "The consent of a mailbox connected after the restore point is lost here and still valid at the provider. Without an older consent the person connects the mailbox again.";

    private const string ErasedMailboxes =
        " The mailboxes they connected are connected again too.";

    // The next three only where calendars are connected by consent.
    private const string NoHistoryOfCalendars =
        "Calendars disconnected after the restore point are connected again and can be read. Before you start the processes, compare the host's list of calendar connections with what you know, and disable and disconnect those that should not be there. At Microsoft the old token still works.";

    private const string Calendars =
        "The consent of calendars connected after the restore point is lost here and still valid at the provider. Without an older consent the person connects them again. Which calendars may be read is as it was at the restore point.";

    private const string ErasedCalendars =
        " The calendars they connected are connected again too.";

    private const string Repeated =
        "An earlier attempt had no history, and this one does its steps again. The webhook subscriptions that it disabled stay disabled: enable those that the history does not call withdrawn.";

    // The line above everything else, or null.
    public static string? First(RecoveryRun run, RecoverySteps known) =>
        run.Request.Purpose == RecoveryPurpose.Copy
            ? "This copy can hold people who were erased after the restore point: a copy repeats no erasure."
        : LeavesErased(run, known)
            ? "People who were erased after the restore point are back in the database: without a history no erasure is repeated."
                + (
                    Has(RecoverySteps.Mailboxes, run, known)
                        ? ErasedMailboxes
                        : ""
                )
                + (
                    Has(RecoverySteps.Calendars, run, known)
                        ? ErasedCalendars
                        : ""
                )
        : null;

    // Why the history can have lost its end, or null. Never a reason to stop:
    // it can also be that nothing happened.
    public static string? Short(
        RecoveryRun run,
        RecoveryHistoryReading? history,
        TimeSpan skew
    ) =>
        history?.Newest is { } newest
        && run.Request.StoppedAt - newest > Gap + skew
            ? string.Create(
                CultureInfo.InvariantCulture,
                $"Warning: the history ends at {newest.UtcDateTime:u} and the stop instant of this run is {run.Request.StoppedAt!.Value.UtcDateTime:u}. When its last entries are lost, or it went back with the database, what they said is not repeated: compare it with its source before you start the hosts."
            )
            : null;

    // A copy goes on in another environment, where none of this matters. The
    // marks speak for the earlier attempts and the other processes.
    public static ImmutableArray<string> Unknown(
        RecoveryRun run,
        RecoverySteps known,
        bool repeats,
        RecoveryHistoryReading? history
    )
    {
        if (run.Request.Purpose == RecoveryPurpose.Copy)
        {
            return [];
        }
        bool without =
            run.WithoutHistory
            || run.Row.Marks().Values.Any(mark => mark.WithoutHistory != null);
        bool mailboxes = Has(RecoverySteps.Mailboxes, run, known);
        bool calendars = Has(RecoverySteps.Calendars, run, known);
        return
        [
            .. repeats ? [Repeated] : (string[])[],
            .. without ? NoHistory : [Unnamed],
            .. history is { Events: 0 }
            && !(history.Newest > run.Request.RestorePoint)
                ? [calendars ? NoEventsWithCalendars : NoEvents]
                : (string[])[],
            .. without && mailboxes ? [NoHistoryOfMailboxes] : (string[])[],
            .. without && calendars ? [NoHistoryOfCalendars] : (string[])[],
            .. Always,
            .. mailboxes ? [Mailboxes] : (string[])[],
            .. calendars ? [Calendars] : (string[])[],
        ];
    }

    // In this process, or in one that ran before it.
    private static bool Has(
        string step,
        RecoveryRun run,
        RecoverySteps known
    ) =>
        run.Row.Marks().ContainsKey(step)
        || known.Entries.Any(entry => entry.Applies && entry.Step.Name == step);

    private static bool LeavesErased(RecoveryRun run, RecoverySteps known)
    {
        ImmutableSortedDictionary<string, RecoveryStepMark> marks =
            run.Row.Marks();
        RecoveryStepEntry? erasure = known.Entries.FirstOrDefault(entry =>
            entry.Applies && entry.Step.Name == RecoverySteps.Erasure
        );
        return marks.Any(mark =>
                mark.Value.WithoutHistory != null
                && (
                    mark.Key == RecoverySteps.Erasure
                    || mark.Key.StartsWith(
                        RecoverySteps.Erasure + "/",
                        StringComparison.Ordinal
                    )
                )
            )
            || run.WithoutHistory
                && erasure is not null
                && !erasure.Names.All(marks.ContainsKey);
    }
}
