using System.Collections.Immutable;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery;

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

    private static readonly ImmutableArray<string> NoHistory =
    [
        "Passwords and factors replaced after the restore point: the old ones work again.",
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

    private const string Repeated =
        "An earlier attempt had no history, and this one does its steps again. The webhook subscriptions that it disabled stay disabled: enable those that the history does not call withdrawn.";

    // The line above everything else, or null.
    public static string? First(RecoveryRun run, RecoverySteps known) =>
        run.Request.Purpose == RecoveryPurpose.Copy
            ? "This copy can hold people who were erased after the restore point: a copy repeats no erasure."
        : LeavesErased(run, known)
            ? "People who were erased after the restore point are back in the database: without a history no erasure is repeated."
                + (HasMailboxes(run, known) ? ErasedMailboxes : "")
        : null;

    // A copy goes on in another environment, where none of this matters. The
    // marks speak for the earlier attempts and the other processes.
    public static ImmutableArray<string> Unknown(
        RecoveryRun run,
        RecoverySteps known,
        bool repeats
    )
    {
        if (run.Request.Purpose == RecoveryPurpose.Copy)
        {
            return [];
        }
        bool without =
            run.WithoutHistory
            || run.Row.Marks().Values.Any(mark => mark.WithoutHistory != null);
        bool mailboxes = HasMailboxes(run, known);
        return
        [
            .. repeats ? [Repeated] : (string[])[],
            .. without ? NoHistory : [],
            .. without && mailboxes ? [NoHistoryOfMailboxes] : (string[])[],
            .. Always,
            .. mailboxes ? [Mailboxes] : (string[])[],
        ];
    }

    // In this process, or in one that ran before it.
    private static bool HasMailboxes(RecoveryRun run, RecoverySteps known) =>
        run.Row.Marks().ContainsKey(RecoverySteps.Mailboxes)
        || known.Entries.Any(entry =>
            entry.Applies && entry.Step.Name == RecoverySteps.Mailboxes
        );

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
