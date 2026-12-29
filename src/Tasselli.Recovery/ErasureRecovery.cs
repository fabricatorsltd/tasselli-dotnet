using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;

namespace Tasselli.Recovery;

// Repeats the erasures of the history through the ISubjectEraser of the host,
// with their own ErasureId, so a repeated call changes nothing more.
internal sealed class ErasureRecovery(
    IServiceProvider services,
    IOptions<RecoveryOptions> options,
    TimeProvider clock
) : IRecoveryErasureStep
{
    // The participants that wait for a provider, each with its store. Their
    // packages are not references of this one. The other store of the mailboxes
    // and of the calendars is left out: it is unfinished only while a consent
    // of the person is still there, and no provider is asked about that.
    public const string ProviderGrants = "tasselli.provider-grants";
    public const string ProviderGrantStore = "provider_grants";
    public const string MailboxGrants = "tasselli.mailbox-grants";
    public const string MailboxRevocationStore = "mailbox_revocations";
    public const string CalendarGrants = "tasselli.calendar-grants";
    public const string CalendarRevocationStore = "calendar_revocations";

    // A provider can ask for a day.
    private static readonly TimeSpan LongestWait = TimeSpan.FromHours(1);

    private Erasure[] _erasures = [];

    public string Name => RecoverySteps.Erasure;

    public RecoveryStage Stage => RecoveryStage.Erasure;

    // Both lists take any name. The prefix is always there: the store and the
    // participant can be in two processes that do not know of each other.
    public IReadOnlyCollection<string> Parts =>
        [
            .. services
                .GetServices<ISubjectErasureStore>()
                .Select(store => store.Name),
            .. services
                .GetServices<ISubjectErasureParticipant>()
                .Select(participant => "participant:" + participant.Name),
        ];

    public IReadOnlyCollection<Guid> Incomplete => Ids(item => !item.Completed);

    public ValueTask<bool> AppliesAsync(CancellationToken cancellationToken) =>
        new(
            services
                .GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(ISubjectEraser))
        );

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        _erasures = [];
        // A large erasure is several requests with one ErasureId, so every
        // event counts and none is a copy of another.
        Erasure[] erasures = await context
            .HistoryAsync(cancellationToken)
            .OfType<SubjectErased>()
            .Select(item => new Erasure(item.Request))
            .ToArrayAsync(cancellationToken);
        if (!context.Request.Apply)
        {
            return RecoveryWork.Result(
                context,
                (
                    "erased",
                    erasures.Select(item => item.Id).Distinct().LongCount()
                )
            );
        }
        _erasures = erasures;
        if (erasures.Length > 0)
        {
            await context.ContinueAsync(cancellationToken);
            await RefreshDecoysAsync(cancellationToken);
        }
        await EraseAsync(context, erasures, cancellationToken);
        await EraseAgainAsync(context, cancellationToken);
        RecoveryStepResult result = RecoveryWork.Result(context, [.. Counts()]);
        return erasures.All(item => item.Completed || Accepted(context, item))
            ? result
            : result with
            {
                Outcome = RecoveryOutcome.Failed,
            };
    }

    public override string ToString() => "[erasure recovery]";

    // The eraser asks the registry about each person, and only a hosted
    // service loads it. One that cannot be read leaves the erasures
    // incomplete, and the eraser is the one to say so.
    private async Task RefreshDecoysAsync(CancellationToken cancellationToken)
    {
        if (services.GetService<IDecoyCatalog>() is not { } decoys)
        {
            return;
        }
        try
        {
            await decoys.RefreshAsync(cancellationToken);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested) { }
    }

    private async Task EraseAsync(
        RecoveryContext context,
        IEnumerable<Erasure> erasures,
        CancellationToken cancellationToken
    )
    {
        foreach (Erasure erasure in erasures)
        {
            await context.ContinueAsync(cancellationToken);
            // As in the product, where each erasure has a scope of its own:
            // a context that failed for one person does not reach the next.
            await using AsyncServiceScope scope = services.CreateAsyncScope();
            erasure.Report = await scope
                .ServiceProvider.GetRequiredService<ISubjectEraser>()
                .EraseAsync(erasure.Request, cancellationToken);
        }
    }

    // Some stores finish only at a second call. One wait serves all of them,
    // and there is none when the step fails whatever they answer.
    private async Task EraseAgainAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        Erasure[] again = [.. _erasures.Where(item => Delay(item) is not null)];
        if (
            again.Length == 0
            || _erasures.Any(item =>
                !item.Completed
                && Delay(item) is null
                && !Accepted(context, item)
            )
        )
        {
            return;
        }
        await RecoveryWait.UntilAsync(
            context,
            clock,
            clock.GetUtcNow() + again.Max(Delay)!.Value,
            cancellationToken
        );
        await EraseAsync(context, again, cancellationToken);
    }

    // How long until a second call helps, or null. Store by store: the report
    // has the longest delay only, and a provider that asks for a day must not
    // hide a store that asks for two minutes.
    private TimeSpan? Delay(Erasure erasure) =>
        erasure
            .Unfinished.Where(store => store.RerunAfter > TimeSpan.Zero)
            .Select(store => store.RerunAfter + options.Value.MaxClockSkew)
            .Where(delay => delay <= LongestWait)
            .Max();

    // Only a provider that did not answer. A participant that threw is Failed,
    // for a cause of its own.
    private static bool Accepted(RecoveryContext context, Erasure erasure) =>
        context.Request.AcceptIncompleteErasures
        && erasure.Report
            is {
                Status: SubjectErasureStatus.Incomplete,
                AccountRecreated: false
            }
        && erasure.Unfinished.Any()
        && erasure.Unfinished.All(store =>
            store is { Outcome: SubjectErasureOutcome.Partial, Unreadable: 0 }
            && (store.Participant, store.Store)
                is
                    (ProviderGrants, ProviderGrantStore)
                    or
                    (MailboxGrants, MailboxRevocationStore)
                    or
                    (CalendarGrants, CalendarRevocationStore)
        );

    // The ErasureId is all that the report says about a person; the other
    // names are those of the code.
    private IEnumerable<(string Name, long Count)> Counts()
    {
        yield return ("erased", Ids(_ => true).Length - Incomplete.Count);
        yield return ("incomplete", Incomplete.Count);
        foreach (
            IGrouping<string, string> cause in _erasures
                .SelectMany(item => item.Causes)
                .GroupBy(cause => cause, StringComparer.Ordinal)
        )
        {
            yield return (cause.Key, cause.LongCount());
        }
    }

    private Guid[] Ids(Func<Erasure, bool> which) =>
        [.. _erasures.Where(which).Select(item => item.Id).Distinct()];

    private sealed class Erasure(SubjectErasureRequest request)
    {
        public SubjectErasureRequest Request => request;

        public Guid Id => request.ErasureId;

        // Of the last call; null before the first one.
        public SubjectErasureReport? Report { get; set; }

        public bool Completed =>
            Report?.Status == SubjectErasureStatus.Completed;

        // What keeps the eraser from answering Completed.
        public IEnumerable<SubjectErasureStoreReport> Unfinished =>
            Completed || Report is null
                ? []
                : Report.Stores.Where(store =>
                    store.Outcome
                        is SubjectErasureOutcome.Failed
                            or SubjectErasureOutcome.Partial
                    || store.ErrorCode == SubjectErasureErrors.ParticipantNotRun
                    || store.Pending > 0
                    || store.Unreadable > 0
                    || store.RerunAfter > TimeSpan.Zero
                );

        public IEnumerable<string> Causes =>
            [
                .. Report is { ErrorCode: { } code } ? [code] : (string[])[],
                .. Report is { AccountRecreated: true }
                    ? ["account recreated"]
                    : (string[])[],
                .. Unfinished
                    .Select(store => store.Participant + "/" + store.Store)
                    .Distinct(StringComparer.Ordinal),
            ];

        public override string ToString() => "[erasure]";
    }
}
