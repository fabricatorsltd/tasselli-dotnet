using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;

namespace Tasselli.Infrastructure.Mailing;

// Outbox rows after a restore. In Production, mail that may have been sent
// since the restore point ends as UnknownOutcome, which an operator requeues
// or abandons as any other: it counts as one more attempt of unknown outcome,
// so a failure later does not end it as Failed. In a copy nothing is left to
// send or to notify.
internal sealed class MailRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    TimeProvider clock
) : IRecoveryStep, IRecoveryTables
{
    public const string StepName = "tasselli.mail";
    private const string Held = "Recovery.Held";

    public string Name => StepName;

    public RecoveryStage Stage => RecoveryStage.Outgoing;

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return context.Model.FindEntityType(typeof(MailOutboxRecord))
            is not null;
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return
            context
                .Model.FindEntityType(typeof(MailOutboxRecord))
                ?.GetSchemaQualifiedTableName()
                is { } table
            ? [table]
            : [];
    }

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await open(cancellationToken);
        return context.Request.Purpose == RecoveryPurpose.Copy
            ? await EndAsync(context, database, cancellationToken)
            : await HoldAsync(context, database, cancellationToken);
    }

    private async Task<RecoveryStepResult> HoldAsync(
        RecoveryContext context,
        DbContext database,
        CancellationToken cancellationToken
    )
    {
        long hold = context.HoldUntil.UtcTicks;
        // The time of the recovery, from which the payload is retained.
        long now = clock.GetUtcNow().UtcTicks;
        IQueryable<MailOutboxRecord> unfinished = Unfinished(database);
        IQueryable<MailOutboxRecord> due = unfinished.Where(row =>
            row.DueUtcTicks <= hold
        );
        long held = await PagesAsync(
            context,
            due,
            (rows, token) =>
                rows.ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.State,
                                MailOutboxState.UnknownOutcome
                            )
                            .SetProperty(
                                row => row.UnknownAttempts,
                                row => row.UnknownAttempts + 1
                            )
                            .SetProperty(row => row.CompletedUtcTicks, now)
                            .SetProperty(row => row.NotifyPending, false)
                            .SetProperty(row => row.LastError, Held),
                    token
                ),
            cancellationToken
        );
        long later = await unfinished
            .Where(row => row.DueUtcTicks > hold)
            .LongCountAsync(cancellationToken);
        return RecoveryWork.Result(context, ("held", held), ("later", later));
    }

    private async Task<RecoveryStepResult> EndAsync(
        RecoveryContext context,
        DbContext database,
        CancellationToken cancellationToken
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        // Finished rows first: the rows the next pass ends leave this filter.
        IQueryable<MailOutboxRecord> finished = database
            .Set<MailOutboxRecord>()
            .Where(row =>
                row.State != MailOutboxState.Pending
                && row.State != MailOutboxState.Leased
                && row.State != MailOutboxState.Submitting
                && (
                    row.Payload != null
                    || row.RenderedPayload != null
                    || row.NotifyPending
                )
            );
        long cleared = await PagesAsync(
            context,
            finished,
            (rows, token) =>
                rows.ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.Payload, (byte[]?)null)
                            .SetProperty(
                                row => row.RenderedPayload,
                                (byte[]?)null
                            )
                            .SetProperty(row => row.NotifyPending, false),
                    token
                ),
            cancellationToken
        );
        long ended = await PagesAsync(
            context,
            Unfinished(database),
            (rows, token) =>
                rows.ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.State,
                                MailOutboxState.Cancelled
                            )
                            .SetProperty(row => row.Payload, (byte[]?)null)
                            .SetProperty(
                                row => row.RenderedPayload,
                                (byte[]?)null
                            )
                            .SetProperty(row => row.CompletedUtcTicks, now)
                            .SetProperty(row => row.NotifyPending, false),
                    token
                ),
            cancellationToken
        );
        return RecoveryWork.Result(
            context,
            ("ended", ended),
            ("cleared", cleared)
        );
    }

    private static IQueryable<MailOutboxRecord> Unfinished(
        DbContext database
    ) =>
        database
            .Set<MailOutboxRecord>()
            .Where(row =>
                row.State == MailOutboxState.Pending
                || row.State == MailOutboxState.Leased
                || row.State == MailOutboxState.Submitting
            );

    private static Task<long> PagesAsync(
        RecoveryContext context,
        IQueryable<MailOutboxRecord> left,
        Func<IQueryable<MailOutboxRecord>, CancellationToken, Task> change,
        CancellationToken cancellationToken
    ) =>
        RecoveryWork.PagesAsync(
            context,
            token => left.LongCountAsync(token),
            (size, token) =>
                left.OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                change(left.Where(row => ids.Contains(row.Id)), token),
            cancellationToken
        );
}
