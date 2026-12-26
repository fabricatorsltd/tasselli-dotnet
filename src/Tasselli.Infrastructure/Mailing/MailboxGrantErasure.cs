using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Mailing;

// Ends every consent the person gave, in every database, also for a mailbox
// that others use. The token goes to mailbox_revocations with the wait of a
// disconnect, so the first run is Partial, and a repeated one revokes what is
// due by itself: no worker has to run. An ended consent without payload,
// account and subject stays, so that queued mail waits until somebody connects
// the mailbox again. A provider that is down leaves the run Partial: Failed
// would hold back other participants for an outage that is not theirs.
internal sealed class MailboxGrantErasure(
    MailboxGrantDatabases databases,
    MailboxGrantPass pass,
    IServiceScopeFactory scopes,
    ISecretProtector protector,
    TimeProvider clock,
    ILogger<MailboxGrantErasure> logger
) : ISubjectErasureParticipant
{
    internal const string ParticipantName = "tasselli.mailbox-grants";
    private const int Page = 100;
    private const int MaximumTries = 5;
    private static readonly TimeSpan MinimumRerun = TimeSpan.FromMinutes(5);

    public string Name => ParticipantName;

    // A stage that runs again after the identity: a mailbox that the person was
    // connecting during the first pass is found by the second.
    public SubjectErasureStage Stage => SubjectErasureStage.Notifications;

    public ImmutableArray<string> Stores =>
        [MailboxGrantConfiguration.Table, MailboxRevocationConfiguration.Table];

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        string subject = InboxRealtimeGroups.SubjectKey(
            context.Request.Subject
        );
        var counts = new Counts();
        if (databases.Router is not { } router)
        {
            await DatabaseAsync(
                databases.Single,
                subject,
                counts,
                cancellationToken
            );
            return Report(counts);
        }
        await foreach (
            TenantDatabase database in router.AllAsync(cancellationToken)
        )
        {
            try
            {
                await router.RunAsync(
                    database,
                    async (item, token) =>
                    {
                        await DatabaseAsync(
                            databases.Of(item),
                            subject,
                            counts,
                            token
                        );
                        return true;
                    },
                    cancellationToken
                );
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                counts.Failed = true;
                logger.LogError(
                    "The erasure of mailbox grants in database {Index} failed with {ErrorType}; rerun the erasure with the same ErasureId.",
                    database.Index,
                    error.GetType().Name
                );
            }
        }
        return Report(counts);
    }

    public override string ToString() => "[mailbox grant erasure]";

    private static ImmutableArray<SubjectErasureStoreReport> Report(
        Counts counts
    ) =>
        [
            Report(
                counts,
                MailboxGrantConfiguration.Table,
                counts.Ended,
                counts.Live,
                counts.Live == 0 ? null : MinimumRerun
            ),
            Report(
                counts,
                MailboxRevocationConfiguration.Table,
                counts.Revoked,
                counts.Waiting,
                counts.Rerun
            ),
        ];

    private static SubjectErasureStoreReport Report(
        Counts counts,
        string store,
        int redacted,
        int pending,
        TimeSpan? rerun
    ) =>
        new(
            ParticipantName,
            store,
            counts.Failed ? SubjectErasureOutcome.Failed
                : !counts.Mapped ? SubjectErasureOutcome.Skipped
                : pending > 0 ? SubjectErasureOutcome.Partial
                : SubjectErasureOutcome.Done
        )
        {
            Redacted = redacted,
            MatchedBySubjectKey = redacted,
            Pending = pending,
            RerunAfter = rerun,
            ErrorCode = counts.Failed
                ? SubjectErasureErrors.ParticipantFailed
                : null,
        };

    private async Task DatabaseAsync(
        MailboxGrantDatabase database,
        string subject,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        if (!await database.IsMappedAsync(cancellationToken))
        {
            return;
        }
        counts.Mapped = true;
        string after = "";
        string[] page;
        do
        {
            await using (
                DbContext context = await database.Open(cancellationToken)
            )
            {
                page = await context
                    .Set<MailboxGrantRecord>()
                    .Where(row =>
                        row.SubjectKey == subject
                        && row.KeyHash.CompareTo(after) > 0
                    )
                    .OrderBy(row => row.KeyHash)
                    .Select(row => row.KeyHash)
                    .Take(Page)
                    .ToArrayAsync(cancellationToken);
            }
            foreach (string key in page)
            {
                if (await EndAsync(database, key, subject, cancellationToken))
                {
                    counts.Ended++;
                }
                after = key;
            }
        } while (page.Length == Page);

        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        counts.Revoked += await pass.RevokeDueAsync(
            database,
            scope.ServiceProvider,
            subject,
            cancellationToken
        );

        // What is left, whatever the reason.
        await using DbContext rest = await database.Open(cancellationToken);
        counts.Live += await rest.Set<MailboxGrantRecord>()
            .CountAsync(row => row.SubjectKey == subject, cancellationToken);
        var waiting = await rest.Set<MailboxRevocationRecord>()
            .Where(row => row.SubjectKey == subject)
            .Select(row => new
            {
                row.NextAttemptUtcTicks,
                row.ClaimedUntilUtcTicks,
            })
            .ToArrayAsync(cancellationToken);
        if (waiting.Length > 0)
        {
            counts.Waiting += waiting.Length;
            var wait = TimeSpan.FromTicks(
                Math.Max(
                    waiting.Max(row =>
                        Math.Max(
                            row.NextAttemptUtcTicks,
                            row.ClaimedUntilUtcTicks ?? 0
                        )
                    ) - clock.GetUtcNow().UtcTicks,
                    MinimumRerun.Ticks
                )
            );
            counts.Rerun = wait > counts.Rerun ? wait : counts.Rerun ?? wait;
        }
    }

    // False when the consent is no longer this person's, or stays for the next
    // run: a protector that does not answer never costs a token.
    private async Task<bool> EndAsync(
        MailboxGrantDatabase database,
        string key,
        string subject,
        CancellationToken cancellationToken
    )
    {
        for (int tries = 1; ; tries++)
        {
            string? unreadable = null;
            try
            {
                bool ended = await database.TransactAsync(
                    async (context, again) =>
                    {
                        MailboxGrantRecord? row = await context
                            .Set<MailboxGrantRecord>()
                            .AsTracking()
                            .SingleOrDefaultAsync(
                                value =>
                                    value.KeyHash == key
                                    && value.SubjectKey == subject,
                                cancellationToken
                            );
                        if (row is null)
                        {
                            return again;
                        }
                        DateTimeOffset now = clock.GetUtcNow();
                        if (
                            MailboxRevocations.Create(
                                protector,
                                row,
                                database.Index,
                                now,
                                out bool lost
                            ) is
                            { } waiting
                        )
                        {
                            context.Add(waiting);
                        }
                        unreadable = lost ? row.ProviderId : null;
                        if (lost)
                        {
                            await scopes.ReportAsync(
                                new(
                                    row.ConnectionId,
                                    database.Index,
                                    row.ProviderId,
                                    MailboxGrantOutcome.RevocationAbandoned
                                ),
                                context,
                                cancellationToken
                            );
                        }
                        row.AccountHash = null;
                        row.SubjectKey = null;
                        row.ProtectedPayload = null;
                        row.EndedUtcTicks ??= now.UtcTicks;
                        row.Version++;
                        context.Entry(row).State = EntityState.Modified;
                        return true;
                    },
                    cancellationToken
                );
                if (ended && unreadable is { } provider)
                {
                    MailboxRevocationTelemetry.Unreadable(logger, provider);
                }
                return ended;
            }
            catch (DbUpdateConcurrencyException) when (tries < MaximumTries)
            {
                // Renewed or connected again in between: read it once more.
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                logger.LogError(
                    "The erasure of a mailbox grant failed with {ErrorType}; it is tried again at the next run.",
                    error.GetType().Name
                );
                return false;
            }
        }
    }

    // Over every database.
    private sealed class Counts
    {
        public bool Mapped { get; set; }
        public bool Failed { get; set; }
        public int Ended { get; set; }
        public int Live { get; set; }
        public int Revoked { get; set; }
        public int Waiting { get; set; }
        public TimeSpan? Rerun { get; set; }
    }
}
