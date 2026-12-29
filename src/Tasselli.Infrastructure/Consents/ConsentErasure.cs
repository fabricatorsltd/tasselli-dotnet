using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Consents;

// Ends every consent the person gave, in every database, also for a
// connection that others use. The token goes to the revocations with the wait of a
// disconnect, so the first run is Partial, and a repeated one revokes what is
// due by itself: no worker has to run. An ended consent without payload,
// account and subject stays, so that queued work waits until somebody connects
// the account again. A provider that is down leaves the run Partial: Failed
// would hold back other participants for an outage that is not theirs.
internal sealed class ConsentErasure<TGrant, TRevocation>(
    ConsentStorage<TGrant, TRevocation> storage,
    ConsentDatabases<TGrant, TRevocation> databases,
    ConsentPass<TGrant, TRevocation> pass,
    IServiceScopeFactory scopes,
    ISecretProtector protector,
    TimeProvider clock,
    ILoggerFactory loggers
) : ISubjectErasureParticipant
    where TGrant : ConsentGrantRecord, new()
    where TRevocation : ConsentRevocationRecord, new()
{
    private const int Page = 100;
    private const int MaximumTries = 5;
    private static readonly TimeSpan MinimumRerun = TimeSpan.FromMinutes(5);

    private readonly ILogger _logger = storage.Logger(loggers, "Erasure");

    public string Name => storage.Names.Store;

    // A stage that runs again after the identity: an account that the person was
    // connecting during the first pass is found by the second.
    public SubjectErasureStage Stage => SubjectErasureStage.Notifications;

    public ImmutableArray<string> Stores =>
        [
            storage.Names.GrantTable,
            storage.Names.RevocationTable,
            .. storage.MoreTable is { } more ? [more] : (string[])[],
        ];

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
                storage.Log.ErasureFailed(_logger, database.Index, error);
            }
        }
        return Report(counts);
    }

    public override string ToString() => "[consent erasure]";

    private ImmutableArray<SubjectErasureStoreReport> Report(Counts counts) =>
        [
            Report(
                counts,
                storage.Names.GrantTable,
                counts.Ended,
                counts.Live,
                counts.Live == 0 ? null : MinimumRerun
            ),
            Report(
                counts,
                storage.Names.RevocationTable,
                counts.Revoked,
                counts.Waiting,
                counts.Rerun
            ),
            .. storage.MoreTable is { } more
                ? [Report(counts, more, 0, 0, null, counts.Deleted)]
                : (SubjectErasureStoreReport[])[],
        ];

    private SubjectErasureStoreReport Report(
        Counts counts,
        string store,
        int redacted,
        int pending,
        TimeSpan? rerun,
        int deleted = 0
    ) =>
        new(
            storage.Names.Store,
            store,
            counts.Failed ? SubjectErasureOutcome.Failed
                : !counts.Mapped ? SubjectErasureOutcome.Skipped
                : pending > 0 ? SubjectErasureOutcome.Partial
                : SubjectErasureOutcome.Done
        )
        {
            Deleted = deleted,
            Redacted = redacted,
            MatchedBySubjectKey = redacted + deleted,
            Pending = pending,
            RerunAfter = rerun,
            ErrorCode = counts.Failed
                ? SubjectErasureErrors.ParticipantFailed
                : null,
        };

    private async Task DatabaseAsync(
        ConsentDatabase database,
        string subject,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        if (!await storage.IsMappedAsync(database, cancellationToken))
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
                    .Set<TGrant>()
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
        // Also of a consent that was disconnected before.
        await using (DbContext context = await database.Open(cancellationToken))
        {
            counts.Deleted += await storage.EraseMoreAsync(
                context,
                subject,
                cancellationToken
            );
        }

        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        counts.Revoked += await pass.RevokeDueAsync(
            database,
            scope.ServiceProvider,
            subject,
            cancellationToken
        );

        // What is left, whatever the reason.
        await using DbContext rest = await database.Open(cancellationToken);
        counts.Live += await rest.Set<TGrant>()
            .CountAsync(row => row.SubjectKey == subject, cancellationToken);
        var waiting = await rest.Set<TRevocation>()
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
        ConsentDatabase database,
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
                        TGrant? row = await context
                            .Set<TGrant>()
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
                            ConsentRevocations.Create(
                                storage,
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
                            await storage.ReportAsync(
                                scopes,
                                new(
                                    row.ConnectionId,
                                    database.Index,
                                    row.ProviderId,
                                    ConsentOutcome.RevocationAbandoned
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
                    storage.Log.Unreadable(_logger, provider);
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
                storage.Log.ErasureFailed(_logger, error);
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
        public int Deleted { get; set; }
        public int Live { get; set; }
        public int Revoked { get; set; }
        public int Waiting { get; set; }
        public TimeSpan? Rerun { get; set; }
    }
}
