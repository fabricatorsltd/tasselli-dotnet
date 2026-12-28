using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Mailing;

internal static class MailboxRevocationTelemetry
{
    private static readonly Counter<long> Revocations =
        MailTelemetry.Meter.CreateCounter<long>(
            "tasselli.mail.mailbox.revocations",
            description: "Tries to end the consent of a disconnected mailbox at its provider, by provider and outcome."
        );

    // A token that was given up before any row for the pass.
    public static void Unreadable(ILogger logger, string provider)
    {
        logger.LogWarning(
            "The token of a mailbox consent at provider {ProviderId} cannot be read, so it was not revoked and may still be in force there.",
            provider
        );
        Tried(provider, "abandoned");
    }

    public static void Tried(string provider, string outcome) =>
        Revocations.Add(
            1,
            new("provider", provider),
            new KeyValuePair<string, object?>("outcome", outcome)
        );
}

// The work on one database with nobody present: the revocations that are due,
// the consents that were not used for long, the finished rows. Any number of
// nodes may run it at once.
//
// A call to a provider ends every consent of the account, also one given a
// moment before. Three things keep it away from a new consent:
//   1. The claim comes first and raises the version of the row, so a
//      completion that has read the row can no longer save.
//   2. The live consents of the account are read after the claim. A completion
//      that did not see the row began before it was written, and the row waits
//      longer than a flow lasts.
//   3. The end of a claim counts as the time of a call until the provider
//      answered, so a completion begun before it is refused.
internal sealed class MailboxGrantPass(
    MailboxGrantKey keys,
    IServiceScopeFactory scopes,
    IOptions<MailboxGrantStoreOptions> options,
    ISecretProtector protector,
    TimeProvider clock,
    ILogger<MailboxGrantPass> logger
)
{
    internal const int MaximumAttempts = 12;
    internal static readonly TimeSpan Claim = TimeSpan.FromMinutes(2);

    // The call starts within the first and is cut off after the second.
    internal static readonly TimeSpan CallWithin = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan CallLimit = TimeSpan.FromSeconds(30);
    private const int Page = 100;
    private static readonly TimeSpan FirstBackoff = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan MaximumBackoff = TimeSpan.FromHours(6);
    private static readonly TimeSpan MaximumRetryAfter = TimeSpan.FromDays(1);
    private static readonly TimeSpan FirstRest = TimeSpan.FromHours(1);
    private static readonly TimeSpan MaximumRest = TimeSpan.FromDays(1);

    // The unused consents that this node tried to renew, by database and
    // key. Another node, or this one after a start, tries them once more.
    private readonly ConcurrentDictionary<(short?, string), Rest> _resting = [];

    public async Task RunAsync(
        MailboxGrantDatabase database,
        CancellationToken cancellationToken
    )
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        try
        {
            await keys.WrapAgainAsync(database, cancellationToken);
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            // Nobody can connect until it is back, but nothing here needs it.
            logger.LogError(
                "The key of the mailbox account hashes of database {Index} is not available: {ErrorType}.",
                database.Index,
                error.GetType().Name
            );
        }
        await RevokeDueAsync(
            database,
            scope.ServiceProvider,
            null,
            cancellationToken
        );
        await RenewIdleAsync(
            database,
            scope.ServiceProvider,
            cancellationToken
        );
        await DeleteFinishedAsync(database, cancellationToken);
    }

    // The revocations that are due, or those of one person for the erasure,
    // which gives a token up at once when nobody can read it. Returns how many
    // rows lost their token. Each row is tried once. For the pass it ends after
    // five minutes, and so do the renewals after it: a provider that is slow
    // holds back neither the other work nor the other databases. The erasure
    // goes through all of them.
    public async Task<int> RevokeDueAsync(
        MailboxGrantDatabase database,
        IServiceProvider services,
        string? subjectKey,
        CancellationToken cancellationToken
    )
    {
        IProviderTokenRevocation revocation =
            services.GetRequiredService<IProviderTokenRevocation>();
        int ended = 0;
        long started = Now();
        Guid after = Guid.Empty;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Due[] page;
            await using (
                DbContext context = await database.Open(cancellationToken)
            )
            {
                IQueryable<MailboxRevocationRecord> due = Free(
                    context.Set<MailboxRevocationRecord>(),
                    Now()
                );
                if (subjectKey is not null)
                {
                    due = due.Where(row => row.SubjectKey == subjectKey);
                }
                page = await due.Where(row => row.Id.CompareTo(after) > 0)
                    .OrderBy(row => row.Id)
                    .Select(row => new Due(row.Id, row.Version))
                    .Take(Page)
                    .ToArrayAsync(cancellationToken);
            }
            foreach (Due due in page)
            {
                if (subjectKey is null && IsOver(started))
                {
                    return ended;
                }
                try
                {
                    ended += await RevokeAsync(
                        database,
                        revocation,
                        due,
                        subjectKey is not null,
                        cancellationToken
                    )
                        ? 1
                        : 0;
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !cancellationToken.IsCancellationRequested
                    )
                {
                    // Nothing of the answer was written. The claim runs out
                    // and the row is tried again.
                    logger.LogError(
                        "The revocation of a mailbox consent failed with {ErrorType}; it is tried again.",
                        error.GetType().Name
                    );
                }
            }
            if (page.Length < Page)
            {
                return ended;
            }
            after = page[^1].Id;
        }
    }

    public override string ToString() => "[mailbox grant pass]";

    // 1 minute doubling to 6 hours, as for the provider grants: twelve tries
    // take about a day.
    internal static TimeSpan Backoff(int attempts) =>
        TimeSpan.FromTicks(
            (long)
                Math.Min(
                    FirstBackoff.Ticks * Math.Pow(2, attempts - 1),
                    MaximumBackoff.Ticks
                )
        );

    // Whether one part of a pass has used its time.
    private bool IsOver(long started) =>
        Now() - started >= MailboxGrantWorker.Interval.Ticks;

    private static IQueryable<MailboxRevocationRecord> Free(
        IQueryable<MailboxRevocationRecord> rows,
        long now
    ) =>
        rows.Where(row =>
            row.FinishedUtcTicks == null
            && row.NextAttemptUtcTicks <= now
            && (
                row.ClaimedUntilUtcTicks == null
                || row.ClaimedUntilUtcTicks <= now
            )
        );

    // True when the row lost its token.
    private async Task<bool> RevokeAsync(
        MailboxGrantDatabase database,
        IProviderTokenRevocation revocation,
        Due due,
        bool erasing,
        CancellationToken cancellationToken
    )
    {
        // Taken before the claim, so a slow statement shortens the time left.
        long now = Now();
        long until = now + Claim.Ticks;
        MailboxRevocationRecord? row;
        bool connected;
        await using (DbContext context = await database.Open(cancellationToken))
        {
            DbSet<MailboxRevocationRecord> rows =
                context.Set<MailboxRevocationRecord>();
            // The claim of a node that died is kept as the time of a call.
            if (
                await Free(rows, now)
                    .Where(value =>
                        value.Id == due.Id && value.Version == due.Version
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    value => value.LastCallUtcTicks,
                                    value =>
                                        value.ClaimedUntilUtcTicks
                                        ?? value.LastCallUtcTicks
                                )
                                .SetProperty(
                                    value => value.ClaimedUntilUtcTicks,
                                    until
                                )
                                .SetProperty(
                                    value => value.Version,
                                    value => value.Version + 1
                                ),
                        cancellationToken
                    ) != 1
            )
            {
                return false;
            }
            row = await rows.AsNoTracking()
                .SingleOrDefaultAsync(
                    value =>
                        value.Id == due.Id && value.Version == due.Version + 1,
                    cancellationToken
                );
            if (row is null)
            {
                return false;
            }
            string? account = row.AccountHash;
            connected = await context
                .Set<MailboxGrantRecord>()
                .AnyAsync(
                    grant =>
                        grant.AccountHash == account
                        && grant.AccountHash != null
                        && grant.EndedUtcTicks == null,
                    cancellationToken
                );
        }
        if (connected)
        {
            return await SkipAsync(database, row, cancellationToken);
        }
        MailboxGrantSecret? secret;
        try
        {
            secret = row.ProtectedPayload is { } payload
                ? MailboxGrantSeal.Open(
                    protector,
                    MailboxGrantSeal.Revocation(row.Id, database.Index),
                    payload
                )
                : null;
        }
        catch
        {
            // An outage of the protector is no try.
            await ReleaseAsync(database, row, cancellationToken);
            throw;
        }
        if (secret is null)
        {
            // Another node may have the key. No call was made.
            return await FailedAsync(
                database,
                row,
                erasing ? MaximumAttempts : row.Attempts + 1,
                null,
                row.LastCallUtcTicks
            );
        }
        if (Now() - now > CallWithin.Ticks)
        {
            await ReleaseAsync(database, row, cancellationToken);
            return false;
        }
        ProviderTokenRevocationResult result = await CallAsync(
            revocation,
            secret,
            cancellationToken
        );
        // Without an answer, as after a timeout, the call can still arrive: it
        // counts until the end of the claim, also when a later try is answered
        // before that. From here on a stop of the host changes nothing, or the
        // answer would be lost.
        long called = Math.Max(
            result.Outcome == ProviderTokenRevocationOutcome.Unavailable
                ? until
                : Now(),
            row.LastCallUtcTicks ?? 0
        );
        MailboxGrantOutcome? outcome = result.Outcome switch
        {
            ProviderTokenRevocationOutcome.Revoked
            or ProviderTokenRevocationOutcome.AlreadyInvalid =>
                MailboxGrantOutcome.Revoked,
            ProviderTokenRevocationOutcome.Unsupported =>
                MailboxGrantOutcome.RevocationUnsupported,
            _ => null,
        };
        return outcome is { } known
            ? await FinishAsync(database, row, known, row.Attempts + 1, called)
            : await FailedAsync(
                database,
                row,
                row.Attempts + 1,
                result.RetryAfter,
                called
            );
    }

    private async Task<ProviderTokenRevocationResult> CallAsync(
        IProviderTokenRevocation revocation,
        MailboxGrantSecret secret,
        CancellationToken cancellationToken
    )
    {
        using var limit = new CancellationTokenSource(CallLimit, clock);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(
            limit.Token,
            cancellationToken
        );
        try
        {
            return await revocation
                .RevokeAsync(
                    new(
                        secret.Account,
                        secret.ClientId,
                        secret.RevealRefreshToken(),
                        ProviderTokenType.RefreshToken
                    ),
                    either.Token
                )
                .WaitAsync(either.Token);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return new(ProviderTokenRevocationOutcome.Unavailable);
        }
    }

    // A live consent of the same account would end with this one. The row goes,
    // or stays without its token when a call was made: a flow begun before
    // that call must still find it.
    private async Task<bool> SkipAsync(
        MailboxGrantDatabase database,
        MailboxRevocationRecord row,
        CancellationToken cancellationToken
    )
    {
        bool gone;
        if (row.LastCallUtcTicks is { } called)
        {
            gone = await FinishAsync(database, row, null, row.Attempts, called);
        }
        else
        {
            await using DbContext context = await database.Open(
                cancellationToken
            );
            gone =
                await Mine(context, row).ExecuteDeleteAsync(cancellationToken)
                == 1;
        }
        if (gone)
        {
            MailboxRevocationTelemetry.Tried(row.ProviderId, "kept");
        }
        return gone;
    }

    private async Task ReleaseAsync(
        MailboxGrantDatabase database,
        MailboxRevocationRecord row,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await database.Open(cancellationToken);
        await Mine(context, row)
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            value => value.ClaimedUntilUtcTicks,
                            (long?)null
                        )
                        .SetProperty(
                            value => value.Version,
                            value => value.Version + 1
                        ),
                cancellationToken
            );
    }

    // The next try, or the end after the last one.
    private async Task<bool> FailedAsync(
        MailboxGrantDatabase database,
        MailboxRevocationRecord row,
        int attempts,
        TimeSpan? retryAfter,
        long? called
    )
    {
        if (attempts >= MaximumAttempts)
        {
            logger.LogWarning(
                "A mailbox consent at provider {ProviderId} could not be revoked and may still be in force there.",
                row.ProviderId
            );
            return await FinishAsync(
                database,
                row,
                MailboxGrantOutcome.RevocationAbandoned,
                attempts,
                called
            );
        }
        TimeSpan delay = Backoff(attempts);
        if (retryAfter is { } asked && asked > delay)
        {
            delay = asked > MaximumRetryAfter ? MaximumRetryAfter : asked;
        }
        long next = Now() + delay.Ticks;
        await using (
            DbContext context = await database.Open(CancellationToken.None)
        )
        {
            await Mine(context, row)
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(value => value.Attempts, attempts)
                            .SetProperty(
                                value => value.NextAttemptUtcTicks,
                                next
                            )
                            .SetProperty(
                                value => value.ClaimedUntilUtcTicks,
                                (long?)null
                            )
                            .SetProperty(
                                value => value.LastCallUtcTicks,
                                called
                            )
                            .SetProperty(
                                value => value.Version,
                                value => value.Version + 1
                            ),
                    CancellationToken.None
                );
        }
        MailboxRevocationTelemetry.Tried(row.ProviderId, "retried");
        return false;
    }

    // The token and the subject go with the mark, and the observer hears of it
    // in the same transaction.
    private async Task<bool> FinishAsync(
        MailboxGrantDatabase database,
        MailboxRevocationRecord row,
        MailboxGrantOutcome? outcome,
        int attempts,
        long? called
    )
    {
        long now = Now();
        long version = row.Version + 1;
        bool finished = await database.TransactAsync(
            async (context, again) =>
            {
                if (
                    await Mine(context, row)
                        .ExecuteUpdateAsync(
                            update =>
                                update
                                    .SetProperty(
                                        value => value.Attempts,
                                        attempts
                                    )
                                    .SetProperty(
                                        value => value.ClaimedUntilUtcTicks,
                                        (long?)null
                                    )
                                    .SetProperty(
                                        value => value.LastCallUtcTicks,
                                        called
                                    )
                                    .SetProperty(
                                        value => value.FinishedUtcTicks,
                                        now
                                    )
                                    .SetProperty(
                                        value => value.SubjectKey,
                                        (string?)null
                                    )
                                    .SetProperty(
                                        value => value.ProtectedPayload,
                                        (string?)null
                                    )
                                    .SetProperty(
                                        value => value.Version,
                                        version
                                    ),
                            CancellationToken.None
                        ) != 1
                )
                {
                    return again
                        && await context
                            .Set<MailboxRevocationRecord>()
                            .AnyAsync(
                                value =>
                                    value.Id == row.Id
                                    && value.Version == version
                                    && value.FinishedUtcTicks == now,
                                CancellationToken.None
                            );
                }
                if (outcome is { } known)
                {
                    await scopes.ReportAsync(
                        new(
                            row.ConnectionId,
                            database.Index,
                            row.ProviderId,
                            known
                        ),
                        context,
                        CancellationToken.None
                    );
                }
                return true;
            },
            CancellationToken.None
        );
        if (finished && outcome is { } reported)
        {
            MailboxRevocationTelemetry.Tried(
                row.ProviderId,
                reported switch
                {
                    MailboxGrantOutcome.Revoked => "revoked",
                    MailboxGrantOutcome.RevocationUnsupported => "unsupported",
                    _ => "abandoned",
                }
            );
        }
        return finished;
    }

    // The row under the claim of this node.
    private static IQueryable<MailboxRevocationRecord> Mine(
        DbContext context,
        MailboxRevocationRecord row
    ) =>
        context
            .Set<MailboxRevocationRecord>()
            .Where(value =>
                value.Id == row.Id
                && value.Version == row.Version
                && value.ClaimedUntilUtcTicks == row.ClaimedUntilUtcTicks
            );

    // A consent nobody uses would end at the provider after some months. One
    // whose renewal fails, or is not stored, is left alone for an hour, then
    // longer up to a day, and does not stop the others.
    private async Task RenewIdleAsync(
        MailboxGrantDatabase database,
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        if (options.Value.RenewIdleAfter is not { } idle)
        {
            return;
        }
        IMailConnectionAuthority authority =
            services.GetRequiredService<IMailConnectionAuthority>();
        IMailboxGrantRenewal renewal =
            services.GetRequiredService<IMailboxGrantRenewal>();
        long started = Now();
        long before = started - idle.Ticks;
        HashSet<string> unused = [];
        string after = "";
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Unused[] page;
            await using (
                DbContext context = await database.Open(cancellationToken)
            )
            {
                page = await Idle(context, before)
                    .Where(row => row.KeyHash.CompareTo(after) > 0)
                    .OrderBy(row => row.KeyHash)
                    .Select(row => new Unused(row.KeyHash, row.Version))
                    .Take(Page)
                    .ToArrayAsync(cancellationToken);
            }
            foreach (Unused grant in page)
            {
                unused.Add(grant.Key);
                if (
                    _resting.TryGetValue(
                        (database.Index, grant.Key),
                        out Rest rest
                    )
                    && rest.Version == grant.Version
                    && rest.Until > Now()
                )
                {
                    continue;
                }
                // The next pass goes on with the rest.
                if (IsOver(started))
                {
                    return;
                }
                try
                {
                    await RenewAsync(
                        database,
                        authority,
                        renewal,
                        grant.Key,
                        before,
                        cancellationToken
                    );
                    // Still unused at the next pass when the renewal could not
                    // be stored, or when the host has no such mailbox now.
                    LeaveAlone(database.Index, grant, null);
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !cancellationToken.IsCancellationRequested
                    )
                {
                    LeaveAlone(
                        database.Index,
                        grant,
                        // The consent ended, which the renewal has logged: no
                        // later try follows.
                        error
                            is MailSubmissionException
                            {
                                Failure: MailFailure.AuthenticationRequired,
                            }
                            ? null
                            : error
                    );
                }
            }
            if (page.Length < Page)
            {
                break;
            }
            after = page[^1].Key;
        }
        // Those used, ended or disconnected since.
        foreach ((short? Index, string Key) known in _resting.Keys)
        {
            if (known.Index == database.Index && !unused.Contains(known.Key))
            {
                _resting.TryRemove(known, out _);
            }
        }
    }

    // Only the first failure of a consent is logged.
    private void LeaveAlone(short? index, Unused grant, Exception? error)
    {
        bool again =
            _resting.TryGetValue((index, grant.Key), out Rest last)
            && last.Version == grant.Version;
        int tries = again ? last.Tries + 1 : 1;
        bool warned = again && last.Warned;
        var delay = TimeSpan.FromTicks(
            Math.Min(
                FirstRest.Ticks << Math.Min(tries - 1, 5),
                MaximumRest.Ticks
            )
        );
        _resting[(index, grant.Key)] = new(
            grant.Version,
            tries,
            warned || error is not null,
            Now() + delay.Ticks
        );
        if (error is not null && !warned)
        {
            logger.LogWarning(
                "The renewal of an unused mailbox consent failed with {Failure}; it is tried again in an hour, then less often, without another warning.",
                error is MailSubmissionException known
                    ? known.Failure.ToString()
                    : error.GetType().Name
            );
        }
    }

    private static async Task RenewAsync(
        MailboxGrantDatabase database,
        IMailConnectionAuthority authority,
        IMailboxGrantRenewal renewal,
        string key,
        long before,
        CancellationToken cancellationToken
    )
    {
        // Read again: the renewals before it take time, and in the meantime
        // the mailbox can be disconnected or renewed by another node.
        MailboxGrantRecord? row;
        await using (DbContext context = await database.Open(cancellationToken))
        {
            row = await Idle(context, before)
                .AsNoTracking()
                .SingleOrDefaultAsync(
                    value => value.KeyHash == key,
                    cancellationToken
                );
        }
        if (row is null)
        {
            return;
        }
        foreach (
            MailCapability capability in MailboxCapabilities.Each(
                row.Capabilities
            )
        )
        {
            if (
                await authority.ResolveAsync(
                    row.ConnectionId,
                    database.Index,
                    capability,
                    cancellationToken
                )
                is not null
            )
            {
                await renewal.RenewAsync(
                    EfMailboxGrantStore.Read(row, database.Index),
                    cancellationToken
                );
                return;
            }
        }
    }

    private static IQueryable<MailboxGrantRecord> Idle(
        DbContext context,
        long before
    ) =>
        context
            .Set<MailboxGrantRecord>()
            .Where(row =>
                row.KeyHash != MailboxGrantKey.RowKey
                && row.EndedUtcTicks == null
                && row.RenewedUtcTicks <= before
            );

    // By primary key: a filtered delete over many rows can deadlock on SQL
    // Server.
    private async Task DeleteFinishedAsync(
        MailboxGrantDatabase database,
        CancellationToken cancellationToken
    )
    {
        long before = Now() - MailboxRevocations.Wait.Ticks;
        while (true)
        {
            await using DbContext context = await database.Open(
                cancellationToken
            );
            DbSet<MailboxRevocationRecord> rows =
                context.Set<MailboxRevocationRecord>();
            Guid[] page = await rows.Where(row =>
                    row.FinishedUtcTicks <= before
                    && (
                        row.LastCallUtcTicks == null
                        || row.LastCallUtcTicks <= before
                    )
                )
                .OrderBy(row => row.FinishedUtcTicks)
                .Select(row => row.Id)
                .Take(Page)
                .ToArrayAsync(cancellationToken);
            foreach (Guid id in page)
            {
                await rows.Where(row => row.Id == id)
                    .ExecuteDeleteAsync(cancellationToken);
            }
            if (page.Length < Page)
            {
                return;
            }
        }
    }

    private long Now() => clock.GetUtcNow().UtcTicks;

    private readonly record struct Due(Guid Id, long Version);

    private readonly record struct Unused(string Key, long Version);

    private readonly record struct Rest(
        long Version,
        int Tries,
        bool Warned,
        long Until
    );
}
