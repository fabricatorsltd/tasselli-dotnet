using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Security;

namespace Tasselli.Infrastructure.Security.Persistence;

/// <summary>
/// The refresh-family store over EF Core. Every decision the port describes as a
/// compare-and-set is one, expressed as a conditional set-based UPDATE whose
/// affected count is the decision: no path reads a row, decides in memory, and
/// writes back.
///
/// One ordering rule holds the whole thing together, and it is invisible in any
/// single statement. Both revocation paths and <see cref="TryAddAsync"/> take the
/// counter row's write lock as their first statement, before touching a session
/// row. Reversed, a revocation could stamp the family rows, block on the counter,
/// and let a login that read the old version insert a live row into the family it
/// just killed. The counter row is therefore the per-user serialisation point,
/// which is also why the no-op looking counter UPDATE at the top of
/// <see cref="RevokeAsync"/> is load-bearing and must not be optimised away.
/// A useful side effect on providers that promote a transaction's first write to
/// an exclusive lock: the transaction never has to upgrade a read lock, so the
/// classic deferred-upgrade deadlock cannot arise here.
///
/// <see cref="TryRedeemAsync"/> is the deliberate exception. It neither reads nor
/// writes the counter, so it takes no counter lock and rotations on one user do
/// not serialise against each other. Its own compare-and-set is over the whole
/// redeemable condition, so a row revoked between resolution and update is never
/// rotated. Before it, one read by token hash rejects a row whose stored user id
/// is not the lowercase "D" text revocation matches; user ids never change, so
/// nothing the write trusts is decided by that read.
/// </summary>
public sealed class EfUserSessionStore<TContext>(
    IDbContextFactory<TContext> factory,
    Func<TContext, DbSet<RefreshSessionRecord>> sessionSetSelector,
    Func<TContext, DbSet<UserSessionCounter>> counterSetSelector) : IUserSessionStore
    where TContext : DbContext
{
    public async Task<bool> TryAddAsync(
        RefreshSessionRecord session,
        int expectedSessionVersion,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        await EnsureCounterAsync(session.UserId, cancellationToken);

        return await ExecuteAsync(
            async context =>
            {
                // The version gate and the counter lock in one statement: the
                // WHERE is the compare, and re-asserting the value the WHERE
                // pinned is the set. Zero affected rows means a revocation moved
                // the counter after the caller read it, so the login loses.
                int claimed = await counterSetSelector(context)
                    .Where(counter => counter.UserId == session.UserId
                        && counter.Version == expectedSessionVersion)
                    .ExecuteUpdateAsync(
                        setters => setters.SetProperty(
                            static counter => counter.Version,
                            expectedSessionVersion),
                        cancellationToken);
                if (claimed == 0)
                {
                    return false;
                }

                // The family gate, evaluated with the insert in the same
                // transaction. It covers what the version gate cannot: a
                // successor landing in a family whose revocation did not move the
                // counter, because the counter had already moved. Any revocation
                // still in flight is blocked on the counter row above, so this
                // read cannot miss one.
                DbSet<RefreshSessionRecord> sessions = sessionSetSelector(context);
                bool familyRevoked = await sessions.AnyAsync(
                    row => row.Family == session.Family && row.RevokedUtc != null,
                    cancellationToken);
                if (familyRevoked)
                {
                    return false;
                }

                await sessions.AddAsync(session, cancellationToken);
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken);
    }

    public async Task<RefreshRedemption> TryRedeemAsync(
        string tokenHash,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken = default) =>
        await ExecuteAsync(
            async context =>
            {
                DbSet<RefreshSessionRecord> sessions = sessionSetSelector(context);

                // A row whose stored user id is not the lowercase "D" text reads
                // as Guid.Empty (UserIdText): revocation cannot reach it, so it
                // is rejected before anything is consumed.
                RefreshSessionRecord? stored = await sessions
                    .AsNoTracking()
                    .FirstOrDefaultAsync(candidate => candidate.TokenHash == tokenHash, cancellationToken);
                if (stored is not null && stored.UserId == Guid.Empty)
                {
                    return new RefreshRedemption(RefreshRedemptionOutcome.Rejected, null);
                }

                // The compare-and-set is over the whole redeemable condition and
                // not over the used flag alone, so a row revoked or expired
                // between resolution and update is never rotated. The clock
                // trailing the row's creation denies rather than throws, which is
                // the fail-closed answer under replica skew and the same answer
                // RefreshSessionRecord.IsRedeemable gives.
                int consumed = await sessions
                    .Where(row => row.TokenHash == tokenHash
                        && row.UsedUtc == null
                        && row.RevokedUtc == null
                        && row.CreatedUtc <= nowUtc
                        && row.ExpiresUtc > nowUtc)
                    .ExecuteUpdateAsync(
                        setters => setters.SetProperty(static row => row.UsedUtc, nowUtc),
                        cancellationToken);

                // Read back untracked, so what the caller gets is a detached
                // snapshot it cannot use to change stored state. Resolution by
                // hash alone is only unambiguous because the configuration makes
                // the hash unique.
                RefreshSessionRecord? row = await sessions
                    .AsNoTracking()
                    .FirstOrDefaultAsync(candidate => candidate.TokenHash == tokenHash, cancellationToken);
                if (consumed > 0)
                {
                    return new RefreshRedemption(RefreshRedemptionOutcome.Rotated, row);
                }

                // Unknown, expired and revoked collapse into Rejected on purpose.
                // Only a row that is present and used is a replay.
                return row?.UsedUtc is not null
                    ? new RefreshRedemption(RefreshRedemptionOutcome.Replayed, row)
                    : new RefreshRedemption(RefreshRedemptionOutcome.Rejected, null);
            },
            cancellationToken);

    public async Task<int> GetSessionVersionAsync(
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
        return await CurrentVersionAsync(context, userId, cancellationToken);
    }

    public Task<int> RevokeFamilyAsync(
        Guid userId,
        Guid family,
        DateTimeOffset revokedUtc,
        CancellationToken cancellationToken = default) =>
        RevokeAsync(userId, family, revokedUtc, unconditionalBump: false, cancellationToken);

    public Task<int> RevokeAllAsync(
        Guid userId,
        DateTimeOffset revokedUtc,
        CancellationToken cancellationToken = default) =>
        RevokeAsync(userId, family: null, revokedUtc, unconditionalBump: true, cancellationToken);

    private async Task<int> RevokeAsync(
        Guid userId,
        Guid? family,
        DateTimeOffset revokedUtc,
        bool unconditionalBump,
        CancellationToken cancellationToken)
    {
        await EnsureCounterAsync(userId, cancellationToken);

        return await ExecuteAsync(
            async context =>
            {
                DbSet<UserSessionCounter> counters = counterSetSelector(context);

                // Take the counter's write lock before stamping any row. This
                // looks like a write that changes nothing, and that is exactly
                // what it is for: it makes a concurrent TryAddAsync wait here
                // instead of slipping a live row into the family between the
                // stamp below and the bump that follows it.
                await counters
                    .Where(counter => counter.UserId == userId)
                    .ExecuteUpdateAsync(
                        setters => setters.SetProperty(
                            static counter => counter.Version,
                            static counter => counter.Version),
                        cancellationToken);

                IQueryable<RefreshSessionRecord> live = sessionSetSelector(context)
                    .Where(row => row.UserId == userId && row.RevokedUtc == null);
                if (family is Guid named)
                {
                    live = live.Where(row => row.Family == named);
                }

                // One conditional UPDATE whose affected count is the decision.
                // A liveness query followed by a write would reintroduce the race
                // this is meant to close, and would let one spent token be
                // replayed forever to drive the counter up. The stamp is raised
                // to a row's own creation instant when it trails it, matching
                // RefreshSessionRecord.Revoke: a revocation may fail on nothing,
                // least of all a clock.
                int transitioned = await live.ExecuteUpdateAsync(
                    setters => setters.SetProperty(
                        static row => row.RevokedUtc,
                        row => row.CreatedUtc > revokedUtc ? row.CreatedUtc : revokedUtc),
                    cancellationToken);

                if (transitioned > 0 || unconditionalBump)
                {
                    await counters
                        .Where(counter => counter.UserId == userId)
                        .ExecuteUpdateAsync(
                            setters => setters.SetProperty(
                                static counter => counter.Version,
                                static counter => counter.Version + 1),
                            cancellationToken);
                }

                return await CurrentVersionAsync(context, userId, cancellationToken);
            },
            cancellationToken);
    }

    /// <summary>
    /// Creates the counter row if it is missing, in its own transaction and
    /// before the caller's. Whether the row exists is not a decision the store
    /// ever makes: its value is only read and written under the lock taken above,
    /// so losing this race is harmless and the loser simply finds the row there.
    /// Doing it inside the caller's transaction would let a unique-key violation
    /// poison a transaction that is about to do real work.
    /// </summary>
    private async Task EnsureCounterAsync(Guid userId, CancellationToken cancellationToken)
    {
        await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
        DbSet<UserSessionCounter> counters = counterSetSelector(context);
        if (await counters.AnyAsync(counter => counter.UserId == userId, cancellationToken))
        {
            return;
        }

        try
        {
            await counters.AddAsync(new UserSessionCounter(userId), cancellationToken);
            await context.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            // Only the lost insert race is benign, and the way to tell them
            // apart is to look. A row present now means a concurrent caller won,
            // which is the outcome wanted. A row still absent means the insert
            // genuinely failed, and swallowing that would leave the counter
            // missing: every later revocation would update nothing and report
            // success for a revocation that never happened, which is the one
            // operation this port says may not fail silently.
            await using TContext verify = await factory.CreateDbContextAsync(cancellationToken);
            if (!await counterSetSelector(verify)
                    .AsNoTracking()
                    .AnyAsync(counter => counter.UserId == userId, cancellationToken))
            {
                throw;
            }
        }
    }

    /// <summary>A user with no recorded revocation is version 0, with no row to show for it.</summary>
    private async Task<int> CurrentVersionAsync(
        TContext context,
        Guid userId,
        CancellationToken cancellationToken) =>
        await counterSetSelector(context)
            .AsNoTracking()
            .Where(counter => counter.UserId == userId)
            .Select(static counter => counter.Version)
            .FirstOrDefaultAsync(cancellationToken);

    /// <summary>
    /// One retryable transaction per operation, on one context and therefore one
    /// connection.
    ///
    /// An explicit transaction rather than the ambient <c>TransactionScope</c>
    /// <see cref="EfApiConsumerStore{TContext}"/> uses: Microsoft.Data.Sqlite has
    /// no System.Transactions support and answers an ambient scope with
    /// <c>AmbientTransactionWarning</c>, which would leave every statement here
    /// committing on its own and quietly void every compare-and-set in this
    /// class. Nothing here needs a scope's ability to span connections anyway.
    ///
    /// The isolation level is left to the provider, deliberately. Raising it
    /// would need the relational package this one does not reference, and none of
    /// these operations depends on it: correctness rests on the exclusive lock the
    /// counter UPDATE takes, and a write lock is held to commit at every
    /// isolation level. Read committed is enough precisely because no decision
    /// here is made from a read that a later write then trusts.
    ///
    /// That reasoning is against SQL Server and PostgreSQL, and it is not a claim
    /// about every provider. The version gate in TryAddAsync assigns the value its
    /// own WHERE pinned, so the statement matches a row without changing it, and a
    /// provider that reports rows changed rather than rows matched (MySqlConnector
    /// with UseAffectedRows=true) reads that as zero and fails every login and
    /// every rotation closed. Supporting such a provider means making that gate a
    /// real write, not relaxing the gate.
    /// </summary>
    private async Task<TResult> ExecuteAsync<TResult>(
        Func<TContext, Task<TResult>> operation,
        CancellationToken cancellationToken)
    {
        await using TContext strategyContext = await factory.CreateDbContextAsync(cancellationToken);
        IExecutionStrategy strategy = strategyContext.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync(cancellationToken);
            TResult result = await operation(context);
            await transaction.CommitAsync(cancellationToken);
            return result;
        });
    }
}
