using System.Globalization;
using Fabricators.Application.Security;
using Xunit;

namespace Fabricators.Foundation.Tests;

/// <summary>
/// The half of the contract a single-threaded fixture cannot reach.
///
/// <see cref="UserSessionStoreContractTests"/> says so itself: it pins the state
/// machine and is blind to atomicity, and an adapter written read-decide-write
/// throughout passes all of it while rotating one token twice under real
/// interleaving. These three tests drive the store from parallel tasks and assert
/// the invariants that only survive a genuine compare-and-set. They live in a
/// layer of their own so every storage-backed adapter, not just the SQLite one,
/// is held to them.
///
/// Each one targets a distinct defect: read-decide-write on redeem, a family
/// gate tested before the insert rather than with it, and a liveness query
/// preceding the family revocation.
///
/// How much they actually catch depends entirely on the engine underneath, and
/// on SQLite the answer is measured and small. Microsoft.Data.Sqlite opens every
/// transaction as BEGIN IMMEDIATE, which on a shared-cache in-memory database is
/// mutually exclusive database-wide from BEGIN to COMMIT. The racers therefore do
/// not interleave inside the store, they queue at BEGIN, and every defect that
/// lives inside a transaction is invisible. Measured by mutation: an adapter
/// written read-decide-write throughout, with no counter lock and a liveness
/// query before the revocation, passes 17 of these 18 tests. The one it fails is
/// the redeem defect in its non-transactional form, which is the only mutant that
/// steps outside the transaction at all. Raising Racers or Rounds does not move
/// this; the engine does.
///
/// So on SQLite these tests prove one thing: that the store does not step outside
/// its transaction. Proving the compare-and-set itself needs an engine with real
/// concurrent writers, which means PostgreSQL or SQL Server in CI.
/// </summary>
public abstract class ConcurrentUserSessionStoreContractTests
    : UserSessionStoreContractTests
{
    private const int Racers = 8;
    private const int Rounds = 4;

    [Fact]
    public async Task Only_one_of_many_parallel_redemptions_of_one_token_rotates_it()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);

        RefreshRedemption[] outcomes = await RaceAsync(_ =>
            store.TryRedeemAsync(Digest('a'), Now.AddMinutes(1))
        );

        // Exactly one rotation is the whole invariant: a second one hands out two
        // successors for one token, and the family can then never tell a theft
        // from its own bookkeeping. The losers are deliberately not pinned to one
        // outcome. A loser whose compare-and-set fails before the winner commits
        // reads an unused row and answers Rejected, while one that fails after
        // reads a used row and answers Replayed. Both are correct, and asserting
        // either would be asserting a scheduling accident.
        Assert.Equal(
            1,
            outcomes.Count(outcome =>
                outcome.Outcome == RefreshRedemptionOutcome.Rotated
            )
        );
    }

    [Fact]
    public async Task A_login_racing_sign_out_everywhere_never_leaves_a_live_session()
    {
        IUserSessionStore store = CreateStore();

        // Rounds for the same reason as the family race below: the invariant
        // holds every time, but the defect only shows when a login reads the
        // counter before the revocation commits, and one round can miss it.
        for (int round = 0; round < Rounds; round++)
        {
            int stale = await store.GetSessionVersionAsync(User);
            int seed = round * (Racers + 1);

            await RaceAsync(
                index =>
                    index < Racers
                        ? store.TryAddAsync(
                            new RefreshSessionRecord(
                                Racer(seed + index)[..8],
                                User,
                                Racer(seed + index),
                                Guid.NewGuid(),
                                Now,
                                Now.AddDays(14)
                            ),
                            stale
                        )
                        : Discard(store.RevokeAllAsync(User, Now)),
                Racers + 1
            );

            // Two orderings are permitted and no third is. Either the insert lost
            // the version gate and never happened, or it committed first and the
            // revocation stamped the row it found. A gate tested and then
            // abandoned before the insert produces the third: a live session in a
            // user who just signed out everywhere.
            for (int index = 0; index < Racers; index++)
            {
                Assert.Equal(
                    RefreshRedemptionOutcome.Rejected,
                    (
                        await store.TryRedeemAsync(
                            Racer(seed + index),
                            Now.AddMinutes(1)
                        )
                    ).Outcome
                );
            }

            Assert.Equal(round + 1, await store.GetSessionVersionAsync(User));
        }
    }

    [Fact]
    public async Task Parallel_family_revocations_move_the_session_version_exactly_once()
    {
        IUserSessionStore store = CreateStore();

        // Repeated over fresh families on purpose. One row can transition from
        // unrevoked to revoked once, so the counter may move once however many
        // callers arrive together, and that is true of every round regardless of
        // interleaving: rounds cost a correct adapter nothing. They matter
        // because the defect is not equally certain. An adapter that asks whether
        // the family is live and then writes only over-bumps when two callers get
        // past the question before either answers it, and a single round loses
        // that race often enough to report a clean run on a broken store. A
        // single spent token driving the counter up on every presentation is an
        // unbounded lockout lever, so one round of evidence is not enough.
        for (int round = 0; round < Rounds; round++)
        {
            Guid family = Guid.NewGuid();
            Assert.True(await LoginAsync(store, family, Racer(round), Now));

            int[] versions = await RaceAsync(_ =>
                store.RevokeFamilyAsync(User, family, Now.AddMinutes(1))
            );

            Assert.Equal(round + 1, await store.GetSessionVersionAsync(User));
            Assert.All(versions, version => Assert.Equal(round + 1, version));
        }
    }

    /// <summary>
    /// Releases every racer from one gate rather than letting Task.Run stagger
    /// them. Without it the tasks start microseconds apart, each spends a round
    /// trip or two inside the store before its first write, and the earliest one
    /// commits before the rest have read: an adapter that reads and then writes
    /// gets away with it not because it is safe but because nothing overlapped.
    /// </summary>
    private static async Task<TResult[]> RaceAsync<TResult>(
        Func<int, Task<TResult>> racer,
        int count = Racers
    )
    {
        TaskCompletionSource gate = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task<TResult>[] running = Enumerable
            .Range(0, count)
            .Select(index =>
                Task.Run(async () =>
                {
                    await gate.Task;
                    return await racer(index);
                })
            )
            .ToArray();
        gate.SetResult();
        return await Task.WhenAll(running);
    }

    private static async Task<bool> Discard(Task<int> revocation)
    {
        await revocation;
        return false;
    }

    /// <summary>A distinct 64-character lowercase digest, and a distinct id in its first eight.</summary>
    private static string Racer(int index) =>
        index.ToString("x2", CultureInfo.InvariantCulture)
        + new string('c', 62);
}
