using Fabricators.Application.Security;
using Xunit;

namespace Fabricators.Foundation.Tests;

/// <summary>
/// The refresh-family contract, written against <see cref="IUserSessionStore"/>
/// and nothing else, so any adapter can be held to it: derive a fixture, return
/// the implementation from <see cref="CreateStore"/>, and the whole suite runs
/// against it.
///
/// What this proves, and what it does not. It pins the state machine: which
/// outcome each token state yields, which transitions move the counter, which
/// inserts are refused. It does not prove atomicity. Every requirement the port
/// states about transactions and compare-and-set (the redeem CAS over the whole
/// redeemable condition, the version and family gates evaluated with the insert
/// in one transaction, the conditional UPDATE with no preceding liveness query)
/// is invisible to a single-threaded fixture. An adapter written as
/// read-decide-yield-write throughout derives this suite, passes every test, and
/// still rotates one token twice under real interleaving. Closing that needs
/// more than a real store: it needs an engine whose writers genuinely interleave,
/// which SQLite is not (see ConcurrentUserSessionStoreContractTests). A green run
/// here is not a verified CAS, and neither is a green run there.
/// </summary>
public abstract class UserSessionStoreContractTests
{
    protected const string User = "42";

    protected static readonly DateTimeOffset Now = new(
        2026,
        9,
        4,
        12,
        0,
        0,
        TimeSpan.Zero
    );
    protected static readonly Guid Phone = Guid.Parse(
        "8f1b6d1e-0d6d-4a3a-9a1f-1c2d3e4f5a6b"
    );
    protected static readonly Guid Laptop = Guid.Parse(
        "3c7a5f20-9b44-4c18-84e6-7d0e2a9b1c53"
    );

    protected abstract IUserSessionStore CreateStore();

    [Fact]
    public async Task Session_version_starts_at_zero_for_a_user_with_no_revocation()
    {
        IUserSessionStore store = CreateStore();

        Assert.Equal(0, await store.GetSessionVersionAsync(User));
    }

    [Fact]
    public async Task Each_rotation_consumes_its_own_token_and_leaves_the_session_version_alone()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);

        RefreshResult first = await RefreshAsync(
            store,
            Digest('a'),
            Digest('b'),
            Now.AddMinutes(1)
        );
        RefreshResult second = await RefreshAsync(
            store,
            Digest('b'),
            Digest('c'),
            Now.AddMinutes(2)
        );

        Assert.Equal(RefreshRedemptionOutcome.Rotated, first.Outcome);
        Assert.Equal(RefreshRedemptionOutcome.Rotated, second.Outcome);
        Assert.True(second.Persisted);
        Assert.Equal(0, await store.GetSessionVersionAsync(User));
    }

    [Fact]
    public async Task Redeeming_one_token_a_second_time_reports_a_replay()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);

        RefreshRedemption first = await store.TryRedeemAsync(
            Digest('a'),
            Now.AddMinutes(1)
        );
        RefreshRedemption second = await store.TryRedeemAsync(
            Digest('a'),
            Now.AddMinutes(1)
        );

        Assert.Equal(RefreshRedemptionOutcome.Rotated, first.Outcome);
        Assert.Equal(RefreshRedemptionOutcome.Replayed, second.Outcome);
        Assert.NotNull(second.Session);
    }

    [Fact]
    public async Task Replaying_a_rotated_token_revokes_the_whole_family_and_bumps_the_session_version()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);
        await RefreshAsync(store, Digest('a'), Digest('b'), Now.AddMinutes(1));

        RefreshResult replay = await RefreshAsync(
            store,
            Digest('a'),
            Digest('c'),
            Now.AddMinutes(2)
        );

        Assert.Equal(RefreshRedemptionOutcome.Replayed, replay.Outcome);
        Assert.Equal(1, await store.GetSessionVersionAsync(User));

        // The successor the victim still holds died with the family, so the
        // race is not won by whoever refreshes next.
        RefreshResult victim = await RefreshAsync(
            store,
            Digest('b'),
            Digest('d'),
            Now.AddMinutes(3)
        );
        Assert.Equal(RefreshRedemptionOutcome.Rejected, victim.Outcome);
    }

    [Fact]
    public async Task Replaying_a_spent_token_repeatedly_moves_the_session_version_only_once()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);
        await RefreshAsync(store, Digest('a'), Digest('b'), Now.AddMinutes(1));

        for (int attempt = 0; attempt < 5; attempt++)
        {
            RefreshResult replay = await RefreshAsync(
                store,
                Digest('a'),
                Digest('c'),
                Now.AddMinutes(2 + attempt)
            );
            Assert.Equal(RefreshRedemptionOutcome.Replayed, replay.Outcome);
        }

        // One stolen spent token must not be an unbounded lockout lever: every
        // bump would invalidate the access tokens the victim just obtained.
        Assert.Equal(1, await store.GetSessionVersionAsync(User));
    }

    [Fact]
    public async Task A_replay_leaves_the_users_other_families_alive()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);
        await LoginAsync(store, Laptop, Digest('e'), Now);
        await RefreshAsync(store, Digest('a'), Digest('b'), Now.AddMinutes(1));

        await RefreshAsync(store, Digest('a'), Digest('c'), Now.AddMinutes(2));
        RefreshResult laptop = await RefreshAsync(
            store,
            Digest('e'),
            Digest('f'),
            Now.AddMinutes(3)
        );

        Assert.Equal(RefreshRedemptionOutcome.Rotated, laptop.Outcome);
        Assert.True(laptop.Persisted);
    }

    [Fact]
    public async Task A_successor_cannot_be_added_to_a_family_revoked_between_rotation_and_insert()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);

        // The compare-and-set wins, then a logout lands before the successor is
        // persisted. An unconditional insert would resurrect the family here
        // and void the logout outright.
        RefreshRedemption rotated = await store.TryRedeemAsync(
            Digest('a'),
            Now.AddMinutes(1)
        );
        int stale = await store.GetSessionVersionAsync(User);
        await store.RevokeAllAsync(User, Now.AddMinutes(1));
        bool added = await store.TryAddAsync(
            Successor(rotated.Session!, Digest('b'), Now.AddMinutes(1)),
            stale
        );

        Assert.Equal(RefreshRedemptionOutcome.Rotated, rotated.Outcome);
        Assert.False(added);
        Assert.Equal(
            RefreshRedemptionOutcome.Rejected,
            (await store.TryRedeemAsync(Digest('b'), Now.AddMinutes(2))).Outcome
        );
    }

    [Fact]
    public async Task A_login_that_read_a_stale_session_version_loses_to_the_revocation_that_moved_it()
    {
        IUserSessionStore store = CreateStore();

        // "Sign out everywhere" racing a login that already read the counter.
        // The family gate is blind to this: the family is brand new, so it holds
        // no revoked row. Only the version gate refuses the insert.
        int stale = await store.GetSessionVersionAsync(User);
        await store.RevokeAllAsync(User, Now);
        bool added = await store.TryAddAsync(
            new RefreshSessionRecord(
                Digest('a')[..8],
                User,
                Digest('a'),
                Phone,
                Now,
                Now.AddDays(14)
            ),
            stale
        );

        Assert.Equal(0, stale);
        Assert.Equal(1, await store.GetSessionVersionAsync(User));
        Assert.False(added);
        Assert.Equal(
            RefreshRedemptionOutcome.Rejected,
            (await store.TryRedeemAsync(Digest('a'), Now.AddMinutes(1))).Outcome
        );
    }

    [Fact]
    public async Task A_successor_cannot_join_a_dead_family_even_with_a_current_session_version()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);
        await store.RevokeAllAsync(User, Now.AddMinutes(1));

        // The version gate is satisfied on purpose, to isolate the family gate.
        // It covers the revocation whose counter move has already been observed.
        int current = await store.GetSessionVersionAsync(User);
        bool added = await store.TryAddAsync(
            new RefreshSessionRecord(
                Digest('b')[..8],
                User,
                Digest('b'),
                Phone,
                Now.AddMinutes(2),
                Now.AddDays(14)
            ),
            current
        );

        Assert.Equal(1, current);
        Assert.False(added);
    }

    [Fact]
    public async Task The_session_handed_back_is_detached_from_store_state()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);
        RefreshRedemption rotated = await store.TryRedeemAsync(
            Digest('a'),
            Now.AddMinutes(1)
        );

        // Revoking the copy must not revoke the family: the port is the only
        // way to change stored state. Against live state the family gate would
        // then see a revoked row and refuse the successor.
        rotated.Session!.Revoke(Now.AddMinutes(1));

        bool added = await store.TryAddAsync(
            Successor(rotated.Session, Digest('b'), Now.AddMinutes(1)),
            await store.GetSessionVersionAsync(User)
        );

        Assert.True(added);
    }

    [Fact]
    public async Task An_unknown_token_is_rejected_without_moving_the_session_version()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);

        RefreshRedemption redemption = await store.TryRedeemAsync(
            Digest('f'),
            Now.AddMinutes(1)
        );

        Assert.Equal(RefreshRedemptionOutcome.Rejected, redemption.Outcome);
        Assert.Null(redemption.Session);
        Assert.Equal(0, await store.GetSessionVersionAsync(User));
    }

    [Fact]
    public async Task An_expired_token_is_rejected_rather_than_rotated_or_treated_as_a_replay()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);

        RefreshRedemption redemption = await store.TryRedeemAsync(
            Digest('a'),
            Now.AddDays(15)
        );

        Assert.Equal(RefreshRedemptionOutcome.Rejected, redemption.Outcome);
        Assert.Equal(0, await store.GetSessionVersionAsync(User));
    }

    [Fact]
    public async Task A_clock_trailing_the_row_rejects_instead_of_faulting()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);

        // Replica skew must not surface as an exception out of a method whose
        // contract enumerates three outcomes.
        RefreshRedemption redemption = await store.TryRedeemAsync(
            Digest('a'),
            Now.AddMilliseconds(-1)
        );

        Assert.Equal(RefreshRedemptionOutcome.Rejected, redemption.Outcome);
        Assert.Equal(
            RefreshRedemptionOutcome.Rotated,
            (await store.TryRedeemAsync(Digest('a'), Now.AddMinutes(1))).Outcome
        );
    }

    [Fact]
    public async Task Logout_revokes_every_family_and_bumps_the_session_version_once()
    {
        IUserSessionStore store = CreateStore();
        await LoginAsync(store, Phone, Digest('a'), Now);
        await LoginAsync(store, Laptop, Digest('e'), Now);

        int version = await store.RevokeAllAsync(User, Now.AddMinutes(1));

        Assert.Equal(1, version);
        Assert.Equal(1, await store.GetSessionVersionAsync(User));
        Assert.Equal(
            RefreshRedemptionOutcome.Rejected,
            (
                await RefreshAsync(
                    store,
                    Digest('a'),
                    Digest('b'),
                    Now.AddMinutes(2)
                )
            ).Outcome
        );
        Assert.Equal(
            RefreshRedemptionOutcome.Rejected,
            (
                await RefreshAsync(
                    store,
                    Digest('e'),
                    Digest('c'),
                    Now.AddMinutes(2)
                )
            ).Outcome
        );
    }

    [Fact]
    public async Task Logout_still_moves_the_counter_when_no_family_is_live()
    {
        IUserSessionStore store = CreateStore();

        // A role change on a user with nothing live still has to invalidate the
        // access tokens already in flight.
        int version = await store.RevokeAllAsync(User, Now);

        Assert.Equal(1, version);
    }

    /// <summary>
    /// The refresh path a consumer writes on top of the port. A replay goes to
    /// RevokeFamilyAsync and never to RevokeAllAsync, which would reinstate the
    /// lockout oracle on an attacker-driven path.
    /// </summary>
    protected static async Task<RefreshResult> RefreshAsync(
        IUserSessionStore store,
        string presented,
        string successor,
        DateTimeOffset nowUtc
    )
    {
        RefreshRedemption redemption = await store.TryRedeemAsync(
            presented,
            nowUtc
        );
        switch (redemption.Outcome)
        {
            case RefreshRedemptionOutcome.Replayed:
                await store.RevokeFamilyAsync(
                    redemption.Session!.UserId,
                    redemption.Session.Family,
                    nowUtc
                );
                return new RefreshResult(
                    RefreshRedemptionOutcome.Replayed,
                    false
                );

            case RefreshRedemptionOutcome.Rotated:
                int version = await store.GetSessionVersionAsync(
                    redemption.Session!.UserId
                );
                bool added = await store.TryAddAsync(
                    Successor(redemption.Session, successor, nowUtc),
                    version
                );
                return new RefreshResult(
                    RefreshRedemptionOutcome.Rotated,
                    added
                );

            default:
                return new RefreshResult(
                    RefreshRedemptionOutcome.Rejected,
                    false
                );
        }
    }

    protected static async Task<bool> LoginAsync(
        IUserSessionStore store,
        Guid family,
        string tokenHash,
        DateTimeOffset createdUtc
    )
    {
        int version = await store.GetSessionVersionAsync(User);
        return await store.TryAddAsync(
            new RefreshSessionRecord(
                tokenHash[..8],
                User,
                tokenHash,
                family,
                createdUtc,
                createdUtc.AddDays(14)
            ),
            version
        );
    }

    protected static RefreshSessionRecord Successor(
        RefreshSessionRecord consumed,
        string tokenHash,
        DateTimeOffset createdUtc
    ) =>
        new(
            tokenHash[..8],
            consumed.UserId,
            tokenHash,
            consumed.Family,
            createdUtc,
            createdUtc.AddDays(14)
        );

    protected static string Digest(char fill) => new(fill, 64);

    protected sealed record RefreshResult(
        RefreshRedemptionOutcome Outcome,
        bool Persisted
    );
}

/// <summary>The in-memory fixture. A future EF adapter derives the same suite.</summary>
public sealed class InMemoryUserSessionStoreTests
    : UserSessionStoreContractTests
{
    protected override IUserSessionStore CreateStore() =>
        new InMemoryUserSessionStore();

    private sealed class InMemoryUserSessionStore : IUserSessionStore
    {
        private readonly List<RefreshSessionRecord> _sessions = [];
        private readonly Dictionary<string, int> _versions = new(
            StringComparer.Ordinal
        );

        public Task<bool> TryAddAsync(
            RefreshSessionRecord session,
            int expectedSessionVersion,
            CancellationToken cancellationToken = default
        )
        {
            if (Current(session.UserId) != expectedSessionVersion)
            {
                return Task.FromResult(false);
            }

            if (
                _sessions.Any(row =>
                    row.Family == session.Family && row.RevokedUtc is not null
                )
            )
            {
                return Task.FromResult(false);
            }

            _sessions.Add(session);
            return Task.FromResult(true);
        }

        public Task<RefreshRedemption> TryRedeemAsync(
            string tokenHash,
            DateTimeOffset nowUtc,
            CancellationToken cancellationToken = default
        )
        {
            RefreshSessionRecord? session = _sessions.SingleOrDefault(row =>
                row.TokenHash == tokenHash
            );
            if (session is null)
            {
                return Task.FromResult(
                    new RefreshRedemption(
                        RefreshRedemptionOutcome.Rejected,
                        null
                    )
                );
            }

            if (session.TryMarkUsed(nowUtc))
            {
                return Task.FromResult(
                    new RefreshRedemption(
                        RefreshRedemptionOutcome.Rotated,
                        Detach(session)
                    )
                );
            }

            return Task.FromResult(
                session.UsedUtc is not null
                    ? new RefreshRedemption(
                        RefreshRedemptionOutcome.Replayed,
                        Detach(session)
                    )
                    : new RefreshRedemption(
                        RefreshRedemptionOutcome.Rejected,
                        null
                    )
            );
        }

        public Task<int> GetSessionVersionAsync(
            string userId,
            CancellationToken cancellationToken = default
        ) => Task.FromResult(Current(userId));

        public Task<int> RevokeFamilyAsync(
            string userId,
            Guid family,
            DateTimeOffset revokedUtc,
            CancellationToken cancellationToken = default
        ) =>
            Task.FromResult(
                Revoke(
                    row => row.UserId == userId && row.Family == family,
                    userId,
                    revokedUtc,
                    always: false
                )
            );

        public Task<int> RevokeAllAsync(
            string userId,
            DateTimeOffset revokedUtc,
            CancellationToken cancellationToken = default
        ) =>
            Task.FromResult(
                Revoke(
                    row => row.UserId == userId,
                    userId,
                    revokedUtc,
                    always: true
                )
            );

        /// <summary>
        /// The port requires a detached snapshot, so the fixture must not hand
        /// back the element it holds. Rebuilt through the public transitions in
        /// the only order they permit.
        /// </summary>
        private static RefreshSessionRecord Detach(RefreshSessionRecord row)
        {
            RefreshSessionRecord copy = new(
                row.Id,
                row.UserId,
                row.TokenHash,
                row.Family,
                row.CreatedUtc,
                row.ExpiresUtc
            );
            if (row.UsedUtc is DateTimeOffset used)
            {
                copy.TryMarkUsed(used);
            }

            if (row.RevokedUtc is DateTimeOffset revoked)
            {
                copy.Revoke(revoked);
            }

            return copy;
        }

        private int Current(string userId) =>
            _versions.TryGetValue(userId, out int version) ? version : 0;

        private int Revoke(
            Func<RefreshSessionRecord, bool> predicate,
            string userId,
            DateTimeOffset revokedUtc,
            bool always
        )
        {
            RefreshSessionRecord[] transitioned = _sessions
                .Where(predicate)
                .Where(static row => row.RevokedUtc is null)
                .ToArray();
            foreach (RefreshSessionRecord row in transitioned)
            {
                row.Revoke(revokedUtc);
            }

            if (transitioned.Length == 0 && !always)
            {
                return Current(userId);
            }

            int next = Current(userId) + 1;
            _versions[userId] = next;
            return next;
        }
    }
}
