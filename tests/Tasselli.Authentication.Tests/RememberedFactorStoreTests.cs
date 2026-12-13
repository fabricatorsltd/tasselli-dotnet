using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;
using AuditRow = (
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditRecord Event,
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditAccessRecord Detail
);

namespace Tasselli.Integrations.Tests;

// The remembered factor store of RFC 0002: the table, the cap under the
// account claim, the revocation that wins over a use, the audit rows and
// their chain, the purge.
public sealed partial class RememberedFactorStoreTests
{
    private const string Zone = "office";
    private static readonly string Fingerprint = new('f', 64);

    [Fact]
    public Task SqliteAGrantRoundTripsAndItsIssueIsAudited() =>
        RoundTripAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAGrantRoundTripsAndItsIssueIsAudited() =>
        RoundTripAsync(postgres: true);

    [Fact]
    public Task SqliteTheCapEvictsTheOldestLiveGrant() =>
        CapAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheCapEvictsTheOldestLiveGrant() =>
        CapAsync(postgres: true);

    [Fact]
    public Task SqliteConcurrentIssuesAtTheCapKeepTheCap() =>
        ConcurrentCapAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentIssuesAtTheCapKeepTheCap() =>
        ConcurrentCapAsync(postgres: true);

    [Fact]
    public Task SqliteARevocationThatCommitsFirstWinsOverAUse() =>
        RevokeRacingUseAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARevocationThatCommitsFirstWinsOverAUse() =>
        RevokeRacingUseAsync(postgres: true);

    [Fact]
    public Task SqliteRevokingAllCountsTheLiveGrantsAndWritesOneRow() =>
        RevokeAllAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRevokingAllCountsTheLiveGrantsAndWritesOneRow() =>
        RevokeAllAsync(postgres: true);

    [Fact]
    public Task SqliteARejectionNamesItsReasonInTheAccessChain() =>
        RejectedAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARejectionNamesItsReasonInTheAccessChain() =>
        RejectedAsync(postgres: true);

    [Fact]
    public Task SqliteThePurgeDeletesRowsThirtyDaysAfterExpiryOrRevocation() =>
        PurgeAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresThePurgeDeletesRowsThirtyDaysAfterExpiryOrRevocation() =>
        PurgeAsync(postgres: true);

    [Fact]
    public async Task AnIssueThatCannotBeStoredIsRefusedBeforeAnyWrite()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        RememberedFactorIssue good = Issue(f.Subject, "s", now);

        foreach (
            RememberedFactorIssue bad in new[]
            {
                good with
                {
                    SecretHash = "short",
                },
                good with
                {
                    SecretHash = new string('A', 64),
                },
                good with
                {
                    ZoneFingerprint = "",
                },
                good with
                {
                    Method = StrongAuthenticationMethods.Recovery,
                },
                good with
                {
                    Method =
                        StrongAuthenticationMethods.Totp
                        | StrongAuthenticationMethods.Passkey,
                },
                good with
                {
                    MaximumPerSubject = 0,
                },
                good with
                {
                    ExpiresAt = now,
                },
                good with
                {
                    ZoneId = " ",
                },
            }
        )
        {
            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    store.IssueAsync(bad, now)
                );
            Assert.Equal("Authentication.InvalidInput", error.Code);
        }
        var stranger = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("nobody")
        );
        StrongAuthenticationException missing =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                store.IssueAsync(Issue(stranger, "s2", now), now)
            );
        Assert.Equal("Authentication.InvalidSession", missing.Code);
        Assert.Equal(0, await CountAsync(f));
        Assert.Empty(await RowsAsync(f));
    }

    [Fact]
    public async Task AHashThatIsNotLowercaseHexFindsNothing()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        RememberedFactorIssue issue = Issue(
            f.Subject,
            "s",
            f.Clock.GetUtcNow()
        );
        await store.IssueAsync(issue, f.Clock.GetUtcNow());

        Assert.NotNull(await store.FindAsync(issue.SecretHash));
        Assert.Null(await store.FindAsync(issue.SecretHash.ToUpperInvariant()));
        Assert.Null(await store.FindAsync(issue.SecretHash[..63]));
        Assert.Null(await store.FindAsync(""));
        Assert.Null(await store.FindAsync(new string('0', 64)));
        Assert.Null(await store.FindByIdAsync(Guid.NewGuid()));
    }

    [Fact]
    public async Task ARepeatedSecretHashIsRefusedAndLeavesNoRowOrAuditEvent()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        await store.IssueAsync(Issue(f.Subject, "same", now), now);

        await Assert.ThrowsAsync<DbUpdateException>(() =>
            store.IssueAsync(Issue(f.Subject, "same", now), now)
        );

        Assert.Equal(1, await CountAsync(f));
        Assert.Single(await RowsAsync(f));
    }

    [Fact]
    public async Task ARecordedUseOrRejectionOrRevocationNeedsALiveGrantOfThatSubject()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        RememberedFactorGrant grant = await store.IssueAsync(
            Issue(f.Subject, "s", now),
            now
        );
        var other = new AuthenticationSubject("cloud", TestUserIds.Of("u2"));

        // Another subject's claim on the grant, an expired grant and a grant
        // that does not exist are not used and are not revoked.
        Assert.False(
            await store.RecordUsedAsync(grant with { Subject = other }, now)
        );
        Assert.False(
            await store.RevokeAsync(grant with { Subject = other }, now)
        );
        Assert.False(await store.RecordUsedAsync(grant, grant.ExpiresAt));
        Assert.False(
            await store.RecordUsedAsync(grant with { Id = Guid.NewGuid() }, now)
        );
        Assert.False(
            await store.RevokeAsync(grant with { Id = Guid.NewGuid() }, now)
        );
        Assert.Single(await RowsAsync(f));

        Assert.True(await store.RecordUsedAsync(grant, now.AddMinutes(1)));
        Assert.True(await store.RevokeAsync(grant, now.AddMinutes(2)));
        Assert.False(await store.RevokeAsync(grant, now.AddMinutes(3)));
        Assert.False(await store.RecordUsedAsync(grant, now.AddMinutes(4)));
        RememberedFactorGrant revoked = (await store.FindByIdAsync(grant.Id))!;
        Assert.Equal(now.AddMinutes(2), revoked.RevokedAt);
        Assert.Equal(
            [
                "Authentication.RememberedFactorIssued",
                "Authentication.RememberedFactorUsed",
                "Authentication.RememberedFactorRevoked",
            ],
            (await RowsAsync(f)).Select(row => row.Event.EventCode)
        );
        await SealedAndValidAsync(f);
    }

    [Fact]
    public async Task ARejectionReasonOfNoneIsRefused()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        RememberedFactorGrant grant = await store.IssueAsync(
            Issue(f.Subject, "s", now),
            now
        );

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            store.RecordRejectedAsync(
                grant,
                RememberedFactorRejection.None,
                now
            )
        );
        Assert.Single(await RowsAsync(f));
    }

    [Fact]
    public void TheRecordHidesItsValuesAndTheIssueHidesItsHash()
    {
        var record = new RememberedFactorRecord { SecretHash = "h" };
        RememberedFactorIssue issue = Issue(
            new AuthenticationSubject("cloud", TestUserIds.Of("u1")),
            "secret",
            DateTimeOffset.UnixEpoch
        );

        Assert.Equal("[remembered factor record]", record.ToString());
        Assert.DoesNotContain(
            issue.SecretHash,
            issue.ToString(),
            StringComparison.Ordinal
        );
    }

    private static async Task RoundTripAsync(bool postgres)
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(postgres);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        RememberedFactorIssue issue = Issue(f.Subject, "device-1", now);

        RememberedFactorGrant grant = await store.IssueAsync(issue, now);

        Assert.NotEqual(Guid.Empty, grant.Id);
        Assert.Equal(f.Subject, grant.Subject);
        Assert.Equal(
            (
                Zone,
                Fingerprint,
                StrongAuthenticationMethods.Totp,
                now,
                now.AddDays(7),
                3L,
                4L,
                now,
                (DateTimeOffset?)null
            ),
            (
                grant.ZoneId,
                grant.ZoneFingerprint,
                grant.Method,
                grant.FactorVerifiedAt,
                grant.ExpiresAt,
                grant.SecurityVersion,
                grant.CredentialVersion,
                grant.CreatedAt,
                grant.RevokedAt
            )
        );
        Assert.Equal(grant, await store.FindAsync(issue.SecretHash));
        Assert.Equal(grant, await store.FindByIdAsync(grant.Id));
        Assert.Null(await store.FindAsync(new string('0', 64)));
        await using (RememberedContext context = f.CreateDbContext())
        {
            // Only the hash is stored, never anything the caller keeps secret.
            RememberedFactorRecord row = await context
                .Set<RememberedFactorRecord>()
                .AsNoTracking()
                .SingleAsync();
            Assert.Equal(issue.SecretHash, row.SecretHash);
            Assert.Equal(
                AuthenticationRules.SubjectKey(f.Subject),
                row.AccountKey
            );
            Assert.Equal((int)StrongAuthenticationMethods.Totp, row.Method);
        }

        AuditRow issued = Assert.Single(await RowsAsync(f));
        Assert.Equal(
            "Authentication.RememberedFactorIssued",
            issued.Event.EventCode
        );
        Assert.Equal(
            AuthenticationRules.SubjectKey(f.Subject),
            issued.Event.AccountKey
        );
        Assert.Equal(
            AuthenticationRules.Hash("cloud"),
            issued.Event.AuthorityHash
        );
        Assert.Equal(now.UtcTicks, issued.Event.OccurredUtcTicks);
        Assert.Equal(
            ("remembered-issued", Zone, (string?)null),
            (issued.Detail.Kind, issued.Detail.ZoneId, issued.Detail.Reason)
        );
        Assert.Null(issued.Detail.Change);
        Assert.NotNull(await f.ChainAsync(issued.Event.Id));

        // A use and a revocation, each with its detail row.
        Assert.True(await store.RecordUsedAsync(grant, now.AddMinutes(1)));
        Assert.True(await store.RevokeAsync(grant, now.AddMinutes(2)));
        AuditRow[] rows = [.. await RowsAsync(f)];
        Assert.Equal(
            [
                ("Authentication.RememberedFactorIssued", "remembered-issued"),
                ("Authentication.RememberedFactorUsed", "remembered-used"),
                (
                    "Authentication.RememberedFactorRevoked",
                    "remembered-revoked"
                ),
            ],
            rows.Select(row => (row.Event.EventCode, row.Detail.Kind))
        );
        Assert.All(rows, row => Assert.Equal(Zone, row.Detail.ZoneId));
        Assert.Equal(
            [now, now.AddMinutes(1), now.AddMinutes(2)],
            rows.Select(row => new DateTimeOffset(
                row.Event.OccurredUtcTicks,
                TimeSpan.Zero
            ))
        );
        foreach (AuditRow row in rows)
        {
            Assert.NotNull(await f.ChainAsync(row.Event.Id));
        }
        await SealedAndValidAsync(f);
    }

    private static async Task CapAsync(bool postgres)
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(postgres);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset start = f.Clock.GetUtcNow();
        var grants = new RememberedFactorGrant[4];
        for (int i = 0; i < 3; i++)
        {
            DateTimeOffset at = start.AddMinutes(i);
            grants[i] = await store.IssueAsync(
                Issue(f.Subject, "d" + i, at, 3),
                at
            );
        }

        // The fourth takes the place of the oldest.
        DateTimeOffset fourth = start.AddMinutes(3);
        grants[3] = await store.IssueAsync(
            Issue(f.Subject, "d3", fourth, 3),
            fourth
        );
        Assert.Null(await store.FindByIdAsync(grants[0].Id));
        Assert.Equal(
            new[] { grants[1].Id, grants[2].Id, grants[3].Id }.Order(),
            (await GrantIdsAsync(f)).Order()
        );
        // The evicted grant is audited as revoked, with its zone.
        Assert.Single(await RowsAsync(f), row =>
            row.Detail.Kind == "remembered-revoked" && row.Detail.ZoneId == Zone
        );

        // A revoked grant does not count against the cap: the next issue
        // evicts nothing and the revoked row stays for the purge.
        Assert.True(await store.RevokeAsync(grants[2], fourth.AddMinutes(1)));
        RememberedFactorGrant fifth = await store.IssueAsync(
            Issue(f.Subject, "d4", fourth.AddMinutes(2), 3),
            fourth.AddMinutes(2)
        );
        Assert.Equal(4, await CountAsync(f));
        Assert.NotNull(await store.FindByIdAsync(grants[1].Id));
        Assert.NotNull((await store.FindByIdAsync(grants[2].Id))!.RevokedAt);

        // An expired grant does not count either.
        DateTimeOffset late = grants[1].ExpiresAt.AddMinutes(1);
        RememberedFactorGrant sixth = await store.IssueAsync(
            Issue(f.Subject, "d5", late, 3),
            late
        );
        Assert.NotNull(await store.FindByIdAsync(grants[1].Id));
        Assert.NotNull(await store.FindByIdAsync(fifth.Id));
        Assert.NotNull(await store.FindByIdAsync(sixth.Id));

        // The cap is per account.
        var other = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("user-2")
        );
        await SeedAsync(f, other);
        await store.IssueAsync(Issue(other, "o1", late, 1), late);
        Assert.Equal(1, await CountOfAsync(f, other));
        Assert.NotNull(await store.FindByIdAsync(sixth.Id));
    }

    private static async Task ConcurrentCapAsync(bool postgres)
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(postgres);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        // Every writer pauses after it read the live grants until all eight
        // have, so without the claim they all see the same count.
        using var gate = new OverlapGate(8);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(
            new GatedFactory(
                new DbContextOptionsBuilder<RememberedContext>(f.Options)
                    .AddInterceptors(gate)
                    .Options
            ),
            f
        );
        DateTimeOffset start = f.Clock.GetUtcNow();

        RememberedFactorGrant[] grants = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(i =>
                    Task.Run(() =>
                    {
                        DateTimeOffset at = start.AddSeconds(i);
                        return store.IssueAsync(
                            Issue(f.Subject, "device-" + i, at, 3),
                            at
                        );
                    })
                )
        );

        Assert.Equal(8, grants.Select(grant => grant.Id).Distinct().Count());
        Assert.Equal(3, await CountAsync(f));
        // Every survivor is one of the grants that were handed out.
        Assert.All(await GrantIdsAsync(f), id =>
            Assert.Contains(id, grants.Select(grant => grant.Id))
        );
        Assert.Equal(
            8,
            (await RowsAsync(f)).Count(row =>
                row.Detail.Kind == "remembered-issued"
            )
        );
        await SealedAndValidAsync(f);
    }

    private static async Task RevokeRacingUseAsync(bool postgres)
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(postgres);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();

        // A revocation that committed before the use: nothing is written.
        RememberedFactorGrant first = await store.IssueAsync(
            Issue(f.Subject, "first", now, zone: "z0"),
            now
        );
        Assert.True(await store.RevokeAsync(first, now.AddSeconds(1)));
        Assert.False(await store.RecordUsedAsync(first, now.AddSeconds(2)));
        Assert.DoesNotContain(await RowsAsync(f), row =>
            row.Detail.Kind == "remembered-used"
        );

        // Raced: the use either commits first and is recorded, or loses and
        // writes nothing. The grant ends revoked either way.
        for (int i = 1; i <= 6; i++)
        {
            string zone = "z" + i;
            RememberedFactorGrant grant = await store.IssueAsync(
                Issue(f.Subject, "race-" + i, now, zone: zone),
                now
            );
            Task<bool> used = Task.Run(() =>
                store.RecordUsedAsync(grant, now.AddSeconds(5))
            );
            Task<bool> revoked = Task.Run(() =>
                store.RevokeAsync(grant, now.AddSeconds(5))
            );
            await Task.WhenAll(used, revoked);

            Assert.True(await revoked);
            Assert.NotNull((await store.FindByIdAsync(grant.Id))!.RevokedAt);
            Assert.Equal(
                await used ? 1 : 0,
                (await RowsAsync(f)).Count(row =>
                    row.Detail.Kind == "remembered-used"
                    && row.Detail.ZoneId == zone
                )
            );
            Assert.Single(await RowsAsync(f), row =>
                row.Detail.Kind == "remembered-revoked"
                && row.Detail.ZoneId == zone
            );
        }
        await SealedAndValidAsync(f);
    }

    private static async Task RevokeAllAsync(bool postgres)
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(postgres);
        await f.InitializeAsync();
        var other = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("user-2")
        );
        await SeedAsync(f, f.Subject);
        await SeedAsync(f, other);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        RememberedFactorGrant a = await store.IssueAsync(
            Issue(f.Subject, "a", now),
            now
        );
        RememberedFactorGrant b = await store.IssueAsync(
            Issue(f.Subject, "b", now.AddMinutes(1), zone: "lab"),
            now.AddMinutes(1)
        );
        RememberedFactorGrant c = await store.IssueAsync(
            Issue(f.Subject, "c", now.AddMinutes(2)),
            now.AddMinutes(2)
        );
        RememberedFactorGrant kept = await store.IssueAsync(
            Issue(other, "k", now),
            now
        );
        Assert.True(await store.RevokeAsync(c, now.AddMinutes(3)));
        RememberedFactorGrant expired = await store.IssueAsync(
            Issue(
                f.Subject,
                "e",
                now.AddMinutes(4),
                expires: now.AddMinutes(10)
            ),
            now.AddMinutes(4)
        );
        DateTimeOffset at = now.AddMinutes(20);

        // The revoked and the expired grants are not counted.
        Assert.Equal(2, await store.RevokeAllAsync(f.Subject, at));

        Assert.Equal(at, (await store.FindByIdAsync(a.Id))!.RevokedAt);
        Assert.Equal(at, (await store.FindByIdAsync(b.Id))!.RevokedAt);
        Assert.Equal(
            now.AddMinutes(3),
            (await store.FindByIdAsync(c.Id))!.RevokedAt
        );
        Assert.Null((await store.FindByIdAsync(expired.Id))!.RevokedAt);
        Assert.Null((await store.FindByIdAsync(kept.Id))!.RevokedAt);
        AuditRow all = Assert.Single(await RowsAsync(f), row =>
            row.Detail.Kind == "remembered-revoked" && row.Detail.ZoneId is null
        );
        Assert.Equal(
            "Authentication.RememberedFactorRevoked",
            all.Event.EventCode
        );
        Assert.Equal(
            AuthenticationRules.SubjectKey(f.Subject),
            all.Event.AccountKey
        );
        Assert.Equal("""{"count":"2"}""", all.Detail.Change);

        // Nothing left to revoke: no row; an erased account: zero.
        int before = (await RowsAsync(f)).Count;
        Assert.Equal(
            0,
            await store.RevokeAllAsync(f.Subject, at.AddMinutes(1))
        );
        Assert.Equal(
            0,
            await store.RevokeAllAsync(
                new AuthenticationSubject("cloud", TestUserIds.Of("erased")),
                at
            )
        );
        Assert.Equal(before, (await RowsAsync(f)).Count);
        await SealedAndValidAsync(f);
    }

    private static async Task RejectedAsync(bool postgres)
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(postgres);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        RememberedFactorGrant grant = await store.IssueAsync(
            Issue(f.Subject, "s", now, zone: "lab"),
            now
        );

        int minute = 0;
        foreach (
            (RememberedFactorRejection reason, string text) in new[]
            {
                (RememberedFactorRejection.Expired, "expired"),
                (RememberedFactorRejection.Version, "version"),
                (RememberedFactorRejection.OutsideZone, "outsideZone"),
                (RememberedFactorRejection.Policy, "policy"),
            }
        )
        {
            await store.RecordRejectedAsync(
                grant,
                reason,
                now.AddMinutes(++minute)
            );
            AuditRow row = (await RowsAsync(f)).Last();
            Assert.Equal(
                "Authentication.RememberedFactorRejected",
                row.Event.EventCode
            );
            Assert.Equal(
                ("remembered-rejected", "lab", text),
                (row.Detail.Kind, row.Detail.ZoneId, row.Detail.Reason)
            );
            Assert.Equal(
                AuthenticationRules.SubjectKey(f.Subject),
                row.Event.AccountKey
            );
            Assert.NotNull(await f.ChainAsync(row.Event.Id));
        }
        // A rejection changes nothing but the audit.
        Assert.Equal(grant, await store.FindByIdAsync(grant.Id));
        Assert.Equal(5, (await RowsAsync(f)).Count);
        await SealedAndValidAsync(f);
    }

    private static async Task PurgeAsync(bool postgres)
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(postgres);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f, batch: 2);
        DateTimeOffset now = f.Clock.GetUtcNow();
        // Expires after 7 days; the purge reads 30 days after that.
        RememberedFactorGrant expired = await store.IssueAsync(
            Issue(f.Subject, "x", now),
            now
        );
        RememberedFactorGrant revoked = await store.IssueAsync(
            Issue(f.Subject, "r", now.AddDays(100)),
            now.AddDays(100)
        );
        Assert.True(await store.RevokeAsync(revoked, now.AddDays(101)));
        RememberedFactorGrant live = await store.IssueAsync(
            Issue(f.Subject, "l", now.AddDays(100)),
            now.AddDays(100)
        );
        RememberedFactorGrant[] many =
        [
            .. await Task.WhenAll(
                Enumerable
                    .Range(0, 5)
                    .Select(i =>
                        store.IssueAsync(
                            Issue(
                                f.Subject,
                                "m" + i,
                                now,
                                20,
                                expires: now.AddDays(1)
                            ),
                            now
                        )
                    )
            ),
        ];
        Assert.Equal(8, await CountAsync(f));

        // One tick before 30 days after the expiry of the early grants.
        Assert.Equal(
            0,
            await store.PurgeAsync(now.AddDays(1).AddDays(30).AddTicks(-1))
        );
        Assert.Equal(8, await CountAsync(f));

        // Six rows expired 30 days ago, in batches of two.
        Assert.Equal(6, await store.PurgeAsync(now.AddDays(7).AddDays(30)));
        Assert.Null(await store.FindByIdAsync(expired.Id));
        foreach (RememberedFactorGrant grant in many)
        {
            Assert.Null(await store.FindByIdAsync(grant.Id));
        }
        Assert.NotNull(await store.FindByIdAsync(revoked.Id));
        Assert.NotNull(await store.FindByIdAsync(live.Id));

        // The revoked grant goes 30 days after its revocation, though it
        // had days of life left; the live one when it expired 30 days ago.
        Assert.Equal(
            0,
            await store.PurgeAsync(now.AddDays(101).AddDays(30).AddTicks(-1))
        );
        Assert.Equal(1, await store.PurgeAsync(now.AddDays(101).AddDays(30)));
        Assert.Null(await store.FindByIdAsync(revoked.Id));
        Assert.NotNull(await store.FindByIdAsync(live.Id));
        Assert.Equal(1, await store.PurgeAsync(live.ExpiresAt.AddDays(30)));
        Assert.Equal(0, await CountAsync(f));
        // The audit rows outlive the grants.
        Assert.Equal(
            8,
            (await RowsAsync(f)).Count(row =>
                row.Detail.Kind == "remembered-issued"
            )
        );
    }

    private static AccessChainFixture<RememberedContext> Fixture(
        bool postgres
    ) => new(options => new(options), postgres, false, null, null);

    private static EfRememberedFactorStore<RememberedContext> StoreOf(
        AccessChainFixture<RememberedContext> f,
        int batch = 500
    ) => StoreOf(f, f, batch);

    private static EfRememberedFactorStore<RememberedContext> StoreOf(
        IDbContextFactory<RememberedContext> factory,
        AccessChainFixture<RememberedContext> f,
        int batch = 500
    ) =>
        new(
            factory,
            f.StateProtector,
            null,
            null,
            [],
            f.Clock,
            null,
            Options.Create(f.ChainOptions)
        )
        {
            BatchSize = batch,
        };

    private static RememberedFactorIssue Issue(
        AuthenticationSubject subject,
        string secret,
        DateTimeOffset verifiedAt,
        int maximum = 10,
        string zone = Zone,
        DateTimeOffset? expires = null
    ) =>
        new(
            subject,
            AuthenticationRules.Hash("remembered-factor:" + secret),
            zone,
            Fingerprint,
            StrongAuthenticationMethods.Totp,
            verifiedAt,
            expires ?? verifiedAt.AddDays(7),
            3,
            4,
            maximum
        );

    private static async Task SeedAsync(
        AccessChainFixture<RememberedContext> f,
        AuthenticationSubject subject
    )
    {
        await using RememberedContext context = f.CreateDbContext();
        context.Add(
            new AuthenticationAccountRecord
            {
                Key = AuthenticationRules.SubjectKey(subject),
            }
        );
        await context.SaveChangesAsync();
    }

    private static async Task<int> CountAsync(
        AccessChainFixture<RememberedContext> f
    )
    {
        await using RememberedContext context = f.CreateDbContext();
        return await context.Set<RememberedFactorRecord>().CountAsync();
    }

    private static async Task<int> CountOfAsync(
        AccessChainFixture<RememberedContext> f,
        AuthenticationSubject subject
    )
    {
        string key = AuthenticationRules.SubjectKey(subject);
        await using RememberedContext context = f.CreateDbContext();
        return await context
            .Set<RememberedFactorRecord>()
            .CountAsync(row => row.AccountKey == key);
    }

    private static async Task<List<Guid>> GrantIdsAsync(
        AccessChainFixture<RememberedContext> f
    )
    {
        await using RememberedContext context = f.CreateDbContext();
        return await context
            .Set<RememberedFactorRecord>()
            .AsNoTracking()
            .Select(row => row.Id)
            .ToListAsync();
    }

    // Every remembered factor event with its detail row, in write order.
    private static async Task<List<AuditRow>> RowsAsync(
        AccessChainFixture<RememberedContext> f
    )
    {
        await using RememberedContext context = f.CreateDbContext();
        var rows = await (
            from audit in context.Set<AuthenticationAuditRecord>()
            join detail in context.Set<AuthenticationAuditAccessRecord>()
                on audit.Id equals detail.AuditId
            where audit.EventCode.StartsWith("Authentication.RememberedFactor")
            orderby audit.OccurredUtcTicks, audit.Id
            select new { audit, detail }
        )
            .AsNoTracking()
            .ToListAsync();
        return [.. rows.Select(row => (row.audit, row.detail))];
    }

    private static async Task SealedAndValidAsync(
        AccessChainFixture<RememberedContext> f
    )
    {
        await f.SealAsync();
        Assert.True((await f.VerifyAsync()).IsValid);
    }
}

// Holds the reader that lists the live grants until every party has reached
// it, or a short while passes: a writer that holds the account claim never
// sees the others arrive, so the pause only costs time there.
internal sealed class OverlapGate(int parties)
    : DbCommandInterceptor,
        IDisposable
{
    private readonly ManualResetEventSlim _all = new();
    private int _arrived;

    public void Dispose() => _all.Dispose();

    public override async ValueTask<
        InterceptionResult<DbDataReader>
    > ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            command.CommandText.Contains(
                "authentication_remembered_factors",
                StringComparison.Ordinal
            )
            && command.CommandText.Contains(
                "ORDER BY",
                StringComparison.Ordinal
            )
        )
        {
            if (Interlocked.Increment(ref _arrived) >= parties)
            {
                _all.Set();
            }
            await Task.Run(
                () =>
                    _all.Wait(
                        TimeSpan.FromMilliseconds(400),
                        cancellationToken
                    ),
                cancellationToken
            );
        }
        return result;
    }
}

internal sealed class GatedFactory(DbContextOptions<RememberedContext> options)
    : IDbContextFactory<RememberedContext>
{
    public RememberedContext CreateDbContext() => new(options);
}

// An identity context with the access chain, the access detail and the
// remembered factors.
internal sealed class RememberedContext(
    DbContextOptions<RememberedContext> options
) : AccessChainContextBase(options, false)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditAccessConfiguration()
        );
        modelBuilder.ApplyConfiguration(new RememberedFactorConfiguration());
    }
}
