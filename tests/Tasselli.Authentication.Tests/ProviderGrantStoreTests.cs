using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The provider grant store of RFC 0009 phase two: the table, the sink, the
// binding and replacement rules. The erasure and the pruner are in the other
// parts of this class. One class, so the process-wide counters are read by
// one test at a time.
public sealed partial class ProviderGrantStoreTests
{
    private const string Web = GrantHarness.Web;
    private const string App = GrantHarness.App;

    [Fact]
    public Task SqliteOneAccountWithAWebAndANativeLoginHasTwoProtectedRows() =>
        TwoClientsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOneAccountWithAWebAndANativeLoginHasTwoProtectedRows() =>
        TwoClientsAsync(postgres: true);

    [Fact]
    public Task SqliteANewLoginReplacesTheMaterialAndKeepsTheBinding() =>
        ReplaceAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresANewLoginReplacesTheMaterialAndKeepsTheBinding() =>
        ReplaceAsync(postgres: true);

    [Fact]
    public Task SqliteOnlyRevocationMaterialIsStored() =>
        MaterialAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOnlyRevocationMaterialIsStored() =>
        MaterialAsync(postgres: true);

    [Fact]
    public Task SqliteALinkWithoutASubjectIsRefusedAndCounted() =>
        UnboundLinkAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresALinkWithoutASubjectIsRefusedAndCounted() =>
        UnboundLinkAsync(postgres: true);

    [Fact]
    public Task SqliteBindingTouchesOnlyTheActiveRowsOfTheAccount() =>
        BindAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresBindingTouchesOnlyTheActiveRowsOfTheAccount() =>
        BindAsync(postgres: true);

    [Fact]
    public Task SqliteConcurrentFirstLoginsOfOneAccountLeaveOneRow() =>
        ConcurrentAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentFirstLoginsOfOneAccountLeaveOneRow() =>
        ConcurrentAsync(postgres: true);

    [Fact]
    public Task SqliteConcurrentReplacementsOfOneGrantAllLand() =>
        ConcurrentReplaceAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentReplacementsOfOneGrantAllLand() =>
        ConcurrentReplaceAsync(postgres: true);

    [Fact]
    public Task SqliteAHostThatRefreshesTokensReplacesTheMaterialOfOneClient() =>
        HostReplaceAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAHostThatRefreshesTokensReplacesTheMaterialOfOneClient() =>
        HostReplaceAsync(postgres: true);

    [Fact]
    public async Task ARuntimeAccountKeepsItsNamespaceForTheRevocation()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        var space = new ExternalAccountNamespace(
            ExternalLoginProtocol.OpenIdConnect,
            "driver",
            "tenant",
            "provider",
            "client"
        );
        string link = space.LinkProviderId;
        await h.Store.AcceptAsync(
            h.Tokens(
                provider: link,
                issuer: "https://issuer.example.test",
                subject: "runtime-subject",
                client: "runtime-client",
                bound: h.Subject,
                space: space
            ),
            default
        );
        await h.Store.QueueRevocationAsync(h.Subject, link, default);

        Assert.Equal(1, await h.PassAsync());

        ProviderTokenRevocationRequest request = Assert.Single(
            h.Revocation.Requests
        );
        Assert.Equal(space, request.Account.ExternalAccount);
        Assert.Equal(link, request.Account.ProviderId);
        Assert.Equal("https://issuer.example.test", request.Account.Issuer);
        Assert.Equal("runtime-subject", request.Account.Subject);
        Assert.Equal("runtime-client", request.OAuthClientId);
        Assert.Empty(await h.RowsAsync());
    }

    [Fact]
    public async Task AnInvalidOrNonSinkInputWritesNothing()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);

        await h.Store.AcceptAsync(
            h.Tokens(refresh: new string('x', 16_385), bound: h.Subject),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(refresh: "has\ncontrol", bound: h.Subject),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(refresh: null, access: null, bound: h.Subject),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(
                purpose: OidcLoginPurpose.Reauthenticate,
                bound: h.Subject
            ),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(client: new string('c', 257), bound: h.Subject),
            default
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            h.Store.ReplaceAsync(
                h.Account(),
                Web,
                "bad\ntoken",
                ProviderTokenType.RefreshToken,
                default
            )
        );

        Assert.Empty(await h.RowsAsync());
        Assert.Empty(await h.GrantAuditsAsync());
    }

    [Fact]
    public async Task AnAccessTokenLoginTakesBackAQueuedRowAndKeepsItsRefreshToken()
    {
        using var metrics = new GrantMetrics();
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(
            h.Tokens(
                provider: "google",
                refresh: "google-refresh",
                bound: h.Subject
            ),
            default
        );
        await h.Store.QueueRevocationAsync(h.Subject, "google", default);
        long before = metrics.Pending;

        // A returning Google user arrives with an access token only: the
        // queued row is the grant this login uses, so it is not revoked.
        await h.Store.AcceptAsync(
            h.Tokens(
                provider: "google",
                refresh: null,
                access: "later-access",
                bound: h.Other
            ),
            default
        );
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(0, row.State);
        Assert.Equal(AuthenticationRules.SubjectKey(h.Other), row.SubjectKey);
        Assert.Equal((int)ProviderTokenType.RefreshToken, row.TokenType);
        Assert.Equal(before - 1, metrics.Pending);
        Assert.Equal(0, await h.PassAsync());
        Assert.Empty(h.Revocation.Requests);

        // With no subject, the row it takes back belongs to no one yet.
        await h.Store.QueueRevocationAsync(h.Other, "google", default);
        await h.Store.AcceptAsync(
            h.Tokens(provider: "google", refresh: null, access: "again"),
            default
        );
        row = Assert.Single(await h.RowsAsync());
        Assert.Equal(0, row.State);
        Assert.Null(row.SubjectKey);

        await h.Store.BindAsync(
            h.Account(provider: "google"),
            h.Subject,
            default
        );
        await h.Store.QueueRevocationAsync(h.Subject, null, default);
        Assert.Equal(1, await h.PassAsync());
        Assert.Equal(
            "google-refresh",
            Assert.Single(h.Revocation.Requests).RevealToken()
        );
    }

    [Fact]
    public async Task EachBindingThatChangesARowIsAuditedForItsNewSubject()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        string otherKey = AuthenticationRules.SubjectKey(h.Other);
        await h.Store.AcceptAsync(h.Tokens(client: Web), default);
        await h.Store.AcceptAsync(
            h.Tokens(client: App, bound: h.Other),
            default
        );
        Assert.Equal(0, await StoredForAsync(h, h.SubjectKey));
        Assert.Equal(1, await StoredForAsync(h, otherKey));

        // The unbound row and the row of an earlier owner pass to the
        // subject; a second binding changes nothing and audits nothing.
        await h.Store.BindAsync(h.Account(), h.Subject, default);
        await h.Store.BindAsync(h.Account(), h.Subject, default);
        Assert.Equal(2, await StoredForAsync(h, h.SubjectKey));
        Assert.Equal(1, await StoredForAsync(h, otherKey));
        // The earlier owner has no audit code of its own: the log says it.
        string moved = Assert.Single(h.Log.Lines, Moved);
        Assert.Contains(
            "1 provider grant row(s) of apple",
            moved,
            StringComparison.Ordinal
        );

        // A login that brings only an access token keeps the refresh token
        // but still moves the binding, and says so.
        await h.Store.AcceptAsync(
            h.Tokens(
                client: Web,
                refresh: null,
                access: "access-only",
                bound: h.Other
            ),
            default
        );
        Assert.Equal(2, await StoredForAsync(h, otherKey));
        Assert.Equal(2, h.Log.Lines.Count(Moved));
    }

    [Fact]
    public async Task AReplacementOfARowDeletedUnderItLeavesItAlone()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        var race = new DeleteBeforeSave();
        // The delete in the replacement's own transaction rolls back with it;
        // the one committed before the retry is the pruner's or an erasure's.
        var committed = new CommitBeforeRetry(race, async () =>
        {
            await using GrantContext context = h.F.CreateDbContext();
            await context
                .Set<ProviderGrantRecord>()
                .Where(row => row.State != GrantHarness.KeyRow)
                .ExecuteDeleteAsync();
        });
        EfProviderGrantStore<GrantContext> store = Intercepted(
            h,
            race,
            committed
        );
        race.Armed = true;

        await store.ReplaceAsync(
            h.Account(),
            Web,
            "refreshed",
            ProviderTokenType.RefreshToken,
            default
        );

        // No exception: the retry found no row to update.
        Assert.False(race.Armed);
        Assert.True(committed.Done);
        Assert.Empty(await h.RowsAsync());
        Assert.Equal(1, (await h.CodesAsync())["Stored"]);
    }

    [Fact]
    public async Task AReplacementThatLosesARaceReadsTheRowAgain()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        ProviderGrantRecord read = Assert.Single(await h.RowsAsync());
        string other = AuthenticationRules.SubjectKey(h.Other);
        // A binding lands between the read and the save: in the save's own
        // transaction first, so only the version makes the save conflict,
        // then committed before the retry, which keeps it.
        var race = new DeleteBeforeSave
        {
            Race = (context, id) =>
                context
                    .Set<ProviderGrantRecord>()
                    .Where(row => row.Id == id)
                    .ExecuteUpdateAsync(update =>
                        update
                            .SetProperty(row => row.SubjectKey, other)
                            .SetProperty(
                                row => row.Version,
                                row => row.Version + 1
                            )
                    ),
        };
        var committed = new CommitBeforeRetry(race, () =>
            h.Store.BindAsync(h.Account(), h.Other, default)
        );
        EfProviderGrantStore<GrantContext> store = Intercepted(
            h,
            race,
            committed
        );
        race.Armed = true;

        await store.ReplaceAsync(
            h.Account(),
            Web,
            "refreshed",
            ProviderTokenType.RefreshToken,
            default
        );

        Assert.True(committed.Done);
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(other, row.SubjectKey);
        Assert.Equal(read.Version + 2, row.Version);
        // The first login, the binding to the other subject and the replacement.
        Assert.Equal(3, (await h.CodesAsync())["Stored"]);
        await h.Store.QueueRevocationAsync(h.Other, null, default);
        Assert.Equal(1, await h.PassAsync());
        Assert.Equal(
            "refreshed",
            Assert.Single(h.Revocation.Requests).RevealToken()
        );
    }

    [Fact]
    public async Task ALoginThatBindsAfterAnUnlinkTakesTheQueuedRowBack()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        long ticks = h.Now.UtcTicks;
        // The unlink queues the row between the login's read and its save.
        var race = new DeleteBeforeSave
        {
            Race = (context, id) =>
                context
                    .Set<ProviderGrantRecord>()
                    .Where(row => row.Id == id)
                    .ExecuteUpdateAsync(update =>
                        update
                            .SetProperty(row => row.State, 1)
                            .SetProperty(row => row.NextAttemptUtcTicks, ticks)
                            .SetProperty(
                                row => row.Version,
                                row => row.Version + 1
                            )
                    ),
        };
        var committed = new CommitBeforeRetry(race, () =>
            h.Store.QueueRevocationAsync(h.Subject, null, default)
        );
        EfProviderGrantStore<GrantContext> store = Intercepted(
            h,
            race,
            committed
        );
        race.Armed = true;

        await store.AcceptAsync(
            h.Tokens(refresh: null, access: "access-1", bound: h.Other),
            default
        );

        // As if the login came after the unlink: the row is the new
        // subject's and active again, never queued under the new binding.
        Assert.True(committed.Done);
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(AuthenticationRules.SubjectKey(h.Other), row.SubjectKey);
        Assert.Equal(0, row.State);
        Assert.Equal(0, row.NextAttemptUtcTicks);
        h.F.Clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(0, await h.PassAsync());
        Assert.Empty(h.Revocation.Requests);
    }

    [Fact]
    public async Task QueueingAndExpiryMoveTheVersion()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(
            false,
            options => options.UnboundLifetime = TimeSpan.FromMinutes(5)
        );
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        await h.Store.AcceptAsync(h.Tokens(subject: "unbound"), default);
        var read = (await h.RowsAsync()).ToDictionary(
            row => row.Id,
            row => row.Version
        );

        // A save that read either row before it was queued conflicts.
        await h.Store.QueueRevocationAsync(h.Subject, null, default);
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unavailable);
        h.F.Clock.Advance(TimeSpan.FromMinutes(6));
        await h.PassAsync();

        List<ProviderGrantRecord> rows = await h.RowsAsync();
        Assert.Equal(2, rows.Count);
        Assert.All(rows, row => Assert.Equal(1, row.State));
        Assert.All(rows, row => Assert.Equal(read[row.Id] + 1, row.Version));
    }

    [Fact]
    public async Task TwoWritersOfOneRowNeverLoseAnUpdate()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        long version = Assert.Single(await h.RowsAsync()).Version;

        // Two contexts read the row; the second save finds a newer version
        // and fails instead of overwriting the first.
        await using (GrantContext first = h.F.CreateDbContext())
        await using (GrantContext second = h.F.CreateDbContext())
        {
            ProviderGrantRecord a = await first
                .Set<ProviderGrantRecord>()
                .SingleAsync(row => row.State != GrantHarness.KeyRow);
            ProviderGrantRecord b = await second
                .Set<ProviderGrantRecord>()
                .SingleAsync(row => row.State != GrantHarness.KeyRow);
            a.Attempts = 1;
            a.Version++;
            await first.SaveChangesAsync();
            b.Attempts = 2;
            b.Version++;
            await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
                second.SaveChangesAsync()
            );
        }
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(1, row.Attempts);
        Assert.Equal(version + 1, row.Version);

        // A binding and a login that only binds move the version too, so a
        // delete or retry of what was read before skips the row.
        await h.Store.BindAsync(h.Account(), h.Other, default);
        row = Assert.Single(await h.RowsAsync());
        Assert.Equal(AuthenticationRules.SubjectKey(h.Other), row.SubjectKey);
        Assert.Equal(version + 2, row.Version);
        await h.Store.AcceptAsync(
            h.Tokens(refresh: null, access: "access-1", bound: h.Subject),
            default
        );
        row = Assert.Single(await h.RowsAsync());
        Assert.Equal(h.SubjectKey, row.SubjectKey);
        Assert.Equal(version + 3, row.Version);
    }

    [Fact]
    public async Task TheAccountHashIsKeyedAndTheSameOnEveryNode()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        // A second node reads the same key and finds the same row.
        await h.Node()
            .AcceptAsync(h.Tokens(refresh: "again", bound: h.Subject), default);

        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(1, await h.KeyRowsAsync());
        byte[] key = await h.HashKeyAsync();
        Assert.Equal(32, key.Length);
        Assert.Equal(
            GrantHarness.AccountHash(key, "apple", "apple-subject-1"),
            row.AccountHash
        );
        // Not the unkeyed digest anyone could compute from a public id.
        Assert.NotEqual(
            AuthenticationRules.Hash(
                "apple\0" + GrantHarness.Issuer + "\0apple-subject-1"
            ),
            row.AccountHash
        );
        Assert.DoesNotContain(
            "apple-subject-1",
            row.AccountHash,
            StringComparison.Ordinal
        );

        // Another database has another key: the same account hashes apart.
        await using GrantHarness other = await GrantHarness.CreateAsync(false);
        await other.Store.AcceptAsync(
            other.Tokens(bound: other.Subject),
            default
        );
        byte[] otherKey = await other.HashKeyAsync();
        Assert.NotEqual(key, otherKey);
        string otherHash = Assert.Single(await other.RowsAsync()).AccountHash;
        Assert.NotEqual(row.AccountHash, otherHash);
        Assert.Equal(
            GrantHarness.AccountHash(otherKey, "apple", "apple-subject-1"),
            otherHash
        );
    }

    [Fact]
    public async Task AnAccountHashKeyThatCannotBeReadIsNeverReplaced()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        h.Protector.Broken = true;
        EfProviderGrantStore<GrantContext> node = h.Node();

        // A node that cannot read the key writes nothing under a new one.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.AcceptAsync(h.Tokens(client: App, bound: h.Subject), default)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.BindAsync(h.Account(), h.Subject, default)
        );
        Assert.Equal(1, await h.KeyRowsAsync());
        Assert.Single(await h.RowsAsync());

        // Its pruner touches no row.
        await node.QueueRevocationAsync(h.Subject, null, default);
        long due = Assert.Single(await h.RowsAsync()).NextAttemptUtcTicks;
        Assert.Equal(
            0,
            await node.PassAsync(h.Revocation, 100, CancellationToken.None)
        );
        Assert.Empty(h.Revocation.Requests);
        Assert.Equal(
            due,
            Assert.Single(await h.RowsAsync()).NextAttemptUtcTicks
        );

        // With the key ring back, the same key serves again.
        h.Protector.Broken = false;
        await node.AcceptAsync(
            h.Tokens(client: App, bound: h.Subject),
            default
        );
        Assert.Equal(2, (await h.RowsAsync()).Count);
        Assert.Equal(1, await h.KeyRowsAsync());
    }

    [Fact]
    public async Task AMissingKeyRowWithGrantsLeftIsNeverMadeAgain()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        string payload = Assert.Single(await h.RowsAsync()).ProtectedPayload;
        await using (GrantContext context = h.F.CreateDbContext())
        {
            await context
                .Set<ProviderGrantRecord>()
                .Where(row => row.State == GrantHarness.KeyRow)
                .ExecuteDeleteAsync();
        }
        EfProviderGrantStore<GrantContext> node = h.Node();

        // A new key would orphan the rows: the node writes nothing.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.AcceptAsync(h.Tokens(client: App, bound: h.Subject), default)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.BindAsync(h.Account(), h.Subject, default)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.ReplaceAsync(
                h.Account(),
                Web,
                "refreshed",
                ProviderTokenType.RefreshToken,
                default
            )
        );
        Assert.Equal(0, await h.KeyRowsAsync());
        Assert.Single(await h.RowsAsync());

        // An erasure keeps the row for a rerun, never deleted as abandoned.
        SubjectErasureStoreReport report = Assert.Single(
            await new EfProviderGrantErasure<GrantContext>(
                node,
                h.Revocation
            ).EraseAsync(
                new SubjectErasureContext(
                    new SubjectErasureRequest(h.Subject, "staff-1"),
                    h.Now
                ),
                default
            )
        );
        Assert.Equal(SubjectErasureOutcome.Partial, report.Outcome);
        Assert.Equal(0, report.Deleted);
        Assert.Equal(1, report.Pending);
        Assert.Equal(TimeSpan.FromHours(6), report.RerunAfter);
        Assert.False((await h.CodesAsync()).ContainsKey("Abandoned"));

        // The pruner touches no row, as with a key row it cannot read.
        await node.QueueRevocationAsync(h.Subject, null, default);
        long due = Assert.Single(await h.RowsAsync()).NextAttemptUtcTicks;
        int logged = h.Log.Lines.Count;
        h.F.Clock.Advance(TimeSpan.FromDays(2));
        Assert.Equal(
            0,
            await node.PassAsync(h.Revocation, 100, CancellationToken.None)
        );
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(due, row.NextAttemptUtcTicks);
        Assert.Equal(payload, row.ProtectedPayload);
        Assert.Contains(h.Log.Lines.Skip(logged), line =>
            line.Contains("hash key cannot be read", StringComparison.Ordinal)
        );
        Assert.Empty(h.Revocation.Requests);
        Assert.Empty(h.Signals.Written);
        Assert.Equal(0, await h.KeyRowsAsync());
    }

    [Fact]
    public Task SqliteTwoNodesStartingTogetherMakeOneKey() =>
        KeyRaceAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTwoNodesStartingTogetherMakeOneKey() =>
        KeyRaceAsync(postgres: true);

    [Fact]
    public async Task AKeyRowThatCannotBeReadLeavesEveryReadableGrantInPlace()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        // Only the key row's wrap fails: the payloads stay readable.
        h.Protector.BrokenPurpose = "provider-grant-key";
        EfProviderGrantStore<GrantContext> node = h.Node();

        SubjectErasureStoreReport report = Assert.Single(
            await new EfProviderGrantErasure<GrantContext>(
                node,
                h.Revocation
            ).EraseAsync(
                new SubjectErasureContext(
                    new SubjectErasureRequest(h.Subject, "staff-1"),
                    h.Now
                ),
                default
            )
        );

        // Kept for a rerun, never deleted as abandoned.
        Assert.Equal(SubjectErasureOutcome.Partial, report.Outcome);
        Assert.Equal(0, report.Deleted);
        Assert.Equal(1, report.Pending);
        Assert.Equal(TimeSpan.FromHours(6), report.RerunAfter);
        Assert.Single(await h.RowsAsync());
        Assert.Empty(h.Revocation.Requests);
        Assert.False((await h.CodesAsync()).ContainsKey("Abandoned"));
        Assert.Empty(h.Signals.Written);

        // The pruner revokes and deletes nothing either.
        await node.QueueRevocationAsync(h.Subject, null, default);
        h.F.Clock.Advance(TimeSpan.FromDays(2));
        Assert.Equal(
            0,
            await node.PassAsync(h.Revocation, 100, CancellationToken.None)
        );
        Assert.Empty(h.Revocation.Requests);
        Assert.Single(await h.RowsAsync());
        Assert.Contains(h.Log.Lines, line =>
            line.Contains("hash key cannot be read", StringComparison.Ordinal)
        );

        // With the key readable again, the rerun revokes it.
        h.Protector.BrokenPurpose = null;
        report = Assert.Single(await Erase(h, h.Subject));
        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(1, report.Deleted);
    }

    [Fact]
    public async Task AKeyRowThatCannotBeReadIsLoggedOnceAnHour()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        h.Protector.BrokenPurpose = "provider-grant-key";
        EfProviderGrantStore<GrantContext> node = h.Node();

        // Every five minute pass and every erasure meets the same key.
        for (int pass = 0; pass < 3; pass++)
        {
            await node.PassAsync(h.Revocation, 100, CancellationToken.None);
            h.F.Clock.Advance(TimeSpan.FromMinutes(5));
        }
        _ = await new EfProviderGrantErasure<GrantContext>(
            node,
            h.Revocation
        ).EraseAsync(
            new SubjectErasureContext(
                new SubjectErasureRequest(h.Subject, "staff-1"),
                h.Now
            ),
            default
        );
        Assert.Single(h.Log.Lines, KeyUnreadable);

        h.F.Clock.Advance(TimeSpan.FromHours(1));
        await node.PassAsync(h.Revocation, 100, CancellationToken.None);
        Assert.Equal(2, h.Log.Lines.Count(KeyUnreadable));
    }

    [Fact]
    public async Task ASinkThatCannotReadTheKeyWarnsOnceAnHourAndStillThrows()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        h.Protector.BrokenPurpose = "provider-grant-key";
        EfProviderGrantStore<GrantContext> node = h.Node();

        // The capture counts the throw as sink-failed; the store says why.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.AcceptAsync(h.Tokens(client: App, bound: h.Subject), default)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.AcceptAsync(h.Tokens(client: App, bound: h.Subject), default)
        );

        string line = Assert.Single(h.Log.Lines, line =>
            line.Contains("was not stored", StringComparison.Ordinal)
        );
        Assert.StartsWith("Warning ", line, StringComparison.Ordinal);
        Assert.Contains(
            "a provider token of apple was not stored",
            line,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("canary", line, StringComparison.Ordinal);
        Assert.Single(await h.RowsAsync());
    }

    [Fact]
    public async Task EachProcessWrapsTheKeyRowAgainWithTheCurrentKey()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        string first = await h.KeyPayloadAsync();
        byte[] key = await h.HashKeyAsync();

        // The protector rotated: a new process wraps the key row again.
        h.Protector.Generation = 1;
        EfProviderGrantStore<GrantContext> node = h.Node();
        await node.BindAsync(h.Account(), h.Subject, default);
        string second = await h.KeyPayloadAsync();
        Assert.NotEqual(first, second);
        Assert.StartsWith("p1:", second, StringComparison.Ordinal);
        Assert.Equal(key, await h.HashKeyAsync());

        // Once per process: a later call writes nothing.
        h.Protector.Generation = 2;
        await node.BindAsync(h.Account(), h.Subject, default);
        Assert.Equal(second, await h.KeyPayloadAsync());
        Assert.Equal(1, await h.KeyRowsAsync());
    }

    [Fact]
    public async Task TheKeyRowOutlivesThePrunerAnErasureAndAnUnlink()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(
            false,
            options => options.UnboundLifetime = TimeSpan.FromMinutes(5)
        );
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        await h.Store.AcceptAsync(h.Tokens(subject: "unbound"), default);
        await h.Store.AcceptAsync(
            h.Tokens(provider: "google", bound: h.Other),
            default
        );
        byte[] key = await h.HashKeyAsync();

        await h.Store.QueueRevocationAsync(h.Other, null, default);
        h.F.Clock.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(2, await h.PassAsync());
        Assert.Equal(
            SubjectErasureOutcome.Done,
            Assert.Single(await Erase(h, h.Subject)).Outcome
        );

        Assert.Empty(await h.RowsAsync());
        Assert.Equal(1, await h.KeyRowsAsync());
        Assert.Equal(key, await h.HashKeyAsync());
        Assert.Equal(0, await h.PassAsync());
        Assert.Equal(1, await h.KeyRowsAsync());
    }

    private static async Task<int> StoredForAsync(
        GrantHarness h,
        string subjectKey
    ) =>
        (await h.GrantAuditsAsync()).Count(row =>
            row.EventCode == "Authentication.ProviderGrantStored"
            && row.AccountKey == subjectKey
        );

    private static bool Moved(string line) =>
        line.Contains(
            "passed from an earlier local subject",
            StringComparison.Ordinal
        );

    private static bool KeyUnreadable(string line) =>
        line.Contains(
            "so no grant was revoked or deleted",
            StringComparison.Ordinal
        );

    private static async Task KeyRaceAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        EfProviderGrantStore<GrantContext> first = h.Node();
        EfProviderGrantStore<GrantContext> second = h.Node();
        using var start = new Barrier(2);

        await Task.WhenAll(
            Task.Run(async () =>
            {
                start.SignalAndWait();
                await first.AcceptAsync(
                    h.Tokens(client: Web, bound: h.Subject),
                    default
                );
            }),
            Task.Run(async () =>
            {
                start.SignalAndWait();
                await second.AcceptAsync(
                    h.Tokens(client: App, bound: h.Subject),
                    default
                );
            })
        );

        // One key, so both nodes hashed the account alike.
        Assert.Equal(1, await h.KeyRowsAsync());
        List<ProviderGrantRecord> rows = await h.RowsAsync();
        Assert.Equal(2, rows.Count);
        Assert.Equal(
            GrantHarness.AccountHash(
                await h.HashKeyAsync(),
                "apple",
                "apple-subject-1"
            ),
            Assert.Single(rows.Select(row => row.AccountHash).Distinct())
        );
    }

    private static async Task TwoClientsAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(
            h.Tokens(
                client: Web,
                refresh: "refresh-web-canary",
                bound: h.Subject
            ),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(
                client: App,
                refresh: "refresh-app-canary",
                bound: h.Subject
            ),
            default
        );

        List<ProviderGrantRecord> rows = await h.RowsAsync();
        Assert.Equal(
            new[] { App, Web },
            rows.Select(row => row.OAuthClientId).ToArray()
        );
        foreach (ProviderGrantRecord row in rows)
        {
            Assert.Equal("cloud", row.Authority);
            Assert.Equal("apple", row.ProviderId);
            Assert.Equal(h.SubjectKey, row.SubjectKey);
            Assert.Equal(0, row.State);
            Assert.Equal((int)ProviderTokenType.RefreshToken, row.TokenType);
            Assert.Equal((int)OidcLoginPurpose.Login, row.Purpose);
            Assert.Equal(64, row.AccountHash.Length);
            // No token, issuer, provider subject or client secret in clear.
            foreach (
                string text in new[]
                {
                    row.Authority,
                    row.AccountHash,
                    row.ProviderId,
                    row.OAuthClientId,
                    row.SubjectKey!,
                    row.ProtectedPayload,
                }
            )
            {
                Assert.DoesNotContain("canary", text, StringComparison.Ordinal);
                Assert.DoesNotContain(
                    "apple-subject-1",
                    text,
                    StringComparison.Ordinal
                );
                Assert.DoesNotContain(
                    "appleid.apple.com",
                    text,
                    StringComparison.Ordinal
                );
            }
        }
        Assert.Equal(rows[0].AccountHash, rows[1].AccountHash);
        // The scope is the authority, the fixed segments and the provider id;
        // the account hash key has its own, wrapped once.
        Assert.All(h.Protector.Scopes, scope =>
            Assert.Equal("cloud", scope.Authority)
        );
        Assert.Equal<string>(
            [
                "tasselli/provider-grant-key",
                "tasselli/provider-grant/apple",
                "tasselli/provider-grant/apple",
            ],
            h.Protector.Scopes.Select(scope => string.Join('/', scope.Purposes))
                .Order(StringComparer.Ordinal)
        );
        Assert.Equal(2, (await h.CodesAsync())["Stored"]);
        // Code-only, subject-keyed and chained like every audit row.
        foreach (AuthenticationAuditRecord audit in await h.GrantAuditsAsync())
        {
            Assert.Equal(h.SubjectKey, audit.AccountKey);
            Assert.Null(audit.ActorKey);
            Assert.NotNull(await h.F.ChainAsync(audit.Id));
        }
    }

    private static async Task ReplaceAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(
            h.Tokens(refresh: "first-token", bound: h.Subject),
            default
        );
        ProviderGrantRecord first = Assert.Single(await h.RowsAsync());
        h.F.Clock.Advance(TimeSpan.FromMinutes(1));

        // A later login that names no subject keeps the binding.
        await h.Store.AcceptAsync(h.Tokens(refresh: "second-token"), default);

        ProviderGrantRecord second = Assert.Single(await h.RowsAsync());
        Assert.Equal(first.Id, second.Id);
        Assert.Equal(h.SubjectKey, second.SubjectKey);
        Assert.True(second.ReceivedUtcTicks > first.ReceivedUtcTicks);
        Assert.NotEqual(first.ProtectedPayload, second.ProtectedPayload);
        // Replacing never revokes the replaced token.
        Assert.Empty(h.Revocation.Requests);
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        Assert.Equal(1, await h.PassAsync());
        Assert.Equal(
            "second-token",
            Assert.Single(h.Revocation.Requests).RevealToken()
        );

        // A new login after an unlink puts the queued row back to Active: the
        // old token is not revoked, since the provider would end the new grant
        // with it.
        await h.Store.AcceptAsync(
            h.Tokens(refresh: "third-token", bound: h.Subject),
            default
        );
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        await h.Store.AcceptAsync(h.Tokens(refresh: "fourth-token"), default);
        ProviderGrantRecord active = Assert.Single(await h.RowsAsync());
        Assert.Equal(0, active.State);
        Assert.Equal(0, active.Attempts);
        // A login with no subject after the unlink belongs to no one yet.
        Assert.Null(active.SubjectKey);
        Assert.Equal(0, await h.PassAsync());
        Assert.Single(h.Revocation.Requests);
    }

    private static async Task MaterialAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);

        // An access token that expires is no revocation material.
        await h.Store.AcceptAsync(
            h.Tokens(
                refresh: null,
                access: "short-lived",
                expires: h.Now.AddHours(1),
                bound: h.Subject
            ),
            default
        );
        Assert.Empty(await h.RowsAsync());

        // One that does not expire is.
        await h.Store.AcceptAsync(
            h.Tokens(
                provider: "github",
                refresh: null,
                access: "non-expiring",
                bound: h.Subject
            ),
            default
        );
        ProviderGrantRecord access = Assert.Single(await h.RowsAsync());
        Assert.Equal((int)ProviderTokenType.AccessToken, access.TokenType);

        // An access token never displaces a stored refresh token: a returning
        // Google user's code exchange carries none.
        await h.Store.AcceptAsync(
            h.Tokens(
                provider: "google",
                refresh: "google-refresh",
                bound: h.Subject
            ),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(provider: "google", refresh: null, access: "later-access"),
            default
        );
        // ...but it binds an unbound row.
        await h.Store.AcceptAsync(
            h.Tokens(
                provider: "google",
                subject: "other",
                refresh: "unbound-refresh"
            ),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(
                provider: "google",
                subject: "other",
                refresh: null,
                access: "later-access",
                bound: h.Other
            ),
            default
        );
        await h.Store.QueueRevocationAsync(h.Subject, "google", default);
        await h.Store.QueueRevocationAsync(h.Other, "google", default);
        Assert.Equal(2, await h.PassAsync());
        Assert.Equal<string>(
            ["google-refresh", "unbound-refresh"],
            h.Revocation.Requests.Where(request =>
                    request.Account.ProviderId == "google"
                )
                .Select(request => request.RevealToken())
                .Order()
        );
        Assert.All(
            h.Revocation.Requests.Where(request =>
                request.Account.ProviderId == "google"
            ),
            request =>
                Assert.Equal(ProviderTokenType.RefreshToken, request.Type)
        );
    }

    private static async Task UnboundLinkAsync(bool postgres)
    {
        using var metrics = new GrantMetrics();
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);

        await h.Store.AcceptAsync(
            h.Tokens(purpose: OidcLoginPurpose.Link),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(purpose: OidcLoginPurpose.Link, subject: "again"),
            default
        );

        Assert.Empty(await h.RowsAsync());
        Assert.Equal(2, metrics.UnboundLink);

        // A Link that names its subject is stored and bound.
        await h.Store.AcceptAsync(
            h.Tokens(purpose: OidcLoginPurpose.Link, bound: h.Subject),
            default
        );
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal((int)OidcLoginPurpose.Link, row.Purpose);
        Assert.Equal(h.SubjectKey, row.SubjectKey);
        Assert.Equal(2, metrics.UnboundLink);
    }

    private static async Task BindAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(h.Tokens(client: Web), default);
        await h.Store.AcceptAsync(h.Tokens(client: App), default);
        // Another account stays unbound, and a row of the account bound to
        // someone else passes to the subject the registration named.
        await h.Store.AcceptAsync(h.Tokens(subject: "stranger"), default);
        await h.Store.AcceptAsync(
            h.Tokens(subject: "claimed", bound: h.Other),
            default
        );
        byte[] key = await h.HashKeyAsync();
        Assert.All(
            (await h.RowsAsync()).Where(row =>
                row.AccountHash == AccountHash(key, "apple-subject-1")
            ),
            row => Assert.Null(row.SubjectKey)
        );

        await h.Store.BindAsync(h.Account(), h.Subject, default);
        await h.Store.BindAsync(
            h.Account(subject: "claimed"),
            h.Subject,
            default
        );

        List<ProviderGrantRecord> rows = await h.RowsAsync();
        Assert.Equal(4, rows.Count);
        Assert.Equal(
            2,
            rows.Count(row =>
                row.AccountHash == AccountHash(key, "apple-subject-1")
                && row.SubjectKey == h.SubjectKey
            )
        );
        Assert.Contains(rows, row =>
            row.AccountHash == AccountHash(key, "stranger")
            && row.SubjectKey is null
        );
        Assert.Contains(rows, row =>
            row.AccountHash == AccountHash(key, "claimed")
            && row.SubjectKey == h.SubjectKey
        );

        // A row the pruner queued is not bound afterwards.
        await h.Store.AcceptAsync(h.Tokens(subject: "late"), default);
        h.F.Clock.Advance(TimeSpan.FromHours(2));
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unavailable);
        await h.PassAsync();
        await h.Store.BindAsync(h.Account(subject: "late"), h.Subject, default);
        ProviderGrantRecord late = Assert.Single(await h.RowsAsync(), row =>
            row.AccountHash == AccountHash(key, "late")
        );
        Assert.Equal(1, late.State);
        Assert.Null(late.SubjectKey);
    }

    private static async Task ConcurrentAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        EfProviderGrantStore<GrantContext> other = h.Node();

        // More logins than the store retries a lost write: each must wait
        // for the row, not race the others for it.
        await Task.WhenAll(
            Enumerable
                .Range(0, 12)
                .Select(index =>
                    (index % 2 == 0 ? h.Store : other).AcceptAsync(
                        h.Tokens(refresh: "token-" + index, bound: h.Subject),
                        default
                    )
                )
        );

        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(h.SubjectKey, row.SubjectKey);
        Assert.Equal(12, (await h.CodesAsync())["Stored"]);
        // Both nodes made or read the one account hash key.
        Assert.Equal(1, await h.KeyRowsAsync());
    }

    private static async Task ConcurrentReplaceAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        EfProviderGrantStore<GrantContext> other = h.Node();
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);

        // More refreshes than the store retries a lost write: each waits for
        // the row and lands.
        await Task.WhenAll(
            Enumerable
                .Range(0, 12)
                .Select(index =>
                    (index % 2 == 0 ? h.Store : other).ReplaceAsync(
                        h.Account(),
                        Web,
                        "token-" + index,
                        ProviderTokenType.RefreshToken,
                        default
                    )
                )
        );

        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(h.SubjectKey, row.SubjectKey);
        Assert.Equal(12, row.Version);
        Assert.Equal(13, (await h.CodesAsync())["Stored"]);
    }

    private static async Task HostReplaceAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(
            h.Tokens(client: Web, refresh: "web-1", bound: h.Subject),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(client: App, refresh: "app-1", bound: h.Subject),
            default
        );

        await h.Store.ReplaceAsync(
            h.Account(),
            App,
            "app-2",
            ProviderTokenType.RefreshToken,
            default
        );
        // No row, nothing replaced.
        await h.Store.ReplaceAsync(
            h.Account(subject: "nobody"),
            App,
            "x",
            ProviderTokenType.RefreshToken,
            default
        );
        await h.Store.ReplaceAsync(
            h.Account(),
            "com.example.other",
            "x",
            ProviderTokenType.RefreshToken,
            default
        );

        Assert.Equal(2, (await h.RowsAsync()).Count);
        await h.Store.QueueRevocationAsync(h.Subject, null, default);
        Assert.Equal(2, await h.PassAsync());
        Assert.Equal<string>(
            ["app-2", "web-1"],
            h.Revocation.Requests.Select(request => request.RevealToken())
                .Order()
        );
    }

    private static string AccountHash(byte[] key, string subject) =>
        GrantHarness.AccountHash(key, "apple", subject);

    // A store whose contexts, its audit's included, run the interceptors.
    private static EfProviderGrantStore<GrantContext> Intercepted(
        GrantHarness h,
        params IInterceptor[] interceptors
    )
    {
        var factory = new GrantFactory(
            new DbContextOptionsBuilder<GrantContext>(h.F.Options)
                .AddInterceptors(interceptors)
                .Options
        );
        return new EfProviderGrantStore<GrantContext>(
            factory,
            h.Protector,
            new EfStrongAuthenticationStore<GrantContext>(
                factory,
                h.F.StateProtector,
                null,
                Options.Create(h.F.AccessOptions),
                [],
                h.F.Clock,
                null,
                Options.Create(h.F.ChainOptions)
            ),
            "cloud",
            Options.Create(h.Options),
            h.F.Clock
        );
    }

    // Deletes the grant row a save is about to update, once armed: the pruner
    // or an erasure deleting it between a read and the save.
    private sealed class DeleteBeforeSave : SaveChangesInterceptor
    {
        public bool Armed { get; set; }

        public bool Fired { get; private set; }

        // What the racing writer does to the row; a delete when unset.
        public Func<DbContext, Guid, Task>? Race { get; set; }

        public override async ValueTask<
            InterceptionResult<int>
        > SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                Armed
                && eventData.Context is { } context
                && context
                    .ChangeTracker.Entries<ProviderGrantRecord>()
                    .FirstOrDefault(entry =>
                        entry.State == EntityState.Modified
                    )
                    is { } entry
            )
            {
                Armed = false;
                Fired = true;
                Guid id = entry.Entity.Id;
                if (Race is { } race)
                {
                    await race(context, id);
                }
                else
                {
                    await context
                        .Set<ProviderGrantRecord>()
                        .Where(row => row.Id == id)
                        .ExecuteDeleteAsync(cancellationToken);
                }
            }
            return result;
        }
    }

    // Commits a racing writer's change on its own connection once the armed
    // save conflicted, before the replacement's retry starts its transaction.
    private sealed class CommitBeforeRetry(
        DeleteBeforeSave race,
        Func<Task> commit
    ) : DbTransactionInterceptor
    {
        public bool Done { get; private set; }

        public override async ValueTask<
            InterceptionResult<DbTransaction>
        > TransactionStartingAsync(
            DbConnection connection,
            TransactionStartingEventData eventData,
            InterceptionResult<DbTransaction> result,
            CancellationToken cancellationToken = default
        )
        {
            if (race.Fired && !Done)
            {
                Done = true;
                await commit();
            }
            return result;
        }
    }

    private sealed class GrantFactory(DbContextOptions<GrantContext> options)
        : IDbContextFactory<GrantContext>
    {
        public GrantContext CreateDbContext() => new(options);
    }
}
