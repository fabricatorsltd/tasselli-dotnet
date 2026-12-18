using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The unlink queue and the pruner pass of the provider grant store.
public sealed partial class ProviderGrantStoreTests
{
    [Fact]
    public Task SqliteUnlinkQueuesWithoutAnOutboundCallAndThePrunerRevokes() =>
        UnlinkAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresUnlinkQueuesWithoutAnOutboundCallAndThePrunerRevokes() =>
        UnlinkAsync(postgres: true);

    [Fact]
    public Task SqliteTheRetryScheduleRunsToAbandonment() =>
        ScheduleAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheRetryScheduleRunsToAbandonment() =>
        ScheduleAsync(postgres: true);

    [Fact]
    public Task SqliteAnUnboundLoginIsRevokedAfterItsLifetime() =>
        UnboundAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnUnboundLoginIsRevokedAfterItsLifetime() =>
        UnboundAsync(postgres: true);

    [Fact]
    public Task SqliteThePrunerKeepsARowItCannotRead() =>
        PruneUnreadableAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresThePrunerKeepsARowItCannotRead() =>
        PruneUnreadableAsync(postgres: true);

    [Fact]
    public Task SqliteTwoNodesDoNotRevokeOneRowInOnePass() =>
        TwoNodesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTwoNodesDoNotRevokeOneRowInOnePass() =>
        TwoNodesAsync(postgres: true);

    [Fact]
    public Task SqliteAClaimOfACrashedNodeExpires() =>
        LeaseAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAClaimOfACrashedNodeExpires() =>
        LeaseAsync(postgres: true);

    [Fact]
    public Task SqliteLoginsAndRefreshesRacingThePrunerDeleteLeaveOneActiveRow() =>
        RaceDeleteAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresLoginsAndRefreshesRacingThePrunerDeleteLeaveOneActiveRow() =>
        RaceDeleteAsync(postgres: true);

    [Fact]
    public async Task UnreadableRowsOfOneProviderAreLoggedOnceAnHourAndEachSignalled()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        await h.Store.AcceptAsync(
            h.Tokens(subject: "apple-subject-2", bound: h.Subject),
            default
        );
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        h.Protector.Broken = true;

        Assert.Equal(2, await h.PassAsync());

        // A lost key ring makes every row unreadable: one line per provider
        // and hour, while each row keeps its own signal.
        Assert.Single(h.Log.Lines, UnreadableRow);
        Assert.Equal(2, h.Signals.Written.Count);
        h.F.Clock.Advance(TimeSpan.FromHours(6));
        Assert.Equal(2, await h.PassAsync());
        Assert.Equal(2, h.Log.Lines.Count(UnreadableRow));
        Assert.Equal(4, h.Signals.Written.Count);
    }

    [Fact]
    public async Task AnUnsupportedProviderOfAQueuedRowIsDeletedAsAbandoned()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(
            h.Tokens(provider: "microsoft", bound: h.Subject),
            default
        );
        await h.Store.QueueRevocationAsync(h.Subject, "microsoft", default);
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unsupported);

        Assert.Equal(1, await h.PassAsync());

        Assert.Empty(await h.RowsAsync());
        SortedDictionary<string, int> codes = await h.CodesAsync();
        Assert.Equal(1, codes["Abandoned"]);
        Assert.False(codes.ContainsKey("Revoked"));
        Assert.Equal(
            SecurityRules.ProviderTokenAbandoned,
            Assert.Single(h.Signals.Written).Rule
        );
    }

    [Fact]
    public async Task APassTakesAtMostItsBatchAndTheRestWaitForTheNext()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        foreach (string client in new[] { Web, App, "com.example.third" })
        {
            await h.Store.AcceptAsync(
                h.Tokens(client: client, bound: h.Subject),
                default
            );
        }
        await h.Store.QueueRevocationAsync(h.Subject, null, default);

        Assert.Equal(2, await h.PassAsync(batch: 2));
        Assert.Single(await h.RowsAsync());
        Assert.Equal(1, await h.PassAsync(batch: 2));
        Assert.Empty(await h.RowsAsync());
        Assert.Equal(0, await h.PassAsync());
    }

    [Fact]
    public async Task AQueuedRevocationWakesThePrunerAndAnEmptyQueueDoesNot()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);

        await h.Store.QueueRevocationAsync(h.Other, null, default);
        await h.Store.QueueRevocationAsync(h.Subject, "google", default);
        Assert.False(h.Wake.TryTake());

        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        Assert.True(h.Wake.TryTake());
        Assert.False(h.Wake.TryTake());
        // Queued once: asking again finds nothing Active to queue.
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        Assert.False(h.Wake.TryTake());
    }

    [Fact]
    public async Task ARefreshDuringAPrunerRevocationKeepsTheNewToken()
    {
        using var metrics = new GrantMetrics();
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(
            h.Tokens(refresh: "old-token", bound: h.Subject),
            default
        );
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        long before = metrics.Pending;
        TaskCompletionSource release = Hold(h, out Task entered);

        Task<int> pass = h.PassAsync();
        await entered.WaitAsync(TimeSpan.FromSeconds(30));
        long lease = h.Now.AddMinutes(15).UtcTicks;
        await h.Store.ReplaceAsync(
            h.Account(),
            Web,
            "new-token",
            ProviderTokenType.RefreshToken,
            default
        );
        release.SetResult();
        Assert.Equal(1, await pass);

        // The delete applied only to the version that was revoked.
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(1, row.State);
        Assert.Equal(lease, row.NextAttemptUtcTicks);
        Assert.False((await h.CodesAsync()).ContainsKey("Revoked"));
        Assert.Equal(before, metrics.Pending);

        // The lease runs out and the new token is revoked.
        h.Revocation.Gate = null;
        Assert.Equal(0, await h.PassAsync());
        h.F.Clock.Advance(TimeSpan.FromMinutes(16));
        Assert.Equal(1, await h.PassAsync());
        Assert.Equal("new-token", h.Revocation.Requests[^1].RevealToken());
        Assert.Empty(await h.RowsAsync());
        Assert.Equal(before - 1, metrics.Pending);
    }

    [Fact]
    public async Task ARefreshDuringAFailedPrunerRevocationIsNotCountedAsAnAttempt()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(
            h.Tokens(refresh: "old-token", bound: h.Subject),
            default
        );
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unavailable);
        TaskCompletionSource release = Hold(h, out Task entered);

        Task<int> pass = h.PassAsync();
        await entered.WaitAsync(TimeSpan.FromSeconds(30));
        long lease = h.Now.AddMinutes(15).UtcTicks;
        await h.Store.ReplaceAsync(
            h.Account(),
            Web,
            "new-token",
            ProviderTokenType.RefreshToken,
            default
        );
        release.SetResult();
        Assert.Equal(1, await pass);

        // The failure was of the old token: no attempt, no audit row, and
        // the row waits for its lease.
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(0, row.Attempts);
        Assert.Equal(lease, row.NextAttemptUtcTicks);
        Assert.False((await h.CodesAsync()).ContainsKey("RevocationFailed"));
    }

    [Fact]
    public async Task AProviderRetryAfterIsCappedAtOneDay()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unavailable)
            {
                RetryAfter = TimeSpan.MaxValue,
            };

        SubjectErasureStoreReport report = Assert.Single(
            await Erase(h, h.Subject)
        );
        Assert.Equal(TimeSpan.FromDays(1), report.RerunAfter);

        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        Assert.Equal(1, await h.PassAsync());
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(1, row.Attempts);
        Assert.Equal(h.Now.AddDays(1).UtcTicks, row.NextAttemptUtcTicks);
    }

    // Holds every revocation until the returned source is set; entered
    // completes when the first one arrives.
    private static bool UnreadableRow(string line) =>
        line.Contains(
            "A provider grant row of apple cannot be read",
            StringComparison.Ordinal
        );

    private static TaskCompletionSource Hold(GrantHarness h, out Task entered)
    {
        var arrived = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        h.Revocation.Gate = async _ =>
        {
            arrived.TrySetResult();
            await release.Task;
        };
        entered = arrived.Task;
        return release;
    }

    private static async Task UnlinkAsync(bool postgres)
    {
        using var metrics = new GrantMetrics();
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(
            h.Tokens(client: Web, bound: h.Subject),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(client: App, bound: h.Subject),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(
                provider: "google",
                client: "google-web",
                bound: h.Subject
            ),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(subject: "other", client: Web, bound: h.Other),
            default
        );
        long before = metrics.Pending;

        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);

        // Queued, not revoked: the unlink route makes no outbound call.
        Assert.Empty(h.Revocation.Requests);
        Assert.Equal(before + 2, metrics.Pending);
        Assert.True(h.Wake.TryTake());
        Assert.Equal<int>(
            [0, 0, 1, 1],
            (await h.RowsAsync()).Select(row => row.State).Order()
        );

        Assert.Equal(2, await h.PassAsync());

        Assert.Equal(
            new[] { App, Web },
            h.Revocation.Requests.Select(request => request.OAuthClientId)
                .Order()
                .ToArray()
        );
        // The google row of the subject and the other subject's Apple row stay.
        List<ProviderGrantRecord> left = await h.RowsAsync();
        Assert.Equal(2, left.Count);
        Assert.All(left, row => Assert.Equal(0, row.State));
        Assert.Equal(before, metrics.Pending);
        Assert.Equal(2, (await h.CodesAsync())["Revoked"]);
        // Nothing is due again.
        Assert.Equal(0, await h.PassAsync());
        Assert.Equal(2, h.Revocation.Requests.Count);
    }

    private static async Task ScheduleAsync(bool postgres)
    {
        using var metrics = new GrantMetrics();
        await using GrantHarness h = await GrantHarness.CreateAsync(
            postgres,
            options => options.MaximumUnlinkAttempts = 4
        );
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        long before = metrics.Pending;
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unavailable);

        // 1, 2 and 4 minutes after the first, second and third failure.
        foreach (
            (int attempts, int minutes) in new[] { (1, 1), (2, 2), (3, 4) }
        )
        {
            Assert.Equal(1, await h.PassAsync());
            ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
            Assert.Equal(1, row.State);
            Assert.Equal(attempts, row.Attempts);
            Assert.Equal(
                h.Now.AddMinutes(minutes).UtcTicks,
                row.NextAttemptUtcTicks
            );
            // Not due until then.
            Assert.Equal(0, await h.PassAsync());
            h.F.Clock.Advance(TimeSpan.FromMinutes(minutes));
        }

        // The fourth failure is the last: abandoned and deleted.
        Assert.Equal(1, await h.PassAsync());
        Assert.Empty(await h.RowsAsync());
        SortedDictionary<string, int> codes = await h.CodesAsync();
        Assert.Equal(4, codes["RevocationFailed"]);
        Assert.Equal(1, codes["Abandoned"]);
        Assert.False(codes.ContainsKey("Revoked"));
        Assert.Equal(4, h.Revocation.Requests.Count);
        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(SecurityRules.ProviderTokenAbandoned, signal.Rule);
        Assert.Equal("provider=apple reason=exhausted", signal.Detail);
        Assert.Equal(before - 1, metrics.Pending);
    }

    private static async Task UnboundAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(
            postgres,
            options => options.UnboundLifetime = TimeSpan.FromMinutes(5)
        );
        await h.Store.AcceptAsync(h.Tokens(subject: "unfinished"), default);
        await h.Store.AcceptAsync(
            h.Tokens(subject: "finished", bound: h.Subject),
            default
        );

        h.F.Clock.Advance(TimeSpan.FromMinutes(4));
        Assert.Equal(0, await h.PassAsync());
        Assert.Equal(2, (await h.RowsAsync()).Count);

        h.F.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(1, await h.PassAsync());

        // Revoked and deleted; the bound row is never the pruner's.
        ProviderGrantRecord left = Assert.Single(await h.RowsAsync());
        Assert.Equal(h.SubjectKey, left.SubjectKey);
        ProviderTokenRevocationRequest request = Assert.Single(
            h.Revocation.Requests
        );
        Assert.Equal("unfinished", request.Account.Subject);
        SortedDictionary<string, int> codes = await h.CodesAsync();
        Assert.Equal(1, codes["Revoked"]);
        Assert.Empty(h.Signals.Written);
        // An unbound row has no subject on its audit row.
        Assert.Contains(await h.GrantAuditsAsync(), audit =>
            audit.EventCode == "Authentication.ProviderGrantRevoked"
            && audit.AccountKey is null
        );

        // A failed revocation of an unbound row follows the same schedule.
        await h.Store.AcceptAsync(h.Tokens(subject: "stuck"), default);
        h.F.Clock.Advance(TimeSpan.FromMinutes(6));
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Rejected)
            {
                ProviderError = "invalid_client",
            };
        Assert.Equal(1, await h.PassAsync());
        ProviderGrantRecord stuck = Assert.Single(await h.RowsAsync(), row =>
            row.SubjectKey is null
        );
        Assert.Equal(1, stuck.State);
        Assert.Equal(1, stuck.Attempts);
    }

    private static async Task PruneUnreadableAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        h.Protector.Broken = true;

        Assert.Equal(1, await h.PassAsync());

        // Kept, not asked of the provider, signalled once, and tried again
        // only after six hours, so a node with a wrong key ring cannot
        // destroy what another node can read.
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(1, row.State);
        Assert.Equal(h.Now.AddHours(6).UtcTicks, row.NextAttemptUtcTicks);
        Assert.Empty(h.Revocation.Requests);
        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(SecurityRules.ProviderTokenAbandoned, signal.Rule);
        Assert.Equal("provider=apple reason=unreadable", signal.Detail);
        Assert.False((await h.CodesAsync()).ContainsKey("Abandoned"));
        Assert.Equal(0, await h.PassAsync());
        h.F.Clock.Advance(TimeSpan.FromHours(5));
        Assert.Equal(0, await h.PassAsync());
        Assert.Single(h.Signals.Written);

        // A node that can read the row revokes it.
        h.Protector.Broken = false;
        h.F.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(1, await h.PassAsync());
        Assert.Empty(await h.RowsAsync());
        Assert.Single(h.Revocation.Requests);
    }

    private static async Task TwoNodesAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        h.Revocation.Gate = async _ =>
        {
            entered.TrySetResult();
            await release.Task;
        };

        Task<int> first = h.PassAsync();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        // The first node holds the claim: the second finds nothing due.
        int second = await h.Node()
            .PassAsync(h.Revocation, 100, CancellationToken.None);
        release.SetResult();

        Assert.Equal(0, second);
        Assert.Equal(1, await first);
        Assert.Single(h.Revocation.Requests);
        Assert.Empty(await h.RowsAsync());
        Assert.Equal(1, (await h.CodesAsync())["Revoked"]);
    }

    private static async Task RaceDeleteAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        EfProviderGrantStore<GrantContext> other = h.Node();
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        TaskCompletionSource release = Hold(h, out Task entered);

        Task<int> pass = h.PassAsync();
        await entered.WaitAsync(TimeSpan.FromSeconds(30));
        // The pruner deletes the row it revoked while logins and refreshes
        // of the same row arrive: whichever commits first, none throws.
        release.SetResult();
        await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(index =>
                {
                    EfProviderGrantStore<GrantContext> node =
                        index % 2 == 0 ? h.Store : other;
                    return index % 4 < 2
                        ? node.AcceptAsync(
                            h.Tokens(
                                refresh: "token-" + index,
                                bound: h.Subject
                            ),
                            default
                        )
                        : node.ReplaceAsync(
                            h.Account(),
                            Web,
                            "token-" + index,
                            ProviderTokenType.RefreshToken,
                            default
                        );
                })
                .Append(pass)
        );

        // A login after the delete stores the row again; one before it takes
        // the queued row back, and the delete misses its version.
        ProviderGrantRecord row = Assert.Single(await h.RowsAsync());
        Assert.Equal(0, row.State);
        Assert.Equal(h.SubjectKey, row.SubjectKey);
    }

    private static async Task LeaseAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        await h.Store.QueueRevocationAsync(h.Subject, "apple", default);
        using var crash = new CancellationTokenSource();
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        h.Revocation.Gate = _ =>
        {
            entered.TrySetResult();
            return Task.Delay(Timeout.Infinite);
        };

        Task<int> doomed = h.Store.PassAsync(h.Revocation, 100, crash.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await crash.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => doomed);

        // The row is leased, so another pass leaves it alone...
        h.Revocation.Gate = null;
        Assert.Equal(0, await h.PassAsync());
        h.F.Clock.Advance(TimeSpan.FromMinutes(14));
        Assert.Equal(0, await h.PassAsync());
        // ...until the lease runs out.
        h.F.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(1, await h.PassAsync());
        Assert.Empty(await h.RowsAsync());
    }
}
