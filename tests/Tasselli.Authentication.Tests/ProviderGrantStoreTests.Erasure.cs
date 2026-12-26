using System.Collections.Immutable;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The subject erasure participant of the provider grant store.
public sealed partial class ProviderGrantStoreTests
{
    [Fact]
    public Task SqliteErasureRevokesAndDeletesEveryClientOfTheSubject() =>
        EraseRevokedAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresErasureRevokesAndDeletesEveryClientOfTheSubject() =>
        EraseRevokedAsync(postgres: true);

    [Fact]
    public Task SqliteARejectedOrUnavailableProviderLeavesAPartialRunToRerun() =>
        ErasePartialAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARejectedOrUnavailableProviderLeavesAPartialRunToRerun() =>
        ErasePartialAsync(postgres: true);

    [Fact]
    public Task SqliteAnUnsupportedProviderIsDeletedAsAbandoned() =>
        EraseUnsupportedAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnUnsupportedProviderIsDeletedAsAbandoned() =>
        EraseUnsupportedAsync(postgres: true);

    [Fact]
    public Task SqliteDeleteUnrevokedOnErasureDeletesWhatTheProviderDidNotRevoke() =>
        EraseOptOutAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresDeleteUnrevokedOnErasureDeletesWhatTheProviderDidNotRevoke() =>
        EraseOptOutAsync(postgres: true);

    [Fact]
    public Task SqliteARowThatCannotBeReadIsDeletedAndReportedDeletedOnly() =>
        EraseUnreadableAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARowThatCannotBeReadIsDeletedAndReportedDeletedOnly() =>
        EraseUnreadableAsync(postgres: true);

    [Fact]
    public async Task ErasureTouchesNeitherAnotherSubjectNorAnUnboundRow()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        await h.Store.AcceptAsync(
            h.Tokens(subject: "other", bound: h.Other),
            default
        );
        await h.Store.AcceptAsync(h.Tokens(subject: "unbound"), default);

        SubjectErasureStoreReport report = Assert.Single(
            await Erase(h, h.Subject)
        );

        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(1, report.Deleted);
        Assert.Equal(2, (await h.RowsAsync()).Count);
        Assert.Equal(
            "apple-subject-1",
            Assert.Single(h.Revocation.Requests).Account.Subject
        );
    }

    [Fact]
    public async Task ASubjectWithNoGrantsReportsZerosOnEveryRun()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);

        SubjectErasureStoreReport report = Assert.Single(
            await Erase(h, h.Subject)
        );

        Assert.Equal("tasselli.provider-grants", report.Participant);
        Assert.Equal("provider_grants", report.Store);
        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(0, report.Deleted);
        Assert.Equal(0, report.Pending);
        Assert.Null(report.RerunAfter);
        Assert.Equal(SubjectErasureStage.Product, h.Participant().Stage);
        Assert.Equal<string>(["provider_grants"], h.Participant().Stores);
        Assert.Equal("[provider grant erasure]", h.Participant().ToString());
    }

    [Fact]
    public async Task AnOutageKeepsTheRowsWhileALaterProductParticipantStillRuns()
    {
        await using ErasureHarness e = await ErasureHarness.CreateAsync(false);
        await e.SeedAsync();
        var revocation = new GrantRevocation
        {
            Answer = _ => new(ProviderTokenRevocationOutcome.Unavailable),
        };
        var store = new EfProviderGrantStore<ErasureContext>(
            e.F,
            new GrantProtector(),
            e.F.Store,
            "cloud",
            Options.Create(new ProviderGrantStoreOptions()),
            e.F.Clock
        );
        await store.AcceptAsync(Tokens(e.A), default);
        var later = new RanParticipant();
        SubjectEraser eraser = e.Eraser(
            participants:
            [
                new EfProviderGrantErasure<ErasureContext>(store, revocation),
                later,
            ],
            options: new SubjectErasureOptions
            {
                StopProductsAfterFailure = true,
            }
        );
        var request = new SubjectErasureRequest(e.A, "staff-1")
        {
            ErasureId = Guid.NewGuid(),
        };

        SubjectErasureReport first = await eraser.EraseAsync(request, default);

        SubjectErasureStoreReport grants = first.Stores.Single(item =>
            item.Participant == "tasselli.provider-grants"
        );
        Assert.Equal(SubjectErasureOutcome.Partial, grants.Outcome);
        Assert.Equal(1, grants.Pending);
        Assert.True(grants.RerunAfter >= TimeSpan.FromMinutes(5));
        Assert.Equal(SubjectErasureStatus.Incomplete, first.Status);
        Assert.True(first.RerunAfter >= TimeSpan.FromMinutes(5));
        Assert.Equal(1, later.Runs);
        Assert.Equal(1, await RowsOfAsync(e));

        // The provider answers again: the same ErasureId finishes the run.
        revocation.Answer = _ => new(ProviderTokenRevocationOutcome.Revoked);
        SubjectErasureReport second = await eraser.EraseAsync(request, default);

        SubjectErasureStoreReport done = second.Stores.Single(item =>
            item.Participant == "tasselli.provider-grants"
        );
        Assert.Equal(SubjectErasureOutcome.Done, done.Outcome);
        Assert.Equal(1, done.Deleted);
        Assert.Equal(0, await RowsOfAsync(e));
    }

    [Fact]
    public async Task ARefreshDuringAnErasureRevocationLeavesARerun()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(
            h.Tokens(refresh: "old-token", bound: h.Subject),
            default
        );
        TaskCompletionSource release = Hold(h, out Task entered);

        Task<ImmutableArray<SubjectErasureStoreReport>> erasing = Erase(
            h,
            h.Subject
        );
        await entered.WaitAsync(TimeSpan.FromSeconds(30));
        await h.Store.ReplaceAsync(
            h.Account(),
            Web,
            "new-token",
            ProviderTokenType.RefreshToken,
            default
        );
        release.SetResult();
        SubjectErasureStoreReport report = Assert.Single(await erasing);

        // The new token is still bound to the subject: not done.
        Assert.Equal(SubjectErasureOutcome.Partial, report.Outcome);
        Assert.Equal(0, report.Deleted);
        Assert.Equal(1, report.Pending);
        Assert.Equal(TimeSpan.FromMinutes(5), report.RerunAfter);
        Assert.Single(await h.RowsAsync());
        Assert.False((await h.CodesAsync()).ContainsKey("Revoked"));

        h.Revocation.Gate = null;
        report = Assert.Single(await Erase(h, h.Subject));
        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(1, report.Deleted);
        Assert.Equal("new-token", h.Revocation.Requests[^1].RevealToken());
        Assert.Empty(await h.RowsAsync());
    }

    [Fact]
    public async Task ARegistrationTakesOverARowAnUnfinishedErasureLeftBound()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await h.Store.AcceptAsync(
            h.Tokens(refresh: "first-token", bound: h.Subject),
            default
        );
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unavailable);
        Assert.Equal(
            SubjectErasureOutcome.Partial,
            Assert.Single(await Erase(h, h.Subject)).Outcome
        );

        // The same provider account signs in with no subject and registers
        // as another subject.
        await h.Store.AcceptAsync(h.Tokens(refresh: "second-token"), default);
        Assert.Equal(
            h.SubjectKey,
            Assert.Single(await h.RowsAsync()).SubjectKey
        );
        await h.Store.BindAsync(h.Account(), h.Other, default);
        Assert.Equal(
            AuthenticationRules.SubjectKey(h.Other),
            Assert.Single(await h.RowsAsync()).SubjectKey
        );

        // The rerun of the first erasure no longer reaches the grant...
        h.Revocation.Answer = _ => new(ProviderTokenRevocationOutcome.Revoked);
        int asked = h.Revocation.Requests.Count;
        SubjectErasureStoreReport rerun = Assert.Single(
            await Erase(h, h.Subject)
        );
        Assert.Equal(SubjectErasureOutcome.Done, rerun.Outcome);
        Assert.Equal(0, rerun.Deleted);
        Assert.Equal(asked, h.Revocation.Requests.Count);
        Assert.Equal(0, Assert.Single(await h.RowsAsync()).State);

        // ...and the new owner's unlink does.
        await h.Store.QueueRevocationAsync(h.Other, "apple", default);
        Assert.Equal(1, await h.PassAsync());
        Assert.Equal("second-token", h.Revocation.Requests[^1].RevealToken());
        Assert.Empty(await h.RowsAsync());
    }

    [Theory]
    [InlineData(typeof(TimeoutException), false)]
    [InlineData(typeof(InvalidOperationException), true)]
    [InlineData(typeof(ObjectDisposedException), false)]
    public async Task AnErasureKeepsARowWhileTheKeyStoreFails(
        Type cause,
        bool deleteUnrevoked
    )
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(
            false,
            options => options.DeleteUnrevokedOnErasure = deleteUnrevoked
        );
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        h.Protector.Cause = (Exception)
            Activator.CreateInstance(cause, "The key store failed.")!;
        h.Protector.Broken = true;

        SubjectErasureStoreReport report = Assert.Single(
            await Erase(h, h.Subject)
        );

        Assert.Equal(SubjectErasureOutcome.Partial, report.Outcome);
        Assert.Equal(0, report.Deleted);
        Assert.Equal(1, report.Pending);
        Assert.Equal(1, report.Unreadable);
        Assert.NotNull(report.RerunAfter);
        Assert.Single(await h.RowsAsync());
        Assert.Empty(h.Revocation.Requests);
        Assert.Empty(h.Signals.Written);

        h.Protector.Broken = false;
        report = Assert.Single(await Erase(h, h.Subject));

        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(1, report.Deleted);
        Assert.Single(h.Revocation.Requests);
        Assert.Empty(await h.RowsAsync());
    }

    [Fact]
    public async Task DeleteUnrevokedOnErasureKeepsTheRowsWhileTheKeyCannotBeRead()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(
            false,
            options => options.DeleteUnrevokedOnErasure = true
        );
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        // A node whose key ring cannot unwrap the key row: the payload may
        // still be revocable by another node, so the option does not apply.
        h.Protector.BrokenPurpose = "provider-grant-key";

        SubjectErasureStoreReport report = Assert.Single(
            await new EfProviderGrantErasure<GrantContext>(
                h.Node(),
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
        Assert.Equal(report.Pending, report.Unreadable);
        Assert.Single(await h.RowsAsync());
        Assert.Empty(h.Revocation.Requests);
        Assert.False((await h.CodesAsync()).ContainsKey("Abandoned"));
        Assert.Empty(h.Signals.Written);
    }

    [Fact]
    public async Task AnErasureReadsPastOneHundredRowsOnce()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        for (int index = 0; index < 205; index++)
        {
            await h.Store.AcceptAsync(
                h.Tokens(subject: "account-" + index, bound: h.Subject),
                default
            );
        }
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unavailable);

        // Every kept row is asked once: the cursor moves past it.
        SubjectErasureStoreReport report = Assert.Single(
            await Erase(h, h.Subject)
        );
        Assert.Equal(205, report.Pending);
        Assert.Equal(205, h.Revocation.Requests.Count);
        Assert.Equal(
            205,
            h.Revocation.Requests.Select(request => request.Account.Subject)
                .Distinct()
                .Count()
        );

        h.Revocation.Answer = _ => new(ProviderTokenRevocationOutcome.Revoked);
        report = Assert.Single(await Erase(h, h.Subject));
        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(205, report.Deleted);
        Assert.Empty(await h.RowsAsync());
    }

    private static async Task EraseRevokedAsync(bool postgres)
    {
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

        SubjectErasureStoreReport report = Assert.Single(
            await Erase(h, h.Subject)
        );

        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(3, report.Deleted);
        Assert.Equal(0, report.Pending);
        Assert.Null(report.RerunAfter);
        Assert.Empty(await h.RowsAsync());
        // Both Apple clients are revoked on their own, with their own id.
        Assert.Equal(
            new[] { App, Web, "google-web" },
            h.Revocation.Requests.Select(request => request.OAuthClientId)
                .Order()
                .ToArray()
        );
        Assert.All(h.Revocation.Requests, request =>
        {
            Assert.Equal(ProviderTokenType.RefreshToken, request.Type);
            Assert.Equal("apple-subject-1", request.Account.Subject);
            Assert.Equal(GrantHarness.Issuer, request.Account.Issuer);
        });
        SortedDictionary<string, int> codes = await h.CodesAsync();
        Assert.Equal(3, codes["Stored"]);
        Assert.Equal(3, codes["Revoked"]);
        Assert.False(codes.ContainsKey("Abandoned"));
        Assert.Empty(h.Signals.Written);
    }

    private static async Task ErasePartialAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(
            h.Tokens(client: Web, bound: h.Subject),
            default
        );
        await h.Store.AcceptAsync(
            h.Tokens(client: App, bound: h.Subject),
            default
        );
        h.Revocation.Answer = request =>
            request.OAuthClientId == Web
                ? new(ProviderTokenRevocationOutcome.Rejected)
                {
                    ProviderError = "invalid_client",
                }
                : new(ProviderTokenRevocationOutcome.Unavailable)
                {
                    RetryAfter = TimeSpan.FromMinutes(20),
                };

        SubjectErasureStoreReport report = Assert.Single(
            await Erase(h, h.Subject)
        );

        Assert.Equal(SubjectErasureOutcome.Partial, report.Outcome);
        Assert.Equal(2, report.Pending);
        Assert.Equal(0, report.Deleted);
        Assert.Equal(TimeSpan.FromMinutes(20), report.RerunAfter);
        Assert.Equal(2, (await h.RowsAsync()).Count);
        Assert.Equal(2, (await h.CodesAsync())["RevocationFailed"]);

        // No retry hint: at least five minutes.
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unavailable);
        report = Assert.Single(await Erase(h, h.Subject));
        Assert.Equal(TimeSpan.FromMinutes(5), report.RerunAfter);

        // A rerun after the provider is back finishes, with the same rows.
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.AlreadyInvalid);
        report = Assert.Single(await Erase(h, h.Subject));
        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(2, report.Deleted);
        Assert.Equal(0, report.Pending);
        Assert.Empty(await h.RowsAsync());
        // A run with nothing left is the same shape.
        report = Assert.Single(await Erase(h, h.Subject));
        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(0, report.Deleted);
        Assert.Empty(h.Signals.Written);
    }

    private static async Task EraseUnsupportedAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(
            h.Tokens(provider: "microsoft", bound: h.Subject),
            default
        );
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unsupported);

        SubjectErasureStoreReport report = Assert.Single(
            await Erase(h, h.Subject)
        );

        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(1, report.Deleted);
        Assert.Empty(await h.RowsAsync());
        SortedDictionary<string, int> codes = await h.CodesAsync();
        Assert.Equal(1, codes["Abandoned"]);
        Assert.False(codes.ContainsKey("Revoked"));
        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(SecurityRules.ProviderTokenAbandoned, signal.Rule);
        Assert.Equal(SecuritySeverity.Medium, signal.Severity);
        Assert.Equal(h.SubjectKey, signal.SubjectKey);
        Assert.Equal("provider=microsoft reason=unsupported", signal.Detail);
    }

    private static async Task EraseOptOutAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(
            postgres,
            options => options.DeleteUnrevokedOnErasure = true
        );
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        h.Revocation.Answer = _ =>
            new(ProviderTokenRevocationOutcome.Unavailable);

        SubjectErasureStoreReport report = Assert.Single(
            await Erase(h, h.Subject)
        );

        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(1, report.Deleted);
        Assert.Equal(0, report.Pending);
        Assert.Null(report.RerunAfter);
        Assert.Empty(await h.RowsAsync());
        SortedDictionary<string, int> codes = await h.CodesAsync();
        Assert.Equal(1, codes["RevocationFailed"]);
        Assert.Equal(1, codes["Abandoned"]);
        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(SecurityRules.ProviderTokenAbandoned, signal.Rule);
        Assert.Equal("provider=apple reason=erasure", signal.Detail);
    }

    private static async Task EraseUnreadableAsync(bool postgres)
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(postgres);
        await h.Store.AcceptAsync(h.Tokens(bound: h.Subject), default);
        h.Protector.Broken = true;

        SubjectErasureStoreReport report = Assert.Single(
            await Erase(h, h.Subject)
        );

        // Deleted only: Unreadable would mean rows that were left.
        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(1, report.Deleted);
        Assert.Equal(0, report.Unreadable);
        Assert.Equal(0, report.Pending);
        Assert.Null(report.RerunAfter);
        Assert.Empty(await h.RowsAsync());
        Assert.Empty(h.Revocation.Requests);
        Assert.Equal(1, (await h.CodesAsync())["Abandoned"]);
        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(SecurityRules.ProviderTokenAbandoned, signal.Rule);
        Assert.Equal("provider=apple reason=unreadable", signal.Detail);
    }

    private static async Task<ImmutableArray<SubjectErasureStoreReport>> Erase(
        GrantHarness h,
        AuthenticationSubject subject
    ) =>
        await h.Participant()
            .EraseAsync(
                new SubjectErasureContext(
                    new SubjectErasureRequest(subject, "staff-1"),
                    h.Now
                ),
                default
            );

    private static ProviderTokens Tokens(AuthenticationSubject subject) =>
        new(
            new ProviderAccountKey(
                "apple",
                GrantHarness.Issuer,
                "apple-subject-1"
            ),
            Web,
            OidcLoginPurpose.Login,
            "context-1",
            ProviderTokenOrigin.Redirect,
            DateTimeOffset.UnixEpoch,
            subject,
            "refresh-token-canary-1",
            null,
            null,
            []
        );

    private static async Task<int> RowsOfAsync(ErasureHarness e)
    {
        await using ErasureContext context = e.F.CreateDbContext();
        return context
            .Set<ProviderGrantRecord>()
            .Count(row => row.State != GrantHarness.KeyRow);
    }

    // A product participant that records that it ran.
    private sealed class RanParticipant : ISubjectErasureParticipant
    {
        public int Runs { get; private set; }

        public string Name => "product.later";

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public ImmutableArray<string> Stores => ["later"];

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        )
        {
            Runs++;
            return Task.FromResult<ImmutableArray<SubjectErasureStoreReport>>([
                new(Name, "later", SubjectErasureOutcome.Done),
            ]);
        }
    }
}
