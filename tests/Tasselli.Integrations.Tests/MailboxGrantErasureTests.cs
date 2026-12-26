using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// The erasure of a person who connected mailboxes (RFC 0022).
public sealed class MailboxGrantErasureTests
{
    private static readonly TimeSpan Due = TimeSpan.FromMinutes(15);

    [Fact]
    public Task SqliteAnErasureEndsTheConsentsAndRevokesThemByItself() =>
        ErasedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnErasureEndsTheConsentsAndRevokesThemByItself() =>
        ErasedAsync(true);

    [Fact]
    public Task SqliteAProviderThatIsDownLeavesTheErasurePartial() =>
        DownAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAProviderThatIsDownLeavesTheErasurePartial() =>
        DownAsync(true);

    [Fact]
    public Task SqliteEveryTenantIsErasedAlsoNextToABrokenOne() =>
        TenantsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresEveryTenantIsErasedAlsoNextToABrokenOne() =>
        TenantsAsync(true);

    [Fact]
    public async Task APersonWithoutConsentsIsDoneAtOnce()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(
            f.Consent("b", person: MailboxGrantFixture.Bob)
        );
        Assert.Equal("tasselli.mailbox-grants", node.Erasure.Name);
        Assert.Equal(SubjectErasureStage.Notifications, node.Erasure.Stage);
        Assert.Equal<string>(
            ["mailbox_grants", "mailbox_revocations"],
            node.Erasure.Stores
        );

        ImmutableArray<SubjectErasureStoreReport> reports =
            await node.EraseAsync(MailboxGrantFixture.Ada);

        Assert.Equal(node.Erasure.Stores, reports.Select(item => item.Store));
        Assert.All(reports, item =>
        {
            Assert.Equal(SubjectErasureOutcome.Done, item.Outcome);
            Assert.Equal(0, item.Redacted + item.Pending);
            Assert.Null(item.RerunAfter);
        });
    }

    [Fact]
    public async Task ARevocationOfMicrosoftNeedsNoSecondRun()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(
            f.Consent("a", provider: MailboxGrantFixture.Microsoft)
        );
        f.Revocation.Result = new(ProviderTokenRevocationOutcome.Unsupported);
        Assert.All(await node.EraseAsync(MailboxGrantFixture.Ada), item =>
        {
            Assert.Equal(SubjectErasureOutcome.Done, item.Outcome);
            Assert.Equal(1, item.Redacted);
        });
        Assert.Equal(
            ["a  microsoft-mail RevocationUnsupported"],
            await f.NotesAsync()
        );
    }

    [Theory]
    [MemberData(
        nameof(PlayedProtector.Outages),
        MemberType = typeof(PlayedProtector)
    )]
    public async Task AProtectorThatDoesNotAnswerKeepsTheConsentForTheNextRun(
        Type outage
    )
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a"));
        f.Protector.Fail(outage);
        SubjectErasureStoreReport grants = (
            await node.EraseAsync(MailboxGrantFixture.Ada)
        )[0];
        Assert.Equal(SubjectErasureOutcome.Partial, grants.Outcome);
        Assert.Equal(1, grants.Pending);
        Assert.NotNull(grants.RerunAfter);
        Assert.NotNull((await f.GrantAsync("a"))!.ProtectedPayload);

        // One that can never be read has nothing to revoke.
        f.Protector.OnRead = null;
        await f.EditAsync<MailboxGrantRecord>(
            row => row.ProtectedPayload = "damaged",
            row => row.ConnectionId == "a"
        );
        Assert.All(await node.EraseAsync(MailboxGrantFixture.Ada), item =>
            Assert.Equal(SubjectErasureOutcome.Done, item.Outcome)
        );
        Assert.Null((await f.GrantAsync("a"))!.ProtectedPayload);
        Assert.Empty(await f.RevocationsAsync());
        Assert.Equal(
            ["a  google-mail RevocationAbandoned"],
            await f.NotesAsync()
        );
        Assert.Single(f.Log.Warnings);
        // An erased consent has no token, which is not one that is lost.
        await node.DisconnectAsync("a");
        Assert.Single(await f.NotesAsync());
        Assert.Single(f.Log.Warnings);
    }

    // Left by a disconnect before the erasure, which would give it up at the
    // first try.
    [Theory]
    [MemberData(
        nameof(PlayedProtector.Outages),
        MemberType = typeof(PlayedProtector)
    )]
    public async Task AnOutageDoesNotGiveUpAWaitingRevocation(Type outage)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a", token: "a"));
        await node.DisconnectAsync("a");
        f.Clock.Advance(Due);
        f.Protector.Fail(outage);

        Assert.Equal(
            1,
            (await node.EraseAsync(MailboxGrantFixture.Ada))[1].Pending
        );
        await node.PassAsync();

        MailboxRevocationRecord row = Assert.Single(await f.RevocationsAsync());
        Assert.NotNull(row.ProtectedPayload);
        Assert.Equal(0, row.Attempts);
        Assert.Empty(await f.NotesAsync());
        f.Protector.OnRead = null;
        await node.EraseAsync(MailboxGrantFixture.Ada);
        Assert.Equal(["a"], f.Revocation.Tokens);
    }

    [Fact]
    public async Task ATokenNobodyCanReadDoesNotHoldTheErasure()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a"));
        // Left by a disconnect before the erasure.
        await node.DisconnectAsync("a");
        await f.EditAsync<MailboxRevocationRecord>(
            row => row.ProtectedPayload = "damaged",
            row => row.ConnectionId == "a"
        );
        SubjectErasureStoreReport waiting = (
            await node.EraseAsync(MailboxGrantFixture.Ada)
        )[1];
        Assert.Equal(SubjectErasureOutcome.Partial, waiting.Outcome);
        Assert.Equal(Due, waiting.RerunAfter);
        f.Clock.Advance(Due);
        Assert.All(await node.EraseAsync(MailboxGrantFixture.Ada), item =>
            Assert.Equal(SubjectErasureOutcome.Done, item.Outcome)
        );
        Assert.Equal(
            ["a  google-mail RevocationAbandoned"],
            await f.NotesAsync()
        );
    }

    [Fact]
    public async Task AConsentSavedDuringTheRunIsEndedByTheSecondPass()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        var late = new Completion(() =>
            node.ConnectAsync(f.Consent("a", token: "late", person: h.A))
        );

        SubjectErasureReport report = await h.Eraser(
                participants: [node.Erasure, late]
            )
            .EraseAsync(new(h.A, "staff-1"), default);

        // The revocation waits, so the host runs it once more.
        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.Equal(Due, report.RerunAfter);
        Assert.Equal(
            1,
            report
                .Stores.Single(store => store.Store == "mailbox_grants")
                .Redacted
        );
        Assert.Null((await f.GrantAsync("a"))!.ProtectedPayload);
        Assert.Single(await f.RevocationsAsync());
    }

    // SQLite lets no other write in once the erasure has begun its own.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresARenewalDuringTheErasureGivesTheNewTokenToIt()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(true);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a", token: "first"));
        MailboxGrant grant = (await node.Store.FindAsync("a", null, default))!;
        string renewed = f.Consent(
            "a",
            token: "second"
        ).Grant.ProtectedPayload!;
        bool stored = false;
        f.Protector.OnRead = () =>
        {
            f.Protector.OnRead = null;
            stored = node
                .Store.TryRenewAsync(grant, renewed, f.Clock.Now, default)
                .GetAwaiter()
                .GetResult();
        };

        await node.EraseAsync(MailboxGrantFixture.Ada);

        Assert.True(stored);
        Assert.Null((await f.GrantAsync("a"))!.ProtectedPayload);
        f.Clock.Advance(Due);
        await node.EraseAsync(MailboxGrantFixture.Ada);
        Assert.Equal(["second"], f.Revocation.Tokens);
    }

    private static async Task ErasedAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a", token: "a", large: false));
        await node.ConnectAsync(f.Consent("left", "account-2", token: "left"));
        await node.DisconnectAsync("left");
        await node.ConnectAsync(f.Consent("shared", "account-3", token: "x"));
        await node.ConnectAsync(
            f.Consent("bob", "account-3", person: MailboxGrantFixture.Bob)
        );
        long version = (await f.GrantAsync("a"))!.Version;
        f.Clock.Advance(TimeSpan.FromMinutes(1));

        ImmutableArray<SubjectErasureStoreReport> first = await node.EraseAsync(
            MailboxGrantFixture.Ada
        );

        Assert.Equal(SubjectErasureOutcome.Done, first[0].Outcome);
        Assert.Equal(2, first[0].Redacted);
        Assert.Equal(SubjectErasureOutcome.Partial, first[1].Outcome);
        Assert.Equal(3, first[1].Pending);
        Assert.Equal(Due, first[1].RerunAfter);
        Assert.Empty(f.Revocation.Calls);
        MailboxGrantRecord row = (await f.GrantAsync("a"))!;
        Assert.Equal(f.Clock.Now.UtcTicks, row.EndedUtcTicks);
        Assert.Null(row.ProtectedPayload);
        Assert.Null(row.AccountHash);
        Assert.Null(row.SubjectKey);
        Assert.False(row.LargeMessages);
        Assert.Equal(version + 1, row.Version);
        Assert.NotNull(await node.Store.FindAsync("a", null, default));

        // A second run too early changes nothing and says how long is left.
        f.Clock.Advance(TimeSpan.FromMinutes(5));
        ImmutableArray<SubjectErasureStoreReport> early = await node.EraseAsync(
            MailboxGrantFixture.Ada
        );
        Assert.Equal(0, early[0].Redacted);
        Assert.Equal(TimeSpan.FromMinutes(10), early[1].RerunAfter);

        // Without the pass of any node. The account that somebody else
        // connected keeps its consent.
        f.Clock.Advance(TimeSpan.FromMinutes(10));
        ImmutableArray<SubjectErasureStoreReport> last = await node.EraseAsync(
            MailboxGrantFixture.Ada
        );
        Assert.Equal(SubjectErasureOutcome.Done, last[1].Outcome);
        Assert.Equal(3, last[1].Redacted);
        Assert.Null(last[1].RerunAfter);
        Assert.Equal(["a", "left"], f.Revocation.Tokens.Order());
        Assert.Null((await f.GrantAsync("bob"))!.EndedUtcTicks);
        Assert.All(await f.RevocationsAsync(), left =>
            Assert.Null(left.SubjectKey)
        );
        Assert.Equal(
            ["a  google-mail Revoked", "left  google-mail Revoked"],
            await f.NotesAsync()
        );

        // Somebody else connects the mailbox again, with another account.
        await node.ConnectAsync(
            f.Consent("a", "account-9", person: MailboxGrantFixture.Bob)
        );
        Assert.Null((await f.GrantAsync("a"))!.EndedUtcTicks);
        Assert.True((await f.GrantAsync("a"))!.Version > version + 1);
    }

    private static async Task DownAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a"));
        f.Revocation.Result = new(ProviderTokenRevocationOutcome.Unavailable);
        int runs = 0;
        while (true)
        {
            SubjectErasureStoreReport report = (
                await node.EraseAsync(MailboxGrantFixture.Ada)
            )[1];
            if (report.Outcome == SubjectErasureOutcome.Done)
            {
                break;
            }
            runs++;
            Assert.Equal(SubjectErasureOutcome.Partial, report.Outcome);
            Assert.Null(report.ErrorCode);
            Assert.Equal(1, report.Pending);
            f.Clock.Advance(report.RerunAfter!.Value);
        }
        Assert.Equal(12, runs);
        Assert.Equal(12, f.Revocation.Calls.Count);
        Assert.Equal(
            ["a  google-mail RevocationAbandoned"],
            await f.NotesAsync()
        );
    }

    private static async Task TenantsAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server, tenants: 4);
        await using MailboxGrantFixture.Node node = f.Start();
        foreach (short index in new short[] { 1, 2, 3 })
        {
            await node.ConnectAsync(
                f.Consent("a", index: index, token: "token-" + index)
            );
        }
        f.Unmapped.Add(0);
        f.Router!.Broken.Add(2);

        ImmutableArray<SubjectErasureStoreReport> first = await node.EraseAsync(
            MailboxGrantFixture.Ada
        );
        Assert.Equal(2, first.Length);
        Assert.All(first, item =>
        {
            Assert.Equal(SubjectErasureOutcome.Failed, item.Outcome);
            Assert.Equal(
                SubjectErasureErrors.ParticipantFailed,
                item.ErrorCode
            );
        });
        Assert.Equal(2, first[0].Redacted);
        Assert.NotNull((await f.GrantAsync("a", 3))!.EndedUtcTicks);

        f.Router.Broken.Clear();
        ImmutableArray<SubjectErasureStoreReport> second =
            await node.EraseAsync(MailboxGrantFixture.Ada);
        Assert.Equal(1, second[0].Redacted);
        Assert.Equal(SubjectErasureOutcome.Partial, second[1].Outcome);
        Assert.Equal(3, second[1].Pending);
        f.Clock.Advance(Due);
        Assert.All(await node.EraseAsync(MailboxGrantFixture.Ada), item =>
            Assert.Equal(SubjectErasureOutcome.Done, item.Outcome)
        );
        Assert.Equal(
            ["token-1", "token-2", "token-3"],
            f.Revocation.Tokens.Order()
        );
        Assert.Equal(["a 2 google-mail Revoked"], await f.NotesAsync(2));
    }

    // The finish of a consent that had passed its checks before the run.
    private sealed class Completion(Func<Task> save)
        : ISubjectErasureParticipant
    {
        public string Name => "product.finish";

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public ImmutableArray<string> Stores => ["mailboxes"];

        public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        )
        {
            await save();
            return [new(Name, "mailboxes", SubjectErasureOutcome.Done)];
        }
    }
}
