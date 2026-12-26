using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// The whole way of a mailbox connected by consent (RFC 0022), in an
// application written as the RFC shows it.
public sealed class MailboxConsentProductTests
{
    private const string Google = ProductHost.Google;
    private const string Microsoft = ProductHost.Microsoft;
    private const string Second = "5d9f0f5c-2f8e-4a57-9d5e-3c1b7a9d2e22";

    [Theory]
    [InlineData(Microsoft)]
    [InlineData(Google)]
    public async Task AConnectedMailboxSendsWithTheTokenOfItsConsent(
        string provider
    )
    {
        await using ProductHost host = await ProductHost.StartAsync(provider);
        Assert.Equal("connected", await host.ConnectAsync());
        Mailbox mailbox = await host.MailboxAsync();
        Assert.True(mailbox.Enabled);
        Assert.Equal(2, mailbox.Revision);
        Assert.Equal(host.Provider.Address, mailbox.Address);
        Assert.True((await host.GrantAsync())!.LargeMessages);

        Assert.Equal(MailOutboxState.Accepted, (await host.SendAsync()).State);
        (string path, string token) = Assert.Single(host.Provider.Sent);
        Assert.Equal("Bearer access-of-refresh-of-code-1", token);
        // The mailbox is named, and never "me".
        Assert.Equal(
            provider == Google
                ? "/upload/gmail/v1/users/"
                    + host.Provider.Address
                    + "/messages/send"
                : "/v1.0/users/" + host.Provider.Account + "/sendMail",
            path
        );
        Assert.Empty(host.System.Sent);

        // An hour later the stored token still works, also the replaced one
        // of Microsoft.
        host.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(MailOutboxState.Accepted, (await host.SendAsync()).State);
        Assert.Equal(
            [
                "refresh-of-code-1",
                "refresh-of-code-1" + (provider == Google ? "" : "+"),
            ],
            host.Provider.Renewed
        );
    }

    [Fact]
    public async Task OnlyTheSameAccountReconnects()
    {
        await using ProductHost host = await ProductHost.StartAsync();
        Assert.Equal("connected", await host.ConnectAsync());
        Assert.Equal(MailOutboxState.Accepted, (await host.SendAsync()).State);
        Assert.Equal("connected", await host.ConnectAsync());
        MailboxGrantRecord grant = (await host.GrantAsync())!;

        string account = host.Provider.Account;
        host.Provider.Account = Second;
        Assert.Equal("other-account", await host.ConnectAsync());
        MailboxGrantRecord after = (await host.GrantAsync())!;
        Assert.Equal(grant.Version, after.Version);
        Assert.Equal(grant.ProtectedPayload, after.ProtectedPayload);
        Mailbox mailbox = await host.MailboxAsync();
        Assert.Equal(account, mailbox.MailboxId);
        Assert.Equal(3, mailbox.Revision);

        // The cached token of the first consent is not used any more.
        Assert.Equal(MailOutboxState.Accepted, (await host.SendAsync()).State);
        Assert.Equal(
            [
                "Bearer access-of-refresh-of-code-1",
                "Bearer access-of-refresh-of-code-2",
            ],
            host.Provider.Sent.Select(mail => mail.Token)
        );
    }

    [Fact]
    public async Task AMailboxOfMicrosoftDisconnectsAndConnectsAgainAtOnce()
    {
        await using ProductHost host = await ProductHost.StartAsync();
        Assert.Equal("connected", await host.ConnectAsync());
        await host.DisconnectAsync();
        Assert.Null(await host.GrantAsync());

        // Nothing is held after a disconnect: the authority refuses first.
        MailOutboxRecord refused = await host.SendAsync();
        Assert.Equal(MailOutboxState.Failed, refused.State);
        Assert.Equal(MailFailure.Unavailable, refused.LastFailure);
        Assert.Empty(host.Provider.Sent);

        // Microsoft has no call for it, so the row holds nothing back.
        await host.PassAsync();
        MailboxRevocationRecord row = Assert.Single(
            await host.RevocationsAsync()
        );
        Assert.NotNull(row.FinishedUtcTicks);
        Assert.Null(row.ProtectedPayload);
        Assert.Empty(host.Provider.Revoked);

        // Without a consent any account connects.
        host.Provider.Account = Second;
        Assert.Equal("connected", await host.ConnectAsync());
        Assert.Equal(MailOutboxState.Accepted, (await host.SendAsync()).State);
        Assert.Contains(Second, Assert.Single(host.Provider.Sent).Path);
    }

    [Fact]
    public async Task AMailboxOfGoogleWaitsForTheRevocationOfItsAccount()
    {
        await using ProductHost host = await ProductHost.StartAsync(Google);
        Assert.Equal("connected", await host.ConnectAsync());
        await host.DisconnectAsync();
        Assert.Equal(MailOutboxState.Failed, (await host.SendAsync()).State);
        await host.PassAsync();
        Assert.Empty(host.Provider.Revoked);

        host.Clock.Advance(MailboxRevocations.Wait);
        string? during = null;
        host.Provider.WhileRevoking = async () =>
            during = await host.ConnectAsync();
        await host.PassAsync();
        Assert.Equal("try-again", during);
        Assert.Equal(["refresh-of-code-1"], host.Provider.Revoked);
        Assert.Null(await host.GrantAsync());
        Assert.False((await host.MailboxAsync()).Enabled);

        host.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal("connected", await host.ConnectAsync());
        Assert.Equal(MailOutboxState.Accepted, (await host.SendAsync()).State);
        Assert.Equal(
            "Bearer access-of-refresh-of-code-3",
            Assert.Single(host.Provider.Sent).Token
        );
    }

    [Fact]
    public async Task ASmallMailboxRefusesALargeMail()
    {
        await using ProductHost host = await ProductHost.StartAsync();
        Assert.Equal("connected", await host.ConnectAsync("?small=true"));
        MailOutboxRecord large = await host.SendAsync(2_500_000);
        Assert.Equal(MailOutboxState.Failed, large.State);
        Assert.Equal(MailFailure.MessageTooLarge, large.LastFailure);
        Assert.Empty(host.Provider.Renewed);
        Assert.Empty(host.Provider.Sent);

        Assert.Equal(
            MailOutboxState.Accepted,
            (await host.SendAsync(100_000)).State
        );
        Assert.Single(host.Provider.Sent);

        // The route of the RFC keeps the choice.
        Assert.Equal("connected", await host.ConnectAsync());
        Assert.False((await host.GrantAsync())!.LargeMessages);
        Assert.Equal("connected", await host.ConnectAsync("?small=false"));
        Assert.True((await host.GrantAsync())!.LargeMessages);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACompletionThatThrowsLeavesNothing(bool changed)
    {
        await using ProductHost host = await ProductHost.StartAsync();
        if (!changed)
        {
            // Both rows are in the context and not saved.
            host.Failure.Throw = () => throw new InvalidOperationException();
        }
        Assert.Equal(
            "failed",
            await host.ConnectAsync(beforeFinish: async () =>
            {
                if (changed)
                {
                    // Someone changed the mailbox while the person was away.
                    await using AppDb db = await host.OpenAsync();
                    Mailbox row = db.Mailboxes.Single();
                    row.Revision++;
                    await db.SaveChangesAsync();
                }
            })
        );
        Assert.Null(await host.GrantAsync());
        Mailbox mailbox = await host.MailboxAsync();
        Assert.False(mailbox.Enabled);
        Assert.Null(mailbox.MailboxId);
        Assert.Equal(changed ? 2 : 1, mailbox.Revision);

        host.Failure.Throw = null;
        Assert.Equal("connected", await host.ConnectAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AMailboxThatChangesDuringAnUploadLeavesNoUnknownOutcome(
        bool reconnects
    )
    {
        await using ProductHost host = await ProductHost.StartAsync(
            attempts: 2
        );
        Assert.Equal("connected", await host.ConnectAsync());
        string? word = null;
        host.Provider.WhileUploading = async () =>
        {
            if (reconnects)
            {
                word = await host.ConnectAsync();
            }
            else
            {
                await host.DisconnectAsync();
            }
        };
        MailOutboxRecord mail = await host.SendAsync(2_500_000);
        Assert.Null(host.Provider.WhileUploading);
        Assert.Equal(reconnects ? "connected" : null, word);
        // Nothing was sent, and the outbox knows it.
        Assert.Equal(MailOutboxState.Pending, mail.State);
        Assert.Equal(MailFailure.Unavailable, mail.LastFailure);
        Assert.Equal(0, mail.UnknownAttempts);
        Assert.Empty(host.Provider.Sent);

        host.Clock.Advance(TimeSpan.FromHours(1));
        mail = await host.TryAsync(mail.Id);
        Assert.Equal(
            reconnects ? MailOutboxState.Accepted : MailOutboxState.Failed,
            mail.State
        );
        Assert.Equal(reconnects ? 1 : 0, host.Provider.Sent.Count);
    }

    [Fact]
    public async Task AReconnectionAfterTheWaitSendsOnlyNewMail()
    {
        await using ProductHost host = await ProductHost.StartAsync();
        Assert.Equal("connected", await host.ConnectAsync());
        host.Provider.EndConsents();
        MailOutboxRecord old = await host.SendAsync();
        Assert.Equal(MailOutboxState.Pending, old.State);
        Assert.StartsWith("Held; ", old.LastError);

        host.Clock.Advance(TimeSpan.FromDays(3));
        old = await host.TryAsync(old.Id);
        Assert.Equal(MailOutboxState.Failed, old.State);
        Assert.Null(old.Payload);

        Assert.Equal("connected", await host.ConnectAsync());
        // The one mail that is due is the new one.
        MailOutboxRecord mail = await host.SendAsync();
        Assert.Equal(MailOutboxState.Accepted, mail.State);
        Assert.Single(host.Provider.Sent);
        await using AppDb db = await host.OpenAsync();
        Assert.Equal(
            MailOutboxState.Failed,
            db.Set<MailOutboxRecord>().Single(row => row.Id == old.Id).State
        );
    }

    [Fact]
    public async Task ASmallMailboxStaysSmallAfterAnErasure()
    {
        await using ProductHost host = await ProductHost.StartAsync();
        Assert.Equal("connected", await host.ConnectAsync("?small=true"));
        await host.EraseAsync();
        MailboxGrantRecord erased = (await host.GrantAsync())!;
        Assert.NotNull(erased.EndedUtcTicks);
        Assert.Null(erased.ProtectedPayload);

        host.Provider.Account = Second;
        Assert.Equal("connected", await host.ConnectAsync());
        Assert.DoesNotContain("Mail.ReadWrite", host.Provider.Scopes);
        Assert.Contains("Mail.Send", host.Provider.Scopes);
        MailboxGrantRecord grant = (await host.GrantAsync())!;
        Assert.False(grant.LargeMessages);
        Assert.Null(grant.EndedUtcTicks);
    }

    [Fact]
    public async Task AFlowUnderWayDoesNotSurviveARecovery()
    {
        await using ProductHost host = await ProductHost.StartAsync();
        Assert.Equal(
            "failed",
            await host.ConnectAsync(beforeFinish: host.RecoverAsync)
        );
        // The code was never used.
        Assert.Equal(0, host.Provider.Redeemed);
        Assert.Null(await host.GrantAsync());
        Assert.False((await host.MailboxAsync()).Enabled);
        Assert.Equal("connected", await host.ConnectAsync());
    }
}
