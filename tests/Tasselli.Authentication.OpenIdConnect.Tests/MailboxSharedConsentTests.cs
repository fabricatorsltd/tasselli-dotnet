using System.Net;
using System.Text.Json;
using Tasselli.Application.Mailing;

namespace Tasselli.Integrations.Tests;

// Consents to read, and consents for a shared mailbox.
public sealed class MailboxSharedConsentTests
{
    private const string Id = MailboxConsentFixture.Connection;
    private const string Sales = "sales@example.com";
    private const string SalesInbox =
        "https://graph.microsoft.com/v1.0/users/sales%40example.com/mailFolders/inbox?$select=id";
    private const string Base = "openid profile offline_access User.Read ";
    private const MailCapability Both =
        MailCapability.Send | MailCapability.Read;

    [Theory]
    // The default of LargeMessages stays on: it means nothing here.
    [InlineData(MailCapability.Read, true, "Mail.Read", false)]
    [InlineData(MailCapability.ListFolders, true, "Mail.Read", false)]
    [InlineData(Both, false, "Mail.Send Mail.Read", false)]
    [InlineData(Both, true, "Mail.Send Mail.ReadWrite Mail.Read", true)]
    public async Task APersonConnectsTheirMailboxForReading(
        MailCapability capabilities,
        bool large,
        string scopes,
        bool storedLarge
    )
    {
        await using MailboxConsentFixture f = await StartAsync(
            capabilities,
            large
        );
        ConsentBrowser browser = f.Browser();
        Uri authorization = await browser.BeginAsync();
        Assert.Equal(
            Base + scopes,
            MailboxConsentFixture.Query(authorization)["scope"]
        );
        await browser.ReturnAsync(f.Agree(authorization));
        Assert.Equal("connected", await browser.FinishAsync());

        MailboxConsent consent = Assert.Single(f.Completion.Consents);
        Assert.Equal(capabilities, consent.Capabilities);
        Assert.Equal(f.Account, consent.MailboxId);
        Assert.Equal(MailboxConsentFixture.Address, consent.Address);
        MailboxGrant grant = f.Grants.Get(Id)!;
        Assert.Equal(capabilities, grant.Capabilities);
        Assert.Equal(storedLarge, grant.LargeMessages);
        MailboxGrantSecret secret = f.Open(grant);
        Assert.Equal(Base + scopes, string.Join(' ', secret.Scopes));
        Assert.Null(secret.SharedMailbox);
        // Their own mailbox needs no proof.
        Assert.Equal(2, f.Provider.Seen.Count);
    }

    [Theory]
    [InlineData(MailCapability.Read, null, "User.Read Mail.Send")]
    [InlineData(Both, null, "User.Read Mail.Send Mail.ReadWrite")]
    [InlineData(Both, null, "User.Read Mail.Read")]
    [InlineData(Both, null, "User.Read Mail.Send Mail.Read")]
    // The permission for shared mailboxes is another one, both ways.
    [InlineData(MailCapability.Read, null, "User.Read Mail.Read.Shared")]
    [InlineData(MailCapability.Read, Sales, "User.Read Mail.Read")]
    [InlineData(MailCapability.Send, Sales, "User.Read Mail.Send.Shared")]
    [InlineData(
        Both,
        Sales,
        "User.Read Mail.Send.Shared Mail.ReadWrite.Shared Mail.Read"
    )]
    public async Task NothingIsStoredThatWasNotGranted(
        MailCapability capabilities,
        string? shared,
        string granted
    )
    {
        await using MailboxConsentFixture f = await StartAsync(
            capabilities,
            shared: shared
        );
        f.Tokens = answer => answer["scope"] = granted;
        Assert.Equal("missing-permission", await f.ConnectAsync());
        AssertNotSaved(f);
        // The token was used for nothing.
        Assert.Single(f.Provider.Seen);
    }

    [Theory]
    [InlineData(MailCapability.Send, false, "Mail.Send.Shared", false)]
    [InlineData(
        MailCapability.Send,
        true,
        "Mail.Send.Shared Mail.ReadWrite.Shared",
        true
    )]
    [InlineData(MailCapability.Read, true, "Mail.Read.Shared", true)]
    [InlineData(MailCapability.ListFolders, true, "Mail.Read.Shared", true)]
    [InlineData(Both, false, "Mail.Send.Shared Mail.Read.Shared", true)]
    public async Task ASharedMailboxIsConnectedByThePersonAndProvenWhenItCanBe(
        MailCapability capabilities,
        bool large,
        string scopes,
        bool proven
    )
    {
        await using MailboxConsentFixture f = await StartAsync(
            capabilities,
            large,
            "Sales@Example.com"
        );
        // Whoever manages a shared mailbox can have none of their own.
        f.Profile = () => JsonSerializer.Serialize(new { id = f.Account });
        ConsentBrowser browser = f.Browser();
        Uri authorization = await browser.BeginAsync();
        Assert.Equal(
            Base + scopes,
            MailboxConsentFixture.Query(authorization)["scope"]
        );
        // The provider learns no more than the permission.
        Assert.DoesNotContain(
            "sales",
            authorization.AbsoluteUri,
            StringComparison.OrdinalIgnoreCase
        );
        await browser.ReturnAsync(f.Agree(authorization));
        Assert.Equal("connected", await browser.FinishAsync());

        MailboxConsent consent = Assert.Single(f.Completion.Consents);
        Assert.Equal(Sales, consent.MailboxId);
        Assert.Equal(Sales, consent.Address);
        // The account and the person are those who agreed.
        Assert.Equal(f.Account, consent.Account.Subject);
        Assert.Equal(f.Authority.Actor!.Subject, consent.Subject);
        MailboxGrantSecret secret = f.Open(f.Grants.Get(Id)!);
        Assert.Equal(consent.Account, secret.Account);
        Assert.Equal(Sales, secret.SharedMailbox);
        Assert.Equal(Base + scopes, string.Join(' ', secret.Scopes));
        Assert.Equal(
            proven ? [SalesInbox] : [],
            f.Provider.Seen.Skip(2).Select(seen => seen.Uri.AbsoluteUri)
        );
        Assert.Equal(
            "Bearer access-canary",
            f.Provider.Seen.Last().Authorization
        );
    }

    [Theory]
    [InlineData(403, "no-access", null)]
    [InlineData(404, "no-access", null)]
    [InlineData(408, "try-again", "access, HTTP 408")]
    [InlineData(429, "try-again", "access, HTTP 429")]
    [InlineData(500, "try-again", "access, HTTP 500")]
    [InlineData(503, "try-again", "access, HTTP 503")]
    [InlineData(null, "try-again", "access, no answer")]
    [InlineData(302, "try-again", "access, no answer")]
    [InlineData(400, "failed", "access, HTTP 400")]
    [InlineData(401, "failed", "access, HTTP 401")]
    public async Task WithoutAProofOfAccessNothingIsSaved(
        int? status,
        string outcome,
        string? reason
    )
    {
        await using MailboxConsentFixture f = await StartAsync(
            Both,
            shared: Sales
        );
        using var metrics = new FlowMetrics();
        f.Inbox = () =>
            status is { } code
                ? RevocationProvider.Json(
                    (HttpStatusCode)code,
                    """{"error":{"code":"canary","message":"canary"}}"""
                )
                : throw new HttpRequestException("canary");
        Assert.Equal(outcome, await f.ConnectAsync());
        AssertNotSaved(f);
        Assert.True(metrics.Has(MailboxConsentFixture.Microsoft, outcome));
        if (reason is not null)
        {
            Assert.Equal(reason, f.Reason());
        }
        AssertNothingLogged(f);

        // A new flow works once Microsoft says yes.
        f.Inbox = () => RevocationProvider.Json(HttpStatusCode.OK, "{}");
        Assert.Equal("connected", await f.ConnectAsync());
        AssertNothingLogged(f);
    }

    [Theory]
    [InlineData(Sales, 429, "try-again", "address, HTTP 429")]
    [InlineData(Sales, 503, "try-again", "address, HTTP 503")]
    [InlineData(Sales, null, "try-again", "address, no answer")]
    [InlineData(Sales, 403, "failed", "address, HTTP 403")]
    [InlineData(null, 429, "try-again", "address, HTTP 429")]
    [InlineData(null, null, "try-again", "address, no answer")]
    [InlineData(null, 403, "failed", "address, HTTP 403")]
    public async Task WithoutAnAnswerAboutThePersonNothingIsSaved(
        string? shared,
        int? status,
        string outcome,
        string reason
    )
    {
        await using MailboxConsentFixture f = await StartAsync(
            MailCapability.Send,
            false,
            shared
        );
        f.Me = () =>
            status is { } code
                ? RevocationProvider.Json((HttpStatusCode)code, "{}")
                : throw new HttpRequestException("canary");
        Assert.Equal(outcome, await f.ConnectAsync());
        AssertNotSaved(f);
        Assert.Equal(reason, f.Reason());
        AssertNothingLogged(f);
    }

    [Fact]
    public async Task TheMinuteOfTheFinishAlsoEndsTheProof()
    {
        await using MailboxConsentFixture f = await StartAsync(
            MailCapability.Read,
            shared: Sales
        );
        f.Inbox = () =>
        {
            f.Clock.Fire(TimeSpan.FromMinutes(1));
            throw new TaskCanceledException();
        };
        Assert.Equal("failed", await f.ConnectAsync());
        AssertNotSaved(f);
    }

    [Fact]
    public async Task AnotherAccountStaysAnotherAccountAndIsNotTried()
    {
        await using MailboxConsentFixture f = await StartAsync(
            MailCapability.Read,
            shared: Sales
        );
        MailboxGrant before = await ConnectedAsync(f);
        int seen = f.Provider.Seen.Count;
        // A colleague with rights on the same mailbox.
        f.Account = Guid.NewGuid().ToString("D");
        Assert.Equal("other-account", await f.ConnectAsync());
        Assert.Equal(before, f.Grants.Get(Id));
        Assert.Equal(seen + 1, f.Provider.Seen.Count);
    }

    [Theory]
    [InlineData(null, Sales)]
    [InlineData(Sales, null)]
    [InlineData(Sales, "support@example.com")]
    public async Task AConnectionKeepsItsMailboxUntilItIsDisconnected(
        string? first,
        string? second
    )
    {
        await using MailboxConsentFixture f = await StartAsync(
            Both,
            shared: first
        );
        MailboxGrant before = await ConnectedAsync(f);
        foreach (bool ended in new[] { false, true })
        {
            if (ended)
            {
                before = before with { EndedAt = f.Clock.Now };
                f.Grants.Save(before);
            }
            int seen = f.Provider.Seen.Count;
            f.Request = f.Request with { SharedMailbox = second };
            Assert.Equal("other-mailbox", await f.ConnectAsync());
            Assert.Equal(before, f.Grants.Get(Id));
            Assert.Single(f.Completion.Consents);
            // Only the code was redeemed.
            Assert.Equal(seen + 1, f.Provider.Seen.Count);
        }

        // The same mailbox in another spelling connects again.
        f.Request = f.Request with
        {
            SharedMailbox = first?.ToUpperInvariant(),
        };
        Assert.Equal("connected", await f.ConnectAsync());
        f.Request = f.Request with
        {
            ConnectionRevision = 9,
            SharedMailbox = second,
        };
        f.Grants.Remove(Id);
        Assert.Equal("connected", await f.ConnectAsync());
        Assert.Equal(second, f.Open(f.Grants.Get(Id)!).SharedMailbox);
    }

    [Fact]
    public async Task ACallbackCannotNameAnotherMailbox()
    {
        await using MailboxConsentFixture f = await StartAsync(
            MailCapability.Read,
            shared: Sales
        );
        ConsentBrowser browser = f.Browser();
        Dictionary<string, string?> answer = f.Agree(
            await browser.BeginAsync()
        );
        answer["SharedMailbox"] = "boss@example.com";
        answer["mailbox"] = "boss@example.com";
        await browser.ReturnAsync(answer);
        // Nor does what the host builds for the next flow.
        f.Request = f.Request with { SharedMailbox = "boss@example.com" };
        Assert.Equal("connected", await browser.FinishAsync());
        Assert.Equal(Sales, f.Completion.Consents.Single().MailboxId);
        Assert.Equal(SalesInbox, f.Provider.Seen.Last().Uri.AbsoluteUri);
    }

    [Fact]
    public async Task ASecondFlowDoesNotChangeTheMailboxOfTheFirst()
    {
        await using MailboxConsentFixture f = await StartAsync(
            MailCapability.Read,
            shared: Sales
        );
        ConsentBrowser browser = f.Browser();
        Uri first = await browser.BeginAsync();
        f.Request = f.Request with { SharedMailbox = "boss@example.com" };
        Uri second = await browser.BeginAsync();
        await browser.ReturnAsync(f.Agree(first));
        Assert.Equal("connected", await browser.FinishAsync());
        Assert.Equal(Sales, f.Completion.Consents.Single().MailboxId);

        await browser.ReturnAsync(f.Agree(second));
        Assert.Equal("other-mailbox", await browser.FinishAsync());
        Assert.Equal(Sales, f.Open(f.Grants.Get(Id)!).SharedMailbox);
        Assert.DoesNotContain(f.Provider.Seen, seen =>
            seen.Uri.AbsoluteUri.Contains("boss")
        );
    }

    [Fact]
    public async Task TheProofIsForTheAccountThatAgreed()
    {
        await using MailboxConsentFixture f = await StartAsync(
            MailCapability.Read,
            shared: Sales
        );
        f.Profile = () =>
            JsonSerializer.Serialize(new { id = Guid.NewGuid(), mail = Sales });
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.Equal("address, missing", f.Reason());
        AssertNotSaved(f);
    }

    private static async Task<MailboxConsentFixture> StartAsync(
        MailCapability capabilities,
        bool large = true,
        string? shared = null
    )
    {
        MailboxConsentFixture f = await MailboxConsentFixture.StartAsync();
        f.Request = f.Request with
        {
            Capabilities = capabilities,
            LargeMessages = large,
            SharedMailbox = shared,
        };
        return f;
    }

    private static async Task<MailboxGrant> ConnectedAsync(
        MailboxConsentFixture f
    )
    {
        Assert.Equal("connected", await f.ConnectAsync());
        f.Request = f.Request with { ConnectionRevision = 8 };
        return f.Grants.Get(Id)!;
    }

    private static void AssertNotSaved(MailboxConsentFixture f)
    {
        Assert.Empty(f.Completion.Consents);
        Assert.Null(f.Grants.Get(Id));
    }

    private static void AssertNothingLogged(MailboxConsentFixture f) =>
        Assert.All(f.Logs, log =>
        {
            Assert.DoesNotContain("canary", log.Line);
            Assert.DoesNotContain(
                "sales",
                log.Line,
                StringComparison.OrdinalIgnoreCase
            );
        });
}
