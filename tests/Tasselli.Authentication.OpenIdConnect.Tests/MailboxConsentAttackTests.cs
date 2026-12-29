using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// What must never connect a mailbox. Most of these end with the same word, so
// each test also looks at the reason and at what was used up.
public sealed class MailboxConsentAttackTests
{
    private const string Google = MailboxConsentFixture.Google;
    private const string Microsoft = MailboxConsentFixture.Microsoft;
    private const string Id = MailboxConsentFixture.Connection;
    private const string Other = "https://other.example.test";
    private static readonly SessionActor Staff = new(
        new("app", Guid.NewGuid()),
        Guid.NewGuid()
    );

    public static TheoryData<string> Changes =>
        ["person", "authority", "browser binding", "session"];

    [Fact]
    public async Task TheCallbackBelongsToTheBrowserThatBegan()
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser victim = f.Browser();
        ConsentBrowser attacker = f.Browser();
        Dictionary<string, string?> answer = f.Agree(
            await attacker.BeginAsync()
        );

        Assert.Null(await victim.ReturnAsync(answer));
        Assert.Empty(victim.Cookies);
        // Also a refusal of the provider: the page of the flow is not shown.
        answer.Remove("code");
        answer["error"] = "access_denied";
        Assert.Null(await victim.ReturnAsync(answer));
        // And a victim with a flow of their own.
        await victim.BeginAsync();
        Assert.Null(await victim.ReturnAsync(answer));
        Assert.Equal("repeated", await victim.FinishAsync());
        f.AssertCodeUnused();
    }

    [Theory]
    [MemberData(nameof(Changes))]
    public async Task OnlyThePersonAndTheSessionThatBeganFinish(string change)
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = await ReturnedAsync(f);
        AuthenticationActor actor = f.Authority.Actor!;
        f.Authority.Actor = change switch
        {
            "person" => actor with
            {
                Subject = actor.Subject! with { UserId = Guid.NewGuid() },
            },
            "authority" => actor with
            {
                Subject = actor.Subject! with { Authority = "another" },
            },
            "browser binding" => actor with { SessionBinding = "browser-2" },
            _ => actor with { SessionId = Guid.NewGuid() },
        };

        Assert.Equal("failed", await browser.FinishAsync());
        Assert.Equal("session, changed", f.Reason());
        f.AssertCodeUnused();
        // The cookie is gone: the right person has nothing to finish either.
        f.Authority.Actor = actor;
        Assert.Equal("repeated", await browser.FinishAsync());
        f.AssertCodeUnused();
    }

    [Fact]
    public async Task AnImpersonationNeitherBeginsNorFinishes()
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = await ReturnedAsync(f);
        AuthenticationActor actor = f.Authority.Actor!;
        f.Authority.Actor = actor with
        {
            Impersonator = Staff,
            // A route that lets impersonation through changes nothing here.
            ImpersonationAllowed = true,
        };
        using (HttpResponseMessage refused = await browser.PostAsync("/finish"))
        {
            Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
        }
        // Deleted although the host cleared the response.
        Assert.Empty(browser.FinishCookies);
        f.Verified = true;
        using (
            HttpResponseMessage refused = await browser.PostAsync("/connect")
        )
        {
            Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
        }
        Assert.Single(f.Intents.Rows);
        f.AssertCodeUnused();
    }

    [Fact]
    public async Task WithoutASessionNothingHappensAndTheFlowWaits()
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = await ReturnedAsync(f);
        AuthenticationActor actor = f.Authority.Actor!;
        foreach (
            AuthenticationActor? nobody in new[]
            {
                null,
                actor with
                {
                    Subject = null,
                },
                actor with
                {
                    SessionBinding = "",
                },
            }
        )
        {
            f.Authority.Actor = nobody;
            foreach (string path in new[] { "/finish", "/connect" })
            {
                using HttpResponseMessage refused = await browser.PostAsync(
                    path
                );
                Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
                Assert.Equal("Authentication.Unauthorized", browser.Body);
            }
        }
        f.AssertCodeUnused();
        Assert.Single(f.Intents.Rows);
        // The page renewed its session.
        f.Authority.Actor = actor;
        Assert.Equal("connected", await browser.FinishAsync());
    }

    [Theory]
    [InlineData("/connect")]
    [InlineData("/finish")]
    public async Task OnlyAPostWithJsonFromTheSiteIsTaken(string path)
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = await ReturnedAsync(f);
        int cookies = browser.Cookies.Count;
        const string site = "https://app.example.test";
        foreach (
            Func<Task<HttpResponseMessage>> attempt in new Func<
                Task<HttpResponseMessage>
            >[]
            {
                () => browser.PostAsync(path, origin: null),
                () => browser.PostAsync(path, "https://evil.example.test"),
                () => browser.PostAsync(path, "null"),
                // A site of the provider, but not the one asked.
                () => browser.PostAsync(path, Other),
                () => browser.PostAsync(path, site, "text/plain"),
                () => browser.PostAsync(path, method: HttpMethod.Put),
                () =>
                    browser.PostAsync(
                        path,
                        site,
                        host: "http://app.example.test"
                    ),
                () =>
                    browser.PostAsync(
                        path,
                        "https://evil.example.test",
                        host: "https://evil.example.test"
                    ),
            }
        )
        {
            using HttpResponseMessage refused = await attempt();
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
            Assert.Equal("InvalidOperationException", browser.Body);
        }
        f.AssertCodeUnused();
        Assert.Single(f.Intents.Rows);
        // Another site does not cancel the flow of the person.
        Assert.Equal(cookies, browser.Cookies.Count);
        Assert.Equal("connected", await browser.FinishAsync());
    }

    [Theory]
    [InlineData(Microsoft)]
    // This one does not have the other site at all.
    [InlineData(Google)]
    public async Task TheFlowEndsOnTheSiteWhereItBegan(string provider)
    {
        await using MailboxConsentFixture f = await StartAsync(provider);
        ConsentBrowser browser = await ReturnedAsync(f);
        using HttpResponseMessage response = await browser.PostAsync(
            "/finish",
            Other,
            host: Other
        );
        Assert.Contains("failed", browser.Body);
        Assert.Equal("origin, changed", f.Reason());
        f.AssertCodeUnused();
    }

    // The word of the answer is the name of a property, so a policy for the
    // keys of dictionaries leaves it alone.
    [Fact]
    public async Task ThePolicyForKeysLeavesTheAnswerAlone()
    {
        await using MailboxConsentFixture host =
            await MailboxConsentFixture.StartAsync(
                MailboxConsentFixture.Google,
                services =>
                    services.ConfigureHttpJsonOptions(options =>
                        options.SerializerOptions.DictionaryKeyPolicy =
                            JsonNamingPolicy.SnakeCaseUpper
                    )
            );

        Assert.Equal("connected", await host.ConnectAsync());
    }

    [Fact]
    public async Task AFlowFinishesOnceAlsoTwiceAtOnceAndAfterAReload()
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = await ReturnedAsync(f);
        ConsentBrowser copy = f.Browser();
        foreach ((string name, string value) in browser.Cookies)
        {
            copy.Cookies[name] = value;
        }
        string? second = null;
        // The second post comes while the first is at the provider.
        f.WhileRedeeming = () =>
        {
            f.WhileRedeeming = null;
            second = Task.Run(copy.FinishAsync).GetAwaiter().GetResult();
        };
        Assert.Equal("connected", await browser.FinishAsync());
        Assert.Equal("repeated", second);
        Assert.Equal("repeated", await browser.FinishAsync());
        Assert.Equal(1, f.TokenCalls);
        Assert.Single(f.Completion.Consents);
    }

    [Fact]
    public async Task ASecondTabForTheSameMailboxSavesNothing()
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = f.Browser();
        Uri first = await browser.BeginAsync();
        Uri second = await browser.BeginAsync();
        await browser.ReturnAsync(f.Agree(first));
        Assert.Equal("connected", await browser.FinishAsync());
        MailboxGrant grant = f.Grants.Get(Id)!;

        await browser.ReturnAsync(f.Agree(second));
        Assert.Equal("failed", await browser.FinishAsync());
        Assert.Equal("completion, InvalidOperationException", f.Reason());
        Assert.Equal(grant, f.Grants.Get(Id));
        Assert.Single(f.Completion.Consents);
    }

    [Theory]
    [InlineData(Google, null)]
    [InlineData(Google, "")]
    [InlineData(Google, "https://accounts.google.com/")]
    [InlineData(Google, "accounts.google.com")]
    [InlineData(Google, "https://evil.example.test")]
    [InlineData(Microsoft, "")]
    [InlineData(Microsoft, "https://accounts.google.com")]
    [InlineData(Microsoft, "https://login.microsoftonline.com/v2.0")]
    [InlineData(Microsoft, "https://login.microsoftonline.com/../evil/v2.0")]
    public async Task AnAnswerOfAnotherIssuerIsRefused(
        string provider,
        string? issuer
    )
    {
        await using MailboxConsentFixture f = await StartAsync(provider);
        foreach (bool declined in new[] { false, true })
        {
            ConsentBrowser browser = f.Browser();
            Dictionary<string, string?> answer = f.Agree(
                await browser.BeginAsync()
            );
            answer.Remove("iss");
            if (issuer is not null)
            {
                answer["iss"] = issuer;
            }
            if (declined)
            {
                answer.Remove("code");
                answer["error"] = "access_denied";
            }
            // Only a refusal may leave the issuer out, as Google does.
            Assert.Equal(
                declined && issuer is null ? "denied" : "failed",
                await browser.ReturnAsync(answer)
            );
            Assert.Empty(browser.FinishCookies);
        }
        f.AssertCodeUnused();
    }

    [Theory]
    [InlineData(MailboxConsentFixture.MicrosoftIssuer)]
    [InlineData("https://login.microsoftonline.com/organizations/v2.0")]
    public async Task AnIssuerThatMicrosoftSendsIsTakenWhenItIsRight(
        string issuer
    )
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = f.Browser();
        Dictionary<string, string?> answer = f.Agree(
            await browser.BeginAsync()
        );
        answer["iss"] = issuer;
        Assert.Equal("finish", await browser.ReturnAsync(answer));
    }

    [Fact]
    public async Task AnAnswerThatIsNotTheOneOfAFlowIsRefused()
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = f.Browser();
        Dictionary<string, string?> answer = f.Agree(
            await browser.BeginAsync()
        );
        foreach (
            (string name, string? value) in new (string, string?)[]
            {
                ("state", "forged"),
                ("state", new string('a', 16_385)),
                ("code", new string('a', 4_097)),
                ("error", "access_denied"),
                ("id_token", "token"),
                ("access_token", "token"),
            }
        )
        {
            Assert.Null(
                await browser.ReturnAsync(new(answer) { [name] = value })
            );
        }
        // A state of one provider at the callback of the other.
        Assert.Null(
            await browser.ReturnAsync(
                new(answer) { ["iss"] = MailboxConsentFixture.GoogleIssuer },
                Google
            )
        );
        // Without a code it is the right browser with nothing to finish.
        answer.Remove("code");
        Assert.Equal("failed", await browser.ReturnAsync(answer));
        // The state works once.
        answer["code"] = "code";
        Assert.Null(await browser.ReturnAsync(answer));
        Assert.Equal("repeated", await browser.FinishAsync());
        f.AssertCodeUnused();
    }

    [Theory]
    [InlineData("code")]
    [InlineData("state")]
    [InlineData("iss")]
    [InlineData("error")]
    public async Task AParameterSentTwiceIsRefused(string name)
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = f.Browser();
        Dictionary<string, string?> answer = f.Agree(
            await browser.BeginAsync()
        );
        if (name == "error")
        {
            answer.Remove("code");
            answer["error"] = "access_denied";
        }
        else if (name == "iss")
        {
            answer["iss"] = "";
        }
        string address = QueryHelpers.AddQueryString(
            "/auth/oidc/callback/" + Microsoft,
            answer
        );
        Assert.Null(
            await browser.ReturnAtAsync(
                QueryHelpers.AddQueryString(address, name, "second")
            )
        );
        f.AssertCodeUnused();
    }

    [Theory]
    [InlineData("POST", "https://app.example.test", null)]
    [InlineData("GET", "http://app.example.test", null)]
    [InlineData("GET", "https://evil.example.test", null)]
    // A site of the provider, and not the one where this flow began.
    [InlineData("GET", Other, "failed")]
    public async Task TheCallbackIsAGetOnTheSiteWhereItBegan(
        string method,
        string site,
        string? word
    )
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = f.Browser();
        Dictionary<string, string?> answer = f.Agree(
            await browser.BeginAsync()
        );
        string address = site + "/auth/oidc/callback/" + Microsoft;
        Assert.Equal(
            word,
            method == "POST"
                ? await browser.ReturnAtAsync(address, answer)
                : await browser.ReturnAtAsync(
                    QueryHelpers.AddQueryString(address, answer)
                )
        );
        Assert.Empty(browser.FinishCookies);
        f.AssertCodeUnused();
    }

    [Fact]
    public async Task EveryStepHasItsTime()
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = f.Browser();
        Dictionary<string, string?> answer = f.Agree(
            await browser.BeginAsync()
        );
        // The browser kept the cookie of the state for longer.
        f.Clock.Now += TimeSpan.FromMinutes(10);
        Assert.Equal("failed", await browser.ReturnAsync(answer));
        Assert.Equal("callback, invalid", f.Reason());

        f.Logs.Clear();
        f.Authority.Actor = f.Authority.Actor! with
        {
            AuthenticatedAt = f.Clock.Now,
        };
        browser = await ReturnedAsync(f);
        f.Clock.Now += TimeSpan.FromMinutes(5);
        Assert.Equal("failed", await browser.FinishAsync());
        Assert.Equal("cookie, unreadable", f.Reason());
        f.AssertCodeUnused();
    }

    [Theory]
    [InlineData("changed")]
    [InlineData("cut")]
    [InlineData("a part is missing")]
    public async Task ADamagedCookieIsRefused(string damage)
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.CodeLength = 4_096;
        ConsentBrowser browser = await ReturnedAsync(f);
        string last = browser
            .FinishCookies.Order(StringComparer.Ordinal)
            .Last();
        switch (damage)
        {
            case "changed":
                browser.Cookies[MailboxConsentCookie.Name] = "forged";
                break;
            case "cut":
                browser.Cookies[last] = browser.Cookies[last][..^4];
                break;
            default:
                browser.Cookies.Remove(last);
                break;
        }
        using HttpResponseMessage response = await browser.PostAsync("/finish");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("""{"mailbox":"failed"}""", browser.Body);
        Assert.Equal("cookie, unreadable", f.Reason());
        f.AssertCodeUnused();
    }

    [Theory]
    [InlineData("revoked")]
    [InlineData("expired")]
    [InlineData("security version")]
    public async Task ARowThatNoLongerCountsStopsTheFlow(string why)
    {
        await using MailboxConsentFixture f = await StartAsync();
        ConsentBrowser browser = f.Browser();
        Dictionary<string, string?> answer = f.Agree(
            await browser.BeginAsync()
        );
        f.Clock.Now += TimeSpan.FromMinutes(9);
        await browser.ReturnAsync(answer);
        switch (why)
        {
            case "revoked":
                f.Intents.Clear();
                break;
            case "expired":
                // Within the time of the cookie, which began later.
                Expire(f);
                break;
            default:
                f.Authority.Actor = f.Authority.Actor! with
                {
                    SecurityVersion = 4,
                };
                break;
        }
        Assert.Equal("failed", await browser.FinishAsync());
        Assert.Equal("flow, expired or revoked", f.Reason());
        f.AssertCodeUnused();
    }

    [Fact]
    public async Task AHostWithoutSecurityVersionsWorksToo()
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.Authority.Actor = f.Authority.Actor! with
        {
            SecurityVersion = null,
            SessionId = null,
        };
        Assert.Equal("connected", await f.ConnectAsync());
        Assert.Equal(0, Assert.Single(f.Intents.Rows).CredentialVersion);
    }

    [Theory]
    [InlineData(Google, "nonce", "wrong")]
    [InlineData(Google, "nonce", null)]
    [InlineData(Google, "iss", "https://evil.example.test")]
    [InlineData(Google, "azp", "another-client")]
    [InlineData(Microsoft, "nonce", "wrong")]
    [InlineData(Microsoft, "oid", null)]
    [InlineData(Microsoft, "oid", "not-an-id")]
    [InlineData(Microsoft, "tid", null)]
    [InlineData(Microsoft, "tid", "7c1f0f5c-2f8e-4a57-9d5e-3c1b7a9d2e11")]
    public async Task AnIdTokenThatDoesNotFitTheFlowIsRefused(
        string provider,
        string claim,
        string? value
    )
    {
        await using MailboxConsentFixture f = await StartAsync(provider);
        f.Claims = claims =>
        {
            claims.Remove(claim);
            if (value is not null)
            {
                claims[claim] = value;
            }
        };
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.StartsWith("id-token, ", f.Reason());
        AssertNotSaved(f);
    }

    [Fact]
    public async Task AProviderOfOneDirectoryTakesOnlyThatOne()
    {
        const string other = "7c1f0f5c-2f8e-4a57-9d5e-3c1b7a9d2e11";
        await using MailboxConsentFixture f = await StartAsync(
            MailboxConsentFixture.OneDirectory
        );
        f.Claims = claims => claims["tid"] = other;
        Assert.Equal("failed", await f.ConnectAsync());
        f.Claims = claims =>
        {
            claims["tid"] = other;
            claims["iss"] =
                "https://login.microsoftonline.com/" + other + "/v2.0";
        };
        Assert.Equal("failed", await f.ConnectAsync());
        AssertNotSaved(f, flows: 2);
        f.Claims = null;
        Assert.Equal("connected", await f.ConnectAsync());
        Assert.Contains(
            "/" + MailboxConsentFixture.Directory + "/oauth2/v2.0/token",
            f.Provider.Seen.First().Uri.AbsolutePath
        );
    }

    [Fact]
    public async Task APersonalAccountOfMicrosoftIsRefused()
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.Claims = claims =>
        {
            claims["tid"] = OidcProvider.MicrosoftConsumerTenant;
            claims["iss"] =
                "https://login.microsoftonline.com/"
                + OidcProvider.MicrosoftConsumerTenant
                + "/v2.0";
        };
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.StartsWith("id-token, ", f.Reason());
        AssertNotSaved(f);
    }

    [Fact]
    public async Task ACodeThatWasReplacedIsRefused()
    {
        // The code of another flow in the answer of this one: PKCE.
        await using MailboxConsentFixture f = await StartAsync();
        Dictionary<string, string?> stolen = f.Agree(
            await f.Browser().BeginAsync()
        );
        ConsentBrowser browser = f.Browser();
        Dictionary<string, string?> answer = f.Agree(
            await browser.BeginAsync()
        );
        answer["code"] = stolen["code"];
        await browser.ReturnAsync(answer);
        Assert.Equal("failed", await browser.FinishAsync());
        Assert.Equal("code, invalid_grant", f.Reason());
        AssertNotSaved(f);
    }

    [Theory]
    [InlineData("access_token", "code, without tokens")]
    [InlineData("id_token", "code, without tokens")]
    [InlineData("refresh_token", "id-token, without a refresh token")]
    public async Task EveryTokenHasToBeThere(string token, string reason)
    {
        await using MailboxConsentFixture f = await StartAsync(Google);
        f.Tokens = answer => answer.Remove(token);
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.Equal(reason, f.Reason());
        AssertNotSaved(f);
    }

    [Theory]
    [InlineData(Microsoft, false)]
    [InlineData(Microsoft, true)]
    [InlineData(Google, false)]
    [InlineData(Google, true)]
    public async Task AnotherAccountDoesNotReplaceTheOneOfTheMailbox(
        string provider,
        bool ended
    )
    {
        await using MailboxConsentFixture f = await StartAsync(provider);
        MailboxGrant before = await ConnectedAsync(f);
        if (ended)
        {
            before = before with { EndedAt = f.Clock.Now };
            f.Grants.Save(before);
        }
        string account = f.Account;
        f.Account = Guid.NewGuid().ToString("D");
        Assert.Equal("other-account", await f.ConnectAsync());
        Assert.Equal(before, f.Grants.Get(Id));
        Assert.Single(f.Completion.Consents);

        // The same id in another directory is another account.
        f.Account = account;
        if (provider == Microsoft)
        {
            const string other = "7c1f0f5c-2f8e-4a57-9d5e-3c1b7a9d2e11";
            f.Claims = claims =>
            {
                claims["tid"] = other;
                claims["iss"] =
                    "https://login.microsoftonline.com/" + other + "/v2.0";
            };
            Assert.Equal("other-account", await f.ConnectAsync());
            Assert.Equal(before, f.Grants.Get(Id));
        }
        f.Claims = null;
        Assert.Equal("connected", await f.ConnectAsync());
    }

    [Fact]
    public async Task AfterAnErasureAnyAccountConnects()
    {
        await using MailboxConsentFixture f = await StartAsync();
        MailboxGrant before = await ConnectedAsync(f);
        f.Grants.Save(
            before with
            {
                EndedAt = f.Clock.Now,
                SubjectKey = null,
                ProtectedPayload = null,
            }
        );
        f.Account = Guid.NewGuid().ToString("D");
        Assert.Equal("connected", await f.ConnectAsync());
        MailboxGrant after = f.Grants.Get(Id)!;
        Assert.Equal(before.Version + 1, after.Version);
        Assert.Equal(f.Account, f.Open(after).Account.Subject);
    }

    [Theory]
    [InlineData("another mailbox", "account, unreadable")]
    [InlineData("a lost key", "account, unreadable")]
    [InlineData("an outage", "account, IOException")]
    [InlineData("a live grant without a payload", "account, another row")]
    public async Task AConsentNobodyCanReadIsNotReplaced(
        string why,
        string reason
    )
    {
        await using MailboxConsentFixture f = await StartAsync();
        MailboxGrant before = await ConnectedAsync(f);
        switch (why)
        {
            case "another mailbox":
                f.Request = f.Request with { ConnectionId = "mailbox-2" };
                before = before with { ConnectionId = "mailbox-2" };
                break;
            case "a lost key":
                f.Protector.Failure = new CryptographicException("canary");
                break;
            case "an outage":
                f.Protector.Failure = new IOException("canary");
                break;
            default:
                before = before with { ProtectedPayload = null };
                break;
        }
        f.Grants.Save(before);
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.Equal(reason, f.Reason());
        Assert.Equal(before, f.Grants.Get(before.ConnectionId));
        Assert.Single(f.Completion.Consents);
    }

    [Fact]
    public async Task ARowOfAnotherMailboxIsNoConsentOfThisOne()
    {
        var store = new Misplacing();
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync(configure: services =>
                services.AddSingleton<IMailboxGrantStore>(store)
            );
        store.Grant = new(
            "mailbox-2",
            null,
            1,
            Microsoft,
            null,
            MailCapability.Send,
            true,
            f.Clock.Now,
            f.Clock.Now,
            null
        );
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.Equal("account, another row", f.Reason());
        AssertNotSaved(f);
    }

    [Theory]
    [InlineData(
        """{"id":"00000000-0000-4000-8000-000000000001","mail":"a@b.test"}"""
    )]
    [InlineData("""{"id":"{0}","mail":null}""")]
    [InlineData("""{"id":"{0}","mail":""}""")]
    [InlineData("""{"id":"{0}","mail":"Name <a@b.test>"}""")]
    [InlineData("""{"id":"{0}"}""")]
    [InlineData("""{"mail":"a@b.test"}""")]
    [InlineData("""[]""")]
    public async Task TheMailboxOfMicrosoftIsTheOneOfTheAccount(string profile)
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.Profile = () =>
            profile.Replace("{0}", f.Account, StringComparison.Ordinal);
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.Equal("address, missing", f.Reason());
        AssertNotSaved(f);
        Assert.Equal(2, f.Provider.Seen.Count);
    }

    [Fact]
    public async Task AProfileThatIsTooLongIsNotRead()
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.Profile = () =>
            JsonSerializer.Serialize(
                new
                {
                    id = f.Account,
                    mail = MailboxConsentFixture.Address,
                    more = new string('a', 16 * 1024),
                }
            );
        Assert.Equal("failed", await f.ConnectAsync());
        AssertNotSaved(f);
    }

    [Theory]
    [InlineData("email_verified", false)]
    [InlineData("email_verified", null)]
    [InlineData("email", null)]
    [InlineData("email", "no address")]
    public async Task TheAddressOfGoogleHasToBeVerified(
        string claim,
        object? value
    )
    {
        await using MailboxConsentFixture f = await StartAsync(Google);
        f.Claims = claims =>
        {
            claims.Remove(claim);
            if (value is not null)
            {
                claims[claim] = value;
            }
        };
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.Equal("address, missing", f.Reason());
        AssertNotSaved(f);
    }

    [Fact]
    public async Task AnAddressThatIsTooLongIsNotSaved()
    {
        await using MailboxConsentFixture f = await StartAsync(Google);
        f.Claims = claims =>
            claims["email"] = new string('a', 320) + "@example.test";
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.Equal("completion, invalid", f.Reason());
        AssertNotSaved(f);
    }

    [Fact]
    public async Task BothNamesOfGoogleAreOneAccount()
    {
        await using MailboxConsentFixture f = await StartAsync(Google);
        f.Claims = claims => claims["iss"] = "accounts.google.com";
        Assert.Equal("connected", await f.ConnectAsync());
        f.Claims = null;
        f.Request = f.Request with { ConnectionRevision = 8 };
        Assert.Equal("connected", await f.ConnectAsync());
        Assert.All(f.Completion.Consents, consent =>
            Assert.Equal(
                MailboxConsentFixture.GoogleIssuer,
                consent.Account.Issuer
            )
        );
    }

    [Fact]
    public async Task ARefusalOfTheHostSavesNothingAndRevokesNothing()
    {
        await using MailboxConsentFixture f = await StartAsync(Google);
        f.Completion.Failure = new MailboxConsentConflictException();
        Assert.Equal("try-again", await f.ConnectAsync());
        f.Completion.Failure = new InvalidOperationException("canary");
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.Equal("completion, InvalidOperationException", f.Reason());
        AssertNotSaved(f, flows: 2);
        Assert.All(f.Provider.Seen, seen =>
            Assert.EndsWith("/token", seen.Uri.AbsolutePath)
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ACompletionThatForgotTheConsentIsAFailure(bool ended)
    {
        await using MailboxConsentFixture f = await StartAsync();
        MailboxGrant before = await ConnectedAsync(f);
        f.Clock.Now += TimeSpan.FromSeconds(1);
        // Once it saves nothing over the older one, once an ended one.
        f.Completion.ForgetsTheGrant = !ended;
        f.Completion.Afterwards = grant => grant with { EndedAt = f.Clock.Now };
        Assert.Equal("failed", await f.ConnectAsync());
        Assert.Equal("stored grant, missing", f.Reason());
        Assert.Equal(!ended, before == f.Grants.Get(Id));
    }

    [Fact]
    public async Task TheRestOfAFinishHasOneMinute()
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.WhileRedeeming = () => f.Clock.Fire(TimeSpan.FromMinutes(1));
        Assert.Equal("failed", await f.ConnectAsync());
        AssertNotSaved(f);
    }

    [Fact]
    public async Task ARequestTheHostBuiltWrongIsRefused()
    {
        await using MailboxConsentFixture f = await StartAsync();
        MailboxConsentRequest request = f.Request;
        ConsentBrowser browser = f.Browser();
        foreach (
            MailboxConsentRequest wrong in new[]
            {
                request with
                {
                    ReturnPath = "https://evil.example.test/",
                },
                request with
                {
                    ReturnPath = "//evil.example.test",
                },
                request with
                {
                    ReturnPath = "/settings?next=1",
                },
                request with
                {
                    Capabilities = MailCapability.None,
                },
                request with
                {
                    Capabilities =
                        MailCapability.Read | MailCapability.VerifyConnection,
                },
                request with
                {
                    SharedMailbox = "../me",
                },
                // Google: nothing reads there, and nothing is shared.
                request with
                {
                    ProviderId = Google,
                    Capabilities = MailCapability.Read,
                },
                request with
                {
                    ProviderId = Google,
                    Capabilities = MailCapability.Send | MailCapability.Read,
                },
                request with
                {
                    ProviderId = Google,
                    SharedMailbox = "sales@example.com",
                },
                request with
                {
                    ProviderId = "unknown",
                },
                request with
                {
                    ConnectionId = "",
                },
            }
        )
        {
            f.Request = wrong;
            using HttpResponseMessage refused = await browser.PostAsync(
                "/connect"
            );
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
            Assert.Equal("ArgumentException", browser.Body);
        }
        Assert.Empty(f.Intents.Rows);
        Assert.Empty(browser.Cookies);
    }

    [Theory]
    // The sign-in: its age in minutes and its level, against ten minutes.
    [InlineData(10, "Primary", "Primary", null)]
    [InlineData(11, "MultiFactor", "Primary", "StepUpRequired")]
    [InlineData(-1, "MultiFactor", "Primary", "StepUpRequired")]
    [InlineData(1, "Primary", "MultiFactor", "StepUpRequired")]
    [InlineData(1, "Recovery", "Primary", "StepUpRequired")]
    [InlineData(1, "None", "Primary", "StepUpRequired")]
    [InlineData(1, "PhishingResistant", "MultiFactor", null)]
    public async Task TheSignInHasToBeRecent(
        int minutes,
        string level,
        string required,
        string? code
    )
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.Authority.Policy = f.Authority.Policy with
        {
            RequiredAssurance = Enum.Parse<AuthenticationAssurance>(required),
        };
        f.Authority.Actor = f.Authority.Actor! with
        {
            AuthenticatedAt = f.Clock.Now.AddMinutes(-minutes),
            Assurance = Enum.Parse<AuthenticationAssurance>(level),
        };
        await AssertBeginAsync(f, code);
        Assert.Equal(AuthenticationOperation.StepUp, f.Authority.Asked);
    }

    [Theory]
    [InlineData("current", null)]
    [InlineData("old", "StepUpRequired")]
    [InlineData("over", "StepUpRequired")]
    [InlineData("weak", "StepUpRequired")]
    [InlineData("recovery", "StepUpRequired")]
    [InlineData("a method the policy leaves out", "StepUpRequired")]
    [InlineData("before a change of the account", "StepUpRequired")]
    public async Task AnElevationWindowCountsOnItsOwn(
        string state,
        string? code
    )
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.Authority.Policy = f.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
        };
        DateTimeOffset now = f.Clock.Now;
        var window = new SessionElevation(
            StrongAuthenticationMethods.Totp,
            AuthenticationAssurance.MultiFactor,
            now.AddMinutes(-9),
            now.AddMinutes(1),
            3,
            0,
            0
        );
        f.Authority.Actor = f.Authority.Actor! with
        {
            // Recent, and not strong enough: the two are never folded.
            AuthenticatedAt = now,
            Assurance = AuthenticationAssurance.Primary,
            Elevation = state switch
            {
                "old" => window with { AuthenticatedAt = now.AddMinutes(-11) },
                "over" => window with { ExpiresAt = now },
                "weak" => window with
                {
                    Assurance = AuthenticationAssurance.Primary,
                },
                "recovery" => window with
                {
                    Assurance = AuthenticationAssurance.Recovery,
                },
                "a method the policy leaves out" => window with
                {
                    Method = StrongAuthenticationMethods.Passkey,
                },
                "before a change of the account" => window with
                {
                    SecurityVersion = 2,
                },
                _ => window,
            },
        };
        await AssertBeginAsync(f, code);
    }

    [Fact]
    public async Task AProofThatTheRouteAcceptedCounts()
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.Authority.Actor = f.Authority.Actor! with
        {
            AuthenticatedAt = f.Clock.Now.AddDays(-1),
        };
        await AssertBeginAsync(f, "StepUpRequired");
        f.Verified = true;
        await AssertBeginAsync(f, null);
    }

    [Theory]
    [InlineData(true, true, "StepUpRequired")]
    [InlineData(true, false, "ReauthenticationRequired")]
    [InlineData(false, true, "ReauthenticationRequired")]
    public async Task WhoHasNoFactorIsNotAskedForOne(
        bool totp,
        bool allowed,
        string code
    )
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync(configure: services =>
                services.AddSingleton<IStrongAuthenticationStore>(
                    new Factors(totp)
                )
            );
        f.Authority.Policy = f.Authority.Policy with
        {
            AllowStepUpFromExistingSession = allowed,
        };
        f.Authority.Actor = f.Authority.Actor! with
        {
            AuthenticatedAt = f.Clock.Now.AddDays(-1),
        };
        await AssertBeginAsync(f, code);
    }

    [Fact]
    public async Task APolicyThatMakesNoSenseRefuses()
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.Authority.Policy = f.Authority.Policy with
        {
            MaximumAuthenticationAge = TimeSpan.FromDays(2),
        };
        await AssertBeginAsync(f, "InvalidPolicy");
    }

    [Fact]
    public async Task AnOldSignInIsNoMatterAtTheFinish()
    {
        await using MailboxConsentFixture f = await StartAsync();
        f.Authority.Actor = f.Authority.Actor! with
        {
            AuthenticatedAt = f.Clock.Now.AddMinutes(-10),
        };
        ConsentBrowser browser = await ReturnedAsync(f);
        f.Clock.Now += TimeSpan.FromMinutes(1);
        Assert.Equal("connected", await browser.FinishAsync());
    }

    private static Task<MailboxConsentFixture> StartAsync(
        string provider = Microsoft
    ) => MailboxConsentFixture.StartAsync(provider);

    private static async Task<ConsentBrowser> ReturnedAsync(
        MailboxConsentFixture f
    )
    {
        ConsentBrowser browser = f.Browser();
        Assert.Equal(
            "finish",
            await browser.ReturnAsync(f.Agree(await browser.BeginAsync()))
        );
        Assert.NotEmpty(browser.FinishCookies);
        return browser;
    }

    private static async Task<MailboxGrant> ConnectedAsync(
        MailboxConsentFixture f
    )
    {
        Assert.Equal("connected", await f.ConnectAsync());
        f.Request = f.Request with { ConnectionRevision = 8 };
        return f.Grants.Get(Id)!;
    }

    private static async Task AssertBeginAsync(
        MailboxConsentFixture f,
        string? code
    )
    {
        ConsentBrowser browser = f.Browser();
        using HttpResponseMessage response = await browser.PostAsync(
            "/connect"
        );
        if (code is null)
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return;
        }
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Authentication." + code, browser.Body);
        Assert.Empty(f.Intents.Rows);
        Assert.Empty(browser.Cookies);
    }

    private static void AssertNotSaved(MailboxConsentFixture f, int flows = 1)
    {
        Assert.Equal(flows, f.TokenCalls);
        Assert.Empty(f.Completion.Consents);
        Assert.Null(f.Grants.Get(Id));
    }

    private static void Expire(MailboxConsentFixture f)
    {
        foreach (OneTimeIntent row in f.Intents.Rows)
        {
            f.Intents.Replace(row with { ExpiresAt = f.Clock.Now });
        }
    }

    // A store that answers with the row of another mailbox.
    private sealed class Misplacing : IMailboxGrantStore
    {
        public MailboxGrant? Grant { get; set; }

        public Task<MailboxGrant?> FindAsync(
            string connectionId,
            short? databaseIndex,
            CancellationToken cancellationToken
        ) => Task.FromResult(Grant);

        public Task<bool> TryRenewAsync(
            MailboxGrant grant,
            string protectedPayload,
            DateTimeOffset renewedAt,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryEndAsync(
            MailboxGrant grant,
            DateTimeOffset endedAt,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class Factors(bool totp) : IStrongAuthenticationStore
    {
        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<AuthenticationAccount?>(
                new(
                    subject,
                    1,
                    3,
                    [],
                    totp
                        ? new(
                            "id",
                            "name",
                            "secret",
                            0,
                            DateTimeOffset.MinValue
                        )
                        : null,
                    [],
                    []
                )
            );

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
