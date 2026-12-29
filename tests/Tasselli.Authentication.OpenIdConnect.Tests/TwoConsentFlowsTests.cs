using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// The flow of the mailboxes beside the one of a second feature, in one host and
// one browser.
public sealed class TwoConsentFlowsTests
{
    private const string Finish = "__Host-tasselli.notebook-finish";
    private const string Google = "google-notebook";

    private static readonly OidcProvider Provider = new(
        Google,
        OidcProviderProfile.Google,
        "google-notebook-client",
        MailboxConsentFixture.Origin
    );

    [Fact]
    public void The_names_of_the_mailboxes_are_those_of_the_first_release()
    {
        Assert.Equal(
            [
                "Action=tasselli.mailbox-connect",
                "BlockedScheme=tasselli.mailbox.no-session",
                "FinishCookie=__Host-tasselli.mailbox-finish",
                "FinishPurpose=Tasselli.MailboxConsent.Finish",
                "GrantTable=mailbox_grants",
                "IntentPurpose=mailbox.consent",
                "RevocationTable=mailbox_revocations",
                "SealAuthority=mailbox-grants",
                "StateCookie=__Host-tasselli.mailbox.",
                "StateProperty=tasselli.mailbox",
                "Store=tasselli.mailbox-grants",
                "StoreKeys=tasselli.mailbox-grants.keys",
                "Word=mailbox",
            ],
            All(MailboxGrantSeal.Names)
                .Select(name => name.Key + "=" + name.Value)
        );
        Assert.Empty(
            All(MailboxGrantSeal.Names)
                .Select(name => name.Value)
                .Intersect(All(Notebooks.Names).Select(name => name.Value))
        );
    }

    [Fact]
    public void The_state_of_a_feature_prints_no_secret() =>
        Assert.Equal(
            "[consent state]",
            new NotebookState { Secret = "secret", Nonce = "nonce" }.ToString()
        );

    // A flow that was under way when the host was updated.
    [Fact]
    public void A_finish_cookie_of_the_first_release_is_read()
    {
        ConsentReturn<MailboxConsentState> returned =
            JsonSerializer.Deserialize<ConsentReturn<MailboxConsentState>>(
                """{"State":{"Id":"22222222-0000-4000-8000-000000000001","Secret":"secret","ProviderId":"google-mail","Origin":"https://app.example.test/","ConnectionId":"box","DatabaseIndex":3,"ConnectionRevision":7,"Capabilities":1,"LargeMessages":true,"Authority":"app","UserId":"22222222-0000-4000-8000-000000000002","Session":"session","Nonce":"nonce","ReturnPath":"/back","StartedAt":"2026-12-28T10:00:00+00:00","SharedMailbox":"team@example.test"},"Code":"code","Verifier":"verifier","ReturnedAt":"2026-12-28T10:01:00+00:00"}"""
            )!;
        Assert.Equal(
            new MailboxConsentState
            {
                Id = new("22222222-0000-4000-8000-000000000001"),
                Secret = "secret",
                ProviderId = "google-mail",
                Origin = "https://app.example.test/",
                ConnectionId = "box",
                DatabaseIndex = 3,
                ConnectionRevision = 7,
                Capabilities = MailCapability.Send,
                LargeMessages = true,
                Authority = "app",
                UserId = new("22222222-0000-4000-8000-000000000002"),
                Session = "session",
                Nonce = "nonce",
                ReturnPath = "/back",
                StartedAt = new(2026, 12, 28, 10, 0, 0, TimeSpan.Zero),
                SharedMailbox = "team@example.test",
            },
            returned.State
        );
        Assert.Equal("code", returned.Code);
        Assert.Equal("verifier", returned.Verifier);
    }

    [Fact]
    public async Task Both_connect_the_same_connection_side_by_side()
    {
        await using MailboxConsentFixture host = await StartAsync();
        Browser browser = new(host);

        await browser.ReturnAsync(
            "mailbox",
            await browser.BeginAsync("mailbox")
        );
        await browser.ReturnAsync(
            "notebook",
            await browser.BeginAsync("notebook")
        );
        Assert.Contains(MailboxConsentCookie.Name, browser.Cookies.Keys);
        Assert.Contains(Finish, browser.Cookies.Keys);
        Assert.Equal(
            """{"notebook":"connected"}""",
            await browser.FinishAsync("notebook")
        );
        Assert.Contains(MailboxConsentCookie.Name, browser.Cookies.Keys);
        Assert.Equal(
            """{"mailbox":"connected"}""",
            await browser.FinishAsync("mailbox")
        );

        NotebookGrants notebooks = NotebookStart.Of(host).Grants;
        Assert.Equal(
            MailboxConsentFixture.Connection,
            Assert.Single(notebooks.Rows.Values).ConnectionId
        );
        Assert.NotNull(host.Grants.Get(MailboxConsentFixture.Connection));
        Assert.Equal(
            ["mailbox.consent", "notebook.consent"],
            host.Intents.Rows.Select(row => row.Purpose).Order()
        );
    }

    // First as the browser sends it, then under the name of the other.
    [Theory]
    [InlineData("mailbox", "notebook")]
    [InlineData("notebook", "mailbox")]
    public async Task A_flow_does_not_finish_on_the_route_of_the_other(
        string own,
        string other
    )
    {
        await using MailboxConsentFixture host = await StartAsync();
        Browser browser = new(host);
        await browser.ReturnAsync(own, await browser.BeginAsync(own));

        Assert.Equal(
            $$"""{"{{other}}":"repeated"}""",
            await browser.FinishAsync(other)
        );
        string cookie = browser.Cookies[Cookie(own)];
        browser.Cookies[Cookie(other)] = cookie;
        Assert.Equal(
            $$"""{"{{other}}":"failed"}""",
            await browser.FinishAsync(other)
        );
        host.AssertCodeUnused();
        Assert.Empty(NotebookStart.Of(host).Grants.Rows);

        // It was not used up either.
        Assert.Equal(
            $$"""{"{{own}}":"connected"}""",
            await browser.FinishAsync(own)
        );
    }

    // Even with a genuine cookie of the other: the intent has a purpose.
    [Fact]
    public async Task The_intent_of_a_flow_is_not_taken_by_the_other()
    {
        await using MailboxConsentFixture host = await StartAsync();
        Browser browser = new(host);
        await browser.ReturnAsync(
            "mailbox",
            await browser.BeginAsync("mailbox")
        );
        IDataProtectionProvider protection = NotebookStart
            .Of(host)
            .Services.GetRequiredService<IDataProtectionProvider>();
        using var mailbox = JsonDocument.Parse(
            protection
                .CreateProtector("Tasselli.MailboxConsent.Finish", "v1")
                .Unprotect(browser.Cookies[MailboxConsentCookie.Name])
        );
        ConsentReturn<NotebookState> taken = mailbox.Deserialize<
            ConsentReturn<NotebookState>
        >()!;
        browser.Cookies[Finish] = protection
            .CreateProtector("Tasselli.NotebookConsent.Finish", "v1")
            .Protect(
                JsonSerializer.Serialize(
                    taken with
                    {
                        State = taken.State with { ProviderId = Google },
                    }
                )
            );

        Assert.Equal(
            """{"notebook":"failed"}""",
            await browser.FinishAsync("notebook")
        );
        Assert.Contains(host.Logs, log =>
            log.Line == "notebook flow: expired or revoked"
        );
        host.AssertCodeUnused();
    }

    [Theory]
    [InlineData("mailbox", "notebook")]
    [InlineData("notebook", "mailbox")]
    public async Task A_state_is_refused_at_the_callback_of_the_other(
        string own,
        string other
    )
    {
        await using MailboxConsentFixture host = await StartAsync();
        Browser browser = new(host);
        Uri authorization = await browser.BeginAsync(own);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.CallbackAsync(other, authorization)
        );
        Assert.DoesNotContain(Cookie(own), browser.Cookies.Keys);
        Assert.DoesNotContain(Cookie(other), browser.Cookies.Keys);
        host.AssertCodeUnused();
    }

    // Each catalog is no sign-in for the other, in either order, but the ids
    // stay apart.
    [Theory]
    [InlineData(Google, true, true)]
    [InlineData(Google, false, true)]
    [InlineData("google-mail", true, false)]
    [InlineData("google-mail", false, false)]
    public async Task The_start_wants_ids_of_their_own(
        string id,
        bool mailboxFirst,
        bool starts
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        // The same client: only the id counts between two consents.
        OidcProvider mail = Provider with { Id = "google-mail" };
        if (mailboxFirst)
        {
            builder.Services.AddTasselliMailboxProviders(mail);
        }
        builder.Services.AddConsentProviders(
            Notebooks.Names,
            new NotebookProviders([Provider with { Id = id }]),
            "sign-in"
        );
        if (!mailboxFirst)
        {
            builder.Services.AddTasselliMailboxProviders(mail);
        }
        using IHost host = builder.Build();
        if (starts)
        {
            await host.StartAsync();
            await host.StopAsync();
            return;
        }
        Exception error = await Assert.ThrowsAnyAsync<Exception>(() =>
            host.StartAsync()
        );
        Assert.Contains(
            "has the id of a provider of another consent",
            error.ToString()
        );
    }

    private static IEnumerable<KeyValuePair<string, string>> All(
        ConsentNames names
    ) =>
        typeof(ConsentNames)
            .GetProperties(BindingFlags.Instance | BindingFlags.Public)
            .Select(property =>
                KeyValuePair.Create(
                    property.Name,
                    (string)property.GetValue(names)!
                )
            )
            .OrderBy(name => name.Key, StringComparer.Ordinal);

    private static string Cookie(string word) =>
        word == "mailbox" ? MailboxConsentCookie.Name : Finish;

    private static Task<MailboxConsentFixture> StartAsync() =>
        MailboxConsentFixture.StartAsync(
            MailboxConsentFixture.Google,
            services =>
            {
                services.AddConsentProviders(
                    Notebooks.Names,
                    new NotebookProviders([Provider]),
                    "sign-in"
                );
                services.AddConsentFlow(
                    NotebookFeature.Instance,
                    new NotebookProviders([Provider])
                );
                services.AddSingleton<NotebookGrants>();
                services.AddSingleton<IStartupFilter, NotebookStart>();
                services
                    .AddOptions<OpenIdConnectOptions>(Provider.Scheme)
                    .Configure<IServiceProvider>(
                        (options, provider) =>
                            options.ConfigurationManager = provider
                                .GetRequiredService<
                                    IOptionsMonitor<OpenIdConnectOptions>
                                >()
                                .Get(
                                    "tasselli.oidc."
                                        + MailboxConsentFixture.Google
                                )
                                .ConfigurationManager
                    );
            }
        );

    // A browser that knows both features.
    private sealed class Browser(MailboxConsentFixture host)
    {
        private readonly HttpClient _client = host.Client();

        public Dictionary<string, string> Cookies { get; } = [];

        public async Task<Uri> BeginAsync(string word)
        {
            using var answer = JsonDocument.Parse(
                await PostAsync(Path(word) + "/connect")
            );
            return new(
                answer.RootElement.GetProperty("authorizationUrl").GetString()!
            );
        }

        public async Task ReturnAsync(string word, Uri authorization) =>
            Assert.Equal(
                HttpStatusCode.Redirect,
                await CallbackAsync(word, authorization)
            );

        public async Task<HttpStatusCode> CallbackAsync(
            string word,
            Uri authorization
        )
        {
            Dictionary<string, string?> answer = host.Agree(authorization);
            answer["iss"] = MailboxConsentFixture.GoogleIssuer;
            using HttpResponseMessage response = await SendAsync(
                new(
                    HttpMethod.Get,
                    QueryHelpers.AddQueryString(
                        "/auth/oidc/callback/"
                            + (
                                word == "mailbox"
                                    ? MailboxConsentFixture.Google
                                    : Google
                            ),
                        answer
                    )
                )
            );
            if (response.StatusCode == HttpStatusCode.Redirect)
            {
                Assert.EndsWith(
                    "?" + word + "=finish",
                    response.Headers.Location!.OriginalString
                );
            }
            return response.StatusCode;
        }

        public Task<string> FinishAsync(string word) =>
            PostAsync(Path(word) + "/finish");

        private static string Path(string word) =>
            word == "mailbox" ? "" : "/notebook";

        private async Task<string> PostAsync(string path)
        {
            using HttpResponseMessage response = await SendAsync(
                new(HttpMethod.Post, path)
                {
                    Content = new StringContent(
                        "{}",
                        Encoding.UTF8,
                        "application/json"
                    ),
                    Headers = { { "Origin", "https://app.example.test" } },
                }
            );
            string body = await response.Content.ReadAsStringAsync();
            Assert.True(response.StatusCode == HttpStatusCode.OK, body);
            return body;
        }

        private async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request
        )
        {
            using (request)
            {
                if (Cookies.Count > 0)
                {
                    request.Headers.Add(
                        "Cookie",
                        string.Join(
                            "; ",
                            Cookies.Select(item => item.Key + "=" + item.Value)
                        )
                    );
                }
                HttpResponseMessage response = await _client.SendAsync(request);
                if (
                    response.Headers.TryGetValues(
                        "Set-Cookie",
                        out IEnumerable<string>? values
                    )
                )
                {
                    foreach (string value in values)
                    {
                        string[] pair = value.Split(';')[0].Split('=', 2);
                        Cookies.Remove(pair[0]);
                        if (pair[1].Length > 0)
                        {
                            Cookies[pair[0]] = pair[1];
                        }
                    }
                }
                return response;
            }
        }
    }

    // The two routes of the second feature, in front of those of the fixture.
    private sealed class NotebookStart(
        IServiceProvider services,
        NotebookGrants grants
    ) : IStartupFilter
    {
        public IServiceProvider Services => services;
        public NotebookGrants Grants => grants;

        public static NotebookStart Of(MailboxConsentFixture host) =>
            host
                .Services.GetServices<IStartupFilter>()
                .OfType<NotebookStart>()
                .Single();

        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) =>
            app =>
            {
                app.Use(
                    (http, rest) =>
                    {
                        var flow = new ConsentFlow<
                            NotebookState,
                            NotebookGrant
                        >(
                            NotebookFeature.Instance,
                            new NotebookProviders([Provider]),
                            http.RequestServices
                        );
                        return http.Request.Path.Value switch
                        {
                            "/notebook/connect" => flow.BeginAsync(
                                http,
                                flow.Provider(Google)!,
                                new NotebookState
                                {
                                    ConnectionId =
                                        MailboxConsentFixture.Connection,
                                    ReturnPath = "/settings/notebooks",
                                },
                                null
                            ),
                            "/notebook/finish" => flow.FinishAsync(
                                http,
                                http.RequestAborted
                            ),
                            _ => rest(http),
                        };
                    }
                );
                next(app);
            };
    }

    private sealed record NotebookProviders(
        ImmutableArray<OidcProvider> Providers
    ) : ConsentProviders(Providers);

    private sealed record NotebookState : ConsentState;

    private sealed class NotebookGrants : IConsentGrants<NotebookGrant>
    {
        public ConcurrentDictionary<string, NotebookGrant> Rows { get; } =
            new();

        public Task<NotebookGrant?> FindAsync(
            string connectionId,
            short? databaseIndex,
            CancellationToken cancellationToken
        ) => Task.FromResult(Rows.GetValueOrDefault(connectionId));

        public Task<bool> TryRenewAsync(
            NotebookGrant grant,
            string protectedPayload,
            DateTimeOffset renewedAt,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryEndAsync(
            NotebookGrant grant,
            DateTimeOffset endedAt,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class NotebookFeature()
        : ConsentFeature<NotebookState, NotebookGrant>(
            Notebooks.Names,
            Notebooks.Seal,
            new(
                Meter.CreateCounter<long>("tests.notebook.flows"),
                Meter.CreateCounter<long>("tests.notebook.renewals"),
                Meter.CreateCounter<long>("tests.notebook.ended")
            )
        )
    {
        private static readonly Meter Meter = new("Tests.Notebooks");

        public static NotebookFeature Instance { get; } = new();

        public override Type Flow => typeof(NotebookFeature);

        public override object Answer(string outcome) =>
            new { notebook = outcome };

        public override ImmutableArray<string> Scopes(
            OidcProvider provider,
            NotebookState state
        ) => ["openid", "email", "https://notes.example.test/all"];

        public override IConsentGrants<NotebookGrant> Grants(
            IServiceProvider services
        ) => services.GetRequiredService<NotebookGrants>();

        public override string? OtherTarget(
            ConsentSecret stored,
            NotebookState state
        ) => null;

        public override async Task<ConsentCheck> CheckAsync(
            ConsentAgreement<NotebookState> agreement,
            ConsentStep step,
            CancellationToken cancellationToken
        ) =>
            new(
                null,
                (
                    await ConsentAddress.FindAsync(agreement, cancellationToken)
                ).Address!
            );

        public override ConsentSecret Secret(
            ConsentAgreement<NotebookState> agreement,
            string refreshToken
        ) =>
            new NotebookSecret(
                agreement.Account,
                agreement.Provider.ClientId,
                agreement.Scopes,
                refreshToken
            );

        public override Task<NotebookGrant?> CompleteAsync(
            ConsentAgreement<NotebookState> agreement,
            ConsentToStore stored,
            CancellationToken cancellationToken
        )
        {
            var grant = new NotebookGrant(
                agreement.State.ConnectionId,
                agreement.State.DatabaseIndex,
                stored.Version,
                agreement.Provider.Id,
                stored.SubjectKey,
                true,
                stored.At,
                null,
                stored.ProtectedPayload
            );
            agreement.Services.GetRequiredService<NotebookGrants>().Rows[
                grant.ConnectionId
            ] = grant;
            return Task.FromResult<NotebookGrant?>(grant);
        }

        public override bool IsConflict(Exception error) => false;

        public override void LogFailed(
            ILogger logger,
            string providerId,
            string step,
            string reason
        ) => logger.LogWarning("notebook {Step}: {Reason}", step, reason);

        public override void LogEnded(
            ILogger logger,
            string providerId,
            string? error
        ) => throw new NotSupportedException();

        public override void LogNotStored(
            ILogger logger,
            string providerId,
            string errorType
        ) => throw new NotSupportedException();
    }
}
