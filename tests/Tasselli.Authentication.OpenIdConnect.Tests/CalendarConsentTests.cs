using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.OpenIdConnect;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// The flow of the calendars through its public registration, in a host that
// connects mailboxes too: what it asks for, saves and refuses, and that
// nothing of one feature counts for the other.
public sealed class CalendarConsentTests
{
    private const string Events =
        "https://www.googleapis.com/auth/calendar.events.readonly";
    private const string List =
        "https://www.googleapis.com/auth/calendar.calendarlist.readonly";
    private const string Created =
        "https://www.googleapis.com/auth/calendar.app.created";
    private const CalendarCapability Publish = CalendarCapability.Publish;
    private const CalendarCapability Both =
        CalendarCapability.Read | CalendarCapability.ListCalendars;

    [Fact]
    public void The_names_of_the_calendars_are_fixed() =>
        Assert.Equal(
            [
                "Action=tasselli.calendar-connect",
                "BlockedScheme=tasselli.calendar.no-session",
                "FinishCookie=__Host-tasselli.calendar-finish",
                "FinishPurpose=Tasselli.CalendarConsent.Finish",
                "GrantTable=calendar_grants",
                "IntentPurpose=calendar.consent",
                "RevocationTable=calendar_revocations",
                "SealAuthority=calendar-grants",
                "StateCookie=__Host-tasselli.calendar.",
                "StateProperty=tasselli.calendar",
                "Store=tasselli.calendar-grants",
                "StoreKeys=tasselli.calendar-grants.keys",
                "Word=calendar",
            ],
            typeof(ConsentNames)
                .GetProperties(BindingFlags.Instance | BindingFlags.Public)
                .Select(property =>
                    property.Name
                    + "="
                    + property.GetValue(CalendarGrantSeal.Names)
                )
                .Order(StringComparer.Ordinal)
        );

    [Fact]
    public async Task Google_calendars_are_connected()
    {
        await using Calendars host = await Calendars.StartAsync();
        host.Request = host.Request with { LoginHint = "ada@example.test" };
        Browser browser = host.Browser();

        Uri authorization = await browser.BeginAsync();
        Dictionary<string, string> asked = MailboxConsentFixture.Query(
            authorization
        );
        Assert.Equal($"openid email {Events} {List}", asked["scope"]);
        Assert.Equal("offline", asked["access_type"]);
        Assert.Equal("select_account consent", asked["prompt"]);
        Assert.Equal("ada@example.test", asked["login_hint"]);
        Assert.Equal("finish", await browser.ReturnAsync(authorization));
        Assert.Equal("connected", await browser.FinishAsync());

        CalendarConsent consent = Assert.Single(host.Completion.Consents);
        Assert.Equal(
            (
                Calendars.Connection,
                null,
                7L,
                CalendarProvider.Google,
                MailboxConsentFixture.Address,
                Both
            ),
            (
                consent.ConnectionId,
                consent.DatabaseIndex,
                consent.Revision,
                consent.Provider,
                consent.Address,
                consent.Capabilities
            )
        );
        Assert.Equal(
            new(
                Calendars.Google,
                MailboxConsentFixture.GoogleIssuer,
                host.Mail.Account
            ),
            consent.Account
        );
        CalendarGrant grant = Assert.Single(host.Grants.All);
        ConsentSecret secret = host.Open(grant)!;
        Assert.Equal("refresh-canary", secret.RevealRefreshToken());
        Assert.Equal(
            new[] { "openid", "email", Events, List }.Order(
                StringComparer.Ordinal
            ),
            secret.Scopes.Order(StringComparer.Ordinal)
        );
        // Sealed for the calendars alone.
        Assert.Null(
            Tasselli.Application.Mailing.MailboxGrantSeal.Open(
                host.Mail.Protector,
                Tasselli.Application.Mailing.MailboxGrantSeal.Grant(
                    grant.ConnectionId,
                    null
                ),
                grant.ProtectedPayload!
            )
        );
        AssertNothingPrivate(host, consent, grant, secret, host.Request);
    }

    [Fact]
    public async Task Microsoft_calendars_are_connected()
    {
        await using Calendars host = await Calendars.StartAsync(
            Calendars.Microsoft
        );
        Browser browser = host.Browser();
        Uri authorization = await browser.BeginAsync();
        Assert.Equal(
            "openid profile offline_access User.Read Calendars.Read",
            MailboxConsentFixture.Query(authorization)["scope"]
        );
        Assert.Equal("finish", await browser.ReturnAsync(authorization));
        Assert.Equal("connected", await browser.FinishAsync());

        CalendarConsent consent = Assert.Single(host.Completion.Consents);
        Assert.Equal(CalendarProvider.MicrosoftGraph, consent.Provider);
        Assert.Equal(host.Mail.Account, consent.Account.Subject);
        Assert.Equal(MailboxConsentFixture.Address, consent.Address);
        AssertNothingPrivate(host, consent, consent.Grant);
    }

    // Google lets a person untick each of them.
    [Theory]
    [InlineData(Calendars.Google, Events)]
    [InlineData(Calendars.Google, List)]
    [InlineData(Calendars.Microsoft, "Calendars.Read")]
    public async Task A_missing_permission_connects_nothing(
        string provider,
        string missing
    )
    {
        await using Calendars host = await Calendars.StartAsync(provider);
        host.Mail.Tokens = answer =>
            answer["scope"] = ((string)answer["scope"]!).Replace(missing, "");
        Assert.Equal("missing-permission", await host.ConnectAsync());
        Assert.Empty(host.Completion.Consents);
        Assert.Empty(host.Grants.All);
    }

    [Theory]
    [InlineData(Calendars.Google, Publish, $"openid email {Created}")]
    [InlineData(
        Calendars.Google,
        Both | Publish,
        $"openid email {Events} {List} {Created}"
    )]
    [InlineData(
        Calendars.Microsoft,
        Publish,
        "openid profile offline_access User.Read Calendars.ReadWrite"
    )]
    [InlineData(
        Calendars.Microsoft,
        Both | Publish,
        "openid profile offline_access User.Read Calendars.ReadWrite"
    )]
    public async Task A_consent_to_publish_is_asked_for_and_stored(
        string provider,
        CalendarCapability asked,
        string scopes
    )
    {
        await using Calendars host = await Calendars.StartAsync(provider);
        host.Request = host.Request with { Capabilities = asked };
        Browser browser = host.Browser();
        Uri authorization = await browser.BeginAsync();
        Assert.Equal(
            scopes,
            MailboxConsentFixture.Query(authorization)["scope"]
        );
        Assert.Equal("finish", await browser.ReturnAsync(authorization));
        Assert.Equal("connected", await browser.FinishAsync());
        CalendarConsent consent = Assert.Single(host.Completion.Consents);
        Assert.Equal(asked, consent.Capabilities);
        Assert.Equal(asked, host.Grants.All.Single().Capabilities);
        Assert.Equal(
            scopes.Split(' ').Order(StringComparer.Ordinal),
            host.Open(consent.Grant)!.Scopes.Order(StringComparer.Ordinal)
        );
        AssertNothingPrivate(host, consent, consent.Grant);
    }

    // Microsoft can answer with the permission to read alone.
    [Theory]
    [InlineData(Calendars.Google, Publish, Created, "")]
    [InlineData(Calendars.Google, Both | Publish, Created, "")]
    [InlineData(Calendars.Google, Both | Publish, Events, "")]
    [InlineData(
        Calendars.Microsoft,
        Publish,
        "Calendars.ReadWrite",
        "Calendars.Read"
    )]
    public async Task A_missing_permission_to_publish_connects_nothing(
        string provider,
        CalendarCapability asked,
        string missing,
        string instead
    )
    {
        await using Calendars host = await Calendars.StartAsync(provider);
        host.Request = host.Request with { Capabilities = asked };
        host.Mail.Tokens = answer =>
            answer["scope"] = ((string)answer["scope"]!).Replace(
                missing,
                instead
            );
        Assert.Equal("missing-permission", await host.ConnectAsync());
        Assert.Empty(host.Completion.Consents);
        Assert.Empty(host.Grants.All);
    }

    // The provider still knows of the wider consent, and may say so.
    [Theory]
    [InlineData(Calendars.Google, " " + Created)]
    [InlineData(Calendars.Microsoft, " Calendars.ReadWrite")]
    public async Task Each_consent_covers_what_it_asked_for_and_no_more(
        string provider,
        string more
    )
    {
        await using Calendars host = await Calendars.StartAsync(provider);
        long version = 0;
        foreach (
            CalendarCapability asked in new[] { Both, Both | Publish, Both }
        )
        {
            host.Request = host.Request with
            {
                Capabilities = asked,
                Revision = host.Request.Revision + 1,
            };
            if (version > 0 && asked == Both)
            {
                host.Mail.Tokens = answer =>
                    answer["scope"] = (string)answer["scope"]! + more;
            }
            Assert.Equal("connected", await host.ConnectAsync());
            CalendarGrant grant = host.Grants.All.Single();
            Assert.Equal(asked, grant.Capabilities);
            Assert.True(grant.Version > version);
            Assert.Equal(
                asked != Both,
                host.Open(grant)!.Scopes.Contains(more.Trim())
            );
            version = grant.Version;
        }
    }

    // Also when the consent has ended.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Only_the_same_account_connects_again(bool ended)
    {
        await using Calendars host = await Calendars.StartAsync();
        Assert.Equal("connected", await host.ConnectAsync());
        CalendarGrant first = host.Grants.All.Single();
        if (ended)
        {
            first = first with { EndedAt = host.Mail.Clock.Now };
            host.Grants.Save(first);
        }
        host.Request = host.Request with { Revision = 8 };
        string account = host.Mail.Account;
        host.Mail.Account = "another-account";
        Assert.Equal("other-account", await host.ConnectAsync());
        Assert.Equal(first, host.Grants.All.Single());

        host.Mail.Account = account;
        Assert.Equal("connected", await host.ConnectAsync());
        CalendarGrant second = host.Grants.All.Single();
        Assert.Null(second.EndedAt);
        Assert.True(second.Version > first.Version);
    }

    [Theory]
    [InlineData(CalendarCapability.None)]
    [InlineData(CalendarCapability.Read)]
    [InlineData(CalendarCapability.ListCalendars)]
    [InlineData(CalendarCapability.Read | Publish)]
    [InlineData(CalendarCapability.ListCalendars | Publish)]
    [InlineData(Both | (CalendarCapability)8)]
    public async Task Other_capabilities_are_refused(CalendarCapability asked)
    {
        await using Calendars host = await Calendars.StartAsync();
        host.Request = host.Request with { Capabilities = asked };
        Assert.Equal(
            "403 ArgumentException",
            await host.Browser().RefusedAsync()
        );
        Assert.Empty(host.Mail.Intents.Rows);
    }

    // A provider of the mailboxes is not one of the calendars.
    [Fact]
    public async Task A_provider_of_the_mailboxes_is_unknown_here()
    {
        await using Calendars host = await Calendars.StartAsync(
            MailboxConsentFixture.Google
        );
        Assert.Equal(
            "403 ArgumentException",
            await host.Browser().RefusedAsync()
        );
    }

    [Fact]
    public async Task An_impersonation_or_an_old_sign_in_is_refused()
    {
        await using Calendars host = await Calendars.StartAsync();
        AuthenticationActor actor = host.Mail.Authority.Actor!;
        host.Mail.Authority.Actor = actor with
        {
            Impersonator = new(new("app", Guid.NewGuid()), Guid.NewGuid()),
            ImpersonationAllowed = true,
        };
        Assert.StartsWith("409", await host.Browser().RefusedAsync());
        host.Mail.Authority.Actor = actor with
        {
            AuthenticatedAt = host.Mail.Clock.Now.AddHours(-1),
        };
        Assert.StartsWith("401", await host.Browser().RefusedAsync());
        host.Mail.Authority.Actor = null;
        Assert.StartsWith("401", await host.Browser().RefusedAsync());
        Assert.Empty(host.Mail.Intents.Rows);
    }

    [Fact]
    public async Task An_account_that_is_being_disconnected_says_try_again()
    {
        await using Calendars host = await Calendars.StartAsync();
        host.Completion.Failure = new CalendarConsentConflictException();
        Assert.Equal("try-again", await host.ConnectAsync());
        // The one of the mailboxes means nothing here.
        host.Completion.Failure =
            new Tasselli.Application.Mailing.MailboxConsentConflictException();
        Assert.Equal("failed", await host.ConnectAsync());
        Assert.Empty(host.Grants.All);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_flow_does_not_finish_on_the_route_of_the_other(
        bool calendar
    )
    {
        await using Calendars host = await Calendars.StartAsync();
        Browser browser = host.Browser();
        string own = calendar ? "calendar" : "mailbox";
        string other = calendar ? "mailbox" : "calendar";
        Assert.Equal(
            "finish",
            await browser.ReturnAsync(await browser.BeginAsync(own), own)
        );
        Assert.Equal("repeated", await browser.FinishAsync(other));
        browser.Cookies[Cookie(other)] = browser.Cookies[Cookie(own)];
        Assert.Equal("failed", await browser.FinishAsync(other));
        host.Mail.AssertCodeUnused();
        Assert.Empty(host.Completion.Consents);
        // It was not used up either.
        Assert.Equal("connected", await browser.FinishAsync(own));
        Assert.Equal(calendar ? 1 : 0, host.Grants.All.Count);
    }

    // Even with a genuine cookie of the calendars: the intent has a purpose.
    [Fact]
    public async Task The_intent_of_a_mailbox_connects_no_calendar()
    {
        await using Calendars host = await Calendars.StartAsync();
        Browser browser = host.Browser();
        await browser.ReturnAsync(
            await browser.BeginAsync("mailbox"),
            "mailbox"
        );
        IDataProtectionProvider protection =
            host.Mail.Services.GetRequiredService<IDataProtectionProvider>();
        using var mailbox = JsonDocument.Parse(
            protection
                .CreateProtector("Tasselli.MailboxConsent.Finish", "v1")
                .Unprotect(browser.Cookies[Cookie("mailbox")])
        );
        ConsentReturn<CalendarConsentState> taken = mailbox.Deserialize<
            ConsentReturn<CalendarConsentState>
        >()!;
        browser.Cookies[Cookie("calendar")] = protection
            .CreateProtector("Tasselli.CalendarConsent.Finish", "v1")
            .Protect(
                JsonSerializer.Serialize(
                    taken with
                    {
                        State = taken.State with
                        {
                            ProviderId = Calendars.Google,
                            Capabilities = Both,
                        },
                    }
                )
            );
        Assert.Equal("failed", await browser.FinishAsync());
        Assert.Contains(host.Mail.Logs, log =>
            log.Line.Contains("flow, expired or revoked")
        );
        host.Mail.AssertCodeUnused();
    }

    [Theory]
    [InlineData("calendar", "mailbox")]
    [InlineData("mailbox", "calendar")]
    public async Task A_state_is_refused_at_the_callback_of_the_other(
        string own,
        string other
    )
    {
        await using Calendars host = await Calendars.StartAsync();
        Browser browser = host.Browser();
        Uri authorization = await browser.BeginAsync(own);
        Assert.Null(await browser.ReturnAsync(authorization, other));
        Assert.DoesNotContain(Cookie(own), browser.Cookies.Keys);
        Assert.DoesNotContain(Cookie(other), browser.Cookies.Keys);
        host.Mail.AssertCodeUnused();
    }

    // Of the grant alone: the renewal goes to the provider and client of the
    // calendars, and tells whose token it is.
    [Fact]
    public async Task A_renewal_says_whose_token_it_is_and_finds_an_end()
    {
        await using Calendars host = await Calendars.StartAsync();
        await host.ConnectAsync();
        host.Mail.Provider.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.OK,
                """{"access_token":"renewed-canary","token_type":"Bearer","expires_in":3600}"""
            );
        await using AsyncServiceScope scope =
            host.Mail.Services.CreateAsyncScope();
        ICalendarGrantRenewal renewal =
            scope.ServiceProvider.GetRequiredService<ICalendarGrantRenewal>();
        CalendarGrant grant = host.Grants.All.Single();
        CalendarRenewal renewed = await renewal.RenewAsync(grant, default);
        Assert.Equal("renewed-canary", renewed.RevealAccessToken());
        Assert.Equal(
            (CalendarProvider.Google, host.Mail.Account, Both),
            (renewed.Provider, renewed.AccountId, renewed.Capabilities)
        );
        Dictionary<string, string> form = host.Mail.Provider.Seen.Last().Form;
        Assert.Equal("google-calendar-client", form["client_id"]);
        Assert.Equal("refresh-canary", form["refresh_token"]);
        AssertNothingPrivate(host, renewed);

        host.Mail.Provider.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                """{"error":"invalid_grant","error_description":"canary"}"""
            );
        CalendarGrants grants =
            scope.ServiceProvider.GetRequiredService<CalendarGrants>();
        CalendarGrant ended = (await grants.RenewAsync(grant))!;
        Assert.Equal(host.Mail.Clock.Now, ended.EndedAt);
        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                renewal.RenewAsync(ended, default)
        );
        Assert.Equal(CalendarFailure.AuthenticationRequired, error.Failure);
        AssertNothingPrivate(host, error);

        // An ended consent keeps its token, which can still be revoked.
        host.Mail.Provider.Answer = _ =>
            RevocationProvider.Json(HttpStatusCode.OK, "");
        Assert.Equal(
            ProviderTokenRevocationOutcome.Revoked,
            (await grants.RevokeAsync(ended)).Outcome
        );
        Assert.Equal(
            "refresh-canary",
            host.Mail.Provider.Seen.Last().Form["token"]
        );
        Assert.Equal(
            ProviderTokenRevocationOutcome.Unsupported,
            (
                await grants.RevokeAsync(ended with { ProtectedPayload = null })
            ).Outcome
        );
    }

    [Fact]
    public async Task The_flows_are_counted_apart_from_those_of_the_mailboxes()
    {
        var values = new ConcurrentQueue<string>();
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                if (
                    instrument.Name.EndsWith(".flows", StringComparison.Ordinal)
                )
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, _, tags, _) =>
                values.Enqueue(
                    instrument.Meter.Name
                        + " "
                        + instrument.Name
                        + " "
                        + string.Join(
                            ' ',
                            tags.ToArray()
                                .Select(tag => tag.Key + "=" + tag.Value)
                        )
                )
        );
        listener.Start();
        await using Calendars host = await Calendars.StartAsync();
        await host.ConnectAsync();
        // The meter is one for the process, so other tests count too.
        Assert.Contains(
            "Tasselli.Calendars tasselli.calendars.flows provider=google-calendar outcome=connected",
            values
        );
        Assert.DoesNotContain(values, value =>
            value.Contains("tasselli.mail.") && value.Contains(Calendars.Google)
        );
        Assert.DoesNotContain(values, value =>
            value.Contains("canary") || value.Contains('@')
        );
    }

    private static string Cookie(string word) =>
        "__Host-tasselli." + word + "-finish";

    // Whatever was logged so far, and what each of these prints.
    private static void AssertNothingPrivate(
        Calendars host,
        params object[] printed
    ) =>
        Assert.All(
            host.Mail.Logs.Where(log =>
                    log.Category.StartsWith(
                        "Tasselli",
                        StringComparison.Ordinal
                    )
                )
                .Select(log => log.Line)
                .Concat(printed.Select(item => item.ToString()!)),
            text =>
            {
                Assert.DoesNotContain("canary", text);
                Assert.DoesNotContain("@", text);
                Assert.DoesNotContain(Calendars.Connection, text);
                Assert.DoesNotContain(host.Mail.Account, text);
            }
        );

    // The host of the mailbox tests with the calendars beside.
    private sealed class Calendars : IAsyncDisposable
    {
        public const string Connection = "calendar-connection-1";
        public const string Google = "google-calendar";
        public const string Microsoft = "microsoft-calendar";

        public MailboxConsentFixture Mail { get; private set; } = null!;
        public MemoryCalendarGrants Grants { get; } = new();
        public Completion Completion { get; }
        public CalendarConsentRequest Request { get; set; } =
            new(Google, Connection, null, 7, Both, "/settings/calendars");

        private Calendars() => Completion = new(Grants);

        public static async Task<Calendars> StartAsync(string provider = Google)
        {
            var host = new Calendars();
            host.Request = host.Request with { ProviderId = provider };
            host.Mail = await MailboxConsentFixture.StartAsync(
                MailboxConsentFixture.Google,
                host.Register
            );
            return host;
        }

        public Browser Browser() => new(this, Mail.Client());

        public async Task<string> ConnectAsync()
        {
            Browser browser = Browser();
            Assert.Equal(
                "finish",
                await browser.ReturnAsync(await browser.BeginAsync())
            );
            return await browser.FinishAsync();
        }

        public ConsentSecret? Open(CalendarGrant grant) =>
            CalendarGrantSeal.Consents.Open(
                Mail.Protector,
                CalendarGrantSeal.Consents.Grant(
                    grant.ConnectionId,
                    grant.DatabaseIndex
                ),
                grant.ProtectedPayload!
            );

        public ValueTask DisposeAsync() => Mail.DisposeAsync();

        private void Register(IServiceCollection services)
        {
            services.AddTasselliCalendarProviders(
                new(
                    Google,
                    OidcProviderProfile.Google,
                    "google-calendar-client",
                    MailboxConsentFixture.Origin
                ),
                new(
                    Microsoft,
                    OidcProviderProfile.Microsoft,
                    "aaaaaaaa-93f5-4a0b-8b0f-7a1c2d3e4f50",
                    MailboxConsentFixture.Origin,
                    "organizations"
                )
            );
            services.AddTasselliCalendarConsent<ScopedCompletion>();
            services.AddSingleton<ICalendarGrantStore>(Grants);
            services.AddSingleton(Completion);
            services.AddSingleton<IStartupFilter>(new Routes(this));
            foreach (
                (string own, string mail) in new[]
                {
                    (Google, MailboxConsentFixture.Google),
                    (Microsoft, MailboxConsentFixture.Microsoft),
                }
            )
            {
                services
                    .AddOptions<OpenIdConnectOptions>("tasselli.oidc." + own)
                    .Configure<IServiceProvider>(
                        (options, provider) =>
                            options.ConfigurationManager = provider
                                .GetRequiredService<
                                    IOptionsMonitor<OpenIdConnectOptions>
                                >()
                                .Get("tasselli.oidc." + mail)
                                .ConfigurationManager
                    );
            }
        }

        // In front of the routes of the mailboxes, and behind the answer to an
        // exception that the product has.
        private sealed class Routes(Calendars host) : IStartupFilter
        {
            public Action<IApplicationBuilder> Configure(
                Action<IApplicationBuilder> next
            ) =>
                app =>
                {
                    app.Use(
                        async (http, rest) =>
                        {
                            string? path = http.Request.Path.Value;
                            if (
                                path?.StartsWith(
                                    "/calendar/",
                                    StringComparison.Ordinal
                                ) != true
                            )
                            {
                                await rest(http);
                                return;
                            }
                            CalendarConsentFlow flow =
                                http.RequestServices.GetRequiredService<CalendarConsentFlow>();
                            try
                            {
                                await (
                                    path == "/calendar/connect"
                                        ? flow.BeginAsync(http, host.Request)
                                        : flow.FinishAsync(
                                            http,
                                            http.RequestAborted
                                        )
                                );
                            }
                            catch (Exception error)
                            {
                                http.Response.StatusCode = error switch
                                {
                                    StrongAuthenticationException
                                    {
                                        ClientError: ImpersonationRefusedError
                                    } => 409,
                                    StrongAuthenticationException => 401,
                                    _ => 403,
                                };
                                await http.Response.WriteAsync(
                                    error.GetType().Name
                                );
                            }
                        }
                    );
                    next(app);
                };
        }
    }

    private sealed class Completion(MemoryCalendarGrants grants)
    {
        public ConcurrentQueue<CalendarConsent> Consents { get; } = new();
        public Exception? Failure { get; set; }

        public Task CompleteAsync(CalendarConsent consent)
        {
            if (Failure is not null)
            {
                return Task.FromException(Failure);
            }
            Consents.Enqueue(consent);
            grants.Save(consent.Grant);
            return Task.CompletedTask;
        }
    }

    private sealed class ScopedCompletion(Completion completion)
        : ICalendarConsentCompletion
    {
        public Task CompleteAsync(
            CalendarConsent consent,
            CancellationToken cancellationToken
        ) => completion.CompleteAsync(consent);
    }

    // A browser that knows both features.
    private sealed class Browser(Calendars host, HttpClient client)
    {
        public Dictionary<string, string> Cookies { get; } = [];

        public async Task<Uri> BeginAsync(string word = "calendar") =>
            new(await PostAsync(Path(word) + "/connect", "authorizationUrl"));

        public Task<string> FinishAsync(string word = "calendar") =>
            PostAsync(Path(word) + "/finish", word);

        // The status and the error of a begin.
        public async Task<string> RefusedAsync()
        {
            using HttpResponseMessage response = await SendAsync(
                Request("/calendar/connect")
            );
            return (int)response.StatusCode
                + " "
                + await response.Content.ReadAsStringAsync();
        }

        // The word the page finds, or null for a refusal. At the callback of
        // the other feature the provider answers as if it had been asked.
        public async Task<string?> ReturnAsync(
            Uri authorization,
            string word = "calendar"
        )
        {
            Dictionary<string, string?> answer = host.Mail.Agree(authorization);
            string provider =
                word == "calendar"
                    ? host.Request.ProviderId
                    : MailboxConsentFixture.Google;
            if (provider.StartsWith("google", StringComparison.Ordinal))
            {
                answer["iss"] = MailboxConsentFixture.GoogleIssuer;
            }
            using HttpResponseMessage response = await SendAsync(
                new(
                    HttpMethod.Get,
                    QueryHelpers.AddQueryString(
                        "/auth/oidc/callback/" + provider,
                        answer
                    )
                )
            );
            if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                return null;
            }
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            string location = response.Headers.Location!.OriginalString;
            string mark = "?" + word + "=";
            Assert.Contains(mark, location);
            return location[
                (
                    location.IndexOf(mark, StringComparison.Ordinal)
                    + mark.Length
                )..
            ];
        }

        private static string Path(string word) =>
            word == "mailbox" ? "" : "/calendar";

        private static HttpRequestMessage Request(string path) =>
            new(HttpMethod.Post, path)
            {
                Content = new StringContent(
                    "{}",
                    Encoding.UTF8,
                    "application/json"
                ),
                Headers = { { "Origin", "https://app.example.test" } },
            };

        private async Task<string> PostAsync(string path, string word)
        {
            using HttpResponseMessage response = await SendAsync(Request(path));
            string body = await response.Content.ReadAsStringAsync();
            Assert.True(response.StatusCode == HttpStatusCode.OK, body);
            using var answer = JsonDocument.Parse(body);
            return Assert
                .Single(answer.RootElement.EnumerateObject(), item =>
                    item.Name == word
                )
                .Value.GetString()!;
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
                HttpResponseMessage response = await client.SendAsync(request);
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
}
