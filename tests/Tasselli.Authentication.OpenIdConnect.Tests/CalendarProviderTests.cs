using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class CalendarProviderTests
{
    private const string MicrosoftClient =
        "6f1a7c1e-93f5-4a0b-8b0f-7a1c2d3e4f50";
    private static readonly Uri Origin = new("https://app.example.test");
    private static readonly OidcProvider Microsoft = new(
        "microsoft-calendar",
        OidcProviderProfile.Microsoft,
        MicrosoftClient,
        Origin,
        "organizations"
    );
    private static readonly OidcProvider Google = new(
        "google-calendar",
        OidcProviderProfile.Google,
        "123456789012-calendar.apps.googleusercontent.com",
        Origin
    );

    [Fact]
    public void A_provider_that_cannot_serve_calendars_is_refused()
    {
        foreach (
            OidcProvider refused in new[]
            {
                new("apple", OidcProviderProfile.Apple, "client", Origin),
                Microsoft with
                {
                    MicrosoftTenantId = "common",
                },
                Microsoft with
                {
                    MicrosoftTenantId = "consumers",
                },
                Microsoft with
                {
                    MicrosoftTenantId = OidcProvider.MicrosoftConsumerTenant,
                },
                Google with
                {
                    Scopes = ["openid", "email", "profile", "more"],
                },
            }
        )
        {
            ArgumentException error = Assert.Throws<ArgumentException>(() =>
                new ServiceCollection().AddTasselliCalendarProviders(refused)
            );
            Assert.Contains("calendar provider", error.Message);
        }
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliCalendarProviders()
        );
        IServiceCollection services =
            new ServiceCollection().AddTasselliCalendarProviders(
                Google,
                Microsoft
            );
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliCalendarProviders(Google)
        );
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddTasselliCalendarConsent<NoCompletion>()
        );
        services.AddTasselliCalendarConsent<NoCompletion>();
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliCalendarConsent<NoCompletion>()
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_start_refuses_a_client_of_sign_in(bool calendarsFirst)
    {
        foreach (
            OidcProvider signIn in new[]
            {
                Google with
                {
                    Id = "google",
                },
                Google with
                {
                    ClientId = "another",
                },
                Microsoft with
                {
                    Id = "microsoft",
                    ClientId = MicrosoftClient.ToUpperInvariant(),
                },
            }
        )
        {
            await RefusedAsync("sign-in provider", calendarsFirst, services =>
                services.AddTasselliOidc(signIn)
            );
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_start_refuses_a_client_or_a_project_of_mailboxes(
        bool calendarsFirst
    )
    {
        const string client = "client id of a mailbox provider";
        const string project = "one Google Cloud project";
        foreach (
            (string message, OidcProvider mailbox) in new[]
            {
                (
                    "id of a provider of another consent",
                    Google with
                    {
                        ClientId = "another",
                    }
                ),
                (client, Google with { Id = "google-mail" }),
                (
                    client,
                    Microsoft with
                    {
                        Id = "microsoft-mail",
                        ClientId = MicrosoftClient.ToUpperInvariant(),
                    }
                ),
                (
                    project,
                    Google with
                    {
                        Id = "google-mail",
                        ClientId =
                            "123456789012-mail.apps.googleusercontent.com",
                    }
                ),
                (
                    project,
                    Google with
                    {
                        Id = "google-mail",
                        ClientId = "123456789012.apps.googleusercontent.com",
                    }
                ),
            }
        )
        {
            await RefusedAsync(message, calendarsFirst, services =>
                services.AddTasselliMailboxProviders(mailbox)
            );
        }
    }

    // The clients of the mailboxes, with the calendars above and with others
    // that say nothing of a project.
    [Theory]
    [InlineData("210987654321-mail.apps.googleusercontent.com", null)]
    [InlineData("123456789012", null)]
    [InlineData("12345678901-mail", null)]
    [InlineData("google-mail-client", "google-calendar-client")]
    [InlineData("1a-mail", "1a-calendar")]
    [InlineData("-mail", "-calendar")]
    public async Task Clients_of_other_projects_start(
        string mailbox,
        string? calendar
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        builder.Services.AddTasselliMailboxProviders(
            Google with
            {
                Id = "google-mail",
                ClientId = mailbox,
            },
            Microsoft with
            {
                Id = "microsoft-mail",
                ClientId = Guid.NewGuid().ToString("D"),
            }
        );
        builder.Services.AddTasselliCalendarProviders(
            Google with
            {
                ClientId = calendar ?? Google.ClientId,
            },
            Microsoft
        );
        using IHost host = builder.Build();
        await host.StartAsync();
        await host.StopAsync();
    }

    // The check is not one between the mailboxes and the sign-in.
    [Fact]
    public async Task A_project_shared_by_mailboxes_and_sign_in_starts()
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        builder.Services.AddTasselliOidc(
            Google with
            {
                Id = "google",
                ClientId = "1-sign-in",
            }
        );
        builder.Services.AddTasselliMailboxProviders(
            Google with
            {
                Id = "google-mail",
                ClientId = "1-mail",
            }
        );
        using IHost host = builder.Build();
        await host.StartAsync();
        await host.StopAsync();
    }

    [Fact]
    public void The_scopes_follow_the_capabilities()
    {
        const CalendarCapability both =
            CalendarCapability.Read | CalendarCapability.ListCalendars;
        Assert.Equal(
            "openid email https://www.googleapis.com/auth/calendar.events.readonly https://www.googleapis.com/auth/calendar.calendarlist.readonly",
            string.Join(' ', CalendarScopes.For(Google.Profile, both))
        );
        Assert.Equal(
            "openid profile offline_access User.Read Calendars.Read",
            string.Join(' ', CalendarScopes.For(Microsoft.Profile, both))
        );
        const string created =
            "https://www.googleapis.com/auth/calendar.app.created";
        Assert.Equal(
            "openid email " + created,
            string.Join(
                ' ',
                CalendarScopes.For(Google.Profile, CalendarCapability.Publish)
            )
        );
        Assert.Equal(
            [.. CalendarScopes.For(Google.Profile, both), created],
            (string[])
                [
                    .. CalendarScopes.For(
                        Google.Profile,
                        both | CalendarCapability.Publish
                    ),
                ]
        );
        foreach (
            CalendarCapability writes in new[]
            {
                CalendarCapability.Publish,
                both | CalendarCapability.Publish,
            }
        )
        {
            Assert.Equal(
                "openid profile offline_access User.Read Calendars.ReadWrite",
                string.Join(' ', CalendarScopes.For(Microsoft.Profile, writes))
            );
        }
        foreach (
            CalendarCapability other in new[]
            {
                CalendarCapability.None,
                CalendarCapability.Read,
                CalendarCapability.ListCalendars,
                CalendarCapability.Read | CalendarCapability.Publish,
                CalendarCapability.ListCalendars | CalendarCapability.Publish,
                both | (CalendarCapability)8,
            }
        )
        {
            Assert.Throws<ArgumentException>(() =>
                CalendarScopes.For(Google.Profile, other)
            );
        }
        Assert.Throws<ArgumentException>(() =>
            CalendarScopes.For(OidcProviderProfile.Apple, both)
        );
    }

    // Neither feature brings a service of the other.
    [Fact]
    public void Each_feature_registers_its_own_services_only()
    {
        var calendars = new ServiceCollection();
        calendars
            .AddTasselliCalendarProviders(Google)
            .AddTasselliCalendarConsent<NoCompletion>();
        Assert.DoesNotContain(calendars, service =>
            Names(service).Contains("Tasselli.Application.Mailing")
            || Names(service).Contains(nameof(MailboxProviders))
            || Names(service).Contains(nameof(MailboxConsentState))
            || Names(service).Contains(nameof(MailboxConsentFlow))
        );

        var mailboxes = new ServiceCollection();
        mailboxes.AddTasselliMailboxProviders(Google);
        Assert.DoesNotContain(mailboxes, service =>
            Names(service).Contains("Calendar")
        );

        static string Names(ServiceDescriptor service) =>
            service.ServiceType + " " + service.ImplementationType;
    }

    private static async Task RefusedAsync(
        string message,
        bool calendarsFirst,
        Action<IServiceCollection> other
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        if (!calendarsFirst)
        {
            other(builder.Services);
        }
        builder.Services.AddTasselliCalendarProviders(Google, Microsoft);
        if (calendarsFirst)
        {
            other(builder.Services);
        }
        using IHost host = builder.Build();
        Exception error = await Assert.ThrowsAnyAsync<Exception>(() =>
            host.StartAsync()
        );
        Assert.True(error is OptionsValidationException or AggregateException);
        Assert.Contains(message, error.ToString());
    }

    private sealed class NoCompletion : ICalendarConsentCompletion
    {
        public Task CompleteAsync(
            CalendarConsent consent,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
