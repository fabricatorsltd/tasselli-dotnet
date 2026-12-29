using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Calendars;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Authentication.OpenIdConnect;
using Tasselli.Infrastructure.Calendars;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// What a host with calendars must have before it starts.
public sealed class CalendarStartTests
{
    private const string Grants = "AddTasselliCalendarGrants needs";
    private const string Consent = "AddTasselliCalendarConsent needs";

    [Fact]
    public Task A_complete_host_starts() => RunAsync(_ => { });

    // The authority of the mailboxes says nothing about calendars.
    [Fact]
    public async Task The_grants_need_an_authority_of_the_calendars()
    {
        await RefusedAsync(Grants, services =>
        {
            services.RemoveAll<ICalendarConnectionAuthority>();
            services.AddSingleton<IMailConnectionAuthority, PlayedAuthority>();
        });
        // Only the renewal of idle consents asks it.
        await RunAsync(services =>
        {
            services.RemoveAll<ICalendarConnectionAuthority>();
            services.Configure<CalendarGrantStoreOptions>(options =>
                options.RenewIdleAfter = null
            );
        });
    }

    // Nor is that of the calendars enough for mailboxes.
    [Fact]
    public async Task The_mailboxes_need_an_authority_of_their_own()
    {
        await RefusedAsync("AddTasselliMailboxGrants needs", Mailboxes);
        await RunAsync(services =>
        {
            Mailboxes(services);
            services.AddSingleton<IMailConnectionAuthority, PlayedAuthority>();
        });

        static void Mailboxes(IServiceCollection services)
        {
            services.AddScoped<IMailboxGrantRenewal, PlayedRenewal>();
            services.AddTasselliMailboxGrants<Mapped>();
        }
    }

    [Theory]
    [InlineData(typeof(ISecretProtector))]
    [InlineData(typeof(IProviderTokenRevocation))]
    [InlineData(typeof(ICalendarGrantRenewal))]
    public Task The_grants_need_every_part(Type part) =>
        RefusedAsync(Grants, services => services.RemoveAll(part));

    [Fact]
    public async Task The_grants_need_a_context_with_their_tables()
    {
        await RefusedAsync(Grants, services =>
            services.RemoveAll<IDbContextFactory<Mapped>>()
        );
        await RefusedAsync(
            Grants,
            services =>
            {
                services.AddDbContextFactory<Unmapped>(options =>
                    options.UseSqlite("Data Source=:memory:")
                );
                services.AddTasselliCalendarGrants<Unmapped>();
            },
            grants: false
        );
    }

    [Theory]
    [InlineData(0.5)]
    [InlineData(366)]
    public Task An_idle_time_out_of_bounds_is_refused(double days) =>
        RefusedAsync("RenewIdleAfter must be 1 to 365 days", services =>
            services.Configure<CalendarGrantStoreOptions>(options =>
                options.RenewIdleAfter = TimeSpan.FromDays(days)
            )
        );

    [Theory]
    [InlineData(typeof(IStrongAuthenticationAuthority))]
    [InlineData(typeof(IOneTimeIntentStore))]
    [InlineData(typeof(ICalendarGrantStore))]
    [InlineData(typeof(ISecretProtector))]
    [InlineData(typeof(IOidcClientSecretSource))]
    public Task The_consent_needs_every_part(Type part) =>
        RefusedAsync(Consent, services => services.RemoveAll(part));

    private static async Task RefusedAsync(
        string message,
        Action<IServiceCollection> change,
        bool grants = true
    )
    {
        Exception error = await Assert.ThrowsAnyAsync<Exception>(() =>
            RunAsync(change, grants)
        );
        Assert.True(error is OptionsValidationException or AggregateException);
        Assert.Contains(message, error.ToString());
    }

    private static async Task RunAsync(
        Action<IServiceCollection> change,
        bool grants = true
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        IServiceCollection services = builder.Services;
        builder.Configuration["Oidc:ClientSecrets:google-calendar"] = "secret";
        services.AddDbContextFactory<Mapped>(options =>
            options.UseSqlite("Data Source=:memory:")
        );
        services.AddSingleton<IDataProtectionProvider>(
            new EphemeralDataProtectionProvider()
        );
        services.AddSingleton<ISecretProtector, PlayedProtector>();
        services.AddSingleton<ICalendarConnectionAuthority, NoCalendars>();
        services.AddSingleton<IStrongAuthenticationAuthority, SignedIn>();
        services.AddTasselliCalendarProviders(
            new OidcProvider(
                "google-calendar",
                OidcProviderProfile.Google,
                "google-calendar-client",
                new Uri("https://app.example.test")
            )
        );
        services.AddTasselliOidcClientSecrets(
            builder.Configuration.GetSection("Oidc")
        );
        services.AddTasselliOneTimeIntentStore<Mapped>();
        services.AddTasselliCalendarConsent<NoCompletion>();
        if (grants)
        {
            services.AddTasselliCalendarGrants<Mapped>();
        }
        change(services);
        // The checks run at start; the pass would need the tables.
        foreach (
            ServiceDescriptor worker in services
                .Where(service =>
                    service.ImplementationType == typeof(CalendarGrantWorker)
                    || service.ImplementationType == typeof(MailboxGrantWorker)
                )
                .ToArray()
        )
        {
            services.Remove(worker);
        }
        using IHost host = builder.Build();
        await host.StartAsync();
        await host.StopAsync();
    }

    private sealed class Mapped(DbContextOptions<Mapped> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
            modelBuilder
                .ApplyTasselliMailboxGrants()
                .ApplyTasselliCalendarGrants();
        }
    }

    private sealed class Unmapped(DbContextOptions<Unmapped> options)
        : DbContext(options);

    private sealed class NoCalendars : ICalendarConnectionAuthority
    {
        public Task<CalendarConnection?> ResolveAsync(
            string connectionId,
            short? databaseIndex,
            CalendarCapability capability,
            CancellationToken cancellationToken
        ) => Task.FromResult<CalendarConnection?>(null);
    }

    private sealed class NoCompletion : ICalendarConsentCompletion
    {
        public Task CompleteAsync(
            CalendarConsent consent,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
