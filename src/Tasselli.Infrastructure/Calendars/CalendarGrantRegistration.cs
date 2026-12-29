using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Consents;

namespace Tasselli.Infrastructure.Calendars;

/// <summary>Trusted host configuration of the stored calendar consents.</summary>
public sealed class CalendarGrantStoreOptions
{
    /// <summary>Renews a consent that was not renewed for this long, so that calendars nobody reads stay connected; 1 to 365 days, default 30 days. Null renews none.</summary>
    public TimeSpan? RenewIdleAfter { get; set; } = TimeSpan.FromDays(30);

    public override string ToString() => "[calendar grant store options]";

    // The time of a renewal is stored once a day at most.
    internal bool IsValid() =>
        RenewIdleAfter is null
        || RenewIdleAfter >= TimeSpan.FromDays(1)
            && RenewIdleAfter <= TimeSpan.FromDays(365);
}

public static class CalendarGrantRegistration
{
    /// <summary>
    /// Stores the consents of connected calendars with EF Core: registers
    /// ICalendarGrantStore, ICalendarGrantWriter, ICalendarPublicationStore,
    /// a hosted pass that every five minutes revokes the consents of
    /// disconnected calendars and renews those nobody uses, and a subject
    /// erasure participant named tasselli.calendar-grants. Apply ApplyTasselliCalendarGrants to TContext
    /// and generate your migration. With an ITenantDatabaseRouter it works on
    /// every database of the router, and each connection has to name its index.
    /// Start fails without AddTasselliCalendarProviders, an ISecretProtector,
    /// an ICalendarConnectionAuthority while RenewIdleAfter is set, and, without
    /// a router, an IDbContextFactory of a TContext that maps the tables. The
    /// first pass makes a key for each database. A consent saved before that
    /// makes it on a connection of its own: on SQLite this waits for a write
    /// transaction that the host has open and then fails, so let the first
    /// pass run, or call SaveAsync before the first write.
    /// </summary>
    public static IServiceCollection AddTasselliCalendarGrants<TContext>(
        this IServiceCollection services,
        Action<CalendarGrantStoreOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<CalendarGrantStoreOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "CalendarGrantStoreOptions.RenewIdleAfter must be 1 to 365 days, or null."
            )
            .Validate<IServiceProviderIsService>(
                (options, registered) =>
                    registered.IsService(typeof(ISecretProtector))
                    && registered.IsService(typeof(IProviderTokenRevocation))
                    && registered.IsService(typeof(ICalendarGrantRenewal))
                    && (
                        options.RenewIdleAfter is null
                        || registered.IsService(
                            typeof(ICalendarConnectionAuthority)
                        )
                    ),
                "AddTasselliCalendarGrants needs AddTasselliCalendarProviders, an ISecretProtector and, while RenewIdleAfter is set, an ICalendarConnectionAuthority."
            )
            .Validate<IServiceProvider>(
                (_, provider) =>
                    CalendarGrantStorage.Instance.IsMappedBy<TContext>(
                        provider
                    ),
                "AddTasselliCalendarGrants needs an ITenantDatabaseRouter, or an IDbContextFactory of a context that applies ApplyTasselliCalendarGrants."
            )
            .ValidateOnStart();
        services.AddConsentGrants<
            TContext,
            CalendarGrantRecord,
            CalendarRevocationRecord,
            CalendarGrantWorker
        >(CalendarGrantStorage.Instance);
        services.TryAddSingleton<ICalendarGrantStore, EfCalendarGrantStore>();
        services.TryAddSingleton<ICalendarGrantWriter, EfCalendarGrantWriter>();
        services.TryAddSingleton<
            ICalendarPublicationStore,
            EfCalendarPublicationStore
        >();
        return services;
    }
}
