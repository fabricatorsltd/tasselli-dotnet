using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Authentication.OpenIdConnect;

// The providers AddTasselliCalendarProviders registered.
internal sealed record CalendarProviders(ImmutableArray<OidcProvider> Providers)
    : ConsentProviders(Providers);

public static class CalendarProviderRegistration
{
    /// <summary>
    /// Adds the providers where people connect their own calendars, Google or
    /// Microsoft 365. Call it once, in every process that reads calendars or
    /// lets people connect. Each provider needs a client that no sign-in and no
    /// mailbox provider uses, at Google also a project that no mailbox provider
    /// uses, and keeps the default scopes. For Microsoft name one directory or
    /// "organizations"; personal accounts are not supported. IOidcClientSecretSource
    /// supplies the client secrets, and IProviderTokenRevocation knows these
    /// providers too. It adds no way to sign in.
    /// </summary>
    public static IServiceCollection AddTasselliCalendarProviders(
        this IServiceCollection services,
        params OidcProvider[] providers
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(providers);
        if (
            services.Any(service =>
                service.ServiceType == typeof(CalendarProviders)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliCalendarProviders is already registered."
            );
        }
        ConsentProviderRegistration.Validate(
            CalendarGrantSeal.Names,
            providers
        );
        var calendars = new CalendarProviders([.. providers]);
        services.AddConsentProviders(
            CalendarGrantSeal.Names,
            calendars,
            "A calendar provider has the id or the client id of a sign-in provider. Register a client of its own for calendars."
        );
        // Read at start, so the order of the registrations does not matter.
        services
            .AddOptions<ConsentProviderStart<CalendarProviders>>()
            .Validate<IServiceProvider>(
                (_, provider) =>
                    !AnyMailbox(calendars, provider, HasSameClient),
                "A calendar provider has the client id of a mailbox provider. Register a client of its own for calendars."
            )
            .Validate<IServiceProvider>(
                (_, provider) =>
                    !AnyMailbox(calendars, provider, HasSameProject),
                "A calendar provider and a mailbox provider have clients of one Google Cloud project, the number before the first '-' of the client id. Disconnecting one of them revokes at Google, which ends every consent of the account in that project, so the other would stop too. Register the calendars in a project of their own."
            );
        services.AddScoped<ICalendarGrantRenewal>(
            provider => new CalendarGrantRenewal(
                calendars,
                provider.GetRequiredService<MailboxTokenEndpoint>(),
                provider.GetRequiredService<ICalendarGrantStore>(),
                provider.GetRequiredService<ISecretProtector>(),
                provider
            )
        );
        services.AddScoped(provider => new CalendarGrants(
            provider.GetRequiredService<ICalendarGrantRenewal>(),
            provider.GetRequiredService<ICalendarGrantStore>(),
            provider.GetRequiredService<ISecretProtector>(),
            provider.GetRequiredService<IProviderTokenRevocation>()
        ));
        return services;
    }

    private static bool AnyMailbox(
        CalendarProviders calendars,
        IServiceProvider services,
        Func<OidcProvider, OidcProvider, bool> collides
    ) =>
        services.GetService<MailboxProviders>() is { } mailboxes
        && calendars.Providers.Any(calendar =>
            mailboxes.Providers.Any(mailbox =>
                mailbox.Profile == calendar.Profile
                && collides(calendar, mailbox)
            )
        );

    private static bool HasSameClient(
        OidcProvider calendar,
        OidcProvider mailbox
    ) =>
        ConsentProviders.IsSameClient(
            calendar.Profile,
            calendar.ClientId,
            mailbox.ClientId
        );

    private static bool HasSameProject(
        OidcProvider calendar,
        OidcProvider mailbox
    ) =>
        calendar.Profile == OidcProviderProfile.Google
        && Project(calendar.ClientId) is { } project
        && project == Project(mailbox.ClientId);

    // Null for a client id that does not say its project.
    private static string? Project(string clientId)
    {
        int end = clientId.IndexOf('-', StringComparison.Ordinal);
        if (end < 0)
        {
            // The first clients of a project had its number alone.
            end = clientId.IndexOf(
                ".apps.googleusercontent.com",
                StringComparison.OrdinalIgnoreCase
            );
        }
        return end > 0 && clientId[..end].All(char.IsAsciiDigit)
            ? clientId[..end]
            : null;
    }
}

// What a consent asks for. Google limits what publishes to the calendars that
// the client created. Microsoft has no such permission: Calendars.ReadWrite
// opens every calendar, and only Tasselli keeps to its own.
internal static class CalendarScopes
{
    private const string Google = "https://www.googleapis.com/auth/calendar.";

    internal static ImmutableArray<string> For(
        OidcProviderProfile profile,
        CalendarCapability capabilities
    )
    {
        if (!CalendarCapabilities.AreSupported(capabilities))
        {
            throw new ArgumentException(
                "A consent covers CalendarCapability.Read and ListCalendars together, Publish, or all three.",
                nameof(capabilities)
            );
        }
        bool publishes = capabilities.HasFlag(CalendarCapability.Publish);
        return profile switch
        {
            OidcProviderProfile.Microsoft =>
            [
                "openid",
                "profile",
                "offline_access",
                "User.Read",
                publishes ? "Calendars.ReadWrite" : "Calendars.Read",
            ],
            OidcProviderProfile.Google =>
            [
                "openid",
                "email",
                .. capabilities.HasFlag(CalendarCapabilities.Reading)
                    ?
                    [
                        Google + "events.readonly",
                        Google + "calendarlist.readonly",
                    ]
                    : (string[])[],
                .. publishes ? [Google + "app.created"] : (string[])[],
            ],
            _ => throw new ArgumentException(
                "Not a provider of calendars.",
                nameof(profile)
            ),
        };
    }
}
