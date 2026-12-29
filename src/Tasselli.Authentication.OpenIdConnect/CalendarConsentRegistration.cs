using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.OpenIdConnect;

public static class CalendarConsentRegistration
{
    /// <summary>
    /// Adds CalendarConsentFlow, with which a signed-in person connects their
    /// own calendars, and the callback /auth/oidc/callback/{id} of each provider
    /// of AddTasselliCalendarProviders, which has to come first. TCompletion
    /// saves the connection. It needs an IStrongAuthenticationAuthority, an
    /// IOneTimeIntentStore, an ICalendarGrantStore, an ISecretProtector and an
    /// IOidcClientSecretSource. The host maps the two routes that call the
    /// flow, and UseAuthentication serves the callback. Nobody signs in here.
    /// </summary>
    public static IServiceCollection AddTasselliCalendarConsent<TCompletion>(
        this IServiceCollection services
    )
        where TCompletion : class, ICalendarConsentCompletion
    {
        ArgumentNullException.ThrowIfNull(services);
        if (
            services
                .FirstOrDefault(service =>
                    service.ServiceType == typeof(CalendarProviders)
                )
                ?.ImplementationInstance
            is not CalendarProviders calendars
        )
        {
            throw new InvalidOperationException(
                "Call AddTasselliCalendarProviders before AddTasselliCalendarConsent."
            );
        }
        if (
            services.Any(service =>
                service.ServiceType == typeof(CalendarConsentFlow)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliCalendarConsent is already registered."
            );
        }
        services.AddConsentFlow(CalendarConsentFeature.Instance, calendars);
        services.AddScoped<ICalendarConsentCompletion, TCompletion>();
        services.AddScoped(provider => new CalendarConsentFlow(provider));
        services
            .AddOptions<CalendarConsentStart>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IStrongAuthenticationAuthority))
                    && registered.IsService(typeof(IOneTimeIntentStore))
                    && registered.IsService(typeof(ICalendarGrantStore))
                    && registered.IsService(typeof(ISecretProtector))
                    && registered.IsService(typeof(IOidcClientSecretSource)),
                "AddTasselliCalendarConsent needs an IStrongAuthenticationAuthority, an IOneTimeIntentStore, an ICalendarGrantStore, an ISecretProtector and an IOidcClientSecretSource."
            )
            .ValidateOnStart();
        return services;
    }
}

/// <summary>Marks a start check; the options hold nothing.</summary>
internal sealed class CalendarConsentStart;
