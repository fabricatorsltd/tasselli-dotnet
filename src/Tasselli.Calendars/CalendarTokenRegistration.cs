using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Calendars;

public static class CalendarTokenRegistration
{
    /// <summary>
    /// Gives ICalendarReader the access tokens of the stored consents. Without
    /// it every call ends with CalendarFailure.AuthenticationRequired. It needs
    /// AddTasselliCalendarProviders, an ICalendarGrantStore, an ISecretProtector
    /// and an IOidcClientSecretSource. The authority of the host sets
    /// CalendarConnection.AccountId, and raises Revision at every new consent.
    /// </summary>
    public static IServiceCollection AddTasselliCalendarTokens(
        this IServiceCollection services,
        Action<CalendarTokenOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        if (
            services.Any(service =>
                service.ServiceType == typeof(ICalendarTokenSource)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliCalendarTokens is already registered."
            );
        }
        services
            .AddOptions<CalendarTokenOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid calendar token configuration."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(ICalendarGrantRenewal))
                    && registered.IsService(typeof(ICalendarGrantStore))
                    && registered.IsService(typeof(ISecretProtector))
                    && registered.IsService(typeof(IOidcClientSecretSource)),
                "AddTasselliCalendarTokens needs AddTasselliCalendarProviders, an ICalendarGrantStore, an ISecretProtector and an IOidcClientSecretSource."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<ICalendarTokenSource, ConsentedCalendarTokens>();
        return services;
    }
}
