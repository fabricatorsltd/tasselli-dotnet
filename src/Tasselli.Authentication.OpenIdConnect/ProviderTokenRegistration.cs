using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

internal static partial class ProviderTokenRegistration
{
    // Both registrations call this: scoped, so one per request. A host that
    // keeps no provider tokens never resolves it.
    internal static void AddSubject(IServiceCollection services) =>
        services.TryAddScoped<ProviderTokenSubject>();

    // Only when some provider or driver keeps tokens, so a host without
    // retention sees no new start check.
    internal static void RequireSink(IServiceCollection services) =>
        services
            .AddOptions<ProviderTokenSinkCheck>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IProviderTokenSink)),
                "A provider with TokenRetention needs an IProviderTokenSink."
            )
            .ValidateOnStart();

    // Both registrations call this. Scoped, so that a scoped secret source
    // resolves from the caller's scope; the first registration wins, and the
    // one implementation serves fixed and runtime providers alike.
    internal static void AddRevocation(IServiceCollection services)
    {
        services.TryAddSingleton<FixedRevocationTransport>();
        services.TryAddSingleton<ProviderTokenRevocationSignals>();
        services.TryAddScoped<IProviderTokenRevocation>(
            provider => new ProviderTokenRevocation(provider)
        );
    }

    // A driver with retention needs a way to revoke: exact revocation
    // endpoints or a keyed adapter, unless it opts out, which logs a warning
    // at start. A driver that lists only origins needs the adapter, since the
    // built-in strategy always pins exact endpoints. Added only when some
    // driver would be affected, so other hosts see no new start check.
    internal static void RequireDriverRevocation(
        IServiceCollection services,
        ExternalProviderDriver[] drivers
    )
    {
        if (
            !drivers.Any(driver =>
                driver.TokenRetention != ProviderTokenRetention.None
                || !driver.RevocationOrigins.IsEmpty
            )
        )
        {
            return;
        }
        services.AddSingleton<IValidateOptions<ProviderTokenRevocationCheck>>(
            provider => new RevocationCheck(drivers, provider)
        );
        services.AddOptions<ProviderTokenRevocationCheck>().ValidateOnStart();
        if (
            drivers.Any(driver =>
                driver.TokenRetention != ProviderTokenRetention.None
                && driver.AllowUnrevocableRetention
            )
        )
        {
            services.AddSingleton<IHostedService>(
                provider => new UnrevocableRetentionWarning(
                    drivers,
                    provider,
                    provider.GetRequiredService<ILoggerFactory>()
                )
            );
        }
    }

    // A fixed provider and a driver with the same id share the keyed
    // IProviderTokenRevocationAdapter, so one's adapter would receive the
    // other's tokens and client secret. Both registrations call this; the
    // start check is added only when an id is both.
    internal static void RequireDistinctIds(IServiceCollection services)
    {
        OidcProvider[] providers =
        [
            .. Instances<FixedRevocationProviders>(services)
                .SelectMany(catalog => catalog.Providers),
        ];
        ExternalProviderDriver[] drivers =
        [
            .. Instances<ExternalRevocationDrivers>(services)
                .SelectMany(catalog => catalog.Drivers),
        ];
        string[] shared =
        [
            .. providers
                .Select(provider => provider.Id)
                .Intersect(
                    drivers.Select(driver => driver.Id),
                    StringComparer.Ordinal
                ),
        ];
        if (shared.Length == 0)
        {
            return;
        }
        services.AddSingleton<IValidateOptions<ProviderTokenIdCheck>>(
            provider => new IdCheck(shared, providers, drivers, provider)
        );
        services.AddOptions<ProviderTokenIdCheck>().ValidateOnStart();
    }

    private static IEnumerable<T> Instances<T>(IServiceCollection services) =>
        services
            .Where(descriptor =>
                !descriptor.IsKeyedService
                && descriptor.ServiceType == typeof(T)
            )
            .Select(descriptor => descriptor.ImplementationInstance)
            .OfType<T>();

    private static bool HasAdapter(
        ExternalProviderDriver driver,
        IServiceProvider provider
    ) =>
        provider.GetService<IServiceProviderIsKeyedService>() is { } keyed
        && keyed.IsKeyedService(
            typeof(IProviderTokenRevocationAdapter),
            driver.Id
        );

    private static bool CanRevoke(
        ExternalProviderDriver driver,
        IServiceProvider provider
    ) =>
        !driver.RevocationEndpoints.IsDefaultOrEmpty
        || HasAdapter(driver, provider);

    private sealed class RevocationCheck(
        ExternalProviderDriver[] drivers,
        IServiceProvider provider
    ) : IValidateOptions<ProviderTokenRevocationCheck>
    {
        public ValidateOptionsResult Validate(
            string? name,
            ProviderTokenRevocationCheck options
        )
        {
            foreach (ExternalProviderDriver driver in drivers)
            {
                bool adapter = HasAdapter(driver, provider);
                if (
                    driver.RevocationEndpoints.IsEmpty
                    && !driver.RevocationOrigins.IsEmpty
                    && !adapter
                )
                {
                    return ValidateOptionsResult.Fail(
                        "An external login driver that lists only RevocationOrigins needs a keyed IProviderTokenRevocationAdapter."
                    );
                }
                if (
                    driver.TokenRetention != ProviderTokenRetention.None
                    && !CanRevoke(driver, provider)
                    && !driver.AllowUnrevocableRetention
                )
                {
                    return ValidateOptionsResult.Fail(
                        "An external login driver with TokenRetention needs RevocationEndpoints or a keyed IProviderTokenRevocationAdapter, or AllowUnrevocableRetention."
                    );
                }
            }
            return ValidateOptionsResult.Success;
        }
    }

    private sealed class IdCheck(
        string[] shared,
        OidcProvider[] providers,
        ExternalProviderDriver[] drivers,
        IServiceProvider provider
    ) : IValidateOptions<ProviderTokenIdCheck>
    {
        public ValidateOptionsResult Validate(
            string? name,
            ProviderTokenIdCheck options
        )
        {
            IServiceProviderIsKeyedService? keyed =
                provider.GetService<IServiceProviderIsKeyedService>();
            foreach (string id in shared)
            {
                if (
                    providers.Any(candidate =>
                        candidate.Id == id
                        && candidate.TokenRetention
                            != ProviderTokenRetention.None
                    )
                    || drivers.Any(candidate =>
                        candidate.Id == id
                        && candidate.TokenRetention
                            != ProviderTokenRetention.None
                    )
                    || keyed is not null
                        && keyed.IsKeyedService(
                            typeof(IProviderTokenRevocationAdapter),
                            id
                        )
                )
                {
                    return ValidateOptionsResult.Fail(
                        "A fixed OIDC provider and an external login driver with the same id cannot keep provider tokens or have a keyed IProviderTokenRevocationAdapter."
                    );
                }
            }
            return ValidateOptionsResult.Success;
        }
    }

    // Once at start for each driver that keeps tokens it cannot revoke.
    private sealed partial class UnrevocableRetentionWarning(
        ExternalProviderDriver[] drivers,
        IServiceProvider provider,
        ILoggerFactory loggers
    ) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken)
        {
            ILogger logger = loggers.CreateLogger<ProviderTokenRevocation>();
            foreach (
                ExternalProviderDriver driver in drivers.Where(candidate =>
                    candidate.TokenRetention != ProviderTokenRetention.None
                    && candidate.AllowUnrevocableRetention
                    && !CanRevoke(candidate, provider)
                )
            )
            {
                LogUnrevocable(logger, driver.Id);
            }
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) =>
            Task.CompletedTask;

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "The external login driver {DriverId} keeps provider tokens and has no way to revoke them: no RevocationEndpoints and no keyed IProviderTokenRevocationAdapter."
        )]
        private static partial void LogUnrevocable(
            ILogger logger,
            string driverId
        );
    }
}

internal sealed class ProviderTokenSinkCheck;

internal sealed class ProviderTokenRevocationCheck;

internal sealed class ProviderTokenIdCheck;

// The drivers AddTasselliExternalProviders registered, for the id check.
internal sealed record ExternalRevocationDrivers(
    ImmutableArray<ExternalProviderDriver> Drivers
);
