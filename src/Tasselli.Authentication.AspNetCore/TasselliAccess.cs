using System.Collections.Immutable;
using System.Net.Sockets;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Registers and installs the conditional access policy of RFC 0002: the evaluator, the access address and the gate.</summary>
public static class TasselliAccess
{
    /// <summary>
    /// Registers the access options, the policy evaluator (as
    /// IAccessPolicyEvaluator and IAccessCoverage, scoped), the shared
    /// AccessPolicySnapshot built from the options, the scoped
    /// IAccessRequestContext, the startup filter that installs the address
    /// resolution and the gate, and the hosted service that loads the
    /// runtime blocks of the IAccessPolicyStore into that snapshot at start
    /// and every 30 seconds (the store is resolved from a scope at each read;
    /// a failed read is logged and the previous list stays). A second hosted
    /// service, which needs the store AddTasselliAccessStore registers, writes
    /// the hourly refusal rows of blocks and host country denials (and the
    /// open hour when the host stops), the standing block snapshot at start and
    /// every 24 hours, and purges runtime blocks 30 days after they expire,
    /// and raises the block, country and address detection signals. The gate exists whether or not zones, blocks
    /// or countries are configured. It also replaces the CredentialService
    /// registration of AddTasselliCredentials with one that holds the
    /// IAccessCoverage, so personal access tokens are checked at issue; call
    /// it after AddTasselliCredentials. Start fails when the address source is not
    /// declared, when BffAuthenticated has no BffPeers or its BFF options do
    /// not enable forwarding, when SocketPeer meets forwarding options, when
    /// ASPNETCORE_FORWARDEDHEADERS_ENABLED is on, when InfrastructureNetworks
    /// or BffPeers hold a network wider than IPv4 /8 or IPv6 /32, when
    /// the policy is invalid, when no IAccessPolicyStore is registered, when a
    /// country list has no ICountryResolver, when AllowTenantZones has no
    /// IAccessTenantSnapshots, when a filter marked
    /// IRequestCorrelationStartupFilter is registered after this call, when
    /// a registered CredentialService holds no coverage, when the registered
    /// IStrongAuthenticationStore writes the access audit through a context
    /// that does not map AuthenticationAuditAccessConfiguration, when a
    /// host rule at the Login point names SubjectRoles without
    /// AddTasselliIdentity and when an IRequestRefusalObserver is not
    /// registered as a singleton.
    /// </summary>
    public static IServiceCollection AddTasselliAccess(
        this IServiceCollection services,
        Action<TasselliAccessOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<TasselliAccessOptions>()
            .Configure(configure ?? (_ => { }))
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<TasselliAccessOptions>,
                TasselliAccessOptionsValidator
            >()
        );
        // The limits the subject erasure reads without the transport options.
        services
            .AddOptions<AccessLimitOptions>()
            .PostConfigure<IOptions<TasselliAccessOptions>>(
                (limits, access) =>
                    limits.ZoneTestLimit = access.Value.ZoneTestLimit
            );
        // The snapshot is the one the evaluator, the gate and the runtime
        // block refresh share. A store always exists, so the runtime block
        // source is configured from the start: a first load that never
        // succeeds turns the block lookup Unavailable after five minutes.
        services.TryAddSingleton(provider =>
        {
            AccessPolicySnapshot snapshot = AccessWiring.CreateSnapshot(
                provider
                    .GetRequiredService<IOptions<TasselliAccessOptions>>()
                    .Value,
                provider,
                runtimeSource: true
            );
            AccessWiring.ReportStanding(provider, snapshot.Blocks.Standing);
            return snapshot;
        });
        services.TryAddSingleton(provider => new AccessCountryCache(
            provider.GetService<TimeProvider>() ?? TimeProvider.System
        ));
        services.TryAddSingleton(provider =>
        {
            TasselliAccessOptions options = provider
                .GetRequiredService<IOptions<TasselliAccessOptions>>()
                .Value;
            return new AccessGateState(
                options,
                provider.GetRequiredService<AccessPolicySnapshot>(),
                provider.GetService<TimeProvider>() ?? TimeProvider.System,
                AccessWiring.OriginalForHeaders(provider)
            )
            {
                Refusals = options.EvaluateEveryRequest
                    ? AccessWiring.RefusalReporter(provider)
                    : null,
            };
        });
        // Scoped, so an IAccessTenantSnapshots of any lifetime resolves.
        services.TryAddScoped(provider =>
        {
            TasselliAccessOptions options = provider
                .GetRequiredService<IOptions<TasselliAccessOptions>>()
                .Value;
            return new AccessPolicyEvaluator(
                provider.GetRequiredService<AccessPolicySnapshot>(),
                options.AllowTenantZones
                    ? provider.GetRequiredService<IAccessTenantSnapshots>()
                    : null,
                provider.GetService<ICountryResolver>() is { } resolver
                    ? new CachedCountryResolver(
                        resolver,
                        provider.GetRequiredService<AccessCountryCache>()
                    )
                    : null,
                provider.GetService<TimeProvider>()
            );
        });
        services.TryAddScoped<IAccessPolicyEvaluator>(provider =>
            provider.GetRequiredService<AccessPolicyEvaluator>()
        );
        services.TryAddScoped<IAccessCoverage>(provider =>
            provider.GetRequiredService<AccessPolicyEvaluator>()
        );
        ReplaceCredentialService(services);
        services
            .AddOptions<CredentialCoverageCheck>()
            .Validate<IServiceProvider>(
                (_, provider) => CredentialCoverageCheck.Covered(provider),
                CredentialCoverageCheck.Failure
            )
            .ValidateOnStart();
        services
            .AddOptions<LoginAccessChecks>()
            .Validate<IServiceProvider>(
                (_, provider) => LoginAccessChecks.AuditMapped(provider),
                LoginAccessChecks.AuditFailure
            )
            .Validate<IServiceProvider>(
                (_, provider) => LoginAccessChecks.RolesKnown(provider),
                LoginAccessChecks.RolesFailure
            )
            .ValidateOnStart();
        services
            .AddOptions<RefusalObserverCheck>()
            .Validate(
                _ => RefusalObserverCheck.Singletons(services),
                RefusalObserverCheck.Failure
            )
            .ValidateOnStart();
        // The session /login judges its proof whether or not the identity
        // services are registered.
        LoginAccess.Register(services);
        RememberedFactorAccess.Register(services);
        RelaxedAssurance.Register(services);
        services.TryAddSingleton(provider =>
        {
            ILogger? logger = provider
                .GetService<ILoggerFactory>()
                ?.CreateLogger("Tasselli.Authentication.Access");
            return new RememberedFactorSource(
                provider
                    .GetRequiredService<IOptions<TasselliAccessOptions>>()
                    .Value.RememberedFactor
                    is { } remembered
                    ? new RememberedFactorSettings(
                        remembered.Lifetime,
                        remembered.ExcludedRoles.IsDefault
                            ? []
                            : remembered.ExcludedRoles,
                        remembered.MaximumPerSubject,
                        remembered.AnyNetwork
                    )
                    : null,
                logger is null
                    ? null
                    : (operation, error) =>
                        AccessHostedLog.RememberedWriteFailed(
                            logger,
                            operation,
                            error.GetType().Name
                        )
            );
        });
        services.TryAddScoped<AccessRequestContext>();
        services.TryAddScoped<IAccessRequestContext>(provider =>
            provider.GetRequiredService<AccessRequestContext>()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IStartupFilter, AccessStartupFilter>()
        );
        // The detection state of this node: the block and country signals
        // with the hourly refusal counts, and the address rules.
        services.TryAddSingleton(provider => new AccessRefusals(
            provider.GetService<TimeProvider>() ?? TimeProvider.System,
            () => provider.GetService<ISecuritySignalWriter>()
        ));
        services.TryAddSingleton(provider => new AccessAddressWatch(
            provider.GetService<TimeProvider>() ?? TimeProvider.System,
            () => provider.GetService<ISecuritySignalWriter>(),
            AccessNetworkSet.Create(
                provider
                    .GetRequiredService<AccessPolicySnapshot>()
                    .Options.BffPeers
            )
        ));
        services.TryAddSingleton(provider => new AccessEvaluatedThrottle(
            provider.GetService<TimeProvider>() ?? TimeProvider.System
        ));
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                AccessBlockRefreshService
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, AccessHostedService>()
        );
        return services;
    }

    /// <summary>
    /// Installs the address resolution of the declared AddressSource and the
    /// gate: under BffAuthenticated it first runs the BFF address middleware
    /// with the effective BffClientIpOptions (UseBffClientIp is idempotent, the
    /// first run wins). Needed only with AutoInstallGate false, as the first
    /// middleware, before UseRouting and authentication; call UseRouting
    /// explicitly after it, because WebApplication otherwise inserts routing
    /// first and every request finds the gate late. A second call, or a
    /// call with AutoInstallGate on, is harmless: the first gate wins.
    /// </summary>
    public static IApplicationBuilder UseTasselliAccessGate(
        this IApplicationBuilder app
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        IServiceProvider services = app.ApplicationServices;
        if (services.GetService<AccessGateState>() is null)
        {
            throw new InvalidOperationException(
                "Call AddTasselliAccess before UseTasselliAccessGate."
            );
        }
        TasselliAccessOptions options = services
            .GetRequiredService<IOptions<TasselliAccessOptions>>()
            .Value;
        if (options.AddressSource == ClientAddressSource.BffAuthenticated)
        {
            app.UseBffClientIp(
                AccessWiring.EffectiveBffOptions(options, services)
            );
        }
        return app.UseMiddleware<AccessGateMiddleware>();
    }

    // The container takes the longest constructor it can satisfy, so a second
    // optional constructor would lose the coverage whenever the decoy one
    // wins. The registration AddTasselliCredentials made is replaced by a
    // factory that passes everything, as PasswordCredentialService is
    // registered. A registration of the host's own stays, and the start check
    // refuses it when it holds no coverage.
    private static void ReplaceCredentialService(IServiceCollection services)
    {
        for (int index = 0; index < services.Count; index++)
        {
            ServiceDescriptor descriptor = services[index];
            if (
                descriptor.ServiceType != typeof(CredentialService)
                || descriptor.ImplementationType != typeof(CredentialService)
                || descriptor.IsKeyedService
            )
            {
                continue;
            }
            services[index] = new ServiceDescriptor(
                typeof(CredentialService),
                provider => new CredentialService(
                    provider.GetRequiredService<ICredentialAuthority>(),
                    provider.GetRequiredService<ICredentialStore>(),
                    provider.GetRequiredService<TimeProvider>(),
                    provider.GetRequiredService<IOptions<CredentialOptions>>(),
                    provider.GetService<IDecoyCatalog>(),
                    provider.GetServices<IAuthenticationAttemptObserver>(),
                    provider.GetRequiredService<IAccessCoverage>(),
                    provider.GetService<IAuthenticationFactsSource>(),
                    provider.GetRequiredService<
                        IOptions<InteractiveSessionOptions>
                    >()
                ),
                descriptor.Lifetime
            );
        }
    }
}

internal static partial class AccessWiring
{
    // Above this many standing blocks, start warns.
    internal const int StandingWarningCount = 100_000;

    // The section UseBffClientIp(configuration) reads.
    private const string NetworkSection = "Network";

    // The size of the standing block list as built at start: its entry
    // count and build time, and a warning above StandingWarningCount. A
    // host without standing blocks logs nothing.
    internal static void ReportStanding(
        IServiceProvider services,
        StandingBlockSet standing
    )
    {
        if (
            standing.Count == 0
            || services
                .GetService<ILoggerFactory>()
                ?.CreateLogger("Tasselli.Authentication.Access")
                is not { } logger
        )
        {
            return;
        }
        LogStanding(
            logger,
            standing.Count,
            (long)standing.BuildTime.TotalMilliseconds
        );
        if (standing.Count > StandingWarningCount)
        {
            LogStandingLarge(logger, standing.Count, StandingWarningCount);
        }
    }

    // What tells the host about the refusals of the check of each request;
    // null when the host registered no observer.
    internal static RequestRefusalReporter? RefusalReporter(
        IServiceProvider services
    )
    {
        IRequestRefusalObserver[] observers =
        [
            .. services.GetServices<IRequestRefusalObserver>(),
        ];
        if (observers.Length == 0)
        {
            return null;
        }
        ILogger? logger = services
            .GetService<ILoggerFactory>()
            ?.CreateLogger("Tasselli.Authentication.Access");
        return new RequestRefusalReporter(
            observers,
            logger is null
                ? null
                : (observer, error) =>
                    LogRefusalObserver(logger, observer, error.GetType().Name)
        );
    }

    // The BFF options of the gate: the explicit ones, or the Network section.
    internal static BffClientIpOptions EffectiveBffOptions(
        TasselliAccessOptions options,
        IServiceProvider services
    )
    {
        if (options.BffClientIp is { } explicitOptions)
        {
            return explicitOptions;
        }
        var bound = new BffClientIpOptions();
        services
            .GetService<IConfiguration>()
            ?.GetSection(NetworkSection)
            .Bind(bound);
        return bound;
    }

    internal static AccessValidationOptions ValidationOptions(
        TasselliAccessOptions options,
        IServiceProvider services
    )
    {
        TimeSpan stepUp = services
            .GetService<IOptions<TasselliIdentityOptions>>()
            ?.Value.StepUpMaximumAge
            ?? new AccessValidationOptions().MaximumStepUpAge;
        return new AccessValidationOptions
        {
            AllowWideZones = options.AllowWideZones,
            AllowPrivateRanges = options.AllowPrivateRanges,
            InfrastructureNetworks = Or(options.InfrastructureNetworks),
            BffPeers = Or(options.BffPeers),
            MaximumStepUpAge = stepUp,
        };
    }

    internal static AccessPolicySnapshot CreateSnapshot(
        TasselliAccessOptions options,
        IServiceProvider services,
        bool runtimeSource
    ) =>
        AccessPolicySnapshot.Create(
            Or(options.HostZones),
            Or(options.HostRules),
            Or(options.StandingBlocks),
            options.Countries,
            ValidationOptions(options, services),
            runtimeSource
                ? (
                    services.GetService<TimeProvider>() ?? TimeProvider.System
                ).GetUtcNow()
                : null,
            options.RememberedFactor is { } remembered
                ? Or(remembered.Zones)
                : default,
            options.AllowTenantRelaxation,
            options.RememberedFactor is { AnyNetwork: true },
            options.ZoneStepUp is { } zoneStepUp
                ? Or(zoneStepUp.Zones)
                : default
        );

    // The header the forwarded-headers middleware leaves the replaced
    // address in: its default and the one the host configured.
    internal static string[] OriginalForHeaders(IServiceProvider services)
    {
        string configured = services
            .GetService<IOptions<ForwardedHeadersOptions>>()
            ?.Value.OriginalForHeaderName
            ?? ForwardedHeadersDefaults.XOriginalForHeaderName;
        return string.Equals(
            configured,
            ForwardedHeadersDefaults.XOriginalForHeaderName,
            StringComparison.OrdinalIgnoreCase
        )
            ? [ForwardedHeadersDefaults.XOriginalForHeaderName]
            : [ForwardedHeadersDefaults.XOriginalForHeaderName, configured];
    }

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The request refusal observer {Observer} failed ({ErrorType}); the request was refused as without it."
    )]
    private static partial void LogRefusalObserver(
        ILogger logger,
        string observer,
        string errorType
    );

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Built {Count} standing access blocks in {BuildTimeMilliseconds} ms."
    )]
    private static partial void LogStanding(
        ILogger logger,
        int count,
        long buildTimeMilliseconds
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "{Count} standing access blocks are configured, more than {Limit}: each costs start time and memory, so check that the list is the one intended."
    )]
    private static partial void LogStandingLarge(
        ILogger logger,
        int count,
        int limit
    );

    private static ImmutableArray<T> Or<T>(ImmutableArray<T> value) =>
        value.IsDefault ? [] : value;
}

internal sealed class TasselliAccessOptionsValidator(IServiceProvider services)
    : IValidateOptions<TasselliAccessOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        TasselliAccessOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        List<string> failures = [];
        bool source = ValidSource(options, failures);
        if (source)
        {
            ValidateAddress(options, failures);
        }
        if (
            options.ZoneTestLimit is null
            || options.ZoneTestLimit.Window <= TimeSpan.Zero
            || options.ZoneTestLimit.Max <= 0
        )
        {
            failures.Add("ZoneTestLimit needs a positive window and maximum.");
        }
        if (failures.Count == 0)
        {
            try
            {
                _ = AccessWiring.CreateSnapshot(
                    options,
                    services,
                    runtimeSource: false
                );
            }
            catch (StrongAuthenticationException error)
            {
                failures.Add(
                    "The access policy is invalid ("
                        + error.Code
                        + "): check the host zones, rules, standing blocks and country lists."
                );
            }
            catch (ArgumentException error)
            {
                failures.Add("The access policy is invalid: " + error.Message);
            }
        }
        IServiceProviderIsService? known =
            services.GetService<IServiceProviderIsService>();
        if (known is null || !known.IsService(typeof(IAccessPolicyStore)))
        {
            failures.Add(
                "Register an IAccessPolicyStore, for example AddTasselliAccessStore, with AddTasselliAccess: runtime blocks and tenant routes need one."
            );
        }
        if (
            options.Countries is { } countries
            && (
                !countries.DenyCountries.IsDefaultOrEmpty
                || !countries.AllowOnlyCountries.IsDefaultOrEmpty
            )
            && (known is null || !known.IsService(typeof(ICountryResolver)))
        )
        {
            failures.Add(
                "Register an ICountryResolver: a country list needs one."
            );
        }
        if (
            options.AllowTenantZones
            && (
                known is null
                || !known.IsService(typeof(IAccessTenantSnapshots))
            )
        )
        {
            failures.Add(
                "Register an IAccessTenantSnapshots, for example with AddTasselliAccessStore: AllowTenantZones needs one."
            );
        }
        if (options.AllowTenantRelaxation && !options.AllowTenantZones)
        {
            failures.Add(
                "AllowTenantRelaxation needs AllowTenantZones: tenants opt in through the tenant routes, which AllowTenantZones turns on."
            );
        }
        if (options.RememberedFactor is { } remembered)
        {
            ValidateRememberedFactor(remembered, failures);
            if (
                known is null
                || !known.IsService(typeof(IRememberedFactorStore))
            )
            {
                failures.Add(
                    "Register an IRememberedFactorStore, for example with AddTasselliAccessStore: RememberedFactor needs one."
                );
            }
        }
        if (options.ZoneStepUp is { } zoneStepUp)
        {
            ValidateZoneStepUp(zoneStepUp, failures);
        }
        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    private void ValidateZoneStepUp(
        ZoneStepUpOptions zoneStepUp,
        List<string> failures
    )
    {
        if (!zoneStepUp.AcknowledgeWeakerStepUp)
        {
            failures.Add(
                "ZoneStepUp needs AcknowledgeWeakerStepUp = true: a step-up check inside the listed zones then accepts an older authentication, which is a weaker step-up."
            );
        }
        if (zoneStepUp.Zones.IsDefaultOrEmpty)
        {
            failures.Add("ZoneStepUp.Zones needs at least one host zone id.");
        }
        TimeSpan stepUp = services
            .GetService<IOptions<TasselliIdentityOptions>>()
            ?.Value.StepUpMaximumAge
            ?? new TasselliIdentityOptions().StepUpMaximumAge;
        if (
            zoneStepUp.MaximumAge <= stepUp
            || zoneStepUp.MaximumAge > ZoneStepUpOptions.Longest
        )
        {
            failures.Add(
                "ZoneStepUp.MaximumAge must be longer than StepUpMaximumAge and at most 1 day."
            );
        }
    }

    private void ValidateRememberedFactor(
        RememberedFactorOptions remembered,
        List<string> failures
    )
    {
        if (!remembered.AcknowledgeWeakerLogin)
        {
            failures.Add(
                "RememberedFactor needs AcknowledgeWeakerLogin = true: a remembered device skips the second factor inside the listed zones, which is a weaker login."
            );
        }
        if (remembered.Zones.IsDefaultOrEmpty && !remembered.AnyNetwork)
        {
            failures.Add(
                "RememberedFactor.Zones needs at least one host zone id, or AnyNetwork."
            );
        }
        if (remembered.AnyNetwork && !remembered.AcknowledgeAnyNetworkLogin)
        {
            failures.Add(
                "RememberedFactor.AnyNetwork needs AcknowledgeAnyNetworkLogin = true: a remembered device then skips the second factor from any address, so a stolen device secret works from anywhere."
            );
        }
        if (
            remembered.Lifetime < RememberedFactorOptions.MinimumLifetime
            || remembered.Lifetime > RememberedFactorOptions.MaximumLifetime
        )
        {
            failures.Add(
                "RememberedFactor.Lifetime must be between 1 hour and 30 days."
            );
        }
        else if (
            remembered.Lifetime
            > (
                services
                    .GetService<IOptions<TasselliIdentityOptions>>()
                    ?.Value.SessionMaximumAuthenticationAge
                ?? new TasselliIdentityOptions().SessionMaximumAuthenticationAge
            )
        )
        {
            failures.Add(
                "RememberedFactor.Lifetime cannot exceed SessionMaximumAuthenticationAge: a remembered login carries the age of its factor, so it would be stale on arrival."
            );
        }
        if (
            remembered.MaximumPerSubject < 1
            || remembered.MaximumPerSubject
                > RememberedFactorOptions.MaximumPerSubjectLimit
        )
        {
            failures.Add(
                "RememberedFactor.MaximumPerSubject must be between 1 and 20."
            );
        }
        if (!TasselliMfaOptions.ValidRoles(remembered.ExcludedRoles))
        {
            failures.Add(
                "RememberedFactor.ExcludedRoles holds at most 50 roles of 1 to 128 characters without control characters."
            );
        }
    }

    private static bool ValidSource(
        TasselliAccessOptions options,
        List<string> failures
    )
    {
        if (
            options.AddressSource
            is ClientAddressSource.SocketPeer
                or ClientAddressSource.BffAuthenticated
        )
        {
            return true;
        }
        failures.Add(
            "Declare AddressSource: SocketPeer or BffAuthenticated. Without it the address of a request could be the proxy's."
        );
        return false;
    }

    private void ValidateAddress(
        TasselliAccessOptions options,
        List<string> failures
    )
    {
        BffClientIpOptions bff = AccessWiring.EffectiveBffOptions(
            options,
            services
        );
        // The web host defaults install the forwarded-headers middleware with
        // no known proxy outside every startup filter when this is on, so a
        // client would choose the address under either source.
        if (services.GetService<IConfiguration>() is { } configuration)
        {
            try
            {
                ClientIpExtensions.EnsureHostForwardedHeadersOff(configuration);
            }
            catch (InvalidOperationException)
            {
                failures.Add(
                    "The access gate cannot run with ASPNETCORE_FORWARDEDHEADERS_ENABLED (FORWARDEDHEADERS_ENABLED) on: the host would trust any X-Forwarded-For before the gate."
                );
            }
        }
        Wide(
            options.InfrastructureNetworks,
            "InfrastructureNetworks",
            failures
        );
        Wide(options.BffPeers, "BffPeers", failures);
        if (options.AddressSource == ClientAddressSource.SocketPeer)
        {
            if (bff.TrustBffClientIpHeader)
            {
                failures.Add(
                    "AddressSource SocketPeer cannot run with BFF client IP forwarding enabled (the Network options or BffClientIp): the BFF middleware would replace the socket peer after the gate."
                );
            }
            return;
        }
        if (options.BffPeers.IsDefaultOrEmpty)
        {
            failures.Add(
                "AddressSource BffAuthenticated needs BffPeers, the socket peers of the BFF."
            );
        }
        if (!bff.TrustBffClientIpHeader)
        {
            failures.Add(
                "AddressSource BffAuthenticated needs BFF client IP forwarding enabled: set BffClientIp or Network:TrustBffClientIpHeader."
            );
            return;
        }
        try
        {
            // The trust contract the middleware checks at pipeline
            // construction: header names and the secret.
            _ = new BffClientIpMiddleware(static _ => Task.CompletedTask, bff);
        }
        catch (Exception error)
            when (error is ArgumentException or InvalidOperationException)
        {
            failures.Add(
                "The BFF client IP options are not valid: " + error.Message
            );
        }
    }

    // A network wider than IPv4 /8 or IPv6 /32 would make most of the
    // internet the host's own infrastructure or a BFF.
    private static void Wide(
        ImmutableArray<string> networks,
        string name,
        List<string> failures
    )
    {
        if (
            networks.IsDefault
            || !networks.Any(value =>
                CredentialNetworks.TryParse(
                    value,
                    out System.Net.IPNetwork network
                )
                && network.PrefixLength
                    < (
                        network.BaseAddress.AddressFamily
                        == AddressFamily.InterNetworkV6
                            ? 32
                            : 8
                    )
            )
        )
        {
            return;
        }
        failures.Add(
            name + " cannot hold a network wider than IPv4 /8 or IPv6 /32."
        );
    }
}

// The options type that carries the start check of the CredentialService
// registration. A CredentialService that holds no coverage would let a
// personal access token leave the office networks, so the start fails
// instead, before any hosted service or the server starts. It is its own
// options type: resolving the service needs the access snapshot, which reads
// TasselliAccessOptions, so a check inside that validator would recurse.
internal sealed class CredentialCoverageCheck
{
    internal const string Failure =
        "The registered CredentialService holds no access coverage: call AddTasselliAccess after AddTasselliCredentials, or build it with the constructor that takes an IAccessCoverage.";

    // Hosts without a CredentialService are not touched.
    internal static bool Covered(IServiceProvider services)
    {
        if (
            services.GetService<IServiceProviderIsService>() is not { } known
            || !known.IsService(typeof(CredentialService))
        )
        {
            return true;
        }
        using IServiceScope scope = services.CreateScope();
        return scope
            .ServiceProvider.GetRequiredService<CredentialService>()
            .HasAccessCoverage;
    }
}

// The start check of the IRequestRefusalObserver registrations. The gate state
// keeps the observers for the life of the host, so a scoped or transient one
// would hold its first DbContext for ever.
internal sealed class RefusalObserverCheck
{
    internal const string Failure =
        "Register every IRequestRefusalObserver as a singleton: it lives as long as the host. Open a scope with IServiceScopeFactory for scoped services.";

    internal static bool Singletons(IServiceCollection services) =>
        services.All(item =>
            item.ServiceType != typeof(IRequestRefusalObserver)
            || item.IsKeyedService
            || item.Lifetime == ServiceLifetime.Singleton
        );
}

// The start checks of the Login point, in an options type of their own for
// the reason CredentialCoverageCheck gives. A Deny that cannot be audited
// would answer 500 where a wrong password answers 400, and a role rule whose
// roles are never read would never match: both fail the start instead.
internal sealed class LoginAccessChecks
{
    internal const string AuditFailure =
        "The registered IStrongAuthenticationStore writes the access audit through a context that does not map it: apply AuthenticationAuditAccessConfiguration to that context.";

    internal const string RolesFailure =
        "A host rule at the Login point names SubjectRoles, but no AuthenticationPolicyEvaluator reads the roles of a subject: register AddTasselliIdentity, or remove the roles.";

    // Reads the store's model only; no connection is opened. A store that
    // does not say how it writes the detail is not touched.
    internal static bool AuditMapped(IServiceProvider services)
    {
        if (
            services.GetService<IServiceProviderIsService>() is not { } known
            || !known.IsService(typeof(IStrongAuthenticationStore))
        )
        {
            return true;
        }
        using IServiceScope scope = services.CreateScope();
        return scope.ServiceProvider.GetService<IStrongAuthenticationStore>()
                is not IAccessAuditMapping mapping
            || mapping.MapsAccessAudit();
    }

    internal static bool RolesKnown(IServiceProvider services)
    {
        ImmutableArray<AccessRule> rules;
        try
        {
            rules = services
                .GetRequiredService<IOptions<TasselliAccessOptions>>()
                .Value.HostRules;
        }
        catch (OptionsValidationException)
        {
            // Invalid options are reported by their own validator.
            return true;
        }
        return rules.IsDefault
            || !rules.Any(rule =>
                (rule.Points & AccessPoint.Login) != 0
                && !rule.SubjectRoles.IsDefaultOrEmpty
            )
            || services
                .GetService<IServiceProviderIsService>()
                ?.IsService(typeof(AuthenticationPolicyEvaluator)) == true;
    }
}

// Prepends the address resolution and the gate to the pipeline when
// AutoInstallGate is on. Startup filters wrap in registration order, the first
// registered outermost, and request correlation must be outside the gate so
// gate-time logs carry the trace id.
internal sealed class AccessStartupFilter(
    IOptions<TasselliAccessOptions> options
) : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(
        Action<IApplicationBuilder> next
    ) =>
        app =>
        {
            if (options.Value.AutoInstallGate)
            {
                EnsureAfterCorrelation(app.ApplicationServices);
                app.UseTasselliAccessGate();
            }
            next(app);
        };

    private void EnsureAfterCorrelation(IServiceProvider services)
    {
        IStartupFilter[] filters = [.. services.GetServices<IStartupFilter>()];
        int self = Array.FindIndex(filters, filter =>
            ReferenceEquals(filter, this)
        );
        if (
            self >= 0
            && filters[(self + 1)..]
                .Any(filter => filter is IRequestCorrelationStartupFilter)
        )
        {
            throw new InvalidOperationException(
                "Request correlation is registered after AddTasselliAccess, so it would run inside the access gate. Call the correlation registration before AddTasselliAccess, or set AutoInstallGate to false and place UseTasselliAccessGate after it."
            );
        }
    }
}

// Resolves the access address and records the gate on the request. It refuses
// nothing: each route consults the feature and answers in its own shape.
internal sealed class AccessGateMiddleware(
    RequestDelegate next,
    AccessGateState state
)
{
    public Task InvokeAsync(HttpContext context)
    {
        // Registered twice (AutoInstallGate and a call by the host): the
        // first run stands.
        if (context.Features.Get<AccessGateFeature>() is not null)
        {
            return next(context);
        }
        AccessGateFault fault = AccessGateFault.None;
        if (
            context.GetEndpoint() is not null
            || context.Features.Get<IAuthenticateResultFeature>() is not null
            || context.Response.HasStarted
        )
        {
            fault = AccessGateFault.Late;
            state.ReportLate(context);
        }
        var gate = new AccessGateFeature(context, state, fault);
        if (gate.Faulted && fault == AccessGateFault.None)
        {
            state.ReportForwardedPeer(context);
        }
        context.Features.Set(gate);
        context
            .RequestServices.GetRequiredService<AccessRequestContext>()
            .Bind(gate, AccessPoint.Anonymous);
        if (!gate.HasAddress && !gate.Faulted)
        {
            AccessTelemetry.UnknownAddress(gate.PeerIsBff);
        }
        // Under BffAuthenticated only requests that came through a BFF peer
        // count toward the unknown address rule.
        try
        {
            context
                .RequestServices.GetService<AccessAddressWatch>()
                ?.Request(
                    !gate.Faulted
                        && (
                            state.Source != ClientAddressSource.BffAuthenticated
                            || gate.PeerIsBff
                        ),
                    !gate.HasAddress
                );
        }
#pragma warning disable CA1031 // Detection never changes the answer of the gate.
        catch (Exception)
#pragma warning restore CA1031
        { }
        return next(context);
    }
}
