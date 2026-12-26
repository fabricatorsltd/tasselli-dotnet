using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.EntityFrameworkCore;

public static class AccessStoreRegistration
{
    /// <summary>
    /// IAccessPolicyStore and IAccessTenantSnapshots over TContext,
    /// singletons that use contexts from its IDbContextFactory. AddTasselliAccess
    /// registers the AccessPolicySnapshot, created with a runtime source start
    /// instant (runtimeSourceSince), and the hosted service that loads the
    /// runtime blocks into it at start and every 30 seconds; this call
    /// registers no hosted service. The host also registers the
    /// InteractiveSessionOptions authority and an IAuthenticationStateProtector;
    /// an ICountryResolver, an IAccessZoneSource and the access context and
    /// chain services are used when registered. Checked at start, without a
    /// connection: TContext maps NetworkZoneConfiguration,
    /// AccessRuleConfiguration, AuthenticationAuditConfiguration and
    /// AuthenticationAuditAccessConfiguration; with the access chain on
    /// (TContext maps it or AddTasselliAccessChain is registered) TContext
    /// maps the chain tables and every access chain context of this host maps
    /// AuthenticationAuditAccessConfiguration too. When the access context
    /// captures IP addresses, TContext also maps
    /// AuthenticationAuditAccessSourceConfiguration, which keeps the source
    /// partitions of the hourly refusal rows. With RememberedFactor configured,
    /// TContext also maps RememberedFactorConfiguration and
    /// AuthenticationAccountConfiguration for the IRememberedFactorStore this
    /// call registers as a singleton, and the context of the session store of
    /// this package maps RememberedFactorConfiguration too, to the same table
    /// name and schema in the same database (compared by the data source and
    /// database names the provider reports, when both are relational), and
    /// AuthenticationAuditAccessConfiguration, so revoking every session
    /// revokes every grant in the same transaction; the access hosted
    /// work purges its rows 30
    /// days after they expire or are revoked, and a subject erasure deletes
    /// them. Without RememberedFactor neither table is needed. An
    /// ISecuritySignalWriter is used for the zone widening signal when
    /// registered.
    /// </summary>
    public static IServiceCollection AddTasselliAccessStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<AccessStoreCheck<TContext>>()
            .Validate<IDbContextFactory<TContext>>(
                (_, factory) => AccessTablesMapped(factory),
                "Apply NetworkZoneConfiguration, AccessRuleConfiguration, AuthenticationAuditConfiguration and AuthenticationAuditAccessConfiguration to the context."
            )
            .Validate<IServiceProvider>(
                (_, provider) => RememberedFactorsMapped<TContext>(provider),
                "With RememberedFactor configured, apply RememberedFactorConfiguration and AuthenticationAccountConfiguration to the context."
            )
            .Validate<IServiceProvider>(
                (_, provider) =>
                    SessionReach<TContext>(provider)
                    != RememberedFactorSessionReach.NoTable,
                "With RememberedFactor configured, apply RememberedFactorConfiguration to the context of the session store too, so revoking every session of a subject revokes every remembered factor of it."
            )
            .Validate<IServiceProvider>(
                (_, provider) =>
                    SessionReach<TContext>(provider)
                    != RememberedFactorSessionReach.OtherTable,
                "With RememberedFactor configured, the context of the session store maps RememberedFactorConfiguration to another table name or schema than the access store context: give both the same schema, so revoking every session revokes the grants the login reads."
            )
            .Validate<IServiceProvider>(
                (_, provider) =>
                    SessionReach<TContext>(provider)
                    != RememberedFactorSessionReach.NoAuditDetail,
                "With RememberedFactor configured, apply AuthenticationAuditAccessConfiguration to the context of the session store too, which writes the revocation row of the remembered factors it revokes with every session."
            )
            .Validate<IServiceProvider>(
                (_, provider) =>
                    SessionReach<TContext>(provider)
                    != RememberedFactorSessionReach.OtherDatabase,
                "With RememberedFactor configured, the context of the session store and the access store context name different data sources or databases: point both at the same database, with the same server name, so revoking every session revokes the grants the login reads."
            )
            .Validate<IServiceProvider>(
                (_, provider) =>
                    AccessAuditMapping.ChainMapsAccessDetails<TContext>(
                        provider
                    ),
                "With the access chain on, apply ApplyTasselliAccessChainTables to the access store context and AuthenticationAuditAccessConfiguration to the access chain context."
            )
            .Validate<IServiceProvider>(
                (_, provider) => SourcesMapped<TContext>(provider),
                "With the access context capturing IP addresses, apply AuthenticationAuditAccessSourceConfiguration to the access store context."
            )
            .Validate<IServiceProvider>(
                (_, provider) => HasRuntimeSource(provider),
                "Register AddTasselliAccess, whose AccessPolicySnapshot is created with runtimeSourceSince, so a runtime block list that never loads turns the block lookup unavailable."
            )
            .ValidateOnStart();
        services.TryAddSingleton(provider => new EfAccessPolicyStore<TContext>(
            provider.GetRequiredService<IDbContextFactory<TContext>>(),
            provider.GetRequiredService<AccessPolicySnapshot>(),
            provider.GetRequiredService<IOptions<InteractiveSessionOptions>>(),
            provider.GetRequiredService<IAuthenticationStateProtector>(),
            provider.GetService<ICountryResolver>(),
            provider.GetService<IAccessZoneSource>(),
            provider.GetService<TimeProvider>() ?? TimeProvider.System,
            provider.GetService<IAccessContextAccessor>(),
            provider.GetService<IOptions<AccessContextOptions>>(),
            provider.GetServices<IAccessContextObserver>(),
            provider.GetService<IAuditPartitionResolver>(),
            provider.GetService<IOptions<AccessChainOptions>>(),
            provider.GetService<ISecuritySignalWriter>()
        ));
        services.TryAddSingleton<IAccessPolicyStore>(provider =>
            provider.GetRequiredService<EfAccessPolicyStore<TContext>>()
        );
        // The hosted work of AddTasselliAccess reads this internal port.
        services.TryAddSingleton<IAccessHostedStore>(provider =>
            provider.GetRequiredService<EfAccessPolicyStore<TContext>>()
        );
        services.TryAddSingleton(
            provider => new EfAccessTenantSnapshots<TContext>(
                provider.GetRequiredService<EfAccessPolicyStore<TContext>>(),
                provider.GetRequiredService<AccessPolicySnapshot>(),
                provider.GetService<ICountryResolver>(),
                provider.GetService<TimeProvider>() ?? TimeProvider.System,
                provider
                    .GetService<ILoggerFactory>()
                    ?.CreateLogger("Tasselli.Authentication.Access"),
                provider.GetService<ISecuritySignalWriter>()
            )
        );
        services.TryAddSingleton<IAccessTenantSnapshots>(provider =>
            provider.GetRequiredService<EfAccessTenantSnapshots<TContext>>()
        );
        // The remembered factors of RFC 0002 use the same factory and audit
        // arguments; the hosted work purges through the internal port.
        services.TryAddSingleton(
            provider => new EfRememberedFactorStore<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>(),
                provider.GetRequiredService<IAuthenticationStateProtector>(),
                provider.GetService<IAccessContextAccessor>(),
                provider.GetService<IOptions<AccessContextOptions>>(),
                provider.GetServices<IAccessContextObserver>(),
                provider.GetService<TimeProvider>() ?? TimeProvider.System,
                provider.GetService<IAuditPartitionResolver>(),
                provider.GetService<IOptions<AccessChainOptions>>()
            )
        );
        services.TryAddSingleton<IRememberedFactorStore>(provider =>
            provider.GetRequiredService<EfRememberedFactorStore<TContext>>()
        );
        services.TryAddSingleton<IRememberedFactorPurge>(provider =>
            provider.GetRequiredService<EfRememberedFactorStore<TContext>>()
        );
        services.AddRememberedFactorRecovery<TContext>();
        return services;
    }

    // Reads the model only; no connection is opened. The remembered factor
    // store claims the account row when it issues, so both tables are needed
    // only when RememberedFactor is configured, which is when the snapshot
    // lists relaxation zones (the option needs at least one).
    private static bool RememberedFactorsMapped<TContext>(
        IServiceProvider provider
    )
        where TContext : DbContext
    {
        if (
            provider.GetService<AccessPolicySnapshot>()
            is not (
                { RelaxationZones.IsDefaultOrEmpty: false }
                or { RelaxationAnyNetwork: true }
            )
        )
        {
            return true;
        }
        using TContext context = provider
            .GetRequiredService<IDbContextFactory<TContext>>()
            .CreateDbContext();
        return new[]
        {
            typeof(RememberedFactorRecord),
            typeof(AuthenticationAccountRecord),
        }.All(type => context.Model.FindEntityType(type) is not null);
    }

    // Reads the models only; no connection is opened. The session store of
    // this package revokes the grants of a subject in the transaction that
    // revokes every session of it, so with RememberedFactor its context maps
    // the same table as TContext, in the same database, and the access audit
    // detail its revocation row needs; a session store of another kind is
    // not checked.
    private static RememberedFactorSessionReach SessionReach<TContext>(
        IServiceProvider provider
    )
        where TContext : DbContext
    {
        if (
            provider.GetService<AccessPolicySnapshot>()
            is not (
                { RelaxationZones.IsDefaultOrEmpty: false }
                or { RelaxationAnyNetwork: true }
            )
        )
        {
            return RememberedFactorSessionReach.Same;
        }
        using IServiceScope scope = provider.CreateScope();
        if (
            scope.ServiceProvider.GetService<IInteractiveSessionStore>()
            is not IRememberedFactorSessionReach sessions
        )
        {
            return RememberedFactorSessionReach.Same;
        }
        using TContext access = provider
            .GetRequiredService<IDbContextFactory<TContext>>()
            .CreateDbContext();
        return sessions.Reach(access);
    }

    // Reads the model only; no connection is opened.
    private static bool AccessTablesMapped<TContext>(
        IDbContextFactory<TContext> factory
    )
        where TContext : DbContext
    {
        using TContext context = factory.CreateDbContext();
        return new[]
        {
            typeof(NetworkZoneRecord),
            typeof(AccessRuleRecord),
            typeof(AuthenticationAuditRecord),
            typeof(AuthenticationAuditAccessRecord),
        }.All(type => context.Model.FindEntityType(type) is not null);
    }

    // The hourly refusal rows keep their source partitions only when the
    // access context captures addresses; then the side table must be mapped.
    private static bool SourcesMapped<TContext>(IServiceProvider provider)
        where TContext : DbContext
    {
        if (
            provider.GetService<IAccessContextAccessor>() is null
            || provider
                .GetService<IOptions<AccessContextOptions>>()
                ?.Value.CaptureIpAddress != true
        )
        {
            return true;
        }
        using TContext context = provider
            .GetRequiredService<IDbContextFactory<TContext>>()
            .CreateDbContext();
        return context.Model.FindEntityType(
            typeof(AuthenticationAuditAccessSourceRecord)
        )
            is not null;
    }

    // The store always has a runtime block source, so the snapshot must
    // know it: without the flag a first load that never succeeds would leave
    // the block lookup open for good.
    private static bool HasRuntimeSource(IServiceProvider provider) =>
        provider.GetService<AccessPolicySnapshot>()?.HasRuntimeSource == true;
}

// The options type that carries the start checks of one store registration.
internal sealed class AccessStoreCheck<TContext>
    where TContext : DbContext;

// The session store of this package as the start check of
// AddTasselliAccessStore reads it: whether revoking every session reaches the
// remembered factor table the access store issues into.
internal interface IRememberedFactorSessionReach
{
    RememberedFactorSessionReach Reach(DbContext access);
}

internal enum RememberedFactorSessionReach
{
    Same,
    NoTable,
    OtherTable,
    NoAuditDetail,
    OtherDatabase,
}
