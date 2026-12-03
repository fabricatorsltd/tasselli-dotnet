using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Tenancy;

namespace Tasselli.Auditing.EntityFrameworkCore;

public static class AuditTrailRegistration
{
    /// <summary>
    /// Registers the SaveChanges interceptor on TContext (AddDbContext,
    /// factories and pools), IAuditScope, IAuditTrail, the default partition
    /// resolver and an actor source that only honours IAuditScope.RunAs. The
    /// host maps the audit tables in TContext, registers its own
    /// IAuditActorSource for interactive users, and an ISecretProtector when
    /// fields are protected. Actor sources and resolvers are singletons.
    /// </summary>
    public static IServiceCollection AddTasselliAuditTrail<TContext>(
        this IServiceCollection services,
        Action<AuditTrailOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<AuditTrailOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.IsValid(),
                "Invalid audit trail configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IAuditScope, AuditScope>();
        services.TryAddSingleton<
            IAuditPartitionResolver,
            DefaultAuditPartitionResolver
        >();
        services.TryAddSingleton<IAuditActorSource, ScopedAuditActorSource>();
        services.TryAddSingleton<AuditEntryWriter>();
        services.TryAddSingleton(
            provider => new TasselliAuditSaveChangesInterceptor(
                provider.GetRequiredService<AuditEntryWriter>()
            )
        );
        services.TryAddSingleton<IAuditTrail, EfAuditTrail>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IAuditChainSource,
                EfRecordsChainSource<TContext>
            >()
        );
        services.ConfigureDbContext<TContext>(
            (provider, options) =>
                options.AddInterceptors(
                    provider.GetRequiredService<TasselliAuditSaveChangesInterceptor>(),
                    AuditLoadTracker.Instance
                )
        );
        return services;
    }

    /// <summary>Adds the interceptor to options built by hand (tests, custom factories).</summary>
    public static DbContextOptionsBuilder UseTasselliAuditTrail(
        this DbContextOptionsBuilder builder,
        IServiceProvider services
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(services);
        return builder.AddInterceptors(
            services.GetRequiredService<TasselliAuditSaveChangesInterceptor>(),
            AuditLoadTracker.Instance
        );
    }

    /// <inheritdoc cref="UseTasselliAuditTrail(DbContextOptionsBuilder, IServiceProvider)"/>
    public static DbContextOptionsBuilder<TContext> UseTasselliAuditTrail<TContext>(
        this DbContextOptionsBuilder<TContext> builder,
        IServiceProvider services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(services);
        return builder.AddInterceptors(
            services.GetRequiredService<TasselliAuditSaveChangesInterceptor>(),
            AuditLoadTracker.Instance
        );
    }

    /// <summary>
    /// Registers the hosted sealer, the Records sealing target, the orphan
    /// and pending maintenance and the default PEM checkpoint signer (keys in
    /// AuditSealerOptions.Signing) unless the host registered its own
    /// IAuditCheckpointSigner. sealerContextFactory should connect as the
    /// sealer database principal; without it the application factory is used
    /// and a warning is logged at start.
    /// </summary>
    public static IServiceCollection AddTasselliAuditSealer<TContext>(
        this IServiceCollection services,
        Action<AuditSealerOptions> configure,
        Func<
            IServiceProvider,
            IDbContextFactory<TContext>
        >? sealerContextFactory = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<AuditSealerOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid audit sealer configuration."
            )
            .Validate<TimeProvider>(
                (options, clock) =>
                    options.Signing.Keys.IsDefaultOrEmpty
                    || options.Signing.Keys.Any(key =>
                        PemAuditCheckpointSigner.IsValidAt(
                            key,
                            clock.GetUtcNow()
                        )
                    ),
                "No audit checkpoint signing key is valid now."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(provider =>
        {
            IDbContextFactory<TContext>? own = sealerContextFactory?.Invoke(
                provider
            );
            if (own is null)
            {
                provider
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger<AuditSealer>()
                    .LogWarning(
                        "The audit sealer shares the application context factory; seal tables are not protected from the application principal."
                    );
            }
            return new AuditSealerContextFactory<TContext>(
                own
                    ?? provider.GetRequiredService<
                        IDbContextFactory<TContext>
                    >(),
                own is null
            );
        });
        services.TryAddSingleton<IAuditCheckpointSigner>(
            provider => new PemAuditCheckpointSigner(
                provider
                    .GetRequiredService<IOptions<AuditSealerOptions>>()
                    .Value.Signing
            )
        );
        services.AddSingleton(provider => new AuditSealingTarget(
            new EfRecordsChainSource<TContext>(
                provider
                    .GetRequiredService<AuditSealerContextFactory<TContext>>()
                    .Factory
            )
        ));
        services.TryAddSingleton<AuditTrailMaintenance<TContext>>();
        services.AddSingleton<IAuditMaintenance>(provider =>
            provider.GetRequiredService<AuditTrailMaintenance<TContext>>()
        );
        services.TryAddSingleton<AuditSealer>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, AuditSealer>(provider =>
                provider.GetRequiredService<AuditSealer>()
            )
        );
        return services;
    }

    /// <summary>
    /// Registers AuditTenantSealer for a host with a database per tenant: the
    /// hosted driver over every database of the registered
    /// ITenantDatabaseRouter, the default PEM checkpoint signer unless the
    /// host registered its own, and a work hint on TContext that seals a
    /// database once its audit entries commit. Call it after
    /// AddTasselliAuditTrail. A host with one database uses
    /// AddTasselliAuditSealer; the host refuses to start with both, or with
    /// the built-in single database router.
    /// </summary>
    public static IServiceCollection AddTasselliAuditTenantSealer<TContext>(
        this IServiceCollection services,
        Action<AuditTenantSealerOptions> configure
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<AuditTenantSealerOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid audit tenant sealer configuration."
            )
            .Validate<TimeProvider>(
                (options, clock) =>
                    options.Signing.Keys.IsDefaultOrEmpty
                    || options.Signing.Keys.Any(key =>
                        PemAuditCheckpointSigner.IsValidAt(
                            key,
                            clock.GetUtcNow()
                        )
                    ),
                "No audit checkpoint signing key is valid now."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) => !registered.IsService(typeof(AuditSealer)),
                "AddTasselliAuditTenantSealer and AddTasselliAuditSealer cannot be combined."
            )
            // Every partition of the built-in router is index 0, where an
            // unprefixed chain is live, not legacy: the tenant sealer would
            // close it.
            .Validate<ITenantDatabaseRouter>(
                (_, router) =>
                    router.GetType().Assembly
                    != typeof(ITenantDatabaseRouter).Assembly,
                "AddTasselliAuditTenantSealer needs the host's own ITenantDatabaseRouter; with one database use AddTasselliAuditSealer."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Application);
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Sealer);
        services.TryAddSingleton<IAuditCheckpointSigner>(
            provider => new PemAuditCheckpointSigner(
                provider
                    .GetRequiredService<IOptions<AuditTenantSealerOptions>>()
                    .Value.Signing
            )
        );
        services.TryAddSingleton<AuditTenantSealer>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, AuditTenantSealer>(
                provider => provider.GetRequiredService<AuditTenantSealer>()
            )
        );
        services.TryAddSingleton(
            provider => new TenantDatabaseWorkHintInterceptor<AuditPendingRecord>(
                provider.GetRequiredService<ITenantDatabaseRouter>(),
                provider.GetRequiredService<AuditTenantSealer>().Passes
            )
        );
        services.TryAddSingleton<AuditWorkHintForwarder>();
        services.ConfigureDbContext<TContext>(
            (provider, options) =>
                options.AddInterceptors(
                    provider.GetRequiredService<AuditWorkHintForwarder>()
                )
        );
        return services;
    }

    /// <summary>
    /// Registers IAuditExporter and AuditChainVerifier over every registered
    /// IAuditChainSource. Export records Audit.Exported through every
    /// IAuditInspectionRecorder before it streams.
    /// </summary>
    public static IServiceCollection AddTasselliAuditExport(
        this IServiceCollection services,
        Action<AuditExportOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        var options = new AuditExportOptions();
        configure?.Invoke(options);
        if (
            options.PublicKeys.IsDefault
            || options.PublicKeys.Any(key =>
                key is null
                || !PemAuditCheckpointSigner.IsKeyId(key.KeyId)
                || key.Algorithm != PemAuditCheckpointSigner.Es256
            )
        )
        {
            throw new ArgumentException(
                "Invalid audit verification keys.",
                nameof(configure)
            );
        }
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(provider => new AuditVerificationKeys(
            options.PublicKeys,
            provider.GetService<IAuditCheckpointSigner>()
        ));
        services.TryAddSingleton<IAuditExporter, AuditExporter>();
        services.TryAddSingleton<AuditChainVerifier>();
        return services;
    }
}

public sealed class AuditExportOptions
{
    /// <summary>
    /// Public keys published in manifests and trusted by verification, for
    /// nodes that export without sealing; the signer's keys are added when
    /// one is registered.
    /// </summary>
    public ImmutableArray<AuditPublicKey> PublicKeys { get; set; } = [];
}
