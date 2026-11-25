using System.Collections.Immutable;
using Fabricators.Application.Auditing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Auditing.EntityFrameworkCore;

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
    public static IServiceCollection AddFoundationAuditTrail<TContext>(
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
            provider => new FoundationAuditSaveChangesInterceptor(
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
                    provider.GetRequiredService<FoundationAuditSaveChangesInterceptor>(),
                    AuditLoadTracker.Instance
                )
        );
        return services;
    }

    /// <summary>Adds the interceptor to options built by hand (tests, custom factories).</summary>
    public static DbContextOptionsBuilder UseFoundationAuditTrail(
        this DbContextOptionsBuilder builder,
        IServiceProvider services
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(services);
        return builder.AddInterceptors(
            services.GetRequiredService<FoundationAuditSaveChangesInterceptor>(),
            AuditLoadTracker.Instance
        );
    }

    /// <inheritdoc cref="UseFoundationAuditTrail(DbContextOptionsBuilder, IServiceProvider)"/>
    public static DbContextOptionsBuilder<TContext> UseFoundationAuditTrail<TContext>(
        this DbContextOptionsBuilder<TContext> builder,
        IServiceProvider services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(services);
        return builder.AddInterceptors(
            services.GetRequiredService<FoundationAuditSaveChangesInterceptor>(),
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
    public static IServiceCollection AddFoundationAuditSealer<TContext>(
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
    /// Registers IAuditExporter and AuditChainVerifier over every registered
    /// IAuditChainSource. Export records Audit.Exported through every
    /// IAuditInspectionRecorder before it streams.
    /// </summary>
    public static IServiceCollection AddFoundationAuditExport(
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
