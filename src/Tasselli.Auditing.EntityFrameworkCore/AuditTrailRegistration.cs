using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Kernel.Common;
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
        AddPartitionOptions(services);
        services.TryAddSingleton<AuditCaptureCache>();
        services.TryAddSingleton<IAuditCaptureSwitch, EfAuditCaptureSwitch>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IAuditChainSource,
                EfRecordsChainSource<TContext>
            >(provider => new EfRecordsChainSource<TContext>(
                provider.GetService<IDbContextFactory<TContext>>()
                    ?? new MissingAuditContextFactory<TContext>()
            ))
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                AuditModelStartCheck<TContext>
            >()
        );
        services.ConfigureDbContext<TContext>(
            (provider, options) =>
                options.AddInterceptors(
                    provider.GetRequiredService<TasselliAuditSaveChangesInterceptor>(),
                    AuditLoadTracker.Instance,
                    provider.GetRequiredService<AuditCaptureCache>()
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
            AuditLoadTracker.Instance,
            services.GetRequiredService<AuditCaptureCache>()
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
            AuditLoadTracker.Instance,
            services.GetRequiredService<AuditCaptureCache>()
        );
    }

    /// <summary>
    /// Registers ChainAuditCapturePolicy as the IAuditCapturePolicy, in place
    /// of any registered earlier: the latest tasselli.audit-capture entries
    /// of a partition (written with IAuditCaptureSwitch) decide what the
    /// interceptor and IAuditTrail capture. Requires AddTasselliAuditTrail and
    /// an ITenantDatabaseRouter (AddTasselliSingleTenantDatabase in a
    /// single-database host); the host refuses to start without a router.
    /// </summary>
    public static IServiceCollection AddTasselliChainCapturePolicy(
        this IServiceCollection services,
        Action<AuditCapturePolicyOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<AuditCapturePolicyOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.IsValid(),
                "Invalid audit capture policy configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<AuditCaptureCache>();
        services.RemoveAll<IAuditCapturePolicy>();
        services.AddSingleton<IAuditCapturePolicy>(
            provider => new ChainAuditCapturePolicy(
                provider.GetRequiredService<ITenantDatabaseRouter>(),
                provider.GetRequiredService<AuditCaptureCache>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<
                    IOptions<AuditCapturePolicyOptions>
                >(),
                provider.GetRequiredService<IOptions<AuditPartitionOptions>>()
            )
        );
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Application);
        return services;
    }

    /// <summary>
    /// Registers the hosted sealer, the Records sealing target, the orphan
    /// and pending maintenance and the default PEM checkpoint signer (keys in
    /// AuditSealerOptions.Signing) unless the host registered its own
    /// IAuditCheckpointSigner. sealerContextFactory should connect as the
    /// sealer database principal; without it the application factory is used
    /// and a warning is logged at start, or start fails with
    /// AuditSealerOptions.RequireSealerContextFactory. With any router but the
    /// built-in single database one the host refuses to start: partitions then
    /// name databases, which AddTasselliAuditTenantSealer seals.
    /// </summary>
    public static IServiceCollection AddTasselliAuditSealer<TContext>(
        this IServiceCollection services,
        Action<AuditSealerOptions> configure,
        Func<
            IServiceProvider,
            IDbContextFactory<TContext>
        >? sealerContextFactory = null
    )
        where TContext : DbContext =>
        AddSealer(services, configure, sealerContextFactory, null);

    /// <summary>
    /// AddTasselliAuditSealer with a maintenanceContextFactory for the orphan
    /// count and requeue of AuditTrailMaintenance, which otherwise run on the
    /// application factory. Under row-level security it should connect as a
    /// principal that sees every chain and may insert into audit_pending.
    /// </summary>
    public static IServiceCollection AddTasselliAuditSealer<TContext>(
        this IServiceCollection services,
        Action<AuditSealerOptions> configure,
        Func<
            IServiceProvider,
            IDbContextFactory<TContext>
        >? sealerContextFactory,
        Func<
            IServiceProvider,
            IDbContextFactory<TContext>
        > maintenanceContextFactory
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(maintenanceContextFactory);
        return AddSealer(
            services,
            configure,
            sealerContextFactory,
            maintenanceContextFactory
        );
    }

    /// <summary>
    /// Registers AuditTenantSealer for a host with a database per tenant: the
    /// hosted driver over every database of the registered
    /// ITenantDatabaseRouter, the default PEM checkpoint signer unless the
    /// host registered its own, and a work hint on TContext that seals a
    /// database once its audit entries commit. Call it after
    /// AddTasselliAuditTrail. A host with one database uses
    /// AddTasselliAuditSealer; the host refuses to start with both, or until
    /// it sets PrefixedPartitionsOnly.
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
            // Closing unprefixed chains is safe only once nothing writes
            // them: the host states it, whatever router it uses.
            .Validate(
                options => options.PrefixedPartitionsOnly,
                AuditTenantSealer.RequiresPrefixedPartitions
            )
            .ValidateOnStart();
        AddPartitionOptions(services);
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
    /// Registers IAuditExporter, AuditChainVerifier and IAuditChainSources
    /// over every registered IAuditChainSource. Where partitions name
    /// databases (any router but the built-in single database one, or that
    /// one with AuditPartitionOptions.PrefixedPartitionsOnly), Records chains
    /// are read from the database their s{Index}. prefix names through the
    /// registered ITenantDatabaseRouter, opened as the application principal,
    /// so no IDbContextFactory is needed. Export records Audit.Exported
    /// through every IAuditInspectionRecorder before it streams.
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
            || options.RetentionKeys.IsDefault
            || options.MinimumRetention is null
            || options
                .PublicKeys.Concat(options.RetentionKeys)
                .Any(key =>
                    key is null
                    || !PemAuditCheckpointSigner.IsKeyId(key.KeyId)
                    || key.Algorithm != PemAuditCheckpointSigner.Es256
                )
            || options.MinimumRetention.Any(item =>
                item.Key is null
                || item.Key.Length > 0
                    && !AuditRetirements.IsRetentionClass(item.Key)
                || item.Value <= TimeSpan.Zero
            )
        )
        {
            throw new ArgumentException(
                "Invalid audit verification keys.",
                nameof(configure)
            );
        }
        AddPartitionOptions(services);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(provider =>
        {
            // A host that also retires publishes its own retention keys and
            // minimum retention; the configured ones are added.
            AuditRetentionSigner? retention =
                provider.GetService<AuditRetentionSigner>();
            return new AuditVerificationKeys(
                options.PublicKeys,
                provider.GetService<IAuditCheckpointSigner>()
            )
            {
                RetentionKeys =
                [
                    .. options
                        .RetentionKeys.Concat(retention?.PublicKeys ?? [])
                        .DistinctBy(key => key.KeyId, StringComparer.Ordinal),
                ],
                MinimumRetention = (retention?.MinimumRetention ?? []).SetItems(
                    options.MinimumRetention
                ),
            };
        });
        services.TryAddSingleton<IAuditChainSources>(
            provider => new TenantAuditChainSources(provider)
        );
        services.TryAddSingleton<IAuditExporter>(provider => new AuditExporter(
            [],
            provider.GetServices<IAuditInspectionRecorder>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetService<IAuditCheckpointSigner>(),
            provider.GetService<AuditVerificationKeys>(),
            provider.GetService<ISecretProtector>(),
            provider.GetService<IZonedClock>(),
            provider.GetRequiredService<IAuditChainSources>()
        ));
        services.TryAddSingleton<AuditChainVerifier>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                AuditRetirementMappingCheck
            >()
        );
        return services;
    }

    // The one opt-in export and the tenant sealer both read; the sealer's
    // own PrefixedPartitionsOnly sets it too. Registered once.
    internal static void AddPartitionOptions(IServiceCollection services)
    {
        if (
            services.Any(descriptor =>
                descriptor.ServiceType == typeof(AuditPartitionOptionsMarker)
            )
        )
        {
            return;
        }
        services.AddSingleton<AuditPartitionOptionsMarker>();
        services
            .AddOptions<AuditPartitionOptions>()
            .Configure<IOptions<AuditTenantSealerOptions>>(
                (options, sealer) =>
                    options.PrefixedPartitionsOnly |= sealer
                        .Value
                        .PrefixedPartitionsOnly
            )
            .Validate<IServiceProviderIsService>(
                (options, registered) =>
                    !options.PrefixedPartitionsOnly
                    || registered.IsService(typeof(ITenantDatabaseRouter)),
                "AuditPartitionOptions.PrefixedPartitionsOnly needs an ITenantDatabaseRouter."
            )
            .ValidateOnStart();
    }

    private static IServiceCollection AddSealer<TContext>(
        IServiceCollection services,
        Action<AuditSealerOptions> configure,
        Func<
            IServiceProvider,
            IDbContextFactory<TContext>
        >? sealerContextFactory,
        Func<
            IServiceProvider,
            IDbContextFactory<TContext>
        >? maintenanceContextFactory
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
            // One database's sealer under a router of several would seal
            // chains its prefixes place in other databases.
            .Validate<IServiceProvider>(
                (_, provider) =>
                    provider.GetService<ITenantDatabaseRouter>()
                        is null
                            or ISingleTenantDatabaseRouter,
                "AddTasselliAuditSealer seals one database; with a router of several use AddTasselliAuditTenantSealer."
            )
            .Validate<IServiceProvider>(
                (options, provider) =>
                    !options.RequireSealerContextFactory
                    || !provider
                        .GetRequiredService<
                            AuditSealerContextFactory<TContext>
                        >()
                        .Shared,
                "AuditSealerOptions.RequireSealerContextFactory needs a sealerContextFactory."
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
        if (maintenanceContextFactory is null)
        {
            services.TryAddSingleton<AuditTrailMaintenance<TContext>>();
        }
        else
        {
            services.TryAddSingleton(
                provider => new AuditTrailMaintenance<TContext>(
                    provider.GetRequiredService<
                        AuditSealerContextFactory<TContext>
                    >(),
                    maintenanceContextFactory(provider),
                    provider.GetRequiredService<IOptions<AuditSealerOptions>>(),
                    provider.GetRequiredService<TimeProvider>(),
                    provider.GetRequiredService<
                        ILogger<AuditTrailMaintenance<TContext>>
                    >()
                )
            );
        }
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

    private sealed class AuditPartitionOptionsMarker;
}

/// <summary>How audit partitions map to databases.</summary>
public sealed class AuditPartitionOptions
{
    /// <summary>
    /// The host states that every partition carries the s{Index}. prefix of
    /// its tenant database and no node writes unprefixed partitions any
    /// more; an ITenantDatabaseRouter must be registered or the host refuses
    /// to start. Any router but the built-in single database one already
    /// implies it for the writer, the capture policy and export; setting it
    /// also makes a host on that one prefixed-only, and the tenant sealer
    /// requires it (AuditTenantSealerOptions.PrefixedPartitionsOnly sets it
    /// as well). Export and verify then read a Records chain from the
    /// database its prefix names and reach an unprefixed legacy chain only by
    /// naming the database.
    /// </summary>
    public bool PrefixedPartitionsOnly { get; set; }
}

public sealed class AuditExportOptions
{
    /// <summary>
    /// Public keys published in manifests and trusted by verification, for
    /// nodes that export without sealing; the signer's keys are added when
    /// one is registered.
    /// </summary>
    public ImmutableArray<AuditPublicKey> PublicKeys { get; set; } = [];

    /// <summary>
    /// Retention public keys trusted to verify retirements, for nodes that
    /// verify retired chains without running retention; a retention host
    /// adds its own.
    /// </summary>
    public ImmutableArray<AuditPublicKey> RetentionKeys { get; set; } = [];

    /// <summary>
    /// Minimum retention per retention class ("" for partitions without
    /// one) that verification enforces on retirements; it overrides the
    /// value a retention host registers.
    /// </summary>
    public ImmutableDictionary<
        string,
        TimeSpan
    > MinimumRetention { get; set; } = [];
}

public static class AuditRetentionRegistration
{
    /// <summary>
    /// Registers AuditRetention, retiring Records chains through signed
    /// checkpoints with the Retention role of the tenant database router,
    /// and the optional hosted pass (PassInterval). The host refuses to
    /// start without a retention database principal, without a valid
    /// retention key, without the access chain source and recorder
    /// (AddTasselliAccessChainRecorder), or with a checkpoint signer or any
    /// sealer in the same container: the retention host never holds the
    /// checkpoint key. A retention key that shares a key id or public key
    /// with a known checkpoint key is refused.
    /// </summary>
    public static IServiceCollection AddTasselliAuditRetention(
        this IServiceCollection services,
        Action<AuditRetentionOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<AuditRetentionOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid audit retention configuration."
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
                "No audit retention signing key is valid now."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Retention);
        services.TryAddSingleton(provider => new AuditRetentionSigner(
            provider.GetRequiredService<IOptions<AuditRetentionOptions>>().Value
        ));
        services.TryAddSingleton<AuditRetention>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                AuditRetentionStartCheck
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                AuditRetirementMappingCheck
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, AuditRetentionService>()
        );
        return services;
    }
}
