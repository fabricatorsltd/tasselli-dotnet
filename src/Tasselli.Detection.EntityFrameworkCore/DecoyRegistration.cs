using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection.Crypto;
using Tasselli.Detection.Decoys;
using Tasselli.Detection.Registry;

namespace Tasselli.Detection.EntityFrameworkCore;

/// <summary>Registers decoys.</summary>
public static class DecoyRegistration
{
    /// <summary>
    /// Registers IDecoyCatalog, IDecoyProvisioner, the decoy attempt
    /// observer, the decoy sweep over TIdentityContext (the context that maps
    /// authentication_audit) and the provisioning job. Requires the decoy
    /// key, escrow recipients, an IDecoyAccountWriter, an IDecoyPersonaSource,
    /// AddTasselliSecurityAlerts and AddTasselliDecoyRegistryTable.
    /// </summary>
    /// <remarks>
    /// Call AddTasselliSecurityAlerts first: the registry lives in its
    /// context, read through its IDbContextFactory. The decoy sweep reads
    /// authentication_audit through an IDbContextFactory of
    /// TIdentityContext, which the host registers. The options are checked
    /// here and on start (key, escrow recipients, actor key,
    /// AllNodesConfirmed for Crackable and TenantDomain). On start the host
    /// also needs both product ports, AddTasselliPasswords, a strong
    /// authentication authority, non-zero padding for email link and reset
    /// requests, the registry mapping and, with Crackable and
    /// ValidateCrackableAtStartup, at least 10 of 100 crackable candidates
    /// accepted by the policy. A Warning is logged once when the detection
    /// and identity contexts use the same database.
    /// </remarks>
    public static IServiceCollection AddTasselliDecoys<TIdentityContext>(
        this IServiceCollection services,
        Action<DecoyOptions> configure
    )
        where TIdentityContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        var state = DetectionRegistrationState.For(services);
        Type detection = state.DetectionContext
            ?? throw new InvalidOperationException(
                "AddTasselliDecoys needs AddTasselliSecurityAlerts registered first."
            );
        var probe = new DecoyOptions();
        configure(probe);
        if (DecoyOptionsValidation.Check(probe) is { } problem)
        {
            throw new InvalidOperationException(problem);
        }
        if (
            state.IdentityContext is { } existing
            && existing != typeof(TIdentityContext)
        )
        {
            throw new InvalidOperationException(
                "Decoys are already registered over another identity context."
            );
        }
        if (
            services.Any(descriptor =>
                descriptor.ServiceType == typeof(DecoyCatalog)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliDecoys is already registered."
            );
        }
        state.IdentityContext = typeof(TIdentityContext);
        services
            .AddOptions<DecoyOptions>()
            .Configure(configure)
            .Validate(
                options => DecoyOptionsValidation.Check(options) is null,
                "Invalid decoy options."
            )
            .ValidateOnStart();
        services.AddOptions<CredentialOptions>();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IDecoyRegistryCipher>(provider =>
        {
            DecoyOptions options = provider
                .GetRequiredService<IOptions<DecoyOptions>>()
                .Value;
            return new DecoyRegistryCipher(options.Key, options.RetiredKeys);
        });
        Type store = typeof(EfDecoyRegistryStore<>).MakeGenericType(detection);
        services.TryAddSingleton<IDecoyRegistryStore>(provider =>
            (IDecoyRegistryStore)
                ActivatorUtilities.CreateInstance(provider, store)
        );
        services.TryAddSingleton<DecoyCatalog>();
        services.TryAddSingleton<IDecoyCatalog>(provider =>
            provider.GetRequiredService<DecoyCatalog>()
        );
        services.TryAddSingleton(TasselliUserIds.Random);
        services.TryAddSingleton<DecoyProvisioner>();
        services.TryAddSingleton<IDecoyProvisioner>(provider =>
            provider.GetRequiredService<DecoyProvisioner>()
        );
        services.AddSingleton<IAuthenticationAttemptObserver>(provider =>
        {
            DecoyCatalog catalog = provider.GetRequiredService<DecoyCatalog>();
            IOptions<StrongAuthenticationOptions> authentication =
                provider.GetRequiredService<
                    IOptions<StrongAuthenticationOptions>
                >();
            return new DecoyAttemptObserver(
                provider.GetRequiredService<ISecuritySignalWriter>(),
                id => catalog.Snapshot.Find(id),
                () => authentication.Value.Authority
            );
        });
        // Start order: the gates, the first registry load, then the job.
        Type startup = typeof(DecoyStartup<,>).MakeGenericType(
            detection,
            typeof(TIdentityContext)
        );
        services.AddSingleton<IHostedService>(provider =>
            (IHostedService)ActivatorUtilities.CreateInstance(provider, startup)
        );
        services.AddSingleton<DecoyRegistryRefresher>();
        services.AddSingleton<IHostedService>(provider =>
            provider.GetRequiredService<DecoyRegistryRefresher>()
        );
        services.AddSingleton<DecoyProvisioningJob>();
        services.AddSingleton<IHostedService>(provider =>
            provider.GetRequiredService<DecoyProvisioningJob>()
        );
        SweepRegistration.Add(services, state);
        DecoyRecovery.Add(services, detection);
        return services;
    }
}

// The start gates of decoys that need the host's registrations and both
// contexts; runs before the registry's first load.
internal sealed class DecoyStartup<TDetection, TIdentity>(
    IServiceProvider services,
    ILogger<DecoyStartup<TDetection, TIdentity>> logger
) : IHostedService
    where TDetection : DbContext
    where TIdentity : DbContext
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        IDbContextFactory<TDetection> factory = services.GetService<
            IDbContextFactory<TDetection>
        >()
            ?? throw new InvalidOperationException(
                "Decoys need an IDbContextFactory of the detection context."
            );
        await using TDetection detection = await factory.CreateDbContextAsync(
            cancellationToken
        );
        if (
            detection.Model.FindEntityType(typeof(DecoyRegistryShardRecord))
            is null
        )
        {
            throw new InvalidOperationException(
                "Decoys need AddTasselliDecoyRegistryTable in the detection context's model."
            );
        }
        await DecoyOptionsValidation.StartAsync(services, cancellationToken);
        if (await SharesDatabaseAsync(detection, cancellationToken))
        {
            logger.LogWarning(
                "The detection tables share the identity database. A separate database with its own credentials is recommended, so a dump of the identity database holds no detection rows."
            );
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    // Compares the provider-reported data source and database without
    // opening a connection. Unknown when no identity context resolves.
    private async Task<bool> SharesDatabaseAsync(
        TDetection detection,
        CancellationToken cancellationToken
    )
    {
        if (typeof(TDetection) == typeof(TIdentity))
        {
            return true;
        }
        await using AsyncServiceScope scope = services.CreateAsyncScope();
        IDbContextFactory<TIdentity>? factory =
            scope.ServiceProvider.GetService<IDbContextFactory<TIdentity>>();
        TIdentity? created = factory is null
            ? null
            : await factory.CreateDbContextAsync(cancellationToken);
        await using (created)
        {
            TIdentity? identity = created
                ?? scope.ServiceProvider.GetService<TIdentity>();
            if (
                identity is null
                || !identity.Database.IsRelational()
                || !detection.Database.IsRelational()
            )
            {
                return false;
            }
            System.Data.Common.DbConnection mine =
                detection.Database.GetDbConnection();
            System.Data.Common.DbConnection theirs =
                identity.Database.GetDbConnection();
            return string.Equals(
                    mine.DataSource,
                    theirs.DataSource,
                    StringComparison.OrdinalIgnoreCase
                )
                && string.Equals(
                    mine.Database,
                    theirs.Database,
                    StringComparison.OrdinalIgnoreCase
                );
        }
    }
}
