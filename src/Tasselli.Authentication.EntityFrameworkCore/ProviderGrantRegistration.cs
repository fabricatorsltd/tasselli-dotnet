using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>Registers the provider grant store of RFC 0009.</summary>
public static class ProviderGrantRegistration
{
    private static readonly TimeSpan RegistrationMargin = TimeSpan.FromMinutes(
        5
    );

    /// <summary>
    /// Keeps the revocation material of each external account
    /// and OAuth client in provider_grants over TContext, encrypted with the
    /// host's ISecretProtector, bound to the local subject. Registers
    /// IProviderGrantStore, an IProviderTokenSink that stores the refresh
    /// token (or an access token that does not expire) of each completed
    /// Login and Link, and a subject erasure participant named
    /// tasselli.provider-grants that revokes and deletes the subject's
    /// grants. The unlink route queues the revocation of the unlinked
    /// provider, and the hosted pruner of AddTasselliIdentity revokes it with
    /// retries and revokes Login grants that stay unbound. Apply
    /// ProviderGrantConfiguration to TContext and generate your migration.
    /// Start fails without AddTasselliIdentity, an ISecretProtector, an
    /// IAuthenticationStateProtector, an IProviderTokenRevocation (AddTasselliOidc or
    /// AddTasselliExternalProviders), an IDbContextFactory of TContext that
    /// maps the table and the authentication audit, with an invalid
    /// StrongAuthenticationOptions.Authority, or, when Tasselli identity
    /// signs in with an external provider, with an UnboundLifetime less than
    /// five minutes longer than its OidcRegistrationLifetime.
    /// </summary>
    public static IServiceCollection AddTasselliProviderGrantStore<TContext>(
        this IServiceCollection services,
        Action<ProviderGrantStoreOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<ProviderGrantStoreOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid provider grant store options."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IDbContextFactory<TContext>))
                    && registered.IsService(typeof(ISecretProtector))
                    && registered.IsService(typeof(IProviderTokenRevocation))
                    && registered.IsService(
                        typeof(IAuthenticationStateProtector)
                    )
                    && registered.IsService(
                        typeof(IStrongAuthenticationAuthority)
                    )
                    && registered.IsService(
                        typeof(ProviderGrantPrunerRegistration)
                    ),
                "AddTasselliProviderGrantStore needs AddTasselliIdentity, an ISecretProtector, an IAuthenticationStateProtector, an IProviderTokenRevocation (AddTasselliOidc or AddTasselliExternalProviders) and an IDbContextFactory of its context."
            )
            .Validate<IOptions<StrongAuthenticationOptions>>(
                (_, identity) => ValidAuthority(identity.Value.Authority),
                "AddTasselliProviderGrantStore needs a valid StrongAuthenticationOptions.Authority."
            )
            .Validate<IOptions<TasselliIdentityOptions>>(
                (options, identity) =>
                    OutlivesRegistration(options, identity.Value),
                "ProviderGrantStoreOptions.UnboundLifetime must be at least five minutes longer than TasselliIdentityOptions.OidcRegistrationLifetime."
            )
            .Validate<IServiceProvider>(
                (_, provider) => Mapped<TContext>(provider),
                "Apply ProviderGrantConfiguration and AuthenticationAuditConfiguration to the context of AddTasselliProviderGrantStore."
            )
            .ValidateOnStart();
        services.TryAddSingleton<ProviderGrantWake>();
        services.TryAddSingleton(provider =>
        {
            IDbContextFactory<TContext> factory = provider.GetRequiredService<
                IDbContextFactory<TContext>
            >();
            return new EfProviderGrantStore<TContext>(
                factory,
                provider.GetRequiredService<ISecretProtector>(),
                new EfStrongAuthenticationStore<TContext>(
                    factory,
                    provider.GetRequiredService<IAuthenticationStateProtector>(),
                    provider.GetService<IAccessContextAccessor>(),
                    provider.GetService<IOptions<AccessContextOptions>>(),
                    provider.GetServices<IAccessContextObserver>(),
                    provider.GetService<TimeProvider>() ?? TimeProvider.System,
                    provider.GetService<IAuditPartitionResolver>(),
                    provider.GetService<IOptions<AccessChainOptions>>()
                ),
                provider
                    .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                    .Value.Authority,
                provider.GetRequiredService<
                    IOptions<ProviderGrantStoreOptions>
                >(),
                provider.GetService<TimeProvider>() ?? TimeProvider.System,
                provider.GetRequiredService<ProviderGrantWake>(),
                () => provider.GetService<ISecuritySignalWriter>(),
                provider
                    .GetService<ILoggerFactory>()
                    ?.CreateLogger("Tasselli.Authentication.ProviderGrants")
            );
        });
        services.TryAddSingleton<IProviderGrantStore>(provider =>
            provider.GetRequiredService<EfProviderGrantStore<TContext>>()
        );
        services.TryAddSingleton<IProviderGrantHostedStore>(provider =>
            provider.GetRequiredService<EfProviderGrantStore<TContext>>()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IProviderTokenSink,
                EfProviderGrantStore<TContext>
            >(provider =>
                provider.GetRequiredService<EfProviderGrantStore<TContext>>()
            )
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<
                ISubjectErasureParticipant,
                EfProviderGrantErasure<TContext>
            >()
        );
        services.AddProviderGrantRecovery<TContext>();
        return services;
    }

    // An unbound Login grant must outlive the registration handle of its
    // login, with time to finish the registration, or the pruner revokes the
    // grant of a person who is still registering.
    private static bool OutlivesRegistration(
        ProviderGrantStoreOptions options,
        TasselliIdentityOptions identity
    ) =>
        (identity.LoginMethods & LoginMethods.ExternalProvider) == 0
        || options.UnboundLifetime
            >= identity.OidcRegistrationLifetime + RegistrationMargin;

    private static bool ValidAuthority(string authority) =>
        !string.IsNullOrWhiteSpace(authority)
        && authority.Length <= 128
        && !authority.Any(char.IsControl);

    // Reads the model only; no connection is opened.
    private static bool Mapped<TContext>(IServiceProvider provider)
        where TContext : DbContext
    {
        if (
            provider.GetService<IDbContextFactory<TContext>>()
            is not { } factory
        )
        {
            return false;
        }
        using TContext context = factory.CreateDbContext();
        return new[]
        {
            typeof(ProviderGrantRecord),
            typeof(AuthenticationAuditRecord),
        }.All(type => context.Model.FindEntityType(type) is not null);
    }
}
