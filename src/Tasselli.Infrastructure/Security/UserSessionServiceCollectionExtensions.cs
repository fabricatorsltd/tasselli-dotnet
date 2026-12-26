using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security.Persistence;

namespace Tasselli.Infrastructure.Security;

public static class UserSessionServiceCollectionExtensions
{
    /// <summary>
    /// Registers the storage-backed refresh-token family store and the primitives
    /// a human login path needs beside it. The sets come from the product's own
    /// context, as they do for API keys, because the product owns the tables and
    /// the migration.
    ///
    /// <see cref="IAccessTokenIssuer"/> is deliberately not registered. Signing a
    /// JWT needs a token-handler dependency this package does not take, so the
    /// product supplies the issuer and this extension stays free of it.
    /// </summary>
    public static IServiceCollection AddTasselliUserSessions<TContext>(
        this IServiceCollection services,
        Func<TContext, DbSet<RefreshSessionRecord>> sessionSetSelector,
        Func<TContext, DbSet<UserSessionCounter>> counterSetSelector)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(sessionSetSelector);
        ArgumentNullException.ThrowIfNull(counterSetSelector);

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
        services.TryAddSingleton<IRefreshTokenHasher, Sha256RefreshTokenHasher>();
        services.TryAddSingleton<IRefreshTokenGenerator, RefreshTokenGenerator>();
        services.TryAddSingleton<IUserSessionStore>(provider =>
            new EfUserSessionStore<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>(),
                sessionSetSelector,
                counterSetSelector));
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, RefreshSessionRecovery>(
                provider => new RefreshSessionRecovery(
                    async token =>
                        await provider
                            .GetRequiredService<IDbContextFactory<TContext>>()
                            .CreateDbContextAsync(token),
                    provider.GetRequiredService<TimeProvider>()
                )
            )
        );

        return services;
    }
}
