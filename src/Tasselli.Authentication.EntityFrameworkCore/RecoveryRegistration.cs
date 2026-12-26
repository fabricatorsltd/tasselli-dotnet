using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

// The recovery steps of each store registration of this package. The check at
// start builds every step in every process, so a step takes what only its run
// needs as a function.
internal static class RecoveryRegistration
{
    public static void AddAccountRecovery<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        services.AddStep<TContext, AccountKeyRecovery>(
            (provider, open) =>
                new(open, () => Accounts<TContext>(provider, null))
        );
        services.AddStep<TContext, SessionRecovery>(
            (provider, open) => new(open, Time(provider))
        );
        services.AddStep<TContext, ChallengeRecovery>((_, open) => new(open));
        services.AddStep<TContext, FactorRecovery>(
            (provider, open) =>
                new(
                    open,
                    () => Accounts<TContext>(provider, null),
                    Time(provider)
                )
        );
    }

    public static void AddPasswordRecovery<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext =>
        services.AddStep<TContext, PasswordRecovery>(
            (provider, open) =>
                new(
                    open,
                    refusal => Accounts<TContext>(provider, refusal),
                    provider.GetRequiredService<IPasswordHasher>,
                    Time(provider)
                )
        );

    public static void AddLoginContinuationRecovery<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext =>
        services.AddStep<TContext, LoginContinuationRecovery>(
            (_, open) => new(open)
        );

    public static void AddOidcLoginIntentRecovery<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext =>
        services.AddStep<TContext, OidcLoginIntentRecovery>(
            (_, open) => new(open)
        );

    public static void AddExternalLoginIntentRecovery<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext =>
        services.AddStep<TContext, ExternalLoginIntentRecovery>(
            (_, open) => new(open)
        );

    public static void AddOneTimeIntentRecovery<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext =>
        services.AddStep<TContext, OneTimeIntentRecovery>(
            (provider, open) => new(open, Time(provider))
        );

    public static void AddActionConfirmationRecovery<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext =>
        services.AddStep<TContext, ActionConfirmationRecovery>(
            (_, open) => new(open)
        );

    public static void AddRememberedFactorRecovery<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext =>
        services.AddStep<TContext, RememberedFactorRecovery>(
            (_, open) => new(open)
        );

    public static void AddProviderGrantRecovery<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        services.AddStep<TContext, ProviderGrantKeyRecovery>(
            (provider, open) =>
                new(open, provider.GetRequiredService<ISecretProtector>)
        );
        services.AddStep<TContext, ProviderGrantRecovery>(
            (_, open) => new(open)
        );
    }

    private static void AddStep<TContext, TStep>(
        this IServiceCollection services,
        Func<
            IServiceProvider,
            Func<CancellationToken, ValueTask<DbContext>>,
            TStep
        > create
    )
        where TContext : DbContext
        where TStep : class, IRecoveryStep =>
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, TStep>(provider =>
                create(provider, async token =>
                    await provider
                        .GetRequiredService<IDbContextFactory<TContext>>()
                        .CreateDbContextAsync(token)
                )
            )
        );

    private static TimeProvider Time(IServiceProvider provider) =>
        provider.GetService<TimeProvider>() ?? TimeProvider.System;

    // The store as its registration builds it, with the password participants
    // of the host behind a wrapper that says which one refused.
    private static EfStrongAuthenticationStore<TContext> Accounts<TContext>(
        IServiceProvider provider,
        PasswordRefusal? refusal
    )
        where TContext : DbContext =>
        new(
            provider.GetRequiredService<IDbContextFactory<TContext>>(),
            provider.GetRequiredService<IAuthenticationStateProtector>(),
            provider.GetService<IAccessContextAccessor>(),
            provider.GetService<IOptions<AccessContextOptions>>(),
            provider.GetServices<IAccessContextObserver>(),
            Time(provider),
            provider.GetService<IAuditPartitionResolver>(),
            provider.GetService<IOptions<AccessChainOptions>>(),
            refusal is null
                ? null
                : provider
                    .GetServices<IPasswordWriteParticipant<TContext>>()
                    .Select(inner => new NamedPasswordParticipant<TContext>(
                        inner,
                        refusal
                    ))
        );
}
