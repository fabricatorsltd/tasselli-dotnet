using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The steps each store registration of the package brings.
public sealed class AuthenticationRecoveryRegistrationTests
{
    private static readonly (string Name, RecoveryStage Stage)[] Every =
    [
        ("tasselli.accounts.keys", RecoveryStage.Keys),
        ("tasselli.provider-grants.keys", RecoveryStage.Keys),
        ("tasselli.action-confirmations", RecoveryStage.Access),
        ("tasselli.challenges", RecoveryStage.Access),
        ("tasselli.external-login-intents", RecoveryStage.Access),
        ("tasselli.factors", RecoveryStage.Access),
        ("tasselli.login-continuations", RecoveryStage.Access),
        ("tasselli.oidc-login-intents", RecoveryStage.Access),
        ("tasselli.one-time-intents", RecoveryStage.Access),
        ("tasselli.passwords", RecoveryStage.Access),
        ("tasselli.remembered-factors", RecoveryStage.Access),
        ("tasselli.sessions", RecoveryStage.Access),
        ("tasselli.provider-grants", RecoveryStage.Outgoing),
    ];

    // The start check builds every step in every process, and one of them may
    // have neither a hasher nor a secret protector.
    [Fact]
    public async Task Every_store_brings_its_steps_once_and_they_need_only_the_context()
    {
        await using ServiceProvider services = Host<RecoveryStoresContext>(
            services => services.AddEveryStore<RecoveryStoresContext>()
        );
        await using AsyncServiceScope scope = services.CreateAsyncScope();

        IRecoveryStep[] steps =
        [
            .. scope.ServiceProvider.GetServices<IRecoveryStep>(),
        ];

        Assert.Equal(
            Every,
            steps
                .Select(step => (step.Name, step.Stage))
                .OrderBy(step => step.Stage)
                .ThenBy(step => step.Name, StringComparer.Ordinal)
        );
        foreach (IRecoveryStep step in steps)
        {
            Assert.True(await step.AppliesAsync(default), step.Name);
        }
    }

    [Fact]
    public async Task No_step_applies_to_a_context_without_the_tables()
    {
        await using ServiceProvider services = Host<RecoveryProductContext>(
            services => services.AddEveryStore<RecoveryProductContext>()
        );
        await using AsyncServiceScope scope = services.CreateAsyncScope();

        foreach (
            IRecoveryStep step in scope.ServiceProvider.GetServices<IRecoveryStep>()
        )
        {
            Assert.False(await step.AppliesAsync(default), step.Name);
        }
    }

    [Fact]
    public async Task A_step_applies_when_its_own_table_is_mapped()
    {
        await using ServiceProvider services = Host<RecoveryAccountsContext>(
            services =>
                services.AddStrongAuthenticationStore<RecoveryAccountsContext>()
        );
        await using AsyncServiceScope scope = services.CreateAsyncScope();
        List<string> applying = [];
        foreach (
            IRecoveryStep step in scope.ServiceProvider.GetServices<IRecoveryStep>()
        )
        {
            if (await step.AppliesAsync(default))
            {
                applying.Add(step.Name);
            }
            // Without the table there is no newest row, and no connection.
            Assert.Null(await step.NewestRowAsync(default));
        }

        Assert.Equal(["tasselli.accounts.keys", "tasselli.factors"], applying);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Both_registrations_of_the_continuations_bring_the_step(
        bool batch
    )
    {
        await using ServiceProvider services = Host<RecoveryStoresContext>(
            services =>
                _ = batch
                    ? services.AddTasselliLoginContinuationStore<RecoveryStoresContext>(
                        100
                    )
                    : services.AddTasselliLoginContinuationStore<RecoveryStoresContext>()
        );
        await using AsyncServiceScope scope = services.CreateAsyncScope();

        Assert.Equal(
            "tasselli.login-continuations",
            Assert
                .Single(scope.ServiceProvider.GetServices<IRecoveryStep>())
                .Name
        );
    }

    // Two contexts in one host: the second call for a store adds nothing, as
    // for the store itself.
    [Fact]
    public async Task Stores_of_two_contexts_keep_one_step_each()
    {
        await using ServiceProvider services = Host<RecoveryStoresContext>(
            services =>
                services
                    .AddDbContextFactory<RecoveryProductContext>(options =>
                        options.UseSqlite("Data Source=/none/none.db")
                    )
                    .AddEveryStore<RecoveryStoresContext>()
                    .AddTasselliOneTimeIntentStore<RecoveryProductContext>()
        );
        await using AsyncServiceScope scope = services.CreateAsyncScope();

        IRecoveryStep step = Assert.Single(
            scope.ServiceProvider.GetServices<IRecoveryStep>(),
            step => step.Name == "tasselli.one-time-intents"
        );
        Assert.True(await step.AppliesAsync(default));
    }

    // The database does not exist: only the model is read.
    private static ServiceProvider Host<TContext>(
        Action<IServiceCollection> stores
    )
        where TContext : DbContext
    {
        IServiceCollection services = new ServiceCollection()
            .AddSingleton<
                IAuthenticationStateProtector,
                LosableStateProtector
            >()
            .AddDbContextFactory<TContext>(options =>
                options.UseSqlite("Data Source=/none/none.db")
            );
        stores(services);
        return services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            }
        );
    }
}
