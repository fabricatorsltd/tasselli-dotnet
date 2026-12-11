using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Startup checks of AddTasselliActionConfirmationStore: they read the
// models only, so the connection strings name files that are never opened.
public sealed class ActionConfirmationRegistrationTests
{
    [Fact]
    public async Task AContextWithEveryMappingStartsAndResolvesTheStore()
    {
        ServiceCollection services = Services<FullContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.True(
            provider
                .GetRequiredService<IOptions<ActionConfirmationStoreOptions>>()
                .Value.IsValid()
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        Assert.IsType<EfActionConfirmationStore<FullContext>>(
            scope.ServiceProvider.GetRequiredService<IActionConfirmationStore>()
        );
    }

    [Fact]
    public async Task AContextWithoutTheAuditDetailFailsAtStart()
    {
        await using ServiceProvider provider = Services<NoDetailContext>()
            .BuildServiceProvider();

        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<
                        IOptions<ActionConfirmationStoreOptions>
                    >()
                    .Value
            );
        Assert.Contains(
            "AuthenticationAuditActionConfiguration",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AnInvalidOptionFailsAtStart()
    {
        ServiceCollection services = Services<FullContext>(options =>
            options.MaximumAttempts = 0
        );
        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() =>
            provider
                .GetRequiredService<IOptions<ActionConfirmationStoreOptions>>()
                .Value
        );
    }

    [Fact]
    public async Task WithoutTheActionOptionsTheStoreKeepsItsOwnValues()
    {
        // A purge host: the store alone, with the issuers' limits.
        ServiceCollection services = Services<FullContext>(options =>
            options.Cooldown = TimeSpan.FromHours(2)
        );
        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Equal(
            TimeSpan.FromHours(2),
            provider
                .GetRequiredService<IOptions<ActionConfirmationStoreOptions>>()
                .Value.Cooldown
        );
    }

    [Fact]
    public async Task WithTheChainOnTheIdentityContextMustMapTheDetail()
    {
        ServiceCollection missing = Services<ChainedContext>();
        missing.AddDbContextFactory<IdentityWithoutDetailContext>(options =>
            options.UseSqlite("Data Source=unused-identity.db")
        );
        missing.AddTasselliAccessChain<IdentityWithoutDetailContext>();
        await using (ServiceProvider provider = missing.BuildServiceProvider())
        {
            OptionsValidationException error =
                Assert.Throws<OptionsValidationException>(() =>
                    provider
                        .GetRequiredService<
                            IOptions<ActionConfirmationStoreOptions>
                        >()
                        .Value
                );
            Assert.Contains(
                "access chain",
                error.Message,
                StringComparison.Ordinal
            );
        }

        ServiceCollection mapped = Services<ChainedContext>();
        mapped.AddTasselliAccessChain<ChainedContext>();
        await using (ServiceProvider provider = mapped.BuildServiceProvider())
        {
            Assert.True(
                provider
                    .GetRequiredService<
                        IOptions<ActionConfirmationStoreOptions>
                    >()
                    .Value.IsValid()
            );
        }
    }

    [Fact]
    public async Task WithTheChainOnTheActionContextMustMapTheChain()
    {
        ServiceCollection services = Services<FullContext>();
        services.AddDbContextFactory<ChainedContext>(options =>
            options.UseSqlite("Data Source=unused-chain.db")
        );
        services.AddTasselliAccessChain<ChainedContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() =>
            provider
                .GetRequiredService<IOptions<ActionConfirmationStoreOptions>>()
                .Value
        );
    }

    [Fact]
    public async Task WithoutTheScopedContextTheConsumeFailsAtStart()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<FullContext>>(
            new OnlyFactory()
        );
        services.AddTasselliActionConfirmationStore<FullContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();

        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<
                        IOptions<ActionConfirmationStoreOptions>
                    >()
                    .Value
            );
        Assert.Contains(
            "AddDbContext",
            error.Message,
            StringComparison.Ordinal
        );
    }

    private static ServiceCollection Services<TContext>(
        Action<ActionConfirmationStoreOptions>? configure = null
    )
        where TContext : DbContext
    {
        var services = new ServiceCollection();
        services.AddDbContextFactory<TContext>(options =>
            options.UseSqlite(
                "Data Source=unused-" + typeof(TContext).Name + ".db"
            )
        );
        services.AddSingleton<IAuthenticationStateProtector>(
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            )
        );
        services.AddTasselliActionConfirmationStore<TContext>(configure);
        return services;
    }

    private sealed class OnlyFactory : IDbContextFactory<FullContext>
    {
        public FullContext CreateDbContext() =>
            new(
                new DbContextOptionsBuilder<FullContext>()
                    .UseSqlite("Data Source=unused-only.db")
                    .Options
            );
    }

    private sealed class FullContext(DbContextOptions<FullContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new ActionConfirmationConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditActionConfiguration()
            );
        }
    }

    private sealed class NoDetailContext(
        DbContextOptions<NoDetailContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new ActionConfirmationConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
        }
    }

    private sealed class ChainedContext(
        DbContextOptions<ChainedContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new ActionConfirmationConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditActionConfiguration()
            );
            modelBuilder.ApplyTasselliAccessChainTables();
        }
    }

    private sealed class IdentityWithoutDetailContext(
        DbContextOptions<IdentityWithoutDetailContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyTasselliAccessChainTables();
        }
    }
}
