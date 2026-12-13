using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Erasure;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// A host without RememberedFactor does not map its table. The erasure of the
// identity stage then has nothing to erase in it: it reports the table
// skipped when the registered store is this context's own, and fails it
// when a store the stage cannot reach is registered.
public sealed partial class SubjectErasureTests
{
    [Fact]
    public async Task AContextThatDoesNotMapTheRememberedTableSkipsItForItsOwnStore()
    {
        await using AccessChainFixture<UnmappedRememberedContext> f =
            Unmapped();
        await f.InitializeAsync();
        await LoginAsync(f);
        await using ServiceProvider own = new ServiceCollection()
            .AddSingleton<IRememberedFactorStore>(
                new EfRememberedFactorStore<UnmappedRememberedContext>(
                    f,
                    f.StateProtector
                )
            )
            .BuildServiceProvider();

        SubjectErasureReport report = await EraserOf(f, own)
            .EraseAsync(new(f.Subject, "staff-1"), default);

        SubjectErasureStoreReport remembered = report.Stores.Single(item =>
            item.Store == "authentication_remembered_factors"
        );
        Assert.Equal(SubjectErasureOutcome.Skipped, remembered.Outcome);
        Assert.Null(remembered.ErrorCode);
        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
    }

    [Fact]
    public async Task AContextThatDoesNotMapTheRememberedTableFailsItForAStoreOfAnotherContext()
    {
        await using AccessChainFixture<UnmappedRememberedContext> f =
            Unmapped();
        await f.InitializeAsync();
        await LoginAsync(f);
        await using ServiceProvider elsewhere = new ServiceCollection()
            .AddSingleton<IRememberedFactorStore>(new OtherRememberedStore())
            .BuildServiceProvider();

        SubjectErasureReport report = await EraserOf(f, elsewhere)
            .EraseAsync(new(f.Subject, "staff-1"), default);

        SubjectErasureStoreReport remembered = report.Stores.Single(item =>
            item.Store == "authentication_remembered_factors"
        );
        Assert.Equal(SubjectErasureOutcome.Failed, remembered.Outcome);
        Assert.Equal(
            SubjectErasureErrors.StoreUnreachable,
            remembered.ErrorCode
        );
        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
    }

    private static AccessChainFixture<UnmappedRememberedContext> Unmapped() =>
        new(options => new(options), false, true, null, null);

    private static async Task LoginAsync(
        AccessChainFixture<UnmappedRememberedContext> f
    )
    {
        using (f.BeginRequest("198.51.100.7", "agent"))
        {
            await f.LoginAsync();
        }
    }

    private static SubjectEraser EraserOf(
        AccessChainFixture<UnmappedRememberedContext> f,
        IServiceProvider services
    ) =>
        new(
            new EfIdentityErasure<UnmappedRememberedContext>(
                f.Store,
                Options.Create(
                    new ActionLimiterOptions
                    {
                        PartitionKey =
                        [
                            .. Enumerable.Range(1, 32).Select(i => (byte)i),
                        ],
                    }
                ),
                Options.Create(new PasswordCredentialOptions()),
                Options.Create(new TasselliIdentityOptions()),
                services
            ),
            [],
            [],
            Options.Create(new SubjectErasureOptions()),
            f.Clock,
            null,
            null,
            null
        );
}

// The identity tables of ErasureContext, without the remembered factors.
internal sealed class UnmappedRememberedContext(
    DbContextOptions<UnmappedRememberedContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccountConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationCredentialConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationChallengeConfiguration()
        );
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationPasswordConfiguration()
        );
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(
            new InteractiveSessionTokenConfiguration()
        );
        modelBuilder.ApplyConfiguration(new LoginContinuationConfiguration());
        modelBuilder.ApplyConfiguration(new OidcLoginIntentConfiguration());
        modelBuilder.ApplyConfiguration(new ExternalLoginIntentConfiguration());
        modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
        modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccessContextConfiguration()
        );
        modelBuilder.ApplyTasselliAccessChainTables();
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditInspectionConfiguration()
        );
        modelBuilder.ApplyConfiguration(new ActionConfirmationConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditActionConfiguration()
        );
        modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
    }
}
