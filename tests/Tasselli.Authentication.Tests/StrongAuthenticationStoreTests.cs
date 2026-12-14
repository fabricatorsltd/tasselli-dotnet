using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.StrongAuthenticationTests;

namespace Tasselli.Integrations.Tests;

// The EF strong-authentication store called directly: the service screens
// these requests first, so only here does the store's own check decide, and
// only a row changed behind its back reaches the checks on what it reads.
public sealed class StrongAuthenticationStoreTests
{
    [Fact]
    public async Task AnAccountRowWhoseVersionsDisagreeWithItsPayloadIsRefused()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();
        Assert.True(await CreateAsync(f, AuthenticationRules.Empty(f.Subject)));
        Assert.NotNull(await f.Store.ReadAsync(f.Subject, default));

        await using (
            AuthenticationContext context = f.Factory.CreateDbContext()
        )
        {
            await context
                .Set<AuthenticationAccountRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.SecurityVersion,
                        row => row.SecurityVersion + 1
                    )
                );
        }

        await InvalidAsync(() => f.Store.ReadAsync(f.Subject, default));
    }

    [Fact]
    public async Task APasskeyIndexRowForAnAccountWithoutThatPasskeyIsRefused()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();
        Assert.True(await CreateAsync(f, AuthenticationRules.Empty(f.Subject)));
        await using (
            AuthenticationContext context = f.Factory.CreateDbContext()
        )
        {
            context.Add(
                new AuthenticationCredentialRecord
                {
                    AuthorityHash = AuthenticationRules.Hash(
                        f.Subject.Authority
                    ),
                    CredentialHash = AuthenticationRules.Hash("planted"),
                    AccountKey = AuthenticationRules.SubjectKey(f.Subject),
                }
            );
            await context.SaveChangesAsync();
        }

        await InvalidAsync(() =>
            f.Store.FindByPasskeyAsync(f.Subject.Authority, "planted", default)
        );
    }

    [Fact]
    public async Task ANewChallengeMustStartUnusedAndUnexpired()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationChallenge stored = await ChallengeAsync(f);
        AuthenticationChallenge fresh = stored with
        {
            Id = AuthenticationRules.Token(),
        };

        await InvalidAsync(() =>
            f.Store.CreateChallengeAsync(fresh with { Version = 1 }, default)
        );
        await InvalidAsync(() =>
            f.Store.CreateChallengeAsync(fresh with { Attempts = 1 }, default)
        );
        await InvalidAsync(() =>
            f.Store.CreateChallengeAsync(
                fresh with
                {
                    ExpiresAt = fresh.CreatedAt,
                },
                default
            )
        );
        Assert.Null(await f.Store.ReadChallengeAsync(fresh.Id, default));
    }

    [Fact]
    public async Task AChallengeRowWhoseTimesDisagreeWithItsPayloadIsRefused()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationChallenge challenge = await ChallengeAsync(f);
        await using (
            AuthenticationContext context = f.Factory.CreateDbContext()
        )
        {
            await context
                .Set<AuthenticationChallengeRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.CreatedUtcTicks,
                        row => row.CreatedUtcTicks - 1
                    )
                );
        }

        await InvalidAsync(() =>
            f.Store.ReadChallengeAsync(challenge.Id, default)
        );
    }

    [Fact]
    public async Task ACommitConsumesOnlyAChallengeOfItsOwnAuthorityAndClaim()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationChallenge challenge = await ChallengeAsync(f);
        AuthenticationAccount account = AuthenticationRules.Empty(f.Subject);

        await InvalidAsync(() =>
            CreateAsync(
                f,
                account,
                challenge with
                {
                    Authority = "other-authority",
                }
            )
        );
        // Not reserved, so no claim matches and nothing is consumed.
        Assert.False(await CreateAsync(f, account, challenge));
        Assert.Null(await f.Store.ReadAsync(f.Subject, default));
        Assert.NotNull(await f.Store.ReadChallengeAsync(challenge.Id, default));
    }

    [Fact]
    public async Task ACommitThatCreatesTheAccountCannotRevokeOtherSessions()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();

        await InvalidAsync(() =>
            f.Store.TryCommitAsync(
                Commit(f, AuthenticationRules.Empty(f.Subject)) with
                {
                    KeepSessionId = Guid.NewGuid(),
                },
                default
            )
        );
        Assert.Null(await f.Store.ReadAsync(f.Subject, default));
    }

    [Fact]
    public async Task AnAccountTooLargeToProtectIsRefused()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();

        await InvalidAsync(() =>
            CreateAsync(
                f,
                AuthenticationRules.Empty(f.Subject) with
                {
                    RecoveryHashes = [new string('a', 524288)],
                }
            )
        );
        Assert.Null(await f.Store.ReadAsync(f.Subject, default));
    }

    [Fact]
    public async Task AnAccountOfExactlyTheProtectionLimitIsKept()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationAccount empty = AuthenticationRules.Empty(f.Subject) with
        {
            RecoveryHashes = [""],
        };
        int size = JsonSerializer.Serialize(empty with { Version = 0 }).Length;
        AuthenticationAccount limit = empty with
        {
            RecoveryHashes = [new string('a', 524288 - size)],
        };
        Assert.Equal(
            524288,
            JsonSerializer.Serialize(limit with { Version = 0 }).Length
        );

        Assert.True(await CreateAsync(f, limit));
        Assert.NotNull(await f.Store.ReadAsync(f.Subject, default));
    }

    [Fact]
    public async Task AChallengeIsReservedAndConsumedOnlyBeforeItsExpiry()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationChallenge challenge = await ChallengeAsync(f);
        DateTimeOffset expiry = challenge.ExpiresAt;
        DateTimeOffset before = expiry.AddTicks(-1);

        Assert.Null(
            await f.Store.TryReserveAttemptAsync(challenge, expiry, 3, default)
        );
        AuthenticationChallenge reserved = (
            await f.Store.TryReserveAttemptAsync(challenge, before, 3, default)
        )!;
        Assert.Equal(1, reserved.Attempts);
        AuthenticationAccount account = AuthenticationRules.Empty(f.Subject);

        Assert.False(
            await f.Store.TryCommitAsync(
                Commit(f, account, reserved) with
                {
                    Now = expiry,
                },
                default
            )
        );
        // The attempt the reservation counted is still within a maximum of one.
        Assert.True(
            await f.Store.TryCommitAsync(
                Commit(f, account, reserved) with
                {
                    Now = before,
                    MaximumAttempts = 1,
                },
                default
            )
        );
    }

    [Fact]
    public async Task AFailureAtTheChallengeExpiryReleasesNothingAndIsNotAudited()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationChallenge challenge = await ChallengeAsync(f);
        DateTimeOffset expiry = challenge.ExpiresAt;
        AuthenticationChallenge reserved = (
            await f.Store.TryReserveAttemptAsync(
                challenge,
                challenge.CreatedAt,
                3,
                default
            )
        )!;

        await f.Store.RegisterFailureAsync(reserved, expiry, 3, default);
        Assert.Null(await f.Store.ReadChallengeAsync(challenge.Id, default));
        Assert.Equal(0, await RejectedAsync(f));

        await f.Store.RegisterFailureAsync(
            reserved,
            expiry.AddTicks(-1),
            3,
            default
        );
        Assert.NotNull(await f.Store.ReadChallengeAsync(challenge.Id, default));
        Assert.Equal(1, await RejectedAsync(f));
    }

    [Fact]
    public async Task AStorageFailureThatIsNoConflictPropagates()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();
        var failing = new EfStrongAuthenticationStore<AuthenticationContext>(
            new AuthenticationFactory(
                new DbContextOptionsBuilder<AuthenticationContext>()
                    .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                    .AddInterceptors(new StorageFailure())
                    .Options
            ),
            f.StateProtector
        );

        await Assert.ThrowsAsync<DbUpdateException>(() =>
            failing.TryCommitAsync(
                Commit(f, AuthenticationRules.Empty(f.Subject)),
                default
            )
        );
        Assert.Null(await f.Store.ReadAsync(f.Subject, default));
    }

    [Fact]
    public async Task AFactorResetWithoutAnEventIdOrAKnownScopeIsRefused()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();
        Assert.True(await CreateAsync(f, AuthenticationRules.Empty(f.Subject)));
        long version = (
            await f.Store.ReadAsync(f.Subject, default)
        )!.SecurityVersion;

        await Assert.ThrowsAsync<ArgumentException>("reset", () =>
            f.Store.ResetFactorsAsync(
                Reset(f, Guid.Empty, FactorResetScope.All),
                default
            )
        );
        foreach (
            FactorResetScope scope in new[]
            {
                FactorResetScope.None,
                (FactorResetScope)16,
                FactorResetScope.Totp | (FactorResetScope)32,
            }
        )
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>("reset", () =>
                f.Store.ResetFactorsAsync(
                    Reset(f, Guid.NewGuid(), scope),
                    default
                )
            );
        }

        Assert.Equal(
            version,
            (await f.Store.ReadAsync(f.Subject, default))!.SecurityVersion
        );
    }

    [Fact]
    public async Task ABackfillOnAContextWithoutTheChainTablesNamesThem()
    {
        await using var f = new AuthenticationFixture();
        await f.InitializeAsync();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                f.Store.BackfillAccessChainAsync(null, default)
            );

        Assert.Equal(
            "Apply the access chain tables to the context (ApplyTasselliAccessChainTables).",
            error.Message
        );
    }

    [Fact]
    public async Task ABackfillOnAChainMappedWithoutItsPendingTableNamesIt()
    {
        string path = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-chain-" + Guid.NewGuid().ToString("N") + ".db"
        );
        var factory = new ChainWithoutPendingFactory(
            new DbContextOptionsBuilder<ChainWithoutPendingContext>()
                .UseSqlite("Data Source=" + path + ";Pooling=False")
                .Options
        );
        try
        {
            await using (
                ChainWithoutPendingContext context = factory.CreateDbContext()
            )
            {
                await context.Database.EnsureCreatedAsync();
            }
            var store =
                new EfStrongAuthenticationStore<ChainWithoutPendingContext>(
                    factory,
                    new Tasselli.Authentication.AspNetCore.DataProtectionAuthenticationStateProtector(
                        new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider()
                    )
                );

            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    store.BackfillAccessChainAsync(null, default)
                );

            Assert.Equal(
                "Apply AccessPendingConfiguration with AuthenticationAuditChainConfiguration (ApplyTasselliAccessChainTables).",
                error.Message
            );
        }
        finally
        {
            File.Delete(path);
        }
    }

    // A legacy reach stores "{chainId}@{index}"; only a canonical index
    // splits off, so a padded one stays part of the stored chain id.
    [Fact]
    public void AnInspectedChainSplitsOnlyACanonicalDatabaseIndex()
    {
        var details = new Tasselli.Auditing.AccessInspectionDetails(
            "Access:default",
            1,
            2,
            "JsonLines",
            false,
            null,
            null
        )
        {
            Database = 12,
        };
        AuthenticationAuditInspectionRecord row =
            EfStrongAuthenticationStore<AuthenticationContext>.InspectionRow(
                Guid.NewGuid(),
                details
            );
        Assert.Equal("Access:default@12", row.ChainId);
        Assert.Equal(
            details,
            EfStrongAuthenticationStore<AuthenticationContext>.InspectionDetails(
                row
            )
        );

        foreach (
            string padded in new[] { "Access:default@01", "Access:default@00" }
        )
        {
            row.ChainId = padded;
            Tasselli.Auditing.AccessInspectionDetails read =
                EfStrongAuthenticationStore<AuthenticationContext>.InspectionDetails(
                    row
                );
            Assert.Equal(padded, read.ChainId);
            Assert.Null(read.Database);
        }
    }

    private static AuthenticationFactorReset Reset(
        AuthenticationFixture f,
        Guid eventId,
        FactorResetScope scope
    ) => new(f.Subject, eventId, scope, "operator:7", f.Clock.GetUtcNow());

    private static async Task<AuthenticationChallenge> ChallengeAsync(
        AuthenticationFixture f
    )
    {
        TotpEnrollment enrollment = await f.Service.BeginTotpEnrollmentAsync(
            "Device"
        );
        return (
            await f.Store.ReadChallengeAsync(enrollment.ChallengeId, default)
        )!;
    }

    private static AuthenticationCommit Commit(
        AuthenticationFixture f,
        AuthenticationAccount account,
        AuthenticationChallenge? challenge = null
    ) => new(account, -1, challenge, f.Clock.GetUtcNow(), 3, "Test.Enrolled");

    private static Task<bool> CreateAsync(
        AuthenticationFixture f,
        AuthenticationAccount account,
        AuthenticationChallenge? challenge = null
    ) => f.Store.TryCommitAsync(Commit(f, account, challenge), default);

    private static async Task<int> RejectedAsync(AuthenticationFixture f)
    {
        await using AuthenticationContext context = f.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row =>
                row.EventCode == "Authentication.VerificationRejected"
            );
    }

    private static async Task InvalidAsync(Func<Task> action) =>
        Assert.Equal(
            "Authentication state is invalid.",
            (
                await Assert.ThrowsAsync<InvalidOperationException>(action)
            ).Message
        );

    private sealed class StorageFailure : SaveChangesInterceptor
    {
        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) => throw new DbUpdateException("Injected storage failure.");
    }

    private sealed class ChainWithoutPendingContext(
        DbContextOptions<ChainWithoutPendingContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditChainConfiguration()
            );
        }
    }

    private sealed class ChainWithoutPendingFactory(
        DbContextOptions<ChainWithoutPendingContext> options
    ) : IDbContextFactory<ChainWithoutPendingContext>
    {
        public ChainWithoutPendingContext CreateDbContext() => new(options);
    }
}
