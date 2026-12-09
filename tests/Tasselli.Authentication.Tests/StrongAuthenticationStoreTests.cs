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
}
