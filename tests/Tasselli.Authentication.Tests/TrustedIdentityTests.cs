using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using AuthenticationContext = Tasselli.Integrations.Tests.StrongAuthenticationTests.AuthenticationContext;

namespace Tasselli.Integrations.Tests;

public sealed class TrustedIdentityTests
{
    [Fact]
    public async Task CommitRecordsAnOpaqueActorKeyOnItsAudit()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    AuthenticationRules.Empty(f.Subject),
                    -1,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Authentication.SubjectInitialized"
                )
                {
                    ActorKey = "operator:42",
                },
                default
            )
        );
        await f.EnrollTotpAsync();
        await using AuthenticationContext context = f.Factory.CreateDbContext();
        AuthenticationAuditRecord[] audit = await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        Assert.Equal(
            "operator:42",
            Assert
                .Single(audit, row =>
                    row.EventCode == "Authentication.SubjectInitialized"
                )
                .ActorKey
        );
        Assert.Null(
            Assert
                .Single(audit, row =>
                    row.EventCode == "Authentication.TotpEnrolled"
                )
                .ActorKey
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData("ops@example.com")]
    [InlineData("Jane Doe")]
    [InlineData("key\n1")]
    public async Task ActorKeysThatCouldCarryPersonalDataAreRejected(
        string actor
    )
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Store.TryCommitAsync(
                new(
                    AuthenticationRules.Empty(f.Subject),
                    -1,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Authentication.SubjectInitialized"
                )
                {
                    ActorKey = actor,
                },
                default
            )
        );
        Assert.Throws<StrongAuthenticationException>(() =>
            AuthenticationRules.ActorKey(new string('a', 129))
        );
        await using AuthenticationContext context = f.Factory.CreateDbContext();
        Assert.False(await context.Set<AuthenticationAuditRecord>().AnyAsync());
    }

    [Fact]
    public async Task ResetRemovesEveryFactorInOneCommitWithOneAuditAndNoActorSession()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationAccount before = await SeedAsync(f);
        f.Authority.Actor = f.Authority.Actor with
        {
            Subject = null,
            Assurance = AuthenticationAssurance.None,
        };
        var eventId = Guid.NewGuid();
        Assert.True(
            await f.Service.ResetFactorsAsync(
                f.Subject,
                eventId,
                FactorResetScope.All,
                "operator:7"
            )
        );
        AuthenticationAccount after = (
            await f.Store.ReadAsync(f.Subject, default)
        )!;
        Assert.Null(after.Totp);
        Assert.Empty(after.Passkeys);
        Assert.Empty(after.RecoveryHashes);
        Assert.Empty(after.Completions);
        Assert.Equal(before.CredentialVersion + 1, after.CredentialVersion);
        Assert.Equal(before.SecurityVersion + 1, after.SecurityVersion);
        Assert.Equal(before.SessionVersion, after.SessionVersion);
        Assert.Null(
            await f.Store.FindByPasskeyAsync("cloud", "key-1", default)
        );
        await using AuthenticationContext context = f.Factory.CreateDbContext();
        Assert.False(
            await context.Set<AuthenticationCredentialRecord>().AnyAsync()
        );
        AuthenticationAuditRecord[] audit = await context
            .Set<AuthenticationAuditRecord>()
            .Where(row => row.OccurredUtcTicks >= f.Clock.GetUtcNow().UtcTicks)
            .ToArrayAsync();
        AuthenticationAuditRecord reset = Assert.Single(audit);
        Assert.Equal("Authentication.FactorsReset", reset.EventCode);
        Assert.Equal("operator:7", reset.ActorKey);
        Assert.False(
            await context
                .Set<AuthenticationAuditRecord>()
                .AnyAsync(row =>
                    row.EventCode == "Authentication.FactorRemoved"
                )
        );
    }

    [Fact]
    public async Task ResetReplayIsIdempotentAndTheEventIdCanAlsoInvalidateSessions()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        await SeedAsync(f.Base);
        var eventId = Guid.NewGuid();
        Assert.True(
            await f.Base.Service.ResetFactorsAsync(
                f.Base.Subject,
                eventId,
                FactorResetScope.All,
                "operator:7"
            )
        );
        await f.Base.Store.InvalidateSubjectAsync(
            f.Base.Subject,
            eventId,
            f.Base.Clock.GetUtcNow(),
            default
        );
        AuthenticationAccount applied = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        f.Base.Clock.Advance();
        SessionGrant later = await f.LoginAsync();
        Assert.False(
            await f.Base.Service.ResetFactorsAsync(
                f.Base.Subject,
                eventId,
                FactorResetScope.All,
                "operator:7"
            )
        );
        await f.Base.Store.InvalidateSubjectAsync(
            f.Base.Subject,
            eventId,
            f.Base.Clock.GetUtcNow(),
            default
        );
        AuthenticationAccount replayed = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        Assert.Equal(applied.CredentialVersion, replayed.CredentialVersion);
        Assert.Equal(applied.SecurityVersion, replayed.SecurityVersion);
        Assert.Equal(applied.SessionVersion, replayed.SessionVersion);
        await f.Sessions.AuthenticateAsync(later.AccessToken, f.Client(later));
        await using AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context
                .Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.FactorsReset"
                )
        );
        AuthenticationSubject other = new("cloud", TestUserIds.Of("user-2"));
        Assert.True(
            await f.Base.Store.TryCommitAsync(
                new(
                    AuthenticationRules.Empty(other),
                    -1,
                    null,
                    f.Base.Clock.GetUtcNow(),
                    1,
                    "Authentication.SubjectInitialized"
                ),
                default
            )
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Base.Service.ResetFactorsAsync(
                other,
                eventId,
                FactorResetScope.All,
                "operator:7"
            )
        );
        Assert.Equal(
            0,
            (await f.Base.Store.ReadAsync(other, default))!.CredentialVersion
        );
    }

    [Fact]
    public async Task LiftAndInvalidationRecordAnOptionalActorKey()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        f.Principals.Restriction = new(
            SessionRestrictionKind.EnrollmentOnly,
            TimeSpan.FromMinutes(10)
        );
        SessionGrant restricted = await f.LoginAsync();
        f.Principals.Restriction = null;
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.LiftRestrictionAsync(
                restricted.AccessToken,
                f.Client(restricted),
                "ops@example.com"
            )
        );
        Assert.True(
            await f.Sessions.LiftRestrictionAsync(
                restricted.AccessToken,
                f.Client(restricted),
                "operator:9"
            )
        );
        f.Principals.Restriction = new(
            SessionRestrictionKind.EnrollmentOnly,
            TimeSpan.FromMinutes(10)
        );
        SessionGrant anonymous = await f.LoginAsync();
        f.Principals.Restriction = null;
        Assert.True(
            await f.Sessions.LiftRestrictionAsync(
                anonymous.AccessToken,
                f.Client(anonymous)
            )
        );
        await f.Base.Store.InvalidateSubjectAsync(
            f.Base.Subject,
            Guid.NewGuid(),
            f.Base.Clock.GetUtcNow(),
            "service.directory",
            default
        );
        await f.Base.Store.InvalidateSubjectAsync(
            f.Base.Subject,
            Guid.NewGuid(),
            f.Base.Clock.GetUtcNow(),
            default
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Base.Store.InvalidateSubjectAsync(
                f.Base.Subject,
                Guid.NewGuid(),
                f.Base.Clock.GetUtcNow(),
                "Jane Doe",
                default
            )
        );
        await using AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        AuthenticationAuditRecord[] audit = await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        Assert.Equal(
            ["operator:9", null],
            audit
                .Where(row =>
                    row.EventCode == "Authentication.SessionRestrictionLifted"
                )
                .OrderBy(row => row.ActorKey is null)
                .Select(row => row.ActorKey)
        );
        Assert.Equal(
            ["service.directory", null],
            audit
                .Where(row =>
                    row.EventCode
                    == "Authentication.IdentitySessionsInvalidated"
                )
                .OrderBy(row => row.OccurredUtcTicks)
                .ThenBy(row => row.ActorKey is null)
                .Select(row => row.ActorKey)
        );
    }

    [Fact]
    public async Task ResetOfASubjectWithoutStateIsANoOpThatCreatesNothing()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        Assert.False(
            await f.Service.ResetFactorsAsync(
                new("cloud", TestUserIds.Of("mistyped-user")),
                Guid.NewGuid(),
                FactorResetScope.All,
                "operator:7"
            )
        );
        await using AuthenticationContext context = f.Factory.CreateDbContext();
        Assert.False(
            await context.Set<AuthenticationAccountRecord>().AnyAsync()
        );
        Assert.False(await context.Set<AuthenticationAuditRecord>().AnyAsync());
    }

    [Fact]
    public async Task ResetBumpsBothVersionsSoExistingSessionsAndRefreshFail()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant browser = await f.LoginAsync();
        SessionGrant native = await f.LoginAsync(SessionProfile.Native);
        await f.Base.Service.ResetFactorsAsync(
            f.Base.Subject,
            Guid.NewGuid(),
            FactorResetScope.All,
            "service.directory"
        );
        foreach (SessionGrant grant in new[] { browser, native })
        {
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.AuthenticateAsync(grant.AccessToken, f.Client(grant))
            );
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.RefreshAsync(
                    grant.RefreshToken,
                    InteractiveSessionService.NewRequestId(),
                    f.Client(grant)
                )
            );
        }
        SessionGrant fresh = await f.LoginAsync();
        await f.Sessions.AuthenticateAsync(fresh.AccessToken, f.Client(fresh));
    }

    [Fact]
    public async Task PartialScopeKeepsOtherFactorsAndClearsRecoveryWhenNoFactorIsLeft()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        await SeedAsync(f);
        await f.Service.ResetFactorsAsync(
            f.Subject,
            Guid.NewGuid(),
            FactorResetScope.Passkeys,
            "operator:7"
        );
        AuthenticationAccount account = (
            await f.Store.ReadAsync(f.Subject, default)
        )!;
        Assert.NotNull(account.Totp);
        Assert.Empty(account.Passkeys);
        Assert.Single(account.RecoveryHashes);
        await f.Service.ResetFactorsAsync(
            f.Subject,
            Guid.NewGuid(),
            FactorResetScope.Totp,
            "operator:7"
        );
        account = (await f.Store.ReadAsync(f.Subject, default))!;
        Assert.Null(account.Totp);
        Assert.Empty(account.RecoveryHashes);
    }

    [Fact]
    public async Task ResetOfDeviceKeysRemovesThemAndKeepsRecoveryWhileAFactorRemains()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationAccount seeded = await SeedAsync(f);
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    seeded with
                    {
                        DeviceKeys = [Key(f)],
                    },
                    seeded.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        Assert.True(
            await f.Service.ResetFactorsAsync(
                f.Subject,
                Guid.NewGuid(),
                FactorResetScope.DeviceKeys,
                "operator:7"
            )
        );
        AuthenticationAccount account = (
            await f.Store.ReadAsync(f.Subject, default)
        )!;
        Assert.Empty(account.DeviceKeys);
        Assert.NotNull(account.Totp);
        Assert.Equal(2, account.Passkeys.Length);
        Assert.Single(account.RecoveryHashes);
    }

    [Fact]
    public async Task ResetKeepsRecoveryWhileOnlyADeviceKeyIsLeftAndClearsItWithTheKey()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationAccount seeded = await SeedAsync(f);
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    seeded with
                    {
                        DeviceKeys = [Key(f)],
                    },
                    seeded.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        await f.Service.ResetFactorsAsync(
            f.Subject,
            Guid.NewGuid(),
            FactorResetScope.Totp | FactorResetScope.Passkeys,
            "operator:7"
        );
        AuthenticationAccount account = (
            await f.Store.ReadAsync(f.Subject, default)
        )!;
        Assert.Null(account.Totp);
        Assert.Empty(account.Passkeys);
        Assert.Single(account.DeviceKeys);
        Assert.Single(account.RecoveryHashes);

        await f.Service.ResetFactorsAsync(
            f.Subject,
            Guid.NewGuid(),
            FactorResetScope.DeviceKeys,
            "operator:7"
        );
        account = (await f.Store.ReadAsync(f.Subject, default))!;
        Assert.Empty(account.DeviceKeys);
        Assert.Empty(account.RecoveryHashes);
    }

    [Fact]
    public async Task ResetOfEveryScopeRemovesTheDeviceKeysToo()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationAccount seeded = await SeedAsync(f);
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    seeded with
                    {
                        DeviceKeys = [Key(f)],
                    },
                    seeded.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        await f.Service.ResetFactorsAsync(
            f.Subject,
            Guid.NewGuid(),
            FactorResetScope.All,
            "operator:7"
        );
        AuthenticationAccount account = (
            await f.Store.ReadAsync(f.Subject, default)
        )!;
        Assert.Empty(account.DeviceKeys);
        Assert.Null(account.Totp);
        Assert.Empty(account.Passkeys);
        Assert.Empty(account.RecoveryHashes);
    }

    [Fact]
    public async Task ResetRejectsInvalidInputBeforeTouchingTheStore()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        // The service names its own parameters; the store would name reset.
        Assert.Equal(
            "eventId",
            (
                await Assert.ThrowsAsync<ArgumentException>(() =>
                    f.Service.ResetFactorsAsync(
                        f.Subject,
                        Guid.Empty,
                        FactorResetScope.All,
                        "operator:7"
                    )
                )
            ).ParamName
        );
        Assert.Equal(
            "scope",
            (
                await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                    f.Service.ResetFactorsAsync(
                        f.Subject,
                        Guid.NewGuid(),
                        FactorResetScope.None,
                        "operator:7"
                    )
                )
            ).ParamName
        );
        Assert.Equal(
            "scope",
            (
                await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                    f.Service.ResetFactorsAsync(
                        f.Subject,
                        Guid.NewGuid(),
                        (FactorResetScope)16,
                        "operator:7"
                    )
                )
            ).ParamName
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Service.ResetFactorsAsync(
                f.Subject,
                Guid.NewGuid(),
                FactorResetScope.All,
                "ops@example.com"
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Service.ResetFactorsAsync(
                new("other-authority", TestUserIds.Of("user-1")),
                Guid.NewGuid(),
                FactorResetScope.All,
                "operator:7"
            )
        );
        await using AuthenticationContext context = f.Factory.CreateDbContext();
        Assert.False(
            await context.Set<AuthenticationAccountRecord>().AnyAsync()
        );
    }

    [Fact]
    public async Task ResetBetweenReadAndCommitMakesConcurrentRemovalAndEnrollmentFail()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        (AuthenticationAccount seeded, string secret) =
            await SeedWithSecretAsync(f);
        await f.ElevateAsync(secret);
        var racing = new ResetBeforeCommitStore(f.Store, f.Subject);
        StrongAuthenticationService service = Service(f, racing);
        StrongAuthenticationException removal =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.RemoveFactorAsync("key-1")
            );
        Assert.Equal("Authentication.Conflict", removal.Code);
        AuthenticationAccount reset = (
            await f.Store.ReadAsync(f.Subject, default)
        )!;
        Assert.Empty(reset.Passkeys);
        Assert.Null(reset.Totp);
        Assert.Equal(seeded.CredentialVersion + 1, reset.CredentialVersion);

        f.Authority.Actor = f.Authority.Actor with
        {
            SecurityVersion = reset.SecurityVersion,
            AuthenticatedAt = f.Clock.GetUtcNow(),
            Assurance = AuthenticationAssurance.Primary,
        };
        TotpEnrollment pending = await f.Service.BeginTotpEnrollmentAsync(
            "Phone"
        );
        racing.Arm();
        StrongAuthenticationException enrollment =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompleteTotpEnrollmentAsync(
                    pending.ChallengeId,
                    f.Code(pending.SharedSecret)
                )
            );
        Assert.Equal("Authentication.Conflict", enrollment.Code);
        Assert.Null((await f.Store.ReadAsync(f.Subject, default))!.Totp);
    }

    [Fact]
    public async Task EnrollmentStartedBeforeResetIsFencedByTheResetEpoch()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        f.Authority.Policy = f.Authority.Policy with
        {
            RequireEnrolledFactor = false,
        };
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    AuthenticationRules.Empty(f.Subject),
                    -1,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Authentication.SubjectInitialized"
                ),
                default
            )
        );
        TotpEnrollment pending = await f.Service.BeginTotpEnrollmentAsync(
            "Phone"
        );
        await f.Service.ResetFactorsAsync(
            f.Subject,
            Guid.NewGuid(),
            FactorResetScope.All,
            "operator:7"
        );
        f.Authority.Actor = f.Authority.Actor with
        {
            SecurityVersion = (
                await f.Store.ReadAsync(f.Subject, default)
            )!.SecurityVersion,
        };
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Service.CompleteTotpEnrollmentAsync(
                    pending.ChallengeId,
                    f.Code(pending.SharedSecret)
                )
            );
        Assert.Equal("Authentication.InvalidProof", error.Code);
        Assert.Null((await f.Store.ReadAsync(f.Subject, default))!.Totp);
    }

    [Fact]
    public async Task SummariesReadEveryUserInOneCommandWithoutDecrypting()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationAccount seeded = await SeedAsync(f);
        for (int index = 2; index <= 60; index++)
        {
            AuthenticationSubject subject = new(
                "cloud",
                TestUserIds.Of("user-" + index)
            );
            AuthenticationAccount empty = AuthenticationRules.Empty(subject);
            Assert.True(
                await f.Store.TryCommitAsync(
                    new(
                        index % 2 == 0
                            ? empty with
                            {
                                Totp = new(
                                    "t" + index,
                                    "Phone",
                                    "secret",
                                    0,
                                    f.Clock.GetUtcNow()
                                ),
                                CredentialVersion = index,
                            }
                            : empty,
                        -1,
                        null,
                        f.Clock.GetUtcNow(),
                        1,
                        "Test.Seeded"
                    ),
                    default
                )
            );
        }
        var commands = new CommandCounter();
        var protector = new CountingProtector(f.StateProtector);
        var store = new EfStrongAuthenticationStore<AuthenticationContext>(
            new StrongAuthenticationTests.AuthenticationFactory(
                new DbContextOptionsBuilder<AuthenticationContext>()
                    .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                    .AddInterceptors(commands)
                    .Options
            ),
            protector
        );
        Guid[] users =
        [
            TestUserIds.Of("user-1"),
            .. Enumerable
                .Range(2, 59)
                .Select(index => TestUserIds.Of("user-" + index)),
            TestUserIds.Of("missing"),
            TestUserIds.Of("user-1"),
        ];
        IReadOnlyList<AuthenticationFactorSummary> summaries =
            await store.ReadFactorSummariesAsync("cloud", users, default);
        Assert.Equal(1, commands.Count);
        Assert.Equal(0, protector.Unprotected);
        Assert.Equal(61, summaries.Count);
        Assert.Equal(
            new AuthenticationFactorSummary(
                TestUserIds.Of("user-1"),
                true,
                2,
                true,
                seeded.CredentialVersion
            ),
            summaries[0]
        );
        Assert.Equal(
            new AuthenticationFactorSummary(
                TestUserIds.Of("user-4"),
                true,
                0,
                false,
                4
            ),
            Assert.Single(summaries, value =>
                value.UserId == TestUserIds.Of("user-4")
            )
        );
        Assert.Equal(
            new AuthenticationFactorSummary(
                TestUserIds.Of("user-5"),
                false,
                0,
                false,
                0
            ),
            Assert.Single(summaries, value =>
                value.UserId == TestUserIds.Of("user-5")
            )
        );
        Assert.Equal(
            new AuthenticationFactorSummary(
                TestUserIds.Of("missing"),
                false,
                0,
                false,
                0
            ),
            summaries[^1]
        );

        await f.Service.ResetFactorsAsync(
            f.Subject,
            Guid.NewGuid(),
            FactorResetScope.All,
            "operator:7"
        );
        Assert.Equal(
            new AuthenticationFactorSummary(
                TestUserIds.Of("user-1"),
                false,
                0,
                false,
                seeded.CredentialVersion + 1
            ),
            Assert.Single(
                await store.ReadFactorSummariesAsync(
                    "cloud",
                    [TestUserIds.Of("user-1")],
                    default
                )
            )
        );
        Assert.Equal(0, protector.Unprotected);
    }

    [Fact]
    public async Task SummaryBatchesAreBoundedAndValidated()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        Guid[] limit =
        [
            .. Enumerable
                .Range(0, AuthenticationFactorSummary.MaximumBatchSize)
                .Select(index => TestUserIds.Of("u" + index)),
        ];
        Assert.Equal(
            500,
            (
                await f.Store.ReadFactorSummariesAsync(
                    "cloud",
                    [.. limit, .. limit],
                    default
                )
            ).Count
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            f.Store.ReadFactorSummariesAsync(
                "cloud",
                [.. limit, TestUserIds.Of("u500")],
                default
            )
        );
        Assert.Empty(
            await f.Store.ReadFactorSummariesAsync("cloud", [], default)
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Store.ReadFactorSummariesAsync("cloud", [Guid.Empty], default)
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Store.ReadFactorSummariesAsync(
                "",
                [TestUserIds.Of("user-1")],
                default
            )
        );
    }

    [Fact]
    public async Task LegacyRowsAreSummarizedByDecryptingUntilBackfilledAndDriftIsRepaired()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationAccount seeded = await SeedAsync(f);
        await using (
            AuthenticationContext context = f.Factory.CreateDbContext()
        )
        {
            await context
                .Set<AuthenticationAccountRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.HasTotp, (bool?)null)
                        .SetProperty(row => row.PasskeyCount, (int?)null)
                        .SetProperty(row => row.HasRecovery, (bool?)null)
                        .SetProperty(row => row.CredentialVersion, (long?)null)
                );
        }
        var protector = new CountingProtector(f.StateProtector);
        var store = new EfStrongAuthenticationStore<AuthenticationContext>(
            f.Factory,
            protector
        );
        var expected = new AuthenticationFactorSummary(
            TestUserIds.Of("user-1"),
            true,
            2,
            true,
            seeded.CredentialVersion
        );
        Assert.Equal(
            expected,
            Assert.Single(
                await store.ReadFactorSummariesAsync(
                    "cloud",
                    [TestUserIds.Of("user-1")],
                    default
                )
            )
        );
        Assert.Equal(1, protector.Unprotected);
        Assert.Equal(1, await store.CountPendingFactorSummariesAsync(default));
        Assert.Equal(1, await store.BackfillFactorSummariesAsync(100, default));
        Assert.Equal(0, await store.BackfillFactorSummariesAsync(100, default));
        Assert.Equal(0, await store.CountPendingFactorSummariesAsync(default));
        int decrypted = protector.Unprotected;
        Assert.Equal(
            expected,
            Assert.Single(
                await store.ReadFactorSummariesAsync(
                    "cloud",
                    [TestUserIds.Of("user-1")],
                    default
                )
            )
        );
        Assert.Equal(decrypted, protector.Unprotected);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            store.BackfillFactorSummariesAsync(0, default)
        );

        // A 0.21.x node still running inserts accounts without a summary:
        // the backfill's earlier 0 no longer holds; the count shows them.
        string[] backfilled;
        await using (
            AuthenticationContext context = f.Factory.CreateDbContext()
        )
        {
            backfilled = await context
                .Set<AuthenticationAccountRecord>()
                .Select(row => row.Key)
                .ToArrayAsync();
        }
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    AuthenticationRules.Empty(
                        new("cloud", TestUserIds.Of("user-2"))
                    ),
                    -1,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Authentication.SubjectInitialized"
                ),
                default
            )
        );
        await using (
            AuthenticationContext context = f.Factory.CreateDbContext()
        )
        {
            await context
                .Set<AuthenticationAccountRecord>()
                .Where(row => !backfilled.Contains(row.Key))
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.HasTotp, (bool?)null)
                        .SetProperty(row => row.PasskeyCount, (int?)null)
                        .SetProperty(row => row.HasRecovery, (bool?)null)
                        .SetProperty(row => row.CredentialVersion, (long?)null)
                );
        }
        Assert.Equal(1, await store.CountPendingFactorSummariesAsync(default));
        Assert.Equal(1, await store.BackfillFactorSummariesAsync(100, default));
        Assert.Equal(0, await store.CountPendingFactorSummariesAsync(default));

        // One empty column is enough to count and backfill the row.
        await using (
            AuthenticationContext context = f.Factory.CreateDbContext()
        )
        {
            await context
                .Set<AuthenticationAccountRecord>()
                .Where(row => backfilled.Contains(row.Key))
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.PasskeyCount, (int?)null)
                );
        }
        Assert.Equal(1, await store.CountPendingFactorSummariesAsync(default));
        Assert.Equal(1, await store.BackfillFactorSummariesAsync(100, default));
        Assert.Equal(0, await store.CountPendingFactorSummariesAsync(default));
        Assert.Equal(
            expected,
            Assert.Single(
                await store.ReadFactorSummariesAsync(
                    "cloud",
                    [TestUserIds.Of("user-1")],
                    default
                )
            )
        );

        await using (
            AuthenticationContext context = f.Factory.CreateDbContext()
        )
        {
            await context
                .Set<AuthenticationAccountRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.HasTotp, (bool?)false)
                );
        }
        // Mixed-version writers can leave stale columns; the account stays
        // usable and the next write from this version repairs them.
        Assert.NotNull(await f.Store.ReadAsync(f.Subject, default));
        await f.Service.ResetFactorsAsync(
            f.Subject,
            Guid.NewGuid(),
            FactorResetScope.Passkeys,
            "operator:7"
        );
        Assert.Equal(
            expected with
            {
                PasskeyCount = 0,
                CredentialVersion = seeded.CredentialVersion + 1,
            },
            Assert.Single(
                await f.Store.ReadFactorSummariesAsync(
                    "cloud",
                    [TestUserIds.Of("user-1")],
                    default
                )
            )
        );
    }

    [Fact]
    public async Task ClearingRecomputesSummariesLeftStaleByAnOlderWriter()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationAccount seeded = await SeedAsync(f);
        // A 0.21.x node rewrites the payload and leaves the columns as they were.
        await using (
            AuthenticationContext context = f.Factory.CreateDbContext()
        )
        {
            AuthenticationAccountRecord row = await context
                .Set<AuthenticationAccountRecord>()
                .SingleAsync();
            row.ProtectedPayload = f.StateProtector.Protect(
                "account:" + row.Key,
                System.Text.Json.JsonSerializer.Serialize(
                    seeded with
                    {
                        Passkeys = [],
                    }
                )
            );
            await context.SaveChangesAsync();
        }
        foreach (string user in new[] { "user-2", "user-3" })
        {
            Assert.True(
                await f.Store.TryCommitAsync(
                    new(
                        AuthenticationRules.Empty(
                            new("cloud", TestUserIds.Of(user))
                        ),
                        -1,
                        null,
                        f.Clock.GetUtcNow(),
                        1,
                        "Authentication.SubjectInitialized"
                    ),
                    default
                )
            );
        }
        Assert.Equal(
            2,
            Assert
                .Single(
                    await f.Store.ReadFactorSummariesAsync(
                        "cloud",
                        [TestUserIds.Of("user-1")],
                        default
                    )
                )
                .PasskeyCount
        );
        Assert.Equal(
            0,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
        Assert.Equal(
            0,
            await f.Store.BackfillFactorSummariesAsync(100, default)
        );

        // Two batches of at most two keys cover the three rows.
        string? first = await f.Store.ClearFactorSummariesAsync(
            null,
            2,
            default
        );
        Assert.NotNull(first);
        Assert.Equal(
            2,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
        string? second = await f.Store.ClearFactorSummariesAsync(
            first,
            2,
            default
        );
        Assert.NotNull(second);
        Assert.Null(
            await f.Store.ClearFactorSummariesAsync(second, 2, default)
        );
        Assert.Equal(
            3,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
        foreach (int invalid in new[] { 0, 1001 })
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                f.Store.ClearFactorSummariesAsync(null, invalid, default)
            );
        }
        Assert.Equal(
            new AuthenticationFactorSummary(
                TestUserIds.Of("user-1"),
                true,
                0,
                true,
                seeded.CredentialVersion
            ),
            Assert.Single(
                await f.Store.ReadFactorSummariesAsync(
                    "cloud",
                    [TestUserIds.Of("user-1")],
                    default
                )
            )
        );
        Assert.Equal(
            3,
            await f.Store.BackfillFactorSummariesAsync(100, default)
        );
        Assert.Equal(
            0,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
        Assert.Equal(
            new AuthenticationFactorSummary(
                TestUserIds.Of("user-1"),
                true,
                0,
                true,
                seeded.CredentialVersion
            ),
            Assert.Single(
                await f.Store.ReadFactorSummariesAsync(
                    "cloud",
                    [TestUserIds.Of("user-1")],
                    default
                )
            )
        );
    }

    [Fact]
    public async Task FactorSummaryBatchesAcceptOneAndAThousandRows()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();

        Assert.Equal(0, await f.Store.BackfillFactorSummariesAsync(1, default));
        Assert.Equal(
            0,
            await f.Store.BackfillFactorSummariesAsync(1000, default)
        );
        Assert.Equal(
            new FactorKeyRingProbe(0, 0),
            await f.Store.ProbeKeyRingAsync(1, default)
        );
        Assert.Null(
            await f.Store.ClearFactorSummariesAsync(null, 1000, default)
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            f.Store.BackfillFactorSummariesAsync(1001, default)
        );
    }

    [Fact]
    public async Task KeyRingProbeSamplesPayloadsAndAnEmptyTableReportsZero()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        Assert.Equal(
            new FactorKeyRingProbe(0, 0),
            await f.Store.ProbeKeyRingAsync(10, default)
        );
        Assert.Null(await f.Store.ClearFactorSummariesAsync(null, 10, default));
        await SeedAsync(f);
        await InitializeUsersAsync(f, "user-2", "user-3");
        FactorKeyRingProbe probe = await f.Store.ProbeKeyRingAsync(2, default);
        Assert.Equal(new FactorKeyRingProbe(2, 0), probe);
        Assert.True(probe.Succeeded);
        Assert.Equal(
            new FactorKeyRingProbe(3, 0),
            await f.Store.ProbeKeyRingAsync(1000, default)
        );
        foreach (int invalid in new[] { 0, 1001 })
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                f.Store.ProbeKeyRingAsync(invalid, default)
            );
        }
    }

    [Fact]
    public async Task ClearingRefusesWhenTheKeyRingCannotDecryptAccounts()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        await SeedAsync(f);
        await InitializeUsersAsync(f, "user-2", "user-3");
        // A host pointed at another key directory gets a fresh key ring.
        var other = new EfStrongAuthenticationStore<AuthenticationContext>(
            f.Factory,
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            )
        );
        FactorKeyRingProbe probe = await other.ProbeKeyRingAsync(10, default);
        Assert.Equal(new FactorKeyRingProbe(3, 3), probe);
        Assert.False(probe.Succeeded);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            other.ClearFactorSummariesAsync(null, 2, default)
        );
        string? first = await f.Store.ClearFactorSummariesAsync(
            null,
            1,
            default
        );
        Assert.NotNull(first);
        // A resumed walk is checked too, not only the first batch.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            other.ClearFactorSummariesAsync(first, 2, default)
        );
        Assert.Equal(
            1,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
        Assert.Equal(
            1,
            await f.Store.BackfillFactorSummariesAsync(100, default)
        );
        Assert.Equal(
            0,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
    }

    [Theory]
    [InlineData("%%%%")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task OneCorruptPayloadFailsTheProbeAndClearsNoRowOfItsBatch(
        string payload
    )
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        await SeedAsync(f);
        await InitializeUsersAsync(f, "user-2", "user-3");
        string corrupt = AuthenticationRules.SubjectKey(
            new("cloud", TestUserIds.Of("user-2"))
        );
        await using (
            AuthenticationContext context = f.Factory.CreateDbContext()
        )
        {
            AuthenticationAccountRecord row = await context
                .Set<AuthenticationAccountRecord>()
                .SingleAsync(value => value.Key == corrupt);
            row.ProtectedPayload = payload;
            await context.SaveChangesAsync();
        }
        Assert.Equal(
            new FactorKeyRingProbe(3, 1),
            await f.Store.ProbeKeyRingAsync(10, default)
        );
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                f.Store.ClearFactorSummariesAsync(null, 10, default)
            );
        Assert.Contains("1 of 3", error.Message);
        Assert.DoesNotContain(corrupt, error.Message);
        Assert.Equal(
            0,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
    }

    internal static async Task<AuthenticationAccount> SeedAsync(
        StrongAuthenticationTests.AuthenticationFixture f
    ) => (await SeedWithSecretAsync(f)).Account;

    internal static async Task<(
        AuthenticationAccount Account,
        string Secret
    )> SeedWithSecretAsync(StrongAuthenticationTests.AuthenticationFixture f)
    {
        TotpEnrollment enrollment = await f.EnrollTotpAsync();
        AuthenticationAccount account = (
            await f.Store.ReadAsync(f.Subject, default)
        )!;
        AuthenticationAccount changed = account with
        {
            Passkeys = [Passkey(f, "key-1"), Passkey(f, "key-2")],
            RecoveryHashes = [AuthenticationRules.Hash("recovery")],
        };
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    changed,
                    account.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        f.Clock.Advance();
        return (
            (await f.Store.ReadAsync(f.Subject, default))!,
            enrollment.SharedSecret
        );
    }

    private static async Task InitializeUsersAsync(
        StrongAuthenticationTests.AuthenticationFixture f,
        params string[] users
    )
    {
        foreach (string user in users)
        {
            Assert.True(
                await f.Store.TryCommitAsync(
                    new(
                        AuthenticationRules.Empty(
                            new("cloud", TestUserIds.Of(user))
                        ),
                        -1,
                        null,
                        f.Clock.GetUtcNow(),
                        1,
                        "Authentication.SubjectInitialized"
                    ),
                    default
                )
            );
        }
    }

    private static DeviceKeyCredential Key(
        StrongAuthenticationTests.AuthenticationFixture f
    ) =>
        new(
            "QgYThLcNFDazubfCXnW3g8Id28fdxm-X9QZ5AukPCbQ",
            "iPhone",
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAELH4VE0DyE_Adx6AzVN20K8hiZWg2QiXARl8ShH81yYAs0twGo12qFQVQ6ir3iYceQ2Tm6-juMgkICfRk1U_4Xw",
            "ES256",
            "ios",
            f.Clock.GetUtcNow()
        );

    private static PasskeyCredential Passkey(
        StrongAuthenticationTests.AuthenticationFixture f,
        string id
    ) =>
        new(
            id,
            "Key " + id,
            "public",
            f.Clock.GetUtcNow(),
            0,
            [],
            true,
            false,
            false,
            "attestation",
            "client-data"
        );

    private static StrongAuthenticationService Service(
        StrongAuthenticationTests.AuthenticationFixture f,
        IStrongAuthenticationStore store
    ) =>
        new(
            store,
            f.Authority,
            Microsoft.Extensions.Options.Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = f.Subject.Authority,
                    Issuer = "Test product",
                    Methods =
                        StrongAuthenticationMethods.Totp
                        | StrongAuthenticationMethods.Recovery
                        | StrongAuthenticationMethods.Passkey,
                }
            ),
            f.Clock
        );

    // Runs one trusted reset after the service has read the account and
    // before its commit, the window a concurrent operator reset can hit.
    private sealed class ResetBeforeCommitStore(
        IStrongAuthenticationStore inner,
        AuthenticationSubject subject
    ) : IStrongAuthenticationStore
    {
        private bool _armed = true;

        public void Arm() => _armed = true;

        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject value,
            CancellationToken cancellationToken
        ) => inner.ReadAsync(value, cancellationToken);

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) =>
            inner.FindByPasskeyAsync(
                authority,
                credentialId,
                cancellationToken
            );

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => inner.CreateChallengeAsync(challenge, cancellationToken);

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => inner.ReadChallengeAsync(challengeId, cancellationToken);

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            inner.TryReserveAttemptAsync(
                challenge,
                now,
                maximumAttempts,
                cancellationToken
            );

        public async Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        )
        {
            if (_armed)
            {
                _armed = false;
                await inner.ResetFactorsAsync(
                    new(
                        subject,
                        Guid.NewGuid(),
                        FactorResetScope.All,
                        "operator:race",
                        commit.Now
                    ),
                    cancellationToken
                );
            }
            return await inner.TryCommitAsync(commit, cancellationToken);
        }

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            inner.RegisterFailureAsync(
                challenge,
                now,
                maximumAttempts,
                cancellationToken
            );
    }

    private sealed class CommandCounter
        : Microsoft.EntityFrameworkCore.Diagnostics.DbCommandInterceptor
    {
        private int _count;

        public int Count => _count;

        public override ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<System.Data.Common.DbDataReader>> ReaderExecutingAsync(
            System.Data.Common.DbCommand command,
            Microsoft.EntityFrameworkCore.Diagnostics.CommandEventData eventData,
            Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<System.Data.Common.DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _count);
            return base.ReaderExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }

        public override ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int>> NonQueryExecutingAsync(
            System.Data.Common.DbCommand command,
            Microsoft.EntityFrameworkCore.Diagnostics.CommandEventData eventData,
            Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _count);
            return base.NonQueryExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }

        public override ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<object>> ScalarExecutingAsync(
            System.Data.Common.DbCommand command,
            Microsoft.EntityFrameworkCore.Diagnostics.CommandEventData eventData,
            Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<object> result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _count);
            return base.ScalarExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }

    private sealed class CountingProtector(IAuthenticationStateProtector inner)
        : IAuthenticationStateProtector
    {
        private int _unprotected;

        public int Unprotected => _unprotected;

        public string Protect(string purpose, string plaintext) =>
            inner.Protect(purpose, plaintext);

        public string Unprotect(string purpose, string protectedValue)
        {
            Interlocked.Increment(ref _unprotected);
            return inner.Unprotect(purpose, protectedValue);
        }
    }
}
