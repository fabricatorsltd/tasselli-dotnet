using System.Security.Cryptography;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.AspNetCore;
using Fabricators.Authentication.EntityFrameworkCore;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed class StrongAuthenticationTests
{
    private const string VectorSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    [Theory]
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1111111111L, "14050471")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    [InlineData(20000000000L, "65353130")]
    public void TotpMatchesPublishedRfc6238Vectors(
        long seconds,
        string expected
    )
    {
        Assert.Equal(expected, Totp.Compute(VectorSecret, seconds / 30, 8));
    }

    [Fact]
    public void TotpWindowAndReplayCursorAreExplicit()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        long step = now.ToUnixTimeSeconds() / 30;
        string code = Totp.Compute(VectorSecret, step);
        Assert.Equal(step, Totp.Verify(VectorSecret, code, now, step - 1));
        Assert.Null(Totp.Verify(VectorSecret, code, now, step));
        Assert.Null(Totp.Verify(VectorSecret, code, now.AddSeconds(90), -1));
        Assert.Null(Totp.Verify(VectorSecret, "12345", now, -1));
        Assert.Throws<ArgumentException>(() =>
            Totp.Compute(VectorSecret, step, 6, HashAlgorithmName.MD5)
        );
    }

    [Fact]
    public async Task TotpEnrollmentVerificationAndOneUseRedemptionPersistEncrypted()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await using (
            AuthenticationContext context = fixture.Factory.CreateDbContext()
        )
        {
            AuthenticationAccountRecord row = await context
                .Set<AuthenticationAccountRecord>()
                .SingleAsync();
            Assert.DoesNotContain(
                enrollment.SharedSecret,
                row.ProtectedPayload
            );
            Assert.DoesNotContain("Totp", row.ProtectedPayload);
            Assert.Equal(1, row.SecurityVersion);
        }
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteTotpEnrollmentAsync(
                enrollment.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
        fixture.Clock.Advance();
        AuthenticationOptions challenge =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );
        Assert.Equal(AuthenticationAssurance.MultiFactor, ticket.Assurance);
        VerifiedAuthentication proof = await fixture.Service.RedeemAsync(
            ticket.Token,
            fixture.Subject,
            AuthenticationPurpose.StepUp
        );
        Assert.Equal(1, proof.SecurityVersion);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RedeemAsync(
                ticket.Token,
                fixture.Subject,
                AuthenticationPurpose.StepUp
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
    }

    [Fact]
    public async Task RequiredPrimaryBindingPurposeFreshnessAndRealmCannotBeBypassed()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Clock.Advance();
        AuthenticationOptions challenge =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationActor original = fixture.Authority.Actor;
        fixture.Authority.Actor = original with
        {
            Assurance = AuthenticationAssurance.None,
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
        fixture.Authority.Actor = original with
        {
            SessionBinding = "another-client",
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
        fixture.Authority.Actor = original;
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret),
                AuthenticationPurpose.Login
            )
        );
        fixture.Authority.Actor = original with
        {
            Subject = new("another-authority", "user"),
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.ListFactorsAsync()
        );
        fixture.Authority.Actor = original with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow().AddHours(-1),
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.BeginTotpEnrollmentAsync("Device")
        );
        fixture.Authority.Actor = original;
        fixture.Clock.Advance(TimeSpan.FromMinutes(4));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
    }

    [Fact]
    public async Task DisabledMethodsRejectDirectCallsAndPreviouslyIssuedTickets()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        StrongAuthenticationService disabled = fixture.CreateService(
            StrongAuthenticationMethods.None
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            disabled.BeginTotpEnrollmentAsync("Device")
        );
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Clock.Advance();
        AuthenticationOptions challenge =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            Methods = StrongAuthenticationMethods.None,
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RedeemAsync(
                ticket.Token,
                fixture.Subject,
                AuthenticationPurpose.StepUp
            )
        );
    }

    [Fact]
    public async Task ParallelChallengesCannotConsumeTheSameTotpStep()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Clock.Advance();
        AuthenticationOptions first =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationOptions second =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        string code = fixture.Code(enrollment.SharedSecret);
        bool[] results = await Task.WhenAll(
            new[] { first, second }.Select(challenge =>
                Task.Run(async () =>
                {
                    try
                    {
                        await fixture.Service.CompleteVerificationAsync(
                            challenge.ChallengeId,
                            code
                        );
                        return true;
                    }
                    catch (StrongAuthenticationException)
                    {
                        return false;
                    }
                })
            )
        );
        Assert.Single(results, success => success);
    }

    [Fact]
    public async Task AttemptReservationSerializesGuessesAndEnforcesTheBudget()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment =
            await fixture.Service.BeginTotpEnrollmentAsync("Device");
        AuthenticationChallenge challenge = (
            await fixture.Store.ReadChallengeAsync(
                enrollment.ChallengeId,
                default
            )
        )!;
        AuthenticationChallenge?[] reservations = await Task.WhenAll(
            Enumerable
                .Range(0, 12)
                .Select(_ =>
                    Task.Run(() =>
                        fixture.Store.TryReserveAttemptAsync(
                            challenge,
                            fixture.Clock.GetUtcNow(),
                            3,
                            default
                        )
                    )
                )
        );
        AuthenticationChallenge reserved = Assert.Single(
            reservations,
            value => value is not null
        )!;
        Assert.Null(
            await fixture.Store.ReadChallengeAsync(challenge.Id, default)
        );
        await fixture.Store.RegisterFailureAsync(
            reserved,
            fixture.Clock.GetUtcNow(),
            3,
            default
        );
        for (int attempt = 1; attempt < 3; attempt++)
        {
            AuthenticationChallenge current = (
                await fixture.Store.ReadChallengeAsync(challenge.Id, default)
            )!;
            AuthenticationChallenge lease = (
                await fixture.Store.TryReserveAttemptAsync(
                    current,
                    fixture.Clock.GetUtcNow(),
                    3,
                    default
                )
            )!;
            await fixture.Store.RegisterFailureAsync(
                lease,
                fixture.Clock.GetUtcNow(),
                3,
                default
            );
        }
        AuthenticationChallenge exhausted = (
            await fixture.Store.ReadChallengeAsync(challenge.Id, default)
        )!;
        Assert.Equal(3, exhausted.Attempts);
        Assert.Null(
            await fixture.Store.TryReserveAttemptAsync(
                exhausted,
                fixture.Clock.GetUtcNow(),
                3,
                default
            )
        );
        await using AuthenticationContext read =
            fixture.Factory.CreateDbContext();
        Assert.Equal(
            3,
            await read.Set<AuthenticationAuditRecord>().CountAsync()
        );
    }

    [Fact]
    public async Task AuditFailureRollsBackAccountAndChallengeConsumption()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment =
            await fixture.Service.BeginTotpEnrollmentAsync("Device");
        fixture.Failure.Enabled = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Service.CompleteTotpEnrollmentAsync(
                enrollment.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
        Assert.Null(await fixture.Store.ReadAsync(fixture.Subject, default));
        await using AuthenticationContext read =
            fixture.Factory.CreateDbContext();
        AuthenticationChallengeRecord row =
            await read.Set<AuthenticationChallengeRecord>().SingleAsync();
        Assert.Null(row.ConsumedUtcTicks);
        Assert.NotNull(row.ClaimHash); // Reservation remains burned after an uncertain failure.
        Assert.Empty(await read.Set<AuthenticationAuditRecord>().ToListAsync());
        fixture.Failure.Enabled = false;
        await fixture.EnrollTotpAsync(); // Recovery starts a fresh ceremony.
    }

    [Fact]
    public async Task RecoveryCodesAreHashedOneUseAndCannotSatisfyMfaPolicy()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await fixture.ElevateAsync(enrollment.SharedSecret);
        string[] codes =
        [
            .. await fixture.Service.RegenerateRecoveryCodesAsync(),
        ];
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.DoesNotContain(codes[0], account.RecoveryHashes);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RequireCurrentAssuranceAsync()
        );
        AuthenticationOptions denied =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery
            );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                denied.ChallengeId,
                codes[0]
            )
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
        };
        AuthenticationOptions accepted =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery
            );
        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                accepted.ChallengeId,
                codes[0]
            );
        Assert.Equal(AuthenticationAssurance.Recovery, ticket.Assurance);
        AuthenticationOptions replay =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery
            );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                replay.ChallengeId,
                codes[0]
            )
        );
    }

    [Fact]
    public async Task MandatoryFactorCannotBeRemovedAndCredentialEpochInvalidatesProofs()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await fixture.ElevateAsync(enrollment.SharedSecret);
        await fixture.Service.RequireCurrentAssuranceAsync();
        string id = (await fixture.Service.ListFactorsAsync()).Single().Id;
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RemoveFactorAsync(id)
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            RequireEnrolledFactor = false,
        };
        await fixture.Service.RemoveFactorAsync(id);
        Assert.Empty(await fixture.Service.ListFactorsAsync());
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RequireCurrentAssuranceAsync()
        );
    }

    [Fact]
    public async Task PasskeyOwnershipIsUniquePerAuthorityAndConflictRollsBack()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        var key = new PasskeyCredential(
            "credential",
            "Key",
            "public",
            fixture.Clock.GetUtcNow(),
            0,
            [],
            true,
            false,
            false,
            "attestation",
            "client-data"
        );
        AuthenticationAccount first = AuthenticationRules.Empty(
            fixture.Subject
        ) with
        {
            Passkeys = [key],
        };
        Assert.True(
            await fixture.Store.TryCommitAsync(
                new(
                    first,
                    -1,
                    null,
                    fixture.Clock.GetUtcNow(),
                    3,
                    "Test.Enrolled"
                ),
                default
            )
        );
        var other = new AuthenticationSubject(
            fixture.Subject.Authority,
            "other-user"
        );
        AuthenticationAccount second = AuthenticationRules.Empty(other) with
        {
            Passkeys = [key],
        };
        Assert.False(
            await fixture.Store.TryCommitAsync(
                new(
                    second,
                    -1,
                    null,
                    fixture.Clock.GetUtcNow(),
                    3,
                    "Test.Enrolled"
                ),
                default
            )
        );
        Assert.Null(await fixture.Store.ReadAsync(other, default));
        Assert.Equal(
            fixture.Subject,
            (
                await fixture.Store.FindByPasskeyAsync(
                    fixture.Subject.Authority,
                    key.Id,
                    default
                )
            )!.Subject
        );
        Assert.Null(
            await fixture.Store.FindByPasskeyAsync(
                "other-authority",
                key.Id,
                default
            )
        );
    }

    internal sealed class AuthenticationFixture : IAsyncDisposable
    {
        private readonly bool _postgres;
        public string Path { get; } =
            System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "foundation-auth-" + Guid.NewGuid().ToString("N") + ".db"
            );
        public AuthenticationSubject Subject { get; } = new("cloud", "user-1");
        public TestClock Clock { get; } = new();
        public AuditFailure Failure { get; } = new();
        public AuthenticationFactory Factory { get; }
        public EfStrongAuthenticationStore<AuthenticationContext> Store { get; }
        public IAuthenticationStateProtector StateProtector { get; } =
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            );
        public TestAuthority Authority { get; }
        public StrongAuthenticationService Service { get; }

        public AuthenticationFixture(bool postgres = false)
        {
            _postgres = postgres;
            var options = new DbContextOptionsBuilder<AuthenticationContext>();
            if (postgres)
            {
                string connection =
                    Environment.GetEnvironmentVariable(
                        "FOUNDATION_TEST_POSTGRES"
                    )
                    ?? throw new InvalidOperationException(
                        "A disposable PostgreSQL test server is required."
                    );
                var builder = new Npgsql.NpgsqlConnectionStringBuilder(
                    connection
                )
                {
                    Database =
                        "foundation_sessions_" + Guid.NewGuid().ToString("N"),
                    IncludeErrorDetail = false,
                };
                options.UseNpgsql(
                    builder.ConnectionString,
                    provider => provider.EnableRetryOnFailure()
                );
            }
            else
            {
                options.UseSqlite(
                    "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
                );
            }
            Factory = new(options.AddInterceptors(Failure).Options);
            Store = new(Factory, StateProtector);
            Authority = new(
                new(
                    Subject,
                    "protected-login-intent",
                    Clock.GetUtcNow(),
                    AuthenticationAssurance.Primary,
                    0
                )
            );
            Service = CreateService();
        }

        public StrongAuthenticationService CreateService(
            StrongAuthenticationMethods methods =
                StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery,
            IPasskeyVerifier? verifier = null
        ) =>
            new(
                Store,
                Authority,
                Options.Create(
                    new StrongAuthenticationOptions
                    {
                        Authority = Subject.Authority,
                        Issuer = "Test product",
                        Methods = methods,
                    }
                ),
                Clock,
                verifier
            );

        public async Task InitializeAsync()
        {
            await using AuthenticationContext context =
                Factory.CreateDbContext();
            await context.Database.EnsureCreatedAsync();
        }

        public string Code(string secret) =>
            Totp.Compute(secret, Clock.GetUtcNow().ToUnixTimeSeconds() / 30);

        public async Task<TotpEnrollment> EnrollTotpAsync()
        {
            TotpEnrollment enrollment = await Service.BeginTotpEnrollmentAsync(
                "Authenticator"
            );
            await Service.CompleteTotpEnrollmentAsync(
                enrollment.ChallengeId,
                Code(enrollment.SharedSecret)
            );
            return enrollment;
        }

        public async Task ElevateAsync(string secret)
        {
            Clock.Advance();
            AuthenticationOptions challenge =
                await Service.BeginVerificationAsync(
                    StrongAuthenticationMethods.Totp
                );
            AuthenticationTicket ticket =
                await Service.CompleteVerificationAsync(
                    challenge.ChallengeId,
                    Code(secret)
                );
            VerifiedAuthentication proof = await Service.RedeemAsync(
                ticket.Token,
                Subject,
                AuthenticationPurpose.StepUp
            );
            Authority.Actor = Authority.Actor with
            {
                AuthenticatedAt = proof.AuthenticatedAt,
                Assurance = proof.Assurance,
                SecurityVersion = proof.SecurityVersion,
            };
        }

        public async ValueTask DisposeAsync()
        {
            if (_postgres)
            {
                await using AuthenticationContext context =
                    Factory.CreateDbContext();
                await context.Database.EnsureDeletedAsync();
            }
            else
            {
                File.Delete(Path);
            }
        }
    }

    internal sealed class AuthenticationContext(
        DbContextOptions<AuthenticationContext> options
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
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionTokenConfiguration()
            );
        }
    }

    internal sealed class AuthenticationFactory(
        DbContextOptions<AuthenticationContext> options
    ) : IDbContextFactory<AuthenticationContext>
    {
        public AuthenticationContext CreateDbContext() => new(options);
    }

    internal sealed class AuditFailure : SaveChangesInterceptor
    {
        public bool Enabled { get; set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                Enabled
                && eventData
                    .Context!.ChangeTracker.Entries<AuthenticationAuditRecord>()
                    .Any()
            )
            {
                throw new InvalidOperationException("Injected audit failure.");
            }
            return ValueTask.FromResult(result);
        }
    }

    internal sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.FromUnixTimeSeconds(
            1_800_000_000
        );

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan? amount = null) =>
            _now += amount ?? TimeSpan.FromSeconds(30);
    }

    internal sealed class TestAuthority(AuthenticationActor actor)
        : IStrongAuthenticationAuthority
    {
        public AuthenticationActor Actor { get; set; } = actor;
        public AuthenticationPolicy Policy { get; set; } =
            new(
                StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Recovery
                    | StrongAuthenticationMethods.Passkey,
                AuthenticationAssurance.MultiFactor,
                true,
                true,
                TimeSpan.FromMinutes(10),
                "test-product"
            );

        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => Task.FromResult(Actor);

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor value,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) => Task.FromResult(Policy);
    }
}
