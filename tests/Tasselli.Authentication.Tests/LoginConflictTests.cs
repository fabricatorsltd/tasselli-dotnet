using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// Section 8.2: a commit that loses only to another completion or factor-usage
// write is retried; one that loses to a security write never mints a proof.
public sealed class LoginConflictTests
{
    private const string RecoveryCode = "0123456789ABCDEF0123456789ABCDEF";

    [Fact]
    public async Task PrimaryLoginRacingASessionStartSucceedsAfterRetry()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        await f.SeedAsync();
        SessionClient first = PasswordFixture.NewClient();
        PasswordLoginResult earlier = await f.LoginAsync(client: first);
        spy.Hook = () => StartAsync(f, earlier, first);
        int before = spy.VerifiedCommits;

        SessionClient second = PasswordFixture.NewClient();
        PasswordLoginResult login = await f.LoginAsync(client: second);

        Assert.Equal(PasswordLoginStatus.Succeeded, login.Status);
        Assert.Equal(2, spy.VerifiedCommits - before);
        await StartAsync(f, login, second);
    }

    [Fact]
    public async Task PrimaryLoginRacingAResetWithRevokeAllNeverYieldsAProof()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        await f.SeedAsync();
        spy.Hook = () =>
            f.Passwords.SetPasswordAsync(
                f.Subject,
                "another correct passphrase",
                "test:reset",
                FactorChangeSessionEffect.RevokeAll
            );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.LoginAsync()
            );

        Assert.Equal("Authentication.Conflict", error.Code);
        Assert.Equal(1, spy.VerifiedCommits);
        Assert.Empty((await f.AccountAsync()).Completions);
    }

    [Fact]
    public async Task ACommitLosingEveryAttemptAnswersConflictAtTheAttemptCap()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        await f.SeedAsync();
        f.Clock.Timestamp = 0;
        spy.Repeat = true;
        spy.Hook = () => TouchAsync(f);

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.LoginAsync()
            );

        Assert.Equal("Authentication.Conflict", error.Code);
        // The retry clock is frozen, so only the attempt cap can stop retries.
        Assert.Equal(32, spy.VerifiedCommits);
        Assert.Empty((await f.AccountAsync()).Completions);
    }

    [Fact]
    public async Task ConcurrentWritesStopTheRetriesAtTheTimeBudget()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        await f.SeedAsync();
        f.Clock.Timestamp = 0;
        spy.Repeat = true;
        spy.Hook = async () =>
        {
            await TouchAsync(f);
            f.Clock.Timestamp += f.Clock.TimestampFrequency;
        };

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.LoginAsync()
            );

        Assert.Equal("Authentication.Conflict", error.Code);
        // Each loss takes one second on the retry clock.
        Assert.Equal(5, spy.VerifiedCommits);
        Assert.Empty((await f.AccountAsync()).Completions);
    }

    [Fact]
    public async Task TotpCommitRacingASessionStartSucceedsAfterRetry()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        string secret = await SeedFactorsAsync(f);
        SessionClient first = PasswordFixture.NewClient();
        PasswordLoginResult earlier = await f.LoginAsync(client: first);
        await PrimaryActorAsync(f);
        using IServiceScope scope = f.NewScope();
        StrongAuthenticationService service = Service(scope);
        AuthenticationOptions challenge = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Totp,
            AuthenticationPurpose.Login
        );
        spy.Hook = () => StartAsync(f, earlier, first);
        int before = spy.VerifiedCommits;

        AuthenticationTicket ticket = await service.CompleteVerificationAsync(
            challenge.ChallengeId,
            Code(f, secret),
            AuthenticationPurpose.Login
        );

        Assert.Equal(AuthenticationAssurance.MultiFactor, ticket.Assurance);
        Assert.Equal(2, spy.VerifiedCommits - before);
        AuthenticationAccount account = await f.AccountAsync();
        Assert.Equal(Step(f), account.Totp!.LastAcceptedStep);
        Assert.Single(account.Completions);
    }

    [Fact]
    public async Task ATotpUseRacingARenameKeepsTheNewNameAndItsInstant()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        string secret = await SeedFactorsAsync(f);
        await PrimaryActorAsync(f);
        using IServiceScope scope = f.NewScope();
        using IServiceScope other = f.NewScope();
        AuthenticationOptions challenge = await Service(scope)
            .BeginVerificationAsync(
                StrongAuthenticationMethods.Totp,
                AuthenticationPurpose.Login
            );
        spy.Hook = () => Service(other).RenameFactorAsync("totp", "Tablet");

        await Service(scope)
            .CompleteVerificationAsync(
                challenge.ChallengeId,
                Code(f, secret),
                AuthenticationPurpose.Login
            );

        TotpCredential totp = (await f.AccountAsync()).Totp!;
        Assert.Equal("Tablet", totp.Name);
        Assert.Equal(f.Clock.GetUtcNow(), totp.LastUsedAt);
    }

    [Fact]
    public async Task ARenameRacingTheRemovalOfItsFactorIsAConflict()
    {
        var spy = new CommitSpy { Event = "Authentication.FactorRenamed" };
        await using PasswordFixture f = await FixtureAsync(spy);
        await SeedFactorsAsync(f);
        await PrimaryActorAsync(f);
        using IServiceScope scope = f.NewScope();
        spy.Hook = async () =>
        {
            AuthenticationAccount account = await f.AccountAsync();
            Assert.True(
                await f.Store.TryCommitAsync(
                    new(
                        account with
                        {
                            Totp = null,
                            SecurityVersion = account.SecurityVersion + 1,
                        },
                        account.Version,
                        null,
                        f.Clock.GetUtcNow(),
                        1,
                        "Test.Removed"
                    ),
                    default
                )
            );
        };

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                Service(scope).RenameFactorAsync("totp", "Tablet")
            );

        Assert.Equal("Authentication.Conflict", error.Code);
        Assert.Null((await f.AccountAsync()).Totp);
    }

    [Fact]
    public async Task OneTotpCodeOnTwoChallengesHasOneWinnerAndTheLoserGetsInvalidProof()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        string secret = await SeedFactorsAsync(f);
        await PrimaryActorAsync(f);
        using IServiceScope one = f.NewScope();
        using IServiceScope two = f.NewScope();
        AuthenticationOptions a = await Service(one)
            .BeginVerificationAsync(
                StrongAuthenticationMethods.Totp,
                AuthenticationPurpose.Login
            );
        AuthenticationOptions b = await Service(two)
            .BeginVerificationAsync(
                StrongAuthenticationMethods.Totp,
                AuthenticationPurpose.Login
            );
        string code = Code(f, secret);
        AuthenticationTicket? winner = null;
        spy.Hook = async () =>
            winner = await Service(two)
                .CompleteVerificationAsync(
                    b.ChallengeId,
                    code,
                    AuthenticationPurpose.Login
                );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                Service(one)
                    .CompleteVerificationAsync(
                        a.ChallengeId,
                        code,
                        AuthenticationPurpose.Login
                    )
            );

        Assert.Equal("Authentication.InvalidProof", error.Code);
        Assert.NotNull(winner);
        Assert.Single((await f.AccountAsync()).Completions);
    }

    [Fact]
    public async Task TotpStepsNThenNPlusOneBothSucceed()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        // Second 0 of a step: step N is the previous one, still in its grace.
        long seconds = f.Clock.GetUtcNow().ToUnixTimeSeconds();
        f.Clock.Advance(TimeSpan.FromSeconds((30 - seconds % 30) % 30));
        string secret = await SeedFactorsAsync(f);
        await PrimaryActorAsync(f);
        using IServiceScope one = f.NewScope();
        using IServiceScope two = f.NewScope();
        AuthenticationOptions later = await Service(one)
            .BeginVerificationAsync(
                StrongAuthenticationMethods.Totp,
                AuthenticationPurpose.Login
            );
        AuthenticationOptions earlier = await Service(two)
            .BeginVerificationAsync(
                StrongAuthenticationMethods.Totp,
                AuthenticationPurpose.Login
            );
        long step = Step(f) - 1;
        spy.Hook = () =>
            Service(two)
                .CompleteVerificationAsync(
                    earlier.ChallengeId,
                    Tasselli.Authentication.Totp.Compute(secret, step),
                    AuthenticationPurpose.Login
                );

        await Service(one)
            .CompleteVerificationAsync(
                later.ChallengeId,
                Tasselli.Authentication.Totp.Compute(secret, step + 1),
                AuthenticationPurpose.Login
            );

        AuthenticationAccount account = await f.AccountAsync();
        Assert.Equal(step + 1, account.Totp!.LastAcceptedStep);
        Assert.Equal(2, account.Completions.Length);
    }

    [Fact]
    public async Task ARecoveryCodeUsedTwiceConcurrentlySucceedsOnce()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        await SeedFactorsAsync(f);
        await PrimaryActorAsync(f);
        f.Authority.LoginAssurance = AuthenticationAssurance.Recovery;
        using IServiceScope one = f.NewScope();
        using IServiceScope two = f.NewScope();
        AuthenticationOptions a = await Service(one)
            .BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery,
                AuthenticationPurpose.Login
            );
        AuthenticationOptions b = await Service(two)
            .BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery,
                AuthenticationPurpose.Login
            );
        spy.Hook = () =>
            Service(two)
                .CompleteVerificationAsync(
                    b.ChallengeId,
                    RecoveryCode,
                    AuthenticationPurpose.Login
                );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                Service(one)
                    .CompleteVerificationAsync(
                        a.ChallengeId,
                        RecoveryCode,
                        AuthenticationPurpose.Login
                    )
            );

        Assert.Equal("Authentication.InvalidProof", error.Code);
        AuthenticationAccount account = await f.AccountAsync();
        Assert.Empty(account.RecoveryHashes);
        Assert.Single(account.Completions);
    }

    [Fact]
    public async Task TotpEnrollmentRacingASessionStartSucceedsButNotAPasswordSet()
    {
        var spy = new CommitSpy { Event = "Authentication.TotpEnrolled" };
        await using PasswordFixture f = await FixtureAsync(spy);
        await f.SeedAsync();
        SessionClient first = PasswordFixture.NewClient();
        PasswordLoginResult earlier = await f.LoginAsync(client: first);
        await PrimaryActorAsync(f);
        using IServiceScope scope = f.NewScope();
        StrongAuthenticationService service = Service(scope);
        TotpEnrollment enrollment = await service.BeginTotpEnrollmentAsync(
            "Authenticator"
        );
        spy.Hook = () => StartAsync(f, earlier, first);

        await service.CompleteTotpEnrollmentAsync(
            enrollment.ChallengeId,
            Code(f, enrollment.SharedSecret)
        );

        Assert.NotNull((await f.AccountAsync()).Totp);

        // A credential write between the read and the commit is never retried.
        var setter = new CommitSpy { Event = "Authentication.TotpEnrolled" };
        await using PasswordFixture g = await FixtureAsync(setter);
        await g.SeedAsync();
        await PrimaryActorAsync(g);
        using IServiceScope other = g.NewScope();
        TotpEnrollment second = await Service(other)
            .BeginTotpEnrollmentAsync("Authenticator");
        setter.Hook = () =>
            g.Passwords.SetPasswordAsync(
                g.Subject,
                "another correct passphrase",
                "test:set",
                FactorChangeSessionEffect.Preserve
            );
        Assert.Equal(
            "Authentication.Conflict",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    Service(other)
                        .CompleteTotpEnrollmentAsync(
                            second.ChallengeId,
                            Code(g, second.SharedSecret)
                        )
                )
            ).Code
        );
        Assert.Null((await g.AccountAsync()).Totp);
    }

    // A lost commit that nothing moved the account for is not retried: with
    // a challenge it was spent elsewhere, without one it is a conflict.
    [Fact]
    public async Task ATotpCommitLostWithTheAccountUnmovedIsInvalidProof()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        string secret = await SeedFactorsAsync(f);
        await PrimaryActorAsync(f);
        using IServiceScope scope = f.NewScope();
        StrongAuthenticationService service = Service(scope);
        AuthenticationOptions challenge = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Totp,
            AuthenticationPurpose.Login
        );
        spy.Lose = true;
        int before = spy.VerifiedCommits;

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompleteVerificationAsync(
                    challenge.ChallengeId,
                    Code(f, secret),
                    AuthenticationPurpose.Login
                )
            );

        Assert.Equal("Authentication.InvalidProof", error.Code);
        Assert.Equal(1, spy.VerifiedCommits - before);
        AuthenticationAccount account = await f.AccountAsync();
        Assert.Equal(0, account.Totp!.LastAcceptedStep);
        Assert.Empty(account.Completions);
    }

    [Fact]
    public async Task APrimaryLoginCommitLostWithTheAccountUnmovedIsAConflict()
    {
        var spy = new CommitSpy();
        await using PasswordFixture f = await FixtureAsync(spy);
        await f.SeedAsync();
        spy.Lose = true;

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.LoginAsync()
            );

        Assert.Equal("Authentication.Conflict", error.Code);
        Assert.Equal(1, spy.VerifiedCommits);
        Assert.Empty((await f.AccountAsync()).Completions);
    }

    // A passkey use that loses its commit to another use of the same
    // credential is retried only while the stored counter is still below the
    // asserted one, or both are 0, so a clone without a counter cannot ride
    // a counting use.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AClonedPasskeyWithoutACounterLosesOnlyToACountingUse(
        bool counting
    )
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        var spy = new CommitSpy { Inner = fixture.Store };
        var service = new StrongAuthenticationService(
            spy,
            fixture.Authority,
            Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = fixture.Subject.Authority,
                    Issuer = "Test product",
                    Methods = StrongAuthenticationMethods.Passkey,
                }
            ),
            fixture.Clock,
            PasskeyTests.Verifier(fixture, services)
        );
        using var device = new PasskeyTests.SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Phone"
        );
        using PasskeyTests.SoftwareAuthenticator clone = device.Clone(false);
        using PasskeyTests.SoftwareAuthenticator other = device.Clone(counting);
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Subject = null,
            Assurance = AuthenticationAssurance.None,
            AuthenticatedAt = null,
        };
        AuthenticationOptions first = await service.BeginPasskeyLoginAsync();
        AuthenticationOptions second = await service.BeginPasskeyLoginAsync();
        spy.Hook = () =>
            service.CompletePasskeyLoginAsync(
                second.ChallengeId,
                other.Assert(second.PublicKeyJson)
            );
        Task<AuthenticationTicket> Login() =>
            service.CompletePasskeyLoginAsync(
                first.ChallengeId,
                clone.Assert(first.PublicKeyJson)
            );

        if (counting)
        {
            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(Login);
            Assert.Equal("Authentication.InvalidProof", error.Code);
        }
        else
        {
            await Login();
        }

        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.Equal(
            counting ? 1u : 0u,
            Assert.Single(account.Passkeys).SignCount
        );
        Assert.Equal(counting ? 1 : 2, account.Completions.Length);
    }

    // Two counting clones asserting the same counter: the one that loses its
    // commit finds the stored counter equal, not below, and is refused.
    [Fact]
    public async Task TwoClonesAssertingTheSameCounterLeaveOneWinner()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        var spy = new CommitSpy { Inner = fixture.Store };
        var service = new StrongAuthenticationService(
            spy,
            fixture.Authority,
            Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = fixture.Subject.Authority,
                    Issuer = "Test product",
                    Methods = StrongAuthenticationMethods.Passkey,
                }
            ),
            fixture.Clock,
            PasskeyTests.Verifier(fixture, services)
        );
        using var device = new PasskeyTests.SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Phone"
        );
        using PasskeyTests.SoftwareAuthenticator clone = device.Clone(true);
        using PasskeyTests.SoftwareAuthenticator other = device.Clone(true);
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Subject = null,
            Assurance = AuthenticationAssurance.None,
            AuthenticatedAt = null,
        };
        AuthenticationOptions first = await service.BeginPasskeyLoginAsync();
        AuthenticationOptions second = await service.BeginPasskeyLoginAsync();
        spy.Hook = () =>
            service.CompletePasskeyLoginAsync(
                second.ChallengeId,
                other.Assert(second.PublicKeyJson)
            );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompletePasskeyLoginAsync(
                    first.ChallengeId,
                    clone.Assert(first.PublicKeyJson)
                )
            );

        Assert.Equal("Authentication.InvalidProof", error.Code);
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.Equal(1u, Assert.Single(account.Passkeys).SignCount);
        Assert.Single(account.Completions);
    }

    [Fact]
    public Task ParallelCorrectPasswordLoginsAllGetASession() =>
        ParallelPasswordLoginsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresParallelCorrectPasswordLoginsAllGetASession() =>
        ParallelPasswordLoginsAsync(postgres: true);

    [Fact]
    public Task ParallelFirstLoginsWithoutAnAccountRowAllGetASession() =>
        ParallelFirstLoginsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresParallelFirstLoginsWithoutAnAccountRowAllGetASession() =>
        ParallelFirstLoginsAsync(postgres: true);

    private static async Task ParallelPasswordLoginsAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
        await f.SeedAsync();
        // Ten racing logins must all succeed. The retry clock is frozen so a
        // slow server cannot spend the wall-clock budget; the attempt cap
        // still bounds the retries and the time budget has its own test.
        f.Clock.Timestamp = 0;

        SessionGrant[] grants = await Task.WhenAll(
            Enumerable
                .Range(0, 10)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        using IServiceScope scope = f.NewScope();
                        SessionClient client = PasswordFixture.NewClient();
                        PasswordLoginResult login = await scope
                            .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                            .VerifyLoginAsync(
                                new(
                                    "alice@example.com",
                                    PasswordFixture.Password,
                                    client
                                )
                            );
                        Assert.Equal(
                            PasswordLoginStatus.Succeeded,
                            login.Status
                        );
                        return await StartAsync(f, login, client);
                    })
                )
        );

        Assert.Equal(
            10,
            grants.Select(grant => grant.Session.Id).Distinct().Count()
        );
    }

    // The OIDC login shape: trusted host code mints a Login proof for a
    // subject that has no account row yet, so the first commits all insert.
    private static async Task ParallelFirstLoginsAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
        // Ten racing logins must all succeed. The retry clock is frozen so
        // a slow server cannot spend the wall-clock budget; the attempt cap
        // still bounds the retries and the time budget has its own test.
        f.Clock.Timestamp = 0;

        SessionGrant[] grants = await Task.WhenAll(
            Enumerable
                .Range(0, 10)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        using IServiceScope scope = f.NewScope();
                        SessionClient client = PasswordFixture.NewClient();
                        AuthenticationTicket proof = await scope
                            .ServiceProvider.GetRequiredService<AuthenticationActorScope>()
                            .RunAsAsync(
                                new AuthenticationActor(
                                    f.Subject,
                                    client.Binding,
                                    f.Clock.GetUtcNow(),
                                    AuthenticationAssurance.Primary,
                                    0
                                ),
                                () => Service(scope).CompletePrimaryLoginAsync()
                            );
                        return await f.Sessions.LoginWithInformationAsync(
                            f.Subject,
                            proof.Token,
                            InteractiveSessionService.NewRequestId(),
                            client,
                            null
                        );
                    })
                )
        );

        Assert.Equal(
            10,
            grants.Select(grant => grant.Session.Id).Distinct().Count()
        );
    }

    private static async Task<PasswordFixture> FixtureAsync(CommitSpy spy)
    {
        var f = new PasswordFixture(more: services =>
            services.AddSingleton<IStrongAuthenticationStore>(spy)
        );
        spy.Inner = f.Store;
        await f.InitializeAsync();
        return f;
    }

    private static StrongAuthenticationService Service(IServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<StrongAuthenticationService>();

    private static Task<SessionGrant> StartAsync(
        PasswordFixture f,
        PasswordLoginResult login,
        SessionClient client
    ) =>
        f.Sessions.LoginWithInformationAsync(
            f.Subject,
            login.Proof!.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null
        );

    // A write that moves only the account version.
    private static async Task TouchAsync(PasswordFixture f)
    {
        AuthenticationAccount account = await f.AccountAsync();
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    account,
                    account.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Touched"
                ),
                default
            )
        );
    }

    private static async Task<string> SeedFactorsAsync(PasswordFixture f)
    {
        await f.SeedAsync();
        AuthenticationAccount account = await f.AccountAsync();
        string secret = Tasselli.Authentication.Totp.CreateSecret();
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            secret,
                            0,
                            f.Clock.GetUtcNow()
                        ),
                        RecoveryHashes =
                        [
                            AuthenticationRules.Hash(RecoveryCode),
                        ],
                    },
                    account.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        return secret;
    }

    private static async Task PrimaryActorAsync(PasswordFixture f)
    {
        AuthenticationAccount account = await f.AccountAsync();
        f.Authority.Actor = new(
            f.Subject,
            "session-binding",
            f.Clock.GetUtcNow(),
            AuthenticationAssurance.Primary,
            account.SecurityVersion
        );
    }

    private static long Step(PasswordFixture f) =>
        f.Clock.GetUtcNow().ToUnixTimeSeconds() / 30;

    private static string Code(PasswordFixture f, string secret) =>
        Tasselli.Authentication.Totp.Compute(secret, Step(f));

    // Runs Hook once (or on every matching commit with Repeat) right before
    // the commit it intercepts reaches the store.
    internal sealed class CommitSpy : IStrongAuthenticationStore
    {
        private int _verified;
        private Func<Task>? _hook;

        public IStrongAuthenticationStore Inner { get; set; } = null!;

        public Func<Task>? Hook
        {
            get => _hook;
            set => _hook = value;
        }

        public bool Repeat { get; set; }

        // Refuses the next matching commit without reaching the store, as
        // when its challenge was spent elsewhere and the account is unmoved.
        public bool Lose { get; set; }
        public string Event { get; set; } = "Authentication.Verified";
        public int VerifiedCommits => Volatile.Read(ref _verified);

        public async Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        )
        {
            if (commit.EventCode == Event)
            {
                Interlocked.Increment(ref _verified);
                Func<Task>? hook = Repeat
                    ? Hook
                    : Interlocked.Exchange(ref _hook, null);
                if (hook is not null)
                {
                    await hook();
                }
                if (Lose)
                {
                    Lose = false;
                    return false;
                }
            }
            return await Inner.TryCommitAsync(commit, cancellationToken);
        }

        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Inner.ReadAsync(subject, cancellationToken);

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) =>
            Inner.FindByPasskeyAsync(
                authority,
                credentialId,
                cancellationToken
            );

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => Inner.CreateChallengeAsync(challenge, cancellationToken);

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => Inner.ReadChallengeAsync(challengeId, cancellationToken);

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            Inner.TryReserveAttemptAsync(
                challenge,
                now,
                maximumAttempts,
                cancellationToken
            );

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            Inner.RegisterFailureAsync(
                challenge,
                now,
                maximumAttempts,
                cancellationToken
            );

        public Task<
            IReadOnlyList<AuthenticationFactorSummary>
        > ReadFactorSummariesAsync(
            string authority,
            IReadOnlyCollection<Guid> userIds,
            CancellationToken cancellationToken
        ) =>
            Inner.ReadFactorSummariesAsync(
                authority,
                userIds,
                cancellationToken
            );

        public Task<bool> ResetFactorsAsync(
            AuthenticationFactorReset reset,
            CancellationToken cancellationToken
        ) => Inner.ResetFactorsAsync(reset, cancellationToken);
    }
}
