using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;
using Isopoh.Cryptography.Argon2;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Security;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

public sealed class PasswordCredentialTests
{
    [Fact]
    public async Task LoginProofIsAcceptedBySessionLogin()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        SessionClient client = PasswordFixture.NewClient();

        PasswordLoginResult result = await f.LoginAsync(
            "  ALICE@example.com ",
            client: client
        );

        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);
        Assert.Equal(f.Subject, result.Subject);
        Assert.Equal(AuthenticationAssurance.Primary, result.Proof!.Assurance);
        Assert.Equal("ALICE@example.com", Assert.Single(f.Resolver.Calls));
        SessionGrant grant = await f.Sessions.LoginWithInformationAsync(
            f.Subject,
            result.Proof.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null
        );
        Assert.Equal(
            StrongAuthenticationMethods.Primary,
            grant.Session.Authentication.Method
        );
        Assert.Equal(1, f.Hasher.Verifies);
    }

    [Fact]
    public async Task SubjectWithAFactorGetsSecondFactorRequiredAndNoProof()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        f.Authority.LoginAssurance = AuthenticationAssurance.Recovery;
        long security = (await f.AccountAsync()).SecurityVersion;

        PasswordLoginResult result = await f.LoginAsync();

        Assert.Equal(PasswordLoginStatus.SecondFactorRequired, result.Status);
        Assert.Null(result.Proof);
        Assert.Equal(f.Subject, result.Subject);
        Assert.Equal(f.Clock.GetUtcNow(), result.VerifiedAt);
        Assert.Equal(security, result.SecurityVersion);
        Assert.Empty((await f.AccountAsync()).Completions);
    }

    [Fact]
    public async Task EveryFailedLoginRunsOneVerifyAndWritesOneAuditRow()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        AuthenticationSubject noPassword = new(
            "cloud",
            TestUserIds.Of("user-2")
        );
        f.Resolver.Add("bob@example.com", noPassword);
        AuthenticationSubject unsupported = new(
            "cloud",
            TestUserIds.Of("user-3")
        );
        f.Resolver.Add("carol@example.com", unsupported);
        string tooExpensive = Hash(
            PasswordFixture.Password,
            Argon2Type.HybridAddressing,
            memory: 4096,
            time: 5
        );
        Assert.Equal(
            PasswordWriteStatus.Written,
            await f.PasswordStore.WriteAsync(
                new(
                    unsupported,
                    PasswordWriteKind.Set,
                    tooExpensive,
                    f.Clock.GetUtcNow()
                )
                {
                    ActorKey = "test:seed",
                },
                default
            )
        );
        (string Login, string Password)[] cases =
        [
            ("nobody@example.com", PasswordFixture.Password),
            ("bob@example.com", PasswordFixture.Password),
            ("alice@example.com", "wrong password value"),
            ("carol@example.com", PasswordFixture.Password),
        ];

        int checks = f.Hasher.SupportChecks;
        for (int i = 0; i < cases.Length; i++)
        {
            PasswordLoginResult result = await f.LoginAsync(
                cases[i].Login,
                cases[i].Password
            );

            Assert.Equal(new(PasswordLoginStatus.Failed), result);
            Assert.Equal(i + 1, f.Hasher.Verifies);
            // Known and unknown logins both check one hash before verifying.
            Assert.Equal(checks + i + 1, f.Hasher.SupportChecks);
            Assert.Equal(
                i + 1,
                await f.AuditCountAsync("Authentication.PasswordRejected")
            );
        }
        // The unsupported stored hash is never verified; the dummy is.
        Assert.DoesNotContain(tooExpensive, f.Hasher.VerifiedHashes);
        Assert.Equal(2, f.Hasher.VerifiedHashes.Distinct().Count());
    }

    [Fact]
    public async Task ThrottledIsIdenticalForKnownAndUnknownLogins()
    {
        await using var f = new PasswordFixture(configure: options =>
            options.LoginNameLimits = [new(TimeSpan.FromHours(1), 2)]
        );
        await f.InitializeAsync();
        await f.SeedAsync();

        PasswordLoginResult[] known =
        [
            await f.LoginAsync(password: "wrong password value"),
            await f.LoginAsync(password: "wrong password value"),
            await f.LoginAsync(),
        ];
        PasswordLoginResult[] unknown =
        [
            await f.LoginAsync("nobody@example.com"),
            await f.LoginAsync("nobody@example.com"),
            await f.LoginAsync("nobody@example.com"),
        ];

        Assert.Equal(PasswordLoginStatus.Throttled, known[2].Status);
        Assert.Equal(3600, known[2].RetryAfterSeconds);
        Assert.Equal(known, unknown);
        // A throttled attempt reads nothing and verifies nothing.
        Assert.Equal(4, f.Hasher.Verifies);
    }

    [Fact]
    public async Task PairKeyDoesNotLockOtherNetworksAndNameKeyCapsAcrossThem()
    {
        await using var pair = new PasswordFixture(configure: options =>
            options.LoginPairLimit = new(TimeSpan.FromMinutes(15), 2)
        );
        await pair.InitializeAsync();
        await pair.SeedAsync();
        for (int i = 0; i < 2; i++)
        {
            await pair.LoginAsync(password: "wrong password value");
        }

        Assert.Equal(
            PasswordLoginStatus.Throttled,
            (await pair.LoginAsync()).Status
        );
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await pair.LoginAsync(network: "203.0.113.9")).Status
        );

        await using var name = new PasswordFixture(configure: options =>
            options.LoginNameLimits = [new(TimeSpan.FromHours(1), 3)]
        );
        await name.InitializeAsync();
        await name.SeedAsync();
        for (int i = 0; i < 3; i++)
        {
            await name.LoginAsync(
                password: "wrong password value",
                network: "203.0.113." + i
            );
        }

        Assert.Equal(
            PasswordLoginStatus.Throttled,
            (await name.LoginAsync(network: "192.0.2.200")).Status
        );
    }

    [Fact]
    public async Task AnonymousOrMissingNetworkSkipsNetworkKeys()
    {
        await using var f = new PasswordFixture(configure: options =>
        {
            options.LoginPairLimit = new(TimeSpan.FromMinutes(15), 1);
            options.NetworkLimit = new(TimeSpan.FromMinutes(15), 1);
        });
        await f.InitializeAsync();
        await f.SeedAsync();

        foreach (string? network in new[] { "anonymous", null, "anonymous" })
        {
            Assert.Equal(
                PasswordLoginStatus.Succeeded,
                (await f.LoginAsync(network: network)).Status
            );
        }
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync()).Status
        );
        Assert.Equal(
            PasswordLoginStatus.Throttled,
            (await f.LoginAsync("nobody@example.com")).Status
        );
    }

    [Fact]
    public async Task InvalidAndLongLoginsTakeTheSilentPath()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        string[] logins =
        [
            "",
            "   ",
            "bad\u0001login",
            new string('a', 300),
            new string('a', 256),
        ];

        foreach (string login in logins)
        {
            Assert.Equal(
                new(PasswordLoginStatus.Failed),
                await f.LoginAsync(
                    login,
                    network: "2001:db8:85a3::8a2e:370:7334"
                )
            );
        }

        Assert.Equal(logins.Length, f.Hasher.Verifies);
        // Only the valid 256-character login reaches the resolver.
        Assert.Equal(new string('a', 256), Assert.Single(f.Resolver.Calls));
        Assert.Equal(
            logins.Length,
            await f.AuditCountAsync("Authentication.PasswordRejected")
        );
    }

    [Fact]
    public async Task OversizePasswordVerifiesTheDummyAndFails()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        string stored = (
            await f.PasswordStore.ReadAsync(f.Subject, default)
        )!.Hash;

        PasswordLoginResult result = await f.LoginAsync(
            password: PasswordFixture.Password
                + new string('x', PasswordCredentialOptions.VerifyMaximumLength)
        );

        Assert.Equal(PasswordLoginStatus.Failed, result.Status);
        Assert.Equal(1, f.Hasher.Verifies);
        Assert.DoesNotContain(stored, f.Hasher.VerifiedHashes);
    }

    [Fact]
    public async Task APasswordAtTheVerifyCeilingIsCheckedAgainstItsStoredHash()
    {
        var hasher = new SpyHasher(new FastPasswordHasher());
        using var verifier = new PasswordVerifier(
            hasher,
            new PasswordCredentialOptions()
        );
        string password = new(
            'p',
            PasswordCredentialOptions.VerifyMaximumLength
        );
        string stored = hasher.Hash(password);

        Assert.Equal(
            PasswordVerification.Success,
            await verifier.VerifyAsync(password, stored, default)
        );
        Assert.Equal(stored, Assert.Single(hasher.VerifiedHashes));
        Assert.Equal(
            PasswordVerification.Failed,
            await verifier.VerifyAsync(password + "p", stored, default)
        );
        Assert.Equal(2, hasher.Verifies);
        Assert.NotEqual(stored, hasher.VerifiedHashes.Last());
    }

    [Fact]
    public void OptionsAcceptEveryExactBoundAndRefuseOneStepPast()
    {
        var tick = TimeSpan.FromTicks(1);
        ImmutableArray<AttemptLimit> four =
        [
            new(TimeSpan.FromMinutes(1), 10),
            new(TimeSpan.FromHours(1), 10),
            new(TimeSpan.FromDays(1), 10),
            new(TimeSpan.FromDays(7), 10),
        ];
        Action<PasswordCredentialOptions>[] accepted =
        [
            options => options.MinimumLength = 64,
            options => options.MaximumLength = options.MinimumLength,
            options => options.MaximumLength = 256,
            options => options.ChangeSessionLifetime = TimeSpan.FromDays(1),
            options => options.MaximumConcurrentVerifications = 64,
            options => options.DummyHash = new string('h', 2048),
            options => options.ResetLifetime = TimeSpan.FromMinutes(5),
            options => options.ResetLifetime = TimeSpan.FromHours(24),
            options => options.ResetMinimumDuration = TimeSpan.FromSeconds(2),
            options =>
                options.NetworkLimit = new(ActionLimits.MaximumWindow, 1),
            options => options.ResetAccountLimits = four,
        ];
        Action<PasswordCredentialOptions>[] refused =
        [
            options => options.MaximumLength = options.MinimumLength - 1,
            options => options.DummyHash = new string('h', 2049),
            options => options.ResetLifetime = TimeSpan.FromMinutes(5) - tick,
            options => options.ResetLifetime = TimeSpan.FromHours(24) + tick,
            options =>
                options.ResetMinimumDuration = TimeSpan.FromSeconds(2) + tick,
            options =>
                options.NetworkLimit = new(
                    ActionLimits.MaximumWindow + tick,
                    1
                ),
            options =>
                options.ResetAccountLimits = four.Add(
                    new(TimeSpan.FromDays(30), 10)
                ),
        ];

        foreach (Action<PasswordCredentialOptions> configure in accepted)
        {
            var options = new PasswordCredentialOptions();
            configure(options);
            Assert.True(options.IsValid());
        }
        foreach (Action<PasswordCredentialOptions> configure in refused)
        {
            var options = new PasswordCredentialOptions();
            configure(options);
            Assert.False(options.IsValid());
        }
    }

    [Fact]
    public async Task SuccessfulLoginRehashesAWeakerHash()
    {
        // The rehash must reach the production parameters.
        await using var f = new PasswordFixture(more: services =>
            services.AddSingleton<IPasswordHasher>(new Argon2idPasswordHasher())
        );
        await f.InitializeAsync();
        string weak = Hash(
            PasswordFixture.Password,
            Argon2Type.DataIndependentAddressing,
            memory: 4096,
            time: 1
        );
        Assert.Equal(
            PasswordImportStatus.Imported,
            await f.Passwords.ImportAsync(
                f.Subject,
                weak,
                "lab:password-backfill"
            )
        );
        AuthenticationAccount before = await f.AccountAsync();

        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync()).Status
        );

        PasswordCredential after = (
            await f.PasswordStore.ReadAsync(f.Subject, default)
        )!;
        Assert.Equal(1, after.Version);
        Assert.NotEqual(weak, after.Hash);
        Assert.Equal(
            PasswordVerification.Success,
            new Argon2idPasswordHasher().Verify(
                PasswordFixture.Password,
                after.Hash
            )
        );
        Assert.Equal(
            1,
            await f.AuditCountAsync("Authentication.PasswordRehashed")
        );
        AuthenticationAccount current = await f.AccountAsync();
        Assert.Equal(before.CredentialVersion, current.CredentialVersion);
        Assert.Equal(before.SecurityVersion, current.SecurityVersion);
    }

    [Fact]
    public async Task RequestStatefulAuthorityStillLogsInAndReauthenticatesThroughTheSeam()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        // An example product-style authority answers the host-set pre-session actor.
        f.Authority.Actor = new(
            null,
            "lab-login",
            null,
            AuthenticationAssurance.None,
            null
        );

        PasswordLoginResult login = await f.LoginAsync();

        Assert.Equal(PasswordLoginStatus.Succeeded, login.Status);
        Assert.Equal(f.Subject, login.Proof!.Subject);
        Assert.Null(f.Authority.Actor.Subject);

        await f.SessionActorAsync();
        AuthenticationTicket ticket = await f.Passwords.ReauthenticateAsync(
            PasswordFixture.Password,
            PasswordFixture.Network
        );
        Assert.Equal(AuthenticationAssurance.Primary, ticket.Assurance);
        Assert.Equal(f.Subject, ticket.Subject);
    }

    [Fact]
    public async Task ReauthenticationIssuesARedeemablePrimaryStepUpProof()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync(AuthenticationAssurance.MultiFactor);

        AuthenticationTicket ticket = await f.Passwords.ReauthenticateAsync(
            PasswordFixture.Password,
            null
        );

        var service = new StrongAuthenticationService(
            f.Store,
            f.Authority,
            Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = "cloud",
                    Issuer = "Test product",
                    Methods = StrongAuthenticationMethods.Primary,
                }
            ),
            f.Clock
        );
        VerifiedAuthentication verified = await service.RedeemAsync(
            ticket.Token,
            f.Subject,
            AuthenticationPurpose.StepUp
        );
        Assert.Equal(AuthenticationAssurance.Primary, verified.Assurance);
        Assert.Equal(f.Clock.GetUtcNow(), verified.AuthenticatedAt);
    }

    [Fact]
    public async Task ReauthenticationTreatsNoPasswordLikeAWrongPassword()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SessionActorAsync();

        StrongAuthenticationException none =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Passwords.ReauthenticateAsync(PasswordFixture.Password, null)
            );
        Assert.Equal(1, f.Hasher.Verifies);

        await f.SeedAsync();
        await f.SessionActorAsync();
        StrongAuthenticationException wrong =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Passwords.ReauthenticateAsync("wrong password value", null)
            );

        Assert.Equal(2, f.Hasher.Verifies);
        Assert.Equal("Authentication.InvalidCredentials", none.Code);
        Assert.Equal(none.Code, wrong.Code);
        Assert.Equal(
            2,
            await f.AuditCountAsync("Authentication.PasswordRejected")
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Passwords.ReauthenticateAsync("", null)
        );
        Assert.Equal(2, f.Hasher.Verifies);
    }

    [Fact]
    public async Task ReauthenticationAllowsTenAttemptsPerMinute()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        for (int i = 0; i < 10; i++)
        {
            Assert.Equal(
                "Authentication.InvalidCredentials",
                (
                    await Assert.ThrowsAsync<StrongAuthenticationException>(
                        () =>
                            f.Passwords.ReauthenticateAsync(
                                "wrong password value",
                                PasswordFixture.Network
                            )
                    )
                ).Code
            );
        }

        StrongAuthenticationException limited =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Passwords.ReauthenticateAsync(
                    PasswordFixture.Password,
                    PasswordFixture.Network
                )
            );

        Assert.Equal("Authentication.AttemptsExceeded", limited.Code);
        Assert.Equal(60, limited.RetryAfterSeconds);
        RetryAfterError error = Assert.IsType<RetryAfterError>(
            limited.ClientError
        );
        Assert.Equal(60, error.RetryAfterSeconds);
        Assert.Equal(10, f.Hasher.Verifies);
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        await f.SessionActorAsync();
        await f.Passwords.ReauthenticateAsync(PasswordFixture.Password, null);
    }

    [Fact]
    public async Task ReauthenticationIsUnavailableToRecoverySessionsAndMultiFactorPolicies()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync(AuthenticationAssurance.Recovery);

        Assert.Equal(
            "Authentication.MethodUnavailable",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Passwords.ReauthenticateAsync(
                        PasswordFixture.Password,
                        null
                    )
                )
            ).Code
        );

        await f.SessionActorAsync();
        f.Authority.StepUpAssurance = AuthenticationAssurance.MultiFactor;
        Assert.Equal(
            "Authentication.MethodUnavailable",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Passwords.ReauthenticateAsync(
                        PasswordFixture.Password,
                        null
                    )
                )
            ).Code
        );
        Assert.Equal(0, f.Hasher.Verifies);
    }

    [Fact]
    public async Task CredentialChangeDuringReauthenticationFailsTheProof()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        string other = new Argon2idPasswordHasher().Hash("another password");
        f.Hasher.OnVerify = () =>
        {
            f.Hasher.OnVerify = null;
            f.PasswordStore.WriteAsync(
                    new(
                        f.Subject,
                        PasswordWriteKind.Set,
                        other,
                        f.Clock.GetUtcNow()
                    )
                    {
                        ActorKey = "test:admin",
                    },
                    default
                )
                .GetAwaiter()
                .GetResult();
        };

        Assert.Equal(
            "Authentication.StepUpRequired",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Passwords.ReauthenticateAsync(
                        PasswordFixture.Password,
                        null
                    )
                )
            ).Code
        );
    }

    [Fact]
    public async Task VerificationGateMakesASecondCallerWaitThenThrottles()
    {
        await using var f = new PasswordFixture(configure: options =>
            options.MaximumConcurrentVerifications = 1
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        using var block = new ManualResetEventSlim(false);
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        f.Hasher.Block = block;
        f.Hasher.OnVerify = () => entered.TrySetResult();
        Task<PasswordLoginResult> first = Task.Run(() => f.LoginAsync());
        PasswordLoginResult second;
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
            using IServiceScope scope = f.NewScope();
            second = await scope
                .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                .VerifyLoginAsync(
                    new(
                        "alice@example.com",
                        PasswordFixture.Password,
                        PasswordFixture.NewClient()
                    )
                    {
                        NetworkPartition = "203.0.113.50",
                    }
                );
        }
        finally
        {
            block.Set();
        }

        Assert.Equal(
            new(PasswordLoginStatus.Throttled) { RetryAfterSeconds = 1 },
            second
        );
        Assert.Equal(PasswordLoginStatus.Succeeded, (await first).Status);
        Assert.Equal(1, f.Hasher.Verifies);
    }

    [Fact]
    public async Task ALoginTheGateRefusesGivesBackAllButItsNetworkAttempt()
    {
        await using var f = new PasswordFixture(configure: options =>
        {
            options.MaximumConcurrentVerifications = 1;
            options.LoginPairLimit = new(TimeSpan.FromMinutes(15), 1);
            // The most windows a limit has.
            options.LoginNameLimits =
            [
                .. Enumerable
                    .Range(1, 4)
                    .Select(hours => new AttemptLimit(
                        TimeSpan.FromHours(hours),
                        1
                    )),
            ];
            options.NetworkLimit = new(TimeSpan.FromMinutes(15), 2);
        });
        await f.InitializeAsync();
        await f.SeedAsync();
        using var block = new ManualResetEventSlim(false);
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        f.Hasher.Block = block;
        f.Hasher.OnVerify = () => entered.TrySetResult();
        Task<PasswordLoginResult> other = Task.Run(() =>
            f.LoginAsync("nobody@example.com", network: "203.0.113.50")
        );
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
            using IServiceScope scope = f.NewScope();
            Assert.Equal(
                new(PasswordLoginStatus.Throttled) { RetryAfterSeconds = 1 },
                await scope
                    .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                    .VerifyLoginAsync(
                        new(
                            "alice@example.com",
                            PasswordFixture.Password,
                            PasswordFixture.NewClient()
                        )
                        {
                            NetworkPartition = PasswordFixture.Network,
                        }
                    )
            );
        }
        finally
        {
            block.Set();
        }
        Assert.Equal(PasswordLoginStatus.Failed, (await other).Status);

        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync()).Status
        );
        // The refused login and the one that succeeded.
        PasswordLoginResult full = await f.LoginAsync("someone@example.com");
        Assert.Equal(PasswordLoginStatus.Throttled, full.Status);
        Assert.True(full.RetryAfterSeconds > 1);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AVerificationTheGateRefusesGivesBackAllButItsNetworkAttempt(
        bool change
    )
    {
        await using var f = new PasswordFixture(configure: options =>
        {
            options.MaximumConcurrentVerifications = 1;
            options.ReauthSubjectLimits = [new(TimeSpan.FromMinutes(15), 1)];
            options.NetworkLimit = new(TimeSpan.FromMinutes(15), 2);
        });
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        using var block = new ManualResetEventSlim(false);
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        f.Hasher.Block = block;
        f.Hasher.OnVerify = () => entered.TrySetResult();
        Task<PasswordLoginResult> other = Task.Run(() =>
            f.LoginAsync("nobody@example.com", network: "203.0.113.50")
        );
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
            Assert.Equal(1, (await RefusedAsync()).RetryAfterSeconds);
        }
        finally
        {
            block.Set();
        }
        await other;

        await RunAsync();
        // The refused one and the one that succeeded: the network is full.
        StrongAuthenticationException full = await RefusedAsync();
        Assert.Equal("Authentication.AttemptsExceeded", full.Code);
        Assert.True(full.RetryAfterSeconds > 1);
        await f.SessionActorAsync();

        Task RunAsync() =>
            change
                ? f.Passwords.ChangePasswordAsync(
                    PasswordFixture.Password,
                    "another long password",
                    PasswordFixture.Network,
                    Guid.NewGuid()
                )
                : f.Passwords.ReauthenticateAsync(
                    PasswordFixture.Password,
                    PasswordFixture.Network
                );

        Task<StrongAuthenticationException> RefusedAsync() =>
            Assert.ThrowsAsync<StrongAuthenticationException>(RunAsync);
    }

    [Fact]
    public async Task SetPasswordAppliesTheLengthPolicyAndTheSessionEffect()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();

        StrongAuthenticationException policy =
            await Assert.ThrowsAnyAsync<StrongAuthenticationException>(() =>
                f.Passwords.SetPasswordAsync(f.Subject, "short", "test:admin")
            );
        Assert.Equal("Authentication.PasswordPolicy", policy.Code);
        Assert.Equal(ErrorType.Validation, policy.ClientError!.Type);
        await Assert.ThrowsAnyAsync<StrongAuthenticationException>(() =>
            f.Passwords.SetPasswordAsync(
                f.Subject,
                new string('x', 129),
                "test:admin"
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Passwords.SetPasswordAsync(
                f.Subject,
                PasswordFixture.Password,
                "not an actor key"
            )
        );
        Assert.False(await f.Passwords.HasPasswordAsync(f.Subject));

        await f.SeedAsync();
        AuthenticationAccount preserved = await f.AccountAsync();
        await f.Passwords.SetPasswordAsync(
            f.Subject,
            "a different passphrase",
            "test:admin"
        );
        AuthenticationAccount revoked = await f.AccountAsync();

        Assert.True(await f.Passwords.HasPasswordAsync(f.Subject));
        Assert.Equal(1, preserved.CredentialVersion);
        Assert.Equal(0, preserved.SecurityVersion);
        Assert.Equal(2, revoked.CredentialVersion);
        Assert.Equal(1, revoked.SecurityVersion);
        Assert.Equal(2, await f.AuditCountAsync("Authentication.PasswordSet"));
    }

    [Fact]
    public async Task HavingAPasswordIsAnsweredWithoutReadingTheHash()
    {
        var commands = new StoreCommands();
        await using var f = new PasswordFixture(interceptors: [commands]);
        await f.InitializeAsync();
        await f.SeedAsync();
        commands.Clear();

        Assert.True(await f.Passwords.HasPasswordAsync(f.Subject));
        Assert.False(
            await f.Passwords.HasPasswordAsync(
                new("cloud", TestUserIds.Of("user-2"))
            )
        );

        Assert.Equal(2, commands.Count);
        Assert.Equal(0, commands.Of("SELECT", "ProtectedHash"));
    }

    [Fact]
    public async Task OptionsAreBoundedAndTheHasherIsProbedAtStart()
    {
        Assert.True(new PasswordCredentialOptions().IsValid());
        Assert.InRange(
            new PasswordCredentialOptions().MaximumConcurrentVerifications,
            1,
            64
        );
        Action<PasswordCredentialOptions>[] invalid =
        [
            options => options.MinimumLength = 7,
            options => options.MinimumLength = 65,
            options => options.MaximumLength = 11,
            options => options.MaximumLength = 257,
            options => options.MaximumConcurrentVerifications = 0,
            options => options.MaximumConcurrentVerifications = 65,
            options => options.LoginNameLimits = [],
            options =>
                options.LoginNameLimits = [
                    new(TimeSpan.FromHours(1), 1),
                    new(TimeSpan.FromHours(1), 2),
                ],
            options => options.NetworkLimit = new(TimeSpan.Zero, 1),
            options => options.LoginPairLimit = new(TimeSpan.FromHours(1), 0),
            options => options.ReauthSubjectLimits = default,
        ];
        foreach (Action<PasswordCredentialOptions> configure in invalid)
        {
            var options = new PasswordCredentialOptions();
            configure(options);
            Assert.False(options.IsValid());
        }

        await using ServiceProvider legacy = new ServiceCollection()
            .AddSingleton<IPasswordHasher, LegacyHasher>()
            .AddTasselliPasswords()
            .BuildServiceProvider();
        OptionsValidationException probe =
            Assert.Throws<OptionsValidationException>(() =>
                legacy
                    .GetRequiredService<IOptions<PasswordCredentialOptions>>()
                    .Value
            );
        Assert.Contains(
            "IsSupportedHash",
            probe.Message,
            StringComparison.Ordinal
        );

        await using ServiceProvider current = new ServiceCollection()
            .AddSingleton<IPasswordHasher, Argon2idPasswordHasher>()
            .AddTasselliPasswords(options => options.MinimumLength = 16)
            .BuildServiceProvider();
        Assert.Equal(
            16,
            current
                .GetRequiredService<IOptions<PasswordCredentialOptions>>()
                .Value.MinimumLength
        );
    }

    [Fact]
    public async Task DummyHashSetsTheParametersOfTheDummyVerification()
    {
        string legacy = Hash(
            Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            Argon2Type.HybridAddressing,
            memory: 4096,
            time: 1
        );
        await using var f = new PasswordFixture(configure: options =>
            options.DummyHash = legacy
        );
        await f.InitializeAsync();
        f.Resolver.Add(
            "bob@example.com",
            new("cloud", TestUserIds.Of("user-2"))
        );

        foreach (
            string login in new[] { "nobody@example.com", "bob@example.com" }
        )
        {
            Assert.Equal(
                new(PasswordLoginStatus.Failed),
                await f.LoginAsync(login)
            );
            Assert.Equal(legacy, f.Hasher.VerifiedHashes.Last());
        }

        // TasselliIdentityOptions.Password carries it too.
        var facts = new IdentityFactsSource();
        await using var identity = new PasswordFixture(more: services =>
        {
            services.Configure<InteractiveSessionOptions>(options =>
            {
                options.Authority = "cloud";
                options.ApplicationId = "test-product";
            });
            services.AddSingleton<IAuthenticationFactsSource>(facts);
            services.AddTasselliIdentity(options =>
                options.Password.DummyHash = legacy
            );
        });
        await identity.InitializeAsync();
        Assert.Equal(
            PasswordLoginStatus.Failed,
            (await identity.LoginAsync("nobody@example.com")).Status
        );
        Assert.Equal(legacy, identity.Hasher.VerifiedHashes.Last());

        // Unset, the dummy is made at the current parameters.
        await using var current = new PasswordFixture(configure: options =>
            options.DummyHash = null
        );
        await current.InitializeAsync();
        await current.LoginAsync("nobody@example.com");
        Assert.NotEqual(legacy, current.Hasher.VerifiedHashes.Last());
    }

    [Fact]
    public void ADummyHashTheHasherRejectsFailsAtStart()
    {
        Assert.False(
            new PasswordCredentialOptions { DummyHash = "" }.IsValid()
        );
        string[] rejected =
        [
            Hash("p", Argon2Type.HybridAddressing, memory: 4096, time: 5),
            "not a hash",
        ];
        foreach (string dummy in rejected)
        {
            using ServiceProvider provider = new ServiceCollection()
                .AddSingleton<IPasswordHasher, Argon2idPasswordHasher>()
                .AddTasselliPasswords(options => options.DummyHash = dummy)
                .BuildServiceProvider();
            OptionsValidationException error =
                Assert.Throws<OptionsValidationException>(() =>
                    provider
                        .GetRequiredService<
                            IOptions<PasswordCredentialOptions>
                        >()
                        .Value
                );
            Assert.Contains(
                "DummyHash",
                error.Message,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public void ADummyHashTheHasherThrowsOnFailsAtStart()
    {
        using ServiceProvider provider = new ServiceCollection()
            .AddSingleton<IPasswordHasher, DummyThrowingHasher>()
            .AddTasselliPasswords(options => options.DummyHash = "dummy")
            .BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<IOptions<PasswordCredentialOptions>>()
                    .Value
            );
        Assert.Contains(
            "PasswordCredentialOptions.DummyHash must pass IsSupportedHash.",
            error.Failures
        );
    }

    [Fact]
    public void ThePasswordResetServiceDoesNotResolveWhileResetIsDisabled()
    {
        using ServiceProvider provider = new ServiceCollection()
            .AddSingleton<IPasswordHasher, DummyThrowingHasher>()
            .AddTasselliPasswords(options => options.ResetEnabled = false)
            .BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                scope.ServiceProvider.GetRequiredService<PasswordResetService>()
            );
        Assert.Equal(
            "Password reset is disabled; set PasswordCredentialOptions.ResetEnabled.",
            error.Message
        );
    }

    [Fact]
    public async Task CorrectPasswordsGiveTheNameAttemptBack()
    {
        await using var f = new PasswordFixture(configure: options =>
            options.LoginNameLimits = [new(TimeSpan.FromHours(1), 3)]
        );
        await f.InitializeAsync();
        await f.SeedAsync();

        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(
                PasswordLoginStatus.Succeeded,
                (await f.LoginAsync(network: "203.0.113." + i)).Status
            );
        }
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(
                PasswordLoginStatus.Failed,
                (
                    await f.LoginAsync(
                        password: "wrong password value",
                        network: "198.51.100." + i
                    )
                ).Status
            );
        }

        // Failures spend the budget; the correct password is now throttled
        // from any network until the window passes.
        PasswordLoginResult blocked = await f.LoginAsync(network: "192.0.2.9");
        Assert.Equal(PasswordLoginStatus.Throttled, blocked.Status);
        Assert.Equal(3600, blocked.RetryAfterSeconds);

        // The pair and network keys still count successes.
        await using var pair = new PasswordFixture(configure: options =>
            options.LoginPairLimit = new(TimeSpan.FromMinutes(15), 2)
        );
        await pair.InitializeAsync();
        await pair.SeedAsync();
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await pair.LoginAsync()).Status
        );
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await pair.LoginAsync()).Status
        );
        Assert.Equal(
            PasswordLoginStatus.Throttled,
            (await pair.LoginAsync()).Status
        );
    }

    // Three logins of one account share its limit. Past it the right password
    // is answered as a wrong one, so the answer of an account and of a login
    // nobody has stay the same.
    [Fact]
    public async Task EveryLoginOfAnAccountSharesItsLimitAndTheAnswerStaysThatOfAWrongPassword()
    {
        // Only this test's logins are counted, whatever else runs at once.
        var mine = new AsyncLocal<bool> { Value = true };
        long limited = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meters) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Authentication"
                && instrument.Name == "tasselli.password_login.account_limited"
            )
            {
                meters.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) =>
            {
                if (mine.Value)
                {
                    Interlocked.Add(ref limited, value);
                }
            }
        );
        listener.Start();
        await using var f = new PasswordFixture(configure: options =>
            options.LoginNameLimits = [new(TimeSpan.FromHours(1), 3)]
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        f.Resolver.Add("alice", f.Subject);
        f.Resolver.Add("al\u00EDce@example.com", f.Subject);
        f.Resolver.Add("a.lice@example.com", f.Subject);
        string[] known =
        [
            "alice@example.com",
            "alice",
            "al\u00EDce@example.com",
            "a.lice@example.com",
        ];
        string[] unknown = ["nobody", "nob\u00F3dy", "no.body", "n.obody"];

        var answers = new List<PasswordLoginResult>();
        foreach (string[] logins in new[] { known, unknown })
        {
            for (int i = 0; i < logins.Length; i++)
            {
                answers.Add(
                    await f.LoginAsync(
                        logins[i],
                        i < 3
                            ? "wrong password value"
                            : PasswordFixture.Password,
                        network: "203.0.113." + answers.Count
                    )
                );
            }
        }

        Assert.All(answers, answer =>
            Assert.Equal(new(PasswordLoginStatus.Failed), answer)
        );
        Assert.Equal(8, f.Hasher.Verifies);
        Assert.Equal(
            8,
            await f.AuditCountAsync("Authentication.PasswordRejected")
        );
        Assert.Equal(1, Interlocked.Read(ref limited));

        // The window passes and the password is checked again.
        f.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync("alice")).Status
        );
    }

    [Fact]
    public async Task CorrectPasswordsGiveTheAccountAttemptBack()
    {
        await using var f = new PasswordFixture(configure: options =>
            options.LoginNameLimits = [new(TimeSpan.FromHours(1), 3)]
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        for (int i = 0; i < 6; i++)
        {
            f.Resolver.Add("alice" + i, f.Subject);
            Assert.Equal(
                PasswordLoginStatus.Succeeded,
                (await f.LoginAsync("alice" + i)).Status
            );
        }
    }

    [Fact]
    public async Task AFailedReleaseKeepsTheVerifiedOutcomeAndIsCounted()
    {
        // Only this test's logins are counted, whatever else runs at once.
        var mine = new AsyncLocal<bool> { Value = true };
        long failures = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meters) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Authentication"
                && instrument.Name == "tasselli.password_login.release_failures"
            )
            {
                meters.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) =>
            {
                if (mine.Value)
                {
                    Interlocked.Add(ref failures, value);
                }
            }
        );
        listener.Start();
        var limiter = new ThrowingReleaseLimiter();
        await using var f = new PasswordFixture(more: services =>
            services.AddSingleton<IAuthenticationAttemptLimiter>(limiter)
        );
        await f.InitializeAsync();
        await f.SeedAsync();

        PasswordLoginResult result = await f.LoginAsync();

        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);
        Assert.NotNull(result.Proof);
        Assert.Equal(1, limiter.Releases);
        Assert.Equal(1, Interlocked.Read(ref failures));
        Assert.Equal(
            PasswordLoginStatus.Failed,
            (await f.LoginAsync(password: "wrong password value")).Status
        );
        Assert.Equal(1, limiter.Releases);

        // Beside the login, the failure does not reach the caller either.
        await using var other = new PasswordFixture(more: services =>
            services.AddSingleton<IAuthenticationAttemptLimiter>(
                new ParallelLimiter(
                    true,
                    Task.FromException(new InvalidOperationException("down"))
                )
            )
        );
        await other.InitializeAsync();
        await other.SeedAsync();
        await using (var read = new LoginRead())
        {
            result = await other.Passwords.VerifyLoginAsync(
                new(
                    "alice@example.com",
                    PasswordFixture.Password,
                    PasswordFixture.NewClient()
                ),
                read,
                default
            );
        }
        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);
        Assert.Equal(2, Interlocked.Read(ref failures));
    }

    [Fact]
    public void Argon2SupportsStoredHashesUpToTheCostCeilings()
    {
        var hasher = new Argon2idPasswordHasher();
        Assert.True(hasher.IsSupportedHash(hasher.Hash("a password")));
        Assert.True(
            hasher.IsSupportedHash(
                Hash("p", Argon2Type.DataIndependentAddressing, 19456, 2)
            )
        );
        Assert.True(
            hasher.IsSupportedHash(
                Hash("p", Argon2Type.HybridAddressing, 77824, 1)
            )
        );
        Assert.True(
            hasher.IsSupportedHash(
                Hash("p", Argon2Type.HybridAddressing, 4096, 4, lanes: 4)
            )
        );
        Assert.True(
            hasher.IsSupportedHash(
                Hash("p", Argon2Type.HybridAddressing, 4096, 1, hashLength: 16)
            )
        );
        Assert.True(
            hasher.IsSupportedHash(
                Hash("p", Argon2Type.HybridAddressing, 4096, 1, hashLength: 64)
            )
        );
        string[] rejected =
        [
            Hash("p", Argon2Type.HybridAddressing, 77825, 1),
            Hash("p", Argon2Type.HybridAddressing, 4088, 1),
            Hash("p", Argon2Type.HybridAddressing, 4096, 5),
            Hash("p", Argon2Type.HybridAddressing, 4096, 1, lanes: 5),
            Hash("p", Argon2Type.HybridAddressing, 4096, 1, hashLength: 15),
            Hash("p", Argon2Type.HybridAddressing, 4096, 1, hashLength: 65),
            Hash("p", Argon2Type.DataDependentAddressing, 4096, 1),
            "c2FsdHNhbHRzYWx0:aGFzaGhhc2hoYXNo",
            "$argon2id$v=19$m=19456,t=2,p=1$broken",
            "",
            "$argon2id$v=19$m=19456,t=2,p=1$" + new string('A', 600),
        ];
        foreach (string value in rejected)
        {
            Assert.False(hasher.IsSupportedHash(value), value);
        }
        Assert.Equal(
            PasswordVerification.SuccessRehashNeeded,
            hasher.Verify(
                "p",
                Hash("p", Argon2Type.DataIndependentAddressing, 4096, 1)
            )
        );
    }

    [Fact]
    public void ClientErrorKeeps024CodesAndMapsOnlyTheNewOnes()
    {
        Assert.Equal(
            ErrorType.Forbidden,
            new StrongAuthenticationException(
                "Authentication.SessionRestricted"
            )
                .ClientError!
                .Type
        );
        Assert.Equal(
            ErrorType.Unauthorized,
            new StrongAuthenticationException("Authentication.StepUpRequired")
                .ClientError!
                .Type
        );
        Assert.Equal(
            ErrorType.Failure,
            new StrongAuthenticationException(
                "Authentication.InvalidCredentials"
            )
                .ClientError!
                .Type
        );
        Assert.Equal(
            ErrorType.Validation,
            new StrongAuthenticationException("Authentication.PasswordPolicy")
                .ClientError!
                .Type
        );
        Assert.Equal(
            1,
            Assert
                .IsType<RetryAfterError>(
                    new StrongAuthenticationException(
                        "Authentication.AttemptsExceeded"
                    ).ClientError
                )
                .RetryAfterSeconds
        );
        Assert.Equal(
            ErrorType.Unauthorized,
            new StrongAuthenticationException("Authentication.MfaLoginRequired")
                .ClientError!
                .Type
        );
        Assert.Equal(
            ErrorType.Forbidden,
            new StrongAuthenticationException("Authentication.MfaSetupRequired")
                .ClientError!
                .Type
        );
        foreach (
            string code in new[]
            {
                "Authentication.InvalidInput",
                "Authentication.AccessDenied",
                "Authentication.Unauthorized",
                "Authentication.InvalidSession",
                "Authentication.PrimaryRequired",
                "Authentication.InvalidPolicy",
            }
        )
        {
            Assert.Null(new StrongAuthenticationException(code).ClientError);
            Assert.Null(
                new StrongAuthenticationException(code).RetryAfterSeconds
            );
        }
    }

    [Fact]
    public async Task ActorScopeNestsAndRestoresAfterAnException()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var scope = new AuthenticationActorScope();
        var service = new StrongAuthenticationService(
            f.Store,
            f.Authority,
            Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = "cloud",
                    Issuer = "Test product",
                    Methods = StrongAuthenticationMethods.Primary,
                }
            ),
            f.Clock,
            scope
        );
        AuthenticationActor Actor(string user) =>
            new(
                new("cloud", TestUserIds.Of(user)),
                "binding",
                f.Clock.GetUtcNow(),
                AuthenticationAssurance.Primary,
                0
            );
        f.Authority.Actor = Actor("host-user");

        (Guid Inner, Guid AfterThrow, Guid Outer) seen = await scope.RunAsAsync(
            Actor("outer-user"),
            async () =>
            {
                AuthenticationTicket inner = await scope.RunAsAsync(
                    Actor("inner-user"),
                    () => service.CompletePrimaryLoginAsync()
                );
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    scope.RunAsAsync(Actor("failing-user"), () =>
                        throw new InvalidOperationException("body")
                    )
                );
                AuthenticationTicket after =
                    await service.CompletePrimaryLoginAsync();
                return (
                    inner.Subject.UserId,
                    after.Subject.UserId,
                    TestUserIds.Of("outer-user")
                );
            }
        );

        Assert.Equal(
            (
                TestUserIds.Of("inner-user"),
                TestUserIds.Of("outer-user"),
                TestUserIds.Of("outer-user")
            ),
            seen
        );
        Assert.Equal(
            TestUserIds.Of("host-user"),
            (await service.CompletePrimaryLoginAsync()).Subject.UserId
        );
    }

    [Fact]
    public async Task ThePreviousFiveArgumentConstructorIsKept()
    {
        await using var legacy =
            new StrongAuthenticationTests.AuthenticationFixture();
        Assert.NotNull(
            typeof(StrongAuthenticationService).GetConstructor([
                typeof(IStrongAuthenticationStore),
                typeof(IStrongAuthenticationAuthority),
                typeof(IOptions<StrongAuthenticationOptions>),
                typeof(TimeProvider),
                typeof(IPasskeyVerifier),
            ])
        );
        // The scope comes before the optional verifier, so the container
        // selects this constructor with or without a passkey verifier.
        Assert.NotNull(
            typeof(StrongAuthenticationService).GetConstructor([
                typeof(IStrongAuthenticationStore),
                typeof(IStrongAuthenticationAuthority),
                typeof(IOptions<StrongAuthenticationOptions>),
                typeof(TimeProvider),
                typeof(AuthenticationActorScope),
                typeof(IPasskeyVerifier),
            ])
        );
        // A 0.24 registration resolves without any password service.
        using ServiceProvider provider = new ServiceCollection()
            .AddSingleton<IStrongAuthenticationStore>(legacy.Store)
            .AddSingleton<IStrongAuthenticationAuthority>(
                new PasswordAuthority(
                    new(
                        null,
                        "binding",
                        null,
                        AuthenticationAssurance.None,
                        null
                    )
                )
            )
            .AddStrongAuthentication(options =>
            {
                options.Authority = "cloud";
                options.Issuer = "Test product";
                options.Methods = StrongAuthenticationMethods.Primary;
            })
            .BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        Assert.NotNull(
            scope.ServiceProvider.GetRequiredService<StrongAuthenticationService>()
        );
        Assert.Null(
            scope.ServiceProvider.GetService<PasswordCredentialService>()
        );
    }

    [Fact]
    public async Task AHostWithoutTheStoreFailsBuildValidationAsIn024()
    {
        ServiceCollection services = new();
        services
            .AddSingleton<IStrongAuthenticationAuthority>(
                new PasswordAuthority(
                    new(
                        null,
                        "binding",
                        null,
                        AuthenticationAssurance.None,
                        null
                    )
                )
            )
            .AddStrongAuthentication(options =>
            {
                options.Authority = "cloud";
                options.Issuer = "Test product";
                options.Methods = StrongAuthenticationMethods.Primary;
            });

        AggregateException error = Assert.Throws<AggregateException>(() =>
            services.BuildServiceProvider(
                new ServiceProviderOptions { ValidateOnBuild = true }
            )
        );
        // With two constructors the container names the service, not the
        // missing store; the failure still comes at build, as in 0.24.
        Assert.Contains(
            nameof(StrongAuthenticationService),
            error.Message,
            StringComparison.Ordinal
        );

        await using var legacy =
            new StrongAuthenticationTests.AuthenticationFixture();
        services.AddSingleton<IStrongAuthenticationStore>(legacy.Store);
        using ServiceProvider complete = services.BuildServiceProvider(
            new ServiceProviderOptions { ValidateOnBuild = true }
        );
        Assert.NotNull(complete);
    }

    [Fact]
    public async Task RegisteredServiceHonoursTheActorScopeWithoutAPasskeyVerifier()
    {
        await using var legacy =
            new StrongAuthenticationTests.AuthenticationFixture();
        await legacy.InitializeAsync();
        using ServiceProvider provider = new ServiceCollection()
            .AddSingleton<TimeProvider>(legacy.Clock)
            .AddSingleton<IStrongAuthenticationStore>(legacy.Store)
            .AddSingleton<IStrongAuthenticationAuthority>(
                new PasswordAuthority(
                    new(
                        null,
                        "binding",
                        null,
                        AuthenticationAssurance.None,
                        null
                    )
                )
            )
            .AddStrongAuthentication(options =>
            {
                options.Authority = "cloud";
                options.Issuer = "Test product";
                options.Methods = StrongAuthenticationMethods.Primary;
            })
            .BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        Assert.Null(scope.ServiceProvider.GetService<IPasskeyVerifier>());
        StrongAuthenticationService service =
            scope.ServiceProvider.GetRequiredService<StrongAuthenticationService>();
        AuthenticationActorScope actors =
            scope.ServiceProvider.GetRequiredService<AuthenticationActorScope>();

        AuthenticationTicket proof = await actors.RunAsAsync(
            new AuthenticationActor(
                new("cloud", TestUserIds.Of("seam-user")),
                "binding",
                legacy.Clock.GetUtcNow(),
                AuthenticationAssurance.Primary,
                0
            ),
            () => service.CompletePrimaryLoginAsync()
        );

        Assert.Equal(TestUserIds.Of("seam-user"), proof.Subject.UserId);
    }

    [Fact]
    public async Task ABlockedAccountWithAWrongPasswordAnswersLikeAnyWrongPassword()
    {
        var resolver = new BlockingResolver();
        await using PasswordFixture f = await BlockingFixtureAsync(resolver);
        resolver.Block("alice@example.com", f.Subject, "suspended");
        string stored = (
            await f.PasswordStore.ReadAsync(f.Subject, default)
        )!.Hash;

        PasswordLoginResult blocked = await f.LoginAsync(
            password: "wrong password value"
        );
        PasswordLoginResult unknown = await f.LoginAsync(
            "nobody@example.com",
            "wrong password value"
        );

        Assert.Equal(PasswordLoginStatus.Failed, blocked.Status);
        Assert.Equal(unknown.Status, blocked.Status);
        Assert.Null(blocked.Subject);
        Assert.Null(blocked.BlockedReason);
        Assert.Equal(2, f.Hasher.Verifies);
        Assert.Equal(stored, f.Hasher.VerifiedHashes.First());
        Assert.Equal(
            2,
            await f.AuditCountAsync("Authentication.PasswordRejected")
        );
        Assert.Equal(0, await f.AuditCountAsync("Authentication.LoginBlocked"));
    }

    [Fact]
    public async Task ABlockedAccountWithTheCorrectPasswordAnswersBlockedWithoutAProof()
    {
        var resolver = new BlockingResolver();
        string weak = Hash(
            PasswordFixture.Password,
            Argon2Type.DataIndependentAddressing,
            memory: 4096,
            time: 1
        );
        await using PasswordFixture f = await BlockingFixtureAsync(
            resolver,
            options =>
                options.LoginNameLimits = [new(TimeSpan.FromHours(1), 2)],
            weak
        );
        resolver.Block("alice@example.com", f.Subject, "suspended.by-admin_1");
        AuthenticationAccount before = await f.AccountAsync();
        Assert.False(
            (await f.LoginAsync(network: "198.51.100.9")).HasSecondFactor
        );
        // With a factor the result says so, so the caller can defer the
        // answer until every factor succeeded.
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    before with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            Totp.CreateSecret(),
                            0,
                            f.Clock.GetUtcNow()
                        ),
                    },
                    before.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );

        // The name budget is 2; a correct password gives its attempt back.
        PasswordLoginResult[] results =
        [
            await f.LoginAsync(network: "198.51.100.1"),
            await f.LoginAsync(network: "198.51.100.2"),
            await f.LoginAsync(network: "198.51.100.3"),
        ];

        PasswordLoginResult result = results[0];
        Assert.All(results, value =>
            Assert.Equal(PasswordLoginStatus.Blocked, value.Status)
        );
        Assert.Null(result.Proof);
        Assert.True(result.HasSecondFactor);
        Assert.Equal(f.Subject, result.Subject);
        Assert.Equal("suspended.by-admin_1", result.BlockedReason);
        Assert.Equal(f.Clock.GetUtcNow(), result.VerifiedAt);
        Assert.Equal(before.SecurityVersion, result.SecurityVersion);
        Assert.Equal(4, await f.AuditCountAsync("Authentication.LoginBlocked"));
        Assert.Equal(
            0,
            await f.AuditCountAsync("Authentication.PasswordRehashed")
        );
        Assert.Equal(
            weak,
            (await f.PasswordStore.ReadAsync(f.Subject, default))!.Hash
        );
        Assert.Empty((await f.AccountAsync()).Completions);

        // An active resolution's reason is ignored, even a malformed one.
        resolver.Unblock("alice@example.com", "not a reason code");
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync()).Status
        );
    }

    // A passkey alone counts as a second factor.
    [Theory]
    [InlineData(1)]
    [InlineData(64)]
    public async Task ABlockedReasonOfOneToSixtyFourCharactersIsReturnedWithAPasskeyFactor(
        int length
    )
    {
        var resolver = new BlockingResolver();
        await using PasswordFixture f = await BlockingFixtureAsync(resolver);
        string reason = new('r', length);
        resolver.Block("alice@example.com", f.Subject, reason);
        AuthenticationAccount before = await f.AccountAsync();
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    before with
                    {
                        Passkeys =
                        [
                            new(
                                "key",
                                "Key",
                                "public",
                                f.Clock.GetUtcNow(),
                                0,
                                [],
                                true,
                                false,
                                false,
                                "",
                                ""
                            ),
                        ],
                    },
                    before.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );

        PasswordLoginResult result = await f.LoginAsync();

        Assert.Equal(PasswordLoginStatus.Blocked, result.Status);
        Assert.Equal(reason, result.BlockedReason);
        Assert.True(result.HasSecondFactor);
    }

    [Theory]
    [InlineData("")]
    [InlineData("has space")]
    [InlineData(
        "x0123456789012345678901234567890123456789012345678901234567890123"
    )]
    public async Task AnInvalidBlockedReasonFailsOnlyAfterTheCorrectPassword(
        string reason
    )
    {
        var resolver = new BlockingResolver();
        await using PasswordFixture f = await BlockingFixtureAsync(resolver);
        resolver.Block("alice@example.com", f.Subject, reason);

        Assert.Equal(
            PasswordLoginStatus.Failed,
            (await f.LoginAsync(password: "wrong password value")).Status
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.LoginAsync()
        );
        Assert.Equal(0, await f.AuditCountAsync("Authentication.LoginBlocked"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AResolverOverridingOnlyOneResolutionIsRefused(bool login)
    {
        IAuthenticationAccountResolver partial = login
            ? new LoginOnlyResolver()
            : new SubjectOnlyResolver();

        // Registered by instance (or type), start fails (since 0.29.0).
        OptionsValidationException start =
            Assert.Throws<OptionsValidationException>(() =>
                new PasswordFixture(more: services =>
                    services.AddSingleton(partial)
                )
            );
        Assert.Contains("overrides only one of", start.Message);

        // A factory hides the type: the fixture resolves
        // PasswordCredentialService, which fails before any sign-in can take
        // the other default as Active.
        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                new PasswordFixture(more: services =>
                    services.AddSingleton(_ => partial)
                )
            );
        Assert.Contains(partial.GetType().FullName!, error.Message);
        Assert.Contains("ResolveLoginAsync", error.Message);
        Assert.Contains("ResolveSubjectAsync", error.Message);
    }

    [Fact]
    public async Task TheDefaultResolutionIsFindByLoginAsActive()
    {
        var resolver = new TestResolver();
        AuthenticationSubject subject = new("cloud", TestUserIds.Of("user-1"));
        resolver.Add("alice@example.com", subject);
        IAuthenticationAccountResolver port = resolver;

        AccountResolution? found = await port.ResolveLoginAsync(
            "alice@example.com",
            default
        );

        Assert.Equal(
            new AccountResolution(subject, AccountResolutionStatus.Active),
            found
        );
        Assert.Null(
            await port.ResolveLoginAsync("nobody@example.com", default)
        );
        Assert.Equal("[account resolution]", found!.ToString());
    }

    internal static string Hash(
        string password,
        Argon2Type type,
        int memory,
        int time,
        int lanes = 1,
        int hashLength = 32
    ) =>
        Argon2.Hash(
            new Argon2Config
            {
                Type = type,
                Version = Argon2Version.Nineteen,
                Password = Encoding.UTF8.GetBytes(password),
                Salt = RandomNumberGenerator.GetBytes(16),
                MemoryCost = memory,
                TimeCost = time,
                Lanes = lanes,
                Threads = lanes,
                HashLength = hashLength,
            }
        );

    private static async Task<PasswordFixture> BlockingFixtureAsync(
        BlockingResolver resolver,
        Action<PasswordCredentialOptions>? configure = null,
        string? importedHash = null
    )
    {
        var f = new PasswordFixture(configure: configure, more: services =>
            services.AddSingleton<IAuthenticationAccountResolver>(resolver)
        );
        await f.InitializeAsync();
        if (importedHash is null)
        {
            await f.SeedAsync();
        }
        else
        {
            await f.Passwords.ImportAsync(
                f.Subject,
                importedHash,
                "test:import"
            );
        }
        return f;
    }

    // Reports blocked logins through ResolveLoginAsync and ResolveSubjectAsync;
    // password reset stays on FindByLoginAsync.
    private sealed class BlockingResolver : IAuthenticationAccountResolver
    {
        private readonly System.Collections.Concurrent.ConcurrentDictionary<
            string,
            AccountResolution
        > _logins = new(StringComparer.OrdinalIgnoreCase);

        public void Block(
            string login,
            AuthenticationSubject subject,
            string? reason
        ) =>
            _logins[login] = new(subject, AccountResolutionStatus.Blocked)
            {
                Reason = reason,
            };

        public void Unblock(string login, string? reason = null) =>
            _logins[login] = _logins[login] with
            {
                Status = AccountResolutionStatus.Active,
                Reason = reason,
            };

        public Task<AuthenticationSubject?> FindByLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                _logins.TryGetValue(login, out AccountResolution? found)
                && found.Status == AccountResolutionStatus.Active
                    ? found.Subject
                    : null
            );

        public Task<AccountResolution?> ResolveLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                _logins.TryGetValue(login, out AccountResolution? found)
                    ? found
                    : null
            );

        public Task<AccountResolution?> ResolveSubjectAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<AccountResolution?>(
                _logins.Values.FirstOrDefault(found => found.Subject == subject)
                    ?? new AccountResolution(
                        subject,
                        AccountResolutionStatus.Active
                    )
            );
    }

    private sealed class LoginOnlyResolver : IAuthenticationAccountResolver
    {
        public Task<AuthenticationSubject?> FindByLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) => Task.FromResult<AuthenticationSubject?>(null);

        public Task<AccountResolution?> ResolveLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) => Task.FromResult<AccountResolution?>(null);
    }

    private sealed class SubjectOnlyResolver : IAuthenticationAccountResolver
    {
        public Task<AuthenticationSubject?> FindByLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) => Task.FromResult<AuthenticationSubject?>(null);

        public Task<AccountResolution?> ResolveSubjectAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult<AccountResolution?>(null);
    }

    private sealed class ThrowingReleaseLimiter : IAuthenticationAttemptLimiter
    {
        private int _releases;

        public int Releases => Volatile.Read(ref _releases);

        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(Result.Success());

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _releases);
            throw new InvalidOperationException(
                "The limit store is unavailable."
            );
        }
    }

    private sealed class LegacyHasher : IPasswordHasher
    {
        public string Hash(string password) => "legacy:" + password.Length;

        public PasswordVerification Verify(
            string password,
            string expectedHash
        ) => PasswordVerification.Failed;
    }

    // Accepts its own hashes; throws on anything else, as a hasher failing
    // on a malformed value might.
    private sealed class DummyThrowingHasher : IPasswordHasher
    {
        public string Hash(string password) => "own:" + password.Length;

        public PasswordVerification Verify(
            string password,
            string expectedHash
        ) => PasswordVerification.Failed;

        public bool IsSupportedHash(string storedHash) =>
            storedHash.StartsWith("own:", StringComparison.Ordinal)
                ? true
                : throw new InvalidOperationException("Unreadable hash.");
    }
}
