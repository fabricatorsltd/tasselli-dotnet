using Isopoh.Cryptography.Argon2;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Section 4.9: tightening the password policy never locks anyone out.
public sealed class PasswordComplianceTests
{
    private const string NewPassword =
        "a much longer correct horse battery staple";

    [Fact]
    public async Task AWeakPasswordUnderRequireChangeAtLoginRestrictsUntilTheChange()
    {
        var policy = new MutablePolicy { MinimumLength = 30 };
        await using PasswordFixture f = await FixtureAsync(policy);
        await SeedShortAsync(f);
        (SessionGrant first, _) = await LoginAsync(f);
        (SessionGrant second, _) = await LoginAsync(f);
        policy.Enforcement = PasswordPolicyEnforcement.RequireChangeAtLogin;

        (SessionGrant restricted, SessionClient client) = await LoginAsync(f);

        Assert.Equal(
            SessionRestrictionKind.PasswordChangeRequired,
            restricted.Session.Restriction!.Kind
        );
        Assert.Equal(
            restricted.Session.CreatedAt + TimeSpan.FromHours(1),
            restricted.Session.AbsoluteExpiresAt
        );
        Assert.True(await MarkerAsync(f));
        SessionIdentity identity = await AuthenticateAsync(f, restricted);
        Assert.Equal(
            "Authentication.SessionRestricted",
            Assert
                .Throws<StrongAuthenticationException>(
                    identity.RequireUnrestricted
                )
                .Code
        );
        // A session that existed before gets the restriction dynamically.
        Assert.Equal(
            SessionRestrictionKind.PasswordChangeRequired,
            (await AuthenticateAsync(f, first)).Session.Restriction!.Kind
        );

        (bool revoked, bool? lifted) = await ChangeAsync(f, restricted, client);

        Assert.True(revoked);
        Assert.True(lifted);
        Assert.False(await MarkerAsync(f));
        Assert.Null(
            (await AuthenticateAsync(f, restricted)).Session.Restriction
        );
        foreach (SessionGrant other in new[] { first, second })
        {
            Assert.Equal(
                "Authentication.InvalidSession",
                (
                    await Assert.ThrowsAsync<StrongAuthenticationException>(
                        () =>
                            AuthenticateAsync(f, other)
                    )
                ).Code
            );
        }
        Assert.Equal(
            1,
            await f.AuditCountAsync("Authentication.PasswordChanged")
        );
    }

    [Fact]
    public async Task OnChangeWritesNoMarkerAndRestrictsNothing()
    {
        var policy = new MutablePolicy { MinimumLength = 30 };
        await using PasswordFixture f = await FixtureAsync(policy);
        await SeedShortAsync(f);

        (SessionGrant grant, _) = await LoginAsync(f);

        Assert.Null(grant.Session.Restriction);
        Assert.False(await MarkerAsync(f));
    }

    [Fact]
    public async Task AnImportedHashIsRehashedAndStillMarked()
    {
        var policy = new MutablePolicy
        {
            MinimumLength = 30,
            Enforcement = PasswordPolicyEnforcement.RequireChangeAtLogin,
        };
        await using PasswordFixture f = await FixtureAsync(policy);
        Assert.Equal(
            PasswordImportStatus.Imported,
            await f.Passwords.ImportAsync(
                f.Subject,
                PasswordCredentialTests.Hash(
                    PasswordFixture.Password,
                    Argon2Type.DataIndependentAddressing,
                    memory: 4096,
                    time: 1
                ),
                "lab:password-backfill"
            )
        );

        (SessionGrant grant, _) = await LoginAsync(f);

        Assert.Equal(
            1,
            (await f.PasswordStore.ReadAsync(f.Subject, default))!.Version
        );
        Assert.Equal(
            SessionRestrictionKind.PasswordChangeRequired,
            grant.Session.Restriction!.Kind
        );
        Assert.True(await MarkerAsync(f));
    }

    [Fact]
    public async Task AFailingReCheckLetsTheLoginThroughUnchanged()
    {
        long failures = 0;
        using System.Diagnostics.Metrics.MeterListener listener =
            PostLoginHookTests.Listen(
                "tasselli.password_login.recheck_failures",
                value => Interlocked.Add(ref failures, value)
            );
        var policy = new MutablePolicy
        {
            Enforcement = PasswordPolicyEnforcement.RequireChangeAtLogin,
        };
        await using PasswordFixture f = await FixtureAsync(
            policy,
            more: services =>
                services.AddSingleton<IPasswordCandidateCheck>(
                    new ThrowingCheck()
                )
        );
        await SeedShortAsync(f);

        (SessionGrant grant, _) = await LoginAsync(f);

        Assert.Null(grant.Session.Restriction);
        Assert.False(await MarkerAsync(f));
        Assert.Equal(1, Interlocked.Read(ref failures));
    }

    [Fact]
    public async Task AStoreWithoutMarkersIsCountedAndTheLoginCompletes()
    {
        long unsupported = 0;
        using System.Diagnostics.Metrics.MeterListener listener =
            PostLoginHookTests.Listen(
                "tasselli.password_login.compliance_unsupported",
                value => Interlocked.Add(ref unsupported, value)
            );
        var policy = new MutablePolicy
        {
            MinimumLength = 30,
            Enforcement = PasswordPolicyEnforcement.RequireChangeAtLogin,
        };
        LegacyPasswords? legacy = null;
        await using PasswordFixture f = await FixtureAsync(
            policy,
            more: services =>
                services.AddScoped<IPasswordCredentialStore>(provider =>
                    legacy = new(
                        provider.GetRequiredService<IStrongAuthenticationStore>()
                            as IPasswordCredentialStore
                            ?? throw new InvalidOperationException()
                    )
                )
        );
        await SeedShortAsync(f);

        (SessionGrant grant, _) = await LoginAsync(f);

        Assert.NotNull(legacy);
        Assert.Null(grant.Session.Restriction);
        Assert.Equal(1, Interlocked.Read(ref unsupported));
    }

    [Fact]
    public async Task ACancellationOutsideTheRequestFailsTheReCheckOpen()
    {
        long failures = 0;
        using System.Diagnostics.Metrics.MeterListener listener =
            PostLoginHookTests.Listen(
                "tasselli.password_login.recheck_failures",
                value => Interlocked.Add(ref failures, value)
            );
        var policy = new MutablePolicy
        {
            Enforcement = PasswordPolicyEnforcement.RequireChangeAtLogin,
        };
        await using PasswordFixture f = await FixtureAsync(
            policy,
            more: services =>
                services.AddSingleton<IPasswordCandidateCheck>(
                    new CancelingCheck()
                )
        );
        await SeedShortAsync(f);

        (SessionGrant grant, _) = await LoginAsync(f);

        Assert.Null(grant.Session.Restriction);
        Assert.Equal(1, Interlocked.Read(ref failures));
    }

    [Fact]
    public async Task AMarkerWriteThatThrowsACancellationIsCountedAndTheLoginCompletes()
    {
        long failures = 0;
        using System.Diagnostics.Metrics.MeterListener listener =
            PostLoginHookTests.Listen(
                "tasselli.password_login.recheck_failures",
                value => Interlocked.Add(ref failures, value)
            );
        var policy = new MutablePolicy
        {
            MinimumLength = 30,
            Enforcement = PasswordPolicyEnforcement.RequireChangeAtLogin,
        };
        await using PasswordFixture f = await FixtureAsync(
            policy,
            more: FailingMarkers(() => throw new OperationCanceledException())
        );
        await SeedShortAsync(f);

        (SessionGrant grant, _) = await LoginAsync(f);

        Assert.Null(grant.Session.Restriction);
        Assert.Equal(1, Interlocked.Read(ref failures));
    }

    [Fact]
    public async Task AMarkerWriteFailingAfterTheRequestWasCanceledIsStillCounted()
    {
        long failures = 0;
        using System.Diagnostics.Metrics.MeterListener listener =
            PostLoginHookTests.Listen(
                "tasselli.password_login.recheck_failures",
                value => Interlocked.Add(ref failures, value)
            );
        var policy = new MutablePolicy
        {
            MinimumLength = 30,
            Enforcement = PasswordPolicyEnforcement.RequireChangeAtLogin,
        };
        using var cancel = new CancellationTokenSource();
        await using PasswordFixture f = await FixtureAsync(
            policy,
            more: FailingMarkers(() =>
            {
                cancel.Cancel();
                throw new InvalidOperationException("marker store unavailable");
            })
        );
        await SeedShortAsync(f);
        using IServiceScope scope = f.NewScope();

        // What the login does with the canceled request afterwards is not
        // pinned; only that the marker failure itself was absorbed.
        Exception? error = await Record.ExceptionAsync(() =>
            scope
                .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                .VerifyLoginAsync(
                    new(
                        "alice@example.com",
                        PasswordFixture.Password,
                        PasswordFixture.NewClient()
                    ),
                    cancel.Token
                )
        );

        Assert.True(error is null or OperationCanceledException, $"{error}");
        Assert.Equal(1, Interlocked.Read(ref failures));
    }

    [Fact]
    public async Task AnEnrollmentDoesNotLiftWhileThePasswordChangeIsPending()
    {
        var policy = new MutablePolicy
        {
            MinimumLength = 30,
            Enforcement = PasswordPolicyEnforcement.RequireChangeAtLogin,
            Mfa = new() { Required = true },
        };
        await using PasswordFixture f = await FixtureAsync(policy);
        await SeedShortAsync(f);

        (SessionGrant grant, SessionClient client) = await LoginAsync(f);
        Assert.Equal(
            SessionRestrictionKind.SetupRequired,
            grant.Session.Restriction!.Kind
        );
        await AddFactorAsync(f, totp: true);

        Assert.Null(await LiftAsync(f, grant, client));
        Assert.Equal(
            SessionRestrictionKind.SetupRequired,
            (await AuthenticateAsync(f, grant)).Session.Restriction!.Kind
        );
        (_, bool? lifted) = await ChangeAsync(f, grant, client);
        Assert.True(lifted);
        Assert.Null((await AuthenticateAsync(f, grant)).Session.Restriction);
    }

    [Fact]
    public async Task SwitchingBackToOnChangeDropsOnlyTheDynamicRestriction()
    {
        var policy = new MutablePolicy { MinimumLength = 30 };
        await using PasswordFixture f = await FixtureAsync(policy);
        await SeedShortAsync(f);
        (SessionGrant before, _) = await LoginAsync(f);
        policy.Enforcement = PasswordPolicyEnforcement.RequireChangeAtLogin;
        (SessionGrant created, SessionClient client) = await LoginAsync(f);
        Assert.Equal(
            SessionRestrictionKind.PasswordChangeRequired,
            (await AuthenticateAsync(f, before)).Session.Restriction!.Kind
        );

        policy.Enforcement = PasswordPolicyEnforcement.OnChange;

        Assert.Null((await AuthenticateAsync(f, before)).Session.Restriction);
        Assert.Equal(
            SessionRestrictionKind.PasswordChangeRequired,
            (await AuthenticateAsync(f, created)).Session.Restriction!.Kind
        );
        (_, bool? lifted) = await ChangeAsync(f, created, client);
        Assert.True(lifted);
        Assert.Null((await AuthenticateAsync(f, created)).Session.Restriction);
    }

    [Fact]
    public async Task ATotpOnlySubjectKeepsSigningInWhenOnlyPasskeysAreAllowed()
    {
        var policy = new MutablePolicy
        {
            Mfa = new()
            {
                Required = true,
                AllowedFactors = StrongAuthenticationMethods.Passkey,
            },
        };
        await using PasswordFixture f = await FixtureAsync(policy);
        await f.SeedAsync();
        string secret = await AddFactorAsync(f, totp: true);
        f.Authority.LoginAssurance = AuthenticationAssurance.Recovery;
        SessionClient client = PasswordFixture.NewClient();
        using IServiceScope scope = f.NewScope();
        LoginFlowService flow =
            scope.ServiceProvider.GetRequiredService<LoginFlowService>();
        LoginStep step = await flow.StartAsync(
            await scope
                .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                .VerifyLoginAsync(
                    new("alice@example.com", PasswordFixture.Password, client),
                    false,
                    default
                ),
            new(client, InteractiveSessionService.NewRequestId())
        );
        Assert.Equal(StrongAuthenticationMethods.Totp, step.Methods);

        SessionGrant grant = (
            await flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Tasselli.Authentication.Totp.Compute(
                    secret,
                    f.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
                ),
                new(client, InteractiveSessionService.NewRequestId())
            )
        ).Grant!;

        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            grant.Session.Authentication.Assurance
        );
        Assert.Equal(
            SessionRestrictionKind.SetupRequired,
            grant.Session.Restriction!.Kind
        );
        await AddFactorAsync(f, totp: false);
        Assert.True(await LiftAsync(f, grant, client));
        Assert.Null((await AuthenticateAsync(f, grant)).Session.Restriction);
    }

    [Fact]
    public async Task NoMarkerIsWrittenForASubjectWithoutAnAccount()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var unknown = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("user-9")
        );

        Assert.False(
            await f.PasswordStore.MarkComplianceAsync(
                unknown,
                0,
                false,
                f.Clock.GetUtcNow(),
                default
            )
        );
        await using PasswordContext context = f.Factory.CreateDbContext();
        Assert.Equal(
            0,
            await context.Set<AuthenticationAccountRecord>().CountAsync()
        );
    }

    [Fact]
    public Task ASetRacingTheMarkerAlwaysWinsOnSqlite() => RaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ASetRacingTheMarkerAlwaysWinsOnPostgres() => RaceAsync(true);

    private static async Task RaceAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
        await f.SeedAsync();
        long stale = (await f.AccountAsync()).CredentialVersion;
        await f.Passwords.SetPasswordAsync(
            f.Subject,
            NewPassword,
            "test:set",
            FactorChangeSessionEffect.Preserve
        );
        Assert.False(
            await f.PasswordStore.MarkComplianceAsync(
                f.Subject,
                stale,
                false,
                f.Clock.GetUtcNow(),
                default
            )
        );
        Assert.False(await MarkerAsync(f));

        for (int round = 0; round < 10; round++)
        {
            long read = (await f.AccountAsync()).CredentialVersion;
            using IServiceScope scope = f.NewScope();
            PasswordCredentialService passwords =
                scope.ServiceProvider.GetRequiredService<PasswordCredentialService>();
            await Task.WhenAll(
                Task.Run(() =>
                    passwords.SetPasswordAsync(
                        f.Subject,
                        round % 2 == 0 ? PasswordFixture.Password : NewPassword,
                        "test:set",
                        FactorChangeSessionEffect.Preserve
                    )
                ),
                Task.Run(() =>
                    f.PasswordStore.MarkComplianceAsync(
                        f.Subject,
                        read,
                        false,
                        f.Clock.GetUtcNow(),
                        default
                    )
                )
            );
            Assert.False(await MarkerAsync(f));
        }
    }

    private static async Task<PasswordFixture> FixtureAsync(
        MutablePolicy policy,
        Action<IServiceCollection>? more = null
    )
    {
        var facts = new IdentityFactsSource();
        var f = new PasswordFixture(more: services =>
        {
            services.AddSingleton<IAuthenticationFactsSource>(facts);
            services.AddSingleton<IIdentityPolicyProvider>(policy);
            services.AddInteractiveSessions(options =>
            {
                options.Authority = "cloud";
                options.ApplicationId = "test-product";
            });
            services.AddTasselliIdentityPolicy(_ => { });
            more?.Invoke(services);
        });
        facts.Principals[f.Subject] = new(f.Subject, ["member"]);
        await f.InitializeAsync();
        return f;
    }

    // Written past the policy, as an account set under a looser one.
    private static async Task SeedShortAsync(PasswordFixture f) =>
        Assert.Equal(
            PasswordWriteStatus.Written,
            await f.PasswordStore.WriteAsync(
                new(
                    f.Subject,
                    PasswordWriteKind.Set,
                    f.Hasher.Hash(PasswordFixture.Password),
                    f.Clock.GetUtcNow()
                )
                {
                    ActorKey = "test:seed",
                },
                default
            )
        );

    private static async Task<(SessionGrant, SessionClient)> LoginAsync(
        PasswordFixture f
    )
    {
        using IServiceScope scope = f.NewScope();
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult result = await scope
            .ServiceProvider.GetRequiredService<PasswordCredentialService>()
            .VerifyLoginAsync(
                new("alice@example.com", PasswordFixture.Password, client)
            );
        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);
        SessionGrant grant = await scope
            .ServiceProvider.GetRequiredService<InteractiveSessionService>()
            .LoginWithInformationAsync(
                f.Subject,
                result.Proof!.Token,
                InteractiveSessionService.NewRequestId(),
                client,
                null
            );
        return (grant, client);
    }

    // One request: a fresh scope, as the session handler has.
    private static async Task<SessionIdentity> AuthenticateAsync(
        PasswordFixture f,
        SessionGrant grant
    )
    {
        using IServiceScope scope = f.NewScope();
        return await scope
            .ServiceProvider.GetRequiredService<InteractiveSessionService>()
            .AuthenticateAsync(grant.AccessToken, Session(grant));
    }

    // The client of the established session, as the session handler sees it.
    private static SessionClient Session(SessionGrant grant) =>
        new(grant.Session.Profile, grant.Session.ClientId, grant.Binding);

    // The change-password route: change, then the best-effort lift.
    private static async Task<(bool Revoked, bool? Lifted)> ChangeAsync(
        PasswordFixture f,
        SessionGrant grant,
        SessionClient client
    )
    {
        using IServiceScope scope = f.NewScope();
        SessionAuthentication login = grant.Session.Authentication;
        bool revoked = await scope
            .ServiceProvider.GetRequiredService<AuthenticationActorScope>()
            .RunAsAsync(
                new AuthenticationActor(
                    login.Subject,
                    grant.Binding,
                    login.AuthenticatedAt,
                    login.Assurance,
                    login.SecurityVersion
                ),
                () =>
                    scope
                        .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                        .ChangePasswordAsync(
                            PasswordFixture.Password,
                            NewPassword,
                            PasswordFixture.Network,
                            grant.Session.Id
                        )
            );
        bool? lifted = await scope
            .ServiceProvider.GetRequiredService<InteractiveSessionService>()
            .LiftRepairedRestrictionAsync(
                grant.AccessToken,
                Session(grant),
                default
            );
        return (revoked, lifted);
    }

    private static async Task<bool?> LiftAsync(
        PasswordFixture f,
        SessionGrant grant,
        SessionClient client
    )
    {
        using IServiceScope scope = f.NewScope();
        return await scope
            .ServiceProvider.GetRequiredService<InteractiveSessionService>()
            .LiftRepairedRestrictionAsync(
                grant.AccessToken,
                Session(grant),
                default
            );
    }

    private static async Task<bool> MarkerAsync(PasswordFixture f) =>
        Assert
            .Single(
                await f.Store.ReadFactorSummariesAsync(
                    "cloud",
                    [f.Subject.UserId],
                    default
                )
            )
            .PasswordChangeRequired;

    // A simulated enrollment, committed as the enrollment routes would.
    private static async Task<string> AddFactorAsync(
        PasswordFixture f,
        bool totp
    )
    {
        AuthenticationAccount account = await f.AccountAsync();
        string secret = Tasselli.Authentication.Totp.CreateSecret();
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    totp
                        ? account with
                        {
                            Totp = new(
                                "totp",
                                "Authenticator",
                                secret,
                                0,
                                f.Clock.GetUtcNow()
                            ),
                        }
                        : account with
                        {
                            Passkeys =
                            [
                                new(
                                    "passkey-1",
                                    "Laptop",
                                    "public-key",
                                    f.Clock.GetUtcNow(),
                                    0,
                                    [],
                                    true,
                                    false,
                                    false,
                                    "attestation",
                                    "client-data"
                                ),
                            ],
                        },
                    account.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Enrolled"
                ),
                default
            )
        );
        return secret;
    }

    private sealed class MutablePolicy : IIdentityPolicyProvider
    {
        public int MinimumLength { get; set; } = 12;

        public PasswordPolicyEnforcement Enforcement { get; set; }

        public MfaPolicy Mfa { get; set; } = new();

        public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                new PasswordPolicy(MinimumLength, 128)
                {
                    Enforcement = Enforcement,
                }
            );

        public ValueTask<MfaPolicy> GetMfaPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(Mfa);
    }

    private sealed class ThrowingCheck : IPasswordCandidateCheck
    {
        public ValueTask<bool> IsAcceptableAsync(
            string candidate,
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("blocklist unavailable");
    }

    // Throws a cancellation while the request token is not canceled.
    private sealed class CancelingCheck : IPasswordCandidateCheck
    {
        public ValueTask<bool> IsAcceptableAsync(
            string candidate,
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => throw new OperationCanceledException();
    }

    private static Action<IServiceCollection> FailingMarkers(Action fail) =>
        services =>
            services.AddScoped<IPasswordCredentialStore>(
                provider => new FailingMarkerPasswords(
                    provider.GetRequiredService<IStrongAuthenticationStore>()
                        as IPasswordCredentialStore
                        ?? throw new InvalidOperationException(),
                    fail
                )
            );

    // The store of the fixture, with a compliance marker write that fails.
    private sealed class FailingMarkerPasswords(
        IPasswordCredentialStore inner,
        Action fail
    ) : IPasswordCredentialStore
    {
        public Task<PasswordCredential?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => inner.ReadAsync(subject, cancellationToken);

        public Task<PasswordWriteStatus> WriteAsync(
            PasswordWrite write,
            CancellationToken cancellationToken
        ) => inner.WriteAsync(write, cancellationToken);

        public Task RecordRejectionAsync(
            string authority,
            AuthenticationSubject? subject,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.RecordRejectionAsync(
                authority,
                subject,
                now,
                cancellationToken
            );

        public Task<bool> MarkComplianceAsync(
            AuthenticationSubject subject,
            long expectedCredentialVersion,
            bool compliant,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            fail();
            return Task.FromResult(false);
        }
    }

    // A third-party store written against 0.25: no compliance marker.
    private sealed class LegacyPasswords(IPasswordCredentialStore inner)
        : IPasswordCredentialStore
    {
        public Task<PasswordCredential?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => inner.ReadAsync(subject, cancellationToken);

        public Task<PasswordWriteStatus> WriteAsync(
            PasswordWrite write,
            CancellationToken cancellationToken
        ) => inner.WriteAsync(write, cancellationToken);

        public Task RecordRejectionAsync(
            string authority,
            AuthenticationSubject? subject,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.RecordRejectionAsync(
                authority,
                subject,
                now,
                cancellationToken
            );
    }
}
