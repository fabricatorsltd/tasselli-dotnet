using System.Net;
using System.Reflection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002 at the login flow: each step judged by a Login point of its own,
// folded into the state the continuation keeps.
public sealed partial class LoginContinuationTests
{
    private const string Office = "198.51.100.7";
    private const string Branch = "192.0.2.7";

    private static readonly AccessDecision Denied = new(
        AccessOutcome.Deny,
        "deny",
        null,
        AccessReason.Rule,
        null
    );

    private static readonly AccessDecision MultiFactor = new(
        AccessOutcome.RequireMultiFactor,
        "mfa",
        null,
        AccessReason.Rule,
        null
    );

    [Fact]
    public async Task ADeferredCallbackKeepsTheHostZoneOfItsAddress()
    {
        await using PasswordFixture f = await FixtureAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();

        string token = await DeferAsync(f, h.With(Zoned(f, Office)), client);

        LoginAccessState state = (await h.FindAsync(token)).Access!;
        Assert.Equal((int)AccessOutcome.Allow, state.Outcome);
        Assert.Equal("office", state.HostZoneId);
    }

    [Fact]
    public async Task ADeferredCallbackDeniedForASubjectWithoutAFactorIsARejectedProviderLogin()
    {
        await using PasswordFixture f = await FixtureAsync();
        Harness h = new(f);

        await AssertErrorAsync("Authentication.ExternalRejected", () =>
            DeferAsync(f, h.With(Fixed(f, Denied)), PasswordFixture.NewClient())
        );
    }

    [Fact]
    public async Task ADeferredFinishFromAnotherZoneSharesNoZoneWithTheCallback()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedTotpAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        AccessRule mfa = AccessPolicyTestSupport.Rule(
            "mfa",
            AccessOutcome.RequireMultiFactor
        );
        string token = await DeferAsync(
            f,
            h.With(Zoned(f, Office, mfa)),
            client
        );

        LoginStep step = await h.With(Zoned(f, Branch, mfa))
            .FinishAsync(token, Start(client));

        Assert.Equal(LoginStepStatus.SecondFactorRequired, step.Status);
        Assert.Equal(StrongAuthenticationMethods.Totp, step.Methods);
        LoginAccessState state = (
            await h.FindAsync(step.Continuation!)
        ).Access!;
        Assert.Equal((int)AccessOutcome.RequireMultiFactor, state.Outcome);
        Assert.Null(state.HostZoneId);
    }

    [Fact]
    public async Task ADeferredFinishDeniedForASubjectWithoutAFactorSpendsTheContinuationAndAsksNoAuthority()
    {
        await using PasswordFixture f = await FixtureAsync();
        var authority = new CountingAuthority(f.Authority);
        Harness h = new(f, authority: authority);
        SessionClient client = PasswordFixture.NewClient();
        string token = await DeferAsync(
            f,
            h.With(Fixed(f, AccessDecision.Allowed)),
            client
        );

        await AssertInvalidProofAsync(() =>
            h.With(Fixed(f, Denied)).FinishAsync(token, Start(client))
        );

        Assert.Equal(0, authority.Calls);
        // Spent: a later finish that access lets through is no way in.
        await AssertInvalidProofAsync(() =>
            h.With(Fixed(f, AccessDecision.Allowed))
                .FinishAsync(token, Start(client))
        );
        Assert.Empty(h.Hook.Calls);
    }

    [Fact]
    public async Task AFinishThatOnlyRepeatsTheFactorPromptAsksTheAuthorityNothingMore()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedFactorsAsync(f);
        var authority = new CountingAuthority(f.Authority);
        Harness h = new(f, authority: authority);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep first = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        int asked = authority.Calls;

        LoginStep again = await h.Flow.FinishAsync(
            first.Continuation!,
            Start(client)
        );

        Assert.Equal(LoginStepStatus.SecondFactorRequired, again.Status);
        Assert.Equal(asked, authority.Calls);
    }

    [Fact]
    public async Task WithoutSetupSessionsOnlyALoginThatNeedsAFactorIsRefused()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        Harness h = new(f, configure: options =>
            options.Mfa.RestrictSetupRequiredSessions = false
        );
        SessionClient client = PasswordFixture.NewClient();

        LoginStep deferred = await h.With(Fixed(f, AccessDecision.Allowed))
            .FinishAsync(
                await DeferAsync(
                    f,
                    h.With(Fixed(f, AccessDecision.Allowed)),
                    client
                ),
                Start(client)
            );
        LoginStep primary = await h.With(Fixed(f, AccessDecision.Allowed))
            .StartAsync(await VerifyAsync(f, client), Start(client));

        Assert.Equal(LoginStepStatus.SignedIn, deferred.Status);
        Assert.Equal(LoginStepStatus.SignedIn, primary.Status);
    }

    [Fact]
    public async Task ADeferredFinishThatNeedsAFactorWithoutSetupSessionsIsRefusedBeforeAnythingIsReserved()
    {
        await using PasswordFixture f = await FixtureAsync();
        Harness h = new(f, configure: options =>
            options.Mfa.RestrictSetupRequiredSessions = false
        );
        SessionClient client = PasswordFixture.NewClient();
        string token = await DeferAsync(
            f,
            h.With(Fixed(f, MultiFactor)),
            client
        );

        await AssertErrorAsync("Authentication.MfaSetupRequired", () =>
            h.With(Fixed(f, MultiFactor)).FinishAsync(token, Start(client))
        );
        // Nothing was reserved, so the same answer comes again.
        await AssertErrorAsync("Authentication.MfaSetupRequired", () =>
            h.With(Fixed(f, MultiFactor)).FinishAsync(token, Start(client))
        );
    }

    [Fact]
    public async Task APrimaryThatNeedsAFactorWithoutSetupSessionsIsRefusedBeforeAContinuationIsWritten()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        Harness h = new(f, configure: options =>
            options.Mfa.RestrictSetupRequiredSessions = false
        );
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult verified = await VerifyAsync(f, client);

        await AssertErrorAsync("Authentication.MfaSetupRequired", () =>
            h.With(Fixed(f, MultiFactor)).StartAsync(verified, Start(client))
        );

        await using PasswordContext context = f.Factory.CreateDbContext();
        Assert.False(await context.Set<LoginContinuationRecord>().AnyAsync());
    }

    [Fact]
    public async Task TheSetupRestrictionFollowsTheSubjectsOwnPolicy()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        var facts = new IdentityFactsSource();
        facts.Principals[f.Subject] = new(f.Subject, []);
        // The flow's options issue setup sessions; the subject's policy
        // does not.
        var own = new TasselliIdentityOptions();
        own.Mfa.RestrictSetupRequiredSessions = false;
        Harness h = new(f, evaluator: _ =>
            new(
                facts,
                f.Store,
                Options.Create(own),
                f.Services.GetRequiredService<
                    IOptions<StrongAuthenticationOptions>
                >(),
                Options.Create(
                    new InteractiveSessionOptions
                    {
                        Authority = "cloud",
                        ApplicationId = "test-product",
                    }
                ),
                f.Clock
            )
        );
        SessionClient client = PasswordFixture.NewClient();

        await AssertErrorAsync("Authentication.MfaSetupRequired", async () =>
            await h.With(Fixed(f, MultiFactor))
                .StartAsync(await VerifyAsync(f, client), Start(client))
        );
    }

    [Fact]
    public async Task ADeniedPasswordWithoutAFactorIsAWrongPasswordBeforeTheAuthorityIsAsked()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        var authority = new CountingAuthority(f.Authority);
        Harness h = new(f, authority: authority);
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult verified = await VerifyAsync(f, client);

        await AssertErrorAsync("Authentication.InvalidCredentials", () =>
            h.With(Fixed(f, Denied)).StartAsync(verified, Start(client))
        );

        Assert.Equal(0, authority.Calls);
    }

    [Fact]
    public async Task AnAllowedLoginWithAFactorTheAuthorityDoesNotAskSignsInWithoutIt()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedTotpAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();

        LoginStep step = await h.With(Fixed(f, AccessDecision.Allowed))
            .StartAsync(await VerifyAsync(f, client), Start(client));

        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
    }

    [Fact]
    public async Task RequireMultiFactorOffersOnlyTheEnrolledFactorsTheAuthorityAdmits()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedTotpAsync(f);
        Harness totpOnly = new(f);
        SessionClient client = PasswordFixture.NewClient();

        LoginStep enrolled = await totpOnly
            .With(Fixed(f, MultiFactor))
            .StartAsync(await VerifyAsync(f, client), Start(client));

        await using PasswordFixture g = await FixtureAsync();
        await SeedFactorsAsync(g);
        g.Authority.LoginAssurance = AuthenticationAssurance.Primary;
        Harness narrowed = new(g, authority: new WithoutRecovery(g.Authority));
        SessionClient other = PasswordFixture.NewClient();
        LoginStep admitted = await narrowed
            .With(Fixed(g, MultiFactor))
            .StartAsync(await VerifyAsync(g, other), Start(other));

        // No recovery codes enrolled: none offered.
        Assert.Equal(StrongAuthenticationMethods.Totp, enrolled.Methods);
        // Recovery codes the authority does not admit: none offered.
        Assert.Equal(StrongAuthenticationMethods.Totp, admitted.Methods);
    }

    [Fact]
    public async Task ADeniedBlockedSubjectIsOfferedOnlyTheFactorsItEnrolled()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedTotpAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        string token = await DeferAsync(
            f,
            h.With(Fixed(f, Denied)),
            client,
            AccountResolutionStatus.Blocked
        );

        LoginStep step = await h.With(Fixed(f, Denied))
            .FinishAsync(token, Start(client));

        Assert.Equal(LoginStepStatus.SecondFactorRequired, step.Status);
        Assert.Equal(StrongAuthenticationMethods.Totp, step.Methods);
    }

    [Fact]
    public async Task AFlowWithoutAccessStillRefusesTheDenyAContinuationKept()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedTotpAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        string token = await DeferAsync(f, h.With(Fixed(f, Denied)), client);

        await AssertInvalidProofAsync(() =>
            h.Flow.FinishAsync(token, Start(client))
        );
        Assert.Empty(h.Hook.Calls);
    }

    [Fact]
    public async Task TheSecondFactorKeepsThePersistenceOfTheFirstStart()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep first = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client) with
            {
                Persistent = false,
            }
        );

        LoginStep signedIn = await h.Flow.CompleteSecondFactorAsync(
            first.Continuation!,
            StrongAuthenticationMethods.Totp,
            Code(f, secret),
            Start(client) with
            {
                Persistent = true,
            }
        );

        Assert.False(signedIn.Grant!.Session.Persistent);
    }

    [Fact]
    public async Task AReplayedPrimaryIsJudgedAsAStepOfItsOwn()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStart start = Start(client);
        LoginStep first = await h.With(Fixed(f, AccessDecision.Allowed))
            .StartAsync(await VerifyAsync(f, client), start);

        // A Deny on the replay answers as a wrong password.
        await AssertErrorAsync("Authentication.InvalidCredentials", () =>
            h.With(Fixed(f, Denied)).FinishAsync(first.Continuation!, start)
        );
        // A factor first required now cannot restrict the replayed session.
        await AssertErrorAsync("Authentication.MfaLoginRequired", () =>
            h.With(Fixed(f, MultiFactor))
                .FinishAsync(first.Continuation!, start)
        );
    }

    [Fact]
    public async Task AReplayedSecondFactorUnderADenyIsRefusedAndSignaled()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStart start = Start(client);
        LoginStep first = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            start
        );
        string code = Code(f, secret);
        await h.Flow.CompleteSecondFactorAsync(
            first.Continuation!,
            StrongAuthenticationMethods.Totp,
            code,
            start
        );
        var signals = new RecordingSignalWriter();

        await AssertErrorAsync("Authentication.AccessDenied", () =>
            h.With(Fixed(f, Denied, signals))
                .CompleteSecondFactorAsync(
                    first.Continuation!,
                    StrongAuthenticationMethods.Totp,
                    code,
                    start
                )
        );

        Assert.Equal(
            SecurityRules.AccessDeny,
            Assert.Single(signals.Signals).Rule
        );
    }

    [Fact]
    public async Task ADeferredCallbackChecksTheSubjectFirst()
    {
        using var metrics = new AccessMetrics();
        await using PasswordFixture f = await FixtureAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        var nobody = new AuthenticationSubject("cloud", Guid.Empty);

        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.With(Fixed(f, AccessDecision.Allowed))
                .StartDeferredAsync(
                    nobody,
                    LoginMethods.ExternalProvider,
                    f.Clock.GetUtcNow(),
                    Epoch(AuthenticationRules.Empty(nobody)),
                    AuthenticationRules.Hash(client.Binding),
                    null,
                    new(nobody, AccountResolutionStatus.Active)
                )
        );

        // Refused before the Login point judged anything.
        Assert.Empty(metrics.Seen);
    }

    [Fact]
    public async Task ADenyForASubjectWhoseOnlyFactorTheHostCannotAskIsAWrongPassword()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedPasskeyAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        var signals = new RecordingSignalWriter();
        PasswordLoginResult verified = await VerifyAsync(f, client);

        // The Login point counts the passkey, but the host's methods offer
        // none: no factor is asked and the Deny refuses as the primary does.
        await AssertErrorAsync("Authentication.InvalidCredentials", () =>
            h.With(Fixed(f, Denied, signals))
                .StartAsync(verified, Start(client))
        );

        Assert.Empty(signals.Signals);
    }

    [Fact]
    public async Task APasswordServiceBuiltWithoutTheLoginPointVerifiesAsBefore()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        var passwords = new PasswordCredentialService(
            f.Services.GetRequiredService<PasswordVerifier>(),
            f.Services.GetRequiredService<IPasswordCredentialStore>(),
            f.Services.GetRequiredService<IAuthenticationAttemptLimiter>(),
            f.Services.GetRequiredService<IAuthenticationAccountResolver>(),
            f.Services.GetRequiredService<IStrongAuthenticationStore>(),
            f.Services.GetRequiredService<IStrongAuthenticationAuthority>(),
            f.Services.GetRequiredService<
                IOptions<StrongAuthenticationOptions>
            >(),
            f.Services.GetRequiredService<
                IOptions<PasswordCredentialOptions>
            >(),
            f.Services.GetRequiredService<AuthenticationActorScope>(),
            f.Clock,
            f.Services.GetRequiredService<PasswordPolicyChecker>()
        );

        PasswordLoginResult result = await passwords.VerifyLoginAsync(
            new(
                "alice@example.com",
                PasswordFixture.Password,
                PasswordFixture.NewClient()
            )
            {
                NetworkPartition = PasswordFixture.Network,
            },
            false,
            default
        );

        Assert.Null(passwords.Access);
        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);
    }

    // A passkey without a TOTP or recovery codes.
    private static async Task SeedPasskeyAsync(PasswordFixture f)
    {
        await f.SeedAsync();
        AuthenticationAccount account = await f.AccountAsync();
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Passkeys =
                        [
                            new(
                                "credential",
                                "Security key",
                                "public-key",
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
                    account.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
    }

    private static async Task<string> DeferAsync(
        PasswordFixture f,
        LoginFlowService flow,
        SessionClient client,
        AccountResolutionStatus status = AccountResolutionStatus.Active
    ) =>
        await flow.StartDeferredAsync(
            f.Subject,
            LoginMethods.ExternalProvider,
            f.Clock.GetUtcNow(),
            Epoch(
                await f.Store.ReadAsync(f.Subject, default)
                    ?? AuthenticationRules.Empty(f.Subject)
            ),
            AuthenticationRules.Hash(client.Binding),
            null,
            new(f.Subject, status)
        );

    // A TOTP without recovery codes.
    private static async Task SeedTotpAsync(PasswordFixture f)
    {
        await f.SeedAsync();
        AuthenticationAccount account = await f.AccountAsync();
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            Tasselli.Authentication.Totp.CreateSecret(),
                            0,
                            f.Clock.GetUtcNow()
                        ),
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
    }

    private static LoginAccess Fixed(
        PasswordFixture f,
        AccessDecision decision,
        ISecuritySignalWriter? signals = null
    ) => Judge(f, new FixedEvaluator(decision), Office, signals);

    // The policy of two host zones, office and branch.
    private static LoginAccess Zoned(
        PasswordFixture f,
        string address,
        params AccessRule[] rules
    ) =>
        Judge(
            f,
            new AccessPolicyEvaluator(
                AccessPolicyTestSupport.Snapshot(
                    zones:
                    [
                        AccessPolicyTestSupport.Zone(
                            "office",
                            "198.51.100.0/24"
                        ),
                        AccessPolicyTestSupport.Zone("branch", "192.0.2.0/24"),
                    ],
                    rules: rules
                )
            ),
            address,
            null
        );

    private static LoginAccess Judge(
        PasswordFixture f,
        IAccessPolicyEvaluator evaluator,
        string address,
        ISecuritySignalWriter? signals
    ) =>
        new(
            new StepContext(IPAddress.Parse(address)),
            evaluator,
            null,
            DispatchProxy.Create<IStrongAuthenticationStore, NoStore>(),
            "cloud",
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey,
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey,
            f.Clock,
            signals
        );

    private sealed class StepContext(IPAddress address) : IAccessRequestContext
    {
        public bool IsAvailable => true;

        public IPAddress? Address => address;

        public AccessPoint Point => AccessPoint.Login;

        public ValueTask<PreSessionResult> PreSessionAsync(
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class FixedEvaluator(AccessDecision decision)
        : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(decision);
    }

    private sealed class CountingAuthority(IStrongAuthenticationAuthority inner)
        : IStrongAuthenticationAuthority
    {
        public int Calls { get; private set; }

        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => inner.GetActorAsync(cancellationToken);

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            return inner.AuthorizeAsync(
                actor,
                subject,
                operation,
                cancellationToken
            );
        }
    }

    // An authority whose login policy admits no recovery code.
    private sealed class WithoutRecovery(IStrongAuthenticationAuthority inner)
        : IStrongAuthenticationAuthority
    {
        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => inner.GetActorAsync(cancellationToken);

        public async Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        )
        {
            AuthenticationPolicy policy = await inner.AuthorizeAsync(
                actor,
                subject,
                operation,
                cancellationToken
            );
            return policy with
            {
                Methods =
                    policy.Methods & ~StrongAuthenticationMethods.Recovery,
            };
        }
    }
}
