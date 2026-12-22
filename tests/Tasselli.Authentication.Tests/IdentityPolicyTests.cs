using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

public sealed class IdentityPolicyTests
{
    private static readonly AuthenticationSubject Subject = new(
        "cloud",
        TestUserIds.Of("user-1")
    );
    private static readonly DateTimeOffset Now =
        DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    private static readonly AuthenticationFactorState NoFactor = new(
        false,
        0,
        false
    );
    private static readonly AuthenticationFactorState Totp = new(
        true,
        0,
        false
    );

    [Fact]
    public void GlobalAndRoleRulesApplyFromEnforceFrom()
    {
        AuthenticationPolicyEvaluator optional = Evaluator();
        AuthenticationRequirements none = optional.Evaluate(
            Facts(),
            NoFactor,
            true,
            AuthenticationAssurance.Primary,
            Now
        );
        Assert.False(none.MfaRequired);
        Assert.False(none.SetupRequired);
        Assert.Null(none.MfaEnforceFrom);

        AuthenticationRequirements global = Evaluator(options =>
                options.Mfa.Required = true
            )
            .Evaluate(
                Facts(),
                NoFactor,
                true,
                AuthenticationAssurance.Primary,
                Now
            );
        Assert.True(global.MfaRequired);
        Assert.True(global.SetupRequired);

        AuthenticationPolicyEvaluator roles = Evaluator(options =>
            options.Mfa.RequiredRoles = ["admin"]
        );
        Assert.True(
            roles
                .Evaluate(
                    Facts("user", "admin"),
                    NoFactor,
                    true,
                    AuthenticationAssurance.Primary,
                    Now
                )
                .MfaRequired
        );
        Assert.False(
            roles
                .Evaluate(
                    Facts("Admin"),
                    NoFactor,
                    true,
                    AuthenticationAssurance.Primary,
                    Now
                )
                .MfaRequired
        );
        AuthenticationRequirements enrolled = roles.Evaluate(
            Facts("admin"),
            Totp,
            true,
            AuthenticationAssurance.Primary,
            Now
        );
        Assert.True(enrolled.MfaRequired);
        Assert.False(enrolled.SetupRequired);

        AuthenticationPolicyEvaluator scheduled = Evaluator(options =>
        {
            options.Mfa.Required = true;
            options.Mfa.EnforceFrom = Now;
        });
        AuthenticationRequirements before = scheduled.Evaluate(
            Facts(),
            NoFactor,
            true,
            AuthenticationAssurance.Primary,
            Now.AddTicks(-1)
        );
        Assert.False(before.MfaRequired);
        Assert.False(before.SetupRequired);
        Assert.Equal(Now, before.MfaEnforceFrom);
        AuthenticationRequirements at = scheduled.Evaluate(
            Facts(),
            NoFactor,
            true,
            AuthenticationAssurance.Primary,
            Now
        );
        Assert.True(at.MfaRequired);
        Assert.True(at.SetupRequired);
        Assert.Null(at.MfaEnforceFrom);
    }

    [Fact]
    public void StepUpOffersEnrolledFactorsOrPrimaryAndNeverRecovery()
    {
        AuthenticationPolicyEvaluator evaluator = Evaluator(options =>
            options.StepUpMethods |= StrongAuthenticationMethods.Recovery
        );

        AuthenticationRequirements primary = evaluator.Evaluate(
            Facts(),
            new(false, 0, true),
            true,
            AuthenticationAssurance.Primary,
            Now
        );
        Assert.Equal(AuthenticationAssurance.Primary, primary.StepUpAssurance);
        Assert.Equal(
            StrongAuthenticationMethods.Primary,
            primary.StepUpMethods
        );
        Assert.True(primary.PasswordReauthentication);

        AuthenticationRequirements factors = evaluator.Evaluate(
            Facts(),
            new(true, 2, true),
            true,
            AuthenticationAssurance.Primary,
            Now
        );
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            factors.StepUpAssurance
        );
        Assert.Equal(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey,
            factors.StepUpMethods
        );
        Assert.False(factors.PasswordReauthentication);

        // Each method must also be enabled in StepUpMethods and in
        // StrongAuthenticationOptions.Methods.
        Assert.Equal(
            StrongAuthenticationMethods.Totp,
            Evaluator(
                    options =>
                        options.StepUpMethods =
                            StrongAuthenticationMethods.Totp,
                    StrongAuthenticationMethods.Totp
                        | StrongAuthenticationMethods.Passkey
                        | StrongAuthenticationMethods.Primary
                )
                .Evaluate(
                    Facts(),
                    new(true, 1, false),
                    true,
                    AuthenticationAssurance.Primary,
                    Now
                )
                .StepUpMethods
        );
        Assert.Equal(
            StrongAuthenticationMethods.None,
            Evaluator(options =>
                    options.ReauthenticationMethods =
                        ReauthenticationMethods.None
                )
                .Evaluate(
                    Facts(),
                    NoFactor,
                    true,
                    AuthenticationAssurance.Primary,
                    Now
                )
                .StepUpMethods
        );

        Assert.False(
            evaluator
                .Evaluate(
                    Facts(),
                    NoFactor,
                    false,
                    AuthenticationAssurance.Primary,
                    Now
                )
                .PasswordReauthentication
        );
        Assert.False(
            evaluator
                .Evaluate(
                    Facts(),
                    NoFactor,
                    true,
                    AuthenticationAssurance.Recovery,
                    Now
                )
                .PasswordReauthentication
        );
        Assert.Equal(
            LoginMethods.Password,
            Evaluator(
                    methods: StrongAuthenticationMethods.Primary
                        | StrongAuthenticationMethods.Totp
                )
                .Evaluate(
                    Facts(),
                    NoFactor,
                    true,
                    AuthenticationAssurance.Primary,
                    Now
                )
                .LoginMethods
        );
    }

    [Fact]
    public void TenantRulesUseOnlyTheSessionAssurance()
    {
        AuthenticationPolicyEvaluator evaluator = Evaluator(options =>
            options.Mfa.TenantRoles = ["owner"]
        );
        AuthenticationTenantRequirements optional = evaluator.EvaluateTenant(
            Tenant("t1", TenantMfaMode.Optional),
            NoFactor,
            AuthenticationAssurance.Primary,
            Now
        );
        Assert.False(optional.MfaRequired);
        Assert.True(optional.Compliant);

        AuthenticationTenantRequirements setup = evaluator.EvaluateTenant(
            Tenant("t1", TenantMfaMode.RequiredForEveryone),
            new(false, 0, true),
            AuthenticationAssurance.Recovery,
            Now
        );
        Assert.True(setup.MfaRequired);
        Assert.True(setup.SetupRequired);
        Assert.False(setup.Compliant);

        foreach (
            (AuthenticationAssurance assurance, bool compliant) in new[]
            {
                (AuthenticationAssurance.Primary, false),
                (AuthenticationAssurance.Recovery, false),
                (AuthenticationAssurance.MultiFactor, true),
                (AuthenticationAssurance.PhishingResistant, true),
            }
        )
        {
            AuthenticationTenantRequirements result = evaluator.EvaluateTenant(
                Tenant("t1", TenantMfaMode.RequiredForEveryone),
                Totp,
                assurance,
                Now
            );
            Assert.False(result.SetupRequired);
            Assert.Equal(compliant, result.Compliant);
        }

        Assert.True(
            evaluator
                .EvaluateTenant(
                    Tenant("t1", TenantMfaMode.RequiredForRoles, "owner"),
                    Totp,
                    AuthenticationAssurance.Primary,
                    Now
                )
                .MfaRequired
        );
        Assert.False(
            evaluator
                .EvaluateTenant(
                    Tenant("t1", TenantMfaMode.RequiredForRoles, "member"),
                    Totp,
                    AuthenticationAssurance.Primary,
                    Now
                )
                .MfaRequired
        );

        AuthenticationTenantFacts scheduled = Tenant(
            "t1",
            TenantMfaMode.RequiredForEveryone
        ) with
        {
            MfaEnforceFrom = Now,
        };
        AuthenticationTenantRequirements before = evaluator.EvaluateTenant(
            scheduled,
            NoFactor,
            AuthenticationAssurance.Primary,
            Now.AddTicks(-1)
        );
        Assert.False(before.MfaRequired);
        Assert.True(before.Compliant);
        Assert.Equal(Now, before.MfaEnforceFrom);
        Assert.True(
            evaluator
                .EvaluateTenant(
                    scheduled,
                    NoFactor,
                    AuthenticationAssurance.Primary,
                    Now
                )
                .SetupRequired
        );
    }

    [Fact]
    public async Task TenantCheckFailsClosedAndNeverUsesAStepUpOrElevation()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        facts.Tenants["setup"] = Tenant(
            "setup",
            TenantMfaMode.RequiredForEveryone
        );
        facts.Tenants["other-id"] = Tenant(
            "someone-else",
            TenantMfaMode.Optional
        );
        facts.Tenants["open"] = Tenant("open", TenantMfaMode.Optional);
        var store = new AccountStore();
        AuthenticationPolicyEvaluator evaluator = Evaluator(
            facts: facts,
            store: store
        );

        foreach (string tenant in new[] { "missing", "other-id", "", " " })
        {
            StrongAuthenticationException denied =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    evaluator.RequireTenantMfaAsync(
                        Session(AuthenticationAssurance.MultiFactor),
                        tenant
                    )
                );
            Assert.Equal("Authentication.AccessDenied", denied.Code);
            Assert.Equal(ErrorType.Forbidden, denied.ClientError!.Type);
        }
        await evaluator.RequireTenantMfaAsync(
            Session(AuthenticationAssurance.Primary),
            "open"
        );
        Assert.Equal(
            "Authentication.MfaSetupRequired",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    evaluator.RequireTenantMfaAsync(
                        Session(AuthenticationAssurance.Primary),
                        "setup"
                    )
                )
            ).Code
        );
        // The default policy needs no principal facts here, as in 0.25.
        Assert.Equal(0, facts.PrincipalCalls);

        // A new request sees the factor; the session's own Primary login
        // stays non-compliant whatever the elevation says.
        store.Account = AuthenticationRules.Empty(Subject) with
        {
            Totp = new("totp", "Authenticator", "secret", 0, Now),
        };
        evaluator = Evaluator(facts: facts, store: store);
        SessionIdentity elevated = Session(AuthenticationAssurance.Primary);
        elevated = elevated with
        {
            Session = elevated.Session with
            {
                Elevation = new(
                    StrongAuthenticationMethods.Totp,
                    AuthenticationAssurance.MultiFactor,
                    Now,
                    Now.AddMinutes(5),
                    0,
                    0,
                    0
                ),
            },
        };
        StrongAuthenticationException login =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                evaluator.RequireTenantMfaAsync(elevated, "setup")
            );
        Assert.Equal("Authentication.MfaLoginRequired", login.Code);
        Assert.Equal(ErrorType.Unauthorized, login.ClientError!.Type);
        await evaluator.RequireTenantMfaAsync(
            Session(AuthenticationAssurance.MultiFactor),
            "setup"
        );
        // One factor read per scope.
        Assert.Equal(2, store.Reads);
    }

    // A tenant id and a role are at most 128 characters, a tenant has at
    // most 100 roles; the bounds are admitted and one past them denied.
    [Fact]
    public async Task ATenantAtTheIdAndRoleBoundsIsAdmittedAndOnePastIsDenied()
    {
        var facts = new IdentityFactsSource();
        string longest = new('t', 128);
        string longer = new('t', 129);
        string[] hundred = [.. Enumerable.Range(0, 100).Select(i => "r" + i)];
        facts.Tenants[longest] = Tenant(longest, TenantMfaMode.Optional);
        facts.Tenants[longer] = Tenant(longer, TenantMfaMode.Optional);
        facts.Tenants["roles"] = Tenant(
            "roles",
            TenantMfaMode.Optional,
            hundred
        );
        facts.Tenants["more-roles"] = Tenant(
            "more-roles",
            TenantMfaMode.Optional,
            [.. hundred, "r100"]
        );
        facts.Tenants["long-role"] = Tenant(
            "long-role",
            TenantMfaMode.Optional,
            new string('r', 128)
        );
        facts.Tenants["longer-role"] = Tenant(
            "longer-role",
            TenantMfaMode.Optional,
            new string('r', 129)
        );
        AuthenticationPolicyEvaluator evaluator = Evaluator(facts: facts);

        foreach (string tenant in new[] { longest, "roles", "long-role" })
        {
            await evaluator.RequireTenantMfaAsync(
                Session(AuthenticationAssurance.Primary),
                tenant
            );
        }
        foreach (string tenant in new[] { longer, "more-roles", "longer-role" })
        {
            Assert.Equal(
                "Authentication.AccessDenied",
                (
                    await Assert.ThrowsAsync<StrongAuthenticationException>(
                        () =>
                            evaluator.RequireTenantMfaAsync(
                                Session(AuthenticationAssurance.Primary),
                                tenant
                            )
                    )
                ).Code
            );
        }
    }

    [Fact]
    public async Task PolicyFollowsTheFactorsAndDeniesWithoutFacts()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts("admin");
        var store = new AccountStore();
        AuthenticationPolicyEvaluator evaluator = Evaluator(
            options =>
            {
                options.Mfa.RequiredRoles = ["admin"];
                options.FactorChangeEffect =
                    FactorChangeSessionEffect.RevokeAll;
                options.StepUpMaximumAge = TimeSpan.FromMinutes(3);
            },
            facts: facts,
            store: store
        );
        var policy = new TasselliAuthenticationPolicy(evaluator);
        AuthenticationActor actor = Actor(AuthenticationAssurance.Primary);

        AuthenticationPolicy anonymous = await policy.AuthorizeAsync(
            Actor(AuthenticationAssurance.None) with
            {
                Subject = null,
            },
            null,
            AuthenticationOperation.Login
        );
        Assert.Equal(
            AuthenticationAssurance.Primary,
            anonymous.RequiredAssurance
        );
        Assert.Equal(
            StrongAuthenticationMethods.Passkey,
            anonymous.Methods & StrongAuthenticationMethods.Passkey
        );
        Assert.Equal("test-product", anonymous.ApplicationId);
        Assert.Equal(0, facts.PrincipalCalls);

        AuthenticationPolicy login = await policy.AuthorizeAsync(
            actor,
            Subject,
            AuthenticationOperation.Login
        );
        Assert.Equal(AuthenticationAssurance.Primary, login.RequiredAssurance);
        Assert.Equal(TimeSpan.FromMinutes(3), login.MaximumAuthenticationAge);
        Assert.NotEqual(
            StrongAuthenticationMethods.None,
            login.Methods & StrongAuthenticationMethods.Recovery
        );
        AuthenticationPolicy stepUp = await policy.AuthorizeAsync(
            actor,
            Subject,
            AuthenticationOperation.StepUp
        );
        Assert.Equal(AuthenticationAssurance.Primary, stepUp.RequiredAssurance);
        Assert.Equal(StrongAuthenticationMethods.Primary, stepUp.Methods);
        Assert.True(stepUp.AllowStepUpFromExistingSession);
        AuthenticationPolicy enroll = await policy.AuthorizeAsync(
            actor,
            Subject,
            AuthenticationOperation.EnrollFactor
        );
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            enroll.RequiredAssurance
        );
        Assert.True(enroll.RequireEnrolledFactor);
        Assert.True(enroll.AllowBootstrapEnrollment);
        Assert.Equal(FactorChangeSessionEffect.RevokeAll, enroll.SessionEffect);
        Assert.NotEqual(
            StrongAuthenticationMethods.None,
            enroll.Methods & StrongAuthenticationMethods.Recovery
        );
        // Facts and factor state are read once per scope.
        Assert.Equal(1, facts.PrincipalCalls);
        Assert.Equal(1, store.Reads);

        store.Account = AuthenticationRules.Empty(Subject) with
        {
            Passkeys = [Passkey()],
        };
        policy = new(Evaluator(facts: facts, store: store));
        AuthenticationPolicy secondFactor = await policy.AuthorizeAsync(
            actor,
            Subject,
            AuthenticationOperation.Login
        );
        Assert.Equal(
            AuthenticationAssurance.Recovery,
            secondFactor.RequiredAssurance
        );
        AuthenticationPolicy strong = await policy.AuthorizeAsync(
            actor,
            Subject,
            AuthenticationOperation.StepUp
        );
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            strong.RequiredAssurance
        );
        Assert.Equal(StrongAuthenticationMethods.Passkey, strong.Methods);

        facts.Principals.Clear();
        policy = new(Evaluator(facts: facts, store: store));
        StrongAuthenticationException denied =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                policy.AuthorizeAsync(
                    actor,
                    Subject,
                    AuthenticationOperation.StepUp
                )
            );
        Assert.Equal("Authentication.AccessDenied", denied.Code);
        Assert.Equal(ErrorType.Forbidden, denied.ClientError!.Type);
    }

    [Fact]
    public async Task PrincipalSourceAppliesOnlyGlobalAndRoleRules()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts("admin");
        facts.Tenants["strict"] = Tenant(
            "strict",
            TenantMfaMode.RequiredForEveryone
        );
        var store = new AccountStore();
        static void configure(TasselliIdentityOptions options)
        {
            options.Mfa.RequiredRoles = ["admin"];
            options.Mfa.SetupSessionLifetime = TimeSpan.FromMinutes(20);
            options.ElevationLifetime = TimeSpan.FromMinutes(5);
            options.SessionMaximumAuthenticationAge = TimeSpan.FromDays(7);
        }
        var source = new TasselliSessionPrincipalSource(
            Evaluator(configure, facts: facts, store: store),
            Strong(StrongAuthenticationMethods.Primary)
        );

        SessionPrincipal setup = (
            await source.ResolveAsync(Subject, "test-product", default)
        )!;
        Assert.Equal("admin", Assert.Single(setup.Roles));
        Assert.Equal(
            new SessionRestrictionPolicy(
                SessionRestrictionKind.SetupRequired,
                TimeSpan.FromMinutes(20)
            ),
            setup.Restriction
        );
        Assert.Equal(
            AuthenticationAssurance.Primary,
            setup.Policy.RequiredAssurance
        );
        Assert.Null(setup.Policy.LoginRequiredAssurance);
        Assert.Equal(
            TimeSpan.FromDays(7),
            setup.Policy.MaximumAuthenticationAge
        );
        Assert.Equal(TimeSpan.FromMinutes(5), setup.Policy.ElevationLifetime);
        Assert.True(setup.Policy.AllowRecoverySessions);
        Assert.Null(
            await source.ResolveAsync(Subject, "other-product", default)
        );

        // A product restriction wins, and a tenant rule never restricts.
        facts.Principals[Subject] = Facts("admin") with
        {
            Restriction = new(
                SessionRestrictionKind.EnrollmentOnly,
                TimeSpan.FromMinutes(3)
            ),
        };
        source = new(
            Evaluator(configure, facts: facts, store: store),
            Strong(StrongAuthenticationMethods.Primary)
        );
        Assert.Equal(
            SessionRestrictionKind.EnrollmentOnly,
            (await source.ResolveAsync(Subject, "test-product", default))!
                .Restriction!
                .Kind
        );
        facts.Principals[Subject] = Facts();
        source = new(
            Evaluator(configure, facts: facts, store: store),
            Strong(StrongAuthenticationMethods.Primary)
        );
        Assert.Null(
            (
                await source.ResolveAsync(Subject, "test-product", default)
            )!.Restriction
        );

        // An enrollment later in the same request (one evaluator) is seen
        // by the next principal resolution, as a lift after it needs.
        facts.Principals[Subject] = Facts("admin");
        AuthenticationPolicyEvaluator request = Evaluator(
            configure,
            facts: facts,
            store: store
        );
        source = new(request, Strong(StrongAuthenticationMethods.Primary));
        Assert.NotNull(
            (
                await source.ResolveAsync(Subject, "test-product", default)
            )!.Restriction
        );
        store.Account = AuthenticationRules.Empty(Subject) with
        {
            Totp = new("totp", "Authenticator", "secret", 0, Now),
        };
        SessionPrincipal enrolled = (
            await source.ResolveAsync(Subject, "test-product", default)
        )!;
        Assert.Null(enrolled.Restriction);
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            enrolled.Policy.LoginRequiredAssurance
        );

        foreach (
            AuthenticationPrincipalFacts? invalid in new AuthenticationPrincipalFacts?[]
            {
                null,
                new(new("cloud", TestUserIds.Of("user-2")), []),
                new(Subject, default),
                new(Subject, [.. Enumerable.Repeat("role", 101)]),
                new(Subject, [new string('r', 129)]),
            }
        )
        {
            facts.Principals[Subject] = invalid;
            source = new(
                Evaluator(configure, facts: facts, store: store),
                Strong(StrongAuthenticationMethods.Primary)
            );
            Assert.Null(
                await source.ResolveAsync(Subject, "test-product", default)
            );
        }
    }

    [Fact]
    public async Task AProductRestrictionCarriesASessionPolicyThatOnlyTightens()
    {
        var facts = new IdentityFactsSource();
        var store = new AccountStore();
        static void configure(TasselliIdentityOptions options)
        {
            options.SessionMaximumAuthenticationAge = TimeSpan.FromDays(7);
            options.ElevationLifetime = TimeSpan.FromMinutes(5);
        }
        StrongAuthenticationMethods methods =
            StrongAuthenticationMethods.Primary
            | StrongAuthenticationMethods.Passkey;
        async Task<SessionPrincipal?> ResolveAsync(SessionPolicy? carried)
        {
            facts.Principals[Subject] = Facts() with
            {
                Restriction = new(
                    SessionRestrictionKind.EnrollmentOnly,
                    TimeSpan.FromMinutes(30)
                )
                {
                    Policy = carried,
                },
            };
            return await new TasselliSessionPrincipalSource(
                Evaluator(configure, facts: facts, store: store),
                Strong(methods)
            ).ResolveAsync(Subject, "test-product", default);
        }

        // Without a carried policy the options policy applies.
        SessionPolicy options = (await ResolveAsync(null))!.Policy;
        Assert.Equal(TimeSpan.FromDays(7), options.MaximumAuthenticationAge);
        Assert.Equal(methods, options.Methods);

        // A tighter policy replaces it as given.
        SessionPolicy tight = new(
            AuthenticationAssurance.MultiFactor,
            StrongAuthenticationMethods.Passkey,
            TimeSpan.FromMinutes(15)
        )
        {
            LoginRequiredAssurance = AuthenticationAssurance.PhishingResistant,
            AllowRecoverySessions = false,
            ElevationLifetime = TimeSpan.FromMinutes(2),
            Revocation = new(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(5),
                AllowAll: false
            ),
        };
        SessionPrincipal restricted = (await ResolveAsync(tight))!;
        Assert.Same(tight, restricted.Policy);
        Assert.Equal(
            SessionRestrictionKind.EnrollmentOnly,
            restricted.Restriction!.Kind
        );
        Assert.False(restricted.RestrictionIsCredentialSetup);

        // A policy equal to the options policy is accepted.
        Assert.NotNull(await ResolveAsync(options with { }));

        // Any looser or invalid field denies admission.
        foreach (
            SessionPolicy looser in new[]
            {
                options with
                {
                    RequiredAssurance = AuthenticationAssurance.None,
                },
                options with
                {
                    RequiredAssurance = AuthenticationAssurance.Recovery,
                },
                options with
                {
                    RequiredAssurance = (AuthenticationAssurance)9,
                },
                options with
                {
                    Methods = methods | StrongAuthenticationMethods.Totp,
                },
                options with
                {
                    Methods = StrongAuthenticationMethods.None,
                },
                options with
                {
                    MaximumAuthenticationAge = TimeSpan.FromDays(8),
                },
                options with
                {
                    MaximumAuthenticationAge = TimeSpan.Zero,
                },
                options with
                {
                    LoginRequiredAssurance = (AuthenticationAssurance)9,
                },
                options with
                {
                    ElevationLifetime = TimeSpan.FromMinutes(6),
                },
                options with
                {
                    ElevationLifetime = TimeSpan.FromSeconds(30),
                },
                options with
                {
                    Revocation = new(
                        AuthenticationAssurance.None,
                        TimeSpan.FromMinutes(10)
                    ),
                },
                options with
                {
                    Revocation = new(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromMinutes(11)
                    ),
                },
                options with
                {
                    Revocation = new(
                        AuthenticationAssurance.Primary,
                        TimeSpan.Zero
                    ),
                },
            }
        )
        {
            Assert.Null(await ResolveAsync(looser));
        }
        // The shortest positive revocation age is still a tightening.
        Assert.NotNull(
            await ResolveAsync(
                options with
                {
                    Revocation = new(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromTicks(1)
                    ),
                }
            )
        );

        // Against a stricter options policy: a subject with a factor needs
        // MultiFactor at login, so dropping that requirement denies.
        store.Account = AuthenticationRules.Empty(Subject) with
        {
            Passkeys = [Passkey()],
        };
        SessionPolicy withFactor = (await ResolveAsync(null))!.Policy;
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            withFactor.LoginRequiredAssurance
        );
        Assert.Null(
            await ResolveAsync(
                withFactor with
                {
                    LoginRequiredAssurance = null,
                }
            )
        );
        Assert.Null(
            await ResolveAsync(
                withFactor with
                {
                    LoginRequiredAssurance = AuthenticationAssurance.Recovery,
                }
            )
        );
        Assert.NotNull(await ResolveAsync(withFactor));

        // Recovery sessions and elevation cannot be turned on by the carried
        // policy when the options policy has them off.
        static void strict(TasselliIdentityOptions options) =>
            options.AllowRecoverySessions = false;
        facts.Principals[Subject] = Facts() with
        {
            Restriction = new(
                SessionRestrictionKind.EnrollmentOnly,
                TimeSpan.FromMinutes(30)
            )
            {
                Policy = withFactor with
                {
                    AllowRecoverySessions = true,
                    ElevationLifetime = null,
                },
            },
        };
        Assert.Null(
            await new TasselliSessionPrincipalSource(
                Evaluator(strict, facts: facts, store: store),
                Strong(methods)
            ).ResolveAsync(Subject, "test-product", default)
        );
        facts.Principals[Subject] = Facts() with
        {
            Restriction = new(
                SessionRestrictionKind.EnrollmentOnly,
                TimeSpan.FromMinutes(30)
            )
            {
                Policy = withFactor with
                {
                    AllowRecoverySessions = false,
                    ElevationLifetime = TimeSpan.FromMinutes(1),
                },
            },
        };
        Assert.Null(
            await new TasselliSessionPrincipalSource(
                Evaluator(strict, facts: facts, store: store),
                Strong(methods)
            ).ResolveAsync(Subject, "test-product", default)
        );
    }

    [Fact]
    public async Task EveryTighteningOfTheCarriedPolicyIsAdmitted()
    {
        var facts = new IdentityFactsSource();
        var store = new AccountStore();
        static void configure(TasselliIdentityOptions options) =>
            options.ElevationLifetime = TimeSpan.FromMinutes(5);
        StrongAuthenticationMethods methods =
            StrongAuthenticationMethods.Primary
            | StrongAuthenticationMethods.Passkey;
        async Task<SessionPolicy?> AdmittedAsync(SessionPolicy carried)
        {
            facts.Principals[Subject] = Facts() with
            {
                Restriction = new(
                    SessionRestrictionKind.EnrollmentOnly,
                    TimeSpan.FromMinutes(30)
                )
                {
                    Policy = carried,
                },
            };
            return (
                await new TasselliSessionPrincipalSource(
                    Evaluator(configure, facts: facts, store: store),
                    Strong(methods)
                ).ResolveAsync(Subject, "test-product", default)
            )?.Policy;
        }
        SessionPolicy current = new(
            AuthenticationAssurance.Primary,
            methods,
            TimeSpan.FromDays(30)
        )
        {
            AllowRecoverySessions = true,
            ElevationLifetime = TimeSpan.FromMinutes(5),
        };

        // Each field tightened on its own is admitted and applied as given.
        foreach (
            SessionPolicy tighter in new[]
            {
                current,
                current with
                {
                    RequiredAssurance = AuthenticationAssurance.MultiFactor,
                },
                current with
                {
                    Methods = StrongAuthenticationMethods.Passkey,
                },
                current with
                {
                    MaximumAuthenticationAge = TimeSpan.FromMinutes(1),
                },
                current with
                {
                    LoginRequiredAssurance =
                        AuthenticationAssurance.MultiFactor,
                },
                current with
                {
                    AllowRecoverySessions = false,
                },
                current with
                {
                    ElevationLifetime = TimeSpan.FromMinutes(1),
                },
                current with
                {
                    ElevationLifetime = null,
                },
                current with
                {
                    Revocation = new(
                        AuthenticationAssurance.MultiFactor,
                        TimeSpan.FromMinutes(1),
                        AllowIndividual: false,
                        AllowOthers: false,
                        AllowAll: false
                    ),
                },
            }
        )
        {
            Assert.Same(tighter, await AdmittedAsync(tighter));
        }

        // A product that recomputes the carried policy from the factor
        // state stays admitted across the first enrollment.
        store.Account = AuthenticationRules.Empty(Subject) with
        {
            Passkeys = [Passkey()],
        };
        Assert.Null(await AdmittedAsync(current));
        SessionPolicy enrolled = current with
        {
            LoginRequiredAssurance = AuthenticationAssurance.MultiFactor,
        };
        Assert.Same(enrolled, await AdmittedAsync(enrolled));
    }

    [Fact]
    public async Task RecoveryFactorReplacementIsOptInAndNeverCoversRecoveryCodes()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        var store = new AccountStore
        {
            Account = AuthenticationRules.Empty(Subject) with
            {
                Passkeys = [Passkey()],
            },
        };
        async Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationOperation operation,
            AuthenticationAssurance assurance =
                AuthenticationAssurance.Recovery,
            Action<TasselliIdentityOptions>? configure = null,
            IIdentityPolicyProvider? policies = null
        ) =>
            await new TasselliAuthenticationPolicy(
                Evaluator(
                    configure,
                    facts: facts,
                    store: store,
                    policies: policies
                )
            ).AuthorizeAsync(Actor(assurance), Subject, operation);
        static void on(TasselliIdentityOptions options) =>
            options.AllowRecoveryFactorReplacement = true;
        AuthenticationOperation[] replaced =
        [
            AuthenticationOperation.EnrollFactor,
            AuthenticationOperation.RemoveFactor,
        ];

        Assert.False(
            new TasselliIdentityOptions().AllowRecoveryFactorReplacement
        );
        Assert.False(new MfaPolicy().AllowRecoveryFactorReplacement);
        foreach (AuthenticationOperation operation in replaced)
        {
            AuthenticationPolicy off = await AuthorizeAsync(operation);
            Assert.Equal(
                AuthenticationAssurance.MultiFactor,
                off.RequiredAssurance
            );

            AuthenticationPolicy enabled = await AuthorizeAsync(
                operation,
                configure: on
            );
            Assert.Equal(
                AuthenticationAssurance.Recovery,
                enabled.RequiredAssurance
            );
            Assert.False(enabled.RequireEnrolledFactor);
            Assert.True(enabled.AllowBootstrapEnrollment);

            // A stronger actor keeps the usual policy.
            AuthenticationPolicy strong = await AuthorizeAsync(
                operation,
                AuthenticationAssurance.MultiFactor,
                on
            );
            Assert.Equal(
                AuthenticationAssurance.MultiFactor,
                strong.RequiredAssurance
            );

            // Only while recovery sessions are allowed.
            AuthenticationPolicy closed = await AuthorizeAsync(
                operation,
                configure: options =>
                {
                    on(options);
                    options.AllowRecoverySessions = false;
                }
            );
            Assert.Equal(
                AuthenticationAssurance.MultiFactor,
                closed.RequiredAssurance
            );
        }
        AuthenticationPolicy regenerate = await AuthorizeAsync(
            AuthenticationOperation.RegenerateRecovery,
            configure: on
        );
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            regenerate.RequiredAssurance
        );

        // A host provider decides per subject.
        var provider = new CountingProvider(
            new MfaPolicy { AllowRecoveryFactorReplacement = true }
        );
        Assert.Equal(
            AuthenticationAssurance.Recovery,
            (
                await AuthorizeAsync(
                    AuthenticationOperation.RemoveFactor,
                    policies: provider
                )
            ).RequiredAssurance
        );
        provider.Policy = new MfaPolicy
        {
            AllowRecoveryFactorReplacement = true,
            AllowRecoverySessions = false,
        };
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            (
                await AuthorizeAsync(
                    AuthenticationOperation.RemoveFactor,
                    policies: provider
                )
            ).RequiredAssurance
        );
    }

    [Fact]
    public void IdentityOptionsAreBounded()
    {
        Assert.True(new TasselliIdentityOptions().IsValid());
        foreach (
            Action<TasselliIdentityOptions> invalid in new Action<TasselliIdentityOptions>[]
            {
                options => options.Mfa.RequiredRoles = default,
                options =>
                    options.Mfa.RequiredRoles = [
                        .. Enumerable.Range(0, 51).Select(i => "r" + i),
                    ],
                options => options.Mfa.TenantRoles = [" "],
                options => options.Mfa.TenantRoles = [new string('r', 129)],
                options =>
                    options.Mfa.SetupSessionLifetime = TimeSpan.FromSeconds(59),
                options =>
                    options.Mfa.SetupSessionLifetime = TimeSpan.FromDays(2),
                options => options.LoginMethods = (LoginMethods)16,
                options =>
                    options.StepUpMethods = (StrongAuthenticationMethods)64,
                options =>
                    options.ReauthenticationMethods = (ReauthenticationMethods)
                        4,
                options =>
                    options.SessionMaximumAuthenticationAge =
                        TimeSpan.FromSeconds(59),
                options =>
                    options.SessionMaximumAuthenticationAge = TimeSpan.FromDays(
                        91
                    ),
                options => options.StepUpMaximumAge = TimeSpan.FromSeconds(29),
                options => options.StepUpMaximumAge = TimeSpan.FromDays(2),
                options => options.ElevationLifetime = TimeSpan.FromSeconds(59),
                options => options.ElevationLifetime = TimeSpan.FromMinutes(16),
                options =>
                    options.FactorChangeEffect = (FactorChangeSessionEffect)9,
                options => options.AdmissionReads = (AdmissionReads)2,
                options =>
                    options.Revocation = new(
                        AuthenticationAssurance.Primary,
                        TimeSpan.Zero
                    ),
                options =>
                    options.Revocation = new(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromDays(91)
                    ),
                options => options.Password.MinimumLength = 7,
            }
        )
        {
            var options = new TasselliIdentityOptions();
            invalid(options);
            Assert.False(options.IsValid());
        }
        var valid = new TasselliIdentityOptions
        {
            ElevationLifetime = TimeSpan.FromMinutes(15),
            StepUpMaximumAge = TimeSpan.FromSeconds(30),
            SessionMaximumAuthenticationAge = TimeSpan.FromDays(90),
            Revocation = new(
                AuthenticationAssurance.Primary,
                TimeSpan.FromDays(90)
            ),
            LoginMethods = LoginMethods.None,
            ReauthenticationMethods = ReauthenticationMethods.None,
        };
        valid.Mfa.RequiredRoles =
        [
            .. Enumerable.Range(0, 50).Select(i => "r" + i),
        ];
        Assert.True(valid.IsValid());

        var services = new ServiceCollection();
        services.AddSingleton<IAuthenticationFactsSource>(
            new IdentityFactsSource()
        );
        services.AddTasselliIdentityPolicy(options =>
            options.StepUpMaximumAge = TimeSpan.Zero
        );
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            provider
                .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                .Value
        );
    }

    [Fact]
    public void IdentityOptionsAcceptEveryExactBoundAndRefuseOneStepPast()
    {
        var tick = TimeSpan.FromTicks(1);
        Action<TasselliIdentityOptions>[] accepted =
        [
            options =>
                options.Mfa.SetupSessionLifetime = TimeSpan.FromMinutes(1),
            options => options.Mfa.SetupSessionLifetime = TimeSpan.FromDays(1),
            options => options.Mfa.RequiredRoles = [new string('r', 128)],
            options =>
                options.Impersonation.MaximumLifetime = TimeSpan.FromMinutes(5),
            options =>
                options.Impersonation.MaximumLifetime = TimeSpan.FromHours(8),
            options =>
                options.Impersonation.StartFreshness = TimeSpan.FromMinutes(1),
            options =>
                options.Impersonation.StartFreshness = TimeSpan.FromMinutes(15),
            options => options.EmailLink.Lifetime = TimeSpan.FromMinutes(5),
            options => options.EmailLink.Lifetime = TimeSpan.FromHours(1),
            options =>
                options.EmailLink.MinimumDuration = TimeSpan.FromSeconds(2),
            options =>
                options.SessionMaximumAuthenticationAge = TimeSpan.FromMinutes(
                    1
                ),
            options => options.StepUpMaximumAge = TimeSpan.FromDays(1),
            options => options.ElevationLifetime = TimeSpan.FromMinutes(1),
            options => options.ContinuationLifetime = TimeSpan.FromSeconds(30),
            options =>
                options.OidcRegistrationLifetime = TimeSpan.FromMinutes(1),
            options =>
                options.OidcRegistrationLifetime = TimeSpan.FromMinutes(30),
        ];
        Action<TasselliIdentityOptions>[] refused =
        [
            options =>
                options.Mfa.SetupSessionLifetime =
                    TimeSpan.FromMinutes(1) - tick,
            options =>
                options.Mfa.SetupSessionLifetime = TimeSpan.FromDays(1) + tick,
            options => options.Mfa.RequiredRoles = [new string('r', 129)],
            options =>
                options.Impersonation.MaximumLifetime =
                    TimeSpan.FromMinutes(5) - tick,
            options =>
                options.Impersonation.MaximumLifetime =
                    TimeSpan.FromHours(8) + tick,
            options =>
                options.Impersonation.StartFreshness =
                    TimeSpan.FromMinutes(1) - tick,
            options =>
                options.Impersonation.StartFreshness =
                    TimeSpan.FromMinutes(15) + tick,
            options =>
                options.EmailLink.Lifetime = TimeSpan.FromMinutes(5) - tick,
            options =>
                options.EmailLink.Lifetime = TimeSpan.FromHours(1) + tick,
            options =>
                options.EmailLink.MinimumDuration =
                    TimeSpan.FromSeconds(2) + tick,
            options =>
                options.SessionMaximumAuthenticationAge =
                    TimeSpan.FromMinutes(1) - tick,
            options => options.StepUpMaximumAge = TimeSpan.FromDays(1) + tick,
            options =>
                options.ElevationLifetime = TimeSpan.FromMinutes(1) - tick,
            options =>
                options.ContinuationLifetime = TimeSpan.FromSeconds(30) - tick,
            options =>
                options.OidcRegistrationLifetime =
                    TimeSpan.FromMinutes(1) - tick,
            options =>
                options.OidcRegistrationLifetime =
                    TimeSpan.FromMinutes(30) + tick,
        ];

        foreach (Action<TasselliIdentityOptions> configure in accepted)
        {
            var options = new TasselliIdentityOptions();
            configure(options);
            Assert.True(options.IsValid());
        }
        foreach (Action<TasselliIdentityOptions> configure in refused)
        {
            var options = new TasselliIdentityOptions();
            configure(options);
            Assert.False(options.IsValid());
        }
    }

    [Fact]
    public async Task LabStyleAuthorityLogsInAndReauthenticatesAfterAddTasselliIdentity()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        await using var f = new PasswordFixture(more: services =>
        {
            services.Configure<InteractiveSessionOptions>(options =>
            {
                options.Authority = "cloud";
                options.ApplicationId = "test-product";
            });
            services.AddSingleton<IAuthenticationFactsSource>(facts);
            services.AddScoped<LabAuthority>();
            services.AddScoped<IStrongAuthenticationAuthority>(provider =>
                provider.GetRequiredService<LabAuthority>()
            );
            services.AddTasselliIdentity(options =>
                options.Password.MinimumLength = 24
            );
        });
        await f.InitializeAsync();
        // The bridge applies TasselliIdentityOptions.Password.
        Assert.Equal(
            "Authentication.PasswordPolicy",
            (
                await Assert.ThrowsAnyAsync<StrongAuthenticationException>(() =>
                    f.SeedAsync()
                )
            ).Code
        );
        const string password = "a much longer password here";
        await f.Passwords.SetPasswordAsync(
            Subject,
            password,
            "test:seed",
            FactorChangeSessionEffect.Preserve
        );
        Assert.IsType<TasselliSessionPrincipalSource>(
            f.Services.GetRequiredService<ISessionPrincipalSource>()
        );
        LabAuthority lab = f.Services.GetRequiredService<LabAuthority>();

        // The example product authority answers its own pre-session actor; the login runs
        // through the seam with TasselliAuthenticationPolicy.
        PasswordLoginResult login = await f.LoginAsync(password: password);
        Assert.Equal(PasswordLoginStatus.Succeeded, login.Status);
        Assert.Null(lab.Actor.Subject);

        AuthenticationAccount account = await f.AccountAsync();
        lab.Actor = new(
            Subject,
            "session-binding",
            f.Clock.GetUtcNow(),
            AuthenticationAssurance.Primary,
            account.SecurityVersion
        );
        AuthenticationTicket reauth = await f.Passwords.ReauthenticateAsync(
            password,
            PasswordFixture.Network
        );
        Assert.Equal(AuthenticationAssurance.Primary, reauth.Assurance);

        // Enrolling TOTP moves login to a second factor and closes password
        // reauthentication; each request is a new scope.
        StrongAuthenticationService authentication =
            f.Services.GetRequiredService<StrongAuthenticationService>();
        TotpEnrollment enrollment =
            await authentication.BeginTotpEnrollmentAsync("Authenticator");
        await authentication.CompleteTotpEnrollmentAsync(
            enrollment.ChallengeId,
            Tasselli.Authentication.Totp.Compute(
                enrollment.SharedSecret,
                f.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
            )
        );
        using IServiceScope next = f.NewScope();
        PasswordCredentialService passwords =
            next.ServiceProvider.GetRequiredService<PasswordCredentialService>();
        next.ServiceProvider.GetRequiredService<LabAuthority>().Actor =
            lab.Actor;
        PasswordLoginResult second = await passwords.VerifyLoginAsync(
            new("alice@example.com", password, PasswordFixture.NewClient())
        );
        Assert.Equal(PasswordLoginStatus.SecondFactorRequired, second.Status);
        Assert.Null(second.Proof);
        int verifies = f.Hasher.Verifies;
        Assert.Equal(
            "Authentication.MethodUnavailable",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    passwords.ReauthenticateAsync(password, null)
                )
            ).Code
        );
        Assert.Equal(verifies, f.Hasher.Verifies);
    }

    [Fact]
    public async Task IdentityMethodsGatePasswordLoginAndReauthentication()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        facts.Principals[new("cloud", TestUserIds.Of("user-2"))] = Facts() with
        {
            Subject = new("cloud", TestUserIds.Of("user-2")),
        };
        await using var f = new PasswordFixture(more: services =>
        {
            services.Configure<InteractiveSessionOptions>(options =>
            {
                options.Authority = "cloud";
                options.ApplicationId = "test-product";
            });
            services.AddSingleton<IAuthenticationFactsSource>(facts);
            services.AddTasselliIdentity(options =>
            {
                options.LoginMethods = LoginMethods.Passkey;
                options.ReauthenticationMethods =
                    ReauthenticationMethods.ExternalProvider;
            });
        });
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();

        Assert.Equal(
            "Authentication.MethodUnavailable",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.LoginAsync()
                )
            ).Code
        );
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
        Assert.Equal(
            0,
            await f.AuditCountAsync("Authentication.PasswordRejected")
        );

        // With password reauthentication on, no password and a wrong one
        // answer alike after one verification each.
        await using var open = new PasswordFixture(more: services =>
        {
            services.Configure<InteractiveSessionOptions>(options =>
            {
                options.Authority = "cloud";
                options.ApplicationId = "test-product";
            });
            services.AddSingleton<IAuthenticationFactsSource>(facts);
            services.AddTasselliIdentity(_ => { });
        });
        await open.InitializeAsync();
        await open.SeedAsync();
        await open.SessionActorAsync();
        Assert.Equal(
            "Authentication.InvalidCredentials",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    open.Passwords.ReauthenticateAsync("wrong password!", null)
                )
            ).Code
        );
        open.Authority.Actor = open.Authority.Actor with
        {
            Subject = new("cloud", TestUserIds.Of("user-2")),
            SecurityVersion = 0,
        };
        using IServiceScope other = open.NewScope();
        Assert.Equal(
            "Authentication.InvalidCredentials",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    other
                        .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                        .ReauthenticateAsync("wrong password!", null)
                )
            ).Code
        );
        Assert.Equal(2, open.Hasher.Verifies);
    }

    [Fact]
    public async Task WrapperRedemptionRejectsASessionBehindTheProofSecurityVersion()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        AuthenticationActor stale = f.Authority.Actor;
        await f.Passwords.SetPasswordAsync(
            Subject,
            "another long password",
            "test:change",
            FactorChangeSessionEffect.RevokeAll
        );
        AuthenticationAccount account = await f.AccountAsync();
        Assert.NotEqual(stale.SecurityVersion, account.SecurityVersion);
        AuthenticationActor current = stale with
        {
            AuthenticatedAt = f.Clock.GetUtcNow(),
            SecurityVersion = account.SecurityVersion,
        };
        AuthenticationActorScope scope =
            f.Services.GetRequiredService<AuthenticationActorScope>();
        StrongAuthenticationService service =
            f.Services.GetRequiredService<StrongAuthenticationService>();
        Task<AuthenticationTicket> Mint() =>
            scope.RunAsAsync(current, () =>
                service.CompletePrimaryStepUpAsync(
                    account.CredentialVersion,
                    account.SessionVersion
                )
            );

        AuthenticationTicket proof = await Mint();
        Assert.Equal(
            "Authentication.InvalidProof",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    scope.RunAsAsync(stale, () =>
                        service.RedeemStepUpAsync(
                            proof.Token,
                            Subject,
                            null,
                            AuthenticationAssurance.Primary,
                            default
                        )
                    )
                )
            ).Code
        );
        VerifiedAuthentication redeemed = (
            await scope.RunAsAsync(current, () =>
                service.RedeemStepUpAsync(
                    proof.Token,
                    Subject,
                    null,
                    AuthenticationAssurance.Primary,
                    default
                )
            )
        )!;
        Assert.Equal(account.SecurityVersion, redeemed.SecurityVersion);

        // The public 0.24 redemption keeps its behaviour.
        AuthenticationTicket legacy = await Mint();
        await scope.RunAsAsync(stale, () =>
            service.RedeemAsync(
                legacy.Token,
                Subject,
                AuthenticationPurpose.StepUp
            )
        );
    }

    [Fact]
    public void MfaPolicyTruthTable()
    {
        AuthenticationPolicyEvaluator evaluator = Evaluator();
        AuthenticationFactorState passkey = new(false, 1, false);
        AuthenticationRequirements Run(
            MfaPolicy policy,
            AuthenticationFactorState factors,
            DateTimeOffset? now = null
        ) =>
            evaluator.Evaluate(
                Facts(),
                factors,
                true,
                AuthenticationAssurance.Primary,
                now ?? Now,
                policy
            );

        Assert.False(Run(new(), NoFactor).MfaRequired);
        Assert.True(Run(new() { Required = true }, NoFactor).SetupRequired);
        Assert.False(Run(new() { Required = true }, Totp).SetupRequired);
        AuthenticationRequirements scheduled = Run(
            new() { Required = true, EnforceFrom = Now.AddDays(1) },
            NoFactor
        );
        Assert.False(scheduled.MfaRequired);
        Assert.False(scheduled.SetupRequired);
        Assert.Equal(Now.AddDays(1), scheduled.MfaEnforceFrom);
        Assert.Null(
            Run(new() { EnforceFrom = Now.AddDays(1) }, NoFactor).MfaEnforceFrom
        );

        // Only an allowed kind counts for compliance; step-up still uses any
        // enrolled factor.
        MfaPolicy passkeysOnly = new()
        {
            Required = true,
            AllowedFactors = StrongAuthenticationMethods.Passkey,
        };
        AuthenticationRequirements totpOnly = Run(passkeysOnly, Totp);
        Assert.True(totpOnly.MfaRequired);
        Assert.True(totpOnly.SetupRequired);
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            totpOnly.StepUpAssurance
        );
        Assert.False(Run(passkeysOnly, passkey).SetupRequired);
        Assert.False(
            Run(
                passkeysOnly with
                {
                    AllowedFactors = StrongAuthenticationMethods.Totp,
                },
                Totp
            ).SetupRequired
        );

        AuthenticationTenantFacts strict = Tenant(
            "strict",
            TenantMfaMode.RequiredForRoles,
            "owner"
        );
        Assert.False(
            evaluator
                .EvaluateTenant(
                    strict,
                    Totp,
                    AuthenticationAssurance.MultiFactor,
                    Now,
                    new()
                )
                .MfaRequired
        );
        AuthenticationTenantRequirements owner = evaluator.EvaluateTenant(
            strict,
            Totp,
            AuthenticationAssurance.MultiFactor,
            Now,
            passkeysOnly with
            {
                TenantRoles = ["owner"],
            }
        );
        Assert.True(owner.MfaRequired);
        Assert.True(owner.SetupRequired);
        Assert.False(owner.Compliant);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void TheFiveArgumentOverloadsEvaluateTheDefaultProviderPolicy(
        bool required,
        bool admin
    )
    {
        AuthenticationPolicyEvaluator evaluator = Evaluator(options =>
        {
            options.Mfa.Required = required;
            options.Mfa.RequiredRoles = ["admin"];
            options.Mfa.TenantRoles = ["owner"];
            options.Mfa.EnforceFrom = Now.AddDays(-1);
        });
        AuthenticationPrincipalFacts facts = admin ? Facts("admin") : Facts();
        var options = new TasselliIdentityOptions();
        options.Mfa.Required = required;
        options.Mfa.RequiredRoles = ["admin"];
        options.Mfa.TenantRoles = ["owner"];
        options.Mfa.EnforceFrom = Now.AddDays(-1);
        MfaPolicy policy = OptionsIdentityPolicyProvider.Mfa(
            options,
            facts.Roles
        );
        foreach (AuthenticationFactorState factors in new[] { NoFactor, Totp })
        {
            Assert.Equal(
                evaluator.Evaluate(
                    facts,
                    factors,
                    true,
                    AuthenticationAssurance.Primary,
                    Now,
                    policy
                ),
                evaluator.Evaluate(
                    facts,
                    factors,
                    true,
                    AuthenticationAssurance.Primary,
                    Now
                )
            );
            AuthenticationTenantFacts tenant = Tenant(
                "t",
                TenantMfaMode.RequiredForRoles,
                "owner"
            );
            Assert.Equal(
                evaluator.EvaluateTenant(
                    tenant,
                    factors,
                    AuthenticationAssurance.Primary,
                    Now,
                    policy
                ),
                evaluator.EvaluateTenant(
                    tenant,
                    factors,
                    AuthenticationAssurance.Primary,
                    Now
                )
            );
        }
    }

    [Theory]
    [InlineData(AdmissionReads.PerRequest)]
    [InlineData(AdmissionReads.Always)]
    public async Task AdmissionReadsDecideWhetherAMidRequestDisableIsSeen(
        AdmissionReads reads
    )
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts("admin");
        var provider = new CountingProvider(new MfaPolicy());
        AuthenticationPolicyEvaluator evaluator = Evaluator(
            options => options.AdmissionReads = reads,
            facts: facts,
            policies: provider
        );
        var policy = new TasselliAuthenticationPolicy(evaluator);
        var source = new TasselliSessionPrincipalSource(
            evaluator,
            Strong(StrongAuthenticationMethods.Primary)
        );
        bool always = reads == AdmissionReads.Always;

        // Session admission reads the facts once per call.
        Assert.NotNull(
            await source.ResolveAsync(Subject, "test-product", default)
        );
        Assert.Equal(1, facts.PrincipalCalls);
        Assert.NotNull(
            await source.ResolveAsync(Subject, "test-product", default)
        );
        Assert.Equal(always ? 2 : 1, facts.PrincipalCalls);
        Assert.Equal(always ? 2 : 1, provider.Contexts.Count);
        await policy.AuthorizeAsync(
            Actor(AuthenticationAssurance.Primary),
            Subject,
            AuthenticationOperation.StepUp
        );
        Assert.Equal(always ? 3 : 1, facts.PrincipalCalls);

        // The product disables the subject in the middle of the request.
        facts.Principals[Subject] = null;
        if (always)
        {
            StrongAuthenticationException denied =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    policy.AuthorizeAsync(
                        Actor(AuthenticationAssurance.Primary),
                        Subject,
                        AuthenticationOperation.StepUp
                    )
                );
            Assert.Equal("Authentication.AccessDenied", denied.Code);
            Assert.Null(
                await source.ResolveAsync(Subject, "test-product", default)
            );
        }
        else
        {
            await policy.AuthorizeAsync(
                Actor(AuthenticationAssurance.Primary),
                Subject,
                AuthenticationOperation.StepUp
            );
            Assert.NotNull(
                await source.ResolveAsync(Subject, "test-product", default)
            );
            Assert.Equal(1, facts.PrincipalCalls);
        }
    }

    [Fact]
    public async Task AFreshAdmissionReadResolvesTheMfaPolicyFromTheNewRoles()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        AuthenticationPolicyEvaluator evaluator = Evaluator(
            options =>
            {
                options.Mfa.RequiredRoles = ["admin"];
                options.AdmissionReads = AdmissionReads.Always;
            },
            facts: facts
        );
        Assert.False(
            (
                await evaluator.RequirementsAsync(
                    Subject,
                    false,
                    AuthenticationAssurance.Primary,
                    default
                )
            )!.MfaRequired
        );
        facts.Principals[Subject] = Facts("admin");
        Assert.True(
            (
                await evaluator.RequirementsAsync(
                    Subject,
                    false,
                    AuthenticationAssurance.Primary,
                    default
                )
            )!.MfaRequired
        );
        Assert.True((await evaluator.MfaPolicyAsync(Subject)).Required);

        // A fresh read that throws leaves no cached facts behind: a later
        // cached read in the same scope asks the source again.
        facts.Failure = new InvalidOperationException("facts unavailable");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            evaluator.RequirementsAsync(
                Subject,
                false,
                AuthenticationAssurance.Primary,
                default
            )
        );
        facts.Failure = null;
        facts.Principals[Subject] = null;
        int calls = facts.PrincipalCalls;
        Assert.Null(await evaluator.PrincipalAsync(Subject, default));
        Assert.Equal(calls + 1, facts.PrincipalCalls);
    }

    [Fact]
    public async Task AHostProviderReplacesTheOptionsAndIsAskedOncePerSubjectPerScope()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts("admin");
        facts.Tenants["strict"] = Tenant(
            "strict",
            TenantMfaMode.RequiredForRoles,
            "owner"
        );
        var store = new AccountStore
        {
            Account = AuthenticationRules.Empty(Subject) with
            {
                Totp = new("totp", "Authenticator", "secret", 0, Now),
            },
        };
        var provider = new CountingProvider(new MfaPolicy());
        static void configure(TasselliIdentityOptions options) =>
            options.Mfa.RequiredRoles = ["admin"];
        AuthenticationPolicyEvaluator evaluator = Evaluator(
            configure,
            facts: facts,
            store: store,
            policies: provider
        );

        Assert.False(
            (
                await evaluator.RequirementsAsync(
                    Subject,
                    false,
                    AuthenticationAssurance.Primary,
                    default
                )
            )!.MfaRequired
        );
        await evaluator.RequirementsAsync(
            Subject,
            false,
            AuthenticationAssurance.Primary,
            default
        );
        Assert.Same(
            await evaluator.MfaPolicyAsync(Subject),
            await evaluator.MfaPolicyAsync(Subject)
        );
        IdentityPolicyContext context = Assert.Single(provider.Contexts);
        Assert.Equal(Subject, context.Subject);
        Assert.Equal("test-product", context.ApplicationId);
        Assert.Equal("admin", Assert.Single(context.Roles));
        Assert.Equal(StrongAuthenticationMethods.Totp, context.EnrolledFactors);
        Assert.Null(context.TenantId);

        // The tenant rule resolves its own policy, with the tenant id.
        provider.Policy = new() { TenantRoles = ["owner"] };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            evaluator.RequireTenantMfaAsync(
                Session(AuthenticationAssurance.Primary),
                "strict"
            )
        );
        Assert.Equal("strict", provider.Contexts[^1].TenantId);

        // A new request scope asks again.
        await Evaluator(
                configure,
                facts: facts,
                store: store,
                policies: provider
            )
            .MfaPolicyAsync(Subject);
        Assert.Equal(3, provider.Contexts.Count);

        // Without a provider the options decide.
        Assert.True(
            (
                await Evaluator(configure, facts: facts, store: store)
                    .RequirementsAsync(
                        Subject,
                        false,
                        AuthenticationAssurance.Primary,
                        default
                    )
            )!.MfaRequired
        );
    }

    [Fact]
    public async Task AnInvalidMfaPolicyFailsClosed()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        foreach (
            MfaPolicy invalid in new MfaPolicy[]
            {
                new() { AllowedFactors = StrongAuthenticationMethods.None },
                new() { AllowedFactors = StrongAuthenticationMethods.Recovery },
                new() { SetupSessionLifetime = TimeSpan.FromSeconds(59) },
                new() { TenantRoles = [.. Enumerable.Repeat("role", 51)] },
            }
        )
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                Evaluator(facts: facts, policies: new CountingProvider(invalid))
                    .MfaPolicyAsync(Subject)
            );
        }
    }

    [Fact]
    public async Task SessionAdmissionAndTheLoginPolicyUseTheResolvedPolicy()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        var provider = new CountingProvider(
            new MfaPolicy
            {
                Required = true,
                AllowRecoverySessions = false,
                SetupSessionLifetime = TimeSpan.FromMinutes(7),
            }
        );
        AuthenticationPolicyEvaluator evaluator = Evaluator(
            facts: facts,
            policies: provider
        );
        var source = new TasselliSessionPrincipalSource(
            evaluator,
            Strong(StrongAuthenticationMethods.Primary)
        );

        SessionPrincipal principal = (
            await source.ResolveAsync(Subject, "test-product", default)
        )!;

        Assert.Equal(
            new SessionRestrictionPolicy(
                SessionRestrictionKind.SetupRequired,
                TimeSpan.FromMinutes(7)
            ),
            principal.Restriction
        );
        Assert.False(principal.Policy.AllowRecoverySessions);
        AuthenticationPolicy login = await new TasselliAuthenticationPolicy(
            evaluator
        ).AuthorizeAsync(
            Actor(AuthenticationAssurance.Primary),
            Subject,
            AuthenticationOperation.Login
        );
        Assert.Equal(
            StrongAuthenticationMethods.None,
            login.Methods & StrongAuthenticationMethods.Recovery
        );
        Assert.Single(provider.Contexts);
    }

    [Fact]
    public async Task DependencyInjectionPassesTheProviderToTheEvaluator()
    {
        var host = new CountingProvider(new MfaPolicy { Required = true });
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        ServiceProvider Build(bool custom)
        {
            var services = new ServiceCollection();
            if (custom)
            {
                services.AddScoped<IIdentityPolicyProvider>(_ => host);
            }
            services.AddSingleton<IAuthenticationFactsSource>(facts);
            services.AddSingleton<IStrongAuthenticationStore>(
                new AccountStore()
            );
            services.AddTasselliIdentityPolicy(_ => { });
            return services.BuildServiceProvider(
                new ServiceProviderOptions
                {
                    ValidateOnBuild = true,
                    ValidateScopes = true,
                }
            );
        }

        await using ServiceProvider custom = Build(true);
        using (IServiceScope scope = custom.CreateScope())
        {
            Assert.True(
                (
                    await scope
                        .ServiceProvider.GetRequiredService<AuthenticationPolicyEvaluator>()
                        .MfaPolicyAsync(Subject)
                ).Required
            );
        }
        await using ServiceProvider standard = Build(false);
        using IServiceScope next = standard.CreateScope();
        Assert.IsType<OptionsIdentityPolicyProvider>(
            next.ServiceProvider.GetRequiredService<IIdentityPolicyProvider>()
        );
        Assert.False(
            (
                await next
                    .ServiceProvider.GetRequiredService<AuthenticationPolicyEvaluator>()
                    .MfaPolicyAsync(Subject)
            ).Required
        );
    }

    private static AuthenticationPolicyEvaluator Evaluator(
        Action<TasselliIdentityOptions>? configure = null,
        StrongAuthenticationMethods methods =
            StrongAuthenticationMethods.Totp
            | StrongAuthenticationMethods.Passkey
            | StrongAuthenticationMethods.Recovery
            | StrongAuthenticationMethods.Primary,
        IdentityFactsSource? facts = null,
        AccountStore? store = null,
        IIdentityPolicyProvider? policies = null
    )
    {
        var options = new TasselliIdentityOptions();
        configure?.Invoke(options);
        return new(
            facts ?? new IdentityFactsSource(),
            store ?? new AccountStore(),
            Options.Create(options),
            Strong(methods),
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            new FixedClock(),
            policies
        );
    }

    private static IOptions<StrongAuthenticationOptions> Strong(
        StrongAuthenticationMethods methods
    ) =>
        Options.Create(
            new StrongAuthenticationOptions
            {
                Authority = "cloud",
                Issuer = "Test product",
                Methods = methods,
            }
        );

    private static AuthenticationPrincipalFacts Facts(params string[] roles) =>
        new(Subject, [.. roles]);

    private static AuthenticationTenantFacts Tenant(
        string id,
        TenantMfaMode mode,
        params string[] roles
    ) => new(id, [.. roles]) { Mfa = mode };

    private static AuthenticationActor Actor(
        AuthenticationAssurance assurance
    ) => new(Subject, "session-binding", Now, assurance, 0);

    private static SessionIdentity Session(AuthenticationAssurance assurance) =>
        new(
            new(
                Guid.NewGuid(),
                "test-product",
                SessionProfile.Browser,
                "browser",
                "binding-hash",
                new(
                    Subject,
                    StrongAuthenticationMethods.Primary,
                    assurance,
                    Now,
                    0,
                    0
                ),
                Now,
                Now.AddDays(1),
                Now.AddDays(1),
                null
            ),
            []
        );

    private static PasskeyCredential Passkey() =>
        new("key", "Key", "public", Now, 0, [], true, false, false, "", "");

    private sealed class CountingProvider(MfaPolicy policy)
        : IIdentityPolicyProvider
    {
        public MfaPolicy Policy { get; set; } = policy;
        public List<IdentityPolicyContext> Contexts { get; } = [];

        public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new PasswordPolicy(12, 128));

        public ValueTask<MfaPolicy> GetMfaPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        )
        {
            Contexts.Add(context);
            return ValueTask.FromResult(Policy);
        }
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    // An example product-style authority: the actor is whatever the host set on its
    // request scope, also for flows that have no session yet.
    private sealed class LabAuthority(TasselliAuthenticationPolicy policy)
        : IStrongAuthenticationAuthority
    {
        public AuthenticationActor Actor { get; set; } =
            new(null, "lab-login", null, AuthenticationAssurance.None, null);

        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => Task.FromResult(Actor);

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) =>
            policy.AuthorizeAsync(actor, subject, operation, cancellationToken);
    }

    // A host store without factor summaries, so the evaluator falls back to
    // the decoded account.
    private sealed class AccountStore : IStrongAuthenticationStore
    {
        public AuthenticationAccount? Account { get; set; }
        public int Reads { get; private set; }

        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        )
        {
            Reads++;
            return Task.FromResult(Account);
        }

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
