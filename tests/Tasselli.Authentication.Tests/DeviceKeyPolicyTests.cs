using System.Collections.Immutable;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// RFC 0006: where a device key counts, in the policy evaluator.
public sealed partial class DeviceKeyPolicyTests
{
    private static readonly AuthenticationSubject Subject = new(
        "cloud",
        TestUserIds.Of("user-1")
    );
    private static readonly DateTimeOffset Now =
        DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    private static readonly AuthenticationFactorState OnlyIos = new(
        false,
        0,
        false
    )
    {
        DeviceKeyCount = 1,
        DeviceKeyClients = ["ios"],
    };

    private const StrongAuthenticationMethods AllMethods =
        StrongAuthenticationMethods.Totp
        | StrongAuthenticationMethods.Passkey
        | StrongAuthenticationMethods.Recovery
        | StrongAuthenticationMethods.Primary
        | StrongAuthenticationMethods.DeviceKey;

    [Fact]
    public void AKeyLiftsTheStepUpOfItsOwnClientAndNoOther()
    {
        AuthenticationPolicyEvaluator evaluator = Build(options =>
            options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey
        );

        AuthenticationRequirements owner = evaluator.Evaluate(
            Facts(),
            OnlyIos,
            false,
            AuthenticationAssurance.Primary,
            Now,
            new MfaPolicy(),
            "ios"
        );
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            owner.StepUpAssurance
        );
        Assert.Equal(
            StrongAuthenticationMethods.DeviceKey,
            owner.StepUpMethods
        );
        Assert.False(owner.PasswordReauthentication);

        foreach (string? client in new string?[] { "android", "web", null })
        {
            AuthenticationRequirements other = evaluator.Evaluate(
                Facts(),
                OnlyIos,
                true,
                AuthenticationAssurance.Primary,
                Now,
                new MfaPolicy(),
                client
            );
            Assert.Equal(
                AuthenticationAssurance.Primary,
                other.StepUpAssurance
            );
            Assert.Equal(
                StrongAuthenticationMethods.Primary,
                other.StepUpMethods
            );
            Assert.True(other.PasswordReauthentication);
        }

        // The old overload is a request without a client.
        Assert.Equal(
            AuthenticationAssurance.Primary,
            evaluator
                .Evaluate(
                    Facts(),
                    OnlyIos,
                    false,
                    AuthenticationAssurance.Primary,
                    Now,
                    new MfaPolicy()
                )
                .StepUpAssurance
        );
    }

    [Fact]
    public void AKeyAddsToTheMethodsOfAnotherFactorAndIsMaskedByTheHostMethods()
    {
        var both = new AuthenticationFactorState(true, 0, false)
        {
            DeviceKeyCount = 1,
            DeviceKeyClients = ["ios"],
        };
        AuthenticationPolicyEvaluator evaluator = Build(options =>
            options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey
        );
        Assert.Equal(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.DeviceKey,
            Requirements(evaluator, both, new MfaPolicy(), "ios").StepUpMethods
        );
        Assert.Equal(
            StrongAuthenticationMethods.Totp,
            Requirements(
                evaluator,
                both,
                new MfaPolicy(),
                "android"
            ).StepUpMethods
        );

        // StepUpMethods without the key, or strong methods without it.
        Assert.Equal(
            StrongAuthenticationMethods.None,
            Requirements(Build(), OnlyIos, new MfaPolicy(), "ios").StepUpMethods
        );
        Assert.Equal(
            StrongAuthenticationMethods.None,
            Requirements(
                Build(
                    options =>
                        options.StepUpMethods |=
                            StrongAuthenticationMethods.DeviceKey,
                    methods: AllMethods & ~StrongAuthenticationMethods.DeviceKey
                ),
                OnlyIos,
                new MfaPolicy(),
                "ios"
            ).StepUpMethods
        );
    }

    [Theory]
    [InlineData("ios", true, false)]
    [InlineData("android", true, true)]
    [InlineData(null, true, true)]
    [InlineData("ios", false, true)]
    [InlineData("android", false, true)]
    [InlineData(null, false, true)]
    public void ComplianceCountsAKeyOnItsOwnClientWhenTheKindIsAllowed(
        string? client,
        bool allowed,
        bool setupRequired
    )
    {
        AuthenticationPolicyEvaluator evaluator = Build(options =>
            options.Mfa.Required = true
        );
        var policy = new MfaPolicy
        {
            Required = true,
            AllowedFactors = allowed
                ? StrongAuthenticationMethods.DeviceKey
                : StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Passkey,
        };

        Assert.Equal(
            setupRequired,
            Requirements(evaluator, OnlyIos, policy, client).SetupRequired
        );
    }

    [Fact]
    public void ADirectoryViewNeverCountsAKeyForCompliance()
    {
        AuthenticationPolicyEvaluator evaluator = Build();
        var policy = new MfaPolicy
        {
            Required = true,
            AllowedFactors = StrongAuthenticationMethods.DeviceKey,
        };

        // The old overload and a null client are the views without a client.
        Assert.True(
            evaluator
                .Evaluate(
                    Facts(),
                    OnlyIos,
                    false,
                    AuthenticationAssurance.Primary,
                    Now,
                    policy
                )
                .SetupRequired
        );
        Assert.False(OnlyIos.HasFactor);
        Assert.False(OnlyIos.HasFactorFor(null));
        Assert.False(OnlyIos.HasFactorFor("android"));
        Assert.True(OnlyIos.HasFactorFor("ios"));
        Assert.True(
            new AuthenticationFactorState(true, 0, false).HasFactorFor(null)
        );
        // Not read: no owner is known, so no client matches.
        Assert.False(
            new AuthenticationFactorState(false, 0, false)
            {
                DeviceKeyCount = 1,
            }.HasDeviceKeyFor("ios")
        );
    }

    [Theory]
    [InlineData("ios", true, true, true)]
    [InlineData("ios", false, false, true)]
    [InlineData("android", true, false, false)]
    [InlineData(null, true, false, false)]
    public void ATenantCountsAKeyOnItsOwnClientAndNeedsTheSessionToBeMultiFactor(
        string? client,
        bool multiFactor,
        bool compliant,
        bool allowedSetup
    )
    {
        AuthenticationPolicyEvaluator evaluator = Build();
        var policy = new MfaPolicy
        {
            AllowedFactors = StrongAuthenticationMethods.DeviceKey,
        };
        var tenant = new AuthenticationTenantFacts("t", [])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };

        AuthenticationTenantRequirements result = evaluator.EvaluateTenant(
            tenant,
            OnlyIos,
            multiFactor
                ? AuthenticationAssurance.MultiFactor
                : AuthenticationAssurance.Primary,
            Now,
            policy,
            client
        );

        Assert.True(result.MfaRequired);
        Assert.Equal(client != "ios", result.SetupRequired);
        Assert.Equal(compliant, result.Compliant);
        Assert.Equal(!allowedSetup || client != "ios", result.SetupRequired);
    }

    [Fact]
    public async Task TheClientsOfTheKeysAreReadOnlyForANativeRequestOfASubjectWithOne()
    {
        var store = new KeyStore(
            AuthenticationRules.Empty(Subject) with
            {
                DeviceKeys =
                [
                    Key("a", "ios"),
                    Key("b", "ios"),
                    Key("c", "android"),
                ],
            }
        );
        AuthenticationPolicyEvaluator evaluator = Build(store: store);

        AuthenticationFactorState web = await evaluator.FactorsAsync(
            Subject,
            default
        );
        Assert.Equal(3, web.DeviceKeyCount);
        Assert.True(web.DeviceKeyClients.IsDefault);
        Assert.Equal(0, store.Reads);

        AuthenticationFactorState native = await evaluator.FactorsAsync(
            Subject,
            default,
            clientId: "ios"
        );
        string[] owners = ["ios", "android"];
        Assert.Equal(owners, native.DeviceKeyClients.ToArray());
        Assert.True(native.HasDeviceKeyFor("android"));
        Assert.Equal(1, store.Reads);
        // Cached for the request, and kept for a request without a client.
        await evaluator.FactorsAsync(Subject, default, clientId: "ios");
        await evaluator.FactorsAsync(Subject, default);
        Assert.Equal(1, store.Reads);

        // No key: the account is not read at all.
        var empty = new KeyStore(AuthenticationRules.Empty(Subject));
        AuthenticationFactorState none = await Build(store: empty)
            .FactorsAsync(Subject, default, clientId: "ios");
        Assert.Equal(0, none.DeviceKeyCount);
        Assert.Equal(0, empty.Reads);
    }

    [Fact]
    public async Task AStoreWithoutSummariesFallsBackToTheAccountForTheKeys()
    {
        var store = new KeyStore(
            AuthenticationRules.Empty(Subject) with
            {
                DeviceKeys = [Key("a", "ios")],
            }
        )
        {
            Summaries = false,
        };

        AuthenticationFactorState state =
            await AuthenticationPolicyEvaluator.ReadFactorsAsync(
                store,
                Subject,
                default
            );

        Assert.Equal(1, state.DeviceKeyCount);
        string[] owners = ["ios"];
        Assert.Equal(owners, state.DeviceKeyClients.ToArray());
        Assert.False(state.HasFactor);
    }

    [Fact]
    public async Task TheStepUpPolicyIsPerClientWhileLoginAndManagementAreNot()
    {
        var store = new KeyStore(
            AuthenticationRules.Empty(Subject) with
            {
                DeviceKeys = [Key("a", "ios")],
            }
        );
        AuthenticationPolicyEvaluator evaluator = Build(
            options =>
                options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey,
            store: store
        );
        var policy = new TasselliAuthenticationPolicy(evaluator);

        async Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationOperation operation,
            string? client
        ) =>
            await policy.AuthorizeAsync(
                new(Subject, "binding", Now, AuthenticationAssurance.Primary, 0)
                {
                    ClientId = client,
                },
                null,
                operation
            );

        AuthenticationPolicy owner = await AuthorizeAsync(
            AuthenticationOperation.StepUp,
            "ios"
        );
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            owner.RequiredAssurance
        );
        Assert.Equal(StrongAuthenticationMethods.DeviceKey, owner.Methods);
        Assert.True(owner.AllowStepUpFromExistingSession);
        foreach (string? client in new string?[] { "android", null })
        {
            AuthenticationPolicy other = await AuthorizeAsync(
                AuthenticationOperation.StepUp,
                client
            );
            Assert.Equal(
                AuthenticationAssurance.Primary,
                other.RequiredAssurance
            );
            Assert.Equal(StrongAuthenticationMethods.Primary, other.Methods);
        }

        // A device key never makes a login stricter, and factor management
        // asks MultiFactor of everyone.
        AuthenticationPolicy login = await AuthorizeAsync(
            AuthenticationOperation.Login,
            "ios"
        );
        Assert.Equal(AuthenticationAssurance.Primary, login.RequiredAssurance);
        foreach (
            AuthenticationOperation operation in new[]
            {
                AuthenticationOperation.EnrollFactor,
                AuthenticationOperation.RemoveFactor,
                AuthenticationOperation.RegenerateRecovery,
            }
        )
        {
            AuthenticationPolicy management = await AuthorizeAsync(
                operation,
                "android"
            );
            Assert.Equal(
                AuthenticationAssurance.MultiFactor,
                management.RequiredAssurance
            );
            Assert.True(management.AllowBootstrapEnrollment);
            Assert.True(
                management.Methods.HasFlag(
                    StrongAuthenticationMethods.DeviceKey
                )
            );
        }
    }

    [Fact]
    public async Task ATenantRefusesAKeyOfAnotherClientWithTheFactorElsewhereHint()
    {
        var store = new KeyStore(
            AuthenticationRules.Empty(Subject) with
            {
                DeviceKeys = [Key("a", "ios")],
            }
        );
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        facts.Tenants["t"] = new("t", [])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };
        var policy = new MfaPolicy
        {
            AllowedFactors =
                StrongAuthenticationMethods.DeviceKey
                | StrongAuthenticationMethods.Totp,
        };
        AuthenticationPolicyEvaluator Evaluator(MfaPolicy mfa) =>
            Build(store: store, facts: facts, policies: new FixedProvider(mfa));

        // The owning client signs in with the key: the tenant is met.
        await Evaluator(policy)
            .RequireTenantMfaAsync(
                Native("ios", AuthenticationAssurance.MultiFactor),
                "t"
            );
        Assert.Equal(
            "Authentication.MfaLoginRequired",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    Evaluator(policy)
                        .RequireTenantMfaAsync(
                            Native("ios", AuthenticationAssurance.Primary),
                            "t"
                        )
                )
            ).Code
        );

        foreach (
            SessionIdentity other in new[]
            {
                Native("android", AuthenticationAssurance.MultiFactor),
                Browser(AuthenticationAssurance.MultiFactor),
            }
        )
        {
            StrongAuthenticationException hint =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    Evaluator(policy).RequireTenantMfaAsync(other, "t")
                );
            Assert.Equal("Authentication.MfaSetupRequired", hint.Code);
            MfaSetupRequiredError error = Assert.IsType<MfaSetupRequiredError>(
                hint.ClientError
            );
            Assert.True(error.FactorElsewhere);
            Assert.Equal(ErrorType.Forbidden, error.Type);
        }

        // The kind is not allowed: no change from today, a plain refusal.
        var without = new MfaPolicy
        {
            AllowedFactors = StrongAuthenticationMethods.Totp,
        };
        StrongAuthenticationException plain =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                Evaluator(without)
                    .RequireTenantMfaAsync(
                        Native("android", AuthenticationAssurance.MultiFactor),
                        "t"
                    )
            );
        Assert.Equal("Authentication.MfaSetupRequired", plain.Code);
        Assert.IsNotType<MfaSetupRequiredError>(plain.ClientError);
        Assert.Equal(ErrorType.Forbidden, plain.ClientError!.Type);
    }

    [Fact]
    public async Task NoHintWithoutAKeyAndThePlainRefusalOtherwise()
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        facts.Tenants["t"] = new("t", [])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };
        var store = new KeyStore(AuthenticationRules.Empty(Subject));
        AuthenticationPolicyEvaluator evaluator = Build(
            store: store,
            facts: facts,
            policies: new FixedProvider(
                new MfaPolicy
                {
                    AllowedFactors = StrongAuthenticationMethods.DeviceKey,
                }
            )
        );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                evaluator.RequireTenantMfaAsync(
                    Native("ios", AuthenticationAssurance.MultiFactor),
                    "t"
                )
            );

        Assert.Equal("Authentication.MfaSetupRequired", error.Code);
        Assert.IsNotType<MfaSetupRequiredError>(error.ClientError);
        Assert.False(
            await Build(store: store, facts: facts)
                .FactorElsewhereAsync(Subject, "ios", default)
        );
    }

    [Fact]
    public async Task TheHintNeedsTheKindAllowedAKeyAndNoFactorOnThisClient()
    {
        var store = new KeyStore(
            AuthenticationRules.Empty(Subject) with
            {
                DeviceKeys = [Key("a", "ios")],
            }
        );
        AuthenticationPolicyEvaluator allowed = Build(
            store: store,
            policies: new FixedProvider(
                new MfaPolicy
                {
                    AllowedFactors = StrongAuthenticationMethods.DeviceKey,
                }
            )
        );

        Assert.True(
            await allowed.FactorElsewhereAsync(Subject, "android", default)
        );
        Assert.True(await allowed.FactorElsewhereAsync(Subject, null, default));
        AuthenticationPolicyEvaluator owner = Build(
            store: store,
            policies: new FixedProvider(
                new MfaPolicy
                {
                    AllowedFactors = StrongAuthenticationMethods.DeviceKey,
                }
            )
        );
        Assert.False(await owner.FactorElsewhereAsync(Subject, "ios", default));
        AuthenticationPolicyEvaluator notAllowed = Build(store: store);
        Assert.False(
            await notAllowed.FactorElsewhereAsync(Subject, "android", default)
        );

        // A TOTP counts here only when AllowedFactors includes it.
        var totp = new KeyStore(
            AuthenticationRules.Empty(Subject) with
            {
                Totp = new("t", "Phone", "secret", 0, Now),
                DeviceKeys = [Key("a", "ios")],
            }
        );
        Assert.True(
            await Build(
                    store: totp,
                    policies: new FixedProvider(
                        new MfaPolicy
                        {
                            AllowedFactors =
                                StrongAuthenticationMethods.DeviceKey,
                        }
                    )
                )
                .FactorElsewhereAsync(Subject, "android", default)
        );
        Assert.False(
            await Build(
                    store: totp,
                    policies: new FixedProvider(
                        new MfaPolicy
                        {
                            AllowedFactors =
                                StrongAuthenticationMethods.DeviceKey
                                | StrongAuthenticationMethods.Totp,
                        }
                    )
                )
                .FactorElsewhereAsync(Subject, "android", default)
        );
    }

    [Fact]
    public async Task AKeyOfAClientTheOptionNoLongerListsIsNoFactorElsewhere()
    {
        var store = new KeyStore(
            AuthenticationRules.Empty(Subject) with
            {
                DeviceKeys = [Key("a", "android")],
            }
        );
        var policies = new FixedProvider(
            new MfaPolicy
            {
                AllowedFactors = StrongAuthenticationMethods.DeviceKey,
            }
        );

        AuthenticationPolicyEvaluator delisted = Build(
            store: store,
            policies: policies,
            listed: ImmutableArray.Create("ios")
        );
        Assert.False(
            await delisted.FactorElsewhereAsync(Subject, "ios", default)
        );
        Assert.False(
            await delisted.FactorElsewhereAsync(Subject, null, default)
        );

        AuthenticationPolicyEvaluator listed = Build(
            store: store,
            policies: policies,
            listed: ImmutableArray.Create("ios", "android")
        );
        Assert.True(await listed.FactorElsewhereAsync(Subject, "ios", default));
        Assert.True(await listed.FactorElsewhereAsync(Subject, null, default));
    }

    internal static AuthenticationPolicyEvaluator Evaluator(
        StrongAuthenticationTests.AuthenticationFixture f,
        TasselliIdentityOptions identity,
        IIdentityPolicyProvider? policies = null,
        bool approvals = false
    )
    {
        var facts = new IdentityFactsSource();
        facts.Principals[f.Subject] = new(f.Subject, []);
        return new(
            facts,
            f.Store,
            Options.Create(identity),
            Strong(approvals ? WithApprovals : AllMethods),
            Sessions(),
            new Clock(),
            policies
        );
    }

    private static AuthenticationRequirements Requirements(
        AuthenticationPolicyEvaluator evaluator,
        AuthenticationFactorState factors,
        MfaPolicy policy,
        string? client
    ) =>
        evaluator.Evaluate(
            Facts(),
            factors,
            false,
            AuthenticationAssurance.Primary,
            Now,
            policy,
            client
        );

    private static AuthenticationPolicyEvaluator Build(
        Action<TasselliIdentityOptions>? configure = null,
        StrongAuthenticationMethods methods = StrongAuthenticationMethods.None,
        IStrongAuthenticationStore? store = null,
        IdentityFactsSource? facts = null,
        IIdentityPolicyProvider? policies = null,
        ImmutableArray<string>? listed = null
    )
    {
        var options = new TasselliIdentityOptions();
        configure?.Invoke(options);
        facts ??= new IdentityFactsSource();
        facts.Principals.TryAdd(Subject, Facts());
        return new(
            facts,
            store ?? new KeyStore(AuthenticationRules.Empty(Subject)),
            Options.Create(options),
            Strong(
                methods == StrongAuthenticationMethods.None
                    ? AllMethods
                    : methods
            ),
            Sessions(),
            new Clock(),
            policies
        )
        {
            ListedDeviceKeyClients = listed,
        };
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

    private static IOptions<InteractiveSessionOptions> Sessions() =>
        Options.Create(
            new InteractiveSessionOptions
            {
                Authority = "cloud",
                ApplicationId = "test-product",
            }
        );

    private static AuthenticationPrincipalFacts Facts() => new(Subject, []);

    private static DeviceKeyCredential Key(string id, string client) =>
        new(id, "Phone", "key", "ES256", client, Now);

    private static SessionIdentity Native(
        string client,
        AuthenticationAssurance assurance
    ) => Session(SessionProfile.Native, client, assurance);

    private static SessionIdentity Browser(AuthenticationAssurance assurance) =>
        Session(SessionProfile.Browser, "browser", assurance);

    private static SessionIdentity Session(
        SessionProfile profile,
        string client,
        AuthenticationAssurance assurance
    ) =>
        new(
            new(
                Guid.NewGuid(),
                "test-product",
                profile,
                client,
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

    internal sealed class FixedProvider(MfaPolicy policy)
        : IIdentityPolicyProvider
    {
        public MfaPolicy Policy { get; set; } = policy;

        public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new PasswordPolicy(8, 128));

        public ValueTask<MfaPolicy> GetMfaPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(Policy);
    }

    private sealed class Clock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    // A store that reports the keys of one account through summaries, or
    // not, and counts the reads of the account.
    private sealed class KeyStore(AuthenticationAccount account)
        : IStrongAuthenticationStore
    {
        public bool Summaries { get; set; } = true;
        public int Reads { get; private set; }

        public Task<
            IReadOnlyList<AuthenticationFactorSummary>
        > ReadFactorSummariesAsync(
            string authority,
            IReadOnlyCollection<Guid> userIds,
            CancellationToken cancellationToken
        ) =>
            Summaries
                ? Task.FromResult<IReadOnlyList<AuthenticationFactorSummary>>([
                    new(
                        account.Subject.UserId,
                        account.Totp is not null,
                        account.Passkeys.Length,
                        !account.RecoveryHashes.IsEmpty,
                        account.CredentialVersion
                    )
                    {
                        DeviceKeyCount = account.DeviceKeys.Length,
                    },
                ])
                : throw new NotSupportedException();

        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        )
        {
            Reads++;
            return Task.FromResult<AuthenticationAccount?>(account);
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
