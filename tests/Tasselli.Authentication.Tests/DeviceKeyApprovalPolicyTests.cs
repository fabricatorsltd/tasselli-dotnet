using System.Collections.Immutable;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// RFC 0011, Where an approval counts, in the policy evaluator: on a browser
// whose policy allows both the key and the approval, and nowhere else.
public sealed partial class DeviceKeyPolicyTests
{
    private const StrongAuthenticationMethods WithApprovals =
        AllMethods | StrongAuthenticationMethods.DeviceKeyApproval;

    private const StrongAuthenticationMethods BothFlags =
        StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;

    public static TheoryData<
        MfaSource,
        StrongAuthenticationMethods,
        string?
    > Cells
    {
        get
        {
            TheoryData<MfaSource, StrongAuthenticationMethods, string?> data =
            [];
            foreach (MfaSource source in Enum.GetValues<MfaSource>())
            {
                foreach (
                    StrongAuthenticationMethods allowed in new[]
                    {
                        BothFlags,
                        StrongAuthenticationMethods.DeviceKeyApproval,
                        StrongAuthenticationMethods.DeviceKey,
                        StrongAuthenticationMethods.Totp,
                    }
                )
                {
                    foreach (
                        string? client in new string?[]
                        {
                            null,
                            "ios",
                            "tablet",
                        }
                    )
                    {
                        data.Add(source, allowed, client);
                    }
                }
            }
            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Cells))]
    public async Task AnApprovalCountsOnlyOnABrowserWhosePolicyAllowsBothKinds(
        MfaSource source,
        StrongAuthenticationMethods allowed,
        string? client
    )
    {
        AuthenticationPolicyEvaluator evaluator = Sourced(
            source,
            allowed,
            KeyHolder()
        );
        bool required = source != MfaSource.None;
        bool approval = client is null && allowed == BothFlags;
        bool key =
            client == "ios"
            && allowed.HasFlag(StrongAuthenticationMethods.DeviceKey);

        AuthenticationRequirements result = (
            await evaluator.RequirementsAsync(
                Subject,
                false,
                AuthenticationAssurance.Primary,
                client,
                default
            )
        )!;

        Assert.Equal(required, result.MfaRequired);
        Assert.Equal(required && !approval && !key, result.SetupRequired);
        Assert.Equal(
            client == "ios" || approval && required
                ? AuthenticationAssurance.MultiFactor
                : AuthenticationAssurance.Primary,
            result.StepUpAssurance
        );
        // Without required MFA the method is there for an endpoint that asks
        // MultiFactor, beside the reauthentication the level still asks.
        Assert.Equal(
            approval,
            result.StepUpMethods.HasFlag(
                StrongAuthenticationMethods.DeviceKeyApproval
            )
        );
        Assert.Equal(
            client == "ios",
            result.StepUpMethods.HasFlag(StrongAuthenticationMethods.DeviceKey)
        );
        Assert.Equal(
            result.StepUpAssurance == AuthenticationAssurance.Primary,
            result.StepUpMethods.HasFlag(StrongAuthenticationMethods.Primary)
        );
        Assert.Equal(
            approval,
            await evaluator.HoldsApprovalAsync(Subject, client, default)
        );
        Assert.Equal(
            client != "ios"
                && allowed.HasFlag(StrongAuthenticationMethods.DeviceKey)
                && !approval,
            await evaluator.FactorElsewhereAsync(Subject, client, default)
        );
        Assert.Equal(
            (
                required && allowed == BothFlags,
                required && allowed == BothFlags
            ),
            await evaluator.ApprovalLoginAsync(Subject, default)
        );
    }

    [Fact]
    public async Task AHostThatRegisteredNoApprovalIgnoresTheFlagOfAProvider()
    {
        AuthenticationPolicyEvaluator evaluator = Sourced(
            MfaSource.Provider,
            BothFlags,
            KeyHolder(),
            AllMethods
        );

        AuthenticationRequirements result = (
            await evaluator.RequirementsAsync(
                Subject,
                false,
                AuthenticationAssurance.Primary,
                null,
                default
            )
        )!;

        Assert.True(result.SetupRequired);
        Assert.Equal(AuthenticationAssurance.Primary, result.StepUpAssurance);
        Assert.Equal(StrongAuthenticationMethods.Primary, result.StepUpMethods);
        Assert.False(
            await evaluator.HoldsApprovalAsync(Subject, null, default)
        );
        Assert.True(
            await evaluator.FactorElsewhereAsync(Subject, null, default)
        );
        Assert.Equal(
            (false, false),
            await evaluator.ApprovalLoginAsync(Subject, default)
        );
    }

    [Fact]
    public void AViewOfNoSessionCountsNoApproval()
    {
        AuthenticationPolicyEvaluator evaluator = Build(
            ApprovalStepUp,
            WithApprovals
        );
        var policy = new MfaPolicy
        {
            Required = true,
            AllowedFactors = BothFlags,
        };
        AuthenticationTenantFacts tenant = Strict();

        // The overloads without a client are a directory's: no session can
        // be given an approval there. A null client is a browser.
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
        Assert.False(
            Requirements(evaluator, OnlyIos, policy, null).SetupRequired
        );
        Assert.True(
            evaluator
                .EvaluateTenant(
                    tenant,
                    OnlyIos,
                    AuthenticationAssurance.MultiFactor,
                    Now,
                    policy
                )
                .SetupRequired
        );
        Assert.False(
            evaluator
                .EvaluateTenant(
                    tenant,
                    OnlyIos,
                    AuthenticationAssurance.MultiFactor,
                    Now,
                    policy,
                    null
                )
                .SetupRequired
        );
    }

    [Fact]
    public void TheFactorStateNamesABrowserWithBothKindsAndAKnownOwner()
    {
        var both = new MfaPolicy { AllowedFactors = BothFlags };

        Assert.True(OnlyIos.HasApprovalFor(SessionProfile.Browser, both));
        Assert.False(OnlyIos.HasApprovalFor(SessionProfile.Native, both));
        Assert.False(
            OnlyIos.HasApprovalFor(
                SessionProfile.Browser,
                new()
                {
                    AllowedFactors =
                        StrongAuthenticationMethods.DeviceKeyApproval,
                }
            )
        );
        Assert.False(
            OnlyIos.HasApprovalFor(
                SessionProfile.Browser,
                new() { AllowedFactors = StrongAuthenticationMethods.DeviceKey }
            )
        );
        // Not read, and read with no key of a listed client.
        Assert.False(
            new AuthenticationFactorState(false, 0, false)
            {
                DeviceKeyCount = 1,
            }.HasApprovalFor(SessionProfile.Browser, both)
        );
        Assert.False(
            new AuthenticationFactorState(false, 0, false)
            {
                DeviceKeyCount = 1,
                DeviceKeyClients = [],
            }.HasApprovalFor(SessionProfile.Browser, both)
        );
    }

    [Fact]
    public async Task AKeyOfAClientTheOptionNoLongerListsGivesNoApproval()
    {
        AuthenticationPolicyEvaluator evaluator = Sourced(
            MfaSource.Global,
            BothFlags,
            KeyHolder("android"),
            listed: ImmutableArray.Create("ios")
        );

        AuthenticationRequirements result = (
            await evaluator.RequirementsAsync(
                Subject,
                false,
                AuthenticationAssurance.Primary,
                null,
                default
            )
        )!;

        Assert.True(result.SetupRequired);
        Assert.False(
            result.StepUpMethods.HasFlag(
                StrongAuthenticationMethods.DeviceKeyApproval
            )
        );
        Assert.False(
            await evaluator.HoldsApprovalAsync(Subject, null, default)
        );
        Assert.False(
            await evaluator.FactorElsewhereAsync(Subject, null, default)
        );
    }

    [Theory]
    [InlineData(BothFlags, 1)]
    [InlineData(StrongAuthenticationMethods.DeviceKeyApproval, 0)]
    [InlineData(StrongAuthenticationMethods.Totp, 0)]
    public async Task TheOwnersAreReadForABrowserOnlyWhenThePolicyAllowsTheApproval(
        StrongAuthenticationMethods allowed,
        int reads
    )
    {
        KeyStore store = KeyHolder();
        AuthenticationPolicyEvaluator evaluator = Sourced(
            MfaSource.Provider,
            allowed,
            store
        );
        for (int call = 0; call < 2; call++)
        {
            await evaluator.RequirementsAsync(
                Subject,
                false,
                AuthenticationAssurance.Primary,
                null,
                default
            );
            await evaluator.HoldsApprovalAsync(Subject, null, default);
            await evaluator.ApprovalLoginAsync(Subject, default);
        }
        Assert.Equal(reads, store.Reads);
    }

    [Fact]
    public async Task ASubjectWithoutADeviceKeyCostsNoPayloadRead()
    {
        var store = new KeyStore(AuthenticationRules.Empty(Subject));
        AuthenticationPolicyEvaluator evaluator = Sourced(
            MfaSource.Global,
            BothFlags,
            store
        );
        await evaluator.RequirementsAsync(
            Subject,
            false,
            AuthenticationAssurance.Primary,
            null,
            default
        );
        Assert.False(
            await evaluator.HoldsApprovalAsync(Subject, null, default)
        );
        await Principals(evaluator)
            .ResolveAsync(Subject, "test-product", null, default);
        Assert.Equal(0, store.Reads);
    }

    [Fact]
    public async Task AnAllowedTotpIsAnotherFactorOfTheLoginAndAnUnallowedOneIsNot()
    {
        var store = new KeyStore(
            AuthenticationRules.Empty(Subject) with
            {
                Totp = new("t", "Phone", "secret", 0, Now),
                DeviceKeys = [Key("a", "ios")],
            }
        );

        Assert.Equal(
            (true, false),
            await Sourced(
                    MfaSource.Global,
                    BothFlags | StrongAuthenticationMethods.Totp,
                    store
                )
                .ApprovalLoginAsync(Subject, default)
        );
        Assert.Equal(
            (true, true),
            await Sourced(MfaSource.Global, BothFlags, store)
                .ApprovalLoginAsync(Subject, default)
        );
    }

    [Theory]
    [InlineData(BothFlags, true)]
    [InlineData(StrongAuthenticationMethods.DeviceKeyApproval, false)]
    [InlineData(StrongAuthenticationMethods.DeviceKey, false)]
    public async Task ATenantCountsTheApprovalOfABrowserThatSignedInWithIt(
        StrongAuthenticationMethods allowed,
        bool counts
    )
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = Facts();
        facts.Tenants["t"] = Strict();
        AuthenticationPolicyEvaluator Evaluator() =>
            Build(
                ApprovalStepUp,
                WithApprovals,
                KeyHolder(),
                facts,
                new FixedProvider(new() { AllowedFactors = allowed })
            );
        SessionIdentity multiFactor = Browser(
            AuthenticationAssurance.MultiFactor
        );

        if (counts)
        {
            await Evaluator().RequireTenantMfaAsync(multiFactor, "t");
            Assert.Equal(
                "Authentication.MfaLoginRequired",
                (await TenantErrorAsync(AuthenticationAssurance.Primary)).Code
            );
            return;
        }
        StrongAuthenticationException error = await TenantErrorAsync(
            AuthenticationAssurance.MultiFactor
        );
        Assert.Equal("Authentication.MfaSetupRequired", error.Code);
        // Only a kind the policy allows is worth looking for elsewhere.
        Assert.Equal(
            allowed == StrongAuthenticationMethods.DeviceKey,
            error.ClientError is MfaSetupRequiredError { FactorElsewhere: true }
        );

        Task<StrongAuthenticationException> TenantErrorAsync(
            AuthenticationAssurance assurance
        ) =>
            Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                Evaluator().RequireTenantMfaAsync(Browser(assurance), "t")
            );
    }

    [Theory]
    [InlineData(MfaSource.None, BothFlags)]
    [InlineData(MfaSource.Global, BothFlags)]
    [InlineData(MfaSource.Global, StrongAuthenticationMethods.DeviceKey)]
    [InlineData(
        MfaSource.Global,
        StrongAuthenticationMethods.DeviceKeyApproval
    )]
    public async Task TheHostPolicyNamesTheApprovalForABrowserAlone(
        MfaSource source,
        StrongAuthenticationMethods allowed
    )
    {
        var policy = new TasselliAuthenticationPolicy(
            Sourced(source, allowed, KeyHolder())
        );
        async Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationOperation operation,
            string? client
        ) =>
            await policy.AuthorizeAsync(
                new(Subject, "binding", Now, AuthenticationAssurance.Primary, 0)
                {
                    ClientId = client,
                },
                Subject,
                operation
            );
        bool approval = allowed == BothFlags;

        foreach (
            AuthenticationOperation operation in new[]
            {
                AuthenticationOperation.StepUp,
                AuthenticationOperation.Login,
            }
        )
        {
            AuthenticationPolicy browser = await AuthorizeAsync(
                operation,
                null
            );
            Assert.Equal(
                approval,
                browser.Methods.HasFlag(
                    StrongAuthenticationMethods.DeviceKeyApproval
                )
            );
            Assert.False(
                (await AuthorizeAsync(operation, "ios")).Methods.HasFlag(
                    StrongAuthenticationMethods.DeviceKeyApproval
                )
            );
            Assert.False(
                (await AuthorizeAsync(operation, "tablet")).Methods.HasFlag(
                    StrongAuthenticationMethods.DeviceKeyApproval
                )
            );
        }
    }

    [Theory]
    [InlineData(MfaSource.None, BothFlags, null, false)]
    [InlineData(MfaSource.Global, BothFlags, null, true)]
    [InlineData(MfaSource.Roles, BothFlags, null, true)]
    [InlineData(MfaSource.Provider, BothFlags, null, true)]
    [InlineData(MfaSource.Global, BothFlags, "tablet", false)]
    [InlineData(
        MfaSource.Global,
        StrongAuthenticationMethods.DeviceKey,
        null,
        false
    )]
    [InlineData(
        MfaSource.Global,
        StrongAuthenticationMethods.DeviceKeyApproval,
        null,
        false
    )]
    public async Task ASessionOfAPrimaryProofIsRefusedWhereTheApprovalIsTheFactor(
        MfaSource source,
        StrongAuthenticationMethods allowed,
        string? client,
        bool multiFactor
    )
    {
        SessionPrincipal principal = (
            await Principals(Sourced(source, allowed, KeyHolder()))
                .ResolveAsync(Subject, "test-product", client, default)
        )!;

        Assert.Equal(
            multiFactor ? AuthenticationAssurance.MultiFactor : null,
            principal.Policy.LoginRequiredAssurance
        );
        // Where it is no factor, required MFA restricts the session instead.
        Assert.Equal(
            source != MfaSource.None && !multiFactor,
            principal.Restriction is not null
        );
    }

    [Theory]
    [InlineData(WithApprovals, AccountChangeMode.FreshFactor)]
    [InlineData(AllMethods, AccountChangeMode.Session)]
    public async Task ASessionModeOfAProviderBecomesFreshFactorWhileApprovalsAreRegistered(
        StrongAuthenticationMethods methods,
        AccountChangeMode expected
    )
    {
        AuthenticationPolicyEvaluator evaluator = Build(
            methods: methods,
            policies: new FixedProvider(
                new()
                {
                    AccountChange = new(
                        AccountChangeMode.Session,
                        AccountChangeRemovalLevel.MultiFactor
                    ),
                }
            )
        );

        AccountChangeRule rule = await evaluator.AccountChangeAsync(
            Subject,
            default
        );

        Assert.Equal(
            expected == AccountChangeMode.FreshFactor,
            rule.FreshFactor
        );
        // The rest of the provider's rule stands.
        Assert.Equal(AccountChangeRemovalLevel.MultiFactor, rule.RemovalLevel);
    }

    private static void ApprovalStepUp(TasselliIdentityOptions options) =>
        options.StepUpMethods |= BothFlags;

    private static AuthenticationTenantFacts Strict() =>
        new("t", []) { Mfa = TenantMfaMode.RequiredForEveryone };

    private static KeyStore KeyHolder(string client = "ios") =>
        new(
            AuthenticationRules.Empty(Subject) with
            {
                DeviceKeys = [Key("a", client)],
            }
        );

    // The evaluator of a host whose MFA is required by source, or not.
    private static AuthenticationPolicyEvaluator Sourced(
        MfaSource source,
        StrongAuthenticationMethods allowed,
        KeyStore store,
        StrongAuthenticationMethods methods = WithApprovals,
        ImmutableArray<string>? listed = null
    )
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = new(Subject, ["staff"]);
        return Build(
            options =>
            {
                ApprovalStepUp(options);
                options.AllowRecoverySessions = true;
                options.AllowRecoveryFactorReplacement = true;
                options.Mfa.AllowedFactors = allowed;
                options.Mfa.Required = source == MfaSource.Global;
                options.Mfa.RequiredRoles =
                    source == MfaSource.Roles ? ["staff"] : [];
            },
            methods,
            store,
            facts,
            source == MfaSource.Provider
                ? new FixedProvider(
                    new() { Required = true, AllowedFactors = allowed }
                )
                : null,
            listed
        );
    }

    private static TasselliSessionPrincipalSource Principals(
        AuthenticationPolicyEvaluator evaluator
    ) => new(evaluator, Strong(WithApprovals));

    public enum MfaSource
    {
        None,
        Global,
        Roles,
        Provider,
    }
}
