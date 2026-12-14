using System.Net;
using System.Reflection;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

// What the Login point hands to the detection state: the block and country
// signals of a decision that has a subject, and the subject and address of
// the address rules.
public sealed class LoginAccessDetectionTests
{
    [Fact]
    public async Task ACountryDenialWithASubjectRaisesOnlyTheSignal()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var refusals = new AccessRefusals(clock, () => signals);
        LoginAccess login = Login(
            clock,
            refusals,
            null,
            new AccessDecision(
                AccessOutcome.Deny,
                null,
                null,
                AccessReason.Country,
                null
            )
            {
                Country = "IT",
            }
        );

        LoginAccessResult? result = await login.EvaluateAsync(
            Subject,
            LoginMethods.Password,
            default
        );

        Assert.Equal(AccessOutcome.Deny, result!.Decision.Outcome);
        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.country.denied", signal.Rule);
        Assert.Equal("country:IT:host", signal.PlacementKey);
        // A subject has its own evaluated row: nothing is counted for the
        // hourly row.
        Assert.Empty(refusals.TakeAll(Now.AddMinutes(5)));
    }

    [Fact]
    public async Task EveryLoginSubjectFeedsTheDominantAddressRule()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);
        LoginAccess login = Login(clock, null, watch, AccessDecision.Allowed);

        for (int n = 0; n < 25; n++)
        {
            await login.EvaluateAsync(
                new AuthenticationSubject(
                    "authority",
                    new Guid(n + 1, 0, 0, new byte[8])
                ),
                LoginMethods.Password,
                default
            );
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.address.dominant", signal.Rule);
        Assert.Equal("ip:203.0.113.50", signal.SourcePartition);
    }

    [Fact]
    public async Task OnlyTheEvaluationThatActsRaisesTheSignalsAndFeedsTheAddressRules()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var refusals = new AccessRefusals(clock, () => signals);
        var watch = new AccessAddressWatch(clock, () => signals);
        LoginAccess login = Login(
            clock,
            refusals,
            watch,
            new AccessDecision(
                AccessOutcome.Deny,
                null,
                null,
                AccessReason.Country,
                null
            )
            {
                Country = "IT",
            }
        );
        AuthenticationSubject[] subjects =
        [
            .. Enumerable
                .Range(1, 25)
                .Select(n => new AuthenticationSubject(
                    "authority",
                    new Guid(n, 0, 0, new byte[8])
                )),
        ];

        // The password service judges every resolved subject: nothing is
        // raised or watched for it.
        foreach (AuthenticationSubject subject in subjects)
        {
            await login.JudgeAsync(subject, LoginMethods.Password, default);
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);
        Assert.Empty(signals.Signals);

        foreach (AuthenticationSubject subject in subjects)
        {
            await login.EvaluateAsync(subject, LoginMethods.Password, default);
        }
        clock.Now = Now.AddMinutes(22);
        watch.Tick(clock.Now);
        Assert.Contains(signals.Signals, signal =>
            signal.Rule == "tasselli.access.country.denied"
        );
        Assert.Contains(signals.Signals, signal =>
            signal.Rule == "tasselli.access.address.dominant"
        );
    }

    [Fact]
    public async Task ADenyDecidedBeforeTheClientLeftIsStillWritten()
    {
        var clock = new ManualTime(Now);
        using var cancel = new CancellationTokenSource();
        IStrongAuthenticationStore store = DispatchProxy.Create<
            IStrongAuthenticationStore,
            EvaluatedRows
        >();
        LoginAccess login = Login(
            clock,
            null,
            null,
            new CancellingEvaluator(
                cancel,
                new AccessDecision(
                    AccessOutcome.Deny,
                    "office-only",
                    "office",
                    AccessReason.OutsideZone,
                    null
                )
            ),
            store
        );

        LoginAccessResult? result = await login.EvaluateAsync(
            Subject,
            LoginMethods.Password,
            cancel.Token
        );

        Assert.Equal(AccessOutcome.Deny, result!.Decision.Outcome);
        AccessEvaluation row = Assert.Single(((EvaluatedRows)store).Rows);
        Assert.Equal("login", row.Point);
        Assert.Equal("office-only", row.RuleId);
    }

    [Fact]
    public async Task ADecisionIsCountedOnceWhateverTheCallersThatActOnIt()
    {
        using var metrics = new AccessMetrics();
        LoginAccess login = Login(
            new ManualTime(Now),
            null,
            null,
            AccessDecision.Allowed
        );

        await login.EvaluateAsync(Subject, LoginMethods.Password, default);
        await login.EvaluateAsync(Subject, LoginMethods.Password, default);

        Assert.Single(metrics.Seen, seen =>
            seen.Name == "tasselli.access.decisions"
        );
    }

    [Fact]
    public async Task TheEvaluatedRowNamesTheZoneAndOnlyACountryThatRefused()
    {
        AccessEvaluation outside = await RowAsync(
            new AccessDecision(
                AccessOutcome.Deny,
                "office-only",
                "office",
                AccessReason.OutsideZone,
                null
            )
            {
                Country = "IT",
            }
        );
        AccessEvaluation country = await RowAsync(
            new AccessDecision(
                AccessOutcome.Deny,
                null,
                null,
                AccessReason.Country,
                null
            )
            {
                Country = "IT",
            }
        );

        Assert.Equal("office", outside.ZoneId);
        Assert.Null(outside.Country);
        Assert.Equal("unknown", country.ZoneId);
        Assert.Equal("IT", country.Country);
    }

    [Fact]
    public async Task TheSessionLoginIsJudgedForEveryPrimaryMethod()
    {
        var evaluator = new RecordingEvaluator();
        LoginAccess login = Login(
            new ManualTime(Now),
            null,
            null,
            evaluator,
            DispatchProxy.Create<IStrongAuthenticationStore, NoStore>()
        );

        await login.AdmitProofAsync(Proof(), null, default);

        Assert.Equal(
            LoginMethods.Password
                | LoginMethods.Passkey
                | LoginMethods.ExternalProvider
                | LoginMethods.EmailLink,
            Assert.Single(evaluator.Methods)
        );
    }

    [Fact]
    public async Task TheSessionLoginOfARequestWithoutAccessAdmitsAsBefore()
    {
        var login = new LoginAccess(
            new Context(),
            null,
            null,
            DispatchProxy.Create<IStrongAuthenticationStore, NoStore>(),
            "authority",
            StrongAuthenticationMethods.Totp,
            StrongAuthenticationMethods.Totp,
            new ManualTime(Now),
            null
        );

        await login.AdmitProofAsync(Proof(), null, default);

        Assert.False(login.Active);
    }

    [Fact]
    public async Task TheRegisteredPointReadsTheHostClockAndAllowedFactors()
    {
        var clock = new ManualTime(Now.AddMinutes(3));
        var signals = new RecordingSignalWriter();
        var services = new ServiceCollection();
        services.AddOptions();
        services.Configure<StrongAuthenticationOptions>(options =>
        {
            options.Authority = "authority";
            options.Methods = StrongAuthenticationMethods.Totp;
        });
        services.Configure<TasselliIdentityOptions>(options =>
            options.Mfa.AllowedFactors = StrongAuthenticationMethods.Passkey
        );
        services.AddSingleton<TimeProvider>(clock);
        services.AddSingleton<ISecuritySignalWriter>(signals);
        services.AddSingleton(
            DispatchProxy.Create<IStrongAuthenticationStore, NoStore>()
        );
        LoginAccess.Register(services);
        await using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        LoginAccess login =
            scope.ServiceProvider.GetRequiredService<LoginAccess>();

        login.SignalDeny(Subject);
        StrongAuthenticationMethods factors = await login.FactorsAsync(
            WithTotp(),
            null,
            default
        );

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.deny", signal.Rule);
        Assert.Equal(clock.Now, signal.OccurredAt);
        Assert.Equal(
            AuthenticationRules.SubjectKey(Subject),
            signal.SubjectKey
        );
        // The host allows passkeys only, so an enrolled TOTP is no factor.
        Assert.Equal(StrongAuthenticationMethods.None, factors);
    }

    [Fact]
    public async Task TheFactorsFollowTheSubjectsOwnPolicyOrTheOptions()
    {
        LoginAccess options = Login(
            new ManualTime(Now),
            null,
            null,
            AccessDecision.Allowed
        );
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = new(Subject, []);
        LoginAccess own = WithPrincipals(
            facts,
            AccessDecision.Allowed,
            StrongAuthenticationMethods.Passkey
        );

        Assert.Equal(
            StrongAuthenticationMethods.Totp,
            await options.FactorsAsync(WithTotp(), null, default)
        );
        // The subject's policy allows passkeys only, whatever the options.
        Assert.Equal(
            StrongAuthenticationMethods.None,
            await own.FactorsAsync(WithTotp(), null, default)
        );
    }

    [Fact]
    public async Task ASubjectWithoutPrincipalFactsIsDenied()
    {
        LoginAccess login = WithPrincipals(
            new IdentityFactsSource(),
            AccessDecision.Allowed,
            StrongAuthenticationMethods.Totp
        );

        LoginAccessResult? result = await login.JudgeAsync(
            Subject,
            LoginMethods.Password,
            default
        );

        Assert.Equal(AccessOutcome.Deny, result!.Decision.Outcome);
    }

    private static async Task<AccessEvaluation> RowAsync(
        AccessDecision decision
    )
    {
        IStrongAuthenticationStore store = DispatchProxy.Create<
            IStrongAuthenticationStore,
            EvaluatedRows
        >();
        LoginAccess login = Login(
            new ManualTime(Now),
            null,
            null,
            new Evaluator(decision),
            store
        );
        await login.EvaluateAsync(Subject, LoginMethods.Password, default);
        return Assert.Single(((EvaluatedRows)store).Rows);
    }

    private static SessionAuthentication Proof() =>
        new(
            Subject,
            StrongAuthenticationMethods.Totp,
            AuthenticationAssurance.MultiFactor,
            Now,
            0,
            0
        );

    private static AuthenticationAccount WithTotp() =>
        AuthenticationRules.Empty(Subject) with
        {
            Totp = new("totp", "Authenticator", "secret", 0, Now),
        };

    private static LoginAccess WithPrincipals(
        IAuthenticationFactsSource facts,
        AccessDecision decision,
        StrongAuthenticationMethods allowedFactors
    )
    {
        IStrongAuthenticationStore store = DispatchProxy.Create<
            IStrongAuthenticationStore,
            NoStore
        >();
        var identity = new TasselliIdentityOptions();
        identity.Mfa.AllowedFactors = allowedFactors;
        var principals = new AuthenticationPolicyEvaluator(
            facts,
            store,
            Microsoft.Extensions.Options.Options.Create(identity),
            Microsoft.Extensions.Options.Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = "authority",
                    Methods = StrongAuthenticationMethods.Totp,
                }
            ),
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "authority",
                    ApplicationId = "test-product",
                }
            ),
            new ManualTime(Now)
        );
        return new(
            new Context(),
            new Evaluator(decision),
            principals,
            store,
            "authority",
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey,
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey,
            new ManualTime(Now),
            null
        );
    }

    private static LoginAccess Login(
        TimeProvider clock,
        AccessRefusals? refusals,
        AccessAddressWatch? watch,
        AccessDecision decision
    ) =>
        Login(
            clock,
            refusals,
            watch,
            new Evaluator(decision),
            DispatchProxy.Create<IStrongAuthenticationStore, NoStore>()
        );

    private static LoginAccess Login(
        TimeProvider clock,
        AccessRefusals? refusals,
        AccessAddressWatch? watch,
        IAccessPolicyEvaluator evaluator,
        IStrongAuthenticationStore store
    ) =>
        new(
            new Context(),
            evaluator,
            null,
            store,
            "authority",
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey,
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey,
            clock,
            null,
            refusals,
            watch
        );

    private sealed class Context : IAccessRequestContext
    {
        public bool IsAvailable => true;

        public IPAddress? Address { get; } = IPAddress.Parse("203.0.113.50");

        public AccessPoint Point => AccessPoint.Login;

        public ValueTask<PreSessionResult> PreSessionAsync(
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class Evaluator(AccessDecision decision)
        : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(decision);
    }

    private sealed class RecordingEvaluator : IAccessPolicyEvaluator
    {
        public List<LoginMethods> Methods { get; } = [];

        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        )
        {
            Methods.Add(request.Method);
            return ValueTask.FromResult(AccessDecision.Allowed);
        }
    }

    // Decides, then the client goes away.
    private sealed class CancellingEvaluator(
        CancellationTokenSource cancel,
        AccessDecision decision
    ) : IAccessPolicyEvaluator
    {
        public async ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        )
        {
            await cancel.CancelAsync();
            return decision;
        }
    }
}

// Every call answers nothing, which is all an evaluation reads of it.
public class NoStore : DispatchProxy
{
    protected override object? Invoke(
        MethodInfo? targetMethod,
        object?[]? args
    ) => targetMethod?.ReturnType == typeof(Task) ? Task.CompletedTask : null;
}

// Keeps the evaluated rows and, as a database would, writes none under a
// cancelled token.
public class EvaluatedRows : DispatchProxy
{
    public List<AccessEvaluation> Rows { get; } = [];

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        if (
            targetMethod?.Name
            != nameof(IStrongAuthenticationStore.RecordAccessEvaluatedAsync)
        )
        {
            return targetMethod?.ReturnType == typeof(Task)
                ? Task.CompletedTask
                : null;
        }
        var cancellationToken = (CancellationToken)args![4]!;
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled(cancellationToken);
        }
        Rows.Add((AccessEvaluation)args[2]!);
        return Task.CompletedTask;
    }
}
