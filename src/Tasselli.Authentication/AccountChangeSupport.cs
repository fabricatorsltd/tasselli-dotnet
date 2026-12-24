using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// The account change rule of one subject (RFC 0010): the host options with
// the subject's MfaPolicy.AccountChange over them. MaximumAge is already held
// to StepUpMaximumAge.
internal sealed record AccountChangeRule(
    AccountChangeMode Mode,
    AccountChangeRemovalLevel RemovalLevel,
    TimeSpan MaximumAge,
    TimeSpan Cooldown,
    DateTimeOffset? SignalAfter,
    StrongAuthenticationMethods AllowedFactors
)
{
    internal bool FreshFactor => Mode == AccountChangeMode.FreshFactor;
}

// An authority that knows the request's account change rule source, so a
// service a host resolves from the container applies the rule as the
// routes' service does.
internal interface IAccountChangeAuthority
{
    AccountChangeSupport? AccountChanges { get; }
}

// The account change proof redeemed for this request, for its subject.
internal sealed record AccountChangeProof(
    AuthenticationSubject Subject,
    ChallengeStepUp Proof
);

// What the service reads to apply the account change rule; null without
// Tasselli identity, where every account change keeps the session rule.
internal sealed record AccountChangeSupport(
    AuthenticationPolicyEvaluator Policies
)
{
    internal ISecuritySignalWriter? Signals { get; init; }

    internal DeviceKeySignalState SignalState { get; init; } = new();

    internal static AccountChangeSupport? From(IServiceProvider services) =>
        services.GetService<AuthenticationPolicyEvaluator>() is { } policies
            ? new(policies)
            {
                Signals = services.GetService<ISecuritySignalWriter>(),
                SignalState = services.GetService<DeviceKeySignalState>()
                    ?? new(),
            }
            : null;

    // An account change attempted without any proof, the stolen session
    // pattern: once per subject and clock hour, only from SignalAfter on.
    // Best effort: a broken writer never changes the answer.
    internal void Refused(
        AuthenticationSubject subject,
        AccountChangeRule rule,
        DateTimeOffset now
    )
    {
        if (Signals is null || rule.SignalAfter is not { } after || now < after)
        {
            return;
        }
        string key = AuthenticationRules.SubjectKey(subject);
        if (!SignalState.TryClaim(key, SecurityRules.AccountChangeRefused, now))
        {
            return;
        }
        try
        {
            Signals.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    SecurityRules.AccountChangeRefused,
                    SecuritySeverity.Low,
                    now
                )
                {
                    SubjectKey = key,
                    Detail =
                        "An account change came without an account change proof.",
                }
            );
        }
#pragma warning disable CA1031 // A broken writer never changes the answer; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }
}

// The account change checks of FreshFactor mode on the Authentication meter.
// Tags are fixed names; never a subject or a factor id.
internal static class AccountChangeTelemetry
{
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Checks =
        Telemetry.CreateCounter<long>(
            "tasselli.account_change.checks",
            description: "Account change checks in FreshFactor mode by operation (password, enroll, remove, recovery_codes) and outcome: allowed, proof_required or cooldown."
        );

    internal static void Checked(string operation, string outcome) =>
        Checks.Add(
            1,
            new KeyValuePair<string, object?>("operation", operation),
            new KeyValuePair<string, object?>("outcome", outcome)
        );
}

// Every actor scope Tasselli registers carries the step-up limit and, with
// Tasselli identity, the account change rules. A host that registers its own
// scope afterwards drops them, and a service it resolves under its own
// authority then keeps the session rule: with FreshFactor in the host
// options, start fails instead.
internal static class AccountChangeRegistration
{
    internal const string StartMessage =
        "TasselliIdentityOptions.AccountChange.Mode is FreshFactor, but an AuthenticationActorScope registered after AddTasselliIdentity replaces the one that carries the account change rules, and the IStrongAuthenticationAuthority does not supply them. Register your scope before AddTasselliIdentity, or keep Tasselli's.";

    internal static AuthenticationActorScope Scope(IServiceProvider provider) =>
        new()
        {
            ChangeRules = new(() => AccountChangeSupport.From(provider)),
            StepUpLimit = new(() => StepUpLimit.From(provider)),
        };

    internal static bool Kept(
        TasselliIdentityOptions options,
        IServiceCollection services
    )
    {
        if (options.AccountChange.Mode != AccountChangeMode.FreshFactor)
        {
            return true;
        }
        ServiceDescriptor? scope = services.LastOrDefault(descriptor =>
            descriptor.ServiceType == typeof(AuthenticationActorScope)
            && !descriptor.IsKeyedService
        );
        ServiceDescriptor? authority = services.LastOrDefault(descriptor =>
            descriptor.ServiceType == typeof(IStrongAuthenticationAuthority)
            && !descriptor.IsKeyedService
        );
        return scope?.ImplementationFactory?.Method
                == (
                    (Func<IServiceProvider, AuthenticationActorScope>)Scope
                ).Method
            || (
                authority?.ImplementationType
                ?? authority?.ImplementationInstance?.GetType()
            )
                is { } type
                && typeof(IAccountChangeAuthority).IsAssignableFrom(type);
    }
}
