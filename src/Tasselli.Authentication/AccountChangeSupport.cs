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
}
