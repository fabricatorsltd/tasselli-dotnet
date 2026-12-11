using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

/// <summary>Folds assurance requirements the way the assurance wrapper and the action confirmation filter both read them.</summary>
internal static class AssuranceFold
{
    private static readonly TimeSpan MinimumAge = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan MaximumAge = TimeSpan.FromDays(1);

    // The strictest level, the shortest age, and elevation only when every
    // entry that sets a requirement allows it. Entries without a requirement
    // (an accept-only step-up) neither tighten nor veto.
    internal static (
        AssuranceRequirement? Requirement,
        bool AllowElevation
    ) Fold(
        IEnumerable<(
            AssuranceRequirement? Requirement,
            bool AllowElevation
        )> entries
    )
    {
        (AssuranceRequirement Requirement, bool AllowElevation)[] required =
        [
            .. entries
                .Where(item => item.Requirement is not null)
                .Select(item => (item.Requirement!, item.AllowElevation)),
        ];
        if (required.Length == 0)
        {
            return (null, false);
        }
        return (
            new(
                required.Select(item => item.Requirement.Level).MaxBy(Rank),
                required.Min(item => item.Requirement.MaximumAge)
            ),
            required.All(item => item.AllowElevation)
        );
    }

    // The requirement a request must meet to pass the declared entries and the
    // host step-up policy, as RequireCurrentAssuranceAsync holds a request to
    // both. Without a declared requirement it is null, so an endpoint that asks
    // for no fresh authentication stays without one.
    internal static (
        AssuranceRequirement? Requirement,
        bool AllowElevation
    ) Effective(
        IEnumerable<(
            AssuranceRequirement? Requirement,
            bool AllowElevation
        )> declared,
        AuthenticationPolicy host
    )
    {
        ArgumentNullException.ThrowIfNull(declared);
        ArgumentNullException.ThrowIfNull(host);
        (AssuranceRequirement? Requirement, bool AllowElevation)[] entries =
        [
            .. declared,
        ];
        if (entries.All(item => item.Requirement is null))
        {
            return (null, false);
        }
        // The host policy has no elevation flag of its own, so it never vetoes.
        return Fold([.. entries, (Host(host), true)]);
    }

    // AssuranceRequirement admits only Primary, MultiFactor and
    // PhishingResistant. A host Recovery level is met by those two stronger
    // levels only, so MultiFactor is the nearest requirement that implies it;
    // None asks for nothing.
    internal static AssuranceRequirement? Host(AuthenticationPolicy host)
    {
        AuthenticationAssurance? level = host.RequiredAssurance switch
        {
            AuthenticationAssurance.Primary => AuthenticationAssurance.Primary,
            AuthenticationAssurance.Recovery
            or AuthenticationAssurance.MultiFactor =>
                AuthenticationAssurance.MultiFactor,
            AuthenticationAssurance.PhishingResistant =>
                AuthenticationAssurance.PhishingResistant,
            _ => null,
        };
        TimeSpan age = host.MaximumAuthenticationAge;
        return level is { } known
            ? new AssuranceRequirement(
                known,
                age < MinimumAge ? MinimumAge
                    : age > MaximumAge ? MaximumAge
                    : age
            )
            : null;
    }

    // AssuranceRequirement admits only these three, which Meets orders.
    private static int Rank(AuthenticationAssurance level) =>
        level switch
        {
            AuthenticationAssurance.Primary => 1,
            AuthenticationAssurance.MultiFactor => 2,
            _ => 3,
        };
}
