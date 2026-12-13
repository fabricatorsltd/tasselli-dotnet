using System.Collections.Immutable;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Weaker: a longer step-up age inside a zone. Setting TasselliAccessOptions.ZoneStepUp turns it on; AcknowledgeWeakerStepUp must be true, and invalid values fail at start. The longer age replaces StepUpMaximumAge as the ceiling of an endpoint's age (never the age an endpoint declared itself) for the session's own authentication time and for the start of an elevation window, only when that moment and the request are inside the same listed zone.</summary>
public sealed class ZoneStepUpOptions
{
    internal static readonly TimeSpan Longest = TimeSpan.FromDays(1);

    /// <summary>Must be true: a step-up check then accepts an authentication older than StepUpMaximumAge, up to MaximumAge, inside the listed zones. Start fails when it is false.</summary>
    public bool AcknowledgeWeakerStepUp { get; set; }

    /// <summary>The ids of the host zones (HostZones, by bare id) where the longer age applies; at least one, and never a tenant zone. The authentication, or the elevation window, and the request that relies on it must be inside the same one of them.</summary>
    public ImmutableArray<string> Zones { get; set; } = [];

    /// <summary>The longest age a step-up check accepts inside a listed zone; more than TasselliIdentityOptions.StepUpMaximumAge and at most 1 day. It never lengthens an action's age, TicketLifetime, factor management, the regeneration of recovery codes or the start of an impersonation, and never applies to a session a remembered factor, a recovery code or an impersonation made.</summary>
    public TimeSpan MaximumAge { get; set; } = TimeSpan.FromHours(1);
}
