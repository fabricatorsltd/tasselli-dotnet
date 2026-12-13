using System.Collections.Immutable;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Weaker: skip the second factor on a remembered device inside a zone. Setting TasselliAccessOptions.RememberedFactor turns it on; AcknowledgeWeakerLogin must be true, and invalid values fail at start.</summary>
public sealed class RememberedFactorOptions
{
    internal const int MaximumPerSubjectLimit = 20;

    internal static readonly TimeSpan MinimumLifetime = TimeSpan.FromHours(1);

    internal static readonly TimeSpan MaximumLifetime = TimeSpan.FromDays(30);

    /// <summary>Must be true: a remembered device then logs in with the password alone, with no second factor, inside the listed zones (and anywhere with AnyNetwork). Start fails when it is false.</summary>
    public bool AcknowledgeWeakerLogin { get; set; }

    /// <summary>Since 0.34.0: also remember a device outside every listed zone ("trust this browser"). A login inside a listed zone still gets a zone-bound grant; any other login, when this is on, gets a grant that is honored on any address. Off by default. Needs AcknowledgeAnyNetworkLogin; Zones may then be empty.</summary>
    public bool AnyNetwork { get; set; }

    /// <summary>Must be true with AnyNetwork: a stolen device secret then logs in from anywhere until it expires or is revoked. Start fails when it is false.</summary>
    public bool AcknowledgeAnyNetworkLogin { get; set; }

    /// <summary>The ids of the host zones (HostZones, by bare id) a factor is remembered in and is honored in; at least one unless AnyNetwork is on, and never a tenant zone.</summary>
    public ImmutableArray<string> Zones { get; set; } = [];

    /// <summary>How long a remembered factor counts from the moment its factor was verified, 1 hour to 30 days; it does not slide. At most TasselliIdentityOptions.SessionMaximumAuthenticationAge. 7 days by default.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>Subject roles that are never remembered: no grant is issued to them, and a grant they hold is refused. At most 50.</summary>
    public ImmutableArray<string> ExcludedRoles { get; set; } = [];

    /// <summary>The most remembered devices of one subject, 1 to 20; issuing one more evicts the oldest. 10 by default.</summary>
    public int MaximumPerSubject { get; set; } = 10;
}
