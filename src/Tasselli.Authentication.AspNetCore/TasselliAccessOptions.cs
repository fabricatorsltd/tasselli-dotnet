using System.Collections.Immutable;
using Microsoft.AspNetCore.Http;
using Tasselli.Application.Security.Passwords;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Where the access address of a request comes from. The host declares it; Undeclared fails at start.</summary>
public enum ClientAddressSource
{
    /// <summary>Not declared; AddTasselliAccess fails at start.</summary>
    Undeclared = 0,

    /// <summary>The socket peer, the connection's remote address as the gate sees it. The Network options must not enable BFF forwarding.</summary>
    SocketPeer = 1,

    /// <summary>The visitor address that a BFF authenticated with the shared secret, accepted only from a socket peer inside BffPeers.</summary>
    BffAuthenticated = 2,
}

/// <summary>The options of AddTasselliAccess (RFC 0002). Invalid values fail at start.</summary>
public sealed class TasselliAccessOptions
{
    /// <summary>Where the access address comes from; must be declared. A request with an original-for header, X-Original-For or the ForwardedHeadersOptions.OriginalForHeaderName set with services.Configure (the gate reads only that setting), has an untrusted peer and every point answers Unavailable; a BFF must strip a client X-Original-For.</summary>
    public ClientAddressSource AddressSource { get; set; }

    /// <summary>Networks of the host's own infrastructure; an address inside them is no address and never matches a zone.</summary>
    public ImmutableArray<string> InfrastructureNetworks { get; set; } = [];

    /// <summary>The BFF's socket peers; required with BffAuthenticated. A forwarded address is trusted only from a peer inside them.</summary>
    public ImmutableArray<string> BffPeers { get; set; } = [];

    /// <summary>The BFF forwarding options the gate installs under BffAuthenticated; null binds the Network section as UseBffClientIp(configuration) does.</summary>
    public BffClientIpOptions? BffClientIp { get; set; }

    /// <summary>Whether the caller administers the tenant (tenant admin routes); the routes need it and fail at mapping without it.</summary>
    public Func<
        HttpContext,
        string,
        CancellationToken,
        ValueTask<bool>
    >? AuthorizeTenantAdmin { get; set; }

    /// <summary>Whether the caller administers host data (host admin routes); the routes need it and fail at mapping without it.</summary>
    public Func<
        HttpContext,
        CancellationToken,
        ValueTask<bool>
    >? AuthorizeHostAdmin { get; set; }

    /// <summary>The limit of the zone test route per caller; 30 a minute by default.</summary>
    public AttemptLimit ZoneTestLimit { get; set; } =
        new(TimeSpan.FromMinutes(1), 30);

    /// <summary>Allows private, loopback, link-local, unique local, NAT64 and 6to4 networks in zones and blocks. Off by default.</summary>
    public bool AllowPrivateRanges { get; set; }

    /// <summary>Allows zones and blocks down to IPv4 /8 and IPv6 /32. Off by default.</summary>
    public bool AllowWideZones { get; set; }

    /// <summary>The host zones, referenced by their bare ids.</summary>
    public ImmutableArray<NetworkZone> HostZones { get; set; } = [];

    /// <summary>The host rules.</summary>
    public ImmutableArray<AccessRule> HostRules { get; set; } = [];

    /// <summary>Lets tenants keep zones, rules and deny zones; needs an IAccessTenantSnapshots (AddTasselliAccessStore registers one). Off by default.</summary>
    public bool AllowTenantZones { get; set; }

    /// <summary>Lets tenants opt in to the relaxations (a remembered factor and a longer step-up inside a listed zone) for their own sessions. Off by default: no tenant can opt in, and a session admitted by a relaxation counts as below MultiFactor in every tenant. Needs AllowTenantZones.</summary>
    public bool AllowTenantRelaxation { get; set; }

    /// <summary>Evaluates the access policy again at each refresh, the host's and the selected tenant's. On by default. Source blocks still refuse a refresh when it is off.</summary>
    public bool ReevaluateOnRefresh { get; set; } = true;

    /// <summary>Applies the blocks, the host countries and the host rules of the Refresh point to every request a Tasselli session authenticates, so a session used outside the zone is refused at once: 403 Authentication.AccessDenied, or 503 when the policy cannot be read, and nothing is revoked. Off by default: people who change network are refused until they return. Tenant rules and API credentials are not part of it.</summary>
    public bool EvaluateEveryRequest { get; set; }

    /// <summary>Skips the second factor on a remembered device inside the listed host zones, or on any network with AnyNetwork; null is off. Needs an IRememberedFactorStore (AddTasselliAccessStore registers one).</summary>
    public RememberedFactorOptions? RememberedFactor { get; set; }

    /// <summary>Lets a step-up check inside the listed host zones accept an older authentication than StepUpMaximumAge; null is off.</summary>
    public ZoneStepUpOptions? ZoneStepUp { get; set; }

    /// <summary>Blocks that change only by deploy, with no expiry and no count cap.</summary>
    public ImmutableArray<StandingBlock> StandingBlocks { get; set; } = [];

    /// <summary>The host country lists; null is off. A list needs an ICountryResolver.</summary>
    public CountryConditions? Countries { get; set; }

    /// <summary>True installs the address resolution and the gate before everything in Program.cs and after request correlation; false leaves UseTasselliAccessGate to the host.</summary>
    public bool AutoInstallGate { get; set; } = true;
}
