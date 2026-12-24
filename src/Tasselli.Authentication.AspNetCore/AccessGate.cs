using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// What the access gate resolved for one request: the access address and the
/// decision of the routes that have no session. The gate refuses nothing
/// itself; each route consults this feature before it reads its body, an
/// account or an attempt window, and answers with the shape of its own
/// refusal. Read it with HttpContext.LookupAccessGate or RequireAccessGate.
/// </summary>
public sealed class AccessGateFeature
{
    private readonly HttpContext _http;
    private readonly AccessGateState _state;
    private readonly AccessGateFault _fault;
    private readonly IPAddress? _address;
    private readonly Dictionary<
        AccessPoint,
        Lazy<Task<PreSessionResult>>
    > _points = [];
    private readonly Lazy<PreSessionResult> _blocks;
    private volatile bool _requestRefused;

    /// <summary>The access address, or null: no address, an address inside InfrastructureNetworks, one with a scope id, or one that cannot be trusted. Null is outside every zone.</summary>
    public IPAddress? Address
    {
        get
        {
            if (
                _state.Source == ClientAddressSource.SocketPeer
                && _http.Features.Get<BffClientIpFeature>()
                    is { ForwardingEnabled: true }
            )
            {
                // A BFF middleware that runs after the gate rewrote the
                // connection address, so the address cannot be told from a
                // forwarded one: the gate treats it as no address.
                _state.ReportLateForwarding(_http);
                return null;
            }
            return _fault == AccessGateFault.None ? _address : null;
        }
    }

    /// <summary>The block lookup only, for /refresh: no country resolution and no rule. Allow when no block matches, Deny when one does, Unavailable when the runtime block snapshot is older than five minutes or the gate cannot be trusted for this request. A null Address still matches the blocks against the socket peer when it is known and not a BFF peer. It is an in-memory lookup, counted as a decision of the Refresh point when it is not Allow.</summary>
    public PreSessionResult Blocks => _blocks.Value;

    // True when the socket peer that presented the BFF proof is in BffPeers;
    // always false under SocketPeer, which has no BFF peer.
    internal bool PeerIsBff { get; }

    // False when the placement or the peer cannot be trusted; every point
    // then answers Unavailable.
    internal bool Faulted => _fault != AccessGateFault.None;

    internal bool HasAddress => _address is not null;

    // The normalized socket peer that blocks also match when the access
    // address is null; null when the peer is a BFF peer or unknown.
    internal IPAddress? BlockPeer { get; }

    internal AccessGateFeature(
        HttpContext http,
        AccessGateState state,
        AccessGateFault fault
    )
    {
        _http = http;
        _state = state;
        (_address, BlockPeer, bool bffPeer, AccessGateFault found) =
            state.Resolve(http);
        _fault = fault != AccessGateFault.None ? fault : found;
        PeerIsBff = bffPeer;
        _blocks = new Lazy<PreSessionResult>(LookUpBlocks);
    }

    /// <summary>Folds the blocks, the host country conditions and the host rules that name the point and have no SubjectRoles; the result is memoized per point for the request. It calls ICountryResolver only when a host country list exists and a route asks, so a product request resolves none unless EvaluateEveryRequest is on. Deny is a refusal and Unavailable is 503 Authentication.AccessPolicyUnavailable; both leave the route to answer in its own shape. A null Address still matches the blocks against the socket peer when it is known and not a BFF peer; rules and countries see the null address. Any outcome other than Allow or Deny is Unavailable, so the answer never asks for a factor. The point is one of the AccessPoint members, not a combination.</summary>
    public ValueTask<PreSessionResult> PreSessionAsync(
        AccessPoint point,
        CancellationToken cancellationToken
    )
    {
        if (point == AccessPoint.None || (point & (point - 1)) != 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(point),
                "Name one access point."
            );
        }
        if (_fault != AccessGateFault.None)
        {
            return ValueTask.FromResult(
                new PreSessionResult(PreSessionStatus.Unavailable, null)
            );
        }
        Lazy<Task<PreSessionResult>>? memo;
        lock (_points)
        {
            if (!_points.TryGetValue(point, out memo))
            {
                // The first caller's token runs the evaluation; a later
                // caller of the same point awaits that one.
                memo = new Lazy<Task<PreSessionResult>>(
                    () => EvaluateAsync(point, cancellationToken),
                    LazyThreadSafetyMode.ExecutionAndPublication
                );
                _points[point] = memo;
            }
        }
        return new ValueTask<PreSessionResult>(memo.Value);
    }

    internal PreSessionResult MatchBlocks(IPAddress? address)
    {
        AccessBlockMatch match = _state.Snapshot.Blocks.Match(
            address,
            _state.Time.GetUtcNow()
        );
        return match.Status switch
        {
            AccessBlockStatus.Blocked => new PreSessionResult(
                PreSessionStatus.Deny,
                new AccessDecision(
                    AccessOutcome.Deny,
                    null,
                    AccessZoneReferences.Block(match.BlockId!),
                    AccessReason.Block,
                    null
                )
            ),
            AccessBlockStatus.Unavailable => new PreSessionResult(
                PreSessionStatus.Unavailable,
                UnavailableDecision(AccessReason.Block)
            ),
            _ => new PreSessionResult(PreSessionStatus.Allow, null),
        };
    }

    // A refusal of the check of each request counts for the whole request: a
    // route that asks a point after it, such as /refresh, adds nothing.
    internal void RefuseRequest(AccessDecision decision)
    {
        Refuse(decision);
        _requestRefused |=
            decision is { Outcome: AccessOutcome.Deny, Unavailable: false };
    }

    // A refusal without a subject, or one of the check of each request, which
    // writes no row of its own: counted for the hourly audit row of its block
    // or country and signalled once per hour. Nothing else is kept, and a
    // failing counter never changes the answer.
    internal void Refuse(AccessDecision decision)
    {
        if (
            decision.Outcome != AccessOutcome.Deny
            || decision.Unavailable
            || _requestRefused
        )
        {
            return;
        }
        try
        {
            // The partition is read only when the counts keep it.
            if (
                _http.RequestServices.GetService<AccessRefusals>() is
                { } refusals
            )
            {
                refusals.Refuse(
                    decision,
                    refusals.CaptureSources
                        ? _http.GetClientIpPartition()
                        : null
                );
            }
        }
#pragma warning disable CA1031 // Detection never changes the answer of the gate.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }

    private PreSessionResult LookUpBlocks()
    {
        PreSessionResult result;
        try
        {
            result =
                _fault != AccessGateFault.None
                    ? new PreSessionResult(
                        PreSessionStatus.Unavailable,
                        UnavailableDecision(AccessReason.None)
                    )
                    : MatchBlocks(Address ?? BlockPeer);
        }
#pragma warning disable CA1031 // A lookup that fails refuses the request; it never lets it through.
        catch (Exception)
#pragma warning restore CA1031
        {
            result = new PreSessionResult(
                PreSessionStatus.Unavailable,
                UnavailableDecision(AccessReason.Block)
            );
        }
        if (
            result is
            { Status: not PreSessionStatus.Allow, Decision: { } decision }
        )
        {
            AccessTelemetry.Decision(AccessPoint.Refresh, decision);
            Refuse(decision);
        }
        return result;
    }

    private static AccessDecision UnavailableDecision(AccessReason reason) =>
        new(AccessOutcome.Deny, null, null, reason, null)
        {
            Unavailable = true,
        };

    private async Task<PreSessionResult> EvaluateAsync(
        AccessPoint point,
        CancellationToken cancellationToken
    )
    {
        try
        {
            IPAddress? address = Address;
            // A block matched by the socket peer wins the fold whatever
            // else would match, so the evaluator is not asked.
            if (
                address is null
                && BlockPeer is not null
                && MatchBlocks(BlockPeer)
                    is { Status: PreSessionStatus.Deny } blocked
            )
            {
                AccessTelemetry.Decision(point, blocked.Decision!);
                Refuse(blocked.Decision!);
                return blocked;
            }
            IAccessPolicyEvaluator evaluator =
                _http.RequestServices.GetRequiredService<IAccessPolicyEvaluator>();
            AccessDecision decision = await evaluator.EvaluateAsync(
                new AccessRequest(point, null, address, LoginMethods.None, []),
                cancellationToken
            );
            AccessTelemetry.Decision(point, decision);
            Refuse(decision);
            // Only Allow and Deny exist before a session: an outcome that
            // asks for a factor cannot be met here, so it is Unavailable.
            return new PreSessionResult(
                decision.Unavailable ? PreSessionStatus.Unavailable
                    : decision.Outcome == AccessOutcome.Deny
                        ? PreSessionStatus.Deny
                    : decision.Outcome == AccessOutcome.Allow
                        ? PreSessionStatus.Allow
                    : PreSessionStatus.Unavailable,
                decision
            );
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            lock (_points)
            {
                _points.Remove(point);
            }
            throw;
        }
#pragma warning disable CA1031 // A policy that cannot be read refuses the request; it never lets it through.
        catch (Exception)
#pragma warning restore CA1031
        {
            AccessDecision unavailable = UnavailableDecision(AccessReason.None);
            AccessTelemetry.Decision(point, unavailable);
            return new PreSessionResult(
                PreSessionStatus.Unavailable,
                unavailable
            );
        }
    }
}

/// <summary>The access facts of the request for the login flow and the password service, filled by the transport once per request. AddTasselliAccess registers it scoped; the gate binds it with the Anonymous point and a route that is another point calls UsePoint.</summary>
public sealed class AccessRequestContext : IAccessRequestContext
{
    private AccessGateFeature? _gate;

    /// <inheritdoc />
    public bool IsAvailable => _gate is { Faulted: false };

    /// <inheritdoc />
    public IPAddress? Address => IsAvailable ? _gate!.Address : null;

    /// <inheritdoc />
    public AccessPoint Point { get; private set; } = AccessPoint.Anonymous;

    /// <summary>Binds the context to the gate of the request. The gate calls it; a route never does.</summary>
    public void Bind(AccessGateFeature gate, AccessPoint point)
    {
        ArgumentNullException.ThrowIfNull(gate);
        _gate = gate;
        UsePoint(point);
    }

    /// <summary>Names the point of the route, one AccessPoint member; PreSessionAsync evaluates it.</summary>
    public void UsePoint(AccessPoint point)
    {
        if (point == AccessPoint.None || (point & (point - 1)) != 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(point),
                "Name one access point."
            );
        }
        Point = point;
    }

    /// <inheritdoc />
    public ValueTask<PreSessionResult> PreSessionAsync(
        CancellationToken cancellationToken
    ) =>
        _gate is null
            ? ValueTask.FromResult(
                new PreSessionResult(PreSessionStatus.Unavailable, null)
            )
            : _gate.PreSessionAsync(Point, cancellationToken);
}

/// <summary>Whether a request has an access gate.</summary>
public enum AccessGateStatus
{
    /// <summary>AddTasselliAccess is not registered: nothing changes for the route.</summary>
    NotRegistered = 0,

    /// <summary>The gate ran and its feature is on the request.</summary>
    Present = 1,

    /// <summary>Access is registered but the gate did not run: the route answers 503 Authentication.AccessPolicyUnavailable.</summary>
    Missing = 2,
}

/// <summary>The answer of HttpContext.LookupAccessGate: Gate is set only when Status is Present.</summary>
public readonly record struct AccessGateLookup(
    AccessGateStatus Status,
    AccessGateFeature? Gate
);

/// <summary>How an evaluation point reaches the access gate of its request.</summary>
public static class AccessGateExtensions
{
    /// <summary>The feature the gate left on the request, or null when the gate did not run. It does not report a missing gate; evaluation points use LookupAccessGate or RequireAccessGate.</summary>
    public static AccessGateFeature? GetAccessGate(this HttpContext http)
    {
        ArgumentNullException.ThrowIfNull(http);
        return http.Features.Get<AccessGateFeature>();
    }

    /// <summary>Finds the gate for an evaluation point. Missing means access is registered and the gate did not run: the first such request in the process logs an error and writes the tasselli.access.gate.missing signal, and the caller must answer 503 Authentication.AccessPolicyUnavailable and proceed no further. NotRegistered means the host does not use access.</summary>
    public static AccessGateLookup LookupAccessGate(this HttpContext http)
    {
        ArgumentNullException.ThrowIfNull(http);
        if (http.RequestServices.GetService<AccessGateState>() is not { } state)
        {
            return new AccessGateLookup(AccessGateStatus.NotRegistered, null);
        }
        if (http.Features.Get<AccessGateFeature>() is not { } gate)
        {
            state.ReportMissing(http);
            return new AccessGateLookup(AccessGateStatus.Missing, null);
        }
        return new AccessGateLookup(AccessGateStatus.Present, gate);
    }

    /// <summary>The gate of the request, or null when access is not registered. Throws a StrongAuthenticationException with Authentication.AccessPolicyUnavailable (503 through every Tasselli writer) when access is registered and the gate did not run, so a route that catches StrongAuthenticationException never proceeds unchecked.</summary>
    public static AccessGateFeature? RequireAccessGate(this HttpContext http)
    {
        AccessGateLookup lookup = http.LookupAccessGate();
        return lookup.Status == AccessGateStatus.Missing
            ? throw Unavailable()
            : lookup.Gate;
    }

    /// <summary>The refusal of a pre-session result: null for Allow, Authentication.AccessDenied (403) for Deny and Authentication.AccessPolicyUnavailable (503) for Unavailable. A route that must answer its own wrong-credential shape for a Deny reads the status instead.</summary>
    public static StrongAuthenticationException? AsRefusal(
        this PreSessionResult result
    )
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.Status switch
        {
            PreSessionStatus.Allow => null,
            PreSessionStatus.Deny => AuthenticationPolicyEvaluator.Denied(),
            _ => Unavailable(),
        };
    }

    internal static StrongAuthenticationException Unavailable() =>
        new(AccessPolicyUnavailableError.DefaultCode);
}

// Why a gate result cannot be trusted for the request.
internal enum AccessGateFault
{
    None = 0,

    // The gate ran after routing, authentication or a started response.
    Late = 1,

    // A forwarded-headers middleware rewrote the socket peer before the gate
    // or the BFF middleware read it, so the peer is not the socket peer.
    ForwardedPeer = 2,
}

// Per-host state of the gate: the options as the gate reads them, the shared
// snapshot, and the once-per-process flags of the late and missing reports,
// kept here and not in statics so two hosts in one process never swallow each
// other's first report. Its presence in the container is the registration
// marker of AddTasselliAccess.
internal sealed class AccessGateState
{
    private int _late;
    private int _missing;
    private int _forwardedPeer;
    private int _lateForwarding;

    internal ClientAddressSource Source { get; }

    internal AccessPolicySnapshot Snapshot { get; }

    // EvaluateEveryRequest.
    internal bool EveryRequest { get; }

    // Null without an IRequestRefusalObserver or without EveryRequest.
    internal RequestRefusalReporter? Refusals { get; init; }

    internal TimeProvider Time { get; }

    internal AccessNetworkSet Infrastructure { get; }

    internal AccessNetworkSet Peers { get; }

    // The request headers a forwarded-headers middleware writes with the
    // address it replaced.
    internal string[] OriginalForHeaders { get; }

    internal AccessGateState(
        TasselliAccessOptions options,
        AccessPolicySnapshot snapshot,
        TimeProvider time,
        string[] originalForHeaders
    )
    {
        Source = options.AddressSource;
        Snapshot = snapshot;
        EveryRequest = options.EvaluateEveryRequest;
        Time = time;
        OriginalForHeaders = originalForHeaders;
        Infrastructure = AccessNetworkSet.Create(
            options.InfrastructureNetworks.IsDefault
                ? []
                : options.InfrastructureNetworks
        );
        Peers = AccessNetworkSet.Create(
            options.BffPeers.IsDefault ? [] : options.BffPeers
        );
    }

    // The access address of the request as the gate sees it, the socket peer
    // that blocks also match when that address is null, whether the socket
    // peer that presented the BFF proof is a BFF peer, and why the result
    // cannot be trusted.
    internal (
        IPAddress? Address,
        IPAddress? BlockPeer,
        bool BffPeer,
        AccessGateFault Fault
    ) Resolve(HttpContext http)
    {
        // A forwarded-headers middleware that ran before the gate replaced
        // the connection address with a header value, and it leaves the
        // address it replaced in a header: the socket peer, or the peer the
        // BFF middleware recorded, is then client controlled.
        bool forwarded = OriginalForHeaders.Any(
            http.Request.Headers.ContainsKey
        );
        if (Source == ClientAddressSource.SocketPeer)
        {
            if (forwarded)
            {
                return (null, null, false, AccessGateFault.ForwardedPeer);
            }
            IPAddress? peer = Normalize(http.Connection.RemoteIpAddress);
            return (peer, peer, false, AccessGateFault.None);
        }
        // BffAuthenticated: the authenticated visitor address, never the
        // peer, and only from a socket peer inside BffPeers.
        BffClientIpFeature? feature = http.Features.Get<BffClientIpFeature>();
        if (
            feature is not { ForwardingEnabled: true, Peer: { } recorded }
            || !Peers.Contains(recorded)
        )
        {
            if (forwarded)
            {
                return (null, null, false, AccessGateFault.ForwardedPeer);
            }
            IPAddress? peer = Normalize(
                feature is null ? http.Connection.RemoteIpAddress : feature.Peer
            );
            return (
                null,
                peer is not null && !Peers.Contains(peer) ? peer : null,
                false,
                AccessGateFault.None
            );
        }
        if (forwarded)
        {
            return (null, null, true, AccessGateFault.ForwardedPeer);
        }
        return (
            Normalize(feature.AuthenticatedAddress),
            null,
            true,
            AccessGateFault.None
        );
    }

    internal void ReportLate(HttpContext http)
    {
        if (Interlocked.Exchange(ref _late, 1) == 0)
        {
            AccessGateLog.Late(Logger(http));
            Signal(http, SecurityRules.AccessGateLate);
        }
        if (
            http.RequestServices.GetService<IHostEnvironment>()
                is { } environment
            && environment.IsDevelopment()
        )
        {
            throw new InvalidOperationException(
                "The access gate ran after routing, authentication or a started response. Install it first: let AutoInstallGate place it, or call UseTasselliAccessGate before UseRouting and UseAuthentication."
            );
        }
    }

    internal void ReportForwardedPeer(HttpContext http)
    {
        if (Interlocked.Exchange(ref _forwardedPeer, 1) == 0)
        {
            AccessGateLog.ForwardedPeer(Logger(http));
            Signal(http, SecurityRules.AccessGateLate);
        }
    }

    internal void ReportLateForwarding(HttpContext http)
    {
        if (Interlocked.Exchange(ref _lateForwarding, 1) == 0)
        {
            AccessGateLog.LateForwarding(Logger(http));
            Signal(http, SecurityRules.AccessGateLate);
        }
    }

    internal void ReportMissing(HttpContext http)
    {
        if (Interlocked.Exchange(ref _missing, 1) == 0)
        {
            AccessGateLog.Missing(Logger(http));
            Signal(http, SecurityRules.AccessGateMissing);
        }
    }

    // IPv4-mapped IPv6 as IPv4; no address for a scope id or the host's own
    // infrastructure.
    private IPAddress? Normalize(IPAddress? address)
    {
        if (address is null)
        {
            return null;
        }
        if (
            address.AddressFamily == AddressFamily.InterNetworkV6
            && address.ScopeId != 0
        )
        {
            return null;
        }
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        return Infrastructure.Contains(address) ? null : address;
    }

    private static ILogger Logger(HttpContext http) =>
        http
            .RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger("Tasselli.Authentication.Access");

    private void Signal(HttpContext http, string rule)
    {
        if (
            http.RequestServices.GetService<ISecuritySignalWriter>()
            is not { } writer
        )
        {
            return;
        }
        try
        {
            writer.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    rule,
                    rule == SecurityRules.AccessGateMissing
                        ? SecuritySeverity.High
                        : SecuritySeverity.Medium,
                    Time.GetUtcNow()
                )
            );
        }
#pragma warning disable CA1031 // A broken writer never changes the answer; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }
}

internal static partial class AccessGateLog
{
    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The access gate ran after routing, authentication or a started response; requests are refused with 503. Install it first: let AutoInstallGate place it, or call UseTasselliAccessGate before UseRouting."
    )]
    internal static partial void Late(ILogger logger);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "A request reached the access gate with an original-for header, the mark a forwarded-headers middleware leaves when it replaces the socket peer, so the peer cannot be trusted; such requests are refused with 503. Remove X-Forwarded-For processing or place the access gate before it, and have the BFF strip a client X-Original-For."
    )]
    internal static partial void ForwardedPeer(ILogger logger);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "BFF address forwarding is enabled after the access gate under SocketPeer; the access address is treated as unknown. Declare BffAuthenticated, or turn forwarding off."
    )]
    internal static partial void LateForwarding(ILogger logger);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "An access evaluation point ran without the access gate; the request is refused with 503. Call UseTasselliAccessGate before UseRouting, or leave AutoInstallGate on."
    )]
    internal static partial void Missing(ILogger logger);
}
