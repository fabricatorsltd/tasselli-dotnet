using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Primitives;

namespace Tasselli.Realtime.SignalR;

// A hub connection of a Tasselli session, with what its handshake request
// carried. The request is copied when the connection registers: a WebSocket
// handshake context is disposed when the socket ends, so the periodic check
// never reads it.
internal sealed class RealtimeConnection
{
    // The claims InteractiveSessionHandler writes; frozen, a test compares
    // them with InteractiveSessionDefaults.
    internal const string SessionScheme = "TasselliSession";
    internal const string SessionIdClaim = "tasselli:session_id";
    internal const string ActorKeyClaim = "tasselli:actor_key";

    // The request parts the session scheme reads.
    private static readonly string[] CapturedHeaders =
    [
        "Authorization",
        "Cookie",
        "Origin",
        "Sec-Fetch-Site",
        "X-Session-Binding",
    ];

    private readonly HubCallerContext _context;
    private readonly KeyValuePair<string, StringValues>[] _headers;
    private readonly string _scheme;
    private readonly HostString _host;
    private readonly PathString _pathBase;
    private readonly PathString _path;
    private readonly IPAddress? _remoteAddress;
    private readonly Endpoint? _endpoint;

    internal string ConnectionId => _context.ConnectionId;

    internal string SessionKey { get; }

    internal string SubjectKey { get; }

    // The staff account of an impersonation session: the store ends such a
    // session with every subject-wide end of its staff account.
    internal string? ActorKey { get; }

    internal string[] AccountKeys =>
        ActorKey is null ? [SubjectKey] : [SubjectKey, ActorKey];

    // Who opened it: the staff account in an impersonation.
    internal string PersonKey => ActorKey ?? SubjectKey;

    // The access ticket's expiry; the hub's expiry close ends it there. A
    // long polling handshake context carries no authenticate result, so the
    // first successful check fills it in.
    internal DateTimeOffset? ExpiresAt { get; set; }

    internal RealtimeConnection(
        HubCallerContext context,
        string sessionKey,
        string subjectKey,
        string? actorKey,
        HttpContext? request
    )
    {
        ActorKey = actorKey;
        _context = context;
        SessionKey = sessionKey;
        SubjectKey = subjectKey;
        _headers =
        [
            .. CapturedHeaders
                .Where(name =>
                    request?.Request.Headers.ContainsKey(name) == true
                )
                .Select(name =>
                    KeyValuePair.Create(name, request!.Request.Headers[name])
                ),
        ];
        _scheme = request?.Request.Scheme ?? "https";
        _host = request?.Request.Host ?? default;
        _pathBase = request?.Request.PathBase ?? default;
        _path = request?.Request.Path ?? default;
        _remoteAddress = request?.Connection.RemoteIpAddress;
        _endpoint = request?.GetEndpoint();
        ExpiresAt = request
            ?.Features.Get<IAuthenticateResultFeature>()
            ?.AuthenticateResult?.Properties?.ExpiresUtc;
    }

    // A connection of the Tasselli session scheme; any other carries neither
    // claim. That of an API key is a RealtimeCredentialConnection, and every
    // other one keeps the expiry bound only.
    internal static RealtimeConnection? From(HubCallerContext context)
    {
        ClaimsIdentity? identity = context.User?.Identities.FirstOrDefault(
            value =>
                value.IsAuthenticated
                && value.AuthenticationType == SessionScheme
        );
        string? session = identity?.FindFirst(SessionIdClaim)?.Value;
        string? subject = identity?.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        return session is null || subject is null
            ? null
            : new(
                context,
                session,
                subject,
                identity!.FindFirst(ActorKeyClaim)?.Value,
                context.GetHttpContext()
            );
    }

    internal void Abort() => _context.Abort();

    // A fresh request with the handshake's credentials, for a check that
    // must not touch the live connection's context.
    internal DefaultHttpContext Request(IServiceProvider services)
    {
        var http = new DefaultHttpContext { RequestServices = services };
        http.Request.Method = HttpMethods.Get;
        http.Request.Scheme = _scheme;
        http.Request.Host = _host;
        http.Request.PathBase = _pathBase;
        http.Request.Path = _path;
        http.Connection.RemoteIpAddress = _remoteAddress;
        foreach (KeyValuePair<string, StringValues> header in _headers)
        {
            http.Request.Headers[header.Key] = header.Value;
        }
        if (_endpoint is not null)
        {
            http.SetEndpoint(_endpoint);
        }
        return http;
    }

    internal bool Authenticates(ClaimsPrincipal? principal) =>
        principal?.FindFirst(SessionIdClaim)?.Value == SessionKey
        && principal.FindFirst(ClaimTypes.NameIdentifier)?.Value == SubjectKey;
}
