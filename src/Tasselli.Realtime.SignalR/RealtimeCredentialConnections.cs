using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Primitives;
using Tasselli.Kernel.Security;

namespace Tasselli.Realtime.SignalR;

// The hub connections of this process that opened with an API key. No service
// publishes the end of a key, so only the periodic check closes them.
internal sealed class RealtimeCredentialConnections
{
    private readonly ConcurrentDictionary<
        string,
        RealtimeCredentialConnection
    > _connections = new(StringComparer.Ordinal);

    internal void Add(RealtimeCredentialConnection connection) =>
        _connections[connection.ConnectionId] = connection;

    internal void Remove(string connectionId) =>
        _connections.TryRemove(connectionId, out _);

    internal bool Contains(RealtimeCredentialConnection connection) =>
        _connections.TryGetValue(
            connection.ConnectionId,
            out RealtimeCredentialConnection? current
        ) && ReferenceEquals(current, connection);

    internal RealtimeCredentialConnection[] Snapshot() =>
        [.. _connections.Values];
}

// What the handshake of such a connection carried. The whole request is
// copied, not only the header of the key: the admission check of a host can
// read any of it.
internal sealed class RealtimeCredentialConnection
{
    private readonly HubCallerContext _context;
    private readonly KeyValuePair<string, StringValues>[] _headers;
    private readonly KeyValuePair<Type, object>[] _features;
    private readonly string _scheme;
    private readonly HostString _host;
    private readonly PathString _pathBase;
    private readonly PathString _path;
    private readonly QueryString _query;
    private readonly IPAddress? _remoteAddress;
    private readonly Endpoint? _endpoint;

    internal string ConnectionId => _context.ConnectionId;

    // Every one must still be accepted: the hub's policy may have needed all.
    internal string[] Schemes { get; }

    internal DateTimeOffset? ExpiresAt { get; }

    private RealtimeCredentialConnection(
        HubCallerContext context,
        HttpContext http,
        RevocableCredential[] credentials
    )
    {
        _context = context;
        Schemes = [.. credentials.Select(value => value.Scheme)];
        _features = [.. credentials.SelectMany(value => value.Features)];
        _headers = [.. http.Request.Headers];
        _scheme = http.Request.Scheme;
        _host = http.Request.Host;
        _pathBase = http.Request.PathBase;
        _path = http.Request.Path;
        _query = http.Request.QueryString;
        _remoteAddress = http.Connection.RemoteIpAddress;
        _endpoint = http.GetEndpoint();
        ExpiresAt = credentials.Min(value => value.ExpiresAt);
    }

    // Null when no accepted key is among the identities of the connection.
    internal static RealtimeCredentialConnection? From(HubCallerContext context)
    {
        if (
            context.User is not { } user
            || context.GetHttpContext() is not { } http
        )
        {
            return null;
        }
        RevocableCredential[] credentials =
        [
            .. RevocableCredentials
                .Of(http.Items)
                .Where(value => IsOf(user, value)),
        ];
        return credentials.Length == 0 ? null : new(context, http, credentials);
    }

    internal void Abort() => _context.Abort();

    internal DefaultHttpContext Request(IServiceProvider services)
    {
        var http = new DefaultHttpContext { RequestServices = services };
        http.Request.Method = HttpMethods.Get;
        http.Request.Scheme = _scheme;
        http.Request.Host = _host;
        http.Request.PathBase = _pathBase;
        http.Request.Path = _path;
        http.Request.QueryString = _query;
        http.Connection.RemoteIpAddress = _remoteAddress;
        foreach (KeyValuePair<string, StringValues> header in _headers)
        {
            http.Request.Headers[header.Key] = header.Value;
        }
        foreach (KeyValuePair<Type, object> feature in _features)
        {
            http.Features[feature.Key] = feature.Value;
        }
        if (_endpoint is not null)
        {
            http.SetEndpoint(_endpoint);
        }
        return http;
    }

    private static bool IsOf(
        ClaimsPrincipal user,
        RevocableCredential credential
    ) =>
        user.Identities.Any(identity =>
            identity.AuthenticationType is { } type
            && credential.IdentityTypes.Contains(type, StringComparer.Ordinal)
        );
}
