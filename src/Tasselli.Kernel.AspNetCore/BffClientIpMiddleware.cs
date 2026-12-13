using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>Set only by the authenticated forwarding middleware, never by a request header.</summary>
public sealed record BffClientIpFeature(bool ForwardingEnabled, IPAddress? AuthenticatedAddress)
{
    /// <summary>The socket peer the request arrived from, recorded before the middleware replaced the connection's remote address; null when none was known.</summary>
    public IPAddress? Peer { get; init; }
}

/// <summary>Resolves the visitor IP once, accepting only a single IP authenticated by the BFF.</summary>
public sealed class BffClientIpMiddleware
{
    private readonly RequestDelegate _next;
    private readonly bool _enabled;
    private readonly byte[] _secretHash;
    private readonly string _ipHeader;
    private readonly string _secretHeader;

    /// <summary>Validates the trust contract at pipeline construction.</summary>
    public BffClientIpMiddleware(RequestDelegate next, BffClientIpOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.ClientIpHeaderName);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.SecretHeaderName);
        if (!IsHeaderName(options.ClientIpHeaderName) || !IsHeaderName(options.SecretHeaderName)
            || string.Equals(options.ClientIpHeaderName, options.SecretHeaderName, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("BFF IP and secret header names must be distinct HTTP tokens.", nameof(options));
        }

        if (options.TrustBffClientIpHeader && (string.IsNullOrWhiteSpace(options.BffClientIpSecret)
            || options.BffClientIpSecret.Length is < 32 or > 4096))
        {
            throw new InvalidOperationException("BFF IP forwarding requires a runtime secret between 32 and 4096 characters.");
        }

        _next = next;
        _enabled = options.TrustBffClientIpHeader;
        _secretHash = SHA256.HashData(Encoding.UTF8.GetBytes(options.BffClientIpSecret ?? string.Empty));
        _ipHeader = options.ClientIpHeaderName;
        _secretHeader = options.SecretHeaderName;
    }

    /// <summary>Removes the secret header and replaces the socket peer only for authenticated valid forwarding.</summary>
    public Task InvokeAsync(HttpContext context)
    {
        StringValues proof = context.Request.Headers[_secretHeader];
        context.Request.Headers.Remove(_secretHeader);
        // Registered twice, the later run would find the proof already removed
        // and record no authenticated address: the first run's result stands.
        // The secret never stays on the request, even under a feature set by
        // host code before this middleware.
        if (context.Features.Get<BffClientIpFeature>() is not null)
        {
            return _next(context);
        }

        IPAddress? peer = context.Connection.RemoteIpAddress;
        IPAddress? authenticated = null;
        if (_enabled && proof.Count == 1 && proof[0] is { Length: <= 4096 } presented
            && CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(presented)), _secretHash)
            && Parse(context.Request.Headers[_ipHeader]) is { } address)
        {
            context.Connection.RemoteIpAddress = address;
            authenticated = address;
        }

        context.Features.Set(new BffClientIpFeature(_enabled, authenticated) { Peer = peer });

        return _next(context);
    }

    private static IPAddress? Parse(StringValues values)
    {
        if (values.Count != 1 || values[0] is not { Length: > 0 and <= 45 } value
            || value.Contains('%') || value.Contains(',')
            || !IPAddress.TryParse(value.Trim(), out IPAddress? address)
            || address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
        {
            return null;
        }

        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    private static bool IsHeaderName(string name) => name.All(static c =>
        char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c, StringComparison.Ordinal));
}

/// <summary>Pipeline registration for authenticated BFF IP forwarding.</summary>
public static class BffClientIpMiddlewareExtensions
{
    /// <summary>
    /// Binds the Network section and rejects host-level X-Forwarded-For processing.
    /// Run before logging, rate limiting, authentication and any IP consumer.
    /// </summary>
    public static IApplicationBuilder UseBffClientIp(this IApplicationBuilder app, IConfiguration configuration)
    {
        ClientIpExtensions.EnsureHostForwardedHeadersOff(configuration);
        var options = new BffClientIpOptions();
        configuration.GetSection("Network").Bind(options);
        return app.UseBffClientIp(options);
    }

    /// <summary>Registers forwarding with explicit options; also rejects host-level automatic forwarded headers.</summary>
    public static IApplicationBuilder UseBffClientIp(this IApplicationBuilder app, BffClientIpOptions options)
    {
        IConfiguration configuration = app.ApplicationServices.GetRequiredService<IConfiguration>();
        ClientIpExtensions.EnsureHostForwardedHeadersOff(configuration);
        // Construct now so invalid trust settings fail at registration, before accepting requests.
        _ = new BffClientIpMiddleware(static _ => Task.CompletedTask, options);
        return app.Use(next => new BffClientIpMiddleware(next, options).InvokeAsync);
    }
}
