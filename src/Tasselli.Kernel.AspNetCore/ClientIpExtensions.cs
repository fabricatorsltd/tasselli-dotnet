using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Configuration;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>Single resolved client address for auditing and rate limiting; never reads forwarding headers.</summary>
public static class ClientIpExtensions
{
    /// <summary>Returns the resolved socket/BFF address, normalizing IPv4-mapped IPv6.</summary>
    public static string? GetClientIp(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        IPAddress? address = context.Connection.RemoteIpAddress;
        return (
            address?.IsIPv4MappedToIPv6 == true ? address.MapToIPv4() : address
        )?.ToString();
    }

    /// <summary>Partitions IPv4 by address and IPv6 by /64, preventing rotation within a subnet from evading limits.</summary>
    public static string GetClientIpPartition(this HttpContext context)
    {
        string? ip = context.GetClientIp();
        if (ip is null)
        {
            return "anonymous";
        }

        var address = IPAddress.Parse(ip);
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            byte[] bytes = address.GetAddressBytes();
            Array.Clear(bytes, 8, 8);
            return $"ip:{new IPAddress(bytes)}/64";
        }

        return $"ip:{ip}";
    }

    /// <summary>
    /// Creates proto/host forwarding options without X-Forwarded-For. Add actual trusted proxy addresses/networks
    /// and allowed hosts in configure; accepting every proxy is rejected. ASP.NET Core trusts a proxy on
    /// loopback from the start, so a proxy elsewhere that configure forgets is not reported here: its
    /// headers are ignored, and the request keeps the scheme and host of the last hop.
    /// </summary>
    public static ForwardedHeadersOptions CreateForwardedHeadersOptions(
        Action<ForwardedHeadersOptions>? configure = null
    )
    {
        var options = new ForwardedHeadersOptions
        {
            ForwardedHeaders =
                ForwardedHeaders.XForwardedProto
                | ForwardedHeaders.XForwardedHost,
        };
        configure?.Invoke(options);
        if (
            (options.ForwardedHeaders & ForwardedHeaders.XForwardedFor) != 0
            || options.KnownProxies.Count == 0
                && options.KnownIPNetworks.Count == 0
        )
        {
            throw new InvalidOperationException(
                "Forwarded headers must exclude X-Forwarded-For and require trusted proxies."
            );
        }

        return options;
    }

    /// <summary>Rejects the host switch that would trust X-Forwarded-For ahead of this pipeline.</summary>
    public static void EnsureHostForwardedHeadersOff(
        IConfiguration configuration
    )
    {
        ArgumentNullException.ThrowIfNull(configuration);
        if (
            configuration.GetValue<bool>("FORWARDEDHEADERS_ENABLED")
            || configuration.GetValue<bool>(
                "ASPNETCORE_FORWARDEDHEADERS_ENABLED"
            )
            || string.Equals(
                Environment.GetEnvironmentVariable(
                    "ASPNETCORE_FORWARDEDHEADERS_ENABLED"
                ),
                "true",
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            throw new InvalidOperationException(
                "Automatic host forwarded headers must be disabled; X-Forwarded-For is not trusted."
            );
        }
    }
}
