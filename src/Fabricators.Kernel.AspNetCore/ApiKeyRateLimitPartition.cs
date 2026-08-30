using System.Net;
using Fabricators.Kernel.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace Fabricators.Kernel.AspNetCore;

public static class ApiKeyRateLimitPartition
{
    /// <summary>
    /// Resolves a stable rate-limit partition. Authenticated machine consumers
    /// partition by consumer id. Unauthenticated requests partition by the
    /// remote address; Cloudflare's header is trusted only behind the explicit
    /// deployment gate.
    /// </summary>
    public static string ResolveClientKey(HttpContext context, bool behindCloudflare)
    {
        ArgumentNullException.ThrowIfNull(context);

        string? consumerId = context.User.FindFirst(FabricatorsClaimTypes.ConsumerId)?.Value;
        if (!string.IsNullOrWhiteSpace(consumerId))
        {
            return $"consumer:{consumerId}";
        }

        string? address = null;
        if (behindCloudflare
            && context.Request.Headers.TryGetValue("CF-Connecting-IP", out StringValues forwarded)
            && forwarded.Count == 1
            && IPAddress.TryParse(forwarded[0], out IPAddress? cloudflareAddress))
        {
            address = cloudflareAddress.ToString();
        }

        address ??= context.Connection.RemoteIpAddress?.ToString();
        return string.IsNullOrWhiteSpace(address) ? "anonymous" : $"ip:{address}";
    }
}
