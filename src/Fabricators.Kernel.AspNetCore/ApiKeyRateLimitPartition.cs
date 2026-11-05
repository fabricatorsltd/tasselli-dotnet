using Fabricators.Kernel.Security;
using Microsoft.AspNetCore.Http;

namespace Fabricators.Kernel.AspNetCore;

public static class ApiKeyRateLimitPartition
{
    /// <summary>
    /// Resolves a stable rate-limit partition. Authenticated machine consumers
    /// partition by consumer id. Unauthenticated requests partition by the
    /// resolved client address (IPv6 grouped by /64). Raw forwarding headers are never trusted.
    /// </summary>
    public static string ResolveClientKey(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        string? consumerId = context.User.FindFirst(FabricatorsClaimTypes.ConsumerId)?.Value;
        if (context.User.Identity?.IsAuthenticated == true && !string.IsNullOrWhiteSpace(consumerId))
        {
            return $"consumer:{consumerId}";
        }

        return context.GetClientIpPartition();
    }

    /// <summary>
    /// Compatibility overload. The flag no longer enables raw Cloudflare-header trust;
    /// use authenticated BFF forwarding before resolving the partition.
    /// </summary>
    public static string ResolveClientKey(HttpContext context, bool behindCloudflare) => ResolveClientKey(context);
}
