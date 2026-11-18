using System.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace Fabricators.Authentication.OpenIdConnect;

// Mirrors Fabricators.Kernel.AspNetCore.FoundationTraceId, which this package does not reference.
internal static class OidcTraceId
{
    public static string Get(HttpContext context)
    {
        if (
            context.Items.TryGetValue("Fabricators.TraceId", out object? pinned)
            && pinned is string value
        )
        {
            return value;
        }
        ActivityTraceId id = Activity.Current?.TraceId ?? default;
        if (id == default)
        {
            id = context.Features.Get<IHttpActivityFeature>()?.Activity.TraceId
                ?? default;
        }
        return id == default ? context.TraceIdentifier : id.ToHexString();
    }
}
