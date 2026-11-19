using System.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>
/// The request correlation id shown to callers in error bodies and response headers.
/// It is the 32-hex W3C trace id of the current activity, or HttpContext.TraceIdentifier when no W3C trace exists.
/// </summary>
public static class FoundationTraceId
{
    /// <summary>JSON member carrying the correlation id in every Foundation error body.</summary>
    public const string FieldName = "traceId";

    /// <summary>Response header carrying the same correlation id on every response.</summary>
    public const string HeaderName = "X-Fabricators-TraceId";

    // Shared by name with Fabricators.Authentication.OpenIdConnect.
    private const string ItemKey = "Fabricators.TraceId";

    /// <summary>Returns the correlation id for the request; never null or empty.</summary>
    public static string Get(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Items.TryGetValue(ItemKey, out object? pinned) && pinned is string value
            ? value
            : Compute(context);
    }

    /// <summary>
    /// Fixes the correlation id for the rest of the request so headers, bodies and logs agree. The first pin wins.
    /// </summary>
    public static string Pin(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Items.TryGetValue(ItemKey, out object? pinned) && pinned is string value)
        {
            return value;
        }

        string id = Compute(context);
        context.Items[ItemKey] = id;
        return id;
    }

    private static string Compute(HttpContext context)
    {
        ActivityTraceId id = Activity.Current?.TraceId ?? default;
        if (id == default)
        {
            id = context.Features.Get<IHttpActivityFeature>()?.Activity.TraceId ?? default;
        }

        return id == default ? context.TraceIdentifier : id.ToHexString();
    }
}
