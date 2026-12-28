using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Scoping;
using Tasselli.Application.Usage;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Search.AspNetCore;

public static partial class UsageEndpoints
{
    private const int MaximumBatchBytes = 8 * 1024;
    private const int MaximumSettingsBytes = 256;

    /// <summary>
    /// Maps usage memory under prefix: POST {prefix}/events with { events:
    /// [{ kind, id }] } answers 204; GET {prefix}/frequent and
    /// {prefix}/recent with ?kind=&amp;limit= answer { items, optedOut,
    /// incomplete }; POST {prefix}/forget with { items: [{ kind, id }] } or {
    /// all: true } answers 204; GET {prefix}/settings answers { enabled };
    /// POST {prefix}/settings with { enabled } answers 204. The kind on the
    /// wire is page, action or record. Every route requires the named
    /// authorization and rate limiting policies, and the rate limiting policy
    /// must be partitioned per session or per subject. A blank name throws
    /// ArgumentException here, and a missing AddTasselliUsage or
    /// IWorkScopeSource throws InvalidOperationException. The caller is the
    /// Tasselli session and the scope comes from the scope source. Bodies are
    /// JSON of at most 8 KiB (256 bytes for the settings); answers are
    /// no-store, and failures are the result envelope with Usage.InvalidInput
    /// (400), Usage.Forbidden (403), Impersonation.ActorRefused (409, a
    /// settings read or change in an impersonation session) or
    /// Usage.Unavailable (503) and the trace id.
    /// </summary>
    public static RouteGroupBuilder MapTasselliUsage(
        this IEndpointRouteBuilder endpoints,
        string prefix,
        string authorizationPolicy,
        string rateLimitPolicy
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationPolicy);
        ArgumentException.ThrowIfNullOrWhiteSpace(rateLimitPolicy);
        IServiceProviderIsService services =
            endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        if (
            !services.IsService(typeof(IUsageMemory))
            || !services.IsService(typeof(IWorkScopeSource))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliUsage requires AddTasselliUsage and an IWorkScopeSource."
            );
        }
        RouteGroupBuilder group = endpoints.MapGroup(prefix);
        group.RequireAuthorization(authorizationPolicy);
        group.RequireDeclaredRateLimit(rateLimitPolicy);
        group.MapPost(
            "/events",
            (Delegate)(
                (HttpContext http) =>
                    HandleAsync(
                        http,
                        scoped: true,
                        async (caller, scope, memory) =>
                        {
                            JsonElement body =
                                await RouteSupport.ReadObjectAsync(
                                    http,
                                    MaximumBatchBytes
                                );
                            await memory.RecordAsync(
                                caller,
                                scope!,
                                Keys(body, "events"),
                                http.RequestAborted
                            );
                            return Results.NoContent();
                        }
                    )
            )
        );
        group.MapGet(
            "/frequent",
            (Delegate)(
                (HttpContext http) =>
                    HandleAsync(
                        http,
                        scoped: true,
                        async (caller, scope, memory) =>
                        {
                            (UsageKind? kind, int limit) = ReadQuery(http);
                            return Ok(
                                await memory.ReadFrequentAsync(
                                    caller,
                                    scope!,
                                    kind,
                                    limit,
                                    http.RequestAborted
                                )
                            );
                        }
                    )
            )
        );
        group.MapGet(
            "/recent",
            (Delegate)(
                (HttpContext http) =>
                    HandleAsync(
                        http,
                        scoped: true,
                        async (caller, scope, memory) =>
                        {
                            (UsageKind? kind, int limit) = ReadQuery(http);
                            return Ok(
                                await memory.ReadRecentAsync(
                                    caller,
                                    scope!,
                                    kind,
                                    limit,
                                    http.RequestAborted
                                )
                            );
                        }
                    )
            )
        );
        group.MapPost(
            "/forget",
            (Delegate)(
                (HttpContext http) =>
                    HandleAsync(
                        http,
                        scoped: true,
                        async (caller, scope, memory) =>
                        {
                            JsonElement body =
                                await RouteSupport.ReadObjectAsync(
                                    http,
                                    MaximumBatchBytes
                                );
                            if (
                                body.TryGetProperty("all", out JsonElement all)
                                && all.ValueKind == JsonValueKind.True
                                && !body.TryGetProperty("items", out _)
                            )
                            {
                                await memory.ForgetScopeAsync(
                                    caller,
                                    scope!,
                                    http.RequestAborted
                                );
                            }
                            else
                            {
                                await memory.ForgetAsync(
                                    caller,
                                    scope!,
                                    Keys(body, "items"),
                                    http.RequestAborted
                                );
                            }
                            return Results.NoContent();
                        }
                    )
            )
        );
        group.MapGet(
            "/settings",
            (Delegate)(
                (HttpContext http) =>
                    HandleAsync(
                        http,
                        scoped: false,
                        async (caller, _, memory) =>
                        {
                            // Impersonation reads nothing, the person's
                            // setting included.
                            if (caller.Impersonated)
                            {
                                throw Refuse(
                                    UsageErrors.ImpersonationRefused,
                                    "impersonated"
                                );
                            }
                            return Results.Json(
                                new ResultEnvelope<UsageSettingsResponse>(
                                    true,
                                    new UsageSettingsResponse(
                                        await memory.IsEnabledAsync(
                                            caller.Subject,
                                            http.RequestAborted
                                        )
                                    ),
                                    null
                                ),
                                RouteSupport.Json
                            );
                        }
                    )
            )
        );
        group.MapPost(
            "/settings",
            (Delegate)(
                (HttpContext http) =>
                    HandleAsync(
                        http,
                        scoped: false,
                        async (caller, _, memory) =>
                        {
                            JsonElement body =
                                await RouteSupport.ReadObjectAsync(
                                    http,
                                    MaximumSettingsBytes
                                );
                            if (
                                !body.TryGetProperty(
                                    "enabled",
                                    out JsonElement on
                                )
                                || on.ValueKind
                                    is not (
                                        JsonValueKind.True
                                        or JsonValueKind.False
                                    )
                            )
                            {
                                throw new BadHttpRequestException(
                                    "Invalid enabled."
                                );
                            }
                            // An impersonation session answers 409 here, from the
                            // service, and never changes the setting.
                            await memory.SetEnabledAsync(
                                caller,
                                on.GetBoolean(),
                                http.RequestAborted
                            );
                            return Results.NoContent();
                        }
                    )
            )
        );
        return group;
    }

    private static async Task<IResult> HandleAsync(
        HttpContext http,
        bool scoped,
        Func<UsageCaller, WorkScope?, IUsageMemory, Task<IResult>> action
    )
    {
        http.Response.Headers.CacheControl = "no-store";
        try
        {
            if (UsageCallers.From(http.User) is not { } caller)
            {
                throw Refuse(UsageErrors.Forbidden, "forbidden");
            }
            WorkScope? scope = null;
            if (scoped)
            {
                scope = await ResolveScopeAsync(http);
                if (!WorkScopes.IsValid(scope))
                {
                    throw Refuse(UsageErrors.Forbidden, "forbidden");
                }
            }
            return await action(
                caller,
                scope,
                http.RequestServices.GetRequiredService<IUsageMemory>()
            );
        }
        // The service counts its own refusals, and Refuse counts the route's.
        catch (UsageException error) when (error.ClientError is { } client)
        {
            return Result.Failure(client).ToApiResult();
        }
        catch (Exception error)
            when (error is JsonException or BadHttpRequestException)
        {
            RouteSupport.UsageRefused("invalid");
            return Result
                .Failure(
                    new UsageException(UsageErrors.InvalidInput).ClientError!
                )
                .ToApiResult();
        }
    }

    // The caller's scope from the source, bounded by WriteTimeout, the longest
    // a usage call may take. A failure or a timeout is Usage.Unavailable; a
    // null scope is returned as null.
    private static async Task<WorkScope?> ResolveScopeAsync(HttpContext http)
    {
        IServiceProvider services = http.RequestServices;
        TimeProvider clock = services.GetRequiredService<TimeProvider>();
        TimeSpan timeout = services
            .GetRequiredService<IOptions<UsageOptions>>()
            .Value.WriteTimeout;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            http.RequestAborted
        );
        limit.CancelAfter(timeout);
        try
        {
            return await services
                .GetRequiredService<IWorkScopeSource>()
                .ResolveAsync(http.User, limit.Token)
                .AsTask()
                .WaitAsync(timeout, clock, http.RequestAborted);
        }
        catch (OperationCanceledException)
            when (http.RequestAborted.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            ScopeFailed(
                services
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger(typeof(UsageEndpoints).FullName!),
                error.GetType().Name
            );
            throw Refuse(UsageErrors.Unavailable, "unavailable");
        }
    }

    // A refusal the route raises itself, counted once here with a reason of
    // tasselli.usage.refusals.
    private static UsageException Refuse(string code, string reason)
    {
        RouteSupport.UsageRefused(reason);
        return new UsageException(code);
    }

    private static IResult Ok(UsageList list) =>
        Results.Json(
            new ResultEnvelope<UsageListResponse>(
                true,
                UsageListResponse.From(list),
                null
            ),
            RouteSupport.Json
        );

    private static (UsageKind? Kind, int Limit) ReadQuery(HttpContext http)
    {
        UsageKind? kind = null;
        if (Single(http, "kind") is { } text)
        {
            kind = ParseKind(text);
        }
        int limit = http
            .RequestServices.GetRequiredService<IOptions<UsageOptions>>()
            .Value.MaximumReadLimit;
        if (Single(http, "limit") is { } number)
        {
            limit = int.TryParse(
                number,
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out int parsed
            )
                ? parsed
                : throw new BadHttpRequestException("Invalid limit.");
        }
        return (kind, limit);
    }

    private static string? Single(HttpContext http, string name) =>
        http.Request.Query.TryGetValue(name, out StringValues values)
            ? values.Count == 1
                ? values[0]
                : throw new BadHttpRequestException("Repeated query value.")
            : null;

    // Only the lowercase names: numbers and other spellings are refused.
    private static UsageKind ParseKind(string text) =>
        text switch
        {
            "page" => UsageKind.Page,
            "action" => UsageKind.Action,
            "record" => UsageKind.Record,
            _ => throw new BadHttpRequestException("Invalid kind."),
        };

    private static List<UsageKey> Keys(JsonElement body, string name)
    {
        if (
            !body.TryGetProperty(name, out JsonElement array)
            || array.ValueKind != JsonValueKind.Array
        )
        {
            throw new BadHttpRequestException("Invalid " + name + ".");
        }
        List<UsageKey> keys = [];
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                throw new BadHttpRequestException("Invalid " + name + ".");
            }
            keys.Add(
                new UsageKey(
                    ParseKind(RouteSupport.Text(item, "kind")),
                    RouteSupport.Text(item, "id")
                )
            );
        }
        return keys;
    }

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "Usage answered Usage.Unavailable: IWorkScopeSource.ResolveAsync failed with {ErrorType}."
    )]
    private static partial void ScopeFailed(ILogger logger, string errorType);
}

/// <summary>The wire shape of a usage list.</summary>
public sealed record UsageListResponse(
    IReadOnlyList<UsageItemResponse> Items,
    bool OptedOut,
    bool Incomplete
)
{
    /// <summary>The list on the wire: kinds as page, action or record.</summary>
    public static UsageListResponse From(UsageList list)
    {
        ArgumentNullException.ThrowIfNull(list);
        return new(
            [
                .. list.Items.Select(item => new UsageItemResponse(
                    item.Key.Kind switch
                    {
                        UsageKind.Page => "page",
                        UsageKind.Action => "action",
                        _ => "record",
                    },
                    item.Key.Id,
                    item.Title,
                    item.Subtitle,
                    item.Link
                )),
            ],
            list.OptedOut,
            list.Incomplete
        );
    }

    public override string ToString() => "[usage list]";
}

/// <summary>One usage item on the wire.</summary>
public sealed record UsageItemResponse(
    string Kind,
    string Id,
    string Title,
    string? Subtitle,
    string Link
)
{
    public override string ToString() => "[usage item]";
}

/// <summary>The usage setting on the wire.</summary>
public sealed record UsageSettingsResponse(bool Enabled);
