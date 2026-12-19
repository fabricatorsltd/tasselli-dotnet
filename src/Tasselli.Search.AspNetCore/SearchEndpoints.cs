using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;
using Tasselli.Application.Search;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Search.AspNetCore;

public static partial class SearchEndpoints
{
    /// <summary>
    /// Maps search under prefix: POST {prefix} with { query, limit? } answers
    /// { results, incomplete, truncated }. The query travels in the body and
    /// never in a URL. The route requires the named authorization and rate
    /// limiting policies; the rate limiting policy must be partitioned per
    /// session or per subject, because one keystroke becomes one query to
    /// each provider, and a shared bucket would let one person's typing
    /// exhaust a colleague's. A blank name throws ArgumentException here, and
    /// a missing AddTasselliSearch, IWorkScopeSource or
    /// IPermissionRequestBinder throws InvalidOperationException. The caller
    /// is the Tasselli session; the scope comes from the scope source and the
    /// permission actor from the binder, which receives the WorkScope as the
    /// resource object. The body is JSON of at most 6 * MaximumQueryLength +
    /// 256 bytes; answers are no-store, and failures are the result envelope
    /// with Search.InvalidInput (400), Search.Forbidden (403) or
    /// Search.Unavailable (503) and the trace id.
    /// </summary>
    public static RouteGroupBuilder MapTasselliSearch(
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
            !services.IsService(typeof(ISearch))
            || !services.IsService(typeof(ISearchWithOptions))
            || !services.IsService(typeof(ISearchOptionsSnapshot))
            || !services.IsService(typeof(IWorkScopeSource))
            || !services.IsService(typeof(IPermissionRequestBinder))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliSearch requires AddTasselliSearch, an IWorkScopeSource and an IPermissionRequestBinder."
            );
        }
        RouteGroupBuilder group = endpoints.MapGroup(prefix);
        group.RequireAuthorization(authorizationPolicy);
        group.RequireRateLimiting(rateLimitPolicy);
        group.MapPost("", (Delegate)((HttpContext http) => HandleAsync(http)));
        return group;
    }

    private static async Task<IResult> HandleAsync(HttpContext http)
    {
        http.Response.Headers.CacheControl = "no-store";
        try
        {
            return await RunAsync(http);
        }
        // The service counts its own refusals, and Refuse counts the route's.
        catch (SearchException error) when (error.ClientError is { } client)
        {
            return Result.Failure(client).ToApiResult();
        }
        catch (Exception error)
            when (error is JsonException or BadHttpRequestException)
        {
            RouteSupport.SearchRefused(SearchErrors.InvalidInput);
            return Result
                .Failure(
                    new SearchException(SearchErrors.InvalidInput).ClientError!
                )
                .ToApiResult();
        }
    }

    private static async Task<IResult> RunAsync(HttpContext http)
    {
        IServiceProvider services = http.RequestServices;
        // One snapshot per request, so the caps, the binder, the scope and
        // the search use one configuration.
        SearchOptions options = services
            .GetRequiredService<ISearchOptionsSnapshot>()
            .Current;
        TimeProvider clock = services.GetRequiredService<TimeProvider>();
        long started = clock.GetTimestamp();
        if (SessionPrincipal.Read(http.User) is null)
        {
            throw Refuse(SearchErrors.Forbidden);
        }
        JsonElement body = await RouteSupport.ReadObjectAsync(
            http,
            6 * options.MaximumQueryLength + 256
        );
        string query = RouteSupport.Text(body, "query");
        int limit = options.MaximumResults;
        if (body.TryGetProperty("limit", out JsonElement value))
        {
            limit =
                value.ValueKind == JsonValueKind.Number
                && value.TryGetInt32(out int parsed)
                    ? parsed
                    : throw new BadHttpRequestException("Invalid limit.");
        }
        ILogger logger = services
            .GetRequiredService<ILoggerFactory>()
            .CreateLogger(typeof(SearchEndpoints).FullName!);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(
            http.RequestAborted
        );
        budget.CancelAfter(options.AuthorizationTimeout);
        WorkScope? scope = await BoundedAsync(
            "scope source",
            token =>
                services
                    .GetRequiredService<IWorkScopeSource>()
                    .ResolveAsync(http.User, token)
                    .AsTask(),
            options.AuthorizationTimeout,
            started,
            clock,
            logger,
            budget.Token,
            http.RequestAborted
        );
        if (!WorkScopes.IsValid(scope))
        {
            throw Refuse(SearchErrors.Forbidden);
        }
        PermissionBinding? binding = await BoundedAsync(
            "permission binder",
            token =>
                services
                    .GetRequiredService<IPermissionRequestBinder>()
                    .BindAsync(http.User, scope, token),
            options.AuthorizationTimeout,
            started,
            clock,
            logger,
            budget.Token,
            http.RequestAborted
        );
        if (SearchCallers.From(http.User, binding) is not { } caller)
        {
            throw Refuse(SearchErrors.Forbidden);
        }
        SearchAnswer answer = await services
            .GetRequiredService<ISearchWithOptions>()
            .SearchAsync(
                options,
                options.AuthorizationTimeout - clock.GetElapsedTime(started),
                caller,
                scope!,
                query,
                limit,
                http.RequestAborted
            );
        return Results.Json(
            new ResultEnvelope<SearchResponse>(
                true,
                SearchResponse.From(answer),
                null
            ),
            RouteSupport.Json
        );
    }

    // The scope source and the binder share AuthorizationTimeout with the
    // service's own checks. A failure or a timeout is Search.Unavailable.
    private static async Task<T> BoundedAsync<T>(
        string part,
        Func<CancellationToken, Task<T>> call,
        TimeSpan timeout,
        long started,
        TimeProvider clock,
        ILogger logger,
        CancellationToken limit,
        CancellationToken cancellationToken
    )
    {
        TimeSpan left = timeout - clock.GetElapsedTime(started);
        if (left <= TimeSpan.Zero)
        {
            PartTimedOut(logger, part);
            throw Refuse(SearchErrors.Unavailable);
        }
        try
        {
            return await call(limit).WaitAsync(left, clock, cancellationToken);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
            when (error is TimeoutException or OperationCanceledException)
        {
            PartTimedOut(logger, part);
            throw Refuse(SearchErrors.Unavailable);
        }
        catch (Exception error)
        {
            PartFailed(logger, part, error.GetType().Name);
            throw Refuse(SearchErrors.Unavailable);
        }
    }

    // A refusal the route raises itself, counted once here.
    private static SearchException Refuse(string code)
    {
        RouteSupport.SearchRefused(code);
        return new SearchException(code);
    }

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "Search answered Search.Unavailable: the {Part} failed with {ErrorType}."
    )]
    private static partial void PartFailed(
        ILogger logger,
        string part,
        string errorType
    );

    [LoggerMessage(
        EventId = 2,
        Level = LogLevel.Warning,
        Message = "Search answered Search.Unavailable: the {Part} timed out."
    )]
    private static partial void PartTimedOut(ILogger logger, string part);
}

/// <summary>The wire shape of a search answer.</summary>
public sealed record SearchResponse(
    IReadOnlyList<SearchResultResponse> Results,
    IReadOnlyList<string> Incomplete,
    bool Truncated
)
{
    /// <summary>The answer on the wire: scores rounded to four decimals, no per-provider counts and no total.</summary>
    public static SearchResponse From(SearchAnswer answer)
    {
        ArgumentNullException.ThrowIfNull(answer);
        return new(
            [
                .. answer.Results.Select(result => new SearchResultResponse(
                    result.Type,
                    result.Id,
                    result.Title,
                    result.Subtitle,
                    result.Link,
                    Math.Round(result.Score, 4, MidpointRounding.ToEven),
                    result.Group
                )),
            ],
            [.. answer.Incomplete],
            answer.Truncated
        );
    }

    public override string ToString() => "[search response]";
}

/// <summary>One result on the wire.</summary>
public sealed record SearchResultResponse(
    string Type,
    string Id,
    string Title,
    string? Subtitle,
    string Link,
    double Score,
    string Group
)
{
    public override string ToString() => "[search result]";
}
