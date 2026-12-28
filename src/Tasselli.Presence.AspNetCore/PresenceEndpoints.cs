using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Presence;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Presence.AspNetCore;

public static partial class PresenceEndpoints
{
    private const int MaximumBodyBytes = 1024;

    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    /// <summary>
    /// Maps document presence under prefix: POST {prefix}/{type}/{id}/beat with
    /// { clientId, state } (state "viewing" or "editing") answers the
    /// snapshot, POST {prefix}/{type}/{id}/leave with { clientId } answers 204,
    /// and GET {prefix}/{type}/{id}?clientId= answers the snapshot. Every
    /// route requires the named authorization and rate limiting policies; the
    /// rate limiting policy must be partitioned per session or per subject, so
    /// one participant's beats never exhaust another's bucket. A blank name
    /// throws ArgumentException here, and missing AddTasselliPresence or
    /// IPresenceScopeSource throws InvalidOperationException. The caller is
    /// the Tasselli session; tenant, company and app come from the scope
    /// source. Bodies are JSON of at most 1 KiB; answers are no-store, and
    /// failures are the result envelope with Presence.NotFound (404),
    /// Presence.InvalidInput (400), Presence.TooManyResources (409) or
    /// Presence.Unavailable (503) and the trace id.
    /// </summary>
    public static RouteGroupBuilder MapTasselliPresence(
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
            !services.IsService(typeof(IPresence))
            || !services.IsService(typeof(IPresenceScopeSource))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliPresence requires AddTasselliPresence and an IPresenceScopeSource."
            );
        }
        RouteGroupBuilder group = endpoints.MapGroup(prefix);
        group.RequireAuthorization(authorizationPolicy);
        group.RequireDeclaredRateLimit(rateLimitPolicy);
        group.MapPost(
            "/{type}/{id}/beat",
            (HttpContext http, string type, string id, IPresence presence) =>
                HandleAsync(
                    http,
                    async (caller, resource) =>
                    {
                        JsonElement body = await ReadObjectAsync(http);
                        PresenceSnapshot snapshot = await presence.BeatAsync(
                            caller,
                            resource,
                            Text(body, "clientId"),
                            State(body),
                            http.RequestAborted
                        );
                        return Ok(snapshot);
                    },
                    type,
                    id
                )
        );
        group.MapPost(
            "/{type}/{id}/leave",
            (HttpContext http, string type, string id, IPresence presence) =>
                HandleAsync(
                    http,
                    async (caller, resource) =>
                    {
                        JsonElement body = await ReadObjectAsync(http);
                        await presence.LeaveAsync(
                            caller,
                            resource,
                            Text(body, "clientId"),
                            http.RequestAborted
                        );
                        return Results.NoContent();
                    },
                    type,
                    id,
                    leave: true
                )
        );
        group.MapGet(
            "/{type}/{id}",
            (HttpContext http, string type, string id, IPresence presence) =>
                HandleAsync(
                    http,
                    async (caller, resource) =>
                    {
                        PresenceSnapshot snapshot = await presence.ReadAsync(
                            caller,
                            resource,
                            Single(http, "clientId"),
                            http.RequestAborted
                        );
                        return Ok(snapshot);
                    },
                    type,
                    id
                )
        );
        return group;
    }

    /// <summary>
    /// The caller's scope from the source, bounded by AuthorizerTimeout. A
    /// failure or a timeout throws Presence.Unavailable; a null scope is
    /// returned as null.
    /// </summary>
    internal static async Task<PresenceScope?> ResolveScopeAsync(
        IServiceProvider services,
        ClaimsPrincipal user,
        ILogger logger,
        CancellationToken cancellationToken
    )
    {
        IPresenceScopeSource source =
            services.GetRequiredService<IPresenceScopeSource>();
        TimeProvider clock = services.GetRequiredService<TimeProvider>();
        TimeSpan timeout = services
            .GetRequiredService<IOptions<PresenceOptions>>()
            .Value.AuthorizerTimeout;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limit.CancelAfter(timeout);
        try
        {
            return await source
                .ResolveAsync(user, limit.Token)
                .AsTask()
                .WaitAsync(timeout, clock, cancellationToken);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            ScopeFailed(logger, error.GetType().Name);
            throw new PresenceException(PresenceErrors.Unavailable);
        }
    }

    private static async Task<IResult> HandleAsync(
        HttpContext http,
        Func<PresenceCaller, PresenceResource, Task<IResult>> action,
        string type,
        string id,
        bool leave = false
    )
    {
        http.Response.Headers.CacheControl = "no-store";
        try
        {
            if (PresenceCallers.From(http.User) is not { } caller)
            {
                throw new PresenceException(PresenceErrors.NotFound);
            }
            PresenceScope? scope = await ResolveScopeAsync(
                http.RequestServices,
                http.User,
                http.RequestServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger(typeof(PresenceEndpoints).FullName!),
                http.RequestAborted
            );
            PresenceResource? resource = scope is null
                ? null
                : new(scope.Tenant, scope.Company, scope.App, type, id);
            if (!PresenceKeys.IsResource(resource))
            {
                // A leave reveals nothing: no scope and a malformed
                // resource answer as a removed entry does.
                return leave
                    ? Results.NoContent()
                    : throw new PresenceException(PresenceErrors.NotFound);
            }
            return await action(caller, resource!);
        }
        catch (PresenceException error) when (error.ClientError is { } client)
        {
            return Result.Failure(client).ToApiResult();
        }
        catch (Exception error)
            when (error is JsonException or BadHttpRequestException)
        {
            return Result
                .Failure(
                    new PresenceException(
                        PresenceErrors.InvalidInput
                    ).ClientError!
                )
                .ToApiResult();
        }
    }

    private static IResult Ok(PresenceSnapshot snapshot) =>
        Results.Json(
            new ResultEnvelope<PresenceSnapshotResponse>(
                true,
                PresenceSnapshotResponse.From(snapshot),
                null
            ),
            Json
        );

    private static string? Single(HttpContext http, string name) =>
        http.Request.Query.TryGetValue(name, out StringValues values)
            ? values.Count == 1
                ? values[0]
                : throw new BadHttpRequestException("Repeated query value.")
            : null;

    private static string Text(JsonElement body, string name) =>
        body.TryGetProperty(name, out JsonElement value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()!
            : throw new BadHttpRequestException("Invalid " + name + ".");

    // Only the lowercase names: numbers and other spellings are refused.
    private static PresenceState State(JsonElement body) =>
        Text(body, "state") switch
        {
            "viewing" => PresenceState.Viewing,
            "editing" => PresenceState.Editing,
            _ => throw new BadHttpRequestException("Invalid state."),
        };

    // Writes take a JSON object, so a form post never reaches presence.
    private static async Task<JsonElement> ReadObjectAsync(HttpContext http)
    {
        if (!http.Request.HasJsonContentType())
        {
            throw new BadHttpRequestException("JSON required.");
        }
        byte[] buffer = new byte[MaximumBodyBytes + 1];
        int length = 0,
            read;
        while (
            length < buffer.Length
            && (
                read = await http.Request.Body.ReadAsync(
                    buffer.AsMemory(length),
                    http.RequestAborted
                )
            ) > 0
        )
        {
            length += read;
        }
        if (length > MaximumBodyBytes)
        {
            throw new BadHttpRequestException("Input too large.");
        }
        CheckText(buffer.AsSpan(0, length));
        using var document = JsonDocument.Parse(buffer.AsMemory(0, length));
        return document.RootElement.ValueKind == JsonValueKind.Object
            ? document.RootElement.Clone()
            : throw new BadHttpRequestException("JSON object required.");
    }

    // An escape that is half a character parses, and throws
    // InvalidOperationException only when a name or value is read: that is
    // invalid input too.
    private static void CheckText(ReadOnlySpan<byte> json)
    {
        var reader = new Utf8JsonReader(json);
        try
        {
            while (reader.Read())
            {
                if (
                    reader.TokenType
                    is JsonTokenType.String
                        or JsonTokenType.PropertyName
                )
                {
                    _ = reader.GetString();
                }
            }
        }
        catch (InvalidOperationException)
        {
            throw new BadHttpRequestException("Invalid text.");
        }
    }

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "Presence answered Presence.Unavailable: IPresenceScopeSource.ResolveAsync failed with {ErrorType}."
    )]
    private static partial void ScopeFailed(ILogger logger, string errorType);
}

/// <summary>The wire shape of a presence snapshot.</summary>
public sealed record PresenceSnapshotResponse(
    IReadOnlyList<PresenceViewerResponse> Viewers,
    bool Truncated,
    int BeatIntervalSeconds
)
{
    /// <summary>The snapshot on the wire: states as "viewing" or "editing", the interval in whole seconds, at least 1.</summary>
    public static PresenceSnapshotResponse From(PresenceSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return new(
            [
                .. snapshot.Viewers.Select(viewer => new PresenceViewerResponse(
                    new PresenceSubjectResponse(
                        viewer.Subject.Authority,
                        viewer.Subject.UserId
                    ),
                    viewer.State == PresenceState.Editing
                        ? "editing"
                        : "viewing",
                    viewer.Self
                )),
            ],
            snapshot.Truncated,
            Math.Max(1, (int)snapshot.BeatInterval.TotalSeconds)
        );
    }

    public override string ToString() => "[presence snapshot]";
}

/// <summary>One viewer on the wire.</summary>
public sealed record PresenceViewerResponse(
    PresenceSubjectResponse Subject,
    string State,
    bool Self
)
{
    public override string ToString() => "[presence viewer]";
}

/// <summary>A subject on the wire.</summary>
public sealed record PresenceSubjectResponse(string Authority, Guid UserId)
{
    public override string ToString() => "[presence subject]";
}
