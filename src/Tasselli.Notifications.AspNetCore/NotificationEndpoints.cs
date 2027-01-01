using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Notifications;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Notifications.AspNetCore;

public static class NotificationEndpoints
{
    /// <summary>The page size of GET {prefix} without a limit.</summary>
    public const int DefaultPageSize = 20;

    private const int MaximumBodyBytes = 8192;

    // The action that the refusal of a write under impersonation names.
    private const string WriteAction = "tasselli.notifications";

    // An impersonation session carries the staff account key in this claim
    // (InteractiveSessionDefaults.ActorKeyClaim).
    private const string ActorKeyClaim = "tasselli:actor_key";

    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    /// <summary>
    /// Maps the caller's inbox under prefix: GET {prefix}?scope=&amp;after=&amp;limit=,
    /// GET /unread, POST /{id}/read, POST /{id}/remove, POST /read-all, GET
    /// /scopes, GET /preferences, PUT /preferences/{type} and PUT /preferences/digest. Every
    /// route requires the named authorization and rate limiting policies; a
    /// blank name throws ArgumentException here, and missing
    /// AddTasselliNotifications or IInboxAccess throws
    /// InvalidOperationException. Bodies are JSON of at most 8 KiB; success
    /// bodies are the value of the Tasselli result envelope and failures the
    /// envelope with Notifications.NotFound (404), Notifications.InvalidSetting
    /// (400) or Notifications.Mandatory (409) and the trace id. In an
    /// impersonation session the five writes answer 409
    /// Impersonation.ActorRefused and change nothing. The session
    /// handler checks X-Session-CSRF on browser writes before any route runs.
    /// </summary>
    public static RouteGroupBuilder MapTasselliNotifications(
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
            !services.IsService(typeof(INotificationInbox))
            || !services.IsService(typeof(IInboxAccess))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliNotifications requires AddTasselliNotifications and an IInboxAccess."
            );
        }
        RouteGroupBuilder group = endpoints.MapGroup(prefix);
        group.RequireAuthorization(authorizationPolicy);
        group.RequireDeclaredRateLimit(rateLimitPolicy);
        group.MapGet("", (HttpContext http, INotificationInbox inbox) =>
            HandleAsync(http, async () =>
            {
                InboxPage page = await inbox.ListAsync(
                    http.User,
                    Scope(http),
                    Single(http, "after"),
                    Limit(http),
                    http.RequestAborted
                );
                return Ok(
                    new
                    {
                        items = page.Items.Select(item => new
                        {
                            id = item.Id,
                            type = item.Type,
                            tone = Name(item.Tone),
                            title = item.Title,
                            text = item.Text,
                            link = item.Link,
                            locale = item.Locale,
                            createdAt = item.CreatedAt,
                            read = item.Read,
                        }),
                        unread = page.Unread,
                        unreadCapped = page.UnreadCapped,
                        nextAfter = page.NextAfter,
                    }
                );
            })
        );
        group.MapGet("/unread", (HttpContext http, INotificationInbox inbox) =>
            HandleAsync(http, async () =>
            {
                InboxUnread unread = await inbox.UnreadAsync(
                    http.User,
                    Scope(http),
                    http.RequestAborted
                );
                return Ok(
                    new { unread = unread.Unread, capped = unread.Capped }
                );
            })
        );
        group.MapPost(
            "/read-all",
            (HttpContext http, INotificationInbox inbox) =>
                WriteAsync(http, async () =>
                {
                    await ReadObjectAsync(http);
                    await inbox.ReadAllAsync(
                        http.User,
                        Scope(http),
                        http.RequestAborted
                    );
                    return Results.NoContent();
                })
        );
        group.MapPost(
            "/{id}/read",
            (HttpContext http, string id, INotificationInbox inbox) =>
                WriteAsync(http, async () =>
                {
                    Guid parsed = Id(id);
                    await ReadObjectAsync(http);
                    await inbox.MarkReadAsync(
                        http.User,
                        Scope(http),
                        parsed,
                        http.RequestAborted
                    );
                    return Results.NoContent();
                })
        );
        group.MapPost(
            "/{id}/remove",
            (HttpContext http, string id, INotificationInbox inbox) =>
                WriteAsync(http, async () =>
                {
                    Guid parsed = Id(id);
                    await ReadObjectAsync(http);
                    await inbox.RemoveAsync(
                        http.User,
                        Scope(http),
                        parsed,
                        http.RequestAborted
                    );
                    return Results.NoContent();
                })
        );
        group.MapGet("/scopes", (HttpContext http, IInboxAccess access) =>
            HandleAsync(http, async () =>
            {
                IReadOnlyList<InboxScopeChoice> scopes =
                    await access.ScopesAsync(http.User, http.RequestAborted);
                if (
                    scopes.Any(choice =>
                        choice is null
                        || !NotificationKeys.IsScope(choice.Scope)
                        || NotificationKeys.IsReservedScope(choice.Scope)
                        || choice.Label is null
                    )
                )
                {
                    throw new InvalidOperationException(
                        "IInboxAccess answered a scope choice with an invalid or reserved scope, or without a label."
                    );
                }
                return Ok(
                    new
                    {
                        scopes = scopes.Select(choice => new
                        {
                            scope = choice.Scope,
                            label = choice.Label,
                        }),
                    }
                );
            })
        );
        group.MapGet(
            "/preferences",
            (HttpContext http, INotificationInbox inbox) =>
                HandleAsync(http, async () =>
                {
                    InboxPreferences preferences = await inbox.PreferencesAsync(
                        http.User,
                        Scope(http),
                        http.RequestAborted
                    );
                    return Ok(
                        new
                        {
                            digest = new
                            {
                                enabled = preferences.Digest.Enabled,
                                hour = preferences.Digest.Hour,
                                weekday = preferences.Digest.Weekday,
                            },
                            types = preferences.Types.Select(type => new
                            {
                                type = type.Type,
                                category = type.Category,
                                mandatory = type.Mandatory,
                                channels = Channels(type),
                            }),
                        }
                    );
                })
        );
        group.MapPut(
            "/preferences/digest",
            (HttpContext http, INotificationInbox inbox) =>
                WriteAsync(http, async () =>
                {
                    JsonElement body = await ReadObjectAsync(http);
                    var settings = new InboxDigestSettings(
                        Boolean(body, "enabled"),
                        Integer(body, "hour"),
                        Integer(body, "weekday")
                    );
                    await inbox.SetDigestAsync(
                        http.User,
                        Scope(http),
                        settings,
                        http.RequestAborted
                    );
                    return Results.NoContent();
                })
        );
        group.MapPut(
            "/preferences/{type}",
            (HttpContext http, string type, INotificationInbox inbox) =>
                WriteAsync(http, async () =>
                {
                    JsonElement body = await ReadObjectAsync(http);
                    InboxChannel channel = Parse<InboxChannel>(body, "channel");
                    InboxSetting setting = Parse<InboxSetting>(body, "setting");
                    await inbox.SetPreferenceAsync(
                        http.User,
                        Scope(http),
                        type,
                        channel,
                        setting,
                        http.RequestAborted
                    );
                    return Results.NoContent();
                })
        );
        return group;
    }

    // The inbox and its settings belong to the person: a staff member who
    // impersonates it reads them and changes nothing.
    private static Task<IResult> WriteAsync(
        HttpContext http,
        Func<Task<IResult>> action
    ) =>
        HandleAsync(
            http,
            http.User.HasClaim(claim => claim.Type == ActorKeyClaim)
                ? () =>
                    Task.FromResult(
                        Result
                            .Failure(
                                new ImpersonationRefusedError(WriteAction, null)
                            )
                            .ToApiResult()
                    )
                : action
        );

    private static async Task<IResult> HandleAsync(
        HttpContext http,
        Func<Task<IResult>> action
    )
    {
        http.Response.Headers.CacheControl = "no-store";
        try
        {
            return await action();
        }
        // WrongStore has no client error: a programming error stays a 500.
        catch (NotificationException error)
            when (error.ClientError is { } client)
        {
            return Result.Failure(client).ToApiResult();
        }
        catch (Exception error)
            when (error is JsonException or BadHttpRequestException)
        {
            return Result
                .Failure(
                    Error.Failure(
                        NotificationErrors.InvalidSetting,
                        "The setting is not valid."
                    )
                )
                .ToApiResult();
        }
    }

    // Push is there only for a type that allows it, so the answer of a host
    // without push stays as it was.
    private static Dictionary<string, string> Channels(InboxTypePreference type)
    {
        var channels = new Dictionary<string, string>
        {
            ["inApp"] = Name(type.InApp),
            ["mail"] = Name(type.Mail),
        };
        if (type.Push is { } push)
        {
            channels["push"] = Name(push);
        }
        return channels;
    }

    private static IResult Ok(object value) =>
        Results.Json(new ResultEnvelope<object>(true, value, null), Json);

    // A malformed id is as unknown as a guessed one.
    private static Guid Id(string id) =>
        Guid.TryParseExact(id, "D", out Guid parsed)
            ? parsed
            : throw new NotificationException(NotificationErrors.NotFound);

    // A missing scope is no scope; a repeated one throws in Single (400).
    private static string Scope(HttpContext http) =>
        Single(http, "scope") ?? "";

    private static string? Single(HttpContext http, string name) =>
        http.Request.Query.TryGetValue(name, out StringValues values)
            ? values.Count == 1
                ? values[0]
                : throw new BadHttpRequestException("Repeated query value.")
            : null;

    private static int Limit(HttpContext http) =>
        Single(http, "limit") is not { } text ? DefaultPageSize
        : int.TryParse(
            text,
            NumberStyles.None,
            CultureInfo.InvariantCulture,
            out int limit
        )
            ? limit
        : throw new BadHttpRequestException("Invalid limit.");

    // Writes take a JSON object, so a form post never reaches the inbox.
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

    private static bool Boolean(JsonElement body, string name) =>
        body.TryGetProperty(name, out JsonElement value)
        && value.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? value.GetBoolean()
            : throw new BadHttpRequestException("Invalid " + name + ".");

    private static int Integer(JsonElement body, string name) =>
        body.TryGetProperty(name, out JsonElement value)
        && value.ValueKind == JsonValueKind.Number
        && value.TryGetInt32(out int number)
            ? number
            : throw new BadHttpRequestException("Invalid " + name + ".");

    // Only the camelCase names: numbers and other spellings are refused.
    private static TEnum Parse<TEnum>(JsonElement body, string name)
        where TEnum : struct, Enum
    {
        if (
            body.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.String
        )
        {
            string text = value.GetString()!;
            foreach (TEnum candidate in Enum.GetValues<TEnum>())
            {
                if (
                    string.Equals(
                        Name(candidate),
                        text,
                        StringComparison.Ordinal
                    )
                )
                {
                    return candidate;
                }
            }
        }
        throw new BadHttpRequestException("Invalid " + name + ".");
    }

    private static string Name<TEnum>(TEnum value)
        where TEnum : struct, Enum =>
        JsonNamingPolicy.CamelCase.ConvertName(value.ToString());
}
