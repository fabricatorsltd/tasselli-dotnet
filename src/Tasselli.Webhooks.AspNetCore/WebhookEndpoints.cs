using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Webhooks.AspNetCore;

/// <summary>The route groups MapTasselliWebhooks maps.</summary>
/// <param name="Group">Every route; carries the authorization and rate limiting policies.</param>
/// <param name="Changes">The routes that can send data to a new place: create, URL change, secret rotation and recovery across a URL change. Add the host's conventions to it, such as RFC 0001 confirmation.</param>
public sealed record WebhookRoutes(
    RouteGroupBuilder Group,
    RouteGroupBuilder Changes
);

/// <summary>Maps the routes through which a tenant manages its webhook subscriptions.</summary>
public static class WebhookEndpoints
{
    private const int MaximumBodyBytes = 8192;

    private static readonly Uri MalformedUrl = new(
        "malformed",
        UriKind.Relative
    );

    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    /// <summary>
    /// Maps the routes under prefix: GET /types, GET and POST /subscriptions,
    /// GET, PATCH and DELETE /subscriptions/{id}, POST /subscriptions/{id}/enable,
    /// /disable, /secrets, /test, /recover and /recover-across-url-change,
    /// DELETE /subscriptions/{id}/secrets/{secretId}, GET
    /// /subscriptions/{id}/deliveries, GET /deliveries/{id} and POST
    /// /deliveries/{id}/redeliver. Every route takes ?scope=, requires the
    /// named authorization and rate limiting policies and then
    /// IWebhookAccess.CanManageAsync; a false answer is 404 Webhooks.NotFound,
    /// the same body as an unknown id. Every answer carries
    /// Cache-Control: no-store. Bodies are JSON of at most 8 KiB in the Tasselli
    /// result envelope; the session handler checks the CSRF header on browser
    /// writes before any route runs. Changes holds the routes that can send
    /// data to a new place. A blank name throws ArgumentException; missing
    /// AddTasselliWebhooks, IWebhookSubscriptions or IWebhookAccess throws
    /// InvalidOperationException.
    /// </summary>
    /// <param name="endpoints">The route builder.</param>
    /// <param name="prefix">The route prefix.</param>
    /// <param name="authorizationPolicy">The authorization policy of every route.</param>
    /// <param name="rateLimitPolicy">The rate limiting policy of every route.</param>
    /// <returns>The route groups.</returns>
    public static WebhookRoutes MapTasselliWebhooks(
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
            !services.IsService(typeof(IWebhookSubscriptions))
            || !services.IsService(typeof(IWebhookAccess))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliWebhooks requires AddTasselliWebhooks, AddTasselliWebhookStore and an IWebhookAccess."
            );
        }
        RouteGroupBuilder group = endpoints.MapGroup(prefix);
        group.RequireAuthorization(authorizationPolicy);
        group.RequireRateLimiting(rateLimitPolicy);
        RouteGroupBuilder changes = group.MapGroup("");

        group.MapGet(
            "/types",
            (HttpContext http, IWebhookSubscriptions subscriptions) =>
                RunAsync(http, subscriptions, async (service, scope) =>
                {
                    IReadOnlyList<WebhookTypeInfo> types =
                        await service.TypesAsync(scope, http.RequestAborted);
                    return Ok(
                        new
                        {
                            types = types.Select(type => new
                            {
                                key = type.Key,
                                description = type.Description,
                                example = type.Example,
                                deprecated = type.Deprecated,
                                replacedBy = type.ReplacedBy,
                            }),
                        }
                    );
                })
        );
        group.MapGet(
            "/subscriptions",
            (HttpContext http, IWebhookSubscriptions subscriptions) =>
                RunAsync(http, subscriptions, async (service, scope) =>
                {
                    IReadOnlyList<WebhookSubscription> list =
                        await service.ListAsync(scope, http.RequestAborted);
                    return Ok(new { subscriptions = list.Select(Shape) });
                })
        );
        changes.MapPost(
            "/subscriptions",
            (HttpContext http, IWebhookSubscriptions subscriptions) =>
                RunAsync(http, subscriptions, async (service, scope) =>
                {
                    JsonElement body = await ReadObjectAsync(http);
                    (
                        WebhookSubscription subscription,
                        WebhookSecretIssued secret
                    ) = await service.CreateAsync(
                        scope,
                        Request(body),
                        http.RequestAborted
                    );
                    return Ok(
                        new
                        {
                            subscription = Shape(subscription),
                            secret = new
                            {
                                id = secret.SecretId,
                                value = secret.Secret,
                            },
                        },
                        StatusCodes.Status201Created
                    );
                })
        );
        group.MapGet(
            "/subscriptions/{id}",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    WebhookSubscription? found = await service.GetAsync(
                        scope,
                        Identifier(id),
                        http.RequestAborted
                    );
                    return found is null
                        ? throw new WebhookException(WebhookErrors.NotFound)
                        : Ok(Shape(found));
                })
        );
        changes.MapPatch(
            "/subscriptions/{id}",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    JsonElement body = await ReadObjectAsync(http);
                    return Ok(
                        Shape(
                            await service.UpdateAsync(
                                scope,
                                Identifier(id),
                                Request(body),
                                Version(body),
                                http.RequestAborted
                            )
                        )
                    );
                })
        );
        group.MapPost(
            "/subscriptions/{id}/enable",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    JsonElement body = await ReadObjectAsync(http);
                    return Ok(
                        Shape(
                            await service.SetEnabledAsync(
                                scope,
                                Identifier(id),
                                true,
                                Version(body),
                                http.RequestAborted
                            )
                        )
                    );
                })
        );
        group.MapPost(
            "/subscriptions/{id}/disable",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    JsonElement body = await ReadObjectAsync(http);
                    return Ok(
                        Shape(
                            await service.SetEnabledAsync(
                                scope,
                                Identifier(id),
                                false,
                                Version(body),
                                http.RequestAborted
                            )
                        )
                    );
                })
        );
        group.MapDelete(
            "/subscriptions/{id}",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    await service.DeleteAsync(
                        scope,
                        Identifier(id),
                        http.RequestAborted
                    );
                    return Results.NoContent();
                })
        );
        changes.MapPost(
            "/subscriptions/{id}/secrets",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    await ReadObjectAsync(http);
                    WebhookSecretIssued secret =
                        await service.RotateSecretAsync(
                            scope,
                            Identifier(id),
                            null,
                            http.RequestAborted
                        );
                    return Ok(
                        new
                        {
                            secret = new
                            {
                                id = secret.SecretId,
                                value = secret.Secret,
                            },
                        },
                        StatusCodes.Status201Created
                    );
                })
        );
        group.MapDelete(
            "/subscriptions/{id}/secrets/{secretId}",
            (
                HttpContext http,
                string id,
                string secretId,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    await service.ExpireSecretAsync(
                        scope,
                        Identifier(id),
                        Identifier(secretId),
                        http.RequestAborted
                    );
                    return Results.NoContent();
                })
        );
        group.MapPost(
            "/subscriptions/{id}/test",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    await ReadObjectAsync(http);
                    Guid delivery = await service.SendTestAsync(
                        scope,
                        Identifier(id),
                        http.RequestAborted
                    );
                    return Ok(
                        new { deliveryId = delivery },
                        StatusCodes.Status202Accepted
                    );
                })
        );
        group.MapPost(
            "/subscriptions/{id}/recover",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) =>
                RunAsync(http, subscriptions, (service, scope) =>
                    RecoverAsync(http, service, scope, id, false)
                )
        );
        changes.MapPost(
            "/subscriptions/{id}/recover-across-url-change",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) =>
                RunAsync(http, subscriptions, (service, scope) =>
                    RecoverAsync(http, service, scope, id, true)
                )
        );
        group.MapGet(
            "/subscriptions/{id}/deliveries",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    WebhookDeliveryPage page =
                        await service.ListDeliveriesAsync(
                            scope,
                            Identifier(id),
                            Filter(http),
                            Single(http, "after"),
                            http.RequestAborted
                        );
                    return Ok(
                        new
                        {
                            items = page.Items.Select(Shape),
                            nextAfter = page.NextAfter,
                        }
                    );
                })
        );
        group.MapGet(
            "/deliveries/{id}",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    WebhookDeliveryDetail? detail =
                        await service.GetDeliveryAsync(
                            scope,
                            Identifier(id),
                            http.RequestAborted
                        );
                    return detail is null
                        ? throw new WebhookException(WebhookErrors.NotFound)
                        : Ok(
                            new
                            {
                                delivery = Shape(detail.Delivery),
                                attempts = detail.Attempts.Select(attempt => new
                                {
                                    number = attempt.Number,
                                    at = attempt.At,
                                    @class = Name(attempt.Class),
                                    statusCode = attempt.StatusCode,
                                    durationMilliseconds = attempt.DurationMilliseconds,
                                    excerpt = attempt.Excerpt,
                                }),
                            }
                        );
                })
        );
        group.MapPost(
            "/deliveries/{id}/redeliver",
            (
                HttpContext http,
                string id,
                IWebhookSubscriptions subscriptions
            ) => RunAsync(http, subscriptions, async (service, scope) =>
                {
                    await ReadObjectAsync(http);
                    await service.RedeliverAsync(
                        scope,
                        Identifier(id),
                        http.RequestAborted
                    );
                    return Ok(new { }, StatusCodes.Status202Accepted);
                })
        );
        return new WebhookRoutes(group, changes);
    }

    private static async Task<IResult> RecoverAsync(
        HttpContext http,
        IWebhookSubscriptions service,
        string scope,
        string id,
        bool across
    )
    {
        JsonElement body = await ReadObjectAsync(http);
        if (
            !body.TryGetProperty("since", out JsonElement value)
            || value.ValueKind != JsonValueKind.String
            || !DateTimeOffset.TryParse(
                value.GetString(),
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal
                    | DateTimeStyles.AdjustToUniversal,
                out DateTimeOffset since
            )
        )
        {
            throw new WebhookException(WebhookErrors.Invalid);
        }
        WebhookRecovery result = await service.RecoverAsync(
            scope,
            Identifier(id),
            since,
            across,
            http.RequestAborted
        );
        return Ok(
            new
            {
                inserted = result.Inserted,
                reset = result.Reset,
                skipped = result.Skipped,
                hasMore = result.HasMore,
            }
        );
    }

    // Every route: no-store, the scope, the host's access decision, then the
    // work. A scope that is missing, repeated, or that the caller may not
    // manage is the same 404 as an unknown id.
    private static async Task<IResult> RunAsync(
        HttpContext http,
        IWebhookSubscriptions subscriptions,
        Func<IWebhookSubscriptions, string, Task<IResult>> action
    )
    {
        http.Response.Headers.CacheControl = "no-store";
        try
        {
            // A missing or repeated scope is no scope.
            string? scope =
                http.Request.Query.TryGetValue("scope", out StringValues values)
                && values.Count == 1
                    ? values[0]
                    : null;
            IWebhookAccess access =
                http.RequestServices.GetRequiredService<IWebhookAccess>();
            if (
                scope is null
                || !WebhookKeys.IsScope(scope)
                || !await access.CanManageAsync(
                    http.User,
                    scope,
                    http.RequestAborted
                )
            )
            {
                throw new WebhookException(WebhookErrors.NotFound);
            }
            return await action(subscriptions, scope);
        }
        // WrongStore has no client error: a programming error stays a 500.
        catch (WebhookException error)
            when (ClientError(error.Code) is { } client)
        {
            return Result.Failure(client).ToApiResult();
        }
        catch (Exception error)
            when (error
                    is JsonException
                        or BadHttpRequestException
                        or FormatException
                        or InvalidOperationException
                        {
                            InnerException: JsonException
                        }
            )
        {
            return Result
                .Failure(
                    Error.Failure(
                        WebhookErrors.Invalid,
                        "The request is not valid."
                    )
                )
                .ToApiResult();
        }
    }

    private static Error? ClientError(string code) =>
        code switch
        {
            WebhookErrors.NotFound => Error.NotFound(
                code,
                "The webhook resource was not found."
            ),
            WebhookErrors.InvalidUrl => Error.Failure(
                code,
                "The URL is not valid."
            ),
            WebhookErrors.UnknownType => Error.Failure(
                code,
                "The event type is not known."
            ),
            WebhookErrors.Invalid => Error.Failure(
                code,
                "The request is not valid."
            ),
            WebhookErrors.LimitReached => Error.Conflict(
                code,
                "A limit was reached."
            ),
            WebhookErrors.Conflict => Error.Conflict(
                code,
                "The subscription changed; read it again."
            ),
            WebhookErrors.TestPending => Error.Conflict(
                code,
                "A test message is pending."
            ),
            WebhookErrors.NotRedeliverable => Error.Conflict(
                code,
                "The delivery cannot be sent again."
            ),
            WebhookErrors.LastSecret => Error.Conflict(
                code,
                "The last live secret cannot be expired."
            ),
            _ => null,
        };

    private static IResult Ok(
        object value,
        int status = StatusCodes.Status200OK
    ) =>
        Results.Json(
            new ResultEnvelope<object>(true, value, null),
            Json,
            statusCode: status
        );

    // A malformed id is as unknown as a guessed one.
    private static Guid Identifier(string text) =>
        Guid.TryParseExact(text, "D", out Guid id)
            ? id
            : throw new WebhookException(WebhookErrors.NotFound);

    // A repeated query value is a malformed request.
    private static string? Single(HttpContext http, string name) =>
        http.Request.Query.TryGetValue(name, out StringValues values)
            ? values.Count == 1
                ? values[0]
                : throw new BadHttpRequestException("Repeated query value.")
            : null;

    private static WebhookDeliveryFilter Filter(HttpContext http)
    {
        WebhookDeliveryState? state = null;
        if (Single(http, "state") is { } text)
        {
            state = Enum.GetValues<WebhookDeliveryState>()
                .Cast<WebhookDeliveryState?>()
                .FirstOrDefault(candidate =>
                    string.Equals(
                        Name(candidate!.Value),
                        text,
                        StringComparison.Ordinal
                    )
                )
                ?? throw new WebhookException(WebhookErrors.Invalid);
        }
        int limit = 50;
        if (Single(http, "limit") is { } limitText)
        {
            limit = int.TryParse(
                limitText,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out int parsed
            )
                ? parsed
                : throw new WebhookException(WebhookErrors.Invalid);
        }
        return new WebhookDeliveryFilter(state, Single(http, "type"))
        {
            Limit = limit,
        };
    }

    // Writes take a JSON object, so a form post never reaches the store.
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
        using var document = JsonDocument.Parse(buffer.AsMemory(0, length));
        return document.RootElement.ValueKind == JsonValueKind.Object
            ? document.RootElement.Clone()
            : throw new BadHttpRequestException("JSON object required.");
    }

    private static long Version(JsonElement body) =>
        body.TryGetProperty("version", out JsonElement value)
        && value.ValueKind == JsonValueKind.Number
        && value.TryGetInt64(out long version)
            ? version
            : throw new WebhookException(WebhookErrors.Invalid);

    private static WebhookSubscriptionRequest Request(JsonElement body)
    {
        if (
            !body.TryGetProperty("url", out JsonElement url)
            || url.ValueKind != JsonValueKind.String
        )
        {
            throw new WebhookException(WebhookErrors.InvalidUrl);
        }
        // A URL that does not parse goes on to the service's URL check, which
        // refuses it with the same error and the url-refused signal.
        Uri uri = Uri.TryCreate(
            url.GetString(),
            UriKind.Absolute,
            out Uri? parsed
        )
            ? parsed
            : MalformedUrl;
        ImmutableArray<string> types = [];
        if (body.TryGetProperty("types", out JsonElement list))
        {
            if (list.ValueKind != JsonValueKind.Array)
            {
                throw new WebhookException(WebhookErrors.Invalid);
            }
            types =
            [
                .. list.EnumerateArray()
                    .Select(item =>
                        item.ValueKind == JsonValueKind.String
                            ? item.GetString()!
                            : throw new WebhookException(WebhookErrors.Invalid)
                    ),
            ];
        }
        bool all =
            body.TryGetProperty("allTypes", out JsonElement flag)
            && (
                flag.ValueKind is JsonValueKind.True or JsonValueKind.False
                    ? flag.GetBoolean()
                    : throw new WebhookException(WebhookErrors.Invalid)
            );
        string? description = null;
        if (
            body.TryGetProperty("description", out JsonElement text)
            && text.ValueKind != JsonValueKind.Null
        )
        {
            description =
                text.ValueKind == JsonValueKind.String
                    ? text.GetString()
                    : throw new WebhookException(WebhookErrors.Invalid);
        }
        return new WebhookSubscriptionRequest(uri, types)
        {
            AllTypes = all,
            Description = description,
        };
    }

    private static object Shape(WebhookSubscription subscription) =>
        new
        {
            id = subscription.Id,
            url = subscription.Url.AbsoluteUri,
            types = subscription.Types,
            allTypes = subscription.AllTypes,
            description = subscription.Description,
            state = Name(subscription.State),
            disabledReason = subscription.DisabledReason is { } reason
                ? Name(reason)
                : null,
            createdAt = subscription.CreatedAt,
            urlChangedAt = subscription.UrlChangedAt,
            failingSince = subscription.FailingSince,
            pausedUntil = subscription.PausedUntil,
            secrets = subscription.Secrets.Select(secret => new
            {
                id = secret.Id,
                createdAt = secret.CreatedAt,
                expiresAt = secret.ExpiresAt,
            }),
            version = subscription.Version,
        };

    private static object Shape(WebhookDeliverySummary delivery) =>
        new
        {
            id = delivery.Id,
            messageId = delivery.MessageId,
            type = delivery.Type,
            state = Name(delivery.State),
            endReason = delivery.EndReason is { } reason ? Name(reason) : null,
            attempts = delivery.Attempts,
            createdAt = delivery.CreatedAt,
            nextDue = delivery.NextDue,
            lastClass = delivery.LastClass is { } last ? Name(last) : null,
            lastStatusCode = delivery.LastStatusCode,
            completedAt = delivery.CompletedAt,
        };

    private static string Name<TEnum>(TEnum value)
        where TEnum : struct, Enum =>
        JsonNamingPolicy.CamelCase.ConvertName(value.ToString());
}
