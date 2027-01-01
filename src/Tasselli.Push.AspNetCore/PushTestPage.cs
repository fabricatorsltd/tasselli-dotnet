using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Push.EntityFrameworkCore;

namespace Tasselli.Push.AspNetCore;

/// <summary>A page to try a push by hand while you develop.</summary>
public static class PushTestPage
{
    // What a proxy or an HTTP tunnel adds, or the forwarded headers middleware
    // keeps of it. A plain TCP tunnel adds nothing and cannot be told apart.
    private static readonly string[] Forwarded =
    [
        "Forwarded",
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "X-Original-For",
        "X-Original-Host",
        "X-Original-Proto",
    ];

    private const int MaximumBody = 16 * 1024;
    private const int LongestLife = 86400;

    private static readonly string Html = ReadPage();

    /// <summary>
    /// Maps the page and the route it sends through. Outside the Development
    /// environment it maps nothing. Both answer only a browser on the same
    /// computer, because anyone who reaches them can send a push.
    /// </summary>
    /// <param name="endpoints">The routes of the host.</param>
    /// <param name="pattern">Where the page is.</param>
    /// <returns>The same routes.</returns>
    public static IEndpointRouteBuilder MapTasselliPushTestPage(
        this IEndpointRouteBuilder endpoints,
        string pattern = "/push-test"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(pattern);
        if (
            !endpoints
                .ServiceProvider.GetRequiredService<IHostEnvironment>()
                .IsDevelopment()
        )
        {
            return endpoints;
        }
        endpoints
            .MapGet(pattern, (RequestDelegate)ShowAsync)
            .AllowAnonymous()
            .ExcludeFromDescription();
        endpoints
            .MapPost(pattern, (RequestDelegate)SendAsync)
            .AllowAnonymous()
            .ExcludeFromDescription();
        return endpoints;
    }

    // The host too: a name that points here arrives from this computer as well.
    private static bool IsLocal(HttpContext http)
    {
        if (Forwarded.Any(http.Request.Headers.ContainsKey))
        {
            return false;
        }
        string host = http.Request.Host.Host;
        return http.Connection.RemoteIpAddress is { } address
            && IPAddress.IsLoopback(address)
            && (
                host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(
                    ".localhost",
                    StringComparison.OrdinalIgnoreCase
                )
                || IPAddress.TryParse(host, out IPAddress? named)
                    && IPAddress.IsLoopback(named)
            );
    }

    // A page of another site can post here too, from the same browser.
    private static bool IsOwnPage(HttpRequest request) =>
        request.Headers.Origin.ToString()
        == $"{request.Scheme}://{request.Host.Value}";

    private static async Task ShowAsync(HttpContext http)
    {
        if (!IsLocal(http))
        {
            http.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
        PushOptions options = http
            .RequestServices.GetRequiredService<IOptions<PushOptions>>()
            .Value;
        string apps = JsonSerializer.Serialize(
            options.Apps.Select(app => new
            {
                name = app.Key,
                apple = app.Value.Apple is not null,
                google = app.Value.Google is not null,
                web = app.Value.Web is not null,
            })
        );
        bool handles =
            http.RequestServices.GetService<IPushHandleSender>() is not null;
        string nonce = Convert.ToBase64String(
            RandomNumberGenerator.GetBytes(16)
        );
        http.Response.ContentType = "text/html; charset=utf-8";
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers.XContentTypeOptions = "nosniff";
        http.Response.Headers.ContentSecurityPolicy =
            $"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
        await http.Response.WriteAsync(
            Html.Replace("__NONCE__", nonce, StringComparison.Ordinal)
                .Replace(
                    "__HANDLES__",
                    handles ? "true" : "false",
                    StringComparison.Ordinal
                )
                .Replace("__APPS__", apps, StringComparison.Ordinal),
            http.RequestAborted
        );
    }

    private static async Task SendAsync(HttpContext http)
    {
        if (!IsLocal(http) || !IsOwnPage(http.Request))
        {
            http.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
        http.Response.Headers.CacheControl = "no-store";
        if (
            http.Features.Get<IHttpMaxRequestBodySizeFeature>() is
            { IsReadOnly: false } size
        )
        {
            size.MaxRequestBodySize = MaximumBody;
        }
        TestPush? push;
        try
        {
            push = await http.Request.ReadFromJsonAsync<TestPush>(
                http.RequestAborted
            );
        }
        catch (Exception error)
            when (error is JsonException or InvalidOperationException)
        {
            await RefuseAsync(http, "The request cannot be read as JSON.");
            return;
        }
        if (push is null)
        {
            await RefuseAsync(http, "There is no push.");
            return;
        }
        // What is missing in the setup of the host is not caught: the developer
        // sees it as any other error of the host.
        try
        {
            await http.Response.WriteAsJsonAsync(
                await SendAsync(
                    http.RequestServices,
                    push,
                    http.RequestAborted
                ),
                http.RequestAborted
            );
        }
        // Their messages are ours and never quote a value.
        catch (ArgumentException error)
        {
            string message = error.Message;
            int parameter = message.IndexOf(
                " (Parameter '",
                StringComparison.Ordinal
            );
            await RefuseAsync(
                http,
                parameter < 0 ? message : message[..parameter]
            );
        }
    }

    private static Task RefuseAsync(HttpContext http, string message)
    {
        http.Response.StatusCode = StatusCodes.Status400BadRequest;
        return http.Response.WriteAsJsonAsync(
            new { error = message },
            http.RequestAborted
        );
    }

    private static async Task<object> SendAsync(
        IServiceProvider services,
        TestPush push,
        CancellationToken cancellationToken
    )
    {
        if (string.IsNullOrWhiteSpace(push.Recipient))
        {
            throw new ArgumentException("Give a recipient.");
        }
        if (push.Life is < 1 or > LongestLife)
        {
            throw new ArgumentException("The life is 1 to 86400 seconds.");
        }
        string recipient = push.Recipient.Trim();
        DateTimeOffset expiresAt = services
            .GetRequiredService<TimeProvider>()
            .GetUtcNow()
            .AddSeconds(push.Life);
        string? collapseId = string.IsNullOrWhiteSpace(push.CollapseId)
            ? null
            : push.CollapseId.Trim();
        string? payload = null;
        long started = Stopwatch.GetTimestamp();
        (string outcome, string? reason, TimeSpan? retryAfter) result;
        if (push.Kind == "handle")
        {
            IPushHandleSender sender = services.GetService<IPushHandleSender>()
                ?? throw new ArgumentException(
                    "This host keeps no phones: call AddTasselliPushPhones."
                );
            PushHandleResult sent = await sender.SendAsync(
                new()
                {
                    Handle = recipient,
                    ExpiresAt = expiresAt,
                    Content = phone =>
                        new()
                        {
                            Payload = payload = Payload(push, phone.Platform),
                            CollapseId = collapseId,
                        },
                },
                cancellationToken
            );
            result = (sent.Outcome.ToString(), sent.Reason, sent.RetryAfter);
        }
        else
        {
            PushTarget target = push.Kind switch
            {
                "apple-production" => PushTarget.ForApple(
                    recipient,
                    ApplePushEnvironment.Production
                ),
                "apple-development" => PushTarget.ForApple(
                    recipient,
                    ApplePushEnvironment.Development
                ),
                "firebase-token" => PushTarget.ForFirebaseToken(recipient),
                "firebase-installation" => PushTarget.ForFirebaseInstallation(
                    recipient
                ),
                "web" => Subscription(recipient),
                _ => throw new ArgumentException(
                    "The kind of recipient is not known."
                ),
            };
            payload = Payload(push, target.Platform);
            PushResult sent = await services
                .GetRequiredService<IPushSender>()
                .SendAsync(
                    new()
                    {
                        App = push.App ?? "",
                        Platform = target.Platform,
                        Payload = payload,
                        CollapseId = collapseId,
                        ExpiresAt = expiresAt,
                        Target = _ => ValueTask.FromResult<PushTarget?>(target),
                    },
                    cancellationToken
                );
            result = (sent.Outcome.ToString(), sent.Reason, sent.RetryAfter);
        }
        return new
        {
            result.outcome,
            result.reason,
            retryAfterSeconds = result.retryAfter?.TotalSeconds,
            milliseconds = (long)
                Stopwatch.GetElapsedTime(started).TotalMilliseconds,
            payload,
        };
    }

    // What PushSubscription.toJSON() gives in the browser.
    private static PushTarget Subscription(string text)
    {
        try
        {
            using var json = JsonDocument.Parse(text);
            JsonElement keys = json.RootElement.GetProperty("keys");
            return PushTarget.ForWeb(
                json.RootElement.GetProperty("endpoint").GetString() ?? "",
                keys.GetProperty("p256dh").GetString() ?? "",
                keys.GetProperty("auth").GetString() ?? ""
            );
        }
        catch (Exception error)
            when (error
                    is JsonException
                        or InvalidOperationException
                        or KeyNotFoundException
            )
        {
            throw new ArgumentException(
                "A subscription is the JSON of toJSON(), with endpoint and keys."
            );
        }
    }

    // Apple shows aps by itself. Google and the web get data, which the app shows.
    private static string Payload(TestPush push, PushPlatform platform)
    {
        JsonObject payload = Data(push.Data);
        if (platform == PushPlatform.Apple)
        {
            payload["aps"] = new JsonObject
            {
                ["alert"] = new JsonObject
                {
                    ["title"] = push.Title ?? "",
                    ["body"] = push.Body ?? "",
                },
                ["sound"] = "default",
            };
        }
        else
        {
            payload["title"] = push.Title ?? "";
            payload["body"] = push.Body ?? "";
        }
        return payload.ToJsonString();
    }

    private static JsonObject Data(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return [];
        }
        try
        {
            if (
                JsonNode.Parse(text) is JsonObject data
                && data.All(item =>
                    item.Value?.GetValueKind() == JsonValueKind.String
                )
            )
            {
                return data;
            }
        }
        // A name that is there twice is an ArgumentException.
        catch (Exception error)
            when (error is JsonException or ArgumentException)
        {
            // Refused below.
        }
        throw new ArgumentException(
            "The data is a JSON object whose values are strings."
        );
    }

    private static string ReadPage()
    {
        using Stream stream =
            typeof(PushTestPage).Assembly.GetManifestResourceStream(
                "Tasselli.Push.AspNetCore.PushTestPage.html"
            )!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private sealed record TestPush(
        string? Kind,
        string? Recipient,
        string? App,
        string? Title,
        string? Body,
        string? Data,
        string? CollapseId,
        int Life
    );
}
