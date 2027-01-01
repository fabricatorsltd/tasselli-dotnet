using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Tasselli.Push;

internal sealed class GooglePushChannel : IPushChannel
{
    // Google keeps a message for 28 days at most.
    private const long LongestTimeToLive = 28 * 24 * 60 * 60;

    private static readonly Uri Google = new("https://fcm.googleapis.com");

    private readonly GoogleAccountKey _account;
    private readonly HttpClient _http;
    private readonly GoogleAccessTokens _tokens;
    private readonly Uri _send;
    private readonly TimeProvider _clock;

    public GooglePushChannel(
        GoogleAccountKey account,
        Uri? address,
        HttpClient http,
        TimeProvider clock
    )
    {
        _account = account;
        _http = http;
        _clock = clock;
        _tokens = new(account, address, http, clock);
        _send = new(
            address ?? Google,
            $"/v1/projects/{account.ProjectId}/messages:send"
        );
    }

    public void Dispose()
    {
        _http.Dispose();
        _account.Dispose();
    }

    public async Task<PushReply?> AttemptAsync(
        PushMessage message,
        string? refusedToken,
        CancellationToken budget
    )
    {
        (string? access, PushReply? failure) = await _tokens
            .GetAsync(budget)
            .ConfigureAwait(false);
        if (access is null)
        {
            return failure;
        }
        if (access == refusedToken)
        {
            return null;
        }
        (PushTarget? target, PushReply? stop) = await message
            .CheckAsync(budget)
            .ConfigureAwait(false);
        if (target is null)
        {
            return stop;
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, _send)
        {
            Version = HttpVersion.Version20,
            Content = new StringContent(
                Body(message.Request, target).ToJsonString(),
                Encoding.UTF8,
                "application/json"
            ),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            access
        );
        HttpAnswer answer = await PushHttp
            .SendAsync(
                _http,
                request,
                message.AttemptTimeout,
                _clock,
                BodyUse.Refusal,
                budget
            )
            .ConfigureAwait(false);
        return Read(answer, target, access);
    }

    private static string Field(PushTarget target) =>
        target.Kind == PushTargetKind.FirebaseToken ? "token" : "fid";

    // INVALID_ARGUMENT is also the answer to a mistake of ours. A bad target is
    // a field violation that names it, or this message without one.
    private static bool IsAboutTheTarget(JsonElement error, PushTarget target)
    {
        string?[] fields =
        [
            .. Items(error, "details")
                .SelectMany(detail => Items(detail, "fieldViolations"))
                .Select(violation => PushKeys.Text(violation, "field")),
        ];
        return fields.Length == 0
            ? target.Kind == PushTargetKind.FirebaseToken
                && PushKeys.Text(error, "message")
                    == "The registration token is not a valid FCM registration token"
            : fields.All(field => field == $"message.{Field(target)}");
    }

    private static JsonElement[] Items(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object
        && parent.TryGetProperty(name, out JsonElement items)
        && items.ValueKind == JsonValueKind.Array
            ? [.. items.EnumerateArray()]
            : [];

    private JsonObject Body(PushRequest push, PushTarget target)
    {
        // Whole seconds, rounded down: Google does the same.
        long seconds = Math.Clamp(
            (long)(push.ExpiresAt - _clock.GetUtcNow()).TotalSeconds,
            0,
            LongestTimeToLive
        );
        var android = new JsonObject
        {
            // Google lowers the priority of an app whose high messages show
            // nothing.
            ["priority"] = push.Kind == PushKind.Background ? "NORMAL" : "HIGH",
            ["ttl"] = string.Create(
                CultureInfo.InvariantCulture,
                $"{seconds}s"
            ),
        };
        if (push.CollapseId is { } collapse)
        {
            android["collapse_key"] = collapse;
        }
        return new JsonObject
        {
            ["message"] = new JsonObject
            {
                [Field(target)] = target.Value,
                ["data"] = JsonNode.Parse(push.Payload),
                ["android"] = android,
            },
        };
    }

    private PushReply Read(HttpAnswer answer, PushTarget target, string access)
    {
        if (answer.Status == HttpStatusCode.OK)
        {
            return new(new(PushOutcome.Sent));
        }
        JsonElement error =
            answer.Body.ValueKind == JsonValueKind.Object
            && answer.Body.TryGetProperty("error", out JsonElement found)
                ? found
                : default;
        // The error code says more than the status, which is NOT_FOUND for a
        // wrong project too.
        string? code = Items(error, "details")
            .Select(detail => PushKeys.Text(detail, "errorCode"))
            .FirstOrDefault(value => value is not null);
        string reason = answer.Failure
            ?? PushHttp.Word(code ?? PushKeys.Text(error, "status"));
        PushOutcome outcome = answer.Status switch
        {
            HttpStatusCode.NotFound when code == "UNREGISTERED" =>
                PushOutcome.Gone,
            HttpStatusCode.BadRequest when IsAboutTheTarget(error, target) =>
                PushOutcome.Rejected,
            HttpStatusCode.TooManyRequests => PushOutcome.Limited,
            _ => PushOutcome.Failed,
        };
        // That code is about the keys Firebase has for Apple, not about our token.
        bool refused =
            answer.Status == HttpStatusCode.Unauthorized
            && code != "THIRD_PARTY_AUTH_ERROR";
        if (refused)
        {
            _tokens.Forget(access);
        }
        return new(
            new(
                outcome,
                reason,
                outcome == PushOutcome.Limited ? answer.RetryAfter : null
            )
        )
        {
            Status = (int?)answer.Status,
            IsTemporary = answer.IsTemporary,
            RefusedToken = refused ? access : null,
            IsConfiguration =
                outcome == PushOutcome.Failed && !answer.IsTemporary,
        };
    }
}
