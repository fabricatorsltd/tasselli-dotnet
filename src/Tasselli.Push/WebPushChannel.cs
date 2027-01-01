using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Push;

internal sealed class WebPushChannel(
    WebPushOptions app,
    HttpClient http,
    TimeProvider clock
) : IPushChannel
{
    // Google refuses a longer one.
    private const long LongestTimeToLive = 28 * 24 * 60 * 60;
    private const int LongestTopic = 32;

    private readonly string[] _allowed = [.. app.AllowedHosts];
    private readonly WebPushTokens _tokens = new(
        PushKeys.Vapid(app.PrivateKey)!,
        app.Subject,
        clock
    );

    public void Dispose()
    {
        http.Dispose();
        _tokens.Dispose();
    }

    public async Task<PushReply?> AttemptAsync(
        PushMessage message,
        string? refusedToken,
        CancellationToken budget
    )
    {
        PushRequest push = message.Request;
        if (push.Kind != PushKind.Alert)
        {
            throw new InvalidOperationException(
                push.Kind == PushKind.Call
                    ? "The web has no call pushes."
                    : "The web has no background pushes."
            );
        }
        (PushTarget? target, PushReply? stop) = await message
            .CheckAsync(budget)
            .ConfigureAwait(false);
        if (target is null)
        {
            return stop;
        }
        var endpoint = new Uri(target.Value);
        // A browser can name any address, one of the network of the host too.
        if (!PushHttp.IsPublic(endpoint) || !IsAllowed(endpoint))
        {
            return new(new(PushOutcome.Rejected, PushHttp.Refused));
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Version = HttpVersion.Version20,
            Content = new ByteArrayContent(
                WebPushEncryption.Encrypt(
                    Encoding.UTF8.GetBytes(push.Payload),
                    Base64Url.DecodeFromChars(target.P256dh),
                    Base64Url.DecodeFromChars(target.Auth)
                )
            ),
        };
        request.Content.Headers.ContentType = new("application/octet-stream");
        request.Content.Headers.ContentEncoding.Add("aes128gcm");
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "vapid",
            _tokens.Credentials(endpoint)
        );
        // Whole seconds, rounded down.
        long seconds = Math.Clamp(
            (long)(push.ExpiresAt - clock.GetUtcNow()).TotalSeconds,
            0,
            LongestTimeToLive
        );
        request.Headers.Add(
            "TTL",
            seconds.ToString(CultureInfo.InvariantCulture)
        );
        // An alert is for now, as on Apple and Google.
        request.Headers.Add("Urgency", "high");
        if (push.CollapseId is { } collapse)
        {
            request.Headers.Add("Topic", Topic(collapse));
        }
        HttpAnswer answer = await PushHttp
            .SendAsync(
                http,
                request,
                message.AttemptTimeout,
                clock,
                BodyUse.None,
                budget
            )
            .ConfigureAwait(false);
        return Read(answer);
    }

    // The words are ours: the service is whatever the browser named, so nothing
    // it writes goes on.
    private static PushReply Read(HttpAnswer answer)
    {
        if (answer.Failure is { } failure)
        {
            return new(
                new(
                    failure == PushHttp.Refused
                        ? PushOutcome.Rejected
                        : PushOutcome.Failed,
                    failure
                )
            )
            {
                IsTemporary = answer.IsTemporary,
            };
        }
        int status = (int)answer.Status!;
        (PushOutcome outcome, string? reason) = status switch
        {
            >= 200 and < 300 => (PushOutcome.Sent, null),
            404 or 410 => (PushOutcome.Gone, "not_subscribed"),
            429 => (PushOutcome.Limited, "too_many_requests"),
            400 => (PushOutcome.Failed, "bad_request"),
            401 or 403 => (PushOutcome.Failed, "vapid_refused"),
            413 => (PushOutcome.Failed, "payload_too_large"),
            >= 500 => (PushOutcome.Failed, "server_error"),
            _ => (PushOutcome.Failed, "unexpected_status"),
        };
        return new(
            new(
                outcome,
                reason,
                outcome == PushOutcome.Limited ? answer.RetryAfter : null
            )
        )
        {
            Status = status,
            IsTemporary = answer.IsTemporary,
            IsConfiguration =
                outcome == PushOutcome.Failed && !answer.IsTemporary,
        };
    }

    // A topic has a stricter form than a collapse id.
    private static string Topic(string collapseId) =>
        collapseId.Length <= LongestTopic
        && collapseId.All(letter =>
            char.IsAsciiLetterOrDigit(letter) || letter is '-' or '_'
        )
            ? collapseId
            : Base64Url.EncodeToString(
                SHA256
                    .HashData(Encoding.ASCII.GetBytes(collapseId))
                    .AsSpan(0, LongestTopic / 4 * 3)
            );

    private bool IsAllowed(Uri endpoint)
    {
        string host = endpoint.IdnHost.TrimEnd('.');
        return _allowed.Length == 0
            || _allowed.Any(entry =>
                entry.StartsWith("*.", StringComparison.Ordinal)
                    ? host.EndsWith(
                        entry[1..],
                        StringComparison.OrdinalIgnoreCase
                    )
                    : host.Equals(entry, StringComparison.OrdinalIgnoreCase)
            );
    }
}
