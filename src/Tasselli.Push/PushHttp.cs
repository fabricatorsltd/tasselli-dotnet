using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Tasselli.Push;

// What the requests to Apple and to Google have in common.
internal static class PushHttp
{
    private const int MaximumResponseBytes = 64 * 1024;

    private static readonly TimeSpan LongestAttempt = TimeSpan.FromSeconds(4);

    // Not from IHttpClientFactory: its logs hold the address of each call, and
    // at Apple that has the target in it. With no propagator the handler also
    // starts no activity, which would carry the address too.
    [SuppressMessage(
        "Reliability",
        "CA2000",
        Justification = "The client disposes the handler."
    )]
    public static HttpClient Client(Action<SocketsHttpHandler>? configure)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            ActivityHeadersPropagator = null,
            ConnectTimeout = TimeSpan.FromSeconds(2),
            PooledConnectionLifetime = TimeSpan.FromMinutes(30),
            // Longer than the ping delay, or an idle connection closes first.
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(10),
            KeepAlivePingDelay = TimeSpan.FromMinutes(1),
            KeepAlivePingTimeout = TimeSpan.FromSeconds(10),
            EnableMultipleHttp2Connections = true,
        };
        configure?.Invoke(handler);
        return new(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    // Half of the budget leaves room for the second attempt.
    public static TimeSpan AttemptTimeout(TimeSpan budget) =>
        budget / 2 < LongestAttempt ? budget / 2 : LongestAttempt;

    // A 200 of a send is not read: a push that was taken must not be sent twice
    // because its body did not arrive.
    public static async Task<HttpAnswer> SendAsync(
        HttpClient http,
        HttpRequestMessage request,
        TimeSpan timeout,
        TimeProvider clock,
        bool readSuccess,
        CancellationToken budget
    )
    {
        using var limit = new CancellationTokenSource(timeout, clock);
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(
            limit.Token,
            budget
        );
        try
        {
            using HttpResponseMessage response = await http.SendAsync(
                    request,
                    HttpCompletionOption.ResponseHeadersRead,
                    attempt.Token
                )
                .ConfigureAwait(false);
            JsonElement body = default;
            if (response.StatusCode != HttpStatusCode.OK)
            {
                body = await ReadRefusalAsync(response, attempt.Token)
                    .ConfigureAwait(false);
            }
            else if (readSuccess)
            {
                // A body that does not arrive is a network error here.
                body = await ReadAsync(response, attempt.Token)
                    .ConfigureAwait(false);
            }
            return new(
                response.StatusCode,
                body,
                RetryAfter(response, clock),
                Failure: null
            );
        }
        catch (Exception error)
            when (error is HttpRequestException or IOException)
        {
            // Its message can name the address, so it goes no further.
            return new(null, default, null, "network");
        }
        catch (OperationCanceledException)
            when (!budget.IsCancellationRequested)
        {
            return new(null, default, null, "timeout");
        }
    }

    // A word of the other side goes on only when it looks like one.
    public static string Word(string? text) =>
        text is { Length: > 0 and <= 64 }
        && text.All(letter => char.IsAsciiLetter(letter) || letter == '_')
            ? text
            : "unknown";

    public static string Jwt(
        JsonObject header,
        JsonObject claims,
        Func<byte[], byte[]> sign
    )
    {
        string content = $"{Encode(header)}.{Encode(claims)}";
        return $"{content}.{Base64Url.EncodeToString(sign(Encoding.ASCII.GetBytes(content)))}";
    }

    private static string Encode(JsonObject part) =>
        Base64Url.EncodeToString(Encoding.UTF8.GetBytes(part.ToJsonString()));

    private static async Task<JsonElement> ReadAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        await response
            .Content.LoadIntoBufferAsync(
                MaximumResponseBytes,
                cancellationToken
            )
            .ConfigureAwait(false);
        byte[] bytes = await response
            .Content.ReadAsByteArrayAsync(cancellationToken)
            .ConfigureAwait(false);
        try
        {
            using var document = JsonDocument.Parse(bytes);
            return document.RootElement.Clone();
        }
        catch (JsonException)
        {
            return default;
        }
    }

    // The status still says what happened.
    private static async Task<JsonElement> ReadRefusalAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await ReadAsync(response, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception error)
            when (error
                    is HttpRequestException
                        or IOException
                        or OperationCanceledException
            )
        {
            return default;
        }
    }

    private static TimeSpan? RetryAfter(
        HttpResponseMessage response,
        TimeProvider clock
    )
    {
        RetryConditionHeaderValue? header = response.Headers.RetryAfter;
        TimeSpan? wait = header?.Delta
            ?? (header?.Date is { } date ? date - clock.GetUtcNow() : null);
        return wait < TimeSpan.Zero ? TimeSpan.Zero : wait;
    }
}

// Status is null when there was no answer; Failure then says why. The body can
// be an access token, so ToString has none of it.
internal sealed record HttpAnswer(
    HttpStatusCode? Status,
    JsonElement Body,
    TimeSpan? RetryAfter,
    string? Failure
)
{
    public bool IsTemporary => Status is null || (int)Status >= 500;

    public override string ToString() => $"[push answer {Status} {Failure}]";
}
