using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tasselli.Kernel.Net;

namespace Tasselli.Push;

// What the requests to the push services have in common.
internal static class PushHttp
{
    // An address that is not public, or not in the list of the host.
    public const string Refused = "endpoint_refused";

    private const int MaximumResponseBytes = 64 * 1024;

    private const int MaximumCandidates = 4;

    private static readonly TimeSpan LongestAttempt = TimeSpan.FromSeconds(4);

    [SuppressMessage(
        "Reliability",
        "CA2000",
        Justification = "The client disposes the handler."
    )]
    public static HttpClient Client(Action<SocketsHttpHandler>? configure) =>
        Client(new SocketsHttpHandler(), configure);

    // For an address that a browser chose: it connects to public addresses only,
    // without a proxy. The caller checks the address itself with IsPublic.
    [SuppressMessage(
        "Reliability",
        "CA2000",
        Justification = "The client disposes the handler."
    )]
    public static HttpClient GuardedClient(PushOptions options)
    {
        var settings = new GuardedConnectSettings
        {
            Admit = GuardedHttpClientFactory.IsPublicAddress,
            MaximumCandidates = MaximumCandidates,
            ConnectTimeoutPerCandidate = TimeSpan.FromSeconds(1),
            RefuseDnsErrors = true,
            Refuse = reason => new GuardedDestinationException(reason),
        };
        if (options.Resolve is { } resolve)
        {
            settings = settings with { Resolve = resolve };
        }
        if (options.Connect is { } connect)
        {
            settings = settings with { Connect = connect };
        }
        SocketsHttpHandler handler = GuardedConnector.CreateHandler(settings);
        // A body is never used. More than this of it closes the connection.
        handler.MaxResponseDrainSize = 4096;
        handler.MaxResponseHeadersLength = 32;
        return Client(handler, guarded =>
        {
            // One more than the candidates can take, so that the last one
            // is still tried. The time of the attempt ends before it.
            guarded.ConnectTimeout = TimeSpan.FromSeconds(
                MaximumCandidates + 1
            );
            options.ConfigureHandler?.Invoke(guarded);
        });
    }

    public static bool IsPublic(Uri address) =>
        GuardedHttpClientFactory.UrlAcceptable(
            address,
            requireHttps: true,
            [443, 8443],
            GuardedHttpClientFactory.IsPublicAddress
        );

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
        BodyUse use,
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
            if (use == BodyUse.None)
            {
                // The status says enough.
            }
            else if (response.StatusCode != HttpStatusCode.OK)
            {
                body = await ReadRefusalAsync(response, attempt.Token)
                    .ConfigureAwait(false);
            }
            else if (use == BodyUse.All)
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
        catch (HttpRequestException error)
            when (error.InnerException
                    is GuardedDestinationException
                    {
                        Reason: GuardedRefusal.NonPublicAddress
                    }
            )
        {
            return new(null, default, null, Refused);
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

    // Not from IHttpClientFactory: its logs hold the address of each call, and
    // at Apple that has the target in it. With no propagator the handler also
    // starts no activity, which would carry the address too.
    private static HttpClient Client(
        SocketsHttpHandler handler,
        Action<SocketsHttpHandler>? configure
    )
    {
        handler.AllowAutoRedirect = false;
        handler.UseCookies = false;
        handler.ActivityHeadersPropagator = null;
        handler.ConnectTimeout = TimeSpan.FromSeconds(2);
        handler.PooledConnectionLifetime = TimeSpan.FromMinutes(30);
        // Longer than the ping delay, or an idle connection closes first.
        handler.PooledConnectionIdleTimeout = TimeSpan.FromMinutes(10);
        handler.KeepAlivePingDelay = TimeSpan.FromMinutes(1);
        handler.KeepAlivePingTimeout = TimeSpan.FromSeconds(10);
        handler.EnableMultipleHttp2Connections = true;
        configure?.Invoke(handler);
        return new(handler) { Timeout = Timeout.InfiniteTimeSpan };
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

internal enum BodyUse
{
    None,

    // A 200 of a send is not read.
    Refusal,
    All,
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
    public bool IsTemporary =>
        Status is { } status ? (int)status >= 500 : Failure != PushHttp.Refused;

    public override string ToString() => $"[push answer {Status} {Failure}]";
}
