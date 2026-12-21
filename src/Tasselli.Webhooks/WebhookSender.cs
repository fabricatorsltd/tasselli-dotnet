using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.Net;
using Tasselli.Kernel.Webhooks;

namespace Tasselli.Webhooks;

// Creates the guarded client; tests replace it to stub the resolver and the
// connect, as the guarded client's own tests do.
internal interface IWebhookHttpClientSource
{
    HttpClient Create(GuardedHttpOptions options);
}

internal sealed class GuardedWebhookClientSource : IWebhookHttpClientSource
{
    public HttpClient Create(GuardedHttpOptions options) =>
        GuardedHttpClientFactory.Create(options);
}

// One POST: the exact body, the secrets that sign it, where it goes and, for
// a challenge, the value its answer must echo.
internal sealed record WebhookSend(
    string Scope,
    Guid SubscriptionId,
    Uri Url,
    string MessageId,
    byte[] Body,
    IReadOnlyList<byte[]> Keys,
    string? Challenge = null
)
{
    public override string ToString() => "[webhook send]";
}

// What one POST came to. Refusal is for logs and signals only; it never
// reaches a tenant. Unreachable carries no duration. Confirmed is all that
// leaves the sender about the answer to a challenge.
internal sealed record WebhookSendOutcome(
    WebhookAttemptClass Class,
    int? StatusCode,
    int? DurationMilliseconds,
    TimeSpan? RetryAfter,
    GuardedRefusal? Refusal,
    string? Excerpt,
    bool Confirmed = false
)
{
    public override string ToString() => "[webhook send outcome]";
}

// Signs and sends a webhook through the guarded client built from the host's
// options: no redirects, no proxy, every connect checked, 1 KiB of the answer
// read. The signature carries a fresh timestamp on every attempt.
internal sealed class WebhookSender : IDisposable
{
    private const int ExcerptBytes = 256;
    private const int MaximumResponseBytes = 1024;
    private const int MaximumConnectionsPerServer = 256;

    private static readonly HttpRequestOptionsKey<string> ScopeKey = new(
        "tasselli.webhook.scope"
    );

    private static readonly HttpRequestOptionsKey<Guid> SubscriptionKey = new(
        "tasselli.webhook.subscription"
    );

    private readonly HttpClient _client;
    private readonly bool _excerpt;
    private readonly TimeProvider _clock;

    public WebhookSender(
        IOptions<WebhookOptions> options,
        IWebhookHttpClientSource source,
        TimeProvider clock
    )
    {
        WebhookOptions settings = options.Value;
        _excerpt = settings.StoreResponseExcerpt;
        _clock = clock;
        var guarded = new GuardedHttpOptions
        {
            Destinations = settings.AllowedDestinations is null
                ? GuardedDestinations.AnyPublic
                : GuardedDestinations.AllowList,
            RequireHttps = settings.RequireHttps,
            AllowedPorts = settings.AllowedPorts,
            PrivateNetwork = settings.AllowPrivateNetwork
                ? GuardedPrivateNetwork.AllowPrivate
                : GuardedPrivateNetwork.Refuse,
            DeniedNetworks = settings.DeniedNetworks,
            DenyAddress = settings.DenyAddress,
            Timeout = settings.Timeout,
            // Tenants whose endpoints share a host share its pool, and the
            // timeout counts the wait for a connection: a pool as small as
            // one tenant's in-flight cap would let a slow tenant time out
            // another. The in-flight caps already bound the load per endpoint.
            MaxConnectionsPerServer = MaximumConnectionsPerServer,
            MaximumResponseBytes = MaximumResponseBytes,
            ResponseOverflow = GuardedOverflow.Truncate,
            SuppressActivityHeaders = true,
        };
        if (settings.AllowedDestinations is { } allowed)
        {
            guarded.AllowAsync = (request, cancellationToken) =>
                request.RequestUri is { } url
                && request.Options.TryGetValue(ScopeKey, out string? scope)
                && request.Options.TryGetValue(SubscriptionKey, out Guid id)
                    ? allowed(
                        new WebhookDestination(scope, id, url),
                        cancellationToken
                    )
                    : ValueTask.FromResult(false);
        }
        _client = source.Create(guarded);
    }

    public async Task<WebhookSendOutcome> SendAsync(
        WebhookSend send,
        CancellationToken cancellationToken
    )
    {
        long timestamp = _clock.GetUtcNow().ToUnixTimeSeconds();
        string signature = StandardWebhookSigner.SignatureHeader(
            send.Keys,
            send.MessageId,
            timestamp,
            send.Body
        );
        using var request = new HttpRequestMessage(HttpMethod.Post, send.Url)
        {
            Content = new ByteArrayContent(send.Body),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(
            "application/json"
        );
        request.Headers.TryAddWithoutValidation("webhook-id", send.MessageId);
        request.Headers.TryAddWithoutValidation(
            "webhook-timestamp",
            timestamp.ToString(
                System.Globalization.CultureInfo.InvariantCulture
            )
        );
        request.Headers.TryAddWithoutValidation("webhook-signature", signature);
        request.Headers.TryAddWithoutValidation(
            "user-agent",
            "Tasselli-Webhooks"
        );
        request.Options.Set(ScopeKey, send.Scope);
        request.Options.Set(SubscriptionKey, send.SubscriptionId);
        long started = _clock.GetTimestamp();
        try
        {
            using HttpResponseMessage response = await _client.SendAsync(
                request,
                cancellationToken
            );
            int status = (int)response.StatusCode;
            string? excerpt =
                _excerpt && send.Challenge is null
                    ? await ReadExcerptAsync(response, cancellationToken)
                    : null;
            bool confirmed =
                send.Challenge is { } challenge
                && status == 200
                && WebhookChallenge.IsEchoed(
                    await response.Content.ReadAsByteArrayAsync(
                        cancellationToken
                    ),
                    challenge
                );
            return new WebhookSendOutcome(
                status is >= 200 and < 300 ? WebhookAttemptClass.Delivered
                    : status == 410 ? WebhookAttemptClass.Gone
                    : WebhookAttemptClass.Status,
                status,
                Milliseconds(started),
                status is >= 200 and < 300 ? null : RetryAfter(response),
                null,
                excerpt,
                confirmed
            );
        }
        catch (GuardedDestinationException refused)
        {
            return new WebhookSendOutcome(
                WebhookAttemptClass.Unreachable,
                null,
                null,
                null,
                refused.Reason,
                null
            );
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            return new WebhookSendOutcome(
                WebhookAttemptClass.Timeout,
                null,
                Milliseconds(started),
                null,
                null,
                null
            );
        }
        catch (Exception error)
            when (error is HttpRequestException or IOException)
        {
            return new WebhookSendOutcome(
                WebhookAttemptClass.Unreachable,
                null,
                null,
                null,
                null,
                null
            );
        }
    }

    public void Dispose() => _client.Dispose();

    private int Milliseconds(long started) =>
        (int)
            Math.Min(
                int.MaxValue,
                _clock.GetElapsedTime(started).TotalMilliseconds
            );

    private TimeSpan? RetryAfter(HttpResponseMessage response)
    {
        RetryConditionHeaderValue? header = response.Headers.RetryAfter;
        if (header?.Delta is { } delta)
        {
            return delta;
        }
        return header?.Date is { } date ? date - _clock.GetUtcNow() : null;
    }

    private static async Task<string> ReadExcerptAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        byte[] body = await response.Content.ReadAsByteArrayAsync(
            cancellationToken
        );
        string text = Encoding.UTF8.GetString(
            body,
            0,
            Math.Min(body.Length, ExcerptBytes)
        );
        return string.Create(text.Length, text, static (span, source) =>
        {
            for (int index = 0; index < source.Length; index++)
            {
                span[index] = char.IsControl(source[index])
                    ? '\uFFFD'
                    : source[index];
            }
        });
    }
}
