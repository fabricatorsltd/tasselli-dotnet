using System.Collections.Immutable;
using System.Globalization;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Security.Detection;
using Tasselli.Kernel.Webhooks;

namespace Tasselli.Detection.AspNetCore;

// A validated copy of WebhookSinkOptions, taken when the sink is registered.
// Messages never carry a secret or the endpoint.
internal sealed record WebhookSinkSettings(
    Uri Endpoint,
    ImmutableArray<byte[]> Keys,
    TimeSpan Timeout,
    bool IncludeSourceAddress
)
{
    // The dispatcher cancels a sink at 60 seconds.
    public static readonly TimeSpan MaximumTimeout = TimeSpan.FromSeconds(50);

    public override string ToString() => "[webhook sink settings]";

    public static WebhookSinkSettings From(WebhookSinkOptions options)
    {
        Uri? endpoint = options.Endpoint;
        if (
            endpoint is null
            || !endpoint.IsAbsoluteUri
            || endpoint.Scheme != Uri.UriSchemeHttps
            || endpoint.Host.Length == 0
            || endpoint.UserInfo.Length > 0
            || endpoint.Fragment.Length > 0
        )
        {
            throw new ArgumentException(
                "The webhook endpoint must be an absolute https URL without credentials or a fragment.",
                nameof(options)
            );
        }
        if (
            options.Secrets.IsDefaultOrEmpty
            || options.Secrets.Length > StandardWebhookSigner.MaximumSecrets
        )
        {
            throw new ArgumentException(
                "A webhook sink needs 1 to 3 signing secrets.",
                nameof(options)
            );
        }
        List<byte[]> keys = [];
        foreach (string secret in options.Secrets)
        {
            // The sink keeps its own range: at least 32 bytes, no maximum.
            if (
                !StandardWebhookSigner.TryParseSecret(
                    secret,
                    32,
                    int.MaxValue,
                    out byte[] key
                )
            )
            {
                throw new ArgumentException(
                    "A webhook secret is 'whsec_' and the base64 of at least 32 bytes.",
                    nameof(options)
                );
            }
            keys.Add(key);
        }
        if (
            options.Timeout <= TimeSpan.Zero
            || options.Timeout > TimeSpan.FromSeconds(50)
        )
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "The webhook timeout is above zero and at most 50 seconds, because the dispatcher cancels a sink after 60 seconds."
            );
        }
        return new(
            endpoint,
            [.. keys],
            options.Timeout,
            options.IncludeSourceAddress
        );
    }
}

// Posts each alert as a signed JSON message (Standard Webhooks headers). 2xx
// is delivered; 408, 429 and 5xx, a timeout or a connection failure are
// retried, honouring Retry-After; any other status, a redirect included, is
// permanent.
internal sealed class WebhookAlertSink : ISecurityAlertSink, IDisposable
{
    internal const string AlertType = "tasselli.security.alert";
    private static readonly TimeSpan MaxRetryAfter = TimeSpan.FromHours(1);
    private static readonly string TasselliVersion = ReadVersion();

    private readonly WebhookSinkSettings _settings;
    private readonly HttpClient _client;
    private readonly TimeProvider _time;

    public string Name { get; }

    public WebhookAlertSink(
        string name,
        WebhookSinkSettings settings,
        HttpClient client,
        TimeProvider time
    )
    {
        Name = name;
        _settings = settings;
        _client = client;
        _time = time;
    }

    public void Dispose() => _client.Dispose();

    public async Task DeliverAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(alert);
        string id = MessageId(alert);
        byte[] body = Payload(alert, id);
        // A retry reuses the id and takes a fresh timestamp and signature.
        long timestamp = _time.GetUtcNow().ToUnixTimeSeconds();
        using HttpRequestMessage request = new(
            HttpMethod.Post,
            _settings.Endpoint
        )
        {
            Content = new ByteArrayContent(body),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(
            "application/json"
        );
        request.Headers.TryAddWithoutValidation("webhook-id", id);
        request.Headers.TryAddWithoutValidation(
            "webhook-timestamp",
            timestamp.ToString(CultureInfo.InvariantCulture)
        );
        request.Headers.TryAddWithoutValidation(
            "webhook-signature",
            StandardWebhookSigner.SignatureHeader(
                _settings.Keys,
                id,
                timestamp,
                body
            )
        );
        request.Headers.UserAgent.ParseAdd(
            "Tasselli-Detection/" + TasselliVersion
        );
        HttpResponseMessage response;
        try
        {
            response = await _client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken
            );
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            throw new AlertDeliveryRetryException(null, null);
        }
        catch (HttpRequestException)
        {
            throw new AlertDeliveryRetryException(null, null);
        }
        using (response)
        {
            Classify(response);
        }
    }

    // The id of a message: stable across retries of one alert, different for
    // an update (which shares the alert's id) and for each later update.
    internal static string MessageId(SecurityAlert alert)
    {
        if (!alert.Update)
        {
            return "msg_" + alert.Id.ToString("N");
        }
        byte[] hash = SHA256.HashData(
            Encoding.UTF8.GetBytes(
                alert.Id.ToString("N")
                    + ":update:"
                    + alert.Count.ToString(CultureInfo.InvariantCulture)
                    + ":"
                    + alert.LastSeenAt.UtcTicks.ToString(
                        CultureInfo.InvariantCulture
                    )
            )
        );
        return "msg_" + Convert.ToHexStringLower(hash.AsSpan(0, 16));
    }

    internal byte[] Payload(SecurityAlert alert, string id)
    {
        using MemoryStream stream = new();
        using (Utf8JsonWriter json = new(stream))
        {
            json.WriteStartObject();
            json.WriteString("id", id);
            json.WriteString("alertId", alert.Id.ToString("D"));
            json.WriteBoolean("update", alert.Update);
            json.WriteString("type", AlertType);
            json.WriteString("rule", alert.Rule);
            json.WriteString("severity", alert.Severity.ToString());
            json.WriteString("firstSeenAt", alert.FirstSeenAt.UtcDateTime);
            json.WriteString("lastSeenAt", alert.LastSeenAt.UtcDateTime);
            json.WriteNumber("count", alert.Count);
            json.WriteString("placement", alert.PlacementKey);
            if (
                _settings.IncludeSourceAddress
                && alert.SourceAddress is not null
            )
            {
                json.WriteString("source", alert.SourceAddress);
            }
            if (alert.Detail is not null)
            {
                json.WriteString("detail", alert.Detail);
            }
            json.WriteBoolean("drill", alert.Drill);
            if (alert.DrillRunId is { } run)
            {
                json.WriteString("drillRunId", run.ToString("D"));
            }
            json.WriteString("tasselliVersion", TasselliVersion);
            json.WriteEndObject();
        }
        return stream.ToArray();
    }

    private void Classify(HttpResponseMessage response)
    {
        int status = (int)response.StatusCode;
        if (status is >= 200 and < 300)
        {
            return;
        }
        if (status is 408 or 429 or >= 500)
        {
            throw new AlertDeliveryRetryException(RetryAfter(response), status);
        }
        throw new InvalidOperationException(
            status is >= 300 and < 400
                ? "The webhook endpoint answered a redirect, which is not followed."
                : "The webhook endpoint refused the alert with status "
                    + status.ToString(CultureInfo.InvariantCulture)
                    + "."
        );
    }

    private TimeSpan? RetryAfter(HttpResponseMessage response)
    {
        RetryConditionHeaderValue? header = response.Headers.RetryAfter;
        TimeSpan? wait = header?.Delta
            ?? (header?.Date is { } date ? date - _time.GetUtcNow() : null);
        if (wait is not { } value)
        {
            return null;
        }
        return value < TimeSpan.Zero ? TimeSpan.Zero
            : value > MaxRetryAfter ? MaxRetryAfter
            : value;
    }

    private static string ReadVersion()
    {
        string? version = typeof(WebhookAlertSink)
            .Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (string.IsNullOrEmpty(version))
        {
            return "0";
        }
        int plus = version.IndexOf('+', StringComparison.Ordinal);
        return plus < 0 ? version : version[..plus];
    }
}
