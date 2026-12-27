using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using System.Text;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// What the fake provider saw of one request: nothing is kept but what the
// assertions read.
internal sealed record SeenRequest(
    HttpMethod Method,
    Uri Uri,
    string Body,
    string? Authorization,
    string? ContentType
)
{
    public Dictionary<string, string> Form =>
        Body.Length == 0
            ? []
            : Body.Split('&')
                .Select(pair => pair.Split('=', 2))
                .ToDictionary(
                    pair => Uri.UnescapeDataString(pair[0]),
                    pair => Uri.UnescapeDataString(pair[1].Replace('+', ' '))
                );
}

// A provider that answers from a function and records every request. It sits
// under the policy handler, so pinning, redirects and the 1 MiB bound are the
// real ones.
internal sealed class RevocationProvider(
    Func<SeenRequest, HttpResponseMessage>? answer = null
) : HttpMessageHandler
{
    private readonly ConcurrentQueue<SeenRequest> _seen = new();

    public IReadOnlyCollection<SeenRequest> Seen => [.. _seen];
    public Func<SeenRequest, HttpResponseMessage> Answer { get; set; } =
        answer ?? (_ => Json(HttpStatusCode.OK, ""));
    public Exception? Failure { get; set; }

    public IReadOnlyCollection<SeenRequest> Revocations =>
        [.. _seen.Where(seen => seen.Method == HttpMethod.Post)];

    internal static HttpResponseMessage Json(
        HttpStatusCode status,
        string body
    ) =>
        new(status)
        {
            Content = new StringContent(
                body,
                Encoding.UTF8,
                "application/json"
            ),
        };

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        var seen = new SeenRequest(
            request.Method,
            request.RequestUri!,
            request.Content is null
                ? ""
                : await request.Content.ReadAsStringAsync(cancellationToken),
            request.Headers.Authorization?.ToString(),
            request.Content?.Headers.ContentType?.MediaType
        );
        _seen.Enqueue(seen);
        return Failure is null ? Answer(seen) : throw Failure;
    }
}

// The revocation counter of one test. The counter is process-wide, so the
// suites that read it share one xunit collection.
// Counts only what its own test measures: the meter is of the process, and
// other tests revoke at the same time.
internal sealed class RevocationMetrics : IDisposable
{
    private static readonly AsyncLocal<RevocationMetrics?> Current = new();

    private readonly MeterListener _listener = new();
    private readonly List<(
        string Strategy,
        string Outcome,
        long Value
    )> _values = [];

    public RevocationMetrics()
    {
        Current.Value = this;
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Authentication"
                && instrument.Name == "tasselli.provider_tokens.revocations"
            )
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>(
            (_, value, tags, _) =>
            {
                if (Current.Value != this)
                {
                    return;
                }
                string strategy = "",
                    outcome = "";
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    switch (tag.Key)
                    {
                        case "strategy":
                            strategy = (string)tag.Value!;
                            break;
                        case "outcome":
                            outcome = (string)tag.Value!;
                            break;
                        default:
                            throw new InvalidOperationException(
                                "Unexpected revocation tag " + tag.Key
                            );
                    }
                }
                lock (_values)
                {
                    _values.Add((strategy, outcome, value));
                }
            }
        );
        _listener.Start();
    }

    public long Count(string strategy, string outcome)
    {
        lock (_values)
        {
            return _values
                .Where(value =>
                    value.Strategy == strategy && value.Outcome == outcome
                )
                .Sum(value => value.Value);
        }
    }

    public long Total()
    {
        lock (_values)
        {
            return _values.Sum(value => value.Value);
        }
    }

    public void Dispose() => _listener.Dispose();
}

internal sealed class RecordingSignalWriter : ISecuritySignalWriter
{
    private readonly ConcurrentQueue<SecuritySignal> _signals = new();

    public IReadOnlyCollection<SecuritySignal> Signals => [.. _signals];

    public bool TryWrite(SecuritySignal signal)
    {
        _signals.Enqueue(signal);
        return true;
    }
}

// A client secret source for fixed providers that counts which member was
// called. A source without a per-client secret leaves the default member.
internal class CountingClientSecretSource(string secret = "web-secret")
    : IOidcClientSecretSource
{
    public List<string> Calls { get; } = [];

    public virtual Task<string> GetAsync(
        string providerId,
        CancellationToken cancellationToken
    )
    {
        Calls.Add("provider:" + providerId);
        return Task.FromResult(secret);
    }
}

internal sealed class PerClientSecretSource
    : CountingClientSecretSource,
        IOidcClientSecretSource
{
    public Task<string> GetAsync(
        string providerId,
        string oauthClientId,
        CancellationToken cancellationToken
    )
    {
        Calls.Add("client:" + providerId + ":" + oauthClientId);
        return Task.FromResult("client-secret");
    }
}

internal sealed class ThrowingClientSecretSource : IOidcClientSecretSource
{
    public int Calls { get; private set; }

    public Task<string> GetAsync(
        string providerId,
        CancellationToken cancellationToken
    )
    {
        Calls++;
        throw new InvalidOperationException("secret store down");
    }
}

internal sealed class ManualTime : TimeProvider
{
    public DateTimeOffset Now { get; set; } =
        new(2026, 12, 17, 12, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => Now;
}
