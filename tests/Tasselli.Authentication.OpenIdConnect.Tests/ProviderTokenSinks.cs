using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// A sink that records what it was given, and fails on demand.
internal sealed class RecordingTokenSink : IProviderTokenSink
{
    private readonly ConcurrentQueue<ProviderTokens> _received = new();

    public IReadOnlyCollection<ProviderTokens> Received => [.. _received];
    public Exception? Failure { get; set; }
    public Action<ProviderTokens>? OnAccept { get; set; }

    // True when any call was given a token that was already canceled.
    public bool Canceled { get; private set; }

    // Waits until its cancellation token fires, as a sink past its budget.
    public bool Hang { get; set; }

    public Task AcceptAsync(
        ProviderTokens tokens,
        CancellationToken cancellationToken
    )
    {
        Canceled |= cancellationToken.IsCancellationRequested;
        OnAccept?.Invoke(tokens);
        _received.Enqueue(tokens);
        if (Hang)
        {
            return Task.Delay(Timeout.Infinite, cancellationToken);
        }
        return Failure is null
            ? Task.CompletedTask
            : Task.FromException(Failure);
    }
}

// The capture counter of one test: origin, outcome and value of every
// measurement while it lives. The counter is process-wide, so the suites
// that read it share one xunit collection.
internal sealed class CaptureMetrics : IDisposable
{
    private readonly MeterListener _listener = new();
    private readonly List<(
        string Origin,
        string Outcome,
        long Value
    )> _values = [];

    public CaptureMetrics()
    {
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Authentication"
                && instrument.Name == "tasselli.provider_tokens.captures"
            )
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>(
            (_, value, tags, _) =>
            {
                string origin = "",
                    outcome = "";
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    switch (tag.Key)
                    {
                        case "origin":
                            origin = (string)tag.Value!;
                            break;
                        case "outcome":
                            outcome = (string)tag.Value!;
                            break;
                        default:
                            throw new InvalidOperationException(
                                "Unexpected capture tag " + tag.Key
                            );
                    }
                }
                lock (_values)
                {
                    _values.Add((origin, outcome, value));
                }
            }
        );
        _listener.Start();
    }

    public long Count(string origin, string outcome)
    {
        lock (_values)
        {
            return _values
                .Where(value =>
                    value.Origin == origin && value.Outcome == outcome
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
