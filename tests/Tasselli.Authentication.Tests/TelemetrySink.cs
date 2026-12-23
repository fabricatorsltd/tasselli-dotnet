using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Integrations.Tests;

// Everything a host can export: every log line and its values, every metric
// tag, every span and its tags, and every signal. The meters and the sources
// are process wide, so a test that uses it runs alone.
internal sealed class TelemetrySink : ILoggerProvider, ISecuritySignalWriter
{
    private const string Counters = "tasselli.device_key_approval.";

    private readonly ConcurrentQueue<string> _texts = new();
    private readonly ConcurrentQueue<string> _values = new();
    private readonly MeterListener _meters = new();
    private readonly ActivityListener _spans;

    public ConcurrentQueue<SecuritySignal> Signals { get; } = new();

    // The approval counters, as "requests step-up" or "outcomes step-up approved".
    public ConcurrentQueue<string> Counted { get; } = new();

    // All that was exported.
    public string[] Texts =>
        [.. _texts, .. _values, .. Signals.Select(signal => signal.ToString())];

    // The single values of tags and of the log properties of Tasselli.
    public string[] Values => [.. _values];

    public TelemetrySink()
    {
        _meters.InstrumentPublished = (instrument, listener) =>
        {
            if (
                instrument.Meter.Name.StartsWith(
                    "Tasselli.",
                    StringComparison.Ordinal
                )
            )
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _meters.SetMeasurementEventCallback<long>(
            (instrument, _, tags, _) => Measured(instrument, tags)
        );
        _meters.SetMeasurementEventCallback<double>(
            (instrument, _, tags, _) => Measured(instrument, tags)
        );
        _meters.Start();
        _spans = new()
        {
            ShouldListenTo = _ => true,
            Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = Stopped,
        };
        ActivitySource.AddActivityListener(_spans);
    }

    public bool TryWrite(SecuritySignal signal)
    {
        Signals.Enqueue(signal);
        return true;
    }

    public ILogger CreateLogger(string categoryName) =>
        new Log(this, categoryName);

    public void Dispose()
    {
        _meters.Dispose();
        _spans.Dispose();
    }

    private void Measured(
        Instrument instrument,
        ReadOnlySpan<KeyValuePair<string, object?>> tags
    )
    {
        string text = "";
        foreach (KeyValuePair<string, object?> tag in tags)
        {
            _values.Enqueue(tag.Value?.ToString() ?? "");
            text += " " + tag.Value;
        }
        if (instrument.Name.StartsWith(Counters, StringComparison.Ordinal))
        {
            Counted.Enqueue(instrument.Name[Counters.Length..] + text);
        }
    }

    private void Stopped(Activity span)
    {
        _texts.Enqueue(span.DisplayName + " " + span.StatusDescription);
        foreach (
            KeyValuePair<string, object?> tag in span.TagObjects.Concat(
                span.Events.SelectMany(item => item.Tags)
            )
        )
        {
            _values.Enqueue(tag.Value?.ToString() ?? "");
        }
    }

    private sealed class Log(TelemetrySink sink, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull
        {
            sink._texts.Enqueue(state.ToString() ?? "");
            return null;
        }

        public bool IsEnabled(LogLevel logLevel) => true;

        void ILogger.Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            sink._texts.Enqueue(formatter(state, exception) + exception);
            if (
                category.StartsWith("Tasselli.", StringComparison.Ordinal)
                && state is IEnumerable<KeyValuePair<string, object?>> values
            )
            {
                foreach (KeyValuePair<string, object?> value in values)
                {
                    sink._values.Enqueue(value.Value?.ToString() ?? "");
                }
            }
        }
    }
}
