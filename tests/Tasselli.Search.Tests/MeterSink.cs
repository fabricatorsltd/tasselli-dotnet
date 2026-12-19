using System.Collections.Concurrent;
using System.Diagnostics.Metrics;

namespace Tasselli.Search.Tests;

// Every measurement of the Tasselli.Search and Tasselli.Usage meters, with
// its tags, while the sink lives. The meters are process-wide, so a test
// reads only the instruments it asks for.
internal sealed class MeterSink : IDisposable
{
    private readonly MeterListener _listener = new();

    public ConcurrentQueue<(
        string Instrument,
        double Value,
        Dictionary<string, string?> Tags
    )> Measurements { get; } = [];

    // Every tag key and value of every measurement, to look for a value.
    public string Everything =>
        string.Join(
            '\n',
            Measurements.SelectMany(item =>
                item.Tags.Select(tag => tag.Key + "=" + tag.Value)
            )
        );

    public MeterSink()
    {
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name is "Tasselli.Search" or "Tasselli.Usage")
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>(Record);
        _listener.SetMeasurementEventCallback<double>(Record);
        _listener.Start();
    }

    public int Count(
        string instrument,
        params (string Key, string Value)[] tags
    ) =>
        (int)
            Measurements
                .Where(item =>
                    item.Instrument == instrument
                    && tags.All(tag =>
                        item.Tags.TryGetValue(tag.Key, out string? value)
                        && value == tag.Value
                    )
                )
                .Sum(item => item.Value);

    public void Dispose() => _listener.Dispose();

    private void Record<T>(
        Instrument instrument,
        T value,
        ReadOnlySpan<KeyValuePair<string, object?>> tags,
        object? state
    )
        where T : struct
    {
        Dictionary<string, string?> copy = [];
        foreach (KeyValuePair<string, object?> tag in tags)
        {
            copy[tag.Key] = tag.Value?.ToString();
        }
        Measurements.Enqueue(
            (
                instrument.Name,
                Convert.ToDouble(
                    value,
                    System.Globalization.CultureInfo.InvariantCulture
                ),
                copy
            )
        );
    }
}
