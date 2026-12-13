using System.Diagnostics.Metrics;

namespace Tasselli.Integrations.Tests;

// Records the tasselli.access measurements made in the async flow that
// created it, so tests running in parallel never count each other's. A
// listener callback runs on the recording thread; a host request reaches it
// only when the host preserves the execution context.
internal sealed class AccessMetrics : IDisposable
{
    private static readonly AsyncLocal<AccessMetrics?> Current = new();

    private readonly MeterListener _listener = new();
    private readonly List<(string Name, string Tags)> _seen = [];
    private readonly Dictionary<string, string?> _descriptions = [];

    public (string Name, string Tags)[] Seen
    {
        get
        {
            lock (_seen)
            {
                return [.. _seen];
            }
        }
    }

    public AccessMetrics()
    {
        Current.Value = this;
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Authentication"
                && instrument.Name.StartsWith(
                    "tasselli.access.",
                    StringComparison.Ordinal
                )
            )
            {
                lock (_descriptions)
                {
                    _descriptions[instrument.Name] = instrument.Description;
                }
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, _) =>
            {
                if (!ReferenceEquals(Current.Value, this))
                {
                    return;
                }
                string text = string.Join(
                    ",",
                    tags.ToArray().Select(tag => tag.Key + "=" + tag.Value)
                );
                lock (_seen)
                {
                    _seen.Add((instrument.Name, text));
                }
            }
        );
        _listener.Start();
    }

    public string? Description(string name)
    {
        lock (_descriptions)
        {
            return _descriptions[name];
        }
    }

    public void Dispose()
    {
        Current.Value = null;
        _listener.Dispose();
    }
}
