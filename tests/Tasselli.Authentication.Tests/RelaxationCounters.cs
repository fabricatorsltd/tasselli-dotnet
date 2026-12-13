using System.Collections.Concurrent;
using System.Diagnostics.Metrics;

namespace Tasselli.Integrations.Tests;

// The relaxation and audit error measurements of the process, for the
// tests of the AccessMetricsCollection, which run alone.
internal sealed class RelaxationCounters : IDisposable
{
    internal const string Relaxations = "tasselli.access.relaxations";
    internal const string AuditErrors = "tasselli.access.audit.errors";

    private readonly MeterListener _listener = new();
    private readonly ConcurrentQueue<string> _seen = new();

    public RelaxationCounters()
    {
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Name is Relaxations or AuditErrors)
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, _) =>
            {
                string text = string.Join(
                    ",",
                    tags.ToArray().Select(tag => tag.Key + "=" + tag.Value)
                );
                for (long index = 0; index < value; index++)
                {
                    _seen.Enqueue(instrument.Name + "|" + text);
                }
            }
        );
        _listener.Start();
    }

    // How many times the instrument counted exactly these tags.
    public int Count(string instrument, string tags) =>
        _seen.Count(entry => entry == instrument + "|" + tags);

    public void Dispose() => _listener.Dispose();
}
