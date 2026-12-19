using System.Diagnostics;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

namespace Tasselli.Observability;

// Outbound HTTP client telemetry without the destination, behind
// RedactOutboundHttpDestinations.
internal static class OutboundHttpTelemetry
{
    internal const string HttpSourceName = "System.Net.Http";
    internal const string NameResolutionMeterName = "System.Net.NameResolution";

    // The tags an outbound span loses: the destination and the URL.
    internal static readonly string[] RemovedSpanTags =
    [
        "server.address",
        "server.port",
        "network.peer.address",
        "network.peer.port",
        "url.full",
        "http.url",
        "url.query",
        "url.path",
        "http.target",
        "otel.status_description",
    ];

    // The complete set of tags a System.Net.Http metric keeps.
    internal static readonly string[] AllowedMetricTags =
    [
        "http.request.method",
        "http.response.status_code",
        "http.connection.state",
        "network.protocol.version",
        "url.scheme",
        "error.type",
    ];

    private const string ExceptionMessage = "exception.message";
    private const string ExceptionStackTrace = "exception.stacktrace";

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The tracer provider owns and disposes its processors."
    )]
    public static void ConfigureTracing(
        TracerProviderBuilder tracing,
        ObservabilityOptions options
    )
    {
        if (options.RedactOutboundHttpDestinations)
        {
            // Before the exporters the caller adds next. Built with the
            // provider, so its process-wide listener lives and goes with it.
            tracing.AddProcessor(_ => new OutboundHttpSpanFilter());
        }
    }

    public static void ConfigureMetrics(
        MeterProviderBuilder metrics,
        ObservabilityOptions options
    )
    {
        if (!options.RedactOutboundHttpDestinations)
        {
            return;
        }
        metrics.AddView(instrument =>
            instrument.Meter.Name switch
            {
                HttpSourceName => new MetricStreamConfiguration
                {
                    TagKeys = AllowedMetricTags,
                },
                NameResolutionMeterName => MetricStreamConfiguration.Drop,
                _ => null,
            }
        );
    }

    // Removes the destination from outbound HTTP client spans. The exception
    // event that .NET adds to a failed request carries host:port in its
    // message and stack trace; Activity has no way to remove an event, so the
    // listener below replaces both texts with empty ones as the event is
    // created, and the event keeps exception.type.
    private sealed class OutboundHttpSpanFilter : BaseProcessor<Activity>
    {
        private readonly ActivityListener listener;

        public OutboundHttpSpanFilter()
        {
            listener = new ActivityListener
            {
                ShouldListenTo = source => source.Name == HttpSourceName,
                // Neutral: the providers decide what is sampled.
                Sample = (ref _) => ActivitySamplingResult.None,
                ExceptionRecorder = RedactException,
            };
            ActivitySource.AddActivityListener(listener);
        }

        public override void OnEnd(Activity data)
        {
            if (!IsOutbound(data))
            {
                return;
            }
            foreach (string key in RemovedSpanTags)
            {
                if (data.GetTagItem(key) is not null)
                {
                    data.SetTag(key, null);
                }
            }
            if (!string.IsNullOrEmpty(data.StatusDescription))
            {
                data.SetStatus(data.Status);
            }
            // An exception event that kept its text, added before the
            // listener or by other code, hides the span from the exporters
            // that run after this processor.
            if (CarriesExceptionText(data))
            {
                data.ActivityTraceFlags &= ~ActivityTraceFlags.Recorded;
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                listener.Dispose();
            }
            base.Dispose(disposing);
        }

        private static bool IsOutbound(Activity data) =>
            data.Kind == ActivityKind.Client
            && data.Source.Name == HttpSourceName;

        private static void RedactException(
            Activity activity,
            Exception exception,
            ref TagList tags
        )
        {
            if (!IsOutbound(activity))
            {
                return;
            }
            var kept = new TagList();
            foreach (KeyValuePair<string, object?> tag in tags)
            {
                if (tag.Key is not (ExceptionMessage or ExceptionStackTrace))
                {
                    kept.Add(tag);
                }
            }
            // Present, so Activity does not add the exception's own texts.
            kept.Add(ExceptionMessage, "");
            kept.Add(ExceptionStackTrace, "");
            tags = kept;
        }

        private static bool CarriesExceptionText(Activity data)
        {
            foreach (ActivityEvent e in data.Events)
            {
                if (e.Name != "exception")
                {
                    continue;
                }
                foreach (KeyValuePair<string, object?> tag in e.Tags)
                {
                    if (
                        tag.Key is ExceptionMessage or ExceptionStackTrace
                        && tag.Value is string { Length: > 0 }
                    )
                    {
                        return true;
                    }
                }
            }
            return false;
        }
    }
}
