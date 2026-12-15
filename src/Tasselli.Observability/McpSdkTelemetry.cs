using System.Diagnostics;
using OpenTelemetry;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

namespace Tasselli.Observability;

// The MCP SDK names its spans "{method} {target}" and tags them and its
// metrics with the tool name, prompt name, resource URI and request id the
// caller sent, and puts exception messages or tool output in the status.
// These hooks keep only bounded values before any exporter runs. Its logs
// carry the same text at every level, the client name and version included,
// so the OTLP copy keeps only the category, level and event id.
internal static class McpSdkTelemetry
{
    internal const string LogCategory = "ModelContextProtocol";
    internal const string Other = "_OTHER";
    internal const string UnknownTool = "unknown";

    // The span tags kept; the values of the first two and of the protocol
    // version are mapped below.
    internal static readonly string[] SpanTags =
    [
        "mcp.method.name",
        "gen_ai.tool.name",
        "gen_ai.operation.name",
        "mcp.protocol.version",
        "network.transport",
        "network.protocol.name",
        "error.type",
        "rpc.response.status_code",
    ];

    // A view cannot map values, so the method and tool names and the protocol
    // version leave the metrics: an unknown method is recorded with the
    // caller's text.
    internal static readonly string[] MetricTags =
    [
        "gen_ai.operation.name",
        "network.transport",
        "network.protocol.name",
        "error.type",
        "rpc.response.status_code",
    ];

    // The tools Tasselli serves (Tasselli.Mcp ProgressiveMcpTools).
    private static readonly HashSet<string> Tools = new(StringComparer.Ordinal)
    {
        "search_tools",
        "call_tool",
    };

    // The protocol versions of ModelContextProtocol 2.4.0
    // (McpProtocolVersions.SupportedProtocolVersions).
    private static readonly HashSet<string> Versions = new(
        StringComparer.Ordinal
    )
    {
        "2024-11-05",
        "2025-03-26",
        "2025-06-18",
        "2025-11-25",
        "2026-07-28",
    };

    // The methods of ModelContextProtocol 2.4.0 (RequestMethods and
    // NotificationMethods).
    private static readonly HashSet<string> Methods = new(
        StringComparer.Ordinal
    )
    {
        "tools/list",
        "tools/call",
        "prompts/list",
        "prompts/get",
        "resources/list",
        "resources/read",
        "resources/templates/list",
        "resources/subscribe",
        "resources/unsubscribe",
        "roots/list",
        "ping",
        "logging/setLevel",
        "completion/complete",
        "sampling/createMessage",
        "elicitation/create",
        "initialize",
        "server/discover",
        "subscriptions/listen",
        "notifications/tools/list_changed",
        "notifications/prompts/list_changed",
        "notifications/resources/list_changed",
        "notifications/resources/updated",
        "notifications/roots/list_changed",
        "notifications/message",
        "notifications/elicitation/complete",
        "notifications/initialized",
        "notifications/progress",
        "notifications/cancelled",
        "notifications/subscriptions/acknowledged",
    };

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The tracer provider owns and disposes its processors."
    )]
    public static void ConfigureTracing(TracerProviderBuilder tracing) =>
        tracing.AddProcessor(new McpSdkSpanFilter());

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The logger provider owns and disposes its processors."
    )]
    public static void ConfigureLogging(OpenTelemetryLoggerOptions logging) =>
        logging.AddProcessor(new McpSdkLogFilter());

    public static void ConfigureMetrics(MeterProviderBuilder metrics) =>
        metrics.AddView(instrument =>
            string.Equals(
                instrument.Meter.Name,
                TelemetryNames.McpSdk,
                StringComparison.OrdinalIgnoreCase
            )
                ? new MetricStreamConfiguration { TagKeys = MetricTags }
                : null
        );

    private sealed class McpSdkLogFilter : BaseProcessor<LogRecord>
    {
        public override void OnEnd(LogRecord data)
        {
            if (
                data.CategoryName is not { } category
                || !category.StartsWith(
                    LogCategory,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                return;
            }
            data.Body = null;
            data.FormattedMessage = null;
            data.Attributes = null;
            data.Exception = null;
        }
    }

    private sealed class McpSdkSpanFilter : BaseProcessor<Activity>
    {
        public override void OnEnd(Activity data)
        {
            if (
                !string.Equals(
                    data.Source.Name,
                    TelemetryNames.McpSdk,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                return;
            }
            string method = Bounded(data, "mcp.method.name", Methods, Other);
            string? tool = data.GetTagItem("gen_ai.tool.name") is null
                ? null
                : Bounded(data, "gen_ai.tool.name", Tools, UnknownTool);
            string? version = data.GetTagItem("mcp.protocol.version") is null
                ? null
                : Bounded(data, "mcp.protocol.version", Versions, Other);
            List<string>? remove = null;
            foreach (KeyValuePair<string, object?> tag in data.TagObjects)
            {
                if (Array.IndexOf(SpanTags, tag.Key) < 0)
                {
                    (remove ??= []).Add(tag.Key);
                }
            }
            foreach (string key in remove ?? [])
            {
                Remove(data, key);
            }
            Replace(data, "mcp.method.name", method);
            if (tool is not null)
            {
                Replace(data, "gen_ai.tool.name", tool);
            }
            if (version is not null)
            {
                Replace(data, "mcp.protocol.version", version);
            }
            if (data.Status == ActivityStatusCode.Error)
            {
                data.SetStatus(ActivityStatusCode.Error, null);
            }
            foreach (ActivityEvent e in data.Events)
            {
                if (e.Name == "exception")
                {
                    // An event cannot be removed: hide the span instead.
                    data.ActivityTraceFlags &= ~ActivityTraceFlags.Recorded;
                    break;
                }
            }
            data.DisplayName = tool is null ? method : method + " " + tool;
        }

        private static string Bounded(
            Activity data,
            string key,
            HashSet<string> known,
            string fallback
        ) =>
            data.GetTagItem(key) is string value && known.Contains(value)
                ? value
                : fallback;

        // The SDK adds tags with AddTag, which allows the same key twice.
        private static void Remove(Activity data, string key)
        {
            while (data.TagObjects.Any(x => x.Key == key))
            {
                data.SetTag(key, null);
            }
        }

        private static void Replace(Activity data, string key, string value)
        {
            Remove(data, key);
            data.SetTag(key, value);
        }
    }
}
