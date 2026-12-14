using System.Collections.Frozen;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Security.Claims;

namespace Tasselli.Mcp;

// Every span source and instrument of "Tasselli.Mcp". The SDK reports its own
// protocol spans and metrics under "Experimental.ModelContextProtocol"; these
// are the dispatch decisions inside them. Tags are a closed set: the tool name
// is a catalog id or "unknown", the caller kind one of four values, the
// outcome one of five, error.type a refusal code or an exception type name.
// A caller-supplied string never becomes a tag, a span name or a log argument.
internal static class McpTelemetry
{
    public const string Name = "Tasselli.Mcp";
    public const string UnknownTool = "unknown";

    public const string ToolTag = "gen_ai.tool.name";
    public const string OperationTag = "gen_ai.operation.name";
    public const string ErrorTag = "error.type";
    public const string CallerKindTag = "tasselli.mcp.caller.kind";
    public const string OutcomeTag = "tasselli.mcp.call.outcome";
    public const string RefusalOperationTag = "tasselli.mcp.operation";
    public const string RefusalReasonTag = "tasselli.mcp.refusal.reason";
    public const string TransportOutcomeTag = "tasselli.mcp.transport.outcome";
    public const string ResultCountTag = "tasselli.mcp.search.result_count";

    public const string Success = "success";
    public const string Refused = "refused";
    public const string Failed = "failed";
    public const string Cancelled = "cancelled";

    public const string CallOperation = "call";
    public const string SearchOperation = "search";
    public const string TransportOperation = "transport";

    public static readonly ActivitySource Activities = new(Name);

    public static readonly Meter Meter = new(Name);

    public static readonly Counter<long> Calls = Meter.CreateCounter<long>(
        "tasselli.mcp.tool.calls",
        "{call}",
        "Tool calls, by catalog tool, caller kind and outcome."
    );

    public static readonly Histogram<double> CallDuration =
        Meter.CreateHistogram<double>(
            "tasselli.mcp.tool.call.duration",
            "s",
            "Time from the start of a tool call to its result or refusal.",
            advice: new InstrumentAdvice<double>
            {
                HistogramBucketBoundaries =
                [
                    0.01,
                    0.02,
                    0.05,
                    0.1,
                    0.2,
                    0.5,
                    1,
                    2,
                    5,
                    10,
                    30,
                    60,
                    120,
                    300,
                ],
            }
        );

    public static readonly Histogram<long> ResultSize =
        Meter.CreateHistogram<long>(
            "tasselli.mcp.tool.result.size",
            "By",
            "UTF-8 size of a tool result, including results refused as too large.",
            advice: new InstrumentAdvice<long>
            {
                // Up to the 262144-byte result limit.
                HistogramBucketBoundaries =
                [
                    256,
                    1024,
                    4096,
                    16384,
                    65536,
                    131072,
                    262144,
                ],
            }
        );

    public static readonly Counter<long> Refusals = Meter.CreateCounter<long>(
        "tasselli.mcp.refusals",
        "{refusal}",
        "Calls, catalog searches and transport requests refused, by operation and reason."
    );

    public static readonly Counter<long> Searches = Meter.CreateCounter<long>(
        "tasselli.mcp.catalog.searches",
        "{search}",
        "Catalog searches, by caller kind and outcome."
    );

    public static readonly Counter<long> TransportRequests =
        Meter.CreateCounter<long>(
            "tasselli.mcp.transport.requests",
            "{request}",
            "Requests to the MCP HTTP endpoint, by caller kind and decision."
        );

    // The refusals a dispatcher raises on purpose. A tool that throws a
    // McpDispatchException with another code is a failure: its code is not
    // bounded by this assembly.
    private static readonly FrozenSet<string> RefusalCodes = new[]
    {
        "Mcp.InvalidArguments",
        "Mcp.ToolUnavailable",
        "Mcp.ContractChanged",
        "Mcp.OperationKeyRequired",
        "Mcp.ResultTooLarge",
        "Mcp.InvalidSearch",
        "Mcp.CatalogChanged",
    }.ToFrozenSet(StringComparer.Ordinal);

    public static bool IsRefusal(string code) => RefusalCodes.Contains(code);

    public static string ErrorType(Exception exception) =>
        exception.GetType().Name;

    public static void RecordCall(
        string tool,
        string kind,
        string outcome,
        string? errorType,
        double seconds
    )
    {
        var tags = new TagList
        {
            { ToolTag, tool },
            { CallerKindTag, kind },
            { OutcomeTag, outcome },
        };
        if (errorType is not null)
        {
            tags.Add(ErrorTag, errorType);
        }
        Calls.Add(1, tags);
        CallDuration.Record(seconds, tags);
        if (outcome == Refused)
        {
            Refusals.Add(
                1,
                new TagList
                {
                    { RefusalOperationTag, CallOperation },
                    { RefusalReasonTag, errorType },
                    { ToolTag, tool },
                    { CallerKindTag, kind },
                }
            );
        }
    }

    public static void RecordSearch(
        string kind,
        string outcome,
        string? errorType
    )
    {
        var tags = new TagList
        {
            { CallerKindTag, kind },
            { OutcomeTag, outcome },
        };
        if (errorType is not null)
        {
            tags.Add(ErrorTag, errorType);
        }
        Searches.Add(1, tags);
        if (outcome == Refused)
        {
            Refusals.Add(
                1,
                new TagList
                {
                    { RefusalOperationTag, SearchOperation },
                    { RefusalReasonTag, errorType },
                    { CallerKindTag, kind },
                }
            );
        }
    }

    public static void RecordTransport(
        string kind,
        string outcome,
        bool refused
    )
    {
        TransportRequests.Add(
            1,
            new TagList
            {
                { CallerKindTag, kind },
                { TransportOutcomeTag, outcome },
            }
        );
        if (refused)
        {
            Refusals.Add(
                1,
                new TagList
                {
                    { RefusalOperationTag, TransportOperation },
                    { RefusalReasonTag, outcome },
                    { CallerKindTag, kind },
                }
            );
        }
    }
}

// The bounded attribution of a call. It reads the principal only: never the
// tenant, the client, the account or the scope key.
internal static class McpCallerKind
{
    public const string Anonymous = "anonymous";
    public const string Session = "session";
    public const string Credential = "credential";
    public const string Other = "other";

    // Claim types written by Tasselli.Authentication.AspNetCore
    // (InteractiveSessionDefaults.SessionIdClaim and
    // CredentialHttpDefaults.IdClaim). This assembly does not reference the
    // authentication packages; a test keeps the strings equal.
    public const string SessionIdClaim = "tasselli:session_id";
    public const string CredentialIdClaim = "tasselli:credential_id";

    public static string Of(ClaimsPrincipal? user)
    {
        if (user is null || !user.Identities.Any(x => x.IsAuthenticated))
        {
            return Anonymous;
        }
        if (user.FindFirst(SessionIdClaim) is not null)
        {
            return Session;
        }
        return user.FindFirst(CredentialIdClaim) is not null
            ? Credential
            : Other;
    }
}
