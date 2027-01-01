namespace Tasselli.Observability;

// Every Tasselli meter and activity source, subscribed always. Their tags
// carry no personal data. A name whose package is not loaded produces
// nothing. The opt-in database source is not listed here.
internal static class TelemetryNames
{
    // The MCP SDK's own source and meter, with the MCP semantic conventions.
    public const string McpSdk = "Experimental.ModelContextProtocol";

    private static readonly string[] Tasselli =
    [
        ObservabilityRegistration.SourceName,
        "Tasselli.Auditing",
        "Tasselli.Authentication",
        "Tasselli.Calendars",
        "Tasselli.Detection",
        "Tasselli.Mailing",
        "Tasselli.Mcp",
        "Tasselli.Notifications",
        "Tasselli.Presence",
        "Tasselli.Push",
        "Tasselli.Realtime",
        "Tasselli.Recovery",
        "Tasselli.Search",
        "Tasselli.Tenancy",
        "Tasselli.Usage",
        "Tasselli.Webhooks",
        "Tasselli.Workflows",
    ];

    public static IReadOnlyList<string> Meters { get; } = [.. Tasselli, McpSdk];

    public static IReadOnlyList<string> Sources { get; } =
    [.. Tasselli, McpSdk];
}
