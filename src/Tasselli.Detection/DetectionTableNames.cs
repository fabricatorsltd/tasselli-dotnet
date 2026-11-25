namespace Fabricators.Detection;

// The default detection table names. The sealed tables bind their plain
// name, never schema-qualified, into the AES-GCM associated data
// (table || Id), so a sealed value cannot be moved to another table; a
// host that maps a table under another name still seals with these. The
// registry is not sealed this way: its shards bind
// "fab-decoy/1" || ShardId || KeyId || Version.
internal static class DetectionTableNames
{
    public const string Signals = "security_signals";
    public const string Markers = "security_alert_markers";
    public const string Deliveries = "security_alert_deliveries";
    public const string Registry = "security_decoy_registry";
}
