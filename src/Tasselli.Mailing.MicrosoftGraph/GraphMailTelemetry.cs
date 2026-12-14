using System.Diagnostics.Metrics;

namespace Tasselli.Mailing.MicrosoftGraph;

// Instruments of the shared Tasselli.Mailing meter that only the Graph large
// flow reports; tags are bounded enum names.
internal static class GraphMailTelemetry
{
    private static readonly Meter Meter = new("Tasselli.Mailing");

    public static readonly Counter<long> LargeMessages =
        Meter.CreateCounter<long>(
            "tasselli.mail.graph.large_messages",
            description: "Mail sent as a Graph draft with uploaded files, by outcome: Sent, AlreadySent or Failed."
        );

    public static readonly Counter<long> DraftsDeleted =
        Meter.CreateCounter<long>(
            "tasselli.mail.graph.drafts_deleted",
            description: "Graph drafts of earlier or failed attempts that were deleted."
        );
}
