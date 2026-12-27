using System.Diagnostics.Metrics;

namespace Tasselli.Workflows.EntityFrameworkCore;

// Every instrument of the "Tasselli.Workflows" meter. Tags never carry a scope, a kind or a person.
internal static class WorkflowTelemetry
{
    public const string Notify = "notify";
    public const string Mail = "mail";

    private static readonly Meter Meter = new("Tasselli.Workflows");

    private static readonly Counter<long> Skipped = Meter.CreateCounter<long>(
        "tasselli.workflows.recipients.skipped",
        description: "Fields of a recipient that were empty, or held an address that the mail outbox refuses, when a move ran, by effect: notify or mail."
    );

    public static void Skip(string effect) =>
        Skipped.Add(1, new KeyValuePair<string, object?>("effect", effect));
}
