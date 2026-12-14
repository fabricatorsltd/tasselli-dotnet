using System.Diagnostics;

namespace Tasselli.Auditing;

/// <summary>Source "Tasselli.Auditing": the sealing, checkpoint and verification flows. Tags are counts and enum names; never a chain id, partition, database index, tenant or payload.</summary>
internal static class AuditActivities
{
    public static readonly ActivitySource Source = new("Tasselli.Auditing");

    public const string Seal = "tasselli.audit.seal";
    public const string Checkpoint = "tasselli.audit.checkpoint";
    public const string Verify = "tasselli.audit.verify";

    // One span per public verification call. The input is where the chain
    // came from: a source, a bundle or items the caller read.
    public static Activity? StartVerify(string input)
    {
        Activity? activity = Source.StartActivity(Verify);
        activity?.SetTag("tasselli.audit.input", input);
        return activity;
    }

    // The report the caller receives, counts and the first issue kind only.
    public static AuditVerificationReport Tag(
        Activity? activity,
        AuditVerificationReport report
    )
    {
        if (activity is not null)
        {
            activity.SetTag(
                "tasselli.audit.entries_checked",
                report.EntriesChecked
            );
            activity.SetTag(
                "tasselli.audit.checkpoints_verified",
                report.CheckpointsVerified
            );
            activity.SetTag("tasselli.audit.issues", report.Issues.Length);
            if (!report.Issues.IsEmpty)
            {
                activity.SetTag(
                    "tasselli.audit.first_issue",
                    report.Issues[0].Kind.ToString()
                );
            }
        }
        return report;
    }

    // For an exception filter: marks the span failed and lets the exception
    // go on unchanged. No description and no exception event.
    public static bool Fail(Activity? activity, Exception error)
    {
        if (activity is null)
        {
            return false;
        }
        activity.SetStatus(ActivityStatusCode.Error);
        activity.SetTag("error.type", error.GetType().Name);
        return false;
    }
}
