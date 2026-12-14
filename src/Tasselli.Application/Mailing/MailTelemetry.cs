using System.Diagnostics.Metrics;

namespace Tasselli.Application.Mailing;

// The mail meter. Tags are bounded enum names; none carries a database, a
// tenant, a sender, an address, a reference or a file name.
internal static class MailTelemetry
{
    public static readonly Meter Meter = new("Tasselli.Mailing");

    public static readonly Counter<long> OutboxClaimed =
        Meter.CreateCounter<long>(
            "tasselli.mail.outbox.claimed",
            description: "Outbox items claimed for a send attempt."
        );

    public static readonly Counter<long> OutboxCompleted =
        Meter.CreateCounter<long>(
            "tasselli.mail.outbox.completed",
            description: "Outbox items that ended, by the state they ended in."
        );

    public static readonly Counter<long> SenderPaused =
        Meter.CreateCounter<long>(
            "tasselli.mail.outbox.sender_paused",
            description: "Sender pauses set after a failed send."
        );

    public static readonly Counter<long> AttachmentsResolved =
        Meter.CreateCounter<long>(
            "tasselli.mail.attachments.resolved",
            description: "Attachments resolved by reference for a send."
        );

    public static readonly Counter<long> AttachmentsFailed =
        Meter.CreateCounter<long>(
            "tasselli.mail.attachments.failed",
            description: "Attachments that could not be resolved, by MailAttachmentFailure name or Busy."
        );

    public static readonly Histogram<long> AttachmentBytes =
        Meter.CreateHistogram<long>(
            "tasselli.mail.attachments.bytes",
            "By",
            "Size of each attachment resolved for a send."
        );
}
