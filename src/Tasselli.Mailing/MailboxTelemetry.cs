using System.Diagnostics.Metrics;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

// Instruments of the shared Tasselli.Mailing meter for mailbox reading. Tags
// are enum names; none carries a mailbox, a folder, a connection or a database.
internal static class MailboxTelemetry
{
    private static readonly Meter Meter = new("Tasselli.Mailing");

    private static readonly Counter<long> Calls = Meter.CreateCounter<long>(
        "tasselli.mail.mailbox.calls",
        description: "Mailbox reading calls for a known connection."
    );

    private static readonly Counter<long> Messages = Meter.CreateCounter<long>(
        "tasselli.mail.mailbox.messages",
        description: "Messages listed in the pages read."
    );

    private static readonly Counter<long> Bytes = Meter.CreateCounter<long>(
        "tasselli.mail.mailbox.bytes",
        "By",
        "Bytes read from attachments and original messages."
    );

    private static readonly Counter<long> Failures = Meter.CreateCounter<long>(
        "tasselli.mail.mailbox.failures",
        description: "Mailbox reading calls and downloads that failed, by MailFailure name."
    );

    public static void Called(MailProvider provider) =>
        Calls.Add(1, Tag(provider));

    public static void Listed(MailProvider provider, int count) =>
        Messages.Add(count, Tag(provider));

    public static void Received(MailProvider provider, int count) =>
        Bytes.Add(count, Tag(provider));

    public static void Failed(MailProvider provider, MailFailure failure) =>
        Failures.Add(
            1,
            Tag(provider),
            new KeyValuePair<string, object?>("failure", failure.ToString())
        );

    private static KeyValuePair<string, object?> Tag(MailProvider provider) =>
        new("provider", provider.ToString());
}
