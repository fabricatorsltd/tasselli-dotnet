using System.Globalization;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

/// <summary>
/// The state of a cursor: the account, its UIDVALIDITY, the highest UID that
/// is done and the last UID of the round. The round is over when both UIDs are
/// the same. Its first bound is kept by the caller.
/// </summary>
internal sealed record ImapPosition(
    string Account,
    uint Epoch,
    uint Done,
    uint Last
)
{
    // The first field is the version of this form.
    private const string Version = "1";

    public string Write() =>
        string.Create(
            CultureInfo.InvariantCulture,
            $"{Version}.{Account}.{Epoch}.{Done}.{Last}"
        );

    public static ImapPosition Parse(string state) =>
        state.Split('.')
            is [Version, { Length: 64 } account, var epoch, var done, var last]
        && Number(epoch) is { } validity and > 0
        && Number(done) is { } finished
        && Number(last) is { } end
        && finished <= end
            ? new(account, validity, finished, end)
            : throw new MailboxReadException(MailFailure.InvalidConfiguration);

    /// <summary>A UID or a UIDVALIDITY as this reader writes it; null for any other text.</summary>
    public static uint? Number(string? text) =>
        uint.TryParse(
            text,
            NumberStyles.None,
            CultureInfo.InvariantCulture,
            out uint number
        )
        && number.ToString(CultureInfo.InvariantCulture) == text
            ? number
            : null;

    public override string ToString() => "[IMAP position]";
}
