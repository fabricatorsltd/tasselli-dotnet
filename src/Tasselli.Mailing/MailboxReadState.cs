using System.Globalization;
using System.Text;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>
/// The State of a cursor: the bound of the first round, until that round ends,
/// and the position of the provider reader.
/// </summary>
internal readonly record struct MailboxReadState(
    DateTimeOffset? ReceivedSince,
    string Position
)
{
    // The first field is the version of this form.
    private const string Version = "1";

    public string Write()
    {
        string state = string.Join(
            '|',
            Version,
            ReceivedSince?.UtcTicks.ToString(CultureInfo.InvariantCulture),
            Position
        );
        return IsBounded(state)
            ? state
            : throw new MailboxReadException(MailFailure.Unavailable);
    }

    public static MailboxReadState Parse(string? state)
    {
        if (
            state is not null
            && IsBounded(state)
            && state.Split('|', 3)
                is [Version, var bound, { Length: > 0 } position]
        )
        {
            if (bound.Length == 0)
            {
                return new(null, position);
            }
            if (
                long.TryParse(
                    bound,
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out long ticks
                )
                && ticks <= DateTimeOffset.MaxValue.UtcTicks
            )
            {
                return new(new DateTimeOffset(ticks, TimeSpan.Zero), position);
            }
        }
        throw new MailboxReadException(MailFailure.InvalidConfiguration);
    }

    public override string ToString() => "[mailbox read state]";

    private static bool IsBounded(string state) =>
        Encoding.UTF8.GetByteCount(state)
        <= MailboxReadCursor.MaximumStateBytes;
}
