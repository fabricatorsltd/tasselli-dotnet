namespace Tasselli.Mailing.MailKit;

/// <summary>
/// What a server may send for the command that is running. MailKit reads as
/// much as a server announces and has no limit of its own, so the stream under
/// it, its protocol log and its folder all ask here. Past a limit Exceeded
/// stays true and the connection is useless.
/// </summary>
internal sealed class ImapLimits
{
    // An open parenthesis costs MailKit more than 500 bytes. A page of 200
    // messages with 6 parts each has about 7,000.
    private const int MaximumParentheses = 16_384;

    private long _bytes;
    private long _parentheses;
    private (long Offset, long Length)? _range;

    public bool Exceeded { get; private set; }

    /// <summary>Called whenever bytes of the server arrive.</summary>
    public Action? Received { get; set; }

    /// <summary>
    /// Starts a command. A download of a section has a range and no limit of
    /// parentheses, since its text may hold any number of them.
    /// </summary>
    public void Begin(long bytes, (long Offset, long Length)? range = null)
    {
        _bytes = bytes;
        _parentheses = range is null ? MaximumParentheses : long.MaxValue;
        _range = range;
    }

    // One byte more than allowed is asked for, to notice the excess.
    public int Allow(int wanted) => (int)Math.Min(wanted, _bytes + 1);

    public void Count(int read)
    {
        _bytes -= read;
        Require(_bytes >= 0);
        if (read > 0)
        {
            Received?.Invoke();
        }
    }

    public void CountText(ReadOnlySpan<byte> text)
    {
        _parentheses -= text.Count((byte)'(');
        Require(_parentheses >= 0);
    }

    /// <summary>Refuses a section before its bytes are read, unless it is the range that was asked for.</summary>
    public void RequireRange(long offset, long length) =>
        Require(
            _range is { } range
                && offset == range.Offset
                && length <= range.Length
        );

    // An IOException, which MailKit and SslStream let through unchanged.
    private void Require(bool allowed)
    {
        if (Exceeded || !allowed)
        {
            Exceeded = true;
            throw new IOException("The IMAP server passed a limit.");
        }
    }
}
