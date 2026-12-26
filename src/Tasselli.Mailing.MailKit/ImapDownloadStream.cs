using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

/// <summary>
/// The decoded bytes of one section, asked for in ranges as they are read. It
/// owns the connection. After a failure or a cancelled read the connection is
/// gone, and every later read fails.
/// </summary>
internal sealed class ImapDownloadStream(
    ImapMailbox mailbox,
    uint uid,
    string? number,
    ImapSection section,
    long maximumBytes
) : Stream, IMailboxDownloadActivity
{
    // Quoted-printable takes three characters for a byte, and line ends. A
    // section that goes on far beyond that holds nothing the caller will see.
    private readonly long _maximumEncodedBytes =
        maximumBytes * 4 + ImapSession.RangeBytes;

    private ReadOnlyMemory<byte> _ready;

    public Action? Received
    {
        get => mailbox.Session.Received;
        set => mailbox.Session.Received = value;
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public Task BeginAsync(CancellationToken cancellationToken) =>
        NextAsync(cancellationToken);

    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default
    )
    {
        // A range can decode to nothing, such as one of line ends alone.
        while (_ready.IsEmpty && !section.Ended)
        {
            await NextAsync(cancellationToken);
        }
        int length = Math.Min(buffer.Length, _ready.Length);
        _ready[..length].CopyTo(buffer);
        _ready = _ready[length..];
        return length;
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken
    ) => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException();

    public override void Flush() { }

    public override long Seek(long offset, SeekOrigin origin) =>
        throw new NotSupportedException();

    public override void SetLength(long value) =>
        throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException();

    public override async ValueTask DisposeAsync()
    {
        await mailbox.DisposeAsync();
        await base.DisposeAsync();
    }

    private async Task NextAsync(CancellationToken cancellationToken)
    {
        if (section.Offset > _maximumEncodedBytes)
        {
            throw new MailboxReadException(MailFailure.MessageTooLarge);
        }
        // The caller has its own limit of time without a byte.
        byte[] range;
        try
        {
            range = await mailbox.Session.RangeAsync(
                uid,
                number,
                section.Offset,
                null,
                cancellationToken
            ) ?? throw ImapFailures.Protocol();
        }
        catch (ImapFolderReplacedException)
        {
            // Half of a file cannot be null any more.
            throw ImapFailures.Protocol();
        }
        _ready = section.Take(range);
    }
}
