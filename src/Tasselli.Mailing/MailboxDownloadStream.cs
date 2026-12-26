using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>
/// The content of a download with its limits: the bytes counted as they
/// arrive, the time without a byte and the time in all. After a failure every
/// read fails the same way. Disposing it disposes the download.
/// </summary>
internal sealed class MailboxDownloadStream(
    MailboxDownload download,
    MailProvider provider,
    long maximumBytes,
    MailboxTimeouts timeouts,
    TimeProvider clock
) : Stream
{
    private readonly long _opened = clock.GetTimestamp();
    private long _remaining = maximumBytes;
    private MailboxReadException? _failure;
    private int _disposed;

    public override bool CanRead => _disposed == 0;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default
    )
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        if (_failure is { } earlier)
        {
            throw Again(earlier);
        }
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            int read = await ReceiveAsync(buffer, cancellationToken);
            MailboxTelemetry.Received(provider, read);
            // One byte more than allowed is asked for, to tell the end of a
            // file from one that goes on.
            return read <= _remaining
                ? Count(read)
                : throw new MailboxReadException(MailFailure.MessageTooLarge);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
            when (MailboxFailures.From(error) is { } failure)
        {
            _failure = failure;
            MailboxTelemetry.Failed(provider, failure.Failure);
            throw Again(failure);
        }
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken
    ) => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    // For a library that only reads synchronously; the limits hold too.
    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count))
            .AsTask()
            .GetAwaiter()
            .GetResult();

    public override void Flush() { }

    public override long Seek(long offset, SeekOrigin origin) =>
        throw new NotSupportedException();

    public override void SetLength(long value) =>
        throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException();

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            await download.DisposeAsync();
        }
        await base.DisposeAsync();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            download.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
        base.Dispose(disposing);
    }

    private async Task<int> ReceiveAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken
    )
    {
        TimeSpan wait = Wait();
        if (wait <= TimeSpan.Zero)
        {
            throw new TimeoutException();
        }
        using var timer = new CancellationTokenSource(wait, clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            timer.Token
        );
        // One read can wait for many bytes on a slow line, which is not a
        // server without a byte. The time in all stays as it is.
        var activity = download.Content as IMailboxDownloadActivity;
        activity?.Received = () => timer.CancelAfter(Wait());
        try
        {
            return await download.Content.ReadAsync(
                buffer.Length > _remaining + 1
                    ? buffer[..(int)(_remaining + 1)]
                    : buffer,
                linked.Token
            );
        }
        finally
        {
            activity?.Received = null;
        }
    }

    // How long the next byte may take.
    private TimeSpan Wait()
    {
        TimeSpan left = timeouts.Download - clock.GetElapsedTime(_opened);
        return left < TimeSpan.Zero ? TimeSpan.Zero
            : left < timeouts.Idle ? left
            : timeouts.Idle;
    }

    private int Count(int read)
    {
        _remaining -= read;
        return read;
    }

    private static MailboxReadException Again(MailboxReadException failure) =>
        new(failure.Failure, failure.RetryAfter)
        {
            StatusCode = failure.StatusCode,
            Diagnostics = failure.Diagnostics,
            ProviderErrorCode = failure.ProviderErrorCode,
        };
}

/// <summary>The content of a download that says when bytes arrive inside one read.</summary>
internal interface IMailboxDownloadActivity
{
    Action? Received { get; set; }
}

/// <summary>The time for one call, for a download without a byte and for a whole download.</summary>
internal sealed record MailboxTimeouts(
    TimeSpan Call,
    TimeSpan Idle,
    TimeSpan Download
)
{
    public static readonly MailboxTimeouts Default = new(
        TimeSpan.FromSeconds(30),
        TimeSpan.FromSeconds(30),
        TimeSpan.FromMinutes(10)
    );
}
