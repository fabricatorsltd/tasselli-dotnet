using Fabricators.Application.Mailing;
using MimeKit;

namespace Fabricators.Mailing;

/// <summary>Counts the exact selected MIME representation without buffering it.</summary>
public static class MailMimeSize
{
    public static async Task<long> MeasureAsync(
        MimeMessage message,
        FormatOptions format,
        MailSizeLimit limit,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(format);
        RequireFits(0, limit);
        using var counter = new CountingStream(limit);
        await message.WriteToAsync(format, counter, cancellationToken);
        return counter.Length;
    }

    public static void RequireFits(long bytes, MailSizeLimit limit)
    {
        ArgumentNullException.ThrowIfNull(limit);
        if (limit.MaximumBytes <= 0 || !Enum.IsDefined(limit.Kind) || bytes < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(limit));
        }
        if (bytes > limit.MaximumBytes)
        {
            throw new MailSubmissionException(MailFailure.MessageTooLarge)
            {
                SizeViolation = new(limit.Kind, limit.MaximumBytes, bytes),
            };
        }
    }

    private sealed class CountingStream(MailSizeLimit limit) : Stream
    {
        private long _length;

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _length;
        public override long Position
        {
            get => _length;
            set => throw new NotSupportedException();
        }

        public override void Flush() { }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.CompletedTask;
        }

        public override void Write(byte[] buffer, int offset, int count) =>
            Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            long next = checked(_length + buffer.Length);
            RequireFits(next, limit);
            _length = next;
        }

        public override Task WriteAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer, offset, count);
            return Task.CompletedTask;
        }

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) =>
            throw new NotSupportedException();
    }
}
