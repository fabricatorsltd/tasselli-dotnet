using Tasselli.Application.Mailing;
using Tasselli.Mailing;

namespace Tasselli.Integrations.Tests;

public sealed class MailboxDownloadTests
{
    [Fact]
    public async Task ExactlyTheMaximumIsReadInAnyWay()
    {
        byte[] bytes = [1, 2, 3, 4, 5];
        await using (MailboxDownload file = await OpenAsync(new(bytes), 5))
        {
            using var copy = new MemoryStream();
            await file.Content.CopyToAsync(copy);
            Assert.Equal(bytes, copy.ToArray());
        }
        await using (MailboxDownload file = await OpenAsync(new(bytes), 5))
        {
            // A library that reads synchronously.
            byte[] buffer = new byte[10];
            Assert.Equal(5, file.Content.ReadAtLeast(buffer, 10, false));
            Assert.Equal(bytes, buffer[..5]);
        }
    }

    [Fact]
    public async Task OneByteMoreFailsAndKeepsFailing()
    {
        await using MailboxDownload file = await OpenAsync(
            new([1, 2, 3, 4, 5]),
            4
        );
        byte[] buffer = new byte[2];
        await file.Content.ReadExactlyAsync(buffer);
        await file.Content.ReadExactlyAsync(buffer);
        for (int attempt = 0; attempt < 2; attempt++)
        {
            MailboxReadException error =
                await Assert.ThrowsAsync<MailboxReadException>(() =>
                    file.Content.ReadAsync(buffer).AsTask()
                );
            Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        }
    }

    [Fact]
    public async Task ASilentServerEndsTheDownload()
    {
        await using var silent = new SlowStream(Timeout.InfiniteTimeSpan);
        await using MailboxDownload file = await OpenAsync(
            silent,
            MailboxTimeouts.Default with
            {
                Idle = TimeSpan.FromMilliseconds(50),
            }
        );
        await TimesOutAsync(file);
    }

    [Fact]
    public async Task ASlowServerEndsTheDownloadToo()
    {
        var clock = new StepClock();
        // A byte every 20 seconds. The deadline of the call is over with the
        // second one, long before the download is.
        await using var slow = new SteadyStream(
            clock,
            TimeSpan.FromSeconds(20)
        );
        await using MailboxDownload file = await OpenAsync(
            () => new(slow),
            MailboxDownload.MaximumBytes,
            MailboxTimeouts.Default,
            clock
        );
        await TimesOutAsync(file);
        Assert.Equal(30, slow.Reads);
    }

    [Fact]
    public async Task ADownloadNobodyReadsOrDisposesEndsWithItsTime()
    {
        var clock = new StepClock();
        await using var connection = new Connection();
        await using MailboxDownload file = await OpenAsync(
            () => new(new MemoryStream([1]), connection),
            1,
            MailboxTimeouts.Default,
            clock
        );
        clock.Advance(TimeSpan.FromSeconds(599));
        Assert.Equal(0, connection.Closed);
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(1, connection.Closed);
        await TimesOutAsync(file);
        await file.DisposeAsync();
        Assert.Equal(1, connection.Closed);
    }

    [Fact]
    public async Task ADownloadIsNotClosedUnderARunningRead()
    {
        var clock = new StepClock();
        await using var connection = new Connection();
        await using var slow = new ActiveStream { Deaf = true };
        await using MailboxDownload file = await OpenAsync(
            () => new(slow, connection),
            MailboxDownload.MaximumBytes,
            MailboxTimeouts.Default,
            clock
        );
        Task<int> read = file.Content.ReadAsync(new byte[1]).AsTask();
        clock.Advance(MailboxTimeouts.Default.Download);
        Assert.Equal(0, connection.Closed);
        slow.Answer.SetResult(1);
        Assert.Equal(1, await read);
        Assert.Equal(1, connection.Closed);
        await TimesOutAsync(file);
    }

    [Fact]
    public async Task ADisposedDownloadLeavesNoTimer()
    {
        var clock = new StepClock();
        MailboxDownload file = await OpenAsync(
            () => new(new MemoryStream([1])),
            1,
            MailboxTimeouts.Default,
            clock
        );
        Assert.Equal(1, clock.Timers);
        await file.DisposeAsync();
        Assert.Equal(0, clock.Timers);
    }

    [Fact]
    public async Task ASlowReadGoesOnWhileBytesArriveAndNotPastTheTimeInAll()
    {
        var clock = new StepClock();
        await using var slow = new ActiveStream();
        await using MailboxDownload file = await OpenAsync(
            () => new(slow),
            MailboxDownload.MaximumBytes,
            MailboxTimeouts.Default,
            clock
        );
        Task<int> read = file.Content.ReadAsync(new byte[1]).AsTask();
        // Never 30 seconds without a byte, but one read of 9 minutes.
        for (int second = 0; second < 540; second += 20)
        {
            clock.Advance(TimeSpan.FromSeconds(20));
            Assert.False(read.IsCompleted);
            slow.Received!();
        }
        slow.Answer.SetResult(1);
        Assert.Equal(1, await read);
        Assert.Null(slow.Received);

        slow.Answer = new();
        read = file.Content.ReadAsync(new byte[1]).AsTask();
        clock.Advance(TimeSpan.FromSeconds(25));
        slow.Received!();
        clock.Advance(TimeSpan.FromSeconds(25));
        slow.Received!();
        clock.Advance(TimeSpan.FromSeconds(10));
        MailboxReadException error =
            await Assert.ThrowsAsync<MailboxReadException>(() =>
                read.WaitAsync(TimeSpan.FromSeconds(10))
            );
        Assert.Equal(MailTransportCause.Timeout, error.Diagnostics!.Cause);
    }

    [Fact]
    public async Task AnErrorOfTheNetworkArrivesWithoutItsText()
    {
        await using var broken = new SlowStream(
            TimeSpan.Zero,
            new IOException("canary")
        );
        await using MailboxDownload file = await OpenAsync(
            broken,
            MailboxTimeouts.Default
        );
        MailboxReadException error =
            await Assert.ThrowsAsync<MailboxReadException>(() =>
                file.Content.CopyToAsync(Stream.Null)
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(MailTransportCause.Io, error.Diagnostics!.Cause);
        Assert.DoesNotContain(
            "canary",
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ACancelledReadIsNotAFailureAndCanGoOn()
    {
        await using MailboxDownload file = await OpenAsync(new([1]), 1);
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            file.Content.ReadAsync(new byte[1], stop.Token).AsTask()
        );
        Assert.Equal(1, await file.Content.ReadAsync(new byte[1]));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheConnectionIsClosedOnceWithTheDownloadOrItsStream(
        bool stream
    )
    {
        await using var connection = new Connection();
        await using MailboxDownload file = await OpenAsync(
            () => new(new MemoryStream([1]), connection),
            1,
            MailboxTimeouts.Default
        );
        if (stream)
        {
            Close(file.Content);
        }
        else
        {
            await file.DisposeAsync();
        }
        Assert.Equal(1, connection.Closed);
        await file.DisposeAsync();
        Assert.Equal(1, connection.Closed);
        await Assert.ThrowsAsync<ObjectDisposedException>(() =>
            file.Content.ReadAsync(new byte[1]).AsTask()
        );
    }

    // As a synchronous library does.
    private static void Close(Stream stream) => stream.Dispose();

    private static async Task TimesOutAsync(MailboxDownload file)
    {
        MailboxReadException error =
            await Assert.ThrowsAsync<MailboxReadException>(() =>
                file
                    .Content.CopyToAsync(Stream.Null)
                    // Without the limit it would go on.
                    .WaitAsync(TimeSpan.FromSeconds(10))
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(MailTransportCause.Timeout, error.Diagnostics!.Cause);
    }

    private static Task<MailboxDownload> OpenAsync(
        MemoryStream content,
        long maximumBytes
    ) => OpenAsync(() => new(content), maximumBytes, MailboxTimeouts.Default);

    private static Task<MailboxDownload> OpenAsync(
        SlowStream content,
        MailboxTimeouts timeouts
    ) => OpenAsync(() => new(content), MailboxDownload.MaximumBytes, timeouts);

    private static async Task<MailboxDownload> OpenAsync(
        Func<MailboxDownload> download,
        long maximumBytes,
        MailboxTimeouts timeouts,
        TimeProvider? clock = null
    ) =>
        (
            await new StubMailboxReader { Download = download }
                .Reader(timeouts: timeouts, clock: clock)
                .OpenAttachmentAsync(
                    "fixture",
                    null,
                    StubMailboxReader.Key,
                    "1",
                    maximumBytes
                )
        )!;

    private sealed class Connection : IAsyncDisposable
    {
        public int Closed { get; private set; }

        public ValueTask DisposeAsync()
        {
            Closed++;
            return ValueTask.CompletedTask;
        }
    }

    // Answers a read when the test says so, and reports bytes before that.
    private sealed class ActiveStream : MemoryStream, IMailboxDownloadActivity
    {
        public Action? Received { get; set; }
        public TaskCompletionSource<int> Answer { get; set; } = new();

        /// <summary>Ignores that a read was cancelled.</summary>
        public bool Deaf { get; init; }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default
        ) =>
            await Answer.Task.WaitAsync(
                Deaf ? CancellationToken.None : cancellationToken
            );
    }

    // One byte a read, each after the same time, without an end.
    private sealed class SteadyStream(StepClock clock, TimeSpan pause)
        : MemoryStream
    {
        public int Reads { get; private set; }

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default
        )
        {
            clock.Advance(pause);
            Reads++;
            return ValueTask.FromResult(1);
        }
    }

    // One byte after each pause, without an end, or an error.
    private sealed class SlowStream(TimeSpan pause, Exception? error = null)
        : MemoryStream
    {
        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default
        )
        {
            await Task.Delay(pause, cancellationToken);
            return error is null ? 1 : throw error;
        }
    }
}
