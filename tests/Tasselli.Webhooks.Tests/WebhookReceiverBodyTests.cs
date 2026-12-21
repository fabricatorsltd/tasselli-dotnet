using System.Security.Cryptography;
using Tasselli.Webhooks.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The receiver's body read on its own: a declared length only sizes the
// buffer, and never decides what is read or refused.
public sealed class WebhookReceiverBodyTests
{
    private const int Maximum = 262_144;

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(1023)]
    [InlineData(1024)]
    [InlineData(1025)]
    [InlineData(16_384)]
    [InlineData(100_000)]
    [InlineData(Maximum)]
    public async Task ABodyIsReadWholeWhateverLengthIsDeclared(int size)
    {
        byte[] body = RandomNumberGenerator.GetBytes(size);
        long?[] lengths =
        [
            size,
            null,
            0,
            size - 1,
            size + 1,
            size / 2,
            Maximum,
            Maximum + 1,
            long.MaxValue,
            -1,
        ];
        foreach (long? declared in lengths)
        {
            foreach (int step in new[] { 700, int.MaxValue })
            {
                using var stream = new SteppedBody(body, step);
                byte[]? read = await WebhookReceiverFilter.ReadAsync(
                    stream,
                    declared,
                    Maximum,
                    default
                );
                Assert.Equal(body, read);
            }
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData(10L)]
    [InlineData((long)Maximum)]
    public async Task ABodyOverTheLimitIsStoppedAtTheLimitPlusOne(
        long? declared
    )
    {
        using var stream = new SteppedBody(new byte[Maximum * 2], int.MaxValue);
        Assert.Null(
            await WebhookReceiverFilter.ReadAsync(
                stream,
                declared,
                Maximum,
                default
            )
        );
        Assert.Equal(Maximum + 1, stream.Position);
    }

    // What a caller can pin by declaring the limit: 1 KiB with nothing sent,
    // and at most sixteen times what it has sent.
    [Fact]
    public async Task ADeclaredLengthIsNotAllocatedBeforeTheBodyArrives()
    {
        using var stream = new SteppedBody(new byte[Maximum], 500);
        await WebhookReceiverFilter.ReadAsync(
            stream,
            Maximum,
            Maximum,
            default
        );
        Assert.Equal((0, 1024), stream.Asked[0]);
        Assert.All(stream.Asked, ask =>
            Assert.True(ask.At + ask.Room <= Math.Max(1024, ask.At * 16))
        );
    }

    [Fact]
    public async Task ADeclaredBodyIsReadWithoutASecondCopy()
    {
        byte[] body = new byte[Maximum];
        _ = await MeasureAsync(body);
        Assert.InRange(await MeasureAsync(body), Maximum, Maximum + 20_000);

        static async Task<long> MeasureAsync(byte[] body)
        {
            using var stream = new MemoryStream(body);
            long before = GC.GetAllocatedBytesForCurrentThread();
            await WebhookReceiverFilter.ReadAsync(
                stream,
                body.Length,
                Maximum,
                default
            );
            return GC.GetAllocatedBytesForCurrentThread() - before;
        }
    }

    // Answers at most step bytes per read and keeps what each read asked for.
    private sealed class SteppedBody(byte[] body, int step) : MemoryStream(body)
    {
        public List<(long At, int Room)> Asked { get; } = [];

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default
        )
        {
            Asked.Add((Position, buffer.Length));
            return base.ReadAsync(
                buffer[..Math.Min(step, buffer.Length)],
                cancellationToken
            );
        }
    }
}
