using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class MailAttachmentResolutionTests
{
    private static readonly MailAttachmentPolicy Small = Policy(1000, 1000);

    [Fact]
    public async Task ReferencesBecomeVerifiedContentInTheGivenOrder()
    {
        byte[] first = Bytes(40);
        byte[] second = Encoding.UTF8.GetBytes("a,b\n");
        var source = new FakeSource();
        source.Add("r1", first);
        source.Add("r2", second);
        var item = Guid.NewGuid();
        using MailAttachmentResolution resolution =
            await MailAttachments.ResolveAsync(
                Mail(
                    Reference("one.csv", "r1", first),
                    MailAttachment.FromContent(
                        "inline.csv",
                        "text/csv",
                        [.. "x"u8]
                    ),
                    Reference("two.csv", "r2", second)
                ),
                source,
                Small,
                7,
                new MailAttachmentResolveContext
                {
                    OutboxItemId = item,
                    AppId = "reports",
                },
                CancellationToken.None
            );
        Assert.Equal(
            ["one.csv", "inline.csv", "two.csv"],
            [.. resolution.Mail.Attachments.Select(file => file.FileName)]
        );
        Assert.All(resolution.Mail.Attachments, file =>
            Assert.Null(file.Reference)
        );
        Assert.Equal(first, resolution.Mail.Attachments[0].Content.ToArray());
        Assert.Equal(second, resolution.Mail.Attachments[2].Content.ToArray());
        Assert.All(source.Requests, request =>
        {
            Assert.Equal((short)7, request.DatabaseIndex);
            Assert.Equal(item, request.OutboxItemId);
            Assert.Equal("reports", request.AppId);
        });
        Assert.Equal(
            ["r1", "r2"],
            [.. source.Requests.Select(r => r.Reference.RecordId)]
        );
    }

    [Fact]
    public async Task AMailWithoutReferencesIsReturnedAsItIsWithoutASource()
    {
        OutgoingMail mail = Mail(
            MailAttachment.FromContent("a.csv", "text/csv", [.. "x"u8])
        );
        using MailAttachmentResolution resolution =
            await MailAttachments.ResolveAsync(
                mail,
                null,
                Small,
                null,
                CancellationToken.None
            );
        Assert.Same(mail, resolution.Mail);
    }

    [Fact]
    public async Task NoSourceAndAnUnknownRevisionAreMissing()
    {
        byte[] bytes = Bytes(10);
        MailAttachmentException none =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                Resolve(Mail(Reference("a.csv", "r1", bytes)), null)
            );
        Assert.Equal(MailAttachmentFailure.Missing, none.Failure);
        Assert.True(none.NoSource);
        MailAttachmentException unknown =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                Resolve(Mail(Reference("a.csv", "r1", bytes)), new FakeSource())
            );
        Assert.Equal(MailAttachmentFailure.Missing, unknown.Failure);
        Assert.False(unknown.NoSource);
    }

    [Theory]
    [InlineData("short")]
    [InlineData("long")]
    [InlineData("digest")]
    public async Task ADifferentLengthOrDigestIsAMismatch(string kind)
    {
        byte[] pinned = Bytes(40);
        byte[] stored = kind switch
        {
            "short" => pinned[..39],
            "long" => [.. pinned, 1],
            _ => [.. pinned.Select(value => (byte)(value ^ 1))],
        };
        var source = new FakeSource();
        source.Add("r1", stored);
        MailAttachmentException error =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                Resolve(Mail(Reference("a.csv", "r1", pinned)), source)
            );
        Assert.Equal(MailAttachmentFailure.Mismatch, error.Failure);
    }

    [Fact]
    public async Task ASourceThatThrowsIsUnavailableAndKeepsItsError()
    {
        var source = new FakeSource
        {
            Open = (_, _) =>
                Task.FromException<Stream?>(
                    new InvalidOperationException("db down")
                ),
        };
        MailAttachmentException error =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                Resolve(Mail(Reference("a.csv", "r1", Bytes(10))), source)
            );
        Assert.Equal(MailAttachmentFailure.Unavailable, error.Failure);
        Assert.IsType<InvalidOperationException>(error.InnerException);
    }

    [Fact]
    public async Task AnOpenCallThatHangsPastTheTimeoutIsUnavailable()
    {
        var late = new TaskCompletionSource<Stream?>();
        var source = new FakeSource { Open = (_, _) => late.Task };
        MailAttachmentException error =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                Resolve(Mail(Reference("a.csv", "r1", Bytes(10))), source)
            );
        Assert.Equal(MailAttachmentFailure.Unavailable, error.Failure);
        using var abandoned = new TrackedStream(new MemoryStream());
        late.SetResult(abandoned);
        await Task.Delay(100);
        Assert.True(abandoned.Disposed);
    }

    [Fact]
    public async Task AReadThatStallsPastTheTimeoutIsUnavailable()
    {
        var source = new FakeSource
        {
            Open = (_, _) => Task.FromResult<Stream?>(new StallingStream()),
        };
        MailAttachmentException error =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                Resolve(Mail(Reference("a.csv", "r1", Bytes(10))), source)
            );
        Assert.Equal(MailAttachmentFailure.Unavailable, error.Failure);
    }

    [Fact]
    public async Task AStreamStuckInDisposeIsAbandonedAfterTheTimeout()
    {
        var source = new FakeSource
        {
            Open = (_, _) =>
                Task.FromResult<Stream?>(
                    new StallingStream { HoldsDispose = true }
                ),
        };
        Task<MailAttachmentResolution> resolving = Resolve(
            Mail(Reference("a.csv", "r1", Bytes(10))),
            source
        );
        Assert.Same(
            resolving,
            await Task.WhenAny(resolving, Task.Delay(TimeSpan.FromSeconds(10)))
        );
        MailAttachmentException error =
            await Assert.ThrowsAsync<MailAttachmentException>(() => resolving);
        Assert.Equal(MailAttachmentFailure.Unavailable, error.Failure);
    }

    [Fact]
    public async Task ANonSeekableStreamIsRead()
    {
        byte[] bytes = Bytes(300);
        var source = new FakeSource
        {
            Open = (_, _) =>
                Task.FromResult<Stream?>(
                    new TrackedStream(new MemoryStream(bytes), seekable: false)
                ),
        };
        using MailAttachmentResolution resolution = await Resolve(
            Mail(Reference("a.csv", "r1", bytes)),
            source
        );
        Assert.Equal(bytes, resolution.Mail.Attachments[0].Content.ToArray());
    }

    [Fact]
    public async Task ACancelledCallerIsNotUnavailable()
    {
        var source = new FakeSource
        {
            Open = async (_, token) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return null;
            },
        };
        using var cancel = new CancellationTokenSource(
            TimeSpan.FromMilliseconds(100)
        );
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            MailAttachments.ResolveAsync(
                Mail(Reference("a.csv", "r1", Bytes(10))),
                source,
                Small,
                null,
                cancel.Token
            )
        );
    }

    [Fact]
    public async Task ResolvedBytesAreCheckedAgainstTheFormatOfTheirType()
    {
        byte[] notPdf = "not a pdf at all"u8.ToArray();
        var source = new FakeSource();
        source.Add("r1", notPdf);
        MailAttachmentException error =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                Resolve(
                    Mail(
                        MailAttachment.FromReference(
                            "a.pdf",
                            "application/pdf",
                            Describe("r1", notPdf)
                        )
                    ),
                    source
                )
            );
        Assert.Equal(MailAttachmentFailure.NotAllowed, error.Failure);
    }

    [Fact]
    public async Task ShapeFailuresAreNotAllowedBeforeAnySourceCall()
    {
        var source = new FakeSource();
        MailAttachmentException error =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                Resolve(Mail(Reference("a.exe", "r1", Bytes(10))), source)
            );
        Assert.Equal(MailAttachmentFailure.NotAllowed, error.Failure);
        Assert.Empty(source.Requests);
    }

    [Fact]
    public async Task AFirstRefusalBlocksLaterSmallItemsUntilTheQueuedOneFits()
    {
        var opened = new ConcurrentQueue<string>();
        var gate = new TaskCompletionSource();
        byte[] big = Bytes(600);
        byte[] bigger = Bytes(601);
        byte[] tiny = Bytes(100);
        var source = new FakeSource
        {
            Open = async (request, _) =>
            {
                opened.Enqueue(request.Reference.RecordId);
                if (request.Reference.RecordId == "a")
                {
                    await gate.Task;
                }
                return new MemoryStream(
                    request.Reference.RecordId switch
                    {
                        "a" => big,
                        "b" => bigger,
                        _ => tiny,
                    }
                );
            },
        };
        MailAttachmentResolveContext patient = new()
        {
            ReleaseAfter = TimeSpan.FromSeconds(30),
        };
        Task<MailAttachmentResolution> a = Start("a", big, source, patient);
        await Until(() => opened.Count == 1);
        Task<MailAttachmentResolution> b = Start("b", bigger, source, patient);
        await Task.Delay(100);
        Task<MailAttachmentResolution> c = Start("c", tiny, source, patient);
        await Task.Delay(200);
        Assert.Equal(["a"], [.. opened]);
        gate.SetResult();
        MailAttachmentResolution first = await a;
        Assert.False(b.IsCompleted);
        first.Dispose();
        using MailAttachmentResolution second = await b;
        using MailAttachmentResolution third = await c;
        Assert.Equal(["a", "b", "c"], [.. opened.Order()]);
    }

    [Fact]
    public async Task AnItemWithoutReferencesNeverWaitsBehindAFullBudget()
    {
        byte[] whole = Bytes(1000);
        var source = new FakeSource();
        source.Add("a", whole);
        using MailAttachmentResolution held = await Resolve(
            Mail(Reference("a.csv", "a", whole)),
            source
        );
        using MailAttachmentResolution free = await Resolve(
            Mail(MailAttachment.FromContent("x.csv", "text/csv", [.. "x"u8])),
            source
        );
        Assert.Single(free.Mail.Attachments);
    }

    [Fact]
    public async Task ADirectSendFailsUnavailableAfterTheSourceTimeoutWhenTheBudgetStaysFull()
    {
        byte[] whole = Bytes(1000);
        var source = new FakeSource();
        source.Add("a", whole);
        using MailAttachmentResolution held = await Resolve(
            Mail(Reference("a.csv", "a", whole)),
            source
        );
        DateTime start = DateTime.UtcNow;
        MailAttachmentException error =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                Resolve(Mail(Reference("b.csv", "a", whole)), source)
            );
        Assert.Equal(MailAttachmentFailure.Unavailable, error.Failure);
        Assert.True(DateTime.UtcNow - start >= TimeSpan.FromMilliseconds(900));
        Assert.Single(source.Requests);
    }

    [Fact]
    public async Task ADispatcherWaitEndsInBusyAndTheItemRejoinsAtTheHead()
    {
        var opened = new ConcurrentQueue<string>();
        byte[] whole = Bytes(600);
        var source = new FakeSource
        {
            Open = async (request, _) =>
            {
                opened.Enqueue(request.Reference.RecordId);
                await Task.Yield();
                return new MemoryStream(whole);
            },
        };
        using MailAttachmentResolution held = await Resolve(
            Mail(Reference("held.csv", "held", whole)),
            source
        );
        opened.Clear();
        var early = Guid.NewGuid();
        var impatient = new MailAttachmentResolveContext
        {
            OutboxItemId = early,
            ReleaseAfter = TimeSpan.FromMilliseconds(150),
        };
        Assert.True(await IsBusyAsync("early", whole, source, impatient));
        var waiting = new MailAttachmentResolveContext
        {
            OutboxItemId = Guid.NewGuid(),
            ReleaseAfter = TimeSpan.FromSeconds(30),
        };
        Task<MailAttachmentResolution> other = Start(
            "other",
            whole,
            source,
            waiting
        );
        await Task.Delay(100);
        var rejoining = new MailAttachmentResolveContext
        {
            OutboxItemId = early,
            ReleaseAfter = TimeSpan.FromSeconds(30),
        };
        Task<MailAttachmentResolution> again = Start(
            "early",
            whole,
            source,
            rejoining
        );
        await Task.Delay(100);
        held.Dispose();
        using MailAttachmentResolution one = await again;
        Assert.False(other.IsCompleted);
        one.Dispose();
        using MailAttachmentResolution two = await other;
        Assert.Equal(["early", "other"], [.. opened]);
    }

    [Fact]
    public async Task TheBudgetIsReturnedWhenResolutionFailsAndWhenTheResultIsDisposed()
    {
        byte[] whole = Bytes(1000);
        var source = new FakeSource();
        source.Add("ok", whole);
        source.Add("bad", [.. whole.Select(value => (byte)(value ^ 1))]);
        await Assert.ThrowsAsync<MailAttachmentException>(() =>
            Resolve(Mail(Reference("a.csv", "bad", whole)), source)
        );
        MailAttachmentResolution first = await Resolve(
            Mail(Reference("a.csv", "ok", whole)),
            source
        );
        first.Dispose();
        first.Dispose();
        using MailAttachmentResolution second = await Resolve(
            Mail(Reference("b.csv", "ok", whole)),
            source
        );
        Assert.Single(second.Mail.Attachments);
        second.Dispose();
        using MailAttachmentResolution third = await Resolve(
            Mail(Reference("d.csv", "ok", whole)),
            source
        );
        Assert.Single(third.Mail.Attachments);
    }

    [Fact]
    public async Task AnAdapterResolvesAReferenceBeforeItComposesTheMail()
    {
        byte[] bytes = Bytes(500);
        var source = new FakeSource();
        source.Add("r1", bytes);
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using GraphMailTransport transport = Transport(
            server,
            authority,
            source
        );
        await transport.SubmitAsync(
            authority.Connection,
            Mail(Reference("a.csv", "r1", bytes))
        );
        (
            string Path,
            string Authorization,
            string ContentType,
            string Mime
        ) request = Assert.Single(server.Requests);
        using var stream = new MemoryStream(
            Convert.FromBase64String(request.Mime)
        );
        using MimeMessage mime = await MimeMessage.LoadAsync(stream);
        Multipart mixed = Assert.IsType<Multipart>(mime.Body);
        using var content = new MemoryStream();
        await Assert
            .IsType<MimePart>(mixed[1], exactMatch: false)
            .Content!.DecodeToAsync(content);
        Assert.Equal(bytes, content.ToArray());
    }

    [Fact]
    public async Task AnAdapterWithoutASourceRefusesAReferenceBeforeAnyTokenRequest()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using GraphMailTransport transport = Transport(server, authority, null);
        MailAttachmentException error =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                transport.SubmitAsync(
                    authority.Connection,
                    Mail(Reference("a.csv", "r1", Bytes(10)))
                )
            );
        Assert.Equal(MailAttachmentFailure.Missing, error.Failure);
        Assert.Null(authority.RequestedAudience);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task ADirectSendRejectsAnInvalidShape()
    {
        var source = new FakeSource();
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using GraphMailTransport transport = Transport(
            server,
            authority,
            source
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    authority.Connection,
                    Mail(Reference("a.exe", "r1", Bytes(10)))
                )
            );
        Assert.Equal(MailFailure.Rejected, error.Failure);
        Assert.Empty(source.Requests);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task AnAdapterReportsAFailingSourceAsUnavailableAndSendsNothing()
    {
        var source = new FakeSource
        {
            Open = (_, _) =>
                Task.FromException<Stream?>(
                    new InvalidOperationException("down")
                ),
        };
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using GraphMailTransport transport = Transport(
            server,
            authority,
            source
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    authority.Connection,
                    Mail(Reference("a.csv", "r1", Bytes(10)))
                )
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Empty(server.Requests);
    }

    private static GraphMailTransport Transport(
        GraphServer server,
        MailAuthority authority,
        IMailAttachmentSource? source
    ) =>
        new(
            Options.Create(
                new GraphMailOptions
                {
                    ServiceRoot = server.Root,
                    AllowUnencryptedLoopback = true,
                }
            ),
            authority,
            authority,
            TimeProvider.System,
            Small,
            source
        );

    private static async Task<bool> IsBusyAsync(
        string id,
        byte[] bytes,
        FakeSource source,
        MailAttachmentResolveContext context
    )
    {
        try
        {
            MailAttachmentResolution granted = await Start(
                id,
                bytes,
                source,
                context
            );
            granted.Dispose();
            return false;
        }
        catch (Exception error) when (error is MailAttachmentBusyException)
        {
            return true;
        }
    }

    private static Task<MailAttachmentResolution> Start(
        string id,
        byte[] bytes,
        FakeSource source,
        MailAttachmentResolveContext context
    ) =>
        MailAttachments.ResolveAsync(
            Mail(Reference(id + ".csv", id, bytes)),
            source,
            Small,
            null,
            context,
            CancellationToken.None
        );

    private static Task<MailAttachmentResolution> Resolve(
        OutgoingMail mail,
        IMailAttachmentSource? source
    ) =>
        MailAttachments.ResolveAsync(
            mail,
            source,
            Small,
            null,
            CancellationToken.None
        );

    private static async Task Until(Func<bool> condition)
    {
        for (int index = 0; index < 100 && !condition(); index++)
        {
            await Task.Delay(20);
        }
        Assert.True(condition());
    }

    private static MailAttachmentPolicy Policy(long total, long inFlight) =>
        MailAttachmentPolicy.From(
            new MailAttachmentOptions
            {
                MaximumTotalBytes = total,
                MaximumInFlightBytes = inFlight,
                SourceTimeout = TimeSpan.FromSeconds(1),
            }
        );

    private static MailAttachmentReference Describe(string id, byte[] bytes) =>
        new(
            "report.csv",
            id,
            "1",
            bytes.Length,
            Convert.ToHexStringLower(SHA256.HashData(bytes))
        );

    private static MailAttachment Reference(
        string name,
        string id,
        byte[] bytes
    ) => MailAttachment.FromReference(name, "text/csv", Describe(id, bytes));

    private static byte[] Bytes(int length) =>
        [
            .. Enumerable
                .Range(0, length)
                .Select(index => (byte)('a' + index % 26)),
        ];

    private static OutgoingMail Mail(params MailAttachment[] attachments) =>
        new(
            "resolve@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Subject",
            "Body"
        )
        {
            Attachments = [.. attachments],
        };

    private sealed class FakeSource : IMailAttachmentSource
    {
        private readonly Dictionary<string, byte[]> _store = [];

        public ConcurrentQueue<MailAttachmentRequest> Requests { get; } = new();

        public Func<
            MailAttachmentRequest,
            CancellationToken,
            Task<Stream?>
        >? Open { get; init; }

        public void Add(string id, byte[] bytes) => _store[id] = bytes;

        public Task<Stream?> OpenAsync(
            MailAttachmentRequest request,
            CancellationToken cancellationToken
        )
        {
            Requests.Enqueue(request);
            if (Open is not null)
            {
                return Open(request, cancellationToken);
            }
            return Task.FromResult<Stream?>(
                _store.TryGetValue(
                    request.Reference.RecordId,
                    out byte[]? bytes
                )
                    ? new MemoryStream(bytes)
                    : null
            );
        }
    }

    private sealed class TrackedStream(Stream inner, bool seekable = true)
        : Stream
    {
        public bool Disposed { get; private set; }

        public override bool CanRead => true;
        public override bool CanSeek => seekable;
        public override bool CanWrite => false;
        public override long Length => inner.Length;
        public override long Position
        {
            get => inner.Position;
            set => inner.Position = value;
        }

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count) =>
            inner.Read(buffer, offset, Math.Min(count, 7));

        public override long Seek(long offset, SeekOrigin origin) =>
            inner.Seek(offset, origin);

        public override void SetLength(long value) =>
            throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            if (disposing)
            {
                inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    private sealed class StallingStream : Stream
    {
        public bool HoldsDispose { get; init; }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default
        )
        {
            await new TaskCompletionSource().Task;
            return 0;
        }

        public override async ValueTask DisposeAsync()
        {
            if (HoldsDispose)
            {
                await new TaskCompletionSource().Task;
            }
            await base.DisposeAsync();
        }

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) =>
            throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();
    }
}
