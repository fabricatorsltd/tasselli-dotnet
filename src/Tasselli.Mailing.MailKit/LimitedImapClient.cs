using System.Diagnostics.CodeAnalysis;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using MailKit;
using MailKit.Net.Imap;

namespace Tasselli.Mailing.MailKit;

/// <summary>An IMAP client under ImapLimits, for one connection.</summary>
internal sealed class LimitedImapClient : ImapClient
{
    private readonly ImapLimits _limits;
    private readonly Func<X509ChainPolicy> _chainPolicy;

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The log holds nothing to dispose."
    )]
    public LimitedImapClient(
        ImapLimits limits,
        Func<X509ChainPolicy> chainPolicy
    )
        : base(new Log(limits))
    {
        _limits = limits;
        _chainPolicy = chainPolicy;
        CheckCertificateRevocation = false;
    }

    protected override SslClientAuthenticationOptions GetSslClientAuthenticationOptions(
        string host,
        RemoteCertificateValidationCallback remoteCertificateValidationCallback
    )
    {
        SslClientAuthenticationOptions options =
            base.GetSslClientAuthenticationOptions(
                host,
                remoteCertificateValidationCallback
            );
        options.CertificateChainPolicy = _chainPolicy();
        return options;
    }

    protected override ImapFolder CreateImapFolder(
        ImapFolderConstructorArgs args
    ) => new Folder(args, _limits);

    private sealed class Folder(
        ImapFolderConstructorArgs args,
        ImapLimits limits
    ) : ImapFolder(args)
    {
        // MailKit asks for the stream when it knows the length the server
        // announced and has read none of it.
        protected override Stream CreateStream(
            UniqueId? uid,
            string section,
            long offset,
            long length
        )
        {
            limits.RequireRange(offset, length);
            return base.CreateStream(uid, section, offset, length);
        }
    }

    // MailKit shows it every line before it reads the line, decrypted. It
    // keeps nothing: the lines hold mail and passwords.
    private sealed class Log(ImapLimits limits) : IProtocolLogger
    {
        public IAuthenticationSecretDetector? AuthenticationSecretDetector { get; set; }

        public void LogConnect(Uri uri) { }

        public void LogClient(byte[] buffer, int offset, int count) { }

        public void LogServer(byte[] buffer, int offset, int count) =>
            limits.CountText(buffer.AsSpan(offset, count));

        public void Dispose() { }
    }
}

/// <summary>The connection under MailKit and TLS: asynchronous only, and every byte of the server is counted.</summary>
internal sealed class LimitedImapStream(Stream inner, ImapLimits limits)
    : Stream
{
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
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
        int read = await inner.ReadAsync(
            buffer[..limits.Allow(buffer.Length)],
            cancellationToken
        );
        limits.Count(read);
        return read;
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken
    ) => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default
    ) => inner.WriteAsync(buffer, cancellationToken);

    public override Task WriteAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken
    ) => inner.WriteAsync(buffer, offset, count, cancellationToken);

    public override Task FlushAsync(CancellationToken cancellationToken) =>
        inner.FlushAsync(cancellationToken);

    public override void Flush() { }

    // A synchronous call could not be ended by a deadline.
    public override int Read(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) =>
        throw new NotSupportedException();

    public override void SetLength(long value) =>
        throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
        }
        base.Dispose(disposing);
    }
}
