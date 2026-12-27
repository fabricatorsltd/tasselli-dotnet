using System.Net.Security;
using MailKit.Net.Smtp;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Kernel.Net;

namespace Tasselli.Mailing.MailKit;

internal sealed class SizeCheckedSmtpClient(MailSizeLimit? limit) : SmtpClient
{
    public static global::MailKit.ITransferProgress Progress { get; } =
        new CountProgress();

    // Checks the server's certificate without a download and without its
    // revocation, for every SmtpCertificateValidation.
    public bool ChecksOffline { get; init; }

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
        if (ChecksOffline)
        {
            options.CertificateChainPolicy = GuardedConnector.ChainPolicy();
        }
        return options;
    }

    protected override async Task<long> GetSizeAsync(
        FormatOptions options,
        MimeMessage message,
        CancellationToken cancellationToken
    )
    {
        MailSizeLimit effective = limit
            ?? throw new InvalidOperationException("Missing mail size policy.");
        if (Capabilities.Contains(SmtpCapability.Size) && MaxSize > 0)
        {
            effective = effective.Restrict(
                MaxSize,
                MailSizeLimitKind.ProviderMime
            );
        }
        long size = await MailMimeSize.MeasureAsync(
            message,
            options,
            effective,
            cancellationToken
        );
        cancellationToken.ThrowIfCancellationRequested();
        return size;
    }

    /// <summary>
    /// Tells when the content of the mail begins to leave: MailKit calls
    /// OnStarted after the server took the sender and a recipient, and before
    /// the first byte of BDAT or, with DATA, after the server asked for the
    /// content. Until then the server has no mail to deliver.
    /// </summary>
    internal sealed class Request(MimeMessage message, Action submitting)
        : SmtpSendRequest(message)
    {
        public override void OnStarted(global::MailKit.IMailTransport transport)
        {
            submitting();
            base.OnStarted(transport);
        }
    }

    private sealed class CountProgress : global::MailKit.ITransferProgress
    {
        public void Report(long bytesTransferred) { }

        public void Report(long bytesTransferred, long totalSize) { }
    }
}
