using System.Net.Security;
using MailKit.Net.Smtp;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Kernel.Net;

namespace Tasselli.Mailing.MailKit;

internal sealed class SizeCheckedSmtpClient(
    MailSizeLimit? limit,
    Action? submitting
) : SmtpClient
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
        submitting?.Invoke();
        return size;
    }

    private sealed class CountProgress : global::MailKit.ITransferProgress
    {
        public void Report(long bytesTransferred) { }

        public void Report(long bytesTransferred, long totalSize) { }
    }
}
