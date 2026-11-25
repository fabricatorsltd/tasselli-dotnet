using Fabricators.Application.Mailing;
using MailKit.Net.Smtp;
using MimeKit;

namespace Fabricators.Mailing.MailKit;

internal sealed class SizeCheckedSmtpClient(
    MailSizeLimit? limit,
    Action? submitting
) : SmtpClient
{
    public static global::MailKit.ITransferProgress Progress { get; } =
        new CountProgress();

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
