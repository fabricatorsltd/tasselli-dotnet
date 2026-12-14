using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

public static class MailAttachmentRegistration
{
    /// <summary>
    /// Configures the attachment allowlist and bounds and validates them at
    /// start. The start also fails when the base64 size of MaximumTotalBytes
    /// exceeds the MaximumMimeBytes of a registered SMTP, Graph or Gmail
    /// transport.
    /// </summary>
    public static IServiceCollection AddTasselliMailAttachments(
        this IServiceCollection services,
        Action<MailAttachmentOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<MailAttachmentOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid mail attachment configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton<MailAttachmentsEnabled>();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(provider =>
            MailAttachmentPolicy.From(
                provider
                    .GetRequiredService<IOptions<MailAttachmentOptions>>()
                    .Value,
                provider.GetRequiredService<TimeProvider>()
            )
        );
        return services;
    }
}

// Registered only by AddTasselliMailAttachments: the transport limit checks
// run only for a host that sends attachments.
internal sealed class MailAttachmentsEnabled;
