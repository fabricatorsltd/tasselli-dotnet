using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

public sealed record SmtpConnectionSettings(
    SmtpOptions Options,
    string? OAuthUsername = null
)
{
    public override string ToString() => "[SMTP connection settings]";
}

/// <summary>Return runtime-only settings for the exact trusted connection snapshot.</summary>
public interface ISmtpConnectionSettingsSource
{
    Task<SmtpConnectionSettings> ResolveAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    );
}

public sealed class ConnectedSmtpTransport(
    ISmtpConnectionSettingsSource settings,
    IMailConnectionAuthority authority,
    TimeProvider clock,
    IMailAccessTokenSource? tokens = null,
    MailAttachmentPolicy? attachmentPolicy = null,
    IMailAttachmentSource? attachmentSource = null
) : IMailConnectionTransport, IMailConnectionVerifier
{
    private readonly SmtpConnectionAccess _access = new(
        settings,
        authority,
        clock,
        tokens
    );

    public MailProvider Provider => MailProvider.Smtp;

    public async Task<MailSubmission> SubmitAsync(
        MailConnection connection,
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        try
        {
            return await SubmitCoreAsync(
                connection,
                message,
                cancellationToken
            );
        }
        catch (MailSubmissionException error)
        {
            throw error.WithTransport(MailTransportNames.Smtp);
        }
    }

    public async Task<MailConnectionVerification> VerifyAsync(
        MailConnection connection,
        CancellationToken cancellationToken = default
    )
    {
        try
        {
            ResolvedSmtpConnection profile = await _access.ResolveAsync(
                connection,
                MailCapability.VerifyConnection,
                cancellationToken
            );
            var transport = new SmtpMailTransport(
                Options.Create(profile.Options),
                clock
            );
            return await SmtpOperation.RunAsync(
                async _ =>
                {
                    await transport.VerifyConnectionAsync(
                        profile.OAuthUsername,
                        profile.AccessToken?.Reveal(),
                        cancellationToken
                    );
                    return new MailConnectionVerification(
                        connection.Id,
                        connection.Revision,
                        Provider,
                        clock.GetUtcNow()
                    )
                    {
                        Scope =
                            connection.Authentication
                            == MailAuthentication.Anonymous
                                ? MailVerificationScope.Unspecified
                                : MailVerificationScope.Credentials,
                    };
                },
                cancellationToken
            );
        }
        catch (MailSubmissionException error)
        {
            throw new MailConnectionVerificationException(error.Failure)
            {
                Diagnostics = error.Diagnostics,
                StatusCode = error.StatusCode,
            };
        }
    }

    private async Task<MailSubmission> SubmitCoreAsync(
        MailConnection connection,
        OutgoingMail message,
        CancellationToken cancellationToken
    )
    {
        MailMessageComposer.RequireConnection(connection, Provider, message);
        MailAttachmentPolicy policy = attachmentPolicy
            ?? MailAttachmentPolicy.Default;
        using MailAttachmentResolution attachments =
            await MailTransportAttachments.ResolveAsync(
                message,
                attachmentSource,
                policy,
                connection.DatabaseIndex,
                cancellationToken
            );
        ResolvedSmtpConnection profile = await _access.ResolveAsync(
            connection,
            MailCapability.Send,
            cancellationToken
        );
        using MimeMessage mime = MailMessageComposer.Create(
            attachments.Mail,
            policy
        );
        var transport = new SmtpMailTransport(
            Options.Create(profile.Options),
            clock,
            attachmentPolicy
        );
        return await SmtpOperation.RunAsync(
            submitting =>
                transport.SubmitMimeAsync(
                    mime,
                    profile.OAuthUsername,
                    profile.AccessToken?.Reveal(),
                    submitting,
                    cancellationToken,
                    connection.MaximumMimeBytes
                ),
            cancellationToken
        );
    }
}

public static class ConnectedSmtpRegistration
{
    public static IServiceCollection AddTasselliConnectedSmtp(
        this IServiceCollection services
    )
    {
        services.AddTasselliConnectedMail();
        services.AddTransient<
            IMailConnectionTransport,
            ConnectedSmtpTransport
        >();
        services.AddTransient<
            IMailConnectionVerifier,
            ConnectedSmtpTransport
        >();
        return services;
    }
}
