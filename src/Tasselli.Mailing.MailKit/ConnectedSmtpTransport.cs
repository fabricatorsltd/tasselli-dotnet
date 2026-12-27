using System.Net;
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

/// <summary>Trusted host configuration of connected SMTP.</summary>
public sealed class ConnectedSmtpOptions
{
    /// <summary>
    /// Whether a connection may go to this address; null allows every address.
    /// It is asked for every address of the server, an IPv4-mapped one as IPv4,
    /// before a mail and before a connection check. False or an exception for
    /// one of them refuses the server with InvalidConfiguration and opens no
    /// connection. With it set, nothing is downloaded to check the server's
    /// certificate: revocation is not checked, and the server must send its
    /// intermediate certificates. Keep the function quick and free of I/O.
    /// </summary>
    public Func<IPAddress, bool>? AllowAddress { get; set; }

    // Under AllowAddress only. A test gives its own answers.
    internal Func<
        string,
        CancellationToken,
        Task<IPAddress[]>
    > Resolve { get; set; } = Dns.GetHostAddressesAsync;
}

public sealed class ConnectedSmtpTransport(
    ISmtpConnectionSettingsSource settings,
    IMailConnectionAuthority authority,
    TimeProvider clock,
    IMailAccessTokenSource? tokens = null,
    MailAttachmentPolicy? attachmentPolicy = null,
    IMailAttachmentSource? attachmentSource = null,
    IOptions<ConnectedSmtpOptions>? options = null
) : IMailConnectionTransport, IMailConnectionVerifier
{
    private readonly SmtpConnectionAccess _access = new(
        settings,
        authority,
        clock,
        tokens
    );
    private readonly MailAddressRule? _rule = MailAddressRule.From(
        options?.Value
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
            SmtpMailTransport transport = Transport(profile);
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
        MailRefusal.Run(message, () =>
            MailMessageComposer.RequireConnection(connection, Provider, message)
        );
        MailAttachmentPolicy policy = attachmentPolicy
            ?? MailAttachmentPolicy.Default;
        using MailAttachmentResolution attachments = await MailRefusal.RunAsync(
            message,
            () =>
                MailTransportAttachments.ResolveAsync(
                    message,
                    attachmentSource,
                    policy,
                    connection.DatabaseIndex,
                    cancellationToken
                )
        );
        ResolvedSmtpConnection profile = await MailHostCall.RunAsync(
            () =>
                _access.ResolveAsync(
                    connection,
                    MailCapability.Send,
                    cancellationToken
                ),
            cancellationToken
        );
        using MimeMessage mime = MailRefusal.Run(message, () =>
            MailMessageComposer.Create(attachments.Mail, policy)
        );
        SmtpMailTransport transport = Transport(profile);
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
            CancellationToken.None
        );
    }

    // The one place that builds it, so a mail and a check keep the same rule.
    private SmtpMailTransport Transport(ResolvedSmtpConnection profile) =>
        new(Options.Create(profile.Options), clock, attachmentPolicy)
        {
            AddressRule = _rule,
        };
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

    /// <summary>Registers connected SMTP with the options of the host, such as the addresses it may connect to; use instead of the overload without options.</summary>
    public static IServiceCollection AddTasselliConnectedSmtp(
        this IServiceCollection services,
        Action<ConnectedSmtpOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.AddOptions<ConnectedSmtpOptions>().Configure(configure);
        return services.AddTasselliConnectedSmtp();
    }
}
