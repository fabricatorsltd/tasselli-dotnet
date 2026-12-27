using System.Net;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

public enum SmtpSecurity
{
    StartTls,
    Tls,
    UnencryptedLoopback,

    /// <summary>Explicit plaintext opt-in for a host-authorized relay, including DNS names.</summary>
    UnencryptedTrustedRelay,
}

public enum SmtpCertificateValidation
{
    Strict,
    SkipRevocationCheck,
    InsecureAcceptAny,
}

public sealed class SmtpOptions
{
    public string Host { get; set; } = "";
    public int Port { get; set; } = 587;
    public SmtpSecurity Security { get; set; } = SmtpSecurity.StartTls;
    public SmtpCertificateValidation CertificateValidation { get; set; } =
        SmtpCertificateValidation.Strict;
    public string? Username { get; set; }
    public string? Password { get; set; }

    /// <summary>Separate opt-in to transmit password/OAuth credentials without TLS.</summary>
    public bool AllowCredentialsOverUnencryptedConnection { get; set; }
    public int TimeoutMilliseconds { get; set; } = 10_000;
    public long MaximumMimeBytes { get; set; } =
        MailSizeLimit.DefaultMaximumMimeBytes;

    internal bool CanTransmitCredentials =>
        Security is SmtpSecurity.StartTls or SmtpSecurity.Tls
        || AllowCredentialsOverUnencryptedConnection;

    public bool IsValid() =>
        !string.IsNullOrWhiteSpace(Host)
        && Host.Length <= 253
        && !Host.Any(char.IsControl)
        && Port is > 0 and <= 65535
        && TimeoutMilliseconds is >= 1000 and <= 60_000
        && MaximumMimeBytes > 0
        && Enum.IsDefined(Security)
        && Enum.IsDefined(CertificateValidation)
        && (
            Username is null && Password is null
            || !string.IsNullOrWhiteSpace(Username)
                && !string.IsNullOrEmpty(Password)
        )
        && (
            Security != SmtpSecurity.UnencryptedLoopback
            || IPAddress.TryParse(Host, out IPAddress? ip)
                && IPAddress.IsLoopback(ip)
        )
        && (Username is null || CanTransmitCredentials);

    internal SmtpOptions Snapshot() =>
        new()
        {
            Host = Host,
            Port = Port,
            Security = Security,
            CertificateValidation = CertificateValidation,
            Username = Username,
            Password = Password,
            AllowCredentialsOverUnencryptedConnection =
                AllowCredentialsOverUnencryptedConnection,
            TimeoutMilliseconds = TimeoutMilliseconds,
            MaximumMimeBytes = MaximumMimeBytes,
        };
}

public sealed class SmtpMailTransport(
    IOptions<SmtpOptions> options,
    TimeProvider clock,
    MailAttachmentPolicy? attachmentPolicy = null,
    IMailAttachmentSource? attachmentSource = null
) : IMailTransport
{
    private readonly SmtpOptions _options = RequireOptions(options);
    private readonly MailAttachmentPolicy _policy = attachmentPolicy
        ?? MailAttachmentPolicy.Default;

    // Only connected mail sets it; without it MailKit connects by name.
    internal MailAddressRule? AddressRule { get; init; }

    public async Task<MailSubmission> SubmitAsync(
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        try
        {
            using MailAttachmentResolution attachments =
                await MailRefusal.RunAsync(message, () =>
                    MailTransportAttachments.ResolveAsync(
                        message,
                        attachmentSource,
                        _policy,
                        null,
                        cancellationToken
                    )
                );
            using MimeMessage mime = MailRefusal.Run(message, () =>
                MailMessageComposer.Create(attachments.Mail, _policy)
            );
            return await SmtpOperation.RunAsync(
                submitting =>
                    SubmitMimeAsync(
                        mime,
                        null,
                        null,
                        submitting,
                        cancellationToken
                    ),
                CancellationToken.None
            );
        }
        catch (MailSubmissionException error)
        {
            throw error.WithTransport(MailTransportNames.Smtp);
        }
    }

    /// <summary>Checks configured TLS/authentication and disconnects without sending mail.</summary>
    public async Task VerifyConnectionAsync(
        CancellationToken cancellationToken = default
    )
    {
        try
        {
            await SmtpOperation.RunAsync(
                async _ =>
                {
                    await VerifyConnectionAsync(null, null, cancellationToken);
                    return true;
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

    internal async Task<MailSubmission> SubmitMimeAsync(
        MimeMessage mime,
        string? oauthUsername,
        string? accessToken,
        Action submitting,
        CancellationToken cancellationToken,
        long? connectionMaximumMimeBytes = null
    )
    {
        string messageId = mime.MessageId
            ?? throw new ArgumentException("Missing mail identity.");
        MailSizeLimit limit = new MailSizeLimit(
            _options.MaximumMimeBytes
        ).Restrict(
            connectionMaximumMimeBytes,
            MailSizeLimitKind.ConnectionMime
        );
        using SmtpClient client = CreateClient(limit);
        await ConnectAsync(
            client,
            oauthUsername,
            accessToken,
            cancellationToken
        );
        // Progress forces MailKit's exact post-Prepare size hook even when the
        // server does not advertise SIZE or CHUNKING.
        await client.SendAsync(
            new SizeCheckedSmtpClient.Request(mime, submitting)
            {
                TransferProgress = SizeCheckedSmtpClient.Progress,
            },
            cancellationToken
        );
        return new(messageId, clock.GetUtcNow())
        {
            Transport = MailTransportNames.Smtp,
        };
    }

    internal async Task VerifyConnectionAsync(
        string? oauthUsername,
        string? accessToken,
        CancellationToken cancellationToken
    )
    {
        using SmtpClient client = CreateClient();
        await ConnectAsync(
            client,
            oauthUsername,
            accessToken,
            cancellationToken
        );
        try
        {
            await client.DisconnectAsync(true, cancellationToken);
        }
        catch (TimeoutException)
        {
            // The sign-in was accepted: no answer to QUIT says nothing more.
        }
        // MailKit takes a cancelled QUIT for a disconnect.
        cancellationToken.ThrowIfCancellationRequested();
    }

    internal SmtpClient CreateClient(MailSizeLimit? limit = null)
    {
        SmtpClient client = new SizeCheckedSmtpClient(limit)
        {
            Timeout = _options.TimeoutMilliseconds,
            CheckCertificateRevocation =
                _options.CertificateValidation
                == SmtpCertificateValidation.Strict,
            ChecksOffline = AddressRule is not null,
        };
        if (
            _options.CertificateValidation
            == SmtpCertificateValidation.InsecureAcceptAny
        )
        {
            client.ServerCertificateValidationCallback = static (
                _,
                certificate,
                _,
                _
            ) => certificate is not null;
        }
        return client;
    }

    internal async Task ConnectAsync(
        SmtpClient client,
        string? oauthUsername,
        string? accessToken,
        CancellationToken cancellationToken
    )
    {
        if (
            (_options.Username is not null || accessToken is not null)
            && !_options.CanTransmitCredentials
        )
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration);
        }
        SecureSocketOptions security = _options.Security switch
        {
            SmtpSecurity.StartTls => SecureSocketOptions.StartTls,
            SmtpSecurity.Tls => SecureSocketOptions.SslOnConnect,
            _ => SecureSocketOptions.None,
        };
        if (AddressRule is null)
        {
            await client.ConnectAsync(
                _options.Host,
                _options.Port,
                security,
                cancellationToken
            );
        }
        else
        {
            await AddressRule.ConnectAsync(
                client,
                _options.Host,
                _options.Port,
                security,
                cancellationToken
            );
        }
        if (accessToken is not null)
        {
            await client.AuthenticateAsync(
                new SaslMechanismOAuth2(oauthUsername!, accessToken),
                cancellationToken
            );
        }
        else if (_options.Username is not null)
        {
            await client.AuthenticateAsync(
                _options.Username,
                _options.Password!,
                cancellationToken
            );
        }
    }

    private static SmtpOptions RequireOptions(IOptions<SmtpOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        SmtpOptions snapshot = options.Value.Snapshot();
        return snapshot.IsValid()
            ? snapshot
            : throw new OptionsValidationException(
                nameof(SmtpOptions),
                typeof(SmtpOptions),
                ["Invalid SMTP configuration."]
            );
    }
}

public static class MailRegistration
{
    public static IServiceCollection AddTasselliMail(
        this IServiceCollection services,
        Action<SmtpOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        if (
            services.Any(service =>
                service.ServiceType == typeof(IMailTransport)
                && !service.IsKeyedService
            )
        )
        {
            throw new InvalidOperationException(
                "An IMailTransport is already registered. Register one of AddTasselliMail, AddTasselliGraphSystemMail or AddTasselliGoogleSystemMail."
            );
        }
        services
            .AddOptions<SmtpOptions>()
            .Configure(configure)
            .Validate(x => x.IsValid(), "Invalid SMTP configuration.")
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IMailTextDeriver, HtmlMailTextDeriver>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<MailAttachmentOptions>,
                SmtpAttachmentLimit
            >()
        );
        services.AddTransient<IMailTransport, SmtpMailTransport>();
        return services;
    }
}

internal sealed class SmtpAttachmentLimit(
    IOptions<SmtpOptions> smtp,
    IEnumerable<MailAttachmentsEnabled> enabled
) : IValidateOptions<MailAttachmentOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        MailAttachmentOptions options
    ) =>
        enabled.Any()
        && MailAttachmentPolicy.EncodedSize(options.MaximumTotalBytes)
            > smtp.Value.MaximumMimeBytes
            ? ValidateOptionsResult.Fail(
                "MaximumTotalBytes does not fit the SMTP MaximumMimeBytes."
            )
            : ValidateOptionsResult.Success;
}
