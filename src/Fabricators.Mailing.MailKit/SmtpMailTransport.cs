using System.Net;
using Fabricators.Application.Mailing;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Fabricators.Mailing.MailKit;

public enum SmtpSecurity
{
    StartTls,
    Tls,
    UnencryptedLoopback,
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
    public int TimeoutMilliseconds { get; set; } = 10_000;

    public bool IsValid() =>
        !string.IsNullOrWhiteSpace(Host)
        && Host.Length <= 253
        && !Host.Any(char.IsControl)
        && Port is > 0 and <= 65535
        && TimeoutMilliseconds is >= 1000 and <= 60_000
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
        );
}

public sealed class SmtpMailTransport(
    IOptions<SmtpOptions> options,
    TimeProvider clock
) : IMailTransport
{
    private readonly SmtpOptions _options = options.Value.IsValid()
        ? options.Value
        : throw new OptionsValidationException(
            nameof(SmtpOptions),
            typeof(SmtpOptions),
            ["Invalid SMTP configuration."]
        );

    public async Task<MailSubmission> SubmitAsync(
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        using MimeMessage mime = MailMessageComposer.Create(message);
        return await SubmitMimeAsync(
            mime,
            null,
            null,
            static () => { },
            cancellationToken
        );
    }

    internal async Task<MailSubmission> SubmitMimeAsync(
        MimeMessage mime,
        string? oauthUsername,
        string? accessToken,
        Action submitting,
        CancellationToken cancellationToken
    )
    {
        string messageId = mime.MessageId
            ?? throw new ArgumentException("Missing mail identity.");
        using var client = new SmtpClient
        {
            Timeout = _options.TimeoutMilliseconds,
            CheckCertificateRevocation =
                _options.CertificateValidation
                == SmtpCertificateValidation.Strict,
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
        SecureSocketOptions security = _options.Security switch
        {
            SmtpSecurity.StartTls => SecureSocketOptions.StartTls,
            SmtpSecurity.Tls => SecureSocketOptions.SslOnConnect,
            _ => SecureSocketOptions.None,
        };
        await client.ConnectAsync(
            _options.Host,
            _options.Port,
            security,
            cancellationToken
        );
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
        submitting();
        await client.SendAsync(new SmtpSendRequest(mime), cancellationToken);
        return new(messageId, clock.GetUtcNow());
    }
}

public static class MailRegistration
{
    public static IServiceCollection AddFabricatorsMail(
        this IServiceCollection services,
        Action<SmtpOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<SmtpOptions>()
            .Configure(configure)
            .Validate(x => x.IsValid(), "Invalid SMTP configuration.")
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.AddTransient<IMailTransport, SmtpMailTransport>();
        return services;
    }
}
