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

public sealed class SmtpOptions
{
    public string Host { get; set; } = "";
    public int Port { get; set; } = 587;
    public SmtpSecurity Security { get; set; } = SmtpSecurity.StartTls;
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
        ArgumentNullException.ThrowIfNull(message);
        Check(message.MessageId, 200);
        Check(message.Subject, 500);
        if (
            message.To.IsDefaultOrEmpty
            || message.To.Length > 50
            || message.TextBody.Length > 1_048_576
            || message.HtmlBody?.Length > 1_048_576
        )
        {
            throw new ArgumentException("Mail exceeds its delivery bounds.");
        }
        using var mime = new MimeMessage
        {
            MessageId = message.MessageId,
            Subject = message.Subject,
        };
        mime.From.Add(MailboxAddress.Parse(message.From));
        foreach (string address in message.To)
        {
            Check(address, 320);
            mime.To.Add(MailboxAddress.Parse(address));
        }
        var body = new BodyBuilder
        {
            TextBody = message.TextBody,
            HtmlBody = message.HtmlBody,
        };
        mime.Body = body.ToMessageBody();
        using var client = new SmtpClient
        {
            Timeout = _options.TimeoutMilliseconds,
        };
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
        if (_options.Username is not null)
        {
            await client.AuthenticateAsync(
                _options.Username,
                _options.Password!,
                cancellationToken
            );
        }
        await client.SendAsync(mime, cancellationToken);
        return new(mime.MessageId, clock.GetUtcNow());
    }

    private static void Check(string value, int maximum)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (value.Length > maximum || value.Any(char.IsControl))
        {
            throw new ArgumentException("Invalid mail header.");
        }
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
