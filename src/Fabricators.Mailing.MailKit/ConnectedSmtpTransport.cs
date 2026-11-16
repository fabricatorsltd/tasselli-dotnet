using Fabricators.Application.Mailing;
using MailKit.Net.Smtp;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Fabricators.Mailing.MailKit;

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
    IMailAccessTokenSource? tokens = null
) : IMailConnectionTransport
{
    public MailProvider Provider => MailProvider.Smtp;

    public async Task<MailSubmission> SubmitAsync(
        MailConnection connection,
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        MailMessageComposer.RequireConnection(connection, Provider, message);
        using MimeMessage mime = MailMessageComposer.Create(message);
        SmtpConnectionSettings profile = await settings.ResolveAsync(
            connection,
            cancellationToken
        );
        SmtpOptions source = profile.Options;
        var options = new SmtpOptions
        {
            Host = source.Host,
            Port = source.Port,
            Security = source.Security,
            CertificateValidation = source.CertificateValidation,
            Username = source.Username,
            Password = source.Password,
            TimeoutMilliseconds = source.TimeoutMilliseconds,
        };
        bool oauth =
            connection.Authentication
            is MailAuthentication.DelegatedOAuth
                or MailAuthentication.ApplicationOAuth;
        if (
            !options.IsValid()
            || connection.Authentication == MailAuthentication.Password
                && options.Username is null
            || connection.Authentication == MailAuthentication.Anonymous
                && options.Username is not null
            || oauth
                && (
                    options.Username is not null
                    || string.IsNullOrWhiteSpace(profile.OAuthUsername)
                    || profile.OAuthUsername.Length > 320
                    || profile.OAuthUsername.Any(char.IsControl)
                )
        )
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration);
        }
        MailAccessToken? access = null;
        if (oauth)
        {
            if (tokens is null)
            {
                throw new MailSubmissionException(
                    MailFailure.AuthenticationRequired
                );
            }
            access = await tokens.GetAsync(
                connection,
                MailTokenAudience.Smtp,
                cancellationToken
            );
            MailMessageComposer.RequireToken(
                access,
                connection,
                MailTokenAudience.Smtp,
                clock.GetUtcNow()
            );
        }
        await authority.EnsureCurrentAsync(
            connection,
            MailCapability.Send,
            cancellationToken
        );
        cancellationToken.ThrowIfCancellationRequested();
        bool submitting = false;
        try
        {
            return await new SmtpMailTransport(
                Options.Create(options),
                clock
            ).SubmitMimeAsync(
                mime,
                profile.OAuthUsername,
                access?.Reveal(),
                () => submitting = true,
                cancellationToken
            );
        }
        catch (SmtpCommandException error)
        {
            int status = (int)error.StatusCode;
            throw new MailSubmissionException(
                status is 530 or 535 ? MailFailure.AuthenticationRequired
                    : status >= 500 ? MailFailure.Rejected
                    : MailFailure.Throttled,
                statusCode: status
            );
        }
        catch (global::MailKit.Security.AuthenticationException)
        {
            throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
        }
        catch (NotSupportedException)
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration);
        }
        catch (OperationCanceledException)
            when (!submitting && cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
            when (error
                    is IOException
                        or System.Net.Sockets.SocketException
                        or SmtpProtocolException
                        or global::MailKit.ServiceNotConnectedException
                        or global::MailKit.ServiceNotAuthenticatedException
                        or global::MailKit.Security.SslHandshakeException
                        or OperationCanceledException
            )
        {
            throw new MailSubmissionException(
                submitting
                    ? MailFailure.UnknownOutcome
                    : MailFailure.Unavailable
            );
        }
    }
}

public static class ConnectedSmtpRegistration
{
    public static IServiceCollection AddFabricatorsConnectedSmtp(
        this IServiceCollection services
    )
    {
        services.AddFabricatorsConnectedMail();
        services.AddTransient<
            IMailConnectionTransport,
            ConnectedSmtpTransport
        >();
        return services;
    }
}
