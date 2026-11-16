using Fabricators.Application.Mailing;

namespace Fabricators.Mailing.MailKit;

internal sealed class SmtpConnectionAccess(
    ISmtpConnectionSettingsSource settings,
    IMailConnectionAuthority authority,
    TimeProvider clock,
    IMailAccessTokenSource? tokens
)
{
    public async Task<ResolvedSmtpConnection> ResolveAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        MailMessageComposer.RequireConnectionSnapshot(
            connection,
            MailProvider.Smtp,
            capability
        );
        await authority.EnsureCurrentAsync(
            connection,
            capability,
            cancellationToken
        );
        SmtpConnectionSettings profile = await settings.ResolveAsync(
            connection,
            cancellationToken
        );
        SmtpOptions options = profile.Options.Snapshot();
        bool oauth =
            connection.Authentication
            is MailAuthentication.DelegatedOAuth
                or MailAuthentication.ApplicationOAuth;
        if (
            !options.IsValid()
            || oauth && !options.CanTransmitCredentials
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
            capability,
            cancellationToken
        );
        cancellationToken.ThrowIfCancellationRequested();
        return new(options, profile.OAuthUsername, access);
    }
}

internal sealed record ResolvedSmtpConnection(
    SmtpOptions Options,
    string? OAuthUsername,
    MailAccessToken? AccessToken
)
{
    public override string ToString() => "[resolved SMTP connection]";
}
