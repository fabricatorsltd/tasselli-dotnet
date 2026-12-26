using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

/// <summary>The server and the sign-in of one call, checked and between two questions to the authority.</summary>
internal sealed class ImapConnectionAccess(
    IImapConnectionSettingsSource settings,
    IMailConnectionAuthority authority,
    TimeProvider clock,
    IMailAccessTokenSource? tokens,
    ImapMailboxReaderOptions options
)
{
    // Longer than any address, short enough for one line of a command.
    private const int MaximumCredentialLength = 1024;

    public Task<ResolvedImapConnection> ResolveAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    ) =>
        MailboxAccess.AuthorizeAsync(
            authority,
            connection,
            MailProvider.Imap,
            capability,
            token => ReadAsync(connection, token),
            cancellationToken
        );

    /// <summary>
    /// The host as it is resolved, checked by TLS and hashed: lowercase, in
    /// its ASCII form and without a final point, or an address in its usual
    /// form without brackets. Null for anything else.
    /// </summary>
    [SuppressMessage(
        "Globalization",
        "CA1308:Normalize strings to uppercase",
        Justification = "A host name is written in lowercase."
    )]
    internal static string? Host(string? value)
    {
        if (value is ['[', .. var inner, ']'])
        {
            return
                IPAddress.TryParse(inner, out IPAddress? bracketed)
                && bracketed.AddressFamily == AddressFamily.InterNetworkV6
                ? Host(inner)
                : null;
        }
        switch (Uri.CheckHostName(value))
        {
            case UriHostNameType.IPv4 or UriHostNameType.IPv6:
                // A scope names a network card of this machine.
                return
                    !value!.Contains('%')
                    && IPAddress.TryParse(value, out IPAddress? address)
                    ? address.ToString()
                    : null;
            case UriHostNameType.Dns:
                try
                {
                    string name = new IdnMapping()
                        .GetAscii(value!.EndsWith('.') ? value[..^1] : value)
                        .ToLowerInvariant();
                    return name.Length <= 253 ? name : null;
                }
                catch (ArgumentException)
                {
                    return null;
                }
            default:
                return null;
        }
    }

    private async Task<ResolvedImapConnection> ReadAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        ImapConnectionSettings profile = await settings.ResolveAsync(
            connection,
            cancellationToken
        );
        bool oauth =
            connection.Authentication
            is MailAuthentication.DelegatedOAuth
                or MailAuthentication.ApplicationOAuth;
        string? user = oauth ? profile.OAuthUserName : profile.UserName;
        if (
            Host(profile.Host) is not { } host
            || !AllowsPort(profile.Port)
            || !Enum.IsDefined(profile.Security)
            || profile.Security == ImapSecurity.UnencryptedLoopback
                && !options.AllowUnencryptedLoopback
            || connection.Authentication == MailAuthentication.Anonymous
            || !IsCredential(user)
            || oauth
                && (
                    profile.UserName is not null || profile.Password is not null
                )
            || !oauth
                && (
                    profile.OAuthUserName is not null
                    || !IsCredential(profile.Password)
                )
        )
        {
            throw new MailboxReadException(MailFailure.InvalidConfiguration)
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
        }
        MailAccessToken? access = null;
        if (oauth)
        {
            if (tokens is null)
            {
                throw new MailboxReadException(
                    MailFailure.AuthenticationRequired
                );
            }
            access = await tokens.GetAsync(
                connection,
                MailTokenAudience.Imap,
                cancellationToken
            );
            MailMessageComposer.RequireToken(
                access,
                connection,
                MailTokenAudience.Imap,
                clock.GetUtcNow()
            );
        }
        return new(
            host,
            profile.Port,
            profile.Security,
            user!,
            profile.Password,
            access,
            Account(host, profile.Port, user!)
        );
    }

    // None of the parts can hold the character between them.
    private static string Account(string host, int port, string user) =>
        Convert.ToHexStringLower(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"{host}\n{port}\n{user}"
                    )
                )
            )
        );

    private bool AllowsPort(int port) =>
        port is 993 or 143
        || !options.AdditionalPorts.IsDefault
            && options.AdditionalPorts.Contains(port);

    private static bool IsCredential(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= MaximumCredentialLength
        && !value.Any(char.IsControl);
}

internal sealed record ResolvedImapConnection(
    string Host,
    int Port,
    ImapSecurity Security,
    string UserName,
    string? Password,
    MailAccessToken? AccessToken,
    string Account
)
{
    public override string ToString() => "[resolved IMAP connection]";
}
