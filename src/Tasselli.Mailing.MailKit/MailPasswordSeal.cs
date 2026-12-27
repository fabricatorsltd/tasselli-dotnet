using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Mailing.MailKit;

/// <summary>
/// Stores the password of an SMTP or IMAP connection together with the server
/// it was typed for, so that it is never sent to another one.
/// </summary>
public static class MailPasswordSeal
{
    // The control character keeps it apart from a password sealed without it.
    private const string Mark = "\u0001tasselli-mail-server.v1\n";
    private const int HashLength = 64;

    /// <summary>
    /// Protects the password for this host, port and user name. Store the
    /// result where the output of ISecretProtector.Protect was; it is about 120
    /// characters longer.
    /// </summary>
    public static string SealMailPassword(
        this ISecretProtector protector,
        SecretProtectionScope scope,
        string host,
        int port,
        string userName,
        string password
    )
    {
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        ArgumentException.ThrowIfNullOrWhiteSpace(userName);
        ArgumentException.ThrowIfNullOrEmpty(password);
        return protector.Protect(
            scope,
            Mark + Server(host, port, userName) + password
        );
    }

    /// <summary>
    /// The password, for the host, port and user name the connection has now.
    /// Sealed for others, it fails with MailSubmissionException and
    /// InvalidConfiguration: ask the person for the password again. The case
    /// of the host and a final point do not matter. A value that
    /// ISecretProtector.Protect made names no server and is opened for any.
    /// </summary>
    public static string OpenMailPassword(
        this ISecretProtector protector,
        SecretProtectionScope scope,
        string host,
        int port,
        string userName,
        string sealedPassword
    )
    {
        ArgumentNullException.ThrowIfNull(protector);
        string server = Server(host, port, userName);
        string text = protector.Unprotect(scope, sealedPassword);
        if (!text.StartsWith(Mark, StringComparison.Ordinal))
        {
            return text;
        }
        return
            text.Length > Mark.Length + HashLength
            && string.CompareOrdinal(text, Mark.Length, server, 0, HashLength)
                == 0
            ? text[(Mark.Length + HashLength)..]
            : throw new MailSubmissionException(
                MailFailure.InvalidConfiguration
            )
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
    }

    private static string Server(string host, int port, string userName) =>
        Convert.ToHexStringLower(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"{ImapConnectionAccess.Host(host) ?? host}\n{port}\n{userName}"
                    )
                )
            )
        );
}
