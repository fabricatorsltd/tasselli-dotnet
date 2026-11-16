using System.Collections.Immutable;
using Fabricators.Application.Mailing;
using MimeKit;

namespace Fabricators.Mailing;

public static class MailMessageComposer
{
    public static MimeMessage Create(OutgoingMail message)
    {
        ArgumentNullException.ThrowIfNull(message);
        Check(message.MessageId, 200);
        Check(message.Subject, 500);
        if (
            message.To.IsDefault
            || message.Cc.IsDefault
            || message.Bcc.IsDefault
            || message.ReplyTo.IsDefault
            || message.References.IsDefault
            || message.To.Length + message.Cc.Length + message.Bcc.Length
                is < 1
                    or > 50
            || message.ReplyTo.Length > 10
            || message.References.Length > 50
            || message.TextBody is null
            || message.TextBody.Length > 1_048_576
            || message.HtmlBody?.Length > 1_048_576
        )
        {
            throw new ArgumentException("Mail exceeds its submission bounds.");
        }
        var mime = new MimeMessage();
        try
        {
            mime.MessageId = message.MessageId;
            mime.Subject = message.Subject;
            mime.From.Add(Address(message.From));
            Add(mime.To, message.To);
            Add(mime.Cc, message.Cc);
            Add(mime.Bcc, message.Bcc);
            Add(mime.ReplyTo, message.ReplyTo);
            if (message.InReplyTo is not null)
            {
                Check(message.InReplyTo, 200);
                mime.InReplyTo = message.InReplyTo;
            }
            foreach (string reference in message.References)
            {
                Check(reference, 200);
                mime.References.Add(reference);
            }
            mime.Body = new BodyBuilder
            {
                TextBody = message.TextBody,
                HtmlBody = message.HtmlBody,
            }.ToMessageBody();
            return mime;
        }
        catch
        {
            mime.Dispose();
            throw;
        }
    }

    public static void RequireConnection(
        MailConnection connection,
        MailProvider provider,
        OutgoingMail message
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(message);
        RequireConnectionSnapshot(connection, provider, MailCapability.Send);
        if (
            connection.AllowedSenders.IsDefaultOrEmpty
            || connection.AllowedSenders.Length > 50
        )
        {
            throw new MailSubmissionException(MailFailure.AccessDenied);
        }
        string sender = Address(message.From).Address;
        if (
            !connection.AllowedSenders.Any(allowed =>
                Address(allowed).Address == sender
            )
        )
        {
            throw new MailSubmissionException(MailFailure.AccessDenied);
        }
    }

    public static void RequireConnectionSnapshot(
        MailConnection connection,
        MailProvider provider,
        MailCapability capability
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (
            connection.Provider != provider
            || !Enum.IsDefined(provider)
            || capability == MailCapability.None
            || (
                capability
                & ~(
                    MailCapability.Send
                    | MailCapability.Read
                    | MailCapability.VerifyConnection
                )
            ) != 0
            || connection.Revision < 0
            || string.IsNullOrWhiteSpace(connection.Id)
            || connection.Id.Length > 200
            || connection.Id.Any(char.IsControl)
            || !Enum.IsDefined(connection.Ownership)
            || !Enum.IsDefined(connection.Authentication)
            || !connection.Capabilities.HasFlag(capability)
        )
        {
            throw new MailSubmissionException(MailFailure.AccessDenied);
        }
    }

    public static void RequireToken(
        MailAccessToken token,
        MailConnection connection,
        MailTokenAudience audience,
        DateTimeOffset now
    )
    {
        if (
            token.ConnectionId != connection.Id
            || token.ConnectionRevision != connection.Revision
            || token.Audience != audience
            || token.ExpiresAt <= now.AddSeconds(30)
            || string.IsNullOrWhiteSpace(token.Reveal())
            || token.Reveal().Length > 16384
            || token.Reveal().Any(char.IsWhiteSpace)
            || token.Reveal().Any(char.IsControl)
        )
        {
            throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
        }
    }

    private static MailboxAddress Address(string value)
    {
        Check(value, 320);
        if (!MailboxAddress.TryParse(value, out MailboxAddress? address))
        {
            throw new ArgumentException("Invalid mailbox address.");
        }
        return address;
    }

    private static void Add(
        InternetAddressList target,
        ImmutableArray<string> source
    )
    {
        foreach (string address in source)
        {
            target.Add(Address(address));
        }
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
