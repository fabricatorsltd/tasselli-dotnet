using System.Collections.Immutable;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>Applies the limits of the contract to what a provider reader returned.</summary>
internal static class MailboxCleaning
{
    public static MailboxMessage Clean(MailboxMessage message) =>
        message with
        {
            InternetMessageId = MailboxText.MessageId(
                message.InternetMessageId
            ),
            Subject = MailboxText.Line(message.Subject),
            From = message.From is null ? null : Clean(message.From),
        };

    public static MailboxContent Clean(MailboxContent content)
    {
        ImmutableArray<MailboxAttachment> attachments = Set(
            content.Attachments
        );
        return content with
        {
            To = Clean(content.To),
            Cc = Clean(content.Cc),
            ReplyTo = Clean(content.ReplyTo),
            Text = MailboxText.Body(content.Text),
            Html = MailboxText.Body(content.Html),
            Attachments =
            [
                .. attachments
                    .Take(MailboxAttachment.MaximumCount)
                    .Select(Clean),
            ],
            AttachmentsTruncated =
                content.AttachmentsTruncated
                || attachments.Length > MailboxAttachment.MaximumCount,
            Headers = Clean(content.Headers),
        };
    }

    private static ImmutableArray<MailboxAddressLine> Clean(
        ImmutableArray<MailboxAddressLine> lines
    ) => [.. Set(lines).Select(Clean)];

    private static MailboxAddressLine Clean(MailboxAddressLine line)
    {
        string? name = MailboxText.Line(line.Name);
        string? address = MailboxText.Line(line.Address);
        return new(
            string.IsNullOrEmpty(name) ? null : name,
            // Part of an address would be another address.
            address is { Length: <= MailboxText.MaximumAddressLength }
                ? address
                : string.Empty
        );
    }

    private static MailboxAttachment Clean(MailboxAttachment attachment) =>
        attachment with
        {
            Name = MailboxText.FileName(attachment.Name),
            MediaType = MailboxText.Line(attachment.MediaType),
            ContentId = MailboxText.MessageId(attachment.ContentId),
            Size = attachment.Size is < 0 ? null : attachment.Size,
        };

    private static MailboxReplyHeaders Clean(MailboxReplyHeaders headers) =>
        headers with
        {
            InReplyTo = Ids(headers.InReplyTo),
            References = Ids(headers.References),
            AutoSubmitted = MailboxText.Line(headers.AutoSubmitted),
            ListId = MailboxText.Line(headers.ListId),
            ReturnPath = MailboxText.Line(headers.ReturnPath),
        };

    private static ImmutableArray<string> Ids(ImmutableArray<string> ids) =>
        [
            .. Set(ids)
                .Select(MailboxText.MessageId)
                .OfType<string>()
                .TakeLast(MailboxReplyHeaders.MaximumReferences),
        ];

    private static ImmutableArray<T> Set<T>(ImmutableArray<T> values) =>
        values.IsDefault ? [] : values;
}
