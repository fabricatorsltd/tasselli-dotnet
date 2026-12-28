using System.Collections.Immutable;
using System.Text.Json;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>
/// Maps the JSON of Graph. Every value of another kind than expected, and a
/// text that is no valid Unicode, throws where it is read: TryRead confines
/// that to the part it belongs to.
/// </summary>
internal static class GraphMailboxJson
{
    private static readonly string[] ListFields =
    [
        "subject",
        "from",
        "receivedDateTime",
        "hasAttachments",
        "internetMessageId",
    ];

    /// <summary>The fields of one entry of the list, without its id.</summary>
    public static string Select => string.Join(',', ListFields);

    public static bool TryRead<T>(Func<T> read, out T? value)
    {
        try
        {
            value = read();
            return true;
        }
        catch (Exception error)
            when (error is InvalidOperationException or FormatException)
        {
            value = default;
            return false;
        }
    }

    /// <summary>A member that is null counts as absent.</summary>
    public static JsonElement? Member(JsonElement parent, string name) =>
        parent.TryGetProperty(name, out JsonElement value)
        && value.ValueKind != JsonValueKind.Null
            ? value
            : null;

    public static string? Text(JsonElement parent, string name) =>
        Member(parent, name)?.GetString();

    /// <summary>Text, or null also when it cannot be read.</summary>
    public static string? TextOrNull(JsonElement parent, string name) =>
        TryRead(() => Text(parent, name), out string? value) ? value : null;

    /// <summary>
    /// The message of a list entry; null for a removal, for a change of state
    /// and for an entry without a usable id, which names no message.
    /// </summary>
    public static MailboxMessage? Entry(
        JsonElement entry,
        MailConnection connection,
        string folderId
    )
    {
        if (
            entry.ValueKind != JsonValueKind.Object
            || entry.TryGetProperty("@removed", out _)
            || TextOrNull(entry, "id") is not { } id
            || !MailboxText.IsId(id)
            || !ListFields.Any(field => entry.TryGetProperty(field, out _))
        )
        {
            return null;
        }
        var key = new MailboxItemKey(
            MailProvider.MicrosoftGraph,
            connection.MailboxId,
            folderId,
            id,
            null,
            null
        );
        bool timed = TryRead(
            () => Member(entry, "receivedDateTime")?.GetDateTimeOffset(),
            out DateTimeOffset? receivedAt
        );
        return
            TryRead(
                () =>
                    new MailboxMessage(
                        key,
                        Text(entry, "internetMessageId"),
                        Text(entry, "subject"),
                        Member(entry, "from") is { } from ? Line(from) : null,
                        receivedAt,
                        Member(entry, "hasAttachments")?.GetBoolean(),
                        false
                    ),
                out MailboxMessage? message
            ) && timed
            ? message
            : new(key, null, null, null, receivedAt, null, true);
    }

    public static ImmutableArray<MailboxAddressLine> Lines(
        JsonElement message,
        string name,
        ref bool incomplete
    )
    {
        if (
            !TryRead(
                () => Member(message, name)?.EnumerateArray().ToArray() ?? [],
                out JsonElement[]? recipients
            )
        )
        {
            incomplete = true;
            return [];
        }
        ImmutableArray<MailboxAddressLine>.Builder lines =
            ImmutableArray.CreateBuilder<MailboxAddressLine>();
        foreach (JsonElement recipient in recipients!)
        {
            if (
                TryRead(() => Line(recipient), out MailboxAddressLine? line)
                && line is not null
            )
            {
                lines.Add(line);
            }
            else
            {
                incomplete = true;
            }
        }
        return lines.ToImmutable();
    }

    /// <summary>The body in the format the message has: HTML or else text.</summary>
    public static void Body(
        JsonElement message,
        out MailboxBody? text,
        out MailboxBody? html,
        ref bool incomplete
    )
    {
        text = null;
        html = null;
        if (
            !TryRead(
                () =>
                    Member(message, "body") is { } body
                    && Text(body, "content") is { } content
                        ? (Text(body, "contentType"), content)
                        : ((string?, string)?)null,
                out (string? Type, string Content)? read
            )
        )
        {
            incomplete = true;
        }
        else if (read is { } found)
        {
            var value = new MailboxBody(found.Content, false);
            if (
                string.Equals(
                    found.Type,
                    "html",
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                html = value;
            }
            else
            {
                text = value;
            }
        }
    }

    /// <summary>Headers that are missing, as those of a draft, tell nothing.</summary>
    public static MailboxReplyHeaders Headers(
        JsonElement message,
        bool complete,
        ref bool incomplete
    )
    {
        List<KeyValuePair<string, string>> headers = [];
        bool whole = TryRead(
            () =>
                Member(message, "internetMessageHeaders")
                    ?.EnumerateArray()
                    .ToArray()
                ?? [],
            out JsonElement[]? list
        );
        foreach (JsonElement header in list ?? [])
        {
            // A later header can still say that the message is automatic.
            if (
                TryRead(
                    () =>
                        KeyValuePair.Create(
                            Text(header, "name") ?? string.Empty,
                            Text(header, "value") ?? string.Empty
                        ),
                    out KeyValuePair<string, string> pair
                )
            )
            {
                headers.Add(pair);
            }
            else
            {
                whole = false;
            }
        }
        incomplete |= !whole;
        return MailboxHeaders.Read(headers, complete && whole);
    }

    /// <summary>
    /// Null for an entry without a usable id or kind. Any other field the
    /// sender broke is left out alone, so that it cannot hide the file.
    /// </summary>
    public static MailboxAttachment? Attachment(
        JsonElement entry,
        ref bool incomplete
    )
    {
        if (
            !TryRead(
                () => (Id: Text(entry, "id"), Kind: Kind(entry)),
                out (string? Id, MailboxAttachmentKind Kind) named
            )
            || named.Id is not { } id
            || !MailboxText.IsId(id)
        )
        {
            incomplete = true;
            return null;
        }
        return new(
            id,
            named.Kind,
            Field(() => Text(entry, "name"), ref incomplete),
            Field(() => Text(entry, "contentType"), ref incomplete),
            Field(() => Member(entry, "size")?.GetInt64(), ref incomplete),
            Field(() => Text(entry, "contentId"), ref incomplete),
            Field(() => Member(entry, "isInline")?.GetBoolean(), ref incomplete)
                ?? false
        );
    }

    private static T? Field<T>(Func<T?> read, ref bool incomplete)
    {
        incomplete |= !TryRead<T?>(read, out T? value);
        return value;
    }

    private static MailboxAttachmentKind Kind(JsonElement attachment) =>
        Text(attachment, "@odata.type") switch
        {
            "#microsoft.graph.fileAttachment" => MailboxAttachmentKind.File,
            "#microsoft.graph.referenceAttachment" =>
                MailboxAttachmentKind.Link,
            _ => Member(attachment, "item") is { } item
            && IsMessage(Text(item, "@odata.type"))
                ? MailboxAttachmentKind.Message
                : MailboxAttachmentKind.Item,
        };

    // A meeting request and its answers are messages too.
    private static bool IsMessage(string? type) =>
        type == "#microsoft.graph.message"
        || type?.StartsWith(
            "#microsoft.graph.eventMessage",
            StringComparison.Ordinal
        ) == true;

    private static MailboxAddressLine? Line(JsonElement recipient) =>
        Member(recipient, "emailAddress") is { } address
            ? new(
                Text(address, "name"),
                Text(address, "address") ?? string.Empty
            )
            : null;
}
