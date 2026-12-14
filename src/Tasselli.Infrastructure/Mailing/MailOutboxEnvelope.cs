using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text.Json;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Mailing;

// Version 1 envelope: [1][int32 header length][UTF-8 JSON header][image bytes].
// Version 2, written only for a model with attachments, adds the database
// index and the attachments to the header and the by-value bytes after the
// images. The header binds the item id, so a payload copied to another row
// fails.
internal static class MailOutboxEnvelope
{
    private const byte Version = 1;
    private const byte AttachmentVersion = 2;
    private const int MaximumDepth = 256;

    public static SecretProtectionScope ModelScope(MailOutboxOptions options) =>
        new(options.ProtectionAuthority, ["outbox", "model", "v1"]);

    public static SecretProtectionScope RenderedScope(
        MailOutboxOptions options
    ) => new(options.ProtectionAuthority, ["outbox", "rendered", "v1"]);

    public static SecretProtectionScope PreviewScope(
        MailOutboxOptions options
    ) => new(options.ProtectionAuthority, ["preview", "v1"]);

    public static byte[] Model(Guid id, MailOutboxItem item, short? database) =>
        Model(
            id,
            item.Recipient,
            item.From,
            item.Sender,
            item.Model,
            item.Cc,
            item.Bcc,
            item.ReplyTo,
            item.ListUnsubscribe,
            item.Images,
            item.Attachments,
            database
        );

    // True for a decrypted model payload written as version 2, so a row that
    // is requeued keeps a state a 0.34.0 node does not act on.
    public static bool HasAttachmentVersion(byte[] plaintext) =>
        plaintext.Length > 0 && plaintext[0] == AttachmentVersion;

    // The same envelope with other copy lists: the erasure removes a
    // subject from another recipient's queued mail.
    public static byte[] Model(
        Guid id,
        string recipient,
        string? from,
        string? sender,
        ModelContent content
    ) =>
        Model(
            id,
            recipient,
            from,
            sender,
            content.Model,
            content.Cc,
            content.Bcc,
            content.ReplyTo,
            content.ListUnsubscribe,
            content.Images,
            content.Attachments,
            content.Database
        );

    public static ModelContent ReadModel(
        Guid id,
        byte[] plaintext,
        string recipient,
        string? from,
        string? sender
    ) => Read(id, plaintext, true, (root, parsed) =>
        {
            if (
                root.GetProperty("recipient").GetString() != recipient
                || root.GetProperty("from").GetString() != from
                || root.GetProperty("sender").GetString() != sender
            )
            {
                throw Unreadable();
            }
            MailListUnsubscribe? unsubscribe = null;
            if (root.TryGetProperty("unsubscribe", out JsonElement value))
            {
                unsubscribe = new(
                    new Uri(value.GetProperty("url").GetString()!)
                )
                {
                    MailTo = value.TryGetProperty(
                        "mailTo",
                        out JsonElement mailTo
                    )
                        ? mailTo.GetString()
                        : null,
                    OneClick = value.GetProperty("oneClick").GetBoolean(),
                };
            }
            return new ModelContent(
                root.GetProperty("model").Clone(),
                Strings(root, "cc"),
                Strings(root, "bcc"),
                Strings(root, "replyTo"),
                unsubscribe,
                parsed.Images
            )
            {
                Attachments = parsed.Attachments,
                Versioned = parsed.Versioned,
                Database = parsed.Database,
            };
        });

    public static byte[] Rendered(Guid id, MailOutboxRendering rendering) =>
        Write(
            id,
            writer =>
            {
                LocalizedMail mail = rendering.Mail;
                writer.WriteString("locale", mail.Locale);
                writer.WriteString("revision", mail.Revision);
                writer.WriteString("layoutKey", mail.LayoutKey);
                writer.WriteString("layoutRevision", mail.LayoutRevision);
                writer.WriteString("subject", mail.Subject);
                writer.WriteString("text", mail.TextBody);
                writer.WriteString("html", mail.HtmlBody);
            },
            rendering.Images,
            [],
            null
        );

    public static MailOutboxRendering ReadRendered(Guid id, byte[] plaintext) =>
        Read(id, plaintext, false, (root, parsed) =>
            new MailOutboxRendering(
                new(
                    root.GetProperty("locale").GetString()!,
                    root.GetProperty("revision").GetString(),
                    root.GetProperty("subject").GetString()!,
                    root.GetProperty("text").GetString()!,
                    root.GetProperty("html").GetString()
                )
                {
                    LayoutKey = root.GetProperty("layoutKey").GetString(),
                    LayoutRevision = root.GetProperty("layoutRevision")
                        .GetString(),
                },
                parsed.Images
            )
        );

    private static byte[] Model(
        Guid id,
        string recipient,
        string? from,
        string? sender,
        JsonElement model,
        ImmutableArray<string> cc,
        ImmutableArray<string> bcc,
        ImmutableArray<string> replyTo,
        MailListUnsubscribe? listUnsubscribe,
        ImmutableArray<MailInlineImage> images,
        ImmutableArray<MailAttachment> attachments,
        short? database
    ) =>
        Write(
            id,
            writer =>
            {
                // Routing columns are bound here, so a writer with table
                // access cannot redirect the mail.
                writer.WriteString("recipient", recipient);
                writer.WriteString("from", from);
                writer.WriteString("sender", sender);
                writer.WritePropertyName("model");
                model.WriteTo(writer);
                Strings(writer, "cc", cc);
                Strings(writer, "bcc", bcc);
                Strings(writer, "replyTo", replyTo);
                if (listUnsubscribe is { } unsubscribe)
                {
                    writer.WriteStartObject("unsubscribe");
                    writer.WriteString("url", unsubscribe.Url.OriginalString);
                    if (unsubscribe.MailTo is not null)
                    {
                        writer.WriteString("mailTo", unsubscribe.MailTo);
                    }
                    writer.WriteBoolean("oneClick", unsubscribe.OneClick);
                    writer.WriteEndObject();
                }
            },
            images,
            attachments,
            database
        );

    private static byte[] Write(
        Guid id,
        Action<Utf8JsonWriter> body,
        ImmutableArray<MailInlineImage> images,
        ImmutableArray<MailAttachment> attachments,
        short? database
    )
    {
        images = images.IsDefault ? [] : images;
        attachments = attachments.IsDefault ? [] : attachments;
        bool versioned = !attachments.IsEmpty;
        var header = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(header))
        {
            writer.WriteStartObject();
            writer.WriteString("id", id);
            body(writer);
            writer.WriteStartArray("images");
            foreach (MailInlineImage image in images)
            {
                writer.WriteStartObject();
                writer.WriteString("cid", image.ContentId);
                writer.WriteString("type", image.MediaType);
                writer.WriteString("name", image.FileName);
                writer.WriteNumber("length", image.Content.Length);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            if (versioned)
            {
                if (database is { } index)
                {
                    writer.WriteNumber("database", index);
                }
                else
                {
                    writer.WriteNull("database");
                }
                writer.WriteStartArray("attachments");
                foreach (MailAttachment attachment in attachments)
                {
                    writer.WriteStartObject();
                    writer.WriteString("name", attachment.FileName);
                    writer.WriteString("type", attachment.MediaType);
                    if (attachment.Reference is { } reference)
                    {
                        writer.WriteStartObject("ref");
                        writer.WriteString("kind", reference.Kind);
                        writer.WriteString("id", reference.RecordId);
                        writer.WriteString("revision", reference.Revision);
                        writer.WriteNumber("length", reference.Length);
                        writer.WriteString("sha256", reference.Sha256);
                        writer.WriteEndObject();
                    }
                    else
                    {
                        writer.WriteNumber("length", attachment.Content.Length);
                    }
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
            }
            writer.WriteEndObject();
        }
        long size =
            5L
            + header.WrittenCount
            + images.Sum(image => (long)image.Content.Length)
            + attachments.Sum(attachment =>
                attachment.Reference is null
                    ? (long)attachment.Content.Length
                    : 0L
            );
        if (size > IBinarySecretProtector.MaximumPlaintextBytes)
        {
            throw new ArgumentException(
                "The outbox payload exceeds its size bound."
            );
        }
        byte[] payload = new byte[size];
        payload[0] = versioned ? AttachmentVersion : Version;
        BinaryPrimitives.WriteInt32LittleEndian(
            payload.AsSpan(1),
            header.WrittenCount
        );
        header.WrittenSpan.CopyTo(payload.AsSpan(5));
        int offset = 5 + header.WrittenCount;
        foreach (MailInlineImage image in images)
        {
            image.Content.AsSpan().CopyTo(payload.AsSpan(offset));
            offset += image.Content.Length;
        }
        foreach (MailAttachment attachment in attachments)
        {
            if (attachment.Reference is null)
            {
                attachment.Content.AsSpan().CopyTo(payload.AsSpan(offset));
                offset += attachment.Content.Length;
            }
        }
        return payload;
    }

    private static T Read<T>(
        Guid id,
        byte[] plaintext,
        bool model,
        Func<JsonElement, Parsed, T> map
    )
    {
        try
        {
            if (
                plaintext.Length < 5
                || plaintext[0] != Version
                    && !(model && plaintext[0] == AttachmentVersion)
            )
            {
                throw Unreadable();
            }
            int length = BinaryPrimitives.ReadInt32LittleEndian(
                plaintext.AsSpan(1)
            );
            if (length < 2 || length > plaintext.Length - 5)
            {
                throw Unreadable();
            }
            using var document = JsonDocument.Parse(
                plaintext.AsMemory(5, length),
                new JsonDocumentOptions { MaxDepth = MaximumDepth }
            );
            JsonElement root = document.RootElement;
            if (root.GetProperty("id").GetGuid() != id)
            {
                throw Unreadable();
            }
            int offset = 5 + length;
            ImmutableArray<MailInlineImage>.Builder images =
                ImmutableArray.CreateBuilder<MailInlineImage>();
            foreach (
                JsonElement image in root.GetProperty("images").EnumerateArray()
            )
            {
                int size = image.GetProperty("length").GetInt32();
                if (size < 0 || size > plaintext.Length - offset)
                {
                    throw Unreadable();
                }
                images.Add(
                    new(
                        image.GetProperty("cid").GetString()!,
                        image.GetProperty("type").GetString()!,
                        [.. plaintext.AsSpan(offset, size)]
                    )
                    {
                        FileName = image.GetProperty("name").GetString(),
                    }
                );
                offset += size;
            }
            bool versioned = plaintext[0] == AttachmentVersion;
            ImmutableArray<MailAttachment> attachments = [];
            short? database = null;
            if (versioned)
            {
                (attachments, offset) = ReadAttachments(
                    root,
                    plaintext,
                    offset
                );
                JsonElement stored = root.GetProperty("database");
                database =
                    stored.ValueKind == JsonValueKind.Null
                        ? null
                        : stored.GetInt16();
            }
            if (offset != plaintext.Length)
            {
                throw Unreadable();
            }
            return map(
                root,
                new(images.ToImmutable(), attachments, versioned, database)
            );
        }
        catch (Exception error)
            when (error
                    is JsonException
                        or KeyNotFoundException
                        or InvalidOperationException
                        or FormatException
                        or ArgumentException
            )
        {
            throw Unreadable();
        }
    }

    private static (ImmutableArray<MailAttachment>, int) ReadAttachments(
        JsonElement root,
        byte[] plaintext,
        int offset
    )
    {
        ImmutableArray<MailAttachment>.Builder attachments =
            ImmutableArray.CreateBuilder<MailAttachment>();
        foreach (
            JsonElement entry in root.GetProperty("attachments")
                .EnumerateArray()
        )
        {
            string name = entry.GetProperty("name").GetString()!;
            string type = entry.GetProperty("type").GetString()!;
            if (entry.TryGetProperty("ref", out JsonElement reference))
            {
                attachments.Add(
                    MailAttachment.FromReference(
                        name,
                        type,
                        new(
                            reference.GetProperty("kind").GetString()!,
                            reference.GetProperty("id").GetString()!,
                            reference.GetProperty("revision").GetString()!,
                            reference.GetProperty("length").GetInt64(),
                            reference.GetProperty("sha256").GetString()!
                        )
                    )
                );
                continue;
            }
            int size = entry.GetProperty("length").GetInt32();
            if (size < 0 || size > plaintext.Length - offset)
            {
                throw Unreadable();
            }
            attachments.Add(
                MailAttachment.FromContent(
                    name,
                    type,
                    [.. plaintext.AsSpan(offset, size)]
                )
            );
            offset += size;
        }
        return (attachments.ToImmutable(), offset);
    }

    private static void Strings(
        Utf8JsonWriter writer,
        string name,
        ImmutableArray<string> values
    )
    {
        writer.WriteStartArray(name);
        foreach (string value in values.IsDefault ? [] : values)
        {
            writer.WriteStringValue(value);
        }
        writer.WriteEndArray();
    }

    private static ImmutableArray<string> Strings(
        JsonElement root,
        string name
    ) =>
        [
            .. root.GetProperty(name)
                .EnumerateArray()
                .Select(value => value.GetString()!),
        ];

    private static CryptographicException Unreadable() =>
        new("The outbox payload is unreadable or belongs to another item.");

    private sealed record Parsed(
        ImmutableArray<MailInlineImage> Images,
        ImmutableArray<MailAttachment> Attachments,
        bool Versioned,
        short? Database
    );

    public sealed record ModelContent(
        JsonElement Model,
        ImmutableArray<string> Cc,
        ImmutableArray<string> Bcc,
        ImmutableArray<string> ReplyTo,
        MailListUnsubscribe? ListUnsubscribe,
        ImmutableArray<MailInlineImage> Images
    )
    {
        public ImmutableArray<MailAttachment> Attachments { get; init; } = [];

        /// <summary>True for a version 2 payload, which names the database it was written to.</summary>
        public bool Versioned { get; init; }

        public short? Database { get; init; }

        public override string ToString() => "[mail outbox model]";
    }
}
