using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text.Json;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Mailing;

// Version 1 envelope: [1][int32 header length][UTF-8 JSON header][image bytes].
// The header binds the item id, so a payload copied to another row fails.
internal static class MailOutboxEnvelope
{
    private const byte Version = 1;
    private const int MaximumDepth = 256;

    public static SecretProtectionScope ModelScope(MailOutboxOptions options) =>
        new(options.ProtectionAuthority, ["outbox", "model", "v1"]);

    public static SecretProtectionScope RenderedScope(
        MailOutboxOptions options
    ) => new(options.ProtectionAuthority, ["outbox", "rendered", "v1"]);

    public static SecretProtectionScope PreviewScope(
        MailOutboxOptions options
    ) => new(options.ProtectionAuthority, ["preview", "v1"]);

    public static byte[] Model(Guid id, MailOutboxItem item) =>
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
            item.Images
        );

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
            content.Images
        );

    public static ModelContent ReadModel(
        Guid id,
        byte[] plaintext,
        string recipient,
        string? from,
        string? sender
    ) => Read(id, plaintext, (root, images) =>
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
                images
            );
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
            rendering.Images
        );

    public static MailOutboxRendering ReadRendered(Guid id, byte[] plaintext) =>
        Read(id, plaintext, (root, images) =>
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
                images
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
        ImmutableArray<MailInlineImage> images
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
            images
        );

    private static byte[] Write(
        Guid id,
        Action<Utf8JsonWriter> body,
        ImmutableArray<MailInlineImage> images
    )
    {
        images = images.IsDefault ? [] : images;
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
            writer.WriteEndObject();
        }
        long size =
            5L
            + header.WrittenCount
            + images.Sum(image => (long)image.Content.Length);
        if (size > IBinarySecretProtector.MaximumPlaintextBytes)
        {
            throw new ArgumentException(
                "The outbox payload exceeds its size bound."
            );
        }
        byte[] payload = new byte[size];
        payload[0] = Version;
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
        return payload;
    }

    private static T Read<T>(
        Guid id,
        byte[] plaintext,
        Func<JsonElement, ImmutableArray<MailInlineImage>, T> map
    )
    {
        try
        {
            if (plaintext.Length < 5 || plaintext[0] != Version)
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
            if (offset != plaintext.Length)
            {
                throw Unreadable();
            }
            return map(root, images.ToImmutable());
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

    public sealed record ModelContent(
        JsonElement Model,
        ImmutableArray<string> Cc,
        ImmutableArray<string> Bcc,
        ImmutableArray<string> ReplyTo,
        MailListUnsubscribe? ListUnsubscribe,
        ImmutableArray<MailInlineImage> Images
    )
    {
        public override string ToString() => "[mail outbox model]";
    }
}
