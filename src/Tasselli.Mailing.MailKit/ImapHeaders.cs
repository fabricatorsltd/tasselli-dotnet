using System.Collections.Immutable;
using MimeKit;
using MimeKit.Utils;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

/// <summary>Reads the header fields a sender wrote; what cannot be read is missing.</summary>
internal static class ImapHeaders
{
    private static readonly ParserOptions Options = new()
    {
        // The header has a limit of its own, so one long field may fill it.
        MaxHeaderLength = ImapSession.RangeBytes,
        MaxMimeDepth = 30,
    };

    /// <summary>The fields of a header block; null when it is none.</summary>
    public static async Task<HeaderList?> ParseAsync(
        byte[] bytes,
        CancellationToken cancellationToken
    )
    {
        using var stream = new MemoryStream(bytes);
        try
        {
            return await new MimeParser(Options, stream).ParseHeadersAsync(
                cancellationToken
            );
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>Whether nothing is missing: the empty line after the last field has arrived.</summary>
    public static bool IsWhole(ReadOnlySpan<byte> bytes) =>
        bytes.EndsWith("\n\r\n"u8) || bytes.EndsWith("\n\n"u8);

    public static ImmutableArray<MailboxAddressLine> Addresses(
        HeaderList headers,
        HeaderId id
    ) =>
        [
            .. headers
                .Where(header => header.Id == id)
                .SelectMany(header =>
                    InternetAddressList.TryParse(
                        Options,
                        ImapCharsets.ToUtf8Words(header.RawValue),
                        out InternetAddressList? list
                    )
                        ? list.Mailboxes
                        : []
                )
                .Select(mailbox => new MailboxAddressLine(
                    mailbox.Name,
                    mailbox.Address
                )),
        ];

    public static string? Text(HeaderList headers, HeaderId id) =>
        headers.FirstOrDefault(header => header.Id == id) is { } header
            ? Header.Unfold(
                Rfc2047.DecodeText(ImapCharsets.ToUtf8Words(header.RawValue))
            )
            : null;

    /// <summary>
    /// A guess for the list, which has no structure: true for the usual form
    /// of a message with files, false for a plain one.
    /// </summary>
    public static bool? HasAttachments(HeaderList headers) =>
        ContentType.TryParse(
            headers[HeaderId.ContentType] ?? "text/plain",
            out ContentType? type
        )
            ? type switch
            {
                _ when type.IsMimeType("multipart", "mixed") => true,
                _ when type.IsMimeType("multipart", "alternative") => false,
                _ when type.IsMimeType("text", "*") => false,
                _ when type.IsMimeType("multipart", "*") => null,
                _ => true,
            }
            : null;
}
