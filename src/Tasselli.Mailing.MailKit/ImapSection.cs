using System.Text;
using MimeKit;
using MimeKit.Encodings;
using MimeKit.Utils;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

/// <summary>
/// Follows one section through its ranges and decodes them as they come. The
/// decoder keeps what a range cut in two. size is what the server stated: a
/// range shorter than asked for ends the section only from there on, so that a
/// server with smaller answers loses nothing.
/// </summary>
internal sealed class ImapSection(string? transferEncoding, long size)
{
    private readonly IMimeDecoder? _decoder = Decoder(transferEncoding);

    /// <summary>The encoded bytes taken so far, where the next range begins.</summary>
    public long Offset { get; private set; }

    public bool Ended { get; private set; }

    public ReadOnlyMemory<byte> Take(byte[] range)
    {
        Offset += range.Length;
        Ended =
            range.Length == 0
            || range.Length < ImapSession.RangeBytes && Offset >= size;
        if (_decoder is null || range.Length == 0)
        {
            return range;
        }
        byte[] output = new byte[_decoder.EstimateOutputLength(range.Length)];
        int length = _decoder.Decode(range, 0, range.Length, output);
        return output.AsMemory(0, length);
    }

    /// <summary>Whether the decoded bytes are the ones the server counts.</summary>
    public static bool IsPlain(string? transferEncoding) =>
        Decoder(transferEncoding) is null;

    // An unknown encoding is left as it is.
    private static IMimeDecoder? Decoder(string? transferEncoding) =>
        MimeUtils.TryParse(
            transferEncoding ?? string.Empty,
            out ContentEncoding encoding
        )
            ? encoding switch
            {
                ContentEncoding.Base64 => new Base64Decoder(),
                ContentEncoding.QuotedPrintable => new QuotedPrintableDecoder(),
                ContentEncoding.UUEncode => new UUDecoder(),
                _ => null,
            }
            : null;
}

/// <summary>Collects a body as text, up to the limit of the contract.</summary>
internal sealed class ImapBodyText(string? charset)
{
    // A character has at most 4 bytes and each of them 3 in quoted-printable.
    // More means that the section holds something else than text.
    private const long MaximumEncodedBytes = 16L * MailboxBody.MaximumLength;

    private readonly Decoder _decoder = ImapCharsets.Find(charset).GetDecoder();
    private readonly StringBuilder _text = new();

    /// <summary>Nothing after this belongs to the body.</summary>
    public bool IsFull(ImapSection section) =>
        _text.Length > MailboxBody.MaximumLength
        || section.Offset > MaximumEncodedBytes;

    public void Append(ReadOnlySpan<byte> bytes, bool last)
    {
        char[] characters = new char[_decoder.GetCharCount(bytes, last)];
        int count = _decoder.GetChars(bytes, characters, last);
        _text.Append(characters, 0, count);
    }

    /// <summary>The body, which the caller cuts at the limit.</summary>
    public MailboxBody ToBody(bool complete)
    {
        string text = _text.ToString();
        return new(text.StartsWith('\uFEFF') ? text[1..] : text, !complete);
    }
}
