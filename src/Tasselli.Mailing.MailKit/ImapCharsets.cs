using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using MimeKit.Encodings;

namespace Tasselli.Mailing.MailKit;

/// <summary>
/// The character sets of mail. .NET knows most of them only through a provider
/// that a host may not have registered, and MimeKit then reads the text in a
/// wrong one.
/// </summary>
internal static partial class ImapCharsets
{
    /// <summary>The encoding with replacement characters; UTF-8 for a missing or unknown one.</summary>
    public static Encoding Find(string? charset)
    {
        string name = charset?.Trim() ?? string.Empty;
        // ASCII with other characters in it is most often UTF-8.
        if (
            name.Length == 0
            || name.Equals("us-ascii", StringComparison.OrdinalIgnoreCase)
        )
        {
            return Encoding.UTF8;
        }
        try
        {
            return CodePage(name)
                ?? Encoding.GetEncoding(
                    name,
                    EncoderFallback.ReplacementFallback,
                    DecoderFallback.ReplacementFallback
                );
        }
        catch (Exception error)
            when (error is ArgumentException or NotSupportedException)
        {
            return Encoding.UTF8;
        }
    }

    /// <summary>
    /// A raw header value for MimeKit to read, with the encoded words it does
    /// not know the character set of in UTF-8. The others stay: MimeKit joins
    /// a character that a sender divided between two of them.
    /// </summary>
    public static byte[] ToUtf8Words(byte[] header) =>
        header.AsSpan().IndexOf("=?"u8) < 0
            ? header
            : Encoding.Latin1.GetBytes(
                EncodedWord().Replace(Encoding.Latin1.GetString(header), Utf8)
            );

    private static string Utf8(Match word)
    {
        // A language can follow the name after a star.
        if (
            CodePage(word.Groups["charset"].Value.Split('*')[0])
            is not { } encoding
        )
        {
            return word.Value;
        }
        IMimeDecoder decoder = word.Groups["form"].Value is "b" or "B"
            ? new Base64Decoder()
            : new QuotedPrintableDecoder(rfc2047: true);
        byte[] input = Encoding.Latin1.GetBytes(word.Groups["text"].Value);
        byte[] output = new byte[decoder.EstimateOutputLength(input.Length)];
        int length = decoder.Decode(input, 0, input.Length, output);
        string text = encoding.GetString(output, 0, length);
        return $"=?utf-8?B?{Convert.ToBase64String(Encoding.UTF8.GetBytes(text))}?=";
    }

    // Null for the ones .NET has without the provider. Some senders write a
    // number alone, such as cp1252.
    private static Encoding? CodePage(string name) =>
        name.StartsWith("cp", StringComparison.OrdinalIgnoreCase)
        && int.TryParse(
            name.AsSpan(2),
            NumberStyles.None,
            CultureInfo.InvariantCulture,
            out int number
        )
        && number is > 0 and <= 65535
            ? CodePagesEncodingProvider.Instance.GetEncoding(
                number,
                EncoderFallback.ReplacementFallback,
                DecoderFallback.ReplacementFallback
            )
            : CodePagesEncodingProvider.Instance.GetEncoding(
                name,
                EncoderFallback.ReplacementFallback,
                DecoderFallback.ReplacementFallback
            );

    [GeneratedRegex(
        @"=\?(?<charset>[^?\s]{1,64})\?(?<form>[bBqQ])\?(?<text>[^?\s]*)\?=",
        RegexOptions.CultureInvariant
    )]
    private static partial Regex EncodedWord();
}
