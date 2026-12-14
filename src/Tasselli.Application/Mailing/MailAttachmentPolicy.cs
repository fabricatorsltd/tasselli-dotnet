using System.Collections.Immutable;
using System.Globalization;
using System.Text;

namespace Tasselli.Application.Mailing;

/// <summary>
/// The allowlist and bounds attachments are checked against, built from
/// MailAttachmentOptions. Share one instance per node.
/// </summary>
public sealed class MailAttachmentPolicy
{
    private static readonly string[] ReservedDevices =
    [
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
    ];

    private readonly Dictionary<string, Rule> _rules;

    /// <summary>The built-in allowlist and the default bounds.</summary>
    public static MailAttachmentPolicy Default { get; } =
        new(new MailAttachmentOptions(), TimeProvider.System);

    public long MaximumTotalBytes { get; }

    public long MaximumInFlightBytes { get; }

    public TimeSpan SourceTimeout { get; }

    internal MailAttachmentBudget Budget { get; }

    private MailAttachmentPolicy(
        MailAttachmentOptions options,
        TimeProvider clock
    )
    {
        _rules = new(StringComparer.OrdinalIgnoreCase)
        {
            ["application/pdf"] = new([".pdf"], Signature.Pdf),
            ["application/xml"] = new([".xml"], Signature.None),
            ["text/xml"] = new([".xml"], Signature.None),
            ["text/plain"] = new([".txt"], Signature.None),
            ["text/csv"] = new([".csv"], Signature.None),
            ["image/png"] = new([".png"], Signature.Png),
            ["image/jpeg"] = new([".jpg", ".jpeg"], Signature.Jpeg),
        };
        foreach (
            KeyValuePair<string, string[]> entry in options.AdditionalMediaTypes
        )
        {
            string type = entry.Key;
            _rules[type] = _rules.TryGetValue(type, out Rule? known)
                ? known with
                {
                    Extensions = [.. known.Extensions.Union(entry.Value)],
                }
                : new(entry.Value, Signature.None);
        }
        MaximumTotalBytes = options.MaximumTotalBytes;
        MaximumInFlightBytes = options.MaximumInFlightBytes;
        SourceTimeout = options.SourceTimeout;
        Budget = new(options.MaximumInFlightBytes, clock);
    }

    public static MailAttachmentPolicy From(
        MailAttachmentOptions options,
        TimeProvider? clock = null
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.IsValid()
            ? new(options, clock ?? TimeProvider.System)
            : throw new ArgumentException(
                "Invalid mail attachment options.",
                nameof(options)
            );
    }

    /// <summary>
    /// The size of a mail that holds this many raw attachment bytes as base64
    /// with 76-character lines, never below the real size.
    /// </summary>
    public static long EncodedSize(long rawBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(rawBytes);
        long base64 = checked(4 * ((rawBytes + 2) / 3));
        return checked((base64 * 78 + 75) / 76);
    }

    /// <summary>
    /// Checks the count, the media types, the file names, the bounds and, for
    /// bytes in hand, the format. fileNames holds each name normalized to NFC.
    /// References pass only with allowReferences, after their fields check.
    /// </summary>
    public bool TryValidate(
        ImmutableArray<MailAttachment> attachments,
        bool allowReferences,
        out ImmutableArray<string> fileNames
    )
    {
        fileNames = [];
        if (
            attachments.IsDefault
            || attachments.Length > MailAttachment.MaximumCount
        )
        {
            return false;
        }
        long total = 0;
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        ImmutableArray<string>.Builder normalized =
            ImmutableArray.CreateBuilder<string>(attachments.Length);
        foreach (MailAttachment? attachment in attachments)
        {
            if (
                attachment is null
                || attachment.MediaType is null
                || attachment.FileName is null
                || !_rules.TryGetValue(attachment.MediaType, out Rule? rule)
                || attachment.Length
                    is < 1
                        or > MailAttachment.MaximumContentBytes
                || (total += attachment.Length) > MaximumTotalBytes
                || !(
                    attachment.Reference is { } reference
                        ? allowReferences && IsValid(reference)
                        : !attachment.Content.IsDefault
                            && HasSignature(
                                rule.Signature,
                                attachment.Content.AsSpan()
                            )
                )
                || FileName(attachment.FileName, rule) is not { } name
                || !names.Add(name)
            )
            {
                return false;
            }
            normalized.Add(name);
        }
        fileNames = normalized.MoveToImmutable();
        return true;
    }

    /// <summary>
    /// The allowlist's spelling of an allowed media type, which the composer
    /// writes; null when the type is not allowed.
    /// </summary>
    public string? AllowedMediaType(string mediaType) =>
        _rules.Keys.FirstOrDefault(key =>
            string.Equals(key, mediaType, StringComparison.OrdinalIgnoreCase)
        );

    private static bool IsValid(MailAttachmentReference reference) =>
        reference.Kind is { Length: >= 1 and <= 64 }
        && reference.Kind.All(character =>
            char.IsAsciiLetterLower(character)
            || char.IsAsciiDigit(character)
            || character is '.' or '-'
        )
        && IsRecordText(reference.RecordId, 128)
        && IsRecordText(reference.Revision, 64)
        && reference.Length is >= 1 and <= MailAttachment.MaximumContentBytes
        && reference.Sha256 is { Length: 64 }
        && reference.Sha256.All(character =>
            char.IsAsciiDigit(character) || character is >= 'a' and <= 'f'
        );

    private static bool IsRecordText(string? value, int maximum) =>
        value is { Length: > 0 } text
        && text.Length <= maximum
        && text.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '.' or '_' or ':' or '-'
        );

    private static bool HasSignature(
        Signature signature,
        ReadOnlySpan<byte> content
    ) =>
        signature switch
        {
            Signature.Pdf => content.StartsWith("%PDF-"u8),
            Signature.Png => content.StartsWith(
                (ReadOnlySpan<byte>)
                    [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
            ),
            Signature.Jpeg => content.StartsWith(
                (ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]
            ),
            _ => true,
        };

    // The normalized name, or null when any rule refuses it.
    private static string? FileName(string value, Rule rule)
    {
        // Normalize throws on a lone surrogate or a noncharacter, and both
        // survive NFC, so they are refused first.
        if (HasLoneSurrogate(value) || HasNoncharacter(value))
        {
            return null;
        }
        string name = value.Normalize(NormalizationForm.FormC);
        if (
            name.Length is < 1 or > MailAttachment.MaximumFileNameLength
            || name[0] is '.' or ' '
            || name[^1] is '.' or ' '
            || name.IndexOfAny(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
                >= 0
            || !rule.Extensions.Any(extension =>
                name.EndsWith(extension, StringComparison.OrdinalIgnoreCase)
            )
            || HasRefusedCharacter(name)
            || IsReservedDevice(name)
        )
        {
            return null;
        }
        return name;
    }

    private static bool HasLoneSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            if (char.IsHighSurrogate(value[index]))
            {
                if (
                    index + 1 >= value.Length
                    || !char.IsLowSurrogate(value[index + 1])
                )
                {
                    return true;
                }
                index++;
            }
            else if (char.IsLowSurrogate(value[index]))
            {
                return true;
            }
        }
        return false;
    }

    private static bool HasNoncharacter(string value)
    {
        foreach (Rune rune in value.EnumerateRunes())
        {
            if (
                rune.Value is >= 0xFDD0 and <= 0xFDEF
                || (rune.Value & 0xFFFE) == 0xFFFE
            )
            {
                return true;
            }
        }
        return false;
    }

    private static bool HasRefusedCharacter(string name)
    {
        foreach (Rune rune in name.EnumerateRunes())
        {
            UnicodeCategory category = Rune.GetUnicodeCategory(rune);
            if (
                category
                is UnicodeCategory.Control
                    or UnicodeCategory.Format
                    or UnicodeCategory.LineSeparator
                    or UnicodeCategory.ParagraphSeparator
                    or UnicodeCategory.PrivateUse
                    or UnicodeCategory.Surrogate
            )
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsReservedDevice(string name)
    {
        int dot = name.IndexOf('.', StringComparison.Ordinal);
        string stem = (dot < 0 ? name : name[..dot]).TrimEnd(' ');
        if (ReservedDevices.Contains(stem, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }
        return stem.Length == 4
            && (
                stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase)
                || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)
            )
            && (
                char.IsAsciiDigit(stem[3])
                || stem[3] is (char)0xB9 or (char)0xB2 or (char)0xB3
            );
    }

    private enum Signature
    {
        None,
        Pdf,
        Png,
        Jpeg,
    }

    private sealed record Rule(string[] Extensions, Signature Signature);
}
