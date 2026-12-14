using System.Collections.Immutable;

namespace Tasselli.Application.Mailing;

/// <summary>
/// A file sent with Content-Disposition: attachment. A class, not a record,
/// because ImmutableArray equality compares references. The only shapes are
/// the two factories: exactly one of Content and Reference is set.
/// </summary>
public sealed class MailAttachment
{
    public const int MaximumCount = 10;
    public const int MaximumFileNameLength = 120;

    /// <summary>The by-value bytes of one outbox item.</summary>
    public const int MaximumStoredContentBytes = 8 * 1024 * 1024;

    /// <summary>One file, by value or by reference.</summary>
    public const long MaximumContentBytes = 150_000_000;

    public string FileName { get; }

    public string MediaType { get; }

    /// <summary>The default array when the attachment is by reference.</summary>
    public ImmutableArray<byte> Content { get; }

    public MailAttachmentReference? Reference { get; }

    /// <summary>The byte length, in either form.</summary>
    public long Length => Reference?.Length ?? Content.Length;

    private MailAttachment(
        string fileName,
        string mediaType,
        ImmutableArray<byte> content,
        MailAttachmentReference? reference
    )
    {
        FileName = fileName;
        MediaType = mediaType;
        Content = content;
        Reference = reference;
    }

    /// <summary>Wraps the caller's array without a copy.</summary>
    public static MailAttachment FromContent(
        string fileName,
        string mediaType,
        ImmutableArray<byte> content
    )
    {
        ArgumentNullException.ThrowIfNull(fileName);
        ArgumentNullException.ThrowIfNull(mediaType);
        if (content.IsDefault)
        {
            throw new ArgumentException(
                "The attachment content is the default array.",
                nameof(content)
            );
        }
        return new(fileName, mediaType, content, null);
    }

    public static MailAttachment FromReference(
        string fileName,
        string mediaType,
        MailAttachmentReference reference
    )
    {
        ArgumentNullException.ThrowIfNull(fileName);
        ArgumentNullException.ThrowIfNull(mediaType);
        ArgumentNullException.ThrowIfNull(reference);
        return new(fileName, mediaType, default, reference);
    }

    public override string ToString() => "[mail attachment]";
}

/// <summary>
/// A stored record revision the host can return again. Kind is 1 to 64 of
/// [a-z0-9.-], RecordId 1 to 128 and Revision 1 to 64 of [A-Za-z0-9._:-],
/// Length 1 to MailAttachment.MaximumContentBytes and Sha256 64 lower-case
/// hex characters.
/// </summary>
public sealed record MailAttachmentReference(
    string Kind,
    string RecordId,
    string Revision,
    long Length,
    string Sha256
)
{
    public override string ToString() => "[mail attachment reference]";
}

/// <summary>
/// Trusted host configuration of attachments. Validation runs at start.
/// </summary>
public sealed class MailAttachmentOptions
{
    private static readonly string[] RefusedTypes =
    [
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "application/javascript",
        "text/javascript",
        "application/octet-stream",
    ];

    /// <summary>
    /// Extra media types and the file extensions each allows, such as
    /// ".zip". Each type needs at least one extension. Types a client may run
    /// or render as active content are refused at start.
    /// </summary>
    public IDictionary<string, string[]> AdditionalMediaTypes { get; } =
        new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);

    /// <summary>All attachments of one mail together, 1 to 150,000,000 bytes.</summary>
    public long MaximumTotalBytes { get; set; } = 6 * 1024 * 1024;

    /// <summary>
    /// Referenced bytes held in memory per node at once, from
    /// MaximumTotalBytes to 4 GiB.
    /// </summary>
    public long MaximumInFlightBytes { get; set; } = 256L * 1024 * 1024;

    /// <summary>One source call, open and read together: 1 second to 5 minutes.</summary>
    public TimeSpan SourceTimeout { get; set; } = TimeSpan.FromSeconds(30);

    public bool IsValid() =>
        MaximumTotalBytes is >= 1 and <= MailAttachment.MaximumContentBytes
        && MaximumInFlightBytes >= MaximumTotalBytes
        && MaximumInFlightBytes <= 4L * 1024 * 1024 * 1024
        && SourceTimeout >= TimeSpan.FromSeconds(1)
        && SourceTimeout <= TimeSpan.FromMinutes(5)
        && AdditionalMediaTypes.All(IsValidAddition);

    public override string ToString() => "[mail attachment options]";

    internal static bool IsMediaType(string value)
    {
        int slash = value.IndexOf('/', StringComparison.Ordinal);
        return slash > 0
            && slash < value.Length - 1
            && value.IndexOf('/', slash + 1) < 0
            && value.All(character =>
                char.IsAsciiLetterOrDigit(character)
                || character is '/' or '.' or '-' or '+' or '_'
            );
    }

    internal static bool IsExtension(string value) =>
        value.Length is >= 2 and <= 16
        && value[0] == '.'
        && value
            .Skip(1)
            .All(character =>
                char.IsAsciiLetterLower(character)
                || char.IsAsciiDigit(character)
            );

    private static bool IsValidAddition(KeyValuePair<string, string[]> entry)
    {
        string type = entry.Key;
        return type is { Length: > 0 and <= 127 }
            && IsMediaType(type)
            && !RefusedTypes.Contains(type, StringComparer.OrdinalIgnoreCase)
            && !type.StartsWith("message/", StringComparison.OrdinalIgnoreCase)
            && !type.StartsWith(
                "multipart/",
                StringComparison.OrdinalIgnoreCase
            )
            && entry.Value is { Length: > 0 and <= 16 }
            && entry.Value.All(extension =>
                extension is not null && IsExtension(extension)
            );
    }
}
