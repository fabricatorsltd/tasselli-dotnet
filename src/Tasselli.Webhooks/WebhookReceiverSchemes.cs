namespace Tasselli.Webhooks;

/// <summary>How a receiver verifies an inbound webhook: Standard Webhooks, or a provider's own HMAC format.</summary>
public sealed class WebhookScheme
{
    /// <summary>Standard Webhooks v1: the webhook-id, webhook-timestamp and webhook-signature headers, verified by StandardWebhookSigner.Verify with whsec_ secrets.</summary>
    public static WebhookScheme Standard { get; } = new(null);

    // The copy taken when the scheme was built; null for Standard.
    internal HmacWebhookScheme? HmacSettings { get; }

    private WebhookScheme(HmacWebhookScheme? hmac) => HmacSettings = hmac;

    /// <summary>A provider HMAC format. The settings are copied when the scheme is built, so a later change to them has no effect. They are checked at start.</summary>
    /// <param name="configure">Sets the format.</param>
    /// <returns>The scheme.</returns>
    public static WebhookScheme Hmac(Action<HmacWebhookScheme> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        var settings = new HmacWebhookScheme();
        configure(settings);
        return new(settings.Copy());
    }

    /// <summary>Standard or Hmac.</summary>
    public override string ToString() =>
        HmacSettings is null ? "Standard" : "Hmac";
}

/// <summary>Where an HMAC scheme carries its signature and timestamp.</summary>
public enum HmacLayout
{
    /// <summary>One signature in SignatureHeader, after SignaturePrefix; the timestamp, if any, in TimestampHeader.</summary>
    Separate = 0,

    /// <summary>One header of comma-separated key=value pairs: the timestamp under TimestampKey and one or more signatures under SignatureKey.</summary>
    Combined = 1,
}

/// <summary>The text form of an HMAC signature.</summary>
public enum HmacEncoding
{
    /// <summary>Hexadecimal, in either case.</summary>
    Hex = 0,

    /// <summary>Standard base64.</summary>
    Base64 = 1,
}

/// <summary>The hash of an HMAC scheme. SHA-1 is not offered.</summary>
public enum HmacAlgorithm
{
    /// <summary>HMAC-SHA256.</summary>
    Sha256 = 0,

    /// <summary>HMAC-SHA512.</summary>
    Sha512 = 1,
}

/// <summary>The bytes an HMAC scheme signs.</summary>
public enum HmacSignedContent
{
    /// <summary>The body only: no timestamp is signed, so the replay window is the only replay protection.</summary>
    Body = 0,

    /// <summary>The timestamp as received, ".", and the body.</summary>
    TimestampDotBody = 1,

    /// <summary>The id, ".", the timestamp as received, ".", and the body.</summary>
    IdDotTimestampDotBody = 2,
}

/// <summary>A provider HMAC format, set inside WebhookScheme.Hmac. The secrets of such a scheme are used as their UTF-8 bytes.</summary>
public sealed class HmacWebhookScheme
{
    /// <summary>Separate or Combined; default Separate.</summary>
    public HmacLayout Layout { get; set; }

    /// <summary>The header that carries the signature, or the pairs with Combined.</summary>
    public string SignatureHeader { get; set; } = "";

    /// <summary>Separate only: the text before the signature, such as "sha256="; null for none.</summary>
    public string? SignaturePrefix { get; set; }

    /// <summary>Combined only: the key of the timestamp; default "t".</summary>
    public string TimestampKey { get; set; } = "t";

    /// <summary>Combined only: the key of a signature, which may repeat; any one of them may match; default "v1".</summary>
    public string SignatureKey { get; set; } = "v1";

    /// <summary>Separate only: the header of the timestamp, unix seconds; required when the signed content includes the timestamp and refused otherwise.</summary>
    public string? TimestampHeader { get; set; }

    /// <summary>The header of the message id; required with IdDotTimestampDotBody and refused otherwise, since an unsigned id would let a captured request run again under a new id.</summary>
    public string? IdHeader { get; set; }

    /// <summary>Hex or Base64; default Hex.</summary>
    public HmacEncoding Encoding { get; set; }

    /// <summary>Sha256 or Sha512; default Sha256.</summary>
    public HmacAlgorithm Algorithm { get; set; }

    /// <summary>Body, TimestampDotBody or IdDotTimestampDotBody; default Body.</summary>
    public HmacSignedContent SignedContent { get; set; }

    // Whether the scheme signs, and so reads, a timestamp.
    internal bool SignsTimestamp => SignedContent != HmacSignedContent.Body;

    /// <summary>Redacted.</summary>
    public override string ToString() => "[hmac webhook scheme]";

    internal HmacWebhookScheme Copy() => (HmacWebhookScheme)MemberwiseClone();

    // The reasons the format is refused at start; empty when it is valid.
    internal List<string> Problems()
    {
        List<string> problems = [];
        if (
            !Enum.IsDefined(Layout)
            || !Enum.IsDefined(Encoding)
            || !Enum.IsDefined(Algorithm)
            || !Enum.IsDefined(SignedContent)
        )
        {
            problems.Add(
                "Layout, Encoding, Algorithm and SignedContent take a defined value."
            );
        }
        if (!WebhookReceiverText.IsHeaderName(SignatureHeader))
        {
            problems.Add("SignatureHeader is a header name.");
        }
        if (Layout == HmacLayout.Combined)
        {
            if (
                !WebhookReceiverText.IsPairKey(TimestampKey)
                || !WebhookReceiverText.IsPairKey(SignatureKey)
                || string.Equals(
                    TimestampKey,
                    SignatureKey,
                    StringComparison.Ordinal
                )
            )
            {
                problems.Add(
                    "TimestampKey and SignatureKey are two different keys of 1 to 32 printable ASCII characters, without ',', '=' or spaces."
                );
            }
            if (SignaturePrefix is not null || TimestampHeader is not null)
            {
                problems.Add(
                    "SignaturePrefix and TimestampHeader apply to the Separate layout."
                );
            }
        }
        else
        {
            if (
                SignaturePrefix is not null
                && !WebhookReceiverText.IsPrintable(SignaturePrefix, 32)
            )
            {
                problems.Add(
                    "SignaturePrefix has 1 to 32 printable ASCII characters."
                );
            }
            if (
                TimestampHeader is not null
                && !WebhookReceiverText.IsHeaderName(TimestampHeader)
            )
            {
                problems.Add("TimestampHeader is a header name.");
            }
            if (SignsTimestamp && TimestampHeader is null)
            {
                problems.Add(
                    "A signed content with the timestamp needs TimestampHeader."
                );
            }
            if (!SignsTimestamp && TimestampHeader is not null)
            {
                problems.Add(
                    "TimestampHeader needs a signed content with the timestamp: an unsigned timestamp proves nothing."
                );
            }
        }
        if (IdHeader is not null && !WebhookReceiverText.IsHeaderName(IdHeader))
        {
            problems.Add("IdHeader is a header name.");
        }
        if (
            SignedContent == HmacSignedContent.IdDotTimestampDotBody
            && IdHeader is null
        )
        {
            problems.Add("IdDotTimestampDotBody needs IdHeader.");
        }
        if (
            SignedContent != HmacSignedContent.IdDotTimestampDotBody
            && IdHeader is not null
        )
        {
            problems.Add(
                "IdHeader needs IdDotTimestampDotBody: an unsigned id would let a captured request run again under a new id."
            );
        }
        string?[] headers = [SignatureHeader, TimestampHeader, IdHeader];
        if (
            headers
                .OfType<string>()
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count() != headers.OfType<string>().Count()
        )
        {
            problems.Add(
                "SignatureHeader, TimestampHeader and IdHeader differ."
            );
        }
        return problems;
    }
}

/// <summary>
/// The keys a receiver verifies one request with, returned by SecretsAsync, and the partition its receipts are
/// kept under, such as the tenant whose secrets they are. The partition is not signed: use the canonical id the
/// lookup found, never the raw route value, and give each key set exactly one partition. Partition: 0 to 200
/// ASCII letters, digits, '.', '_', ':', '/' or '-'; Keys: 1 to 3 non-empty keys.
/// </summary>
/// <param name="Partition">The receipt partition; empty for one shared set of secrets.</param>
/// <param name="Keys">The keys: the decoded whsec_ key for Standard, the secret's bytes for Hmac.</param>
public sealed record WebhookReceiverKeys(
    string Partition,
    IReadOnlyList<byte[]> Keys
)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[webhook receiver keys]";

    internal bool IsValid() =>
        WebhookReceiverText.IsPartition(Partition)
        && Keys is { Count: >= 1 and <= WebhookKeys.MaximumSecrets }
        && Keys.All(key => key is { Length: > 0 });
}

// The grammars of the receiver's names and header values.
internal static class WebhookReceiverText
{
    public const int MaximumNameLength = 64;
    public const int MaximumPartitionLength = 200;
    public const int MaximumIdLength = 256;

    // A receiver name: 1 to 64 of [a-z0-9._-].
    public static bool IsName(string? value) =>
        value is { Length: > 0 and <= MaximumNameLength }
        && value.All(character =>
            character
                is >= 'a'
                    and <= 'z'
                    or >= '0'
                    and <= '9'
                    or '.'
                    or '_'
                    or '-'
        );

    public static bool IsPartition(string? value) =>
        value is { Length: <= MaximumPartitionLength }
        && value.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '.' or '_' or ':' or '/' or '-'
        );

    // A message id: 1 to 256 printable ASCII characters.
    public static bool IsId(string? value) =>
        IsPrintable(value, MaximumIdLength);

    public static bool IsPrintable(string? value, int maximum) =>
        value is { Length: > 0 }
        && value.Length <= maximum
        && value.All(character => character is >= ' ' and <= '~');

    // An HTTP token of 1 to 128 characters.
    public static bool IsHeaderName(string? value) =>
        value is { Length: > 0 and <= 128 }
        && value.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || "!#$%&'*+-.^_`|~".Contains(character, StringComparison.Ordinal)
        );

    public static bool IsPairKey(string? value) =>
        IsPrintable(value, 32)
        && !value!.Any(character => character is ',' or '=' or ' ');
}
