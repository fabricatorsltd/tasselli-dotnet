using System.Buffers;
using System.Collections.Immutable;
using System.Net;
using System.Net.Mail;
using System.Text.Json;

namespace Tasselli.Application.Mailing;

/// <summary>
/// Opt-in redacted previews of accepted outbox mail. A preview renders the
/// model again with secrets masked and is stored only when no masked value
/// appears in it. Values derived from a secret by a transformation, such as a
/// substring, are not detected.
/// </summary>
public sealed class MailPreviewOptions
{
    public const string DefaultMaskedText = "[redacted]";
    public const string DefaultMaskedLinkText = "[link]";

    public bool Enabled { get; set; }
    public int RetentionDays { get; set; } = 30;

    /// <summary>Every leaf under a property whose name contains one of these, case-insensitively, is masked.</summary>
    public ImmutableArray<string> SecretNameParts { get; set; } =
    [
        "url",
        "link",
        "href",
        "token",
        "code",
        "secret",
        "password",
        "pass",
        "passcode",
        "pin",
        "key",
        "otp",
        "verification",
        "reset",
        "invite",
    ];

    /// <summary>Masked values shorter than this are masked but not searched for in the preview.</summary>
    public int MinimumSecretLength { get; set; } = 4;

    /// <summary>
    /// True by default: every leaf under a property whose name contains a
    /// PersonalNameParts entry, and the item's own addresses, are replaced by
    /// the masked text wherever they appear in a new preview. Set false to
    /// store personal values in new previews; an erasure then has to
    /// anonymize them.
    /// </summary>
    public bool MaskPersonalData { get; set; } = true;

    /// <summary>Property name parts, case-insensitive, whose leaves MaskPersonalData masks.</summary>
    public ImmutableArray<string> PersonalNameParts { get; set; } =
    ["name", "email", "phone", "address", "recipient", "user"];
    public ImmutableArray<string> ExcludedTemplateKeys { get; set; } = [];

    /// <summary>Replaces a masked link inside an href or src attribute.</summary>
    public string MaskedLinkValue { get; set; } = "#";

    /// <summary>Visible text of a masked link by locale, such as "it"; DefaultMaskedLinkText otherwise.</summary>
    public IReadOnlyDictionary<string, string> MaskedLinkText { get; set; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Visible text of any other masked value by locale; DefaultMaskedText otherwise.</summary>
    public IReadOnlyDictionary<string, string> MaskedText { get; set; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public bool IsValid() =>
        RetentionDays is >= 1 and <= 365
        && MinimumSecretLength is >= 1 and <= 64
        && !SecretNameParts.IsDefault
        && SecretNameParts.Length <= 64
        && SecretNameParts.All(part => part is { Length: > 0 and <= 64 })
        && !PersonalNameParts.IsDefault
        && PersonalNameParts.Length <= 64
        && PersonalNameParts.All(part => part is { Length: > 0 and <= 64 })
        && !ExcludedTemplateKeys.IsDefault
        && ExcludedTemplateKeys.All(LocalizedMailTemplates.IsIdentifier)
        && MaskedLinkValue is { Length: > 0 and <= 64 }
        && !MaskedLinkValue.Any(character =>
            character is '"' or '\'' or '<' or '>'
        )
        && Placeholders(MaskedLinkText)
        && Placeholders(MaskedText);

    /// <summary>The placeholder for the locale, then its language, then the default.</summary>
    public static string Placeholder(
        IReadOnlyDictionary<string, string> values,
        string? locale,
        string fallback
    )
    {
        ArgumentNullException.ThrowIfNull(values);
        if (locale is not null)
        {
            if (values.TryGetValue(locale, out string? exact))
            {
                return exact;
            }
            int dash = locale.IndexOf('-', StringComparison.Ordinal);
            if (
                dash > 0
                && values.TryGetValue(locale[..dash], out string? language)
            )
            {
                return language;
            }
        }
        return fallback;
    }

    public override string ToString() => "[mail preview options]";

    private static bool Placeholders(
        IReadOnlyDictionary<string, string>? values
    ) =>
        values is not null
        && values.Count <= 64
        && values.All(pair =>
            MailTemplateLocales.IsLocale(pair.Key)
            && pair.Value is { Length: > 0 and <= 64 }
            && !pair.Value.Any(char.IsControl)
        );
}

/// <summary>The masked model and the values a preview must not contain.</summary>
public sealed record MailRedaction(
    JsonElement Masked,
    ImmutableArray<string> Secrets
)
{
    /// <summary>Personal values masked in the model, to replace wherever they still appear after rendering; never a reason to refuse a preview.</summary>
    public ImmutableArray<string> Personal { get; init; } = [];

    public override string ToString() => "[mail redaction]";
}

/// <summary>
/// Masks a mail model. Every leaf under a secret-named property is masked,
/// and with MaskPersonalData every leaf under a personal-named property.
/// Any string containing "://", or starting with tel:, sms:, data:,
/// javascript:, mailto: or www., becomes the link placeholder wherever it is.
/// The leak set holds each masked value and each part of 16 or more
/// characters with a digit, split on /, ?, &amp;, =, #, : and whitespace.
/// mailto: values and mail addresses are masked but not searched for. Other
/// strings are kept, so a secret in a member with a harmless name is not
/// masked.
/// </summary>
public sealed class MailModelRedactor(MailPreviewOptions options)
{
    public const int MaximumDepth = 64;
    public const int MaximumNodes = 10_000;
    private const int MinimumTokenLength = 16;

    private static readonly SearchValues<char> Separators = SearchValues.Create(
        "/?&=#:"
    );
    private static readonly string[] LinkPrefixes =
    [
        "tel:",
        "sms:",
        "data:",
        "javascript:",
        "mailto:",
        "www.",
    ];

    /// <summary>Masks links with MaskedLinkValue and other values with DefaultMaskedText.</summary>
    public MailRedaction Mask(JsonElement model) =>
        Mask(
            model,
            options.MaskedLinkValue,
            MailPreviewOptions.DefaultMaskedText
        );

    /// <summary>Masks with the given placeholders, such as unique sentinels a caller replaces after rendering.</summary>
    public MailRedaction Mask(
        JsonElement model,
        string linkPlaceholder,
        string textPlaceholder
    )
    {
        ArgumentNullException.ThrowIfNull(linkPlaceholder);
        ArgumentNullException.ThrowIfNull(textPlaceholder);
        var secrets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var personal = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var buffer = new ArrayBufferWriter<byte>();
        int nodes = 0;
        using (var writer = new Utf8JsonWriter(buffer))
        {
            Write(writer, model, false, false, 0);
        }
        using var document = JsonDocument.Parse(
            buffer.WrittenMemory,
            new JsonDocumentOptions { MaxDepth = MaximumDepth + 1 }
        );
        return new(
            document.RootElement.Clone(),
            [.. secrets.Order(StringComparer.Ordinal)]
        )
        {
            Personal =
            [
                .. personal
                    .Where(value => !secrets.Contains(value))
                    .OrderByDescending(value => value.Length)
                    .ThenBy(value => value, StringComparer.Ordinal),
            ],
        };

        void Write(
            Utf8JsonWriter writer,
            JsonElement value,
            bool secret,
            bool person,
            int depth
        )
        {
            if (depth > MaximumDepth || ++nodes > MaximumNodes)
            {
                throw new TemplateLimitException(TemplateLimit.Model);
            }
            switch (value.ValueKind)
            {
                case JsonValueKind.Object:
                    writer.WriteStartObject();
                    foreach (JsonProperty property in value.EnumerateObject())
                    {
                        writer.WritePropertyName(property.Name);
                        Write(
                            writer,
                            property.Value,
                            secret || SecretName(property.Name),
                            person || PersonalName(property.Name),
                            depth + 1
                        );
                    }
                    writer.WriteEndObject();
                    break;
                case JsonValueKind.Array:
                    writer.WriteStartArray();
                    foreach (JsonElement item in value.EnumerateArray())
                    {
                        Write(writer, item, secret, person, depth + 1);
                    }
                    writer.WriteEndArray();
                    break;
                case JsonValueKind.String:
                    writer.WriteStringValue(
                        MaskString(value.GetString()!, secret, person)
                    );
                    break;
                case JsonValueKind.Number when secret:
                    Collect(value.GetRawText());
                    writer.WriteNumberValue(0);
                    break;
                case JsonValueKind.Number when person:
                    Person(value.GetRawText());
                    writer.WriteNumberValue(0);
                    break;
                default:
                    value.WriteTo(writer);
                    break;
            }
        }

        string MaskString(string text, bool secret, bool person)
        {
            string trimmed = text.Trim();
            if (
                trimmed.StartsWith(
                    "mailto:",
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                // Recipient addresses legitimately appear in bodies.
                return linkPlaceholder;
            }
            if (IsLink(trimmed))
            {
                Collect(text);
                return linkPlaceholder;
            }
            if (!secret && person)
            {
                Person(trimmed);
                return textPlaceholder;
            }
            if (!secret)
            {
                return text;
            }
            if (!IsAddress(trimmed))
            {
                Collect(text);
            }
            return textPlaceholder;
        }

        // Searched for and replaced after rendering only when long enough
        // that the replacement cannot hit unrelated short words.
        void Person(string value)
        {
            if (value.Length >= options.MinimumSecretLength)
            {
                personal.Add(value);
            }
        }

        // The whole value, and each token part of 16 or more characters that
        // contains a digit, so a fragment copied into the mail is caught too.
        void Collect(string value)
        {
            if (value.Length >= options.MinimumSecretLength)
            {
                secrets.Add(value);
            }
            int start = 0;
            for (int index = 0; index <= value.Length; index++)
            {
                if (
                    index < value.Length
                    && !Separators.Contains(value[index])
                    && !char.IsWhiteSpace(value[index])
                )
                {
                    continue;
                }
                string part = value[start..index];
                if (
                    part.Length >= MinimumTokenLength
                    && part.Any(char.IsAsciiDigit)
                )
                {
                    secrets.Add(part);
                }
                start = index + 1;
            }
        }
    }

    /// <summary>
    /// True when the content contains a secret raw, HTML-encoded, URL-encoded,
    /// URL-then-HTML-encoded or JSON-escaped, or when its HTML- or URL-decoded
    /// form contains the secret, ignoring case.
    /// </summary>
    public static bool Leaks(MailRedaction redaction, string? content)
    {
        ArgumentNullException.ThrowIfNull(redaction);
        if (string.IsNullOrEmpty(content))
        {
            return false;
        }
        string decoded = WebUtility.HtmlDecode(content);
        string[] plain =
        [
            decoded,
            Uri.UnescapeDataString(content),
            Uri.UnescapeDataString(decoded),
        ];
        foreach (string secret in redaction.Secrets)
        {
            if (
                plain.Any(value =>
                    value.Contains(secret, StringComparison.OrdinalIgnoreCase)
                )
            )
            {
                return true;
            }
            string escaped = Uri.EscapeDataString(secret);
            string json = JsonSerializer.Serialize(secret)[1..^1];
            foreach (
                string form in new[]
                {
                    secret,
                    WebUtility.HtmlEncode(secret),
                    escaped,
                    WebUtility.HtmlEncode(escaped),
                    json,
                }
            )
            {
                if (content.Contains(form, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private bool SecretName(string name) =>
        options.SecretNameParts.Any(part =>
            name.Contains(part, StringComparison.OrdinalIgnoreCase)
        );

    private bool PersonalName(string name) =>
        options.MaskPersonalData
        && options.PersonalNameParts.Any(part =>
            name.Contains(part, StringComparison.OrdinalIgnoreCase)
        );

    private static bool IsLink(string value) =>
        value.Contains("://", StringComparison.Ordinal)
        || LinkPrefixes.Any(prefix =>
            value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
        );

    private static bool IsAddress(string value) =>
        value.Contains('@', StringComparison.Ordinal)
        && MailAddress.TryCreate(value, out MailAddress? address)
        && address.Address == value;
}

/// <summary>Reads a stored preview; null when it is missing, expired or unreadable.</summary>
public interface IMailPreviewReader
{
    Task<LocalizedMail?> ReadAsync(
        Guid itemId,
        CancellationToken cancellationToken = default
    );
}
