using System.Buffers;
using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Tasselli.Application.Mailing;

/// <summary>
/// Scriban sources of one stored template. The subject and text render as
/// Text; HtmlSource renders with HtmlKind, either Html or HtmlExplicitEscaping.
/// A null TextSource derives the text from the HTML.
/// </summary>
public sealed record MailTemplateContent(
    string SubjectSource,
    string? TextSource,
    string? HtmlSource = null
)
{
    public const int MaximumSubjectSourceLength = 2000;
    public const int MaximumBodySourceLength = 65_536;

    public TemplateOutputKind HtmlKind { get; init; } = TemplateOutputKind.Html;

    /// <summary>
    /// The key of a layout row of the same app that wraps the rendered parts.
    /// The layout row uses HtmlExplicitEscaping and has no layout of its own.
    /// </summary>
    public string? LayoutKey { get; init; }

    /// <summary>
    /// The store-managed revision: a SHA-256 of the sources, HTML kind and
    /// layout key, so every edit changes it and seed migrations can compute it.
    /// Content without a layout and with a text source keeps its version 1
    /// revision.
    /// </summary>
    public string ComputeRevision()
    {
        Validate();
        string canonical =
            LayoutKey is null && TextSource is not null
                ? string.Join(
                    '\0',
                    "mail-template-v1",
                    ((int)HtmlKind).ToString(CultureInfo.InvariantCulture),
                    Field(SubjectSource),
                    Field(TextSource),
                    HtmlSource is null ? "-" : Field(HtmlSource)
                )
                : string.Join(
                    '\0',
                    "mail-template-v2",
                    ((int)HtmlKind).ToString(CultureInfo.InvariantCulture),
                    Field(SubjectSource),
                    TextSource is null ? "-" : Field(TextSource),
                    HtmlSource is null ? "-" : Field(HtmlSource),
                    LayoutKey is null ? "-" : Field(LayoutKey)
                );
        return Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(canonical))
        );
    }

    public void Validate()
    {
        if (
            SubjectSource is null
            || TextSource is null && HtmlSource is null
            || string.IsNullOrWhiteSpace(SubjectSource)
            || SubjectSource.Length > MaximumSubjectSourceLength
            || TextSource?.Length > MaximumBodySourceLength
            || HtmlSource?.Length > MaximumBodySourceLength
            || LayoutKey is not null
                && !LocalizedMailTemplates.IsIdentifier(LayoutKey)
            || HtmlKind
                is not (
                    TemplateOutputKind.Html
                    or TemplateOutputKind.HtmlExplicitEscaping
                )
        )
        {
            throw new ArgumentException("Invalid mail template content.");
        }
    }

    private static string Field(string value) =>
        value.Length.ToString(CultureInfo.InvariantCulture) + ":" + value;
}

public sealed record MailTemplate(
    string AppId,
    string Key,
    string Locale,
    MailTemplateContent Content,
    string Revision,
    DateTimeOffset UpdatedAt
);

public interface IMailTemplateStore
{
    /// <summary>Returns the existing rows among the given locales, in any order.</summary>
    Task<IReadOnlyList<MailTemplate>> ReadAsync(
        string appId,
        string key,
        IReadOnlyList<string> locales,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Creates or replaces one row and sets its revision from the content. With
    /// an expected revision the row must exist with it; null means a conflict.
    /// </summary>
    Task<MailTemplate?> SaveAsync(
        string appId,
        string key,
        string locale,
        MailTemplateContent content,
        string? expectedRevision,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    Task<bool> DeleteAsync(
        string appId,
        string key,
        string locale,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// The locale allowlist and fallback chain. Client input only selects among
/// allowlisted values, returned in their configured casing.
/// </summary>
public sealed partial class MailTemplateLocales
{
    public const int MaximumLocaleLength = 35;
    public const int MaximumLocales = 64;

    public ImmutableArray<string> Allowed { get; }
    public string Default { get; }

    public MailTemplateLocales(
        IEnumerable<string> allowed,
        string defaultLocale
    )
    {
        ArgumentNullException.ThrowIfNull(allowed);
        string[] values = [.. allowed];
        if (
            values.Length is 0 or > MaximumLocales
            || values.Any(value => !IsLocale(value))
            || values.Distinct(StringComparer.OrdinalIgnoreCase).Count()
                != values.Length
            || !values.Contains(defaultLocale, StringComparer.Ordinal)
        )
        {
            throw new ArgumentException(
                "Mail template locales need a valid, distinct allowlist that contains the default."
            );
        }
        Allowed = [.. values];
        Default = defaultLocale;
    }

    /// <summary>
    /// The requested locale, then each parent (it-CH, then it), then the
    /// default, keeping only allowlisted values. Invalid input yields the default.
    /// </summary>
    public IReadOnlyList<string> Chain(string? requested)
    {
        var chain = new List<string>();
        if (requested is not null && IsLocale(requested))
        {
            string candidate = requested;
            while (true)
            {
                string? match = Allowed.FirstOrDefault(value =>
                    string.Equals(
                        value,
                        candidate,
                        StringComparison.OrdinalIgnoreCase
                    )
                );
                if (match is not null && !chain.Contains(match))
                {
                    chain.Add(match);
                }
                int dash = candidate.LastIndexOf('-');
                if (dash < 0)
                {
                    break;
                }
                candidate = candidate[..dash];
            }
        }
        if (!chain.Contains(Default))
        {
            chain.Add(Default);
        }
        return chain;
    }

    /// <summary>The allowlisted spelling of a locale, or null when it is not allowlisted.</summary>
    public string? Canonical(string? locale) =>
        IsLocale(locale)
            ? Allowed.FirstOrDefault(value =>
                string.Equals(value, locale, StringComparison.OrdinalIgnoreCase)
            )
            : null;

    public static bool IsLocale(string? value) =>
        value is { Length: > 0 and <= MaximumLocaleLength }
        && LocaleFormat().IsMatch(value);

    [GeneratedRegex("^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*\\z")]
    private static partial Regex LocaleFormat();
}

/// <summary>Rendered parts of a resolved template; the content may hold personal data. A host renderer may leave Revision null.</summary>
public sealed record LocalizedMail(
    string Locale,
    string? Revision,
    string Subject,
    string TextBody,
    string? HtmlBody
)
{
    public string? LayoutKey { get; init; }
    public string? LayoutRevision { get; init; }

    /// <summary>Inline images are referenced from the HTML as cid:ContentId and validated at submission.</summary>
    public OutgoingMail ToOutgoingMail(
        string messageId,
        string from,
        ImmutableArray<string> to,
        ImmutableArray<MailInlineImage> inlineImages = default
    ) =>
        new(messageId, from, to, Subject, TextBody, HtmlBody)
        {
            InlineImages = inlineImages.IsDefault ? [] : inlineImages,
        };

    public override string ToString() => "[localized mail]";
}

/// <summary>
/// Resolves (app, key, locale) through the fallback chain with one store read
/// and renders through ITemplateRenderer. Parsing is cached by the renderer per
/// source content, and a store may cache sources by revision, so edits and new
/// rows apply on the next render.
/// </summary>
public sealed partial class LocalizedMailTemplates(
    IMailTemplateStore store,
    ITemplateRenderer renderer,
    MailTemplateLocales locales
)
{
    /// <summary>The most characters of a subject. A longer rendered one is cut.</summary>
    public const int MaximumSubjectLength = 500;

    private readonly IMailTextDeriver? _textDeriver;
    private readonly IMailTemplateVariants? _variants;

    /// <summary>Also derives the text of templates and layouts whose TextSource is null.</summary>
    public LocalizedMailTemplates(
        IMailTemplateStore store,
        ITemplateRenderer renderer,
        MailTemplateLocales locales,
        IMailTextDeriver textDeriver
    )
        : this(store, renderer, locales)
    {
        ArgumentNullException.ThrowIfNull(textDeriver);
        _textDeriver = textDeriver;
    }

    /// <summary>Also renders variants with the host's own texts.</summary>
    public LocalizedMailTemplates(
        IMailTemplateStore store,
        ITemplateRenderer renderer,
        MailTemplateLocales locales,
        IMailTemplateVariants variants,
        IMailTextDeriver? textDeriver = null
    )
        : this(store, renderer, locales)
    {
        ArgumentNullException.ThrowIfNull(variants);
        _variants = variants;
        _textDeriver = textDeriver;
    }

    /// <summary>Saves under the allowlisted spelling of the locale; other locales are rejected.</summary>
    public Task<MailTemplate?> SaveAsync(
        string appId,
        string key,
        string locale,
        MailTemplateContent content,
        string? expectedRevision,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        RequireIdentifier(appId, nameof(appId));
        RequireIdentifier(key, nameof(key));
        string canonical = locales.Canonical(locale)
            ?? throw new ArgumentException(
                "The locale is not in the allowlist.",
                nameof(locale)
            );
        return store.SaveAsync(
            appId,
            key,
            canonical,
            content,
            expectedRevision,
            now,
            cancellationToken
        );
    }

    public Task<MailTemplate?> ResolveAsync(
        string appId,
        string key,
        string? locale,
        CancellationToken cancellationToken = default
    ) => ResolveCoreAsync(appId, key, locale, null, cancellationToken);

    /// <summary>For each locale of the chain, the variant's text before the common one.</summary>
    public Task<MailTemplate?> ResolveAsync(
        string appId,
        string key,
        string? locale,
        MailTemplateVariant variant,
        CancellationToken cancellationToken
    )
    {
        RequireVariants(variant);
        return ResolveCoreAsync(appId, key, locale, variant, cancellationToken);
    }

    public Task<LocalizedMail> RenderAsync(
        string appId,
        string key,
        string? locale,
        JsonElement data,
        CancellationToken cancellationToken = default
    ) =>
        ResolveAndRenderAsync(
            appId,
            key,
            locale,
            data,
            null,
            cancellationToken
        );

    /// <summary>Renders the variant's texts, with the common ones where it has none.</summary>
    public Task<LocalizedMail> RenderAsync(
        string appId,
        string key,
        string? locale,
        JsonElement data,
        MailTemplateVariant variant,
        CancellationToken cancellationToken
    )
    {
        RequireVariants(variant);
        return ResolveAndRenderAsync(
            appId,
            key,
            locale,
            data,
            variant,
            cancellationToken
        );
    }

    /// <summary>Renders the parts and, when the template names a layout, wraps them in it.</summary>
    public Task<LocalizedMail> RenderAsync(
        MailTemplate template,
        JsonElement data,
        CancellationToken cancellationToken = default
    ) => RenderCoreAsync(template, data, null, cancellationToken);

    /// <summary>Renders the given template; the variant selects its layout.</summary>
    public Task<LocalizedMail> RenderAsync(
        MailTemplate template,
        JsonElement data,
        MailTemplateVariant variant,
        CancellationToken cancellationToken
    )
    {
        RequireVariants(variant);
        return RenderCoreAsync(template, data, variant, cancellationToken);
    }

    /// <summary>
    /// Wraps rendered parts, such as one TemplateBatchComposer part, in a
    /// layout row resolved from the parts' locale. The layout renders with
    /// subject, text, body (the rendered HTML) and data, the original model.
    /// </summary>
    public Task<LocalizedMail> ApplyLayoutAsync(
        LocalizedMail content,
        string appId,
        string layoutKey,
        JsonElement data,
        CancellationToken cancellationToken = default
    ) =>
        ApplyLayoutCoreAsync(
            content,
            appId,
            layoutKey,
            data,
            null,
            cancellationToken
        );

    /// <summary>Wraps rendered parts in the variant's layout, or the common one where it has none.</summary>
    public Task<LocalizedMail> ApplyLayoutAsync(
        LocalizedMail content,
        string appId,
        string layoutKey,
        JsonElement data,
        MailTemplateVariant variant,
        CancellationToken cancellationToken
    )
    {
        RequireVariants(variant);
        return ApplyLayoutCoreAsync(
            content,
            appId,
            layoutKey,
            data,
            variant,
            cancellationToken
        );
    }

    public static bool IsIdentifier(string? value) =>
        value is not null && IdentifierFormat().IsMatch(value);

    private async Task<MailTemplate?> ResolveCoreAsync(
        string appId,
        string key,
        string? locale,
        MailTemplateVariant? variant,
        CancellationToken cancellationToken
    )
    {
        RequireIdentifier(appId, nameof(appId));
        RequireIdentifier(key, nameof(key));
        IReadOnlyList<string> chain = locales.Chain(locale);
        IReadOnlyList<MailTemplate> own = [];
        if (variant is not null)
        {
            own = await _variants!.ReadAsync(
                appId,
                key,
                chain,
                variant,
                cancellationToken
            );
            if (!MailTemplateVariantAnswer.IsValid(own, appId, key, chain))
            {
                throw MailTemplateVariantAnswer.Invalid();
            }
        }
        IReadOnlyList<MailTemplate> rows = await store.ReadAsync(
            appId,
            key,
            chain,
            cancellationToken
        );
        foreach (string candidate in chain)
        {
            MailTemplate? match = own.FirstOrDefault(row =>
                row.Locale == candidate
            )
                ?? rows.FirstOrDefault(row =>
                    row.AppId == appId
                    && row.Key == key
                    && row.Locale == candidate
                );
            if (match is not null)
            {
                return match;
            }
        }
        return null;
    }

    private async Task<LocalizedMail> ResolveAndRenderAsync(
        string appId,
        string key,
        string? locale,
        JsonElement data,
        MailTemplateVariant? variant,
        CancellationToken cancellationToken
    )
    {
        MailTemplate template = await ResolveCoreAsync(
            appId,
            key,
            locale,
            variant,
            cancellationToken
        ) ?? throw new MailTemplateNotFoundException();
        return await RenderCoreAsync(
            template,
            data,
            variant,
            cancellationToken
        );
    }

    private async Task<LocalizedMail> RenderCoreAsync(
        MailTemplate template,
        JsonElement data,
        MailTemplateVariant? variant,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(template);
        MailDispatchContext.Use(template.Locale, variant);
        MailTemplateContent content = template.Content;
        content.Validate();
        string subject = await SubjectAsync(
            content.SubjectSource,
            data,
            cancellationToken
        );
        string? html = content.HtmlSource is null
            ? null
            : await renderer.RenderAsync(
                content.HtmlSource,
                data,
                content.HtmlKind,
                cancellationToken
            );
        string text = content.TextSource is null
            ? Derive(html!)
            : await renderer.RenderAsync(
                content.TextSource,
                data,
                TemplateOutputKind.Text,
                cancellationToken
            );
        var mail = new LocalizedMail(
            template.Locale,
            template.Revision,
            subject,
            text,
            html
        );
        return content.LayoutKey is null
            ? mail
            : await ApplyLayoutCoreAsync(
                mail,
                template.AppId,
                content.LayoutKey,
                data,
                variant,
                cancellationToken
            );
    }

    private async Task<LocalizedMail> ApplyLayoutCoreAsync(
        LocalizedMail content,
        string appId,
        string layoutKey,
        JsonElement data,
        MailTemplateVariant? variant,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(content);
        MailDispatchContext.Use(content.Locale, variant);
        MailTemplate layout = await ResolveCoreAsync(
            appId,
            layoutKey,
            content.Locale,
            variant,
            cancellationToken
        ) ?? throw new MailTemplateNotFoundException();
        MailTemplateContent source = layout.Content;
        source.Validate();
        if (
            source.LayoutKey is not null
            || source.HtmlKind != TemplateOutputKind.HtmlExplicitEscaping
        )
        {
            throw new InvalidOperationException(
                "A layout row uses HtmlExplicitEscaping and has no layout of its own."
            );
        }
        using JsonDocument model = LayoutModel(content, data);
        JsonElement slots = model.RootElement;
        string subject = await SubjectAsync(
            source.SubjectSource,
            slots,
            cancellationToken
        );
        string? html = source.HtmlSource is null
            ? content.HtmlBody
            : await renderer.RenderAsync(
                source.HtmlSource,
                slots,
                TemplateOutputKind.HtmlExplicitEscaping,
                cancellationToken
            );
        string text =
            source.TextSource is not null
                ? await renderer.RenderAsync(
                    source.TextSource,
                    slots,
                    TemplateOutputKind.Text,
                    cancellationToken
                )
            : html is null ? content.TextBody
            : Derive(html);
        return new(content.Locale, content.Revision, subject, text, html)
        {
            LayoutKey = layout.Key,
            LayoutRevision = layout.Revision,
        };
    }

    private async Task<string> SubjectAsync(
        string source,
        JsonElement data,
        CancellationToken cancellationToken
    )
    {
        string subject = OneLine(
            await renderer.RenderAsync(
                source,
                data,
                TemplateOutputKind.Text,
                cancellationToken
            )
        );
        return string.IsNullOrWhiteSpace(subject)
            ? throw new InvalidOperationException(
                "A rendered mail subject must be one non-empty line."
            )
            : Cut(subject);
    }

    // A long value such as a name must not hold the mail back.
    private static string Cut(string subject)
    {
        if (subject.Length <= MaximumSubjectLength)
        {
            return subject;
        }
        string text = subject.Trim();
        return text.Length <= MaximumSubjectLength ? text
            : char.IsHighSurrogate(text[MaximumSubjectLength - 1])
                ? text[..(MaximumSubjectLength - 1)]
            : text[..MaximumSubjectLength];
    }

    // A value such as a name can bring a line break, a bidirectional override
    // or an invisible joiner into the subject. Each run of them becomes one
    // space, so the header is one line and the mail still goes. Whole runes are
    // checked: some format characters are surrogate pairs.
    private static string OneLine(string text)
    {
        StringBuilder? line = null;
        bool replaced = false;
        int index = 0;
        foreach (Rune rune in text.EnumerateRunes())
        {
            int length = rune.Utf16SequenceLength;
            if (
                Rune.GetUnicodeCategory(rune)
                is UnicodeCategory.Control
                    or UnicodeCategory.Format
                    or UnicodeCategory.LineSeparator
                    or UnicodeCategory.ParagraphSeparator
            )
            {
                line ??= new StringBuilder(text, 0, index, text.Length);
                if (!replaced)
                {
                    line.Append(' ');
                }
                replaced = true;
            }
            else
            {
                line?.Append(text, index, length);
                replaced = false;
            }
            index += length;
        }
        return line?.ToString() ?? text;
    }

    private string Derive(string html) =>
        _textDeriver?.Derive(html)
        ?? throw new InvalidOperationException(
            "Register an IMailTextDeriver to render templates without a text source."
        );

    private static JsonDocument LayoutModel(
        LocalizedMail content,
        JsonElement data
    )
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("subject", content.Subject);
            writer.WriteString("text", content.TextBody);
            writer.WriteString("body", content.HtmlBody ?? "");
            writer.WritePropertyName("data");
            data.WriteTo(writer);
            writer.WriteEndObject();
        }
        return JsonDocument.Parse(
            buffer.WrittenMemory,
            new JsonDocumentOptions { MaxDepth = 256 }
        );
    }

    // Common texts instead of the variant's would be wrong words without a sign.
    private void RequireVariants(MailTemplateVariant variant)
    {
        ArgumentNullException.ThrowIfNull(variant);
        if (_variants is null)
        {
            throw new InvalidOperationException(
                "Register IMailTemplateVariants to render a variant."
            );
        }
    }

    private static void RequireIdentifier(string value, string name)
    {
        if (!IsIdentifier(value))
        {
            throw new ArgumentException(
                "Mail template app IDs and keys are lower-case identifiers of at most 128 characters.",
                name
            );
        }
    }

    [GeneratedRegex("^[a-z0-9][a-z0-9._-]{0,127}\\z")]
    private static partial Regex IdentifierFormat();
}

/// <summary>
/// Derives plain text from rendered HTML for templates and layouts whose
/// TextSource is null. Input over 1,048,576 characters throws
/// TemplateLimitException.
/// </summary>
public interface IMailTextDeriver
{
    string Derive(string html);
}

/// <summary>
/// The fixed inline images of a layout, such as a logo. The default outbox
/// renderer attaches only those the rendered HTML references by cid.
/// </summary>
public interface IMailLayoutImages
{
    ImmutableArray<MailInlineImage> For(string appId, string layoutKey);
}
