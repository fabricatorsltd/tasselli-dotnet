using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Fabricators.Application.Mailing;

/// <summary>
/// Scriban sources of one stored template. The subject and text render as
/// Text; HtmlSource renders with HtmlKind, either Html or HtmlExplicitEscaping.
/// </summary>
public sealed record MailTemplateContent(
    string SubjectSource,
    string TextSource,
    string? HtmlSource = null
)
{
    public const int MaximumSubjectSourceLength = 2000;
    public const int MaximumBodySourceLength = 65_536;

    public TemplateOutputKind HtmlKind { get; init; } = TemplateOutputKind.Html;

    /// <summary>
    /// The store-managed revision: a SHA-256 of the sources and HTML kind, so
    /// every edit changes it and seed migrations can compute it.
    /// </summary>
    public string ComputeRevision()
    {
        Validate();
        string canonical = string.Join(
            '\0',
            "mail-template-v1",
            ((int)HtmlKind).ToString(CultureInfo.InvariantCulture),
            Field(SubjectSource),
            Field(TextSource),
            HtmlSource is null ? "-" : Field(HtmlSource)
        );
        return Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(canonical))
        );
    }

    public void Validate()
    {
        if (
            SubjectSource is null
            || TextSource is null
            || string.IsNullOrWhiteSpace(SubjectSource)
            || SubjectSource.Length > MaximumSubjectSourceLength
            || TextSource.Length > MaximumBodySourceLength
            || HtmlSource?.Length > MaximumBodySourceLength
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

/// <summary>Rendered parts of a resolved template; the content may hold personal data.</summary>
public sealed record LocalizedMail(
    string Locale,
    string Revision,
    string Subject,
    string TextBody,
    string? HtmlBody
)
{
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
/// and renders through ITemplateRenderer. There is no lookup cache: parsing is
/// cached by the renderer per source content, so edits and new rows apply on
/// the next render.
/// </summary>
public sealed partial class LocalizedMailTemplates(
    IMailTemplateStore store,
    ITemplateRenderer renderer,
    MailTemplateLocales locales
)
{
    public const int MaximumSubjectLength = 998;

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

    public async Task<MailTemplate?> ResolveAsync(
        string appId,
        string key,
        string? locale,
        CancellationToken cancellationToken = default
    )
    {
        RequireIdentifier(appId, nameof(appId));
        RequireIdentifier(key, nameof(key));
        IReadOnlyList<string> chain = locales.Chain(locale);
        IReadOnlyList<MailTemplate> rows = await store.ReadAsync(
            appId,
            key,
            chain,
            cancellationToken
        );
        foreach (string candidate in chain)
        {
            MailTemplate? match = rows.FirstOrDefault(row =>
                row.AppId == appId && row.Key == key && row.Locale == candidate
            );
            if (match is not null)
            {
                return match;
            }
        }
        return null;
    }

    public async Task<LocalizedMail> RenderAsync(
        string appId,
        string key,
        string? locale,
        JsonElement data,
        CancellationToken cancellationToken = default
    )
    {
        MailTemplate template = await ResolveAsync(
            appId,
            key,
            locale,
            cancellationToken
        ) ?? throw new InvalidOperationException("Mail template not found.");
        return await RenderAsync(template, data, cancellationToken);
    }

    public async Task<LocalizedMail> RenderAsync(
        MailTemplate template,
        JsonElement data,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(template);
        MailTemplateContent content = template.Content;
        content.Validate();
        string subject = await renderer.RenderAsync(
            content.SubjectSource,
            data,
            TemplateOutputKind.Text,
            cancellationToken
        );
        if (
            subject.Length is 0 or > MaximumSubjectLength
            || subject.Any(character =>
                char.GetUnicodeCategory(character)
                    is UnicodeCategory.Control
                        or UnicodeCategory.Format
                        or UnicodeCategory.LineSeparator
                        or UnicodeCategory.ParagraphSeparator
            )
        )
        {
            throw new InvalidOperationException(
                "A rendered mail subject must be one non-empty line of at most 998 characters."
            );
        }
        string text = await renderer.RenderAsync(
            content.TextSource,
            data,
            TemplateOutputKind.Text,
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
        return new(template.Locale, template.Revision, subject, text, html);
    }

    public static bool IsIdentifier(string? value) =>
        value is not null && IdentifierFormat().IsMatch(value);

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
