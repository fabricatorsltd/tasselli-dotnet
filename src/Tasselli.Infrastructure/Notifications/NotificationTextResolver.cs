using System.Text.Json;
using Microsoft.Extensions.Options;
using Tasselli.Application.Localization;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;

namespace Tasselli.Infrastructure.Notifications;

internal sealed record NotificationText(
    string Locale,
    string Title,
    string Text,
    string? Revision
);

// Resolves the stored texts of a publication (NT 6.3, 6.5). Per locale the
// first success wins: the tenant pattern, the base pattern, then the same
// two for each parent of the chain. Only the default locale's base pattern
// may fail the publication; every other failure moves on and is counted.
internal sealed class NotificationTextResolver(
    NotificationCatalogCache catalogs,
    IOptions<NotificationOptions> options
)
{
    public MailTemplateLocales Locales { get; } =
        options.Value.TryLocales()
        ?? throw new InvalidOperationException("Invalid notification locales.");

    public InboxPluralRules Rules { get; } = options.Value.PluralRules;

    public async Task<IReadOnlyList<NotificationText>> ResolveAsync(
        NotificationType type,
        string? tenant,
        JsonElement parameters,
        IEnumerable<string?> recipientLocales,
        CancellationToken cancellationToken
    )
    {
        string fallback = Locales.Default;
        var texts = new List<NotificationText>();
        NotificationText? first = null;
        if (tenant is not null)
        {
            first = await TryAsync(
                type,
                tenant,
                fallback,
                parameters,
                cancellationToken
            );
        }
        first ??= await TryAsync(
            type,
            null,
            fallback,
            parameters,
            cancellationToken
        )
            ?? throw new InvalidOperationException(
                "The default base pattern of notification type "
                    + type.Key
                    + " cannot be formatted with the publication's parameters, or its catalog is unavailable."
            );
        texts.Add(first);
        foreach (string target in Targets(recipientLocales))
        {
            foreach (string candidate in Locales.Chain(target))
            {
                if (candidate == fallback)
                {
                    break;
                }
                if (texts.Any(text => text.Locale == candidate))
                {
                    break;
                }
                NotificationText? found = null;
                if (tenant is not null)
                {
                    found = await TryAsync(
                        type,
                        tenant,
                        candidate,
                        parameters,
                        cancellationToken
                    );
                }
                found ??= await TryAsync(
                    type,
                    null,
                    candidate,
                    parameters,
                    cancellationToken
                );
                if (found is not null)
                {
                    texts.Add(found);
                    break;
                }
            }
        }
        return texts;
    }

    // Checks the base pattern of one locale with the type's sample; the start
    // check reports the reason, never a value.
    public async Task<string?> CheckAsync(
        NotificationType type,
        string locale,
        CancellationToken cancellationToken
    )
    {
        CatalogRead read = await catalogs.ReadAsync(
            type.CatalogAppId,
            null,
            locale,
            cancellationToken,
            waitForSource: true
        );
        if (!read.Available)
        {
            return "catalog unavailable";
        }
        var used = new HashSet<string>(StringComparer.Ordinal);
        foreach (string key in new[] { type.TitleKey, type.TextKey })
        {
            if (
                read.Snapshot?.Messages.TryGetValue(key, out string? source)
                is not true
            )
            {
                return "missing key";
            }
            if (
                !InboxMessagePattern.TryParse(
                    source,
                    out InboxMessagePattern? pattern
                )
            )
            {
                return "malformed pattern";
            }
            if (
                !pattern
                    .Format(
                        locale,
                        NotificationMessages.Values(type.Sample),
                        key == type.TitleKey
                            ? InboxFormatLimits.Title
                            : InboxFormatLimits.Text,
                        Rules
                    )
                    .Succeeded
            )
            {
                return "sample parameters do not fit";
            }
            used.UnionWith(pattern.Parameters);
        }
        // A declared parameter no pattern uses was swallowed by an
        // apostrophe (l'{name}) or forgotten.
        return
            type.Sample.ValueKind == JsonValueKind.Object
            && type.Sample.EnumerateObject()
                .Any(property => !used.Contains(property.Name))
            ? "declared parameter never used"
            : null;
    }

    // The first allowlisted locale of each recipient's chain, at most 16
    // stored locales with the default.
    private IEnumerable<string> Targets(IEnumerable<string?> recipients) =>
        recipients
            .Select(locale => Locales.Chain(locale)[0])
            .Where(locale => locale != Locales.Default)
            .Distinct(StringComparer.Ordinal)
            .Take(NotificationKeys.MaximumLocales - 1);

    private async Task<NotificationText?> TryAsync(
        NotificationType type,
        string? tenant,
        string locale,
        JsonElement parameters,
        CancellationToken cancellationToken
    )
    {
        CatalogRead read = await catalogs.ReadAsync(
            type.CatalogAppId,
            tenant,
            locale,
            cancellationToken
        );
        string? reason = read switch
        {
            { Available: false } => "unavailable",
            { Snapshot: null } => "missing catalog",
            _ => null,
        };
        string? title = null;
        string? text = null;
        if (reason is null)
        {
            TranslationCatalogSnapshot snapshot = read.Snapshot!;
            title = Format(snapshot, type.TitleKey, locale, parameters, true);
            text = Format(snapshot, type.TextKey, locale, parameters, false);
            reason = title is null || text is null ? "pattern" : null;
        }
        if (reason is not null)
        {
            NotificationTelemetry.TextFallbacks.Add(
                1,
                new("type", type.Key),
                new("locale", locale),
                new("tenant", tenant is not null),
                new("reason", reason)
            );
            return null;
        }
        return new(locale, title!, text!, read.Snapshot!.Revision);
    }

    private string? Format(
        TranslationCatalogSnapshot snapshot,
        string key,
        string locale,
        JsonElement parameters,
        bool title
    ) =>
        snapshot.Messages.TryGetValue(key, out string? source)
            ? NotificationMessages.Format(
                source,
                locale,
                NotificationMessages.Values(parameters),
                title,
                Rules
            )
            : null;
}
