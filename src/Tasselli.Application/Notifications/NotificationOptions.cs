using Tasselli.Application.Mailing;

namespace Tasselli.Application.Notifications;

/// <summary>
/// Trusted host configuration of notification publishing. The notification
/// registration checks IsValid at start.
/// </summary>
public sealed class NotificationOptions
{
    public const int DefaultMaxGroupRecipients = 10_000;
    public const int MaximumGroupRecipients = 1_000_000;
    public const int MaximumUnsubscribeKeys = 8;
    public const int MaximumPreferencesUrlLength = 2048;

    /// <summary>Lifetime of a publication without its own; 1 to 365 days.</summary>
    public TimeSpan DefaultLifetime { get; set; } = TimeSpan.FromDays(90);

    /// <summary>
    /// Origins an absolute https link may point to, such as
    /// "https://app.example.com"; empty, the default, allows only relative
    /// links.
    /// </summary>
    public IList<string> AllowedLinkOrigins { get; set; } = [];

    /// <summary>
    /// The locales texts are stored in, at most 16, the default included. A
    /// publication stores the default and the recipients' locales.
    /// </summary>
    public IList<string> Locales { get; set; } = ["en"];

    /// <summary>
    /// The plural rules of the formatter; every locale in Locales needs one.
    /// Default: the generated CLDR table.
    /// </summary>
    public InboxPluralRules PluralRules { get; set; } = InboxPluralRules.Cldr;

    /// <summary>The locale every publication stores; one of Locales.</summary>
    public string DefaultLocale { get; set; } = "en";

    /// <summary>
    /// The authority of the translation catalogs that hold the type patterns,
    /// passed to ITranslationCatalogSource; 1 to 128 characters.
    /// </summary>
    public string CatalogAuthority { get; set; } = "app";

    /// <summary>
    /// How long a catalog snapshot is reused; zero reads the source on every
    /// publication. 0 to 1 hour, default 30 seconds. When the source fails
    /// the last good snapshot is used at any age, unless the cache dropped it
    /// as idle (it holds at most 1,024 entries).
    /// </summary>
    public TimeSpan CatalogCacheDuration { get; set; } =
        TimeSpan.FromSeconds(30);

    /// <summary>How long one catalog read may take before the last good snapshot is used; 100 ms to 30 seconds.</summary>
    public TimeSpan CatalogTimeout { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>The most subjects one publication reaches through a group; 1 to 1 000 000, default 10 000.</summary>
    public int MaxGroupRecipients { get; set; } = DefaultMaxGroupRecipients;

    /// <summary>
    /// An optional budget per publisher app, kept by the registered
    /// IActionLimiter; null, the default, turns it off. A publication over the
    /// budget throws ActionLimit.Exceeded before anything is added. The moves of
    /// workflows and Tasselli's own notices do not spend it.
    /// </summary>
    public NotificationPublishBudget? PublishBudget { get; set; }

    /// <summary>
    /// The keys of the one-click unsubscribe tokens, at most 8 with distinct
    /// ids: the first signs, all verify. To rotate, put a new key first and
    /// remove the old one once UnsubscribeTokenLifetime has passed. Start
    /// fails without a key when a type that is not mandatory allows mail.
    /// </summary>
    public IList<NotificationUnsubscribeKey> UnsubscribeKeys { get; set; } = [];

    /// <summary>How long an unsubscribe token works after it is issued; 7 to 365 days, default 180.</summary>
    public TimeSpan UnsubscribeTokenLifetime { get; set; } =
        TimeSpan.FromDays(180);

    /// <summary>
    /// Where a GET of the unsubscribe route redirects with 303: a local path
    /// such as "/settings/notifications" or an absolute https URL of at most
    /// 2048 printable ASCII characters; null, the default, answers 404.
    /// </summary>
    public string? PreferencesUrl { get; set; }

    public bool IsValid() =>
        IsLifetime(DefaultLifetime)
        && AllowedLinkOrigins is not null
        && AllowedLinkOrigins.All(IsOrigin)
        && TryLocales() is not null
        && PluralRules is not null
        && Locales.All(PluralRules.Supports)
        && CatalogAuthority is { Length: > 0 and <= 128 }
        && !string.IsNullOrWhiteSpace(CatalogAuthority)
        && !CatalogAuthority.Any(char.IsControl)
        && CatalogCacheDuration >= TimeSpan.Zero
        && CatalogCacheDuration <= TimeSpan.FromHours(1)
        && CatalogTimeout >= TimeSpan.FromMilliseconds(100)
        && CatalogTimeout <= TimeSpan.FromSeconds(30)
        && MaxGroupRecipients is >= 1 and <= MaximumGroupRecipients
        && (PublishBudget is null || PublishBudget.IsValid())
        && AreUnsubscribeKeys(UnsubscribeKeys)
        && UnsubscribeTokenLifetime >= TimeSpan.FromDays(7)
        && UnsubscribeTokenLifetime <= TimeSpan.FromDays(365)
        && (PreferencesUrl is null || IsPreferencesUrl(PreferencesUrl));

    /// <summary>The locales as a fallback chain, or null when Locales or DefaultLocale is invalid.</summary>
    public MailTemplateLocales? TryLocales()
    {
        if (
            Locales is null
            || Locales.Count is 0 or > NotificationKeys.MaximumLocales
        )
        {
            return null;
        }
        try
        {
            return new MailTemplateLocales(Locales, DefaultLocale);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>True for 1 to 365 days, the range of a publication's lifetime.</summary>
    public static bool IsLifetime(TimeSpan value) =>
        value >= TimeSpan.FromDays(1) && value <= TimeSpan.FromDays(365);

    private static bool AreUnsubscribeKeys(
        IList<NotificationUnsubscribeKey>? keys
    ) =>
        keys is not null
        && keys.Count <= MaximumUnsubscribeKeys
        && keys.All(key =>
            key is not null
            && key.Id >= 1
            && !key.Secret.IsDefault
            && key.Secret.Length
                >= NotificationUnsubscribeKey.MinimumSecretBytes
        )
        && keys.Select(key => key.Id).Distinct().Count() == keys.Count;

    // A local path with a single leading slash, or https without user info;
    // printable ASCII only, so it goes into a Location header as it is.
    private static bool IsPreferencesUrl(string value) =>
        value.Length is > 0 and <= MaximumPreferencesUrlLength
        && value.All(character => character is > ' ' and < '\x7F' and not '\\')
        && (
            value[0] == '/'
                ? value.Length == 1 || value[1] != '/'
                : Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
                    && uri.Scheme == Uri.UriSchemeHttps
                    && uri.UserInfo.Length == 0
        );

    // An origin compares with GetLeftPart(UriPartial.Authority), so it has no
    // path, query, fragment, trailing slash or user info.
    private static bool IsOrigin(string? value) =>
        value is not null
        && Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.UserInfo.Length == 0
        && string.Equals(
            uri.GetLeftPart(UriPartial.Authority),
            value,
            StringComparison.OrdinalIgnoreCase
        );
}

/// <summary>At most Max publications per Window for one publisher app; Max 1 to 1000, Window 1 second to 366 days.</summary>
public sealed record NotificationPublishBudget(TimeSpan Window, int Max)
{
    public bool IsValid() =>
        Window >= TimeSpan.FromSeconds(1)
        && Window <= TimeSpan.FromDays(366)
        && Max is >= 1 and <= 1000;
}
