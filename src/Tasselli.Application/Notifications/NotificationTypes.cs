using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Text.Json;

namespace Tasselli.Application.Notifications;

/// <summary>A registered notification type. A channel the type does not allow is always Off.</summary>
public sealed class NotificationType
{
    private readonly InboxSetting inApp;
    private readonly InboxSetting mail;
    private readonly InboxSetting push;
    private readonly InboxChannelSet channels;

    public string Key { get; }

    /// <summary>The app of the translation catalog that holds the title and text patterns.</summary>
    public string CatalogAppId { get; }
    public string TitleKey { get; }
    public string TextKey { get; }

    /// <summary>True when every publication carries its texts; CatalogAppId, TitleKey and TextKey are then empty.</summary>
    public bool PublisherTexts { get; }
    public string? Category { get; }

    /// <summary>Mandatory types ignore preferences on the channels they allow and never go to a digest.</summary>
    public bool Mandatory { get; }

    /// <summary>Sample parameters for the start-time pattern check; their names are the declared parameters.</summary>
    public JsonElement Sample { get; }

    /// <summary>True when a push shows the title and leaves the text out.</summary>
    public bool PushTitleOnly { get; }

    /// <summary>The fixed texts a push shows in place of those of the notification; empty without them.</summary>
    public ImmutableArray<InboxPublicationText> PushTexts { get; }

    /// <summary>True when a push asks to pass a Focus and goes before the ordinary ones.</summary>
    public bool PushUrgent { get; }

    internal NotificationType(
        string key,
        string catalogAppId,
        string titleKey,
        string textKey,
        bool publisherTexts,
        string? category,
        bool mandatory,
        InboxChannelSet channels,
        InboxSetting inApp,
        InboxSetting mail,
        InboxSetting push,
        JsonElement sample,
        bool pushTitleOnly,
        ImmutableArray<InboxPublicationText> pushTexts,
        bool pushUrgent
    )
    {
        Key = key;
        CatalogAppId = catalogAppId;
        TitleKey = titleKey;
        TextKey = textKey;
        PublisherTexts = publisherTexts;
        Category = category;
        Mandatory = mandatory;
        this.channels = channels;
        this.inApp = inApp;
        this.mail = mail;
        this.push = push;
        Sample = sample;
        PushTitleOnly = pushTitleOnly;
        PushTexts = pushTexts;
        PushUrgent = pushUrgent;
    }

    public bool Allows(InboxChannel channel) => channels.Contains(channel);

    /// <summary>The setting a subject without a stored preference gets.</summary>
    public InboxSetting Default(InboxChannel channel) =>
        channel switch
        {
            InboxChannel.InApp => inApp,
            InboxChannel.Mail => mail,
            InboxChannel.Push => push,
            _ => throw new ArgumentOutOfRangeException(nameof(channel)),
        };

    public override string ToString() => "[notification type " + Key + "]";
}

internal readonly record struct InboxChannelSet(
    bool InApp,
    bool Mail,
    bool Push
)
{
    public bool Contains(InboxChannel channel) =>
        channel switch
        {
            InboxChannel.InApp => InApp,
            InboxChannel.Mail => Mail,
            InboxChannel.Push => Push,
            _ => false,
        };
}

/// <summary>Lets PublisherApp publish every type whose key starts with Prefix.</summary>
public sealed record NotificationGrant(string PublisherApp, string Prefix);

/// <summary>
/// Describes one type. Either Catalog or PublisherTexts is required. Allow
/// defaults to InApp only. Without Defaults an allowed channel starts On
/// (InApp and Push) or Immediate (Mail).
/// </summary>
public sealed class NotificationTypeBuilder
{
    // TranslationCatalogOptions.MaximumKeyLength defaults to 256.
    private const int CatalogKeyLength = 256;

    private static readonly JsonElement Empty = JsonDocument
        .Parse("{}")
        .RootElement.Clone();

    private readonly string key;
    private string? catalogAppId;
    private string? titleKey;
    private string? textKey;
    private bool publisherTexts;
    private string? category;
    private bool mandatory;
    private (
        InboxSetting InApp,
        InboxSetting Mail,
        InboxSetting? Push
    )? defaults;
    private InboxChannelSet channels = new(
        InApp: true,
        Mail: false,
        Push: false
    );
    private bool pushTitleOnly;
    private ImmutableArray<InboxPublicationText> pushTexts = [];
    private bool pushUrgent;
    private JsonElement sample;

    internal NotificationTypeBuilder(string key) => this.key = key;

    /// <summary>The translation catalog app and the keys of the title and text patterns.</summary>
    public NotificationTypeBuilder Catalog(
        string appId,
        string titleKey,
        string textKey
    )
    {
        if (
            !Text(appId, 128)
            || !Text(titleKey, CatalogKeyLength)
            || !Text(textKey, CatalogKeyLength)
        )
        {
            throw Invalid("an invalid catalog app or key");
        }
        catalogAppId = appId;
        this.titleKey = titleKey;
        this.textKey = textKey;
        return this;
    }

    /// <summary>Every publication carries its title and text in InboxPublication.Texts, instead of Catalog. Sample is then not used.</summary>
    public NotificationTypeBuilder PublisherTexts()
    {
        publisherTexts = true;
        return this;
    }

    public NotificationTypeBuilder Category(string category)
    {
        if (!NotificationKeys.IsCategory(category))
        {
            throw Invalid("an invalid category");
        }
        this.category = category;
        return this;
    }

    /// <summary>The settings of a subject without a stored preference, per channel. Push is On when it is left out and the type allows it.</summary>
    public NotificationTypeBuilder Defaults(
        InboxSetting inApp,
        InboxSetting mail,
        InboxSetting? push = null
    )
    {
        if (
            !NotificationKeys.IsSetting(InboxChannel.InApp, inApp)
            || !NotificationKeys.IsSetting(InboxChannel.Mail, mail)
            || push is { } chosen
                && !NotificationKeys.IsSetting(InboxChannel.Push, chosen)
        )
        {
            throw Invalid("a default the channel does not accept");
        }
        defaults = (inApp, mail, push);
        return this;
    }

    /// <summary>The channels the type may use; replaces the earlier list.</summary>
    public NotificationTypeBuilder Allow(params InboxChannel[] channels)
    {
        ArgumentNullException.ThrowIfNull(channels);
        if (channels.Length == 0 || channels.Any(item => !Enum.IsDefined(item)))
        {
            throw Invalid("no channel or an unknown channel");
        }
        this.channels = new(
            channels.Contains(InboxChannel.InApp),
            channels.Contains(InboxChannel.Mail),
            channels.Contains(InboxChannel.Push)
        );
        return this;
    }

    /// <summary>The subject cannot mute the allowed channels; mail is always Immediate.</summary>
    public NotificationTypeBuilder Mandatory()
    {
        mandatory = true;
        return this;
    }

    /// <summary>A push passes through Apple, Google or the service of a browser and shows on a locked screen: this one shows the title and leaves the text out.</summary>
    public NotificationTypeBuilder PushTitleOnly()
    {
        pushTitleOnly = true;
        return this;
    }

    /// <summary>
    /// A push of this type waits for the person now and is worthless soon, such
    /// as a request to approve a sign-in: it asks to pass a Focus, and it does
    /// not wait behind the ordinary ones. Not for news. The person can turn that
    /// off on the phone.
    /// </summary>
    public NotificationTypeBuilder PushUrgent()
    {
        pushUrgent = true;
        return this;
    }

    /// <summary>
    /// A push shows these fixed texts, one for each locale, and nothing of the
    /// notification. The default locale is required; an empty Text shows the
    /// title alone. The dispatcher checks the locales at start.
    /// </summary>
    public NotificationTypeBuilder PushText(params InboxPublicationText[] texts)
    {
        ArgumentNullException.ThrowIfNull(texts);
        if (texts.Length == 0)
        {
            throw Invalid("no push text");
        }
        pushTexts = [.. texts];
        return this;
    }

    /// <summary>An object of string or safe integer values, as a publication's Params.</summary>
    public NotificationTypeBuilder Sample(JsonElement parameters)
    {
        if (!NotificationKeys.AreParameters(parameters))
        {
            throw Invalid("invalid sample parameters");
        }
        sample =
            parameters.ValueKind == JsonValueKind.Undefined
                ? default
                : parameters.Clone();
        return this;
    }

    internal NotificationType Build()
    {
        if (publisherTexts && catalogAppId is not null)
        {
            throw Invalid("both a catalog and publisher texts");
        }
        if (!publisherTexts && catalogAppId is null)
        {
            throw Invalid("neither a catalog nor publisher texts");
        }
        InboxSetting inApp = Setting(InboxChannel.InApp, defaults?.InApp);
        InboxSetting mail = Setting(InboxChannel.Mail, defaults?.Mail);
        InboxSetting push = Setting(InboxChannel.Push, defaults?.Push);
        if (pushTitleOnly && pushTexts.Length > 0)
        {
            throw Invalid("both a push with the title only and push texts");
        }
        if ((pushTitleOnly || pushTexts.Length > 0) && !channels.Push)
        {
            throw Invalid("a push text on a type that does not allow a push");
        }
        if (pushUrgent && !channels.Push)
        {
            throw Invalid(
                "an urgent push on a type that does not allow a push"
            );
        }
        return new(
            key,
            catalogAppId ?? "",
            titleKey ?? "",
            textKey ?? "",
            publisherTexts,
            category,
            mandatory,
            channels,
            inApp,
            mail,
            push,
            sample.ValueKind == JsonValueKind.Undefined ? Empty : sample,
            pushTitleOnly,
            pushTexts,
            pushUrgent
        );
    }

    private InboxSetting Setting(InboxChannel channel, InboxSetting? chosen)
    {
        InboxSetting open =
            channel == InboxChannel.Mail
                ? InboxSetting.Immediate
                : InboxSetting.On;
        if (!channels.Contains(channel))
        {
            return chosen is null or InboxSetting.Off
                ? InboxSetting.Off
                : throw Invalid(
                    "a default other than Off on a channel it does not allow"
                );
        }
        if (mandatory && chosen is not null && chosen != open)
        {
            throw Invalid(
                "a mandatory default other than On or Immediate on an allowed channel"
            );
        }
        return chosen ?? open;
    }

    private ArgumentException Invalid(string reason) =>
        new($"Notification type {key} has {reason}.");

    private static bool Text(string? value, int maximum) =>
        value is { Length: > 0 }
        && value.Length <= maximum
        && !string.IsNullOrWhiteSpace(value)
        && !value.Any(char.IsControl);
}

/// <summary>
/// Collects types and grants. Each call validates its input at once; Build
/// also refuses a type that no grant covers, since nobody could publish it.
/// </summary>
public sealed class NotificationTypeRegistryBuilder
{
    // Tasselli's security publisher; no product grant may name it.
    private const string ReservedPublisherApp = "tasselli";

    private readonly Dictionary<string, NotificationType> types = new(
        StringComparer.Ordinal
    );
    private readonly List<NotificationGrant> grants = [];

    /// <summary>Registers a product type; keys under "tasselli." are refused.</summary>
    public NotificationTypeRegistryBuilder Add(
        string type,
        Action<NotificationTypeBuilder> configure
    )
    {
        if (NotificationKeys.IsReservedType(type))
        {
            throw new ArgumentException(
                "Type keys under \"tasselli.\" are reserved for Tasselli.",
                nameof(type)
            );
        }
        return Register(type, configure);
    }

    /// <summary>Lets publisherApp publish the types under prefix, which ends with '.'; the prefix "tasselli." and the publisher app "tasselli" are refused.</summary>
    public NotificationTypeRegistryBuilder Grant(
        string publisherApp,
        string prefix
    )
    {
        if (NotificationKeys.IsReservedType(prefix))
        {
            throw new ArgumentException(
                "Grants under \"tasselli.\" are reserved for Tasselli.",
                nameof(prefix)
            );
        }
        if (
            string.Equals(
                publisherApp,
                ReservedPublisherApp,
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            throw new ArgumentException(
                "The publisher app \"tasselli\" is reserved for Tasselli.",
                nameof(publisherApp)
            );
        }
        return AddGrant(publisherApp, prefix);
    }

    // Tasselli's own types: only assemblies that see the internals register them.
    internal NotificationTypeRegistryBuilder AddTasselli(
        string type,
        Action<NotificationTypeBuilder> configure
    ) =>
        NotificationKeys.IsReservedType(type)
            ? Register(type, configure)
            : throw new ArgumentException(
                "Tasselli types live under \"tasselli.\".",
                nameof(type)
            );

    internal NotificationTypeRegistryBuilder GrantTasselli(
        string publisherApp
    ) => AddGrant(publisherApp, NotificationKeys.ReservedTypePrefix);

    public NotificationTypeRegistry Build()
    {
        string[] uncovered =
        [
            .. types
                .Keys.Where(type =>
                    !grants.Any(grant =>
                        NotificationKeys.IsCovered(type, grant.Prefix)
                    )
                )
                .Order(StringComparer.Ordinal),
        ];
        if (uncovered.Length > 0)
        {
            throw new InvalidOperationException(
                "No grant covers the notification types "
                    + string.Join(", ", uncovered)
                    + "."
            );
        }
        return new(
            types.ToFrozenDictionary(StringComparer.Ordinal),
            [.. grants]
        );
    }

    private NotificationTypeRegistryBuilder Register(
        string type,
        Action<NotificationTypeBuilder> configure
    )
    {
        ArgumentNullException.ThrowIfNull(configure);
        if (!NotificationKeys.IsType(type))
        {
            throw new ArgumentException(
                "Invalid notification type key.",
                nameof(type)
            );
        }
        if (types.ContainsKey(type))
        {
            throw new ArgumentException(
                $"Notification type {type} is registered twice.",
                nameof(type)
            );
        }
        var builder = new NotificationTypeBuilder(type);
        configure(builder);
        types.Add(type, builder.Build());
        return this;
    }

    private NotificationTypeRegistryBuilder AddGrant(
        string publisherApp,
        string prefix
    )
    {
        if (!NotificationKeys.IsPublisherApp(publisherApp))
        {
            throw new ArgumentException(
                "Invalid publisher app.",
                nameof(publisherApp)
            );
        }
        if (!NotificationKeys.IsGrantPrefix(prefix))
        {
            throw new ArgumentException(
                "A grant prefix is one or more type segments, each followed by '.'.",
                nameof(prefix)
            );
        }
        var grant = new NotificationGrant(publisherApp, prefix);
        if (!grants.Contains(grant))
        {
            grants.Add(grant);
        }
        return this;
    }
}

/// <summary>The registered types and grants; immutable.</summary>
public sealed class NotificationTypeRegistry
{
    private readonly FrozenDictionary<string, NotificationType> types;

    public IReadOnlyCollection<NotificationType> Types => types.Values;
    public IReadOnlyList<NotificationGrant> Grants { get; }

    internal NotificationTypeRegistry(
        FrozenDictionary<string, NotificationType> types,
        IReadOnlyList<NotificationGrant> grants
    )
    {
        this.types = types;
        Grants = grants;
    }

    public NotificationType? Find(string type) =>
        type is not null && types.TryGetValue(type, out NotificationType? found)
            ? found
            : null;

    /// <summary>True when the type is registered and a grant of publisherApp covers it.</summary>
    public bool IsGranted(string publisherApp, string type) =>
        Find(type) is not null
        && Grants.Any(grant =>
            string.Equals(
                grant.PublisherApp,
                publisherApp,
                StringComparison.Ordinal
            ) && NotificationKeys.IsCovered(type, grant.Prefix)
        );

    // Every AddTasselliNotificationTypes call contributes one delegate; they
    // run on one builder, so a key registered by two calls is refused too.
    internal static NotificationTypeRegistry Create(
        IEnumerable<NotificationTypeContribution> contributions
    )
    {
        var builder = new NotificationTypeRegistryBuilder();
        foreach (NotificationTypeContribution contribution in contributions)
        {
            contribution.Configure(builder);
        }
        return builder.Build();
    }
}

internal sealed record NotificationTypeContribution(
    Action<NotificationTypeRegistryBuilder> Configure
);
