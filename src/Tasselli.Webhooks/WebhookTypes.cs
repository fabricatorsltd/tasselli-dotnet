using System.Collections.Frozen;
using System.Text;
using System.Text.Json;

namespace Tasselli.Webhooks;

/// <summary>One event type as the catalog shows it.</summary>
/// <param name="Key">The type key, such as "invoice.paid".</param>
/// <param name="Description">What the event means.</param>
/// <param name="Example">An example of the data object, or null.</param>
/// <param name="Deprecated">Whether a newer type replaces it.</param>
/// <param name="ReplacedBy">The replacing type key, or null.</param>
public sealed record WebhookTypeInfo(
    string Key,
    string Description,
    JsonElement? Example,
    bool Deprecated,
    string? ReplacedBy
);

/// <summary>Hides event types from a scope, for a plan without the feature.</summary>
public interface IWebhookTypeAccess
{
    /// <summary>Whether the scope may subscribe to the type and receive it.</summary>
    ValueTask<bool> VisibleAsync(
        string scope,
        string type,
        CancellationToken cancellationToken
    );
}

/// <summary>Declares the event types of a host.</summary>
public sealed class WebhookTypeRegistryBuilder
{
    private readonly SortedDictionary<string, WebhookTypeBuilder> _types = new(
        StringComparer.Ordinal
    );

    /// <summary>Declares one type; a key under "tasselli." is refused.</summary>
    /// <param name="key">The type key.</param>
    /// <param name="configure">Sets its description, example and deprecation.</param>
    /// <returns>This builder.</returns>
    public WebhookTypeRegistryBuilder Type(
        string key,
        Action<WebhookTypeBuilder> configure
    )
    {
        ArgumentNullException.ThrowIfNull(configure);
        if (!WebhookKeys.IsType(key) || WebhookKeys.IsReservedType(key))
        {
            throw new ArgumentException(
                "A webhook type is a lowercase dotted key outside \"tasselli.\".",
                nameof(key)
            );
        }
        if (_types.ContainsKey(key))
        {
            throw new ArgumentException(
                "The webhook type is declared twice.",
                nameof(key)
            );
        }
        var builder = new WebhookTypeBuilder(key);
        configure(builder);
        _types.Add(key, builder);
        return this;
    }

    internal WebhookTypeRegistry Build()
    {
        var infos = new Dictionary<string, WebhookTypeInfo>(
            StringComparer.Ordinal
        );
        foreach (WebhookTypeBuilder type in _types.Values)
        {
            if (type.Text is null)
            {
                throw new InvalidOperationException(
                    "Every webhook type has a description."
                );
            }
            if (
                type.Replacement is { } replacement
                && !_types.ContainsKey(replacement)
            )
            {
                throw new InvalidOperationException(
                    "A deprecated webhook type names a replacement that is declared."
                );
            }
            infos.Add(
                type.Key,
                new WebhookTypeInfo(
                    type.Key,
                    type.Text,
                    type.Sample,
                    type.IsDeprecated,
                    type.Replacement
                )
            );
        }
        infos.Add(
            WebhookKeys.PingType,
            new WebhookTypeInfo(
                WebhookKeys.PingType,
                "A test message sent on request.",
                null,
                false,
                null
            )
        );
        infos.Add(
            WebhookKeys.ChallengeType,
            new WebhookTypeInfo(
                WebhookKeys.ChallengeType,
                "A challenge that verifies an endpoint, sent on request.",
                null,
                false,
                null
            )
        );
        return new WebhookTypeRegistry(
            infos,
            _types
                .Values.Where(type => type.IsCollapsing)
                .Select(type => type.Key)
        );
    }
}

/// <summary>Describes one declared event type.</summary>
public sealed class WebhookTypeBuilder
{
    internal string Key { get; }

    internal string? Text { get; private set; }

    internal JsonElement? Sample { get; private set; }

    internal bool IsDeprecated { get; private set; }

    internal string? Replacement { get; private set; }

    internal bool IsCollapsing { get; private set; }

    internal WebhookTypeBuilder(string key) => Key = key;

    /// <summary>What the event means: 1 to 500 characters, no control characters.</summary>
    /// <param name="description">The description.</param>
    /// <returns>This builder.</returns>
    public WebhookTypeBuilder Describe(string description)
    {
        if (
            !WebhookKeys.IsText(
                description,
                WebhookKeys.MaximumTypeDescriptionLength
            )
        )
        {
            throw new ArgumentException(
                "A type description has 1 to 500 characters and no control character.",
                nameof(description)
            );
        }
        Text = description;
        return this;
    }

    /// <summary>An example of the data object, shown in the catalog: at most 4 KiB.</summary>
    /// <param name="data">The example.</param>
    /// <returns>This builder.</returns>
    public WebhookTypeBuilder Example(JsonElement data)
    {
        string text = data.GetRawText();
        if (
            data.ValueKind != JsonValueKind.Object
            || Encoding.UTF8.GetByteCount(text)
                > WebhookKeys.MaximumExampleBytes
        )
        {
            throw new ArgumentException(
                "An example is a JSON object of at most 4 KiB.",
                nameof(data)
            );
        }
        using var copy = JsonDocument.Parse(text);
        Sample = copy.RootElement.Clone();
        return this;
    }

    /// <summary>Marks the type deprecated, optionally naming the type that replaces it.</summary>
    /// <param name="replacedBy">The replacing type key, declared in the same registry.</param>
    /// <returns>This builder.</returns>
    public WebhookTypeBuilder Deprecated(string? replacedBy = null)
    {
        if (
            replacedBy is not null
            && (
                !WebhookKeys.IsType(replacedBy)
                || WebhookKeys.IsReservedType(replacedBy)
                || replacedBy == Key
            )
        )
        {
            throw new ArgumentException(
                "A replacement is another declared type key.",
                nameof(replacedBy)
            );
        }
        IsDeprecated = true;
        Replacement = replacedBy;
        return this;
    }

    /// <summary>For a type that only signals that something changed: a 2xx to a delivery's first attempt also ends, unsent, up to 1,000 deliveries of the type that already waited for the same subscription. A consumer must have one subscription for the type, or deduplicate per subscription; otherwise a signal can be lost.</summary>
    /// <returns>This builder.</returns>
    public WebhookTypeBuilder CollapsePending()
    {
        IsCollapsing = true;
        return this;
    }
}

// The declared types, built once at registration.
internal sealed class WebhookTypeRegistry(
    IReadOnlyDictionary<string, WebhookTypeInfo> types,
    IEnumerable<string> collapsing
)
{
    private readonly FrozenDictionary<string, WebhookTypeInfo> _types =
        types.ToFrozenDictionary(StringComparer.Ordinal);
    private readonly FrozenSet<string> _collapsing = collapsing.ToFrozenSet(
        StringComparer.Ordinal
    );

    // The types a product declared, in key order; the reserved ones are not among them.
    public IReadOnlyList<WebhookTypeInfo> Declared { get; } =
    [
        .. types
            .Values.Where(info => !WebhookKeys.IsReservedType(info.Key))
            .OrderBy(info => info.Key, StringComparer.Ordinal),
    ];

    public WebhookTypeInfo? Find(string key) =>
        _types.TryGetValue(key, out WebhookTypeInfo? info) ? info : null;

    public bool Collapses(string key) => _collapsing.Contains(key);
}
