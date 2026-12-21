using System.Globalization;
using System.Text;
using Tasselli.Application.Notifications;
using Tasselli.Kernel.Webhooks;

namespace Tasselli.Webhooks;

/// <summary>Grammar and caps of webhook types, scopes and source keys.</summary>
public static class WebhookKeys
{
    /// <summary>Type keys under this prefix belong to Tasselli.</summary>
    public const string ReservedTypePrefix = "tasselli.";

    /// <summary>Source keys under this prefix, in any case, belong to Tasselli.</summary>
    public const string ReservedSourcePrefix = "tasselli:";

    /// <summary>The type of a test message, sent by SendTestAsync.</summary>
    public const string PingType = "tasselli.webhook.ping";

    /// <summary>The type of an endpoint challenge, sent by SendChallengeAsync.</summary>
    public const string ChallengeType = "tasselli.webhook.challenge";

    /// <summary>The longest source key.</summary>
    public const int MaximumSourceKeyLength = 200;

    /// <summary>The most subject keys of one event.</summary>
    public const int MaximumSubjectKeys = 8;

    /// <summary>The longest subject key.</summary>
    public const int MaximumSubjectKeyLength = 200;

    /// <summary>The most types one subscription selects.</summary>
    public const int MaximumTypesPerSubscription = 100;

    /// <summary>The longest subscription description.</summary>
    public const int MaximumDescriptionLength = 200;

    /// <summary>The longest type description.</summary>
    public const int MaximumTypeDescriptionLength = 500;

    /// <summary>The largest example payload of a type, in UTF-8 bytes.</summary>
    public const int MaximumExampleBytes = 4096;

    /// <summary>The most signing secrets of one subscription.</summary>
    public const int MaximumSecrets = StandardWebhookSigner.MaximumSecrets;

    /// <summary>A type key with the notification type grammar.</summary>
    public static bool IsType(string? value) => NotificationKeys.IsType(value);

    /// <summary>A type key under the Tasselli prefix.</summary>
    public static bool IsReservedType(string? value) =>
        value is not null
        && value.StartsWith(ReservedTypePrefix, StringComparison.Ordinal);

    /// <summary>A tenant scope: the notification scope grammar, outside the reserved prefix.</summary>
    public static bool IsScope(string? value) =>
        NotificationKeys.IsScope(value)
        && !NotificationKeys.IsReservedScope(value);

    /// <summary>A source key: 1 to 200 printable ASCII characters, not blank, outside the reserved prefix.</summary>
    public static bool IsSourceKey(string? value) =>
        value is { Length: > 0 and <= MaximumSourceKeyLength }
        && !string.IsNullOrWhiteSpace(value)
        && value.All(character => character is >= ' ' and <= '~')
        && !IsReservedSource(value);

    /// <summary>A source key under the reserved prefix, in any case.</summary>
    public static bool IsReservedSource(string? value) =>
        value is not null
        && value.StartsWith(
            ReservedSourcePrefix,
            StringComparison.OrdinalIgnoreCase
        );

    /// <summary>A subject key: 1 to 200 characters, not blank, no control characters.</summary>
    public static bool IsSubjectKey(string? value) =>
        value is { Length: > 0 and <= MaximumSubjectKeyLength }
        && !string.IsNullOrWhiteSpace(value)
        && !value.Any(char.IsControl);

    // A text of 1 to maximum characters with no control character.
    internal static bool IsText(string? value, int maximum) =>
        value is { Length: > 0 }
        && value.Length <= maximum
        && !string.IsNullOrWhiteSpace(value)
        && !value.Any(char.IsControl);

    // A subscription description: a text that also has no format character
    // (Cf), such as a bidirectional override or isolate, which could reorder
    // the text a co-manager reads around it. Read by code point, so the tag
    // characters above U+FFFF are refused too.
    internal static bool IsDescription(string? value) =>
        IsText(value, MaximumDescriptionLength)
        && !value!
            .EnumerateRunes()
            .Any(rune =>
                Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format
            );
}
