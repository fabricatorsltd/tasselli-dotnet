using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Notifications;

/// <summary>Grammar and caps of notification keys, scopes and parameters.</summary>
public static partial class NotificationKeys
{
    /// <summary>Type keys under this prefix belong to Tasselli.</summary>
    public const string ReservedTypePrefix = "tasselli.";

    /// <summary>Scopes under this prefix, in any case, belong to Tasselli.</summary>
    public const string ReservedScopePrefix = "tasselli:";

    /// <summary>The scope of Tasselli's security notifications, shown in every scope.</summary>
    public const string AccountScope = "tasselli:account";

    public const int MinimumTypeLength = 3;
    public const int MaximumTypeLength = 160;
    public const int MaximumScopeLength = 200;
    public const int MaximumKeyLength = 200;
    public const int MaximumParameters = 20;
    public const int MaximumParameterBytes = 2048;
    public const int MaximumParameterNameLength = 64;
    public const int MaximumMentions = 8;
    public const int MaximumGroupsPerReader = 256;
    public const int MaximumLocales = 16;
    public const int MaximumTitleLength = 160;
    public const int MaximumTextLength = 1000;
    public const int MaximumLinkLength = 2048;
    public const int MaximumCategoryLength = 64;

    // Safe integers survive a JavaScript reader without rounding.
    private const long MaximumSafeInteger = 9_007_199_254_740_991;

    /// <summary>
    /// Lowercase dot-separated segments, at least two, 3 to 160 characters;
    /// each segment starts with a letter or digit and then holds letters,
    /// digits, '_' or '-'.
    /// </summary>
    public static bool IsType(string? value) =>
        value is { Length: >= MinimumTypeLength and <= MaximumTypeLength }
        && TypeFormat().IsMatch(value);

    public static bool IsReservedType(string? value) =>
        value is not null
        && value.StartsWith(ReservedTypePrefix, StringComparison.Ordinal);

    /// <summary>1 to 200 ASCII letters, digits, '.', '_', ':', '/' or '-'.</summary>
    public static bool IsScope(string? value) =>
        value is { Length: > 0 and <= MaximumScopeLength }
        && ScopeFormat().IsMatch(value);

    public static bool IsReservedScope(string? value) =>
        value is not null
        && value.StartsWith(
            ReservedScopePrefix,
            StringComparison.OrdinalIgnoreCase
        );

    /// <summary>One or more type segments, each followed by '.', such as "helpdesk." or "helpdesk.tickets.".</summary>
    public static bool IsGrantPrefix(string? value) =>
        value is { Length: > 0 and < MaximumTypeLength }
        && GrantFormat().IsMatch(value);

    /// <summary>True when the grant prefix covers the type key.</summary>
    public static bool IsCovered(string type, string prefix) =>
        type.StartsWith(prefix, StringComparison.Ordinal);

    /// <summary>A publisher app id: the mail template identifier grammar.</summary>
    public static bool IsPublisherApp(string? value) =>
        LocalizedMailTemplates.IsIdentifier(value);

    /// <summary>A source or group key: 1 to 200 characters, not blank, no control or format characters, no unpaired surrogate.</summary>
    public static bool IsKey(string? value) =>
        value is { Length: > 0 and <= MaximumKeyLength }
        && !string.IsNullOrWhiteSpace(value)
        && IsKeyText(value);

    /// <summary>A notification subject: a user id that is not empty and an authority of 1 to 128 characters, not blank, without control characters.</summary>
    public static bool IsSubject(AuthenticationSubject? subject) =>
        subject is not null
        && subject.UserId != Guid.Empty
        && !string.IsNullOrWhiteSpace(subject.Authority)
        && subject.Authority.Length <= 128
        && !subject.Authority.Any(char.IsControl);

    /// <summary>A category: 1 to 64 lowercase letters, digits, '.', '_' or '-', starting with a letter or digit.</summary>
    public static bool IsCategory(string? value) =>
        value is { Length: > 0 and <= MaximumCategoryLength }
        && CategoryFormat().IsMatch(value);

    /// <summary>InApp and Push accept On and Off; Mail accepts Immediate, Daily, Weekly and Off.</summary>
    public static bool IsSetting(InboxChannel channel, InboxSetting setting) =>
        channel switch
        {
            InboxChannel.InApp or InboxChannel.Push => setting
                is InboxSetting.On
                    or InboxSetting.Off,
            InboxChannel.Mail => setting
                is InboxSetting.Immediate
                    or InboxSetting.Daily
                    or InboxSetting.Weekly
                    or InboxSetting.Off,
            _ => false,
        };

    /// <summary>
    /// An undefined element (no parameters), or an object of at most 20
    /// properties in at most 2048 UTF-8 bytes whose names follow the formatter
    /// grammar and whose values are strings or safe integers. The bytes are
    /// the raw JSON text as given, whitespace and escapes included, which is
    /// also what the store keeps.
    /// </summary>
    public static bool AreParameters(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Undefined)
        {
            return true;
        }
        if (
            value.ValueKind != JsonValueKind.Object
            || Encoding.UTF8.GetByteCount(value.GetRawText())
                > MaximumParameterBytes
        )
        {
            return false;
        }
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty property in value.EnumerateObject())
        {
            if (
                names.Count == MaximumParameters
                || !ParameterNameFormat().IsMatch(property.Name)
                || !names.Add(property.Name)
                || !IsParameterValue(property.Value)
            )
            {
                return false;
            }
        }
        return true;
    }

    private static bool IsKeyText(string value)
    {
        ReadOnlySpan<char> rest = value;
        while (!rest.IsEmpty)
        {
            // An unpaired surrogate cannot be stored as UTF-8 or compared
            // reliably, so it fails like a control character.
            if (
                Rune.DecodeFromUtf16(rest, out Rune rune, out int consumed)
                    != System.Buffers.OperationStatus.Done
                || Rune.GetUnicodeCategory(rune)
                    is UnicodeCategory.Control
                        or UnicodeCategory.Format
            )
            {
                return false;
            }
            rest = rest[consumed..];
        }
        return true;
    }

    private static bool IsParameterValue(JsonElement value) =>
        value.ValueKind == JsonValueKind.String
        || value.ValueKind == JsonValueKind.Number
            && value.TryGetInt64(out long number)
            && number is >= -MaximumSafeInteger and <= MaximumSafeInteger;

    [GeneratedRegex("^[a-z0-9][a-z0-9_-]*(\\.[a-z0-9][a-z0-9_-]*)+\\z")]
    private static partial Regex TypeFormat();

    [GeneratedRegex("^([a-z0-9][a-z0-9_-]*\\.)+\\z")]
    private static partial Regex GrantFormat();

    [GeneratedRegex("^[A-Za-z0-9._:/-]+\\z")]
    private static partial Regex ScopeFormat();

    [GeneratedRegex("^[a-z0-9][a-z0-9._-]*\\z")]
    private static partial Regex CategoryFormat();

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]{0,63}\\z")]
    private static partial Regex ParameterNameFormat();
}
