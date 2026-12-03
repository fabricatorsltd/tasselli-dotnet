using System.Text.Json;
using Tasselli.Application.Notifications;

namespace Tasselli.Infrastructure.Notifications;

// Publication parameters as message values: strings and safe integers, the
// only kinds NotificationKeys.AreParameters accepts.
internal static class NotificationMessages
{
    public static IReadOnlyDictionary<string, InboxMessageValue> Values(
        JsonElement parameters
    )
    {
        var values = new Dictionary<string, InboxMessageValue>(
            StringComparer.Ordinal
        );
        if (parameters.ValueKind != JsonValueKind.Object)
        {
            return values;
        }
        foreach (JsonProperty property in parameters.EnumerateObject())
        {
            if (property.Value.ValueKind == JsonValueKind.String)
            {
                values[property.Name] = InboxMessageValue.FromText(
                    property.Value.GetString()!
                );
            }
            else if (property.Value.TryGetInt64(out long number))
            {
                values[property.Name] = InboxMessageValue.FromInteger(number);
            }
        }
        return values;
    }

    // Null when the pattern is malformed or the values do not fit it.
    public static string? Format(
        string source,
        string locale,
        IReadOnlyDictionary<string, InboxMessageValue> values,
        bool title,
        InboxPluralRules rules
    ) =>
        InboxMessagePattern.TryParse(source, out InboxMessagePattern? pattern)
            ? pattern
                .Format(
                    locale,
                    values,
                    title ? InboxFormatLimits.Title : InboxFormatLimits.Text,
                    rules
                )
                .Text
            : null;
}
