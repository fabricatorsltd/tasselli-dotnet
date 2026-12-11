using System.Globalization;
using System.Text;

namespace Tasselli.Authentication.ActionConfirmation;

// RFC 8785 (JCS) for the subset the action binding uses: strings, true,
// false, null, objects and arrays. There are no numbers: the digest documents
// carry their version as the string "1" and the payload carries numbers as
// strings. Nodes are string, bool, null, IReadOnlyDictionary<string, object?>
// and IReadOnlyList<object?>.
//
// Utf8JsonWriter is not used: its default encoder escapes non-ASCII, '+',
// '<', '>', '&' and '\'', which JCS forbids. JCS escapes exactly what ES6
// JSON.stringify does: '"', '\\' and the controls below U+0020.
internal static class CanonicalJson
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal static string Write(object? node)
    {
        var builder = new StringBuilder();
        Append(builder, node);
        return builder.ToString();
    }

    internal static byte[] ToUtf8(object? node) => Utf8.GetBytes(Write(node));

    internal static int ByteCount(object? node) =>
        Utf8.GetByteCount(Write(node));

    // True when every surrogate is half of a valid pair.
    internal static bool IsValidUtf16(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            if (char.IsHighSurrogate(value[i]))
            {
                if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                {
                    return false;
                }
                i++;
            }
            else if (char.IsLowSurrogate(value[i]))
            {
                return false;
            }
        }
        return true;
    }

    private static void Append(StringBuilder builder, object? node)
    {
        switch (node)
        {
            case null:
                builder.Append("null");
                break;
            case string text:
                AppendString(builder, text);
                break;
            case bool flag:
                builder.Append(flag ? "true" : "false");
                break;
            case IReadOnlyDictionary<string, object?> members:
                builder.Append('{');
                string[] names = [.. members.Keys];
                Array.Sort(names, StringComparer.Ordinal);
                for (int i = 0; i < names.Length; i++)
                {
                    if (i > 0)
                    {
                        builder.Append(',');
                    }
                    AppendString(builder, names[i]);
                    builder.Append(':');
                    Append(builder, members[names[i]]);
                }
                builder.Append('}');
                break;
            case IReadOnlyList<object?> items:
                builder.Append('[');
                for (int i = 0; i < items.Count; i++)
                {
                    if (i > 0)
                    {
                        builder.Append(',');
                    }
                    Append(builder, items[i]);
                }
                builder.Append(']');
                break;
            default:
                throw new ArgumentException(
                    $"{node.GetType().Name} is not canonical JSON.",
                    nameof(node)
                );
        }
    }

    private static void AppendString(StringBuilder builder, string value)
    {
        if (!IsValidUtf16(value))
        {
            throw new ArgumentException(
                "The text has a lone surrogate.",
                nameof(value)
            );
        }
        builder.Append('"');
        foreach (char c in value)
        {
            switch (c)
            {
                case '"':
                    builder.Append("\\\"");
                    break;
                case '\\':
                    builder.Append("\\\\");
                    break;
                case '\b':
                    builder.Append("\\b");
                    break;
                case '\t':
                    builder.Append("\\t");
                    break;
                case '\n':
                    builder.Append("\\n");
                    break;
                case '\f':
                    builder.Append("\\f");
                    break;
                case '\r':
                    builder.Append("\\r");
                    break;
                case < ' ':
                    builder
                        .Append("\\u00")
                        .Append(
                            ((int)c).ToString(
                                "x2",
                                CultureInfo.InvariantCulture
                            )
                        );
                    break;
                default:
                    builder.Append(c);
                    break;
            }
        }
        builder.Append('"');
    }
}
