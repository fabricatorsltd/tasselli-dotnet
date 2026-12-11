using System.Globalization;

namespace Tasselli.Authentication.ActionConfirmation;

/// <summary>
/// The typed inputs of an action that the person confirms. Nothing else
/// reaches the digest. Names are 1 to 64 characters and unique per object;
/// numbers travel as strings, so the canonical form has no number at all.
/// </summary>
public sealed class ActionPayload
{
    private readonly Dictionary<string, object?> _members = new(
        StringComparer.Ordinal
    );

    private ActionPayload() { }

    /// <summary>Starts an empty payload.</summary>
    public static ActionPayload Create() => new();

    /// <summary>Adds a text value, or null; throws ArgumentException for a duplicate or invalid name or a lone surrogate.</summary>
    public ActionPayload Add(string name, string? value)
    {
        if (value is not null && !CanonicalJson.IsValidUtf16(value))
        {
            throw new ArgumentException(
                "The value has a lone surrogate.",
                nameof(value)
            );
        }
        return Set(name, value);
    }

    /// <summary>Adds a boolean value.</summary>
    public ActionPayload Add(string name, bool value) => Set(name, value);

    /// <summary>Adds a whole number as its invariant text.</summary>
    public ActionPayload Add(string name, long value) =>
        Set(name, value.ToString(CultureInfo.InvariantCulture));

    /// <summary>Adds a decimal as its invariant text with trailing zeros removed.</summary>
    public ActionPayload Add(string name, decimal value) =>
        Set(name, Decimal(value));

    /// <summary>Adds a Guid as lowercase "D" text.</summary>
    public ActionPayload Add(string name, Guid value) =>
        Set(name, value.ToString("D"));

    /// <summary>Adds an instant as UTC "O" text with seven fractional digits.</summary>
    public ActionPayload Add(string name, DateTimeOffset value) =>
        Set(
            name,
            value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture)
        );

    /// <summary>Adds a nested payload, copied as it is now.</summary>
    public ActionPayload Add(string name, ActionPayload value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return Set(name, value.ToNode());
    }

    /// <summary>Adds a list of nested payloads, each copied as it is now.</summary>
    public ActionPayload Add(string name, IEnumerable<ActionPayload> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        var items = new List<object?>();
        foreach (ActionPayload item in values)
        {
            ArgumentNullException.ThrowIfNull(item, nameof(values));
            items.Add(item.ToNode());
        }
        return Set(name, items);
    }

    internal IReadOnlyDictionary<string, object?> ToNode() =>
        new Dictionary<string, object?>(_members, StringComparer.Ordinal);

    /// <summary>The canonical JSON text of the payload.</summary>
    internal string Canonical() => CanonicalJson.Write(ToNode());

    /// <summary>The size of the canonical UTF-8 form, to hold against MaximumPayloadBytes.</summary>
    internal int CanonicalByteCount() => CanonicalJson.ByteCount(ToNode());

    private ActionPayload Set(string name, object? value)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        if (name.Length > 64)
        {
            throw new ArgumentException(
                "A name is 1 to 64 characters.",
                nameof(name)
            );
        }
        if (!CanonicalJson.IsValidUtf16(name))
        {
            throw new ArgumentException(
                "The name has a lone surrogate.",
                nameof(name)
            );
        }
        if (!_members.TryAdd(name, value))
        {
            throw new ArgumentException(
                $"The name '{name}' is already in this payload.",
                nameof(name)
            );
        }
        return this;
    }

    // Invariant text with trailing zeros of the fraction removed; zero,
    // negative zero included, is "0".
    private static string Decimal(decimal value)
    {
        if (value == 0m)
        {
            return "0";
        }
        string text = value.ToString(CultureInfo.InvariantCulture);
        return text.Contains('.') ? text.TrimEnd('0').TrimEnd('.') : text;
    }
}
