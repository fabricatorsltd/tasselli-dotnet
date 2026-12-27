using System.Collections.Frozen;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Tasselli.Workflows;

internal enum WorkflowOperator
{
    Empty,
    NotEmpty,
    Equal,
    NotEqual,
    Contains,
    StartsWith,
    Less,
    AtMost,
    More,
    AtLeast,
    Yes,
    No,
    Before,
    After,
    On,
    OlderThan,
    Within,
    OneOf,
    AnyOf,
    AllOf,
    NoneOf,
    Actor,
    NotActor,
}

internal static class WorkflowOperators
{
    // The place is the value of the enum.
    private static readonly string[] AllNames =
    [
        "empty",
        "not-empty",
        "equal",
        "not-equal",
        "contains",
        "starts-with",
        "less",
        "at-most",
        "more",
        "at-least",
        "yes",
        "no",
        "before",
        "after",
        "on",
        "older-than",
        "within",
        "one-of",
        "any-of",
        "all-of",
        "none-of",
        "actor",
        "not-actor",
    ];

    private static readonly FrozenDictionary<string, WorkflowOperator> ByName =
        AllNames
            .Select((name, index) => (name, index))
            .ToFrozenDictionary(
                item => item.name,
                item => (WorkflowOperator)item.index,
                StringComparer.Ordinal
            );

    private static readonly FrozenDictionary<
        WorkflowFieldType,
        IReadOnlyList<string>
    > ByType = Enum.GetValues<WorkflowFieldType>()
        .ToFrozenDictionary(
            type => type,
            type =>
                (IReadOnlyList<string>)
                    [
                        .. Enum.GetValues<WorkflowOperator>()
                            .Where(item => Allows(type, item))
                            .Select(item => AllNames[(int)item]),
                    ]
        );

    public static IReadOnlyList<string> Names(WorkflowFieldType type) =>
        ByType.TryGetValue(type, out IReadOnlyList<string>? names)
            ? names
            : throw new InvalidOperationException(
                "A workflow field has an unknown type."
            );

    public static WorkflowOperator? Find(string name) =>
        ByName.TryGetValue(name, out WorkflowOperator found) ? found : null;

    public static string Name(WorkflowOperator operation) =>
        AllNames[(int)operation];

    public static bool TakesValue(WorkflowOperator operation) =>
        operation
            is not (
                WorkflowOperator.Empty
                or WorkflowOperator.NotEmpty
                or WorkflowOperator.Yes
                or WorkflowOperator.No
                or WorkflowOperator.Actor
                or WorkflowOperator.NotActor
            );

    public static bool Allows(
        WorkflowFieldType type,
        WorkflowOperator operation
    ) =>
        operation is WorkflowOperator.Empty or WorkflowOperator.NotEmpty
        || type switch
        {
            WorkflowFieldType.Text => operation
                is WorkflowOperator.Equal
                    or WorkflowOperator.NotEqual
                    or WorkflowOperator.Contains
                    or WorkflowOperator.StartsWith,
            WorkflowFieldType.Number => operation
                is WorkflowOperator.Equal
                    or WorkflowOperator.NotEqual
                    or WorkflowOperator.Less
                    or WorkflowOperator.AtMost
                    or WorkflowOperator.More
                    or WorkflowOperator.AtLeast,
            WorkflowFieldType.YesNo => operation
                is WorkflowOperator.Yes
                    or WorkflowOperator.No,
            WorkflowFieldType.Date => operation
                is WorkflowOperator.Before
                    or WorkflowOperator.After
                    or WorkflowOperator.On
                    or WorkflowOperator.OlderThan
                    or WorkflowOperator.Within,
            WorkflowFieldType.Instant => operation
                is WorkflowOperator.Before
                    or WorkflowOperator.After
                    or WorkflowOperator.OlderThan
                    or WorkflowOperator.Within,
            WorkflowFieldType.Choice => operation
                is WorkflowOperator.OneOf
                    or WorkflowOperator.NoneOf,
            WorkflowFieldType.Choices => operation
                is WorkflowOperator.AnyOf
                    or WorkflowOperator.AllOf
                    or WorkflowOperator.NoneOf,
            WorkflowFieldType.Person => operation
                is WorkflowOperator.Actor
                    or WorkflowOperator.NotActor,
            _ => false,
        };

    // Whether the value of a condition has the form that the type and the operator need.
    public static bool Fits(
        WorkflowFieldType type,
        WorkflowOperator operation,
        WorkflowOperand operand
    ) =>
        !TakesValue(operation)
        || type switch
        {
            WorkflowFieldType.Text => operand.Text is not null,
            WorkflowFieldType.Number => operand.Number is not null,
            WorkflowFieldType.Date => operation
                is WorkflowOperator.OlderThan
                    or WorkflowOperator.Within
                ? operand.Days is not null
                : operand.Date is not null,
            WorkflowFieldType.Instant => operation
                is WorkflowOperator.OlderThan
                    or WorkflowOperator.Within
                ? operand.Duration is not null
                : operand.Instant is not null,
            WorkflowFieldType.Choice or WorkflowFieldType.Choices =>
                operand.Keys is not null,
            _ => false,
        };
}

// The value of a condition in every form it can have. The type of the field says which one counts, and can change
// after the definition was read.
internal sealed partial record WorkflowOperand
{
    private const int MaximumDays = 36_500;
    private const int MaximumOptionLength = 200;

    private readonly HashSet<string>? _keys;
    private readonly HashSet<string>? _numberKeys;

    private static readonly string[] InstantFormats =
    [
        "yyyy-MM-dd'T'HH:mmzzz",
        "yyyy-MM-dd'T'HH:mm:sszzz",
        "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz",
        "yyyy-MM-dd'T'HH:mm'Z'",
        "yyyy-MM-dd'T'HH:mm:ss'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'",
    ];

    public static WorkflowOperand None { get; } = new();

    public string? Text { get; private init; }

    public decimal? Number { get; private init; }

    public int? Days { get; private init; }

    public DateOnly? Date { get; private init; }

    public DateTimeOffset? Instant { get; private init; }

    public TimeSpan? Duration { get; private init; }

    // The options as they are written, for the check that each one exists.
    public IReadOnlyList<string>? Keys { get; private init; }

    private WorkflowOperand() { }

    private WorkflowOperand(List<string> keys)
    {
        Keys = keys;
        _keys = keys.Select(WorkflowOptionKeys.Text)
            .ToHashSet(WorkflowOptionKeys.Comparer);
        _numberKeys = keys.Select(WorkflowOptionKeys.Number)
            .ToHashSet(WorkflowOptionKeys.Comparer);
    }

    // The options in the form that the keys of a value have.
    public HashSet<string> KeySet(in WorkflowValue value) =>
        value.HasNumberKeys ? _numberKeys! : _keys!;

    // Null for a JSON value that no operator takes.
    public static WorkflowOperand? Read(JsonElement value) =>
        value.ValueKind switch
        {
            JsonValueKind.String => ReadText(ReadString(value)),
            JsonValueKind.Number when value.TryGetDecimal(out decimal number) =>
                new()
                {
                    Number = number,
                    Days =
                        number is >= 0 and <= MaximumDays
                        && decimal.IsInteger(number)
                            ? (int)number
                            : null,
                },
            JsonValueKind.Array => ReadKeys(value),
            _ => null,
        };

    private static WorkflowOperand? ReadText(string? text) =>
        string.IsNullOrWhiteSpace(text)
        || text.Length > WorkflowLimits.MaximumTextLength
            ? null
            : new()
            {
                Text = text,
                Date = DateOnly.TryParseExact(
                    text,
                    "yyyy-MM-dd",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.None,
                    out DateOnly date
                )
                    ? date
                    : null,
                Instant = DateTimeOffset.TryParseExact(
                    text,
                    InstantFormats,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal,
                    out DateTimeOffset instant
                )
                    ? instant
                    : null,
                Duration = ReadDuration(text),
            };

    private static WorkflowOperand? ReadKeys(JsonElement value)
    {
        var keys = new List<string>(value.GetArrayLength());
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (
                item.ValueKind != JsonValueKind.String
                || ReadString(item)
                    is not { Length: > 0 and <= MaximumOptionLength } key
            )
            {
                return null;
            }
            keys.Add(key);
        }
        return keys.Count == 0 ? null : new WorkflowOperand(keys);
    }

    // Null for half of a surrogate pair, which JSON can write and a text cannot hold.
    private static string? ReadString(JsonElement value)
    {
        try
        {
            return value.GetString();
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    // Weeks, days, hours and minutes: a month has no fixed length.
    private static TimeSpan? ReadDuration(string text)
    {
        Match match = DurationFormat().Match(text);
        if (!match.Success)
        {
            return null;
        }
        long minutes =
            (Part(match, 1) * 7 + Part(match, 2)) * 24 * 60
            + Part(match, 3) * 60
            + Part(match, 4);
        return minutes <= MaximumDays * 24L * 60
            ? TimeSpan.FromMinutes(minutes)
            : null;
    }

    private static long Part(Match match, int group) =>
        match.Groups[group] is { Success: true } part
            ? long.Parse(part.ValueSpan, CultureInfo.InvariantCulture)
            : 0;

    [GeneratedRegex(
        "^P(?=[0-9T])(?:([0-9]{1,6})W)?(?:([0-9]{1,6})D)?(?:T(?=[0-9])(?:([0-9]{1,6})H)?(?:([0-9]{1,8})M)?)?\\z"
    )]
    private static partial Regex DurationFormat();
}
