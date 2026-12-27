using System.Collections;
using System.Globalization;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Workflows;

// The value of a field, in the one form its type has. An empty value has no form.
internal readonly struct WorkflowValue
{
    private readonly State _state;
    private readonly object? _reference;

    // Something the type cannot hold, such as an enum number without a name. It is not empty: a rule on it cannot be
    // checked, so it refuses the move.
    public static WorkflowValue Unreadable { get; } =
        new(State.Unreadable, default);

    public static WorkflowValue Empty => default;

    public bool IsEmpty => _state == State.Empty;

    public WorkflowFieldType Type { get; }

    public string AsText => (string)_reference!;

    public decimal AsNumber { get; }

    public bool AsYes => AsNumber != 0;

    public DateOnly AsDate => DateOnly.FromDateTime(AsInstant.DateTime);

    public DateTimeOffset AsInstant { get; }

    public IReadOnlyList<string> AsKeys => (IReadOnlyList<string>)_reference!;

    public IReadOnlyList<AuthenticationSubject> AsPeople =>
        (IReadOnlyList<AuthenticationSubject>)_reference!;

    private WorkflowValue(
        State state,
        WorkflowFieldType type,
        object? reference = null,
        decimal number = 0,
        DateTimeOffset at = default
    )
    {
        _state = state;
        Type = type;
        _reference = reference;
        AsNumber = number;
        AsInstant = at;
    }

    // A text of blanks is empty: "write a resolution first" is not met by a space.
    public static WorkflowValue Text(string? value) =>
        Written(WorkflowFieldType.Text, value);

    public static WorkflowValue Address(string? value) =>
        Written(WorkflowFieldType.Address, value);

    public static WorkflowValue Choice(string? key) =>
        Written(WorkflowFieldType.Choice, key);

    public static WorkflowValue Number(decimal? value) =>
        value is { } number
            ? new(State.Set, WorkflowFieldType.Number, number: number)
            : Empty;

    public static WorkflowValue YesNo(bool? value) =>
        value is { } yes
            ? new(State.Set, WorkflowFieldType.YesNo, number: yes ? 1 : 0)
            : Empty;

    public static WorkflowValue Date(DateOnly? value) =>
        value is { } date
            ? new(
                State.Set,
                WorkflowFieldType.Date,
                at: new DateTimeOffset(date, TimeOnly.MinValue, TimeSpan.Zero)
            )
            : Empty;

    public static WorkflowValue Instant(DateTimeOffset? value) =>
        value is { } at
            ? new(State.Set, WorkflowFieldType.Instant, at: at)
            : Empty;

    public static WorkflowValue Choices(IReadOnlyList<string>? keys) =>
        keys is { Count: > 0 }
            ? new(State.Set, WorkflowFieldType.Choices, keys)
            : Empty;

    public static WorkflowValue People(
        IReadOnlyList<AuthenticationSubject>? people
    ) =>
        people is { Count: > 0 }
            ? new(State.Set, WorkflowFieldType.Person, people)
            : Empty;

    // The value of a computed or custom field, which the host gives as an object.
    public static WorkflowValue From(WorkflowFieldType type, object? value) =>
        (type, value) switch
        {
            (_, null) => Empty,
            (WorkflowFieldType.Text, string text) => Text(text),
            (WorkflowFieldType.Text, Guid id) => Text(id.ToString()),
            (WorkflowFieldType.Number, _)
                when ReadNumber(value) is { } number => Number(number),
            (WorkflowFieldType.YesNo, bool yes) => YesNo(yes),
            (WorkflowFieldType.Date, DateOnly date) => Date(date),
            (WorkflowFieldType.Instant, DateTimeOffset at) => Instant(at),
            (WorkflowFieldType.Instant, DateTime at) => Instant(ReadUtc(at)),
            (WorkflowFieldType.Choice, _) when ReadKey(value) is { } key =>
                Choice(key),
            (WorkflowFieldType.Choices, IEnumerable items and not string) =>
                ReadKeys(items),
            (WorkflowFieldType.Person, AuthenticationSubject person) => People([
                person,
            ]),
            (
                WorkflowFieldType.Person,
                IReadOnlyList<AuthenticationSubject> people
            ) => People(people),
            (WorkflowFieldType.Address, string address) => Address(address),
            _ => Unreadable,
        };

    // Whether a rule can read it as this type.
    public bool Reads(WorkflowFieldType type) =>
        _state == State.Empty || _state == State.Set && Type == type;

    public string Write(
        IReadOnlyList<WorkflowOption> options,
        string language,
        CultureInfo culture,
        TimeZoneInfo zone
    )
    {
        if (IsEmpty)
        {
            return "";
        }
        return Type switch
        {
            WorkflowFieldType.Number => AsNumber.ToString(
                "N" + AsNumber.Scale.ToString(CultureInfo.InvariantCulture),
                culture
            ),
            WorkflowFieldType.YesNo => Label(
                options,
                AsYes ? WorkflowKeys.Yes : WorkflowKeys.No,
                language
            ),
            WorkflowFieldType.Date => AsInstant.ToString("D", culture),
            WorkflowFieldType.Instant => TimeZoneInfo
                .ConvertTime(AsInstant, zone)
                .ToString("f", culture),
            WorkflowFieldType.Choice => Label(options, AsText, language),
            WorkflowFieldType.Choices => string.Join(
                ", ",
                AsKeys.Select(key => Label(options, key, language))
            ),
            WorkflowFieldType.Text or WorkflowFieldType.Address => AsText,
            _ => "",
        };
    }

    // An option that is gone shows its key.
    private static string Label(
        IReadOnlyList<WorkflowOption> options,
        string key,
        string language
    ) => options.Find(key)?.Label.In(language) ?? key;

    private static WorkflowValue Written(
        WorkflowFieldType type,
        string? value
    ) =>
        string.IsNullOrWhiteSpace(value)
            ? Empty
            : new WorkflowValue(State.Set, type, value);

    private static decimal? ReadNumber(object value) =>
        value switch
        {
            int number => number,
            long number => number,
            decimal number => number,
            short number => number,
            byte number => number,
            sbyte number => number,
            ushort number => number,
            uint number => number,
            ulong number => number,
            _ => null,
        };

    private static DateTimeOffset ReadUtc(DateTime value) =>
        value.Kind == DateTimeKind.Local
            ? new DateTimeOffset(value)
            : new DateTimeOffset(DateTime.SpecifyKind(value, DateTimeKind.Utc));

    private static string? ReadKey(object value) =>
        value switch
        {
            string text => text,
            Enum => Enum.GetName(value.GetType(), value),
            Guid id => id.ToString(),
            _ => ReadNumber(value)?.ToString(CultureInfo.InvariantCulture),
        };

    private static WorkflowValue ReadKeys(IEnumerable items)
    {
        var keys = new List<string>();
        foreach (object? item in items)
        {
            if (item is null || ReadKey(item) is not { } key)
            {
                return Unreadable;
            }
            keys.Add(key);
        }
        return Choices(keys);
    }

    private enum State : byte
    {
        Empty,
        Set,
        Unreadable,
    }
}

// Reads the fields it is given and puts each one in the values.
internal delegate ValueTask WorkflowValueReader(
    IReadOnlyList<string> fields,
    WorkflowValues values,
    CancellationToken cancellationToken
);

// The values of one entity during one call. Each field is read once, and only when something needs it.
internal sealed class WorkflowValues(WorkflowValueReader reader)
{
    private readonly Dictionary<string, WorkflowValue> _current = new(
        StringComparer.Ordinal
    );
    private Dictionary<string, WorkflowValue>? _loaded;

    public void Set(string field, WorkflowValue value) =>
        _current[field] = value;

    // Persons are compared with the actor as they were loaded, so that a request cannot first make its sender the
    // assignee. Every other rule reads the value now in memory.
    public void SetPeople(
        string field,
        WorkflowValue loaded,
        WorkflowValue current
    )
    {
        _loaded ??= new(StringComparer.Ordinal);
        _loaded[field] = loaded;
        _current[field] = current;
    }

    public WorkflowValue Current(string field) => _current[field];

    public WorkflowValue Loaded(string field) =>
        _loaded is not null
        && _loaded.TryGetValue(field, out WorkflowValue value)
            ? value
            : throw new InvalidOperationException(
                "A workflow field with persons was set without its loaded value."
            );

    public async ValueTask LoadAsync(
        IReadOnlyList<string> fields,
        CancellationToken cancellationToken
    )
    {
        List<string>? missing = null;
        foreach (string field in fields)
        {
            if (!_current.ContainsKey(field))
            {
                (missing ??= []).Add(field);
            }
        }
        if (missing is null)
        {
            return;
        }
        await reader(missing, this, cancellationToken).ConfigureAwait(false);
        foreach (string field in missing)
        {
            if (!_current.ContainsKey(field))
            {
                throw new InvalidOperationException(
                    "The workflow field '" + field + "' was not read."
                );
            }
        }
    }
}
