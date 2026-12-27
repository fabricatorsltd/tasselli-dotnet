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

    // Whether the keys of a choice are numbers, in the form of WorkflowOptionKeys.Number.
    public bool HasNumberKeys =>
        Type is WorkflowFieldType.Choice or WorkflowFieldType.Choices
        && AsNumber != 0;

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
        Written(
            WorkflowFieldType.Choice,
            key is null ? null : WorkflowOptionKeys.Text(key)
        );

    // One of the options, whose key is a number: 1.00 is the option "1".
    public static WorkflowValue NumberChoice(decimal? key) =>
        key is { } number
            ? new(
                State.Set,
                WorkflowFieldType.Choice,
                WorkflowOptionKeys.Number(number),
                number: 1
            )
            : Empty;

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

    // Blank keys are no choice, as a blank text is empty.
    public static WorkflowValue Choices(IReadOnlyList<string>? keys) =>
        Chosen(
            [
                .. (keys ?? [])
                    .Where(key => !string.IsNullOrWhiteSpace(key))
                    .Select(WorkflowOptionKeys.Text),
            ],
            numbers: false
        );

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
            (WorkflowFieldType.Choice, _)
                when ReadNumber(value) is { } number => NumberChoice(number),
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
        WorkflowOptionIndex options,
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
            WorkflowFieldType.YesNo => options.Label(
                AsYes ? WorkflowKeys.Yes : WorkflowKeys.No,
                false,
                language
            ),
            WorkflowFieldType.Date => WriteDay(AsInstant, "D", culture),
            WorkflowFieldType.Instant => WriteDay(
                TimeZoneInfo.ConvertTime(AsInstant, zone),
                "f",
                culture
            ),
            WorkflowFieldType.Choice => options.Label(
                AsText,
                HasNumberKeys,
                language
            ),
            WorkflowFieldType.Choices => WriteKeys(options, language),
            WorkflowFieldType.Text or WorkflowFieldType.Address => AsText,
            _ => "",
        };
    }

    private string WriteKeys(WorkflowOptionIndex options, string language)
    {
        bool numbers = HasNumberKeys;
        return string.Join(
            ", ",
            AsKeys.Select(key => options.Label(key, numbers, language))
        );
    }

    // Some calendars know only some centuries, and throw for a day outside them: that day is written in ours.
    private static string WriteDay(
        DateTimeOffset at,
        string format,
        CultureInfo culture
    )
    {
        Calendar calendar = culture.DateTimeFormat.Calendar;
        if (
            at.DateTime >= calendar.MinSupportedDateTime
            && at.DateTime <= calendar.MaxSupportedDateTime
        )
        {
            return at.ToString(format, culture);
        }
        Calendar? gregorian = culture
            .OptionalCalendars.OfType<GregorianCalendar>()
            .FirstOrDefault();
        if (gregorian is null)
        {
            return at.ToString(format, CultureInfo.InvariantCulture);
        }
        var ours = (CultureInfo)culture.Clone();
        ours.DateTimeFormat.Calendar = gregorian;
        return at.ToString(format, ours);
    }

    private static WorkflowValue Chosen(string[] keys, bool numbers) =>
        keys.Length == 0
            ? Empty
            : new WorkflowValue(
                State.Set,
                WorkflowFieldType.Choices,
                keys,
                numbers ? 1 : 0
            );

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
            _ => null,
        };

    // All numbers or none: the two are compared in another way.
    private static WorkflowValue ReadKeys(IEnumerable items)
    {
        var keys = new List<string>();
        int numbers = 0;
        foreach (object? item in items)
        {
            if (item is not null && ReadNumber(item) is { } number)
            {
                numbers++;
                keys.Add(WorkflowOptionKeys.Number(number));
            }
            else if (item is not null && ReadKey(item) is { } key)
            {
                keys.Add(key);
            }
            else
            {
                return Unreadable;
            }
        }
        if (numbers == 0)
        {
            return Choices(keys);
        }
        return numbers == keys.Count
            ? Chosen([.. keys], numbers: true)
            : Unreadable;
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
