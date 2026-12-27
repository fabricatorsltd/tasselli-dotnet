using System.Globalization;

namespace Tasselli.Workflows;

// The forms in which two keys of options are compared. A key is a text, compared without upper and lower case; an id
// has one form. The key of a number is compared as a number, so 1.00 is the option "1".
internal static class WorkflowOptionKeys
{
    public static StringComparer Comparer => StringComparer.OrdinalIgnoreCase;

    public static string Text(string key) =>
        Guid.TryParse(key, out Guid id) ? id.ToString() : key;

    public static string Number(decimal value) =>
        value == 0
            ? "0"
            : value.ToString(
                "0.############################",
                CultureInfo.InvariantCulture
            );

    public static string Number(string key) =>
        decimal.TryParse(
            key,
            NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint,
            CultureInfo.InvariantCulture,
            out decimal value
        )
            ? Number(value)
            : Text(key);
}

// The options of a field or a parameter by their key. The host gives each key once.
internal sealed class WorkflowOptionIndex
{
    private readonly Dictionary<string, WorkflowOption> _byKey;
    private Dictionary<string, WorkflowOption>? _byNumber;

    public static WorkflowOptionIndex None { get; } = new([], "");

    public WorkflowOptionIndex(
        IReadOnlyList<WorkflowOption> options,
        string owner
    )
    {
        _byKey = new(options.Count, WorkflowOptionKeys.Comparer);
        foreach (WorkflowOption option in options)
        {
            if (!_byKey.TryAdd(WorkflowOptionKeys.Text(option.Key), option))
            {
                throw new InvalidOperationException(
                    "An option of '"
                        + owner
                        + "' is given twice; upper and lower case are the same."
                );
            }
        }
    }

    public bool Has(string key) =>
        _byKey.ContainsKey(WorkflowOptionKeys.Text(key));

    // An option that is gone shows its key.
    public string Label(string key, bool isNumber, string language) =>
        (isNumber ? ByNumber() : _byKey).TryGetValue(
            key,
            out WorkflowOption? option
        )
            ? option.Label.In(language)
            : key;

    private Dictionary<string, WorkflowOption> ByNumber()
    {
        if (_byNumber is null)
        {
            var options = new Dictionary<string, WorkflowOption>(
                WorkflowOptionKeys.Comparer
            );
            foreach (WorkflowOption option in _byKey.Values)
            {
                options.TryAdd(WorkflowOptionKeys.Number(option.Key), option);
            }
            _byNumber = options;
        }
        return _byNumber;
    }
}
