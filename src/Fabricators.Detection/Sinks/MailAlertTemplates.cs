using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;

namespace Fabricators.Detection.Sinks;

// The packaged alert mails, plain text in en and it. A template is a subject
// line, a blank line and the body. A body line that holds a placeholder with
// an empty value is dropped, so optional fields leave no label behind.
internal static partial class MailAlertTemplates
{
    private const string Prefix = "Fabricators.Detection.Templates.";

    public static bool IsCulture(string culture) => culture is "en" or "it";

    public static (string Subject, string Body) Render(
        string kind,
        string culture,
        IReadOnlyDictionary<string, string> values
    )
    {
        string[] lines = Load(kind, culture).Split('\n');
        string subject = Fill(lines[0], values).Trim();
        StringBuilder body = new();
        foreach (string line in lines.Skip(2))
        {
            if (Placeholder().Matches(line).Any(m => Value(values, m) is ""))
            {
                continue;
            }
            body.Append(Fill(line, values)).Append('\n');
        }
        return (subject, body.ToString().TrimEnd('\n') + "\n");
    }

    private static string Fill(
        string line,
        IReadOnlyDictionary<string, string> values
    ) =>
        // One pass, so a value that looks like a placeholder stays text.
        Placeholder().Replace(line, m => Value(values, m));

    private static string Value(
        IReadOnlyDictionary<string, string> values,
        Match match
    ) => values.GetValueOrDefault(match.Groups[1].Value, "");

    private static string Load(string kind, string culture)
    {
        string name = string.Create(
            CultureInfo.InvariantCulture,
            $"{Prefix}{kind}.{culture}.txt"
        );
        using Stream stream =
            typeof(MailAlertTemplates).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidDataException(
                "The packaged alert mail template '" + name + "' is missing."
            );
        using StreamReader reader = new(stream, Encoding.UTF8);
        return reader
            .ReadToEnd()
            .Replace("\r\n", "\n", StringComparison.Ordinal);
    }

    [GeneratedRegex(@"\{\{([A-Za-z]+)\}\}")]
    private static partial Regex Placeholder();
}
