using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using Tasselli.Application.Notifications;

namespace Tasselli.Workflows;

// A title or a text with its placeholders, split once for each language. "{{" and "}}" stand for a brace.
internal sealed class WorkflowTemplate
{
    private readonly WorkflowText _text;
    private readonly Version[] _versions;

    // The fields that the text shows, without the names of the states.
    public IReadOnlyList<string> Fields { get; }

    public string Path { get; }

    private WorkflowTemplate(WorkflowText text, Version[] versions, string path)
    {
        _text = text;
        _versions = versions;
        Path = path;
        Fields =
        [
            .. versions
                .SelectMany(version => version.Segments)
                .Where(segment =>
                    segment.IsField
                    && segment.Text
                        is not (WorkflowKeys.MoveFrom or WorkflowKeys.MoveTo)
                )
                .Select(segment => segment.Text)
                .Distinct(StringComparer.Ordinal),
        ];
    }

    // The language is the one whose braces are wrong.
    public static bool TryParse(
        WorkflowText text,
        string path,
        [NotNullWhen(true)] out WorkflowTemplate? template,
        [NotNullWhen(false)] out string? language
    )
    {
        var versions = new Version[text.Languages.Count];
        for (int index = 0; index < versions.Length; index++)
        {
            language = text.Languages[index];
            if (Split(text.In(language)) is not { } segments)
            {
                template = null;
                return false;
            }
            versions[index] = new Version(language, segments);
        }
        template = new WorkflowTemplate(text, versions, path);
        language = null;
        return true;
    }

    // Values are put in once, so a value with braces shows them. The result is cut to the limits of a notification,
    // and a title has no line break. A title that comes out blank becomes the name of the transition, or at the start
    // the one of the state: a notification needs a title.
    public string Fill(
        string? language,
        InboxFormatLimits limits,
        WorkflowTextValues values
    )
    {
        Version version = _versions[_text.IndexOf(language)];
        int enough = limits.MaximumLength * 4;
        var result = new StringBuilder();
        foreach (Segment segment in version.Segments)
        {
            string part = segment.IsField
                ? values.Write(segment.Text, version.Language, version.Culture)
                : segment.Text;
            result.Append(part.AsSpan(0, Math.Min(part.Length, enough)));
            if (result.Length > enough)
            {
                break;
            }
        }
        string filled = InboxText.CleanOutput(result.ToString(), limits);
        return !limits.AllowNewlines && string.IsNullOrWhiteSpace(filled)
            ? InboxText.CleanOutput(values.Name(version.Language), limits)
            : filled;
    }

    private static Segment[]? Split(string text)
    {
        var segments = new List<Segment>();
        var literal = new StringBuilder();
        int index = 0;
        while (index < text.Length)
        {
            char character = text[index];
            if (character is not ('{' or '}'))
            {
                literal.Append(character);
                index++;
                continue;
            }
            if (index + 1 < text.Length && text[index + 1] == character)
            {
                literal.Append(character);
                index += 2;
                continue;
            }
            int end = character == '{' ? text.IndexOf('}', index) : -1;
            if (end < 0 || !IsName(text[(index + 1)..end]))
            {
                return null;
            }
            if (literal.Length > 0)
            {
                segments.Add(new Segment(false, literal.ToString()));
                literal.Clear();
            }
            segments.Add(new Segment(true, text[(index + 1)..end]));
            index = end + 1;
        }
        if (literal.Length > 0)
        {
            segments.Add(new Segment(false, literal.ToString()));
        }
        return [.. segments];
    }

    private static bool IsName(string name) =>
        name is WorkflowKeys.MoveFrom or WorkflowKeys.MoveTo
        || WorkflowKeys.IsKey(name)
        || name.StartsWith(WorkflowKeys.CustomPrefix, StringComparison.Ordinal)
            && WorkflowKeys.IsKey(name[WorkflowKeys.CustomPrefix.Length..]);

    private static CultureInfo Culture(string language)
    {
        if (language == WorkflowText.NoLanguage)
        {
            return CultureInfo.InvariantCulture;
        }
        try
        {
            return CultureInfo.GetCultureInfo(language);
        }
        catch (CultureNotFoundException)
        {
            // The platform does not know the language, or has no cultures at all.
            return CultureInfo.InvariantCulture;
        }
    }

    // The culture is looked up only for a text that is written: the platform keeps each one it was asked for, and a
    // draft can name any language.
    private sealed record Version(string Language, Segment[] Segments)
    {
        public CultureInfo Culture =>
            field ??= WorkflowTemplate.Culture(Language);
    }

    // The text itself, or the key of a field.
    private readonly record struct Segment(bool IsField, string Text);
}

// The values that the texts of one move show.
internal sealed class WorkflowTextValues(
    WorkflowCatalog catalog,
    WorkflowValues values,
    TimeZoneInfo zone,
    WorkflowDecision decision
)
{
    public string Name(string language) =>
        (decision.Transition?.Label ?? decision.To.Label).In(language);

    public string Write(string field, string language, CultureInfo culture) =>
        field switch
        {
            // Empty at the start, which comes from nowhere.
            WorkflowKeys.MoveFrom => decision.From?.Label.In(language) ?? "",
            WorkflowKeys.MoveTo => decision.To.Label.In(language),
            _ => values
                .Current(field)
                .Write(catalog.Options(field), language, culture, zone),
        };
}
