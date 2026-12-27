using System.Text.Json;
using System.Text.Json.Serialization;
using Tasselli.Application.Mailing;

namespace Tasselli.Workflows;

/// <summary>A text by language. The first language stands in for the missing ones. As JSON it is an object whose members are the languages.</summary>
[JsonConverter(typeof(WorkflowTextJson))]
public sealed class WorkflowText
{
    /// <summary>The language of a text without one, such as the name of a team: "und".</summary>
    public const string NoLanguage = "und";

    private readonly KeyValuePair<string, string>[] _texts;

    /// <summary>The languages, in order.</summary>
    public IReadOnlyList<string> Languages { get; }

    /// <summary>Creates a text in one or more languages, each named once.</summary>
    /// <param name="texts">The text of each language, such as "en" or "pt-BR"; the first stands in for the others.</param>
    public WorkflowText(IEnumerable<KeyValuePair<string, string>> texts)
    {
        ArgumentNullException.ThrowIfNull(texts);
        _texts = [.. texts];
        if (
            _texts.Length == 0
            || _texts.Any(text =>
                !MailTemplateLocales.IsLocale(text.Key) || text.Value is null
            )
            || _texts
                .DistinctBy(text => text.Key, StringComparer.OrdinalIgnoreCase)
                .Count() != _texts.Length
        )
        {
            throw new ArgumentException(
                "A text has at least one language, each valid and named once.",
                nameof(texts)
            );
        }
        Languages = Array.ConvertAll(_texts, text => text.Key);
    }

    /// <summary>Creates a text that is the same in every language.</summary>
    /// <param name="text">The text.</param>
    /// <returns>The text under NoLanguage.</returns>
    public static WorkflowText FromString(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return new WorkflowText([new(NoLanguage, text)]);
    }

    /// <summary>Creates a text that is the same in every language.</summary>
    /// <param name="text">The text.</param>
    public static implicit operator WorkflowText(string text) =>
        FromString(text);

    /// <summary>The text in a language, then in its parent (it-CH, then it), then in the first language.</summary>
    /// <param name="language">The language, or null for the first one.</param>
    /// <returns>The text.</returns>
    public string In(string? language) => _texts[IndexOf(language)].Value;

    /// <summary>The text in the first language.</summary>
    public override string ToString() => _texts[0].Value;

    internal int IndexOf(string? language)
    {
        ReadOnlySpan<char> wanted = language;
        while (!wanted.IsEmpty)
        {
            for (int index = 0; index < _texts.Length; index++)
            {
                if (
                    wanted.Equals(
                        _texts[index].Key,
                        StringComparison.OrdinalIgnoreCase
                    )
                )
                {
                    return index;
                }
            }
            wanted = wanted[..Math.Max(wanted.LastIndexOf('-'), 0)];
        }
        return 0;
    }
}

internal sealed class WorkflowTextJson : JsonConverter<WorkflowText>
{
    public override WorkflowText Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options
    )
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException();
        }
        var texts = new List<KeyValuePair<string, string>>();
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            string language = reader.GetString()!;
            if (!reader.Read() || reader.TokenType != JsonTokenType.String)
            {
                throw new JsonException();
            }
            texts.Add(new(language, reader.GetString()!));
        }
        try
        {
            return new WorkflowText(texts);
        }
        catch (ArgumentException exception)
        {
            throw new JsonException(null, exception);
        }
    }

    public override void Write(
        Utf8JsonWriter writer,
        WorkflowText value,
        JsonSerializerOptions options
    )
    {
        writer.WriteStartObject();
        for (int index = 0; index < value.Languages.Count; index++)
        {
            string language = value.Languages[index];
            writer.WriteString(language, value.In(language));
        }
        writer.WriteEndObject();
    }
}
