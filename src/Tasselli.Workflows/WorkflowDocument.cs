using System.Text.Json;
using System.Text.Json.Serialization;

namespace Tasselli.Workflows;

// The JSON of a definition. Everything may be null, so that a draft that is not finished can be read and its problems
// shown; a member that is unknown or given twice stops the reading.
internal sealed class WorkflowDocument
{
    public List<string?>? Languages { get; set; }

    public StartPart? Start { get; set; }

    public List<StatePart?>? States { get; set; }

    public List<TransitionPart?>? Transitions { get; set; }
}

internal sealed class StartPart
{
    public string? To { get; set; }

    public List<EffectPart?>? Then { get; set; }
}

internal sealed class StatePart
{
    public string? Key { get; set; }

    public Dictionary<string, string?>? Label { get; set; }

    public string? Category { get; set; }

    public List<string?>? Marks { get; set; }

    public bool? Retired { get; set; }
}

internal sealed class TransitionPart
{
    public string? Key { get; set; }

    public FromPart? From { get; set; }

    public string? To { get; set; }

    public Dictionary<string, string?>? Label { get; set; }

    public List<WhoPart?>? Who { get; set; }

    public string? Trigger { get; set; }

    // A null here would make a move without conditions of one that had them, so it is told from a missing member.
    public RulePart? When
    {
        get;
        set
        {
            field = value;
            WhenIsNull = value is null;
        }
    }

    public OverridePart? Override { get; set; }

    public Dictionary<string, string?>? Message { get; set; }

    public List<EffectPart?>? Then { get; set; }

    internal bool WhenIsNull { get; private set; }
}

// Null keys stand for "*".
[JsonConverter(typeof(FromPartJson))]
internal sealed record FromPart(List<string?>? Keys);

internal sealed class WhoPart
{
    public string? Permission { get; set; }

    public string? Role { get; set; }

    public string? Person { get; set; }

    public bool? Everyone { get; set; }
}

internal sealed class OverridePart
{
    public List<WhoPart?>? Who { get; set; }
}

internal sealed class RulePart
{
    public List<RulePart?>? All { get; set; }

    public List<RulePart?>? Any { get; set; }

    public string? Field { get; set; }

    public string? Is { get; set; }

    public JsonElement? Value { get; set; }
}

internal sealed class EffectPart
{
    public NotifyPart? Notify { get; set; }

    public MailPart? Mail { get; set; }

    public string? Webhook { get; set; }

    public string? Action { get; set; }

    public Dictionary<string, string?>? Parameters { get; set; }
}

internal sealed class NotifyPart
{
    public List<RecipientPart?>? To { get; set; }

    public Dictionary<string, string?>? Title { get; set; }

    public Dictionary<string, string?>? Text { get; set; }
}

internal sealed class RecipientPart
{
    public string? Person { get; set; }

    public string? Role { get; set; }
}

internal sealed class MailPart
{
    public string? To { get; set; }

    public Dictionary<string, string?>? Title { get; set; }

    public Dictionary<string, string?>? Text { get; set; }
}

internal sealed class FromPartJson : JsonConverter<FromPart>
{
    public override FromPart Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options
    )
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            return reader.ValueTextEquals("*"u8)
                ? new FromPart((List<string?>?)null)
                : throw new JsonException();
        }
        if (reader.TokenType != JsonTokenType.StartArray)
        {
            throw new JsonException();
        }
        var keys = new List<string?>();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
        {
            keys.Add(
                reader.TokenType == JsonTokenType.String
                    ? reader.GetString()
                    : throw new JsonException()
            );
        }
        return new FromPart(keys);
    }

    public override void Write(
        Utf8JsonWriter writer,
        FromPart value,
        JsonSerializerOptions options
    ) => throw new NotSupportedException("A definition is only read.");
}

[JsonSourceGenerationOptions(
    JsonSerializerDefaults.Strict,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    GenerationMode = JsonSourceGenerationMode.Metadata
)]
[JsonSerializable(typeof(WorkflowDocument))]
internal sealed partial class WorkflowJson : JsonSerializerContext;
