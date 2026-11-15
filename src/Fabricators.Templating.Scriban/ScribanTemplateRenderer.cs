using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using Fabricators.Application.Mailing;
using Scriban;
using Scriban.Runtime;

namespace Fabricators.Templating.Scriban;

public sealed class ScribanTemplateRenderer : ITemplateRenderer
{
    public async Task<string> RenderAsync(
        string source,
        JsonElement data,
        TemplateOutputKind kind,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(source);
        if (
            !Enum.IsDefined(kind)
            || source.Length > 65536
            || data.ValueKind != JsonValueKind.Object
            || data.GetRawText().Length > 65536
        )
        {
            throw new ArgumentException("Template input exceeds its bounds.");
        }
        cancellationToken.ThrowIfCancellationRequested();
        var template = Template.Parse(source);
        if (template.HasErrors)
        {
            throw new ArgumentException("Invalid template syntax.");
        }
        if (template.Page is null)
        {
            return string.Empty;
        }
        var context = new TemplateContext
        {
            StrictVariables = true,
            LoopLimit = 1000,
            RecursiveLimit = 16,
            TemplateLoader = null,
            LimitToString = 1_048_576,
            ObjectRecursionLimit = 16,
            CancellationToken = cancellationToken,
        };
        context.PushGlobal((ScriptObject)Convert(data, kind, 0)!);
        using var writer = new BoundedWriter();
        context.PushOutput(new TextWriterOutput(writer));
        await template.Page.EvaluateAsync(context);
        return writer.ToString();
    }

    private static object? Convert(
        JsonElement value,
        TemplateOutputKind kind,
        int depth
    )
    {
        if (depth > 16)
        {
            throw new ArgumentException("Template data is too deeply nested.");
        }
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                var result = new ScriptObject();
                foreach (JsonProperty property in value.EnumerateObject())
                {
                    result.SetValue(
                        property.Name,
                        Convert(property.Value, kind, depth + 1),
                        true
                    );
                }
                return result;
            case JsonValueKind.Array:
                return new ScriptArray(
                    value
                        .EnumerateArray()
                        .Select(x => Convert(x, kind, depth + 1))
                );
            case JsonValueKind.String:
                return kind == TemplateOutputKind.Html
                    ? WebUtility.HtmlEncode(value.GetString())
                    : value.GetString();
            case JsonValueKind.Number:
                return value.GetDecimal();
            case JsonValueKind.True:
                return true;
            case JsonValueKind.False:
                return false;
            case JsonValueKind.Null:
                return null;
            default:
                throw new ArgumentException("Unsupported template data.");
        }
    }

    private sealed class BoundedWriter : StringWriter
    {
        private const int Maximum = 1_048_576;

        public BoundedWriter()
            : base(new StringBuilder(), CultureInfo.InvariantCulture) { }

        public override void Write(char value)
        {
            Reserve(1);
            base.Write(value);
        }

        public override void Write(string? value)
        {
            Reserve(value?.Length ?? 0);
            base.Write(value);
        }

        public override void Write(char[] buffer, int index, int count)
        {
            Reserve(count);
            base.Write(buffer, index, count);
        }

        public override void Write(ReadOnlySpan<char> buffer)
        {
            Reserve(buffer.Length);
            base.Write(buffer);
        }

        public override Task WriteAsync(char value)
        {
            Write(value);
            return Task.CompletedTask;
        }

        public override Task WriteAsync(string? value)
        {
            Write(value);
            return Task.CompletedTask;
        }

        public override Task WriteAsync(char[] buffer, int index, int count)
        {
            Write(buffer, index, count);
            return Task.CompletedTask;
        }

        public override Task WriteAsync(
            ReadOnlyMemory<char> buffer,
            CancellationToken cancellationToken = default
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.Span);
            return Task.CompletedTask;
        }

        private void Reserve(int count)
        {
            if (GetStringBuilder().Length + count > Maximum)
            {
                throw new InvalidOperationException(
                    "Template output exceeds its bound."
                );
            }
        }
    }
}
