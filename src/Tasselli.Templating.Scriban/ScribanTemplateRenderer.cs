using System.Buffers;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Scriban;
using Scriban.Parsing;
using Scriban.Runtime;
using Scriban.Syntax;
using Tasselli.Application.Mailing;
using ZiggyCreatures.Caching.Fusion;

namespace Tasselli.Templating.Scriban;

public sealed class ScribanTemplateRenderer : ITemplateRenderer, IDisposable
{
    // For each match: a match cannot be cancelled while it runs.
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(1);

    private readonly MemoryCache? _memory;
    private readonly FusionCache? _cache;
    private readonly int _sourceLimit;
    private readonly int _modelLimit;
    private readonly int _outputLimit;
    private readonly int _loopLimit;
    private long _parseCount;
    private bool _disposed;
    public TemplateCacheStatistics CacheStatistics =>
        new(Interlocked.Read(ref _parseCount), _memory?.Count ?? 0);

    public ScribanTemplateRenderer()
        : this(Options.Create(new TemplateCacheOptions())) { }

    public ScribanTemplateRenderer(IOptions<TemplateCacheOptions> options)
        : this(options, Options.Create(new TemplateRenderOptions())) { }

    public ScribanTemplateRenderer(
        IOptions<TemplateCacheOptions> options,
        IOptions<TemplateRenderOptions> rendering
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(rendering);
        TemplateRenderOptions limits = rendering.Value;
        if (!limits.IsValid())
        {
            throw new OptionsValidationException(
                nameof(TemplateRenderOptions),
                typeof(TemplateRenderOptions),
                ["Invalid template render bounds."]
            );
        }
        _sourceLimit = limits.MaximumSourceCharacters;
        _modelLimit = limits.MaximumModelCharacters;
        _outputLimit = limits.MaximumOutputCharacters;
        _loopLimit = limits.MaximumLoopIterations;
        TemplateCacheOptions settings = options.Value;
        if (!settings.IsValid())
        {
            throw new OptionsValidationException(
                nameof(TemplateCacheOptions),
                typeof(TemplateCacheOptions),
                ["Invalid template cache bounds."]
            );
        }
        if (settings.Enabled)
        {
            _memory = new MemoryCache(
                new MemoryCacheOptions { SizeLimit = settings.MaximumEntries }
            );
            _cache = new FusionCache(
                Options.Create(
                    new FusionCacheOptions
                    {
                        CacheName = "tasselli-template-parsing",
                        DisableTagging = true,
                        DefaultEntryOptions = new FusionCacheEntryOptions
                        {
                            Duration = settings.Duration,
                            Size = 1,
                            IsFailSafeEnabled = false,
                            SkipDistributedCacheRead = true,
                            SkipDistributedCacheWrite = true,
                        },
                    }
                ),
                _memory
            );
        }
    }

    public async Task<string> RenderAsync(
        string source,
        JsonElement data,
        TemplateOutputKind kind,
        CancellationToken cancellationToken = default
    )
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(source);
        if (!Enum.IsDefined(kind) || data.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("Template input exceeds its bounds.");
        }
        if (source.Length > _sourceLimit)
        {
            throw new TemplateLimitException(TemplateLimit.Source);
        }
        // The characters GetRawText would return, without building the string.
        if (
            Encoding.UTF8.GetCharCount(JsonMarshal.GetRawUtf8Value(data))
            > _modelLimit
        )
        {
            throw new TemplateLimitException(TemplateLimit.Model);
        }
        cancellationToken.ThrowIfCancellationRequested();
        string key = System.Convert.ToHexString(
            SHA256.HashData(MemoryMarshal.AsBytes(source.AsSpan()))
        );
        Template template = _cache is null
            ? Parse(source)
            : _cache.GetOrSet<Template>(
                key,
                _ => Parse(source),
                token: cancellationToken
            );
        if (template.Page is null)
        {
            return string.Empty;
        }
        var context = new StoppableContext
        {
            StrictVariables = true,
            LoopLimit = _loopLimit,
            RegexTimeOut = RegexTimeout,
            RecursiveLimit = 16,
            TemplateLoader = null,
            LimitToString = _outputLimit,
            ObjectRecursionLimit = 16,
            CancellationToken = cancellationToken,
        };
        TextSearchFunctions.Use(context);
        SortFunction.Use(context);
        var globals = (ScriptObject)Convert(data, kind, 0)!;
        if (kind == TemplateOutputKind.HtmlExplicitEscaping)
        {
            var html = new ScriptObject();
            html.Import(
                "escape",
                new Func<string?, string>(value =>
                    HtmlEncoder.Default.Encode(value ?? string.Empty)
                )
            );
            globals.SetValue("html", html, true);
        }
        context.PushGlobal(globals);
        using var writer = new BoundedWriter(_outputLimit);
        context.PushOutput(new TextWriterOutput(writer));
        try
        {
            await template.Page.EvaluateAsync(context);
        }
        catch (ScriptAbortException)
            when (cancellationToken.IsCancellationRequested)
        {
            // Scriban reports a cancelled token as an abort.
            throw new OperationCanceledException(cancellationToken);
        }
        catch (ScriptRuntimeException error)
            when (error.GetBaseException() is TemplateLimitException limit)
        {
            throw new TemplateLimitException(limit.Limit);
        }
        return writer.ToString();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        _cache?.Dispose();
        _memory?.Dispose();
    }

    private Template Parse(string source)
    {
        Interlocked.Increment(ref _parseCount);
        var template = Template.Parse(source);
        if (template.HasErrors)
        {
            throw new ArgumentException("Invalid template syntax.");
        }
        return template;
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
                ScriptObject result =
                    kind == TemplateOutputKind.Html
                        ? new EscapedNames()
                        : new ScriptObject();
                foreach (JsonProperty property in value.EnumerateObject())
                {
                    result.SetValue(
                        kind == TemplateOutputKind.Html
                            ? EscapedNames.Escape(property.Name)
                            : property.Name,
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

    // The engine looks at the token between statements and loop steps only. One
    // statement can hold many slow calls, so it is looked at before each node.
    private sealed class StoppableContext : TemplateContext
    {
        public override object? Evaluate(
            ScriptNode? scriptNode,
            bool aliasReturnedFunction
        )
        {
            CheckAbort();
            return base.Evaluate(scriptNode, aliasReturnedFunction);
        }

        public override ValueTask<object?> EvaluateAsync(
            ScriptNode? scriptNode,
            bool aliasReturnedFunction
        )
        {
            CheckAbort();
            return base.EvaluateAsync(scriptNode, aliasReturnedFunction);
        }
    }

    // A template can print the names of the fields too, so in Html they are
    // escaped like the values. It still finds a field by its name in the data.
    private sealed class EscapedNames : ScriptObject
    {
        private static readonly SearchValues<char> Special =
            SearchValues.Create("&<>\"'");

        // Without false, the base class adds Escape as one more field.
        public EscapedNames()
            : base(0, false) { }

        // Any other name stays as it is, accents included.
        public static string Escape(string name) =>
            name.AsSpan().ContainsAny(Special)
                ? WebUtility.HtmlEncode(name)
                : name;

        public override bool TryGetValue(
            TemplateContext? context,
            SourceSpan span,
            string member,
            out object? value
        ) =>
            base.TryGetValue(context, span, member, out value)
            || base.TryGetValue(context, span, Escape(member), out value);

        public override bool Contains(string member) =>
            base.Contains(member) || base.Contains(Escape(member));
    }

    private sealed class BoundedWriter : StringWriter
    {
        private readonly int _maximum;

        public BoundedWriter(int maximum)
            : base(new StringBuilder(), CultureInfo.InvariantCulture)
        {
            _maximum = maximum;
        }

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
            if (GetStringBuilder().Length + count > _maximum)
            {
                throw new TemplateLimitException(TemplateLimit.Output);
            }
        }
    }
}
