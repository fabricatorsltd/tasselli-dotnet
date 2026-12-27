using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The context of a call, and the types that a receiver can read it with.
public sealed class SignedCallContextTests : IAsyncLifetime, IAsyncDisposable
{
    private readonly SignedCallReceiverFixture _host = new();

    public Task InitializeAsync() => Task.CompletedTask;

    Task IAsyncLifetime.DisposeAsync() => DisposeAsync().AsTask();

    public ValueTask DisposeAsync() => _host.DisposeAsync();

    [Theory]
    [InlineData("""{"channel":"web"}""", "web|")]
    [InlineData("""{"channel":"web","locale":"it"}""", "web|it")]
    [InlineData("""{"channel":"web","locale":null}""", "web|")]
    [InlineData("""{"channel":"web","later":{"a":[1]}}""", "web|")]
    [InlineData("""{"channel":"web","Channel":"app"}""", "web|")]
    [InlineData("{}", null)]
    [InlineData("null", null)]
    [InlineData("[]", null)]
    [InlineData("", null)]
    [InlineData("""{"channel":null}""", null)]
    [InlineData("""{"channel":1}""", null)]
    [InlineData("""{"Channel":"web"}""", null)]
    [InlineData("""{"channel":"web","channel":"app"}""", null)]
    [InlineData("""{"channel":"web","locale":"it","locale":"en"}""", null)]
    [InlineData("""{"channel":"web",}""", null)]
    [InlineData("""{"channel":"web"}{}""", null)]
    [InlineData("""{"channel":"web"/**/}""", null)]
    public async Task The_context_is_read_strictly(string json, string? read)
    {
        _host.Map = app =>
            app.MapGet("/orders", (HttpContext http) =>
                {
                    CallContext context =
                        http.GetSignedCallContext<CallContext>();
                    return context.Channel + "|" + context.Locale;
                })
                .RequireSignedCall(_host.Edge);
        await _host.StartAsync();
        // An empty text cannot be signed by the package at all.
        SignedCallResponse response = await _host.SendAsync(
            "/orders",
            _host.Sign("/orders", context: json.Length == 0 ? " " : json)
        );

        if (read is null)
        {
            Assert.Equal(401, response.Status);
            Assert.Contains(
                ": context. Caller",
                Assert.Single(_host.Logs.Of(LogLevel.Warning)),
                StringComparison.Ordinal
            );
        }
        else
        {
            Assert.Equal(200, response.Status);
            Assert.Contains(read, response.Body, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("not json")]
    public async Task Without_a_type_any_context_passes_unread(string context)
    {
        _host.WithContext = false;
        _host.Map = app =>
            app.MapGet("/orders", (HttpContext http) =>
                {
                    Assert.Throws<InvalidOperationException>(() =>
                        http.GetSignedCallContext<CallContext>()
                    );
                    return http.GetSignedCall().Caller;
                })
                .RequireSignedCall(_host.Edge);
        await _host.StartAsync();

        SignedCallResponse response = await _host.SendAsync(
            "/orders",
            _host.Sign("/orders", context: context)
        );

        Assert.Equal(200, response.Status);
        Assert.Contains(_host.Edge, response.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void A_flat_type_with_the_strict_options_is_accepted()
    {
        Accept(CallJson.Default.CallContext);
        Accept(GoodJson.Default.EveryKind);
        Accept(GoodJson.Default.Positional);

        static void Accept<T>(JsonTypeInfo<T> type) =>
            Assert.NotNull(SignedCallContextReader.Create(type));
    }

    [Theory]
    [InlineData("web", true)]
    [InlineData("fax", false)]
    public void A_value_that_the_type_does_not_take_is_refused(
        string channel,
        bool taken
    )
    {
        var reader = SignedCallContextReader.Create(GoodJson.Default.Choosy);

        Assert.Equal(
            taken,
            reader.TryRead(
                Encoding.UTF8.GetBytes($$"""{"channel":"{{channel}}"}"""),
                out object? context
            )
        );
        Assert.Equal(taken, context is Choosy { Channel: "web" });
    }

    [Fact]
    public void A_type_that_would_read_loosely_is_refused()
    {
        Refuse(GoodJson.Default.Ordinary, "the member count");
        Refuse(GoodJson.Default.PositionalNullable, "the member locale");
        Refuse(GoodJson.Default.PositionalDefault, "the member locale");
        Refuse(GoodJson.Default.PositionalValue, "the member count");
        Refuse(GoodJson.Default.WithList, "the member items");
        Refuse(GoodJson.Default.WithObject, "the member inner");
        Refuse(GoodJson.Default.WithEnum, "the member day");
        Refuse(GoodJson.Default.WithDouble, "the member amount");
        Refuse(GoodJson.Default.WithExtension, "the member");
        Refuse(GoodJson.Default.WithNumbers, "the member count");
        Refuse(GoodJson.Default.Closed, "plain record");
        Refuse(GoodJson.Default.String, "plain record");
        // Strict alone, and the options of the web.
        Refuse(StrictJson.Default.CallContext, "Skip");
        Refuse(LooseJson.Default.CallContext, "Strict");

        static void Refuse<T>(JsonTypeInfo<T> type, string expected) =>
            Assert.Contains(
                expected,
                Assert
                    .Throws<ArgumentException>(() =>
                        SignedCallContextReader.Create(type)
                    )
                    .Message,
                StringComparison.Ordinal
            );
    }

    // Each option that makes the reading looser, alone.
    [Fact]
    public void Every_looser_option_is_refused()
    {
        Action<JsonSerializerOptions>[] changes =
        [
            options => options.AllowDuplicateProperties = true,
            options => options.PropertyNameCaseInsensitive = true,
            options => options.RespectNullableAnnotations = false,
            options => options.RespectRequiredConstructorParameters = false,
            options =>
                options.UnmappedMemberHandling =
                    JsonUnmappedMemberHandling.Disallow,
            options =>
                options.NumberHandling =
                    JsonNumberHandling.AllowReadingFromString,
            options => options.ReadCommentHandling = JsonCommentHandling.Skip,
            options => options.AllowTrailingCommas = true,
            options => options.ReferenceHandler = ReferenceHandler.Preserve,
            options =>
                options.Converters.Add(
                    new JsonStringEnumConverter<DayOfWeek>()
                ),
        ];
        Assert.NotNull(SignedCallContextReader.Create(With(_ => { })));
        Assert.All(changes, change =>
            Assert.Throws<ArgumentException>(() =>
                SignedCallContextReader.Create(With(change))
            )
        );

        static JsonTypeInfo<CallContext> With(
            Action<JsonSerializerOptions> change
        )
        {
            var options = new JsonSerializerOptions(CallJson.Default.Options);
            change(options);
            return (JsonTypeInfo<CallContext>)
                options.GetTypeInfo(typeof(CallContext));
        }
    }
}

public sealed record EveryKind(
    string A,
    bool B,
    int C,
    long D,
    byte E,
    Guid F,
    DateTimeOffset G,
    int? H = null
)
{
    public string? I { get; init; }
    public Guid? J { get; set; }
    public required ulong K { get; init; }
    public required string? L { get; init; }
}

public sealed record Positional(string Channel, string? Locale = null);

public sealed record PositionalNullable(string Channel, string? Locale);

public sealed record PositionalDefault(string Channel, string? Locale = "en");

public sealed record PositionalValue(int Count = 1);

public sealed record Ordinary
{
    public int Count { get; init; }
}

public sealed record Choosy
{
    public required string Channel
    {
        get;
        init =>
            field =
                value == "web"
                    ? value
                    : throw new ArgumentException("Not a channel.");
    }
}

public sealed record WithList(IReadOnlyList<string> Items);

public sealed record WithObject(Positional Inner);

public sealed record WithEnum(DayOfWeek Day);

public sealed record WithDouble(double Amount);

public sealed record WithExtension
{
    [JsonExtensionData]
    public Dictionary<string, JsonElement>? More { get; set; }
}

public sealed record WithNumbers
{
    [JsonNumberHandling(JsonNumberHandling.AllowReadingFromString)]
    public required int Count { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record Closed(string Channel);

[JsonSourceGenerationOptions(
    JsonSerializerDefaults.Strict,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip
)]
[JsonSerializable(typeof(EveryKind))]
[JsonSerializable(typeof(Positional))]
[JsonSerializable(typeof(PositionalNullable))]
[JsonSerializable(typeof(PositionalDefault))]
[JsonSerializable(typeof(PositionalValue))]
[JsonSerializable(typeof(Ordinary))]
[JsonSerializable(typeof(Choosy))]
[JsonSerializable(typeof(WithList))]
[JsonSerializable(typeof(WithObject))]
[JsonSerializable(typeof(WithEnum))]
[JsonSerializable(typeof(WithDouble))]
[JsonSerializable(typeof(WithExtension))]
[JsonSerializable(typeof(WithNumbers))]
[JsonSerializable(typeof(Closed))]
[JsonSerializable(typeof(string))]
internal sealed partial class GoodJson : JsonSerializerContext;

[JsonSourceGenerationOptions(JsonSerializerDefaults.Strict)]
[JsonSerializable(typeof(CallContext))]
internal sealed partial class StrictJson : JsonSerializerContext;

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(CallContext))]
internal sealed partial class LooseJson : JsonSerializerContext;
