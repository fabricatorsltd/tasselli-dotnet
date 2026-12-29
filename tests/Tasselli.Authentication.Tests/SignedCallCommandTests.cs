using System.Net;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// Signed calls that change something, with a body or without one.
public sealed class SignedCallCommandTests : IAsyncLifetime, IAsyncDisposable
{
    private const string Target = "/orders?dry=0";
    private const string Body = """{"quantity":2}""";
    private const string Json = "application/json";

    private readonly SignedCallReceiverFixture _host = new();

    public Task InitializeAsync()
    {
        _host.Options = options => options.MaximumCommandBytes = 64;
        _host.Map = Map;
        return Task.CompletedTask;
    }

    Task IAsyncLifetime.DisposeAsync() => DisposeAsync().AsTask();

    public ValueTask DisposeAsync() => _host.DisposeAsync();

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    public async Task A_signed_body_reaches_its_endpoint_over_both_protocols(
        string method
    )
    {
        await _host.StartAsync();

        SignedCallResponse first = await SendAsync(method: method);
        using var content = new StringContent(Body, Encoding.UTF8, Json);
        SignedCallResponse second = await _host.SendHttp2Async(
            Target,
            _host.Sign(Target, method, body: Body),
            method,
            content
        );
        SignedCallResponse chunked = await SendAsync(
            method: method,
            sent: Chunked(Body),
            length: false
        );

        string expected = $"{method} {Body}";
        Assert.Equal((200, expected), (first.Status, first.Body));
        Assert.Equal((200, expected), (second.Status, second.Body));
        Assert.Equal((200, expected), (chunked.Status, chunked.Body));
    }

    [Fact]
    public async Task An_endpoint_binds_the_body_and_reads_it_as_a_pipe()
    {
        await _host.StartAsync();

        SignedCallResponse bound = await SendAsync("/bound");
        SignedCallResponse chunked = await SendAsync(
            "/bound",
            sent: Chunked(Body),
            length: false
        );
        SignedCallResponse pipe = await SendAsync("/pipe");

        Assert.Equal((200, "2"), (bound.Status, bound.Body));
        Assert.Equal((200, "2"), (chunked.Status, chunked.Body));
        Assert.Equal((200, Body), (pipe.Status, pipe.Body));
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("DELETE")]
    public async Task A_command_without_a_body_is_accepted(string method)
    {
        await _host.StartAsync();

        SignedCallResponse response = await SendAsync(
            method: method,
            body: "",
            type: null
        );

        Assert.Equal((200, method + " "), (response.Status, response.Body));
    }

    // Over HTTP/2 the end of the request can arrive after its headers.
    [Fact]
    public async Task A_late_end_without_a_body_is_accepted()
    {
        await _host.StartAsync();
        using var content = new LateEnd();

        SignedCallResponse response = await _host.SendHttp2Async(
            Target,
            _host.Sign(Target, "DELETE"),
            "DELETE",
            content
        );

        Assert.Equal((200, "DELETE "), (response.Status, response.Body));
    }

    [Fact]
    public async Task A_call_that_grows_old_while_its_body_arrives_is_refused()
    {
        await _host.StartAsync();

        SignedCallResponse response = await _host.SendAsync(
            Target,
            [
                .. _host.Sign(Target, "POST", body: Body),
                new("Content-Type", Json),
                new("Content-Length", $"{Body.Length}"),
            ],
            "POST",
            Body,
            beforeBody: () => _host.Now.Now += TimeSpan.FromSeconds(61)
        );

        Assert.Equal(401, response.Status);
        Assert.Equal(["age"], Reasons());
    }

    [Fact]
    public async Task A_body_that_the_server_cannot_read_is_logged()
    {
        await _host.StartAsync();

        SignedCallResponse response = await SendAsync(
            sent: "no chunk\r\n",
            length: false
        );

        Assert.Equal(400, response.Status);
        Assert.Equal(["body"], Reasons());
        Assert.Empty(_host.Reached);
    }

    [Fact]
    public async Task A_body_that_is_not_the_signed_one_is_refused()
    {
        await _host.StartAsync();

        // One byte changed, one missing, one more, none at all, and a body
        // for a call that signed none.
        await RefusedAsync(SendAsync(sent: """{"quantity":9}"""));
        await RefusedAsync(SendAsync(sent: Body[..^1]));
        await RefusedAsync(SendAsync(sent: Body + " "));
        await RefusedAsync(SendAsync(sent: ""));
        await RefusedAsync(SendAsync(body: "", sent: Body));
        await RefusedAsync(
            SendAsync(sent: Chunked("""{"quantity":9}"""), length: false)
        );

        Assert.Equal(Enumerable.Repeat("body", 6), Reasons());
        Assert.Empty(_host.Reached);
    }

    [Fact]
    public async Task A_body_beyond_the_limit_is_refused_with_and_without_a_length()
    {
        await _host.StartAsync();
        string largest = "\"" + new string('a', 62) + "\"";
        string larger = "\"" + new string('a', 63) + "\"";

        Assert.Equal(200, (await SendAsync(body: largest)).Status);
        Assert.Equal(
            200,
            (
                await SendAsync(
                    body: largest,
                    sent: Chunked(largest),
                    length: false
                )
            ).Status
        );
        await RefusedAsync(SendAsync(body: larger));
        await RefusedAsync(
            SendAsync(body: larger, sent: Chunked(larger), length: false)
        );

        using var content = JsonContent.Create(new string('a', 63));
        await RefusedAsync(
            _host.SendHttp2Async(
                Target,
                _host.Sign(Target, "POST", body: larger),
                "POST",
                content
            )
        );
        // Declared and never sent: nobody waits for it.
        await RefusedAsync(
            _host.SendAsync(
                Target,
                [
                    .. _host.Sign(Target, "POST", body: larger),
                    new("Content-Type", Json),
                    new("Content-Length", "65"),
                ],
                "POST"
            )
        );

        Assert.Equal(Enumerable.Repeat("body", 4), Reasons());
        Assert.Equal(2, _host.Reached.Count);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("text/plain")]
    [InlineData("application/x-www-form-urlencoded")]
    [InlineData("application/merge-patch+json")]
    [InlineData("application/json; charset=utf-16")]
    [InlineData("application/json; charset=utf-8; charset=utf-16")]
    [InlineData("application/json; version=2")]
    [InlineData("application/json, text/plain")]
    public async Task A_body_of_another_content_type_is_refused(string? type)
    {
        await _host.StartAsync();

        await RefusedAsync(SendAsync(type: type));

        Assert.Equal(["body"], Reasons());
    }

    [Theory]
    [InlineData("application/json")]
    [InlineData("Application/JSON; Charset=\"UTF-8\"")]
    public async Task Json_in_utf8_is_accepted_in_every_spelling(string type)
    {
        await _host.StartAsync();

        Assert.Equal(200, (await SendAsync(type: type)).Status);
    }

    [Fact]
    public async Task An_encoded_body_is_refused()
    {
        await _host.StartAsync();

        await RefusedAsync(
            SendAsync(more: KeyValuePair.Create("Content-Encoding", "gzip"))
        );
        await RefusedAsync(
            SendAsync(more: KeyValuePair.Create("Content-Encoding", "identity"))
        );

        Assert.Equal(["body", "body"], Reasons());
    }

    // The body never arrives: an answer shows that nobody waited for it.
    [Theory]
    [InlineData("signature")]
    [InlineData("receiver")]
    [InlineData("age")]
    public async Task A_call_that_is_refused_costs_no_body(string reason)
    {
        await _host.StartAsync();
        Dictionary<string, string> headers = _host.Sign(
            Target,
            "POST",
            receiver: reason == "receiver"
                ? "orders-us"
                : SignedCallReceiverFixture.Name,
            age: reason == "age" ? TimeSpan.FromMinutes(2) : default,
            body: Body
        );
        if (reason == "signature")
        {
            headers["X-Tasselli-Account"] = "acct-1";
        }

        SignedCallResponse response = await _host.SendAsync(
            Target,
            [
                .. headers,
                new("Content-Type", Json),
                new("Content-Length", "14"),
            ],
            "POST"
        );

        Assert.Equal(401, response.Status);
        Assert.Equal([reason], Reasons());
    }

    [Fact]
    public async Task A_method_cannot_be_changed_and_others_stay_closed()
    {
        await _host.StartAsync();
        Dictionary<string, string> put = _host.Sign(Target, "PUT", body: Body);

        await RefusedAsync(
            _host.SendAsync(
                Target,
                [
                    .. put,
                    new("Content-Type", Json),
                    new("Content-Length", "14"),
                ],
                "POST",
                Body
            )
        );
        await RefusedAsync(SendAsync(method: "OPTIONS", body: "", type: null));
        await RefusedAsync(SendAsync(method: "QUERY"));
        await RefusedAsync(
            SendAsync(
                more: KeyValuePair.Create("X-HTTP-Method-Override", "PUT")
            )
        );
        await RefusedAsync(SendAsync(method: "GET"));

        Assert.Equal(
            ["signature", "method", "method", "method", "body"],
            Reasons()
        );
        Assert.Empty(_host.Reached);
    }

    [Fact]
    public async Task An_open_path_stays_closed_for_commands()
    {
        await _host.StartAsync();

        SignedCallResponse response = await _host.SendAsync(
            "/health/live",
            [new("Content-Length", "0")],
            "POST"
        );

        Assert.Equal(401, response.Status);
    }

    [Fact]
    public async Task Commands_are_refused_until_the_option_opens_them()
    {
        _host.Options = _ => { };
        await _host.StartAsync();

        await RefusedAsync(SendAsync());
        await RefusedAsync(SendAsync(method: "DELETE", body: "", type: null));

        Assert.Equal(["method", "method"], Reasons());
        Assert.Empty(_host.Reached);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(65_537)]
    public async Task A_limit_outside_its_range_stops_the_start(int bytes)
    {
        _host.Options = options => options.MaximumCommandBytes = bytes;

        Assert.Contains(
            "MaximumCommandBytes is 0 to 65536.",
            await _host.RefusedStartAsync(),
            StringComparison.Ordinal
        );
    }

    // The example of RFC 9530.
    [Fact]
    public void The_digest_is_the_one_of_the_rfc() =>
        Assert.Equal(
            "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
            SignedCallFormat.DigestOf("""{"hello": "world"}"""u8)
        );

    private void Map(WebApplication app)
    {
        app.MapMethods(
                "/orders",
                ["GET", "POST", "PUT", "PATCH", "DELETE"],
                async (HttpContext http) =>
                {
                    using var reader = new StreamReader(http.Request.Body);
                    return Results.Text(
                        http.Request.Method
                            + " "
                            + await reader.ReadToEndAsync()
                    );
                }
            )
            .RequireSignedCall(_host.Edge);
        app.MapPost("/bound", (Order order) =>
                Results.Text($"{order.Quantity}")
            )
            .RequireSignedCall(_host.Edge);
        app.MapPost("/pipe", async (HttpContext http) =>
            {
                using var copy = new MemoryStream();
                await http.Request.BodyReader.CopyToAsync(copy);
                return Results.Text(Encoding.UTF8.GetString(copy.ToArray()));
            })
            .RequireSignedCall(_host.Edge);
        app.MapGet("/health/live", () => "live");
    }

    // body is what is signed, and sent what arrives, the same by default.
    private Task<SignedCallResponse> SendAsync(
        string target = Target,
        string method = "POST",
        string body = Body,
        string? sent = null,
        string? type = Json,
        bool length = true,
        params KeyValuePair<string, string>[] more
    )
    {
        sent ??= body;
        List<KeyValuePair<string, string>> headers =
        [
            .. _host.Sign(target, method, body: body),
            .. more,
            length
                ? new("Content-Length", $"{sent.Length}")
                : new("Transfer-Encoding", "chunked"),
        ];
        if (type is not null)
        {
            headers.Add(new("Content-Type", type));
        }
        return _host.SendAsync(target, headers, method, sent);
    }

    // Two chunks and the end.
    private static string Chunked(string body) =>
        $"1\r\n{body[..1]}\r\n{body.Length - 1:x}\r\n{body[1..]}\r\n0\r\n\r\n";

    private static async Task RefusedAsync(Task<SignedCallResponse> sending) =>
        Assert.Equal(401, (await sending).Status);

    private IEnumerable<string> Reasons() =>
        _host
            .Logs.Of(LogLevel.Warning)
            .Select(entry => entry.Split(": ")[1].Split('.')[0]);

    private sealed record Order(int Quantity);

    // An empty content whose end goes out after the headers.
    private sealed class LateEnd : HttpContent
    {
        protected override async Task SerializeToStreamAsync(
            Stream stream,
            TransportContext? context
        )
        {
            await stream.FlushAsync();
            await Task.Delay(250);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return true;
        }
    }
}
