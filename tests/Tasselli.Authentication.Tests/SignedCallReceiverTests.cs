using System.Buffers;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// The receiver on real Kestrel, misuse first.
public sealed class SignedCallReceiverTests : IAsyncLifetime, IAsyncDisposable
{
    private const string Target = "/orders?state=open";

    private readonly SignedCallReceiverFixture _host = new();

    public Task InitializeAsync() => Task.CompletedTask;

    Task IAsyncLifetime.DisposeAsync() => DisposeAsync().AsTask();

    public ValueTask DisposeAsync() => _host.DisposeAsync();

    [Fact]
    public async Task A_signed_call_reaches_its_endpoint_over_both_protocols()
    {
        await _host.StartAsync();
        const string target = "/orders/a%2Fb%20c?state=open&customer=R%26D";
        string id = SignedCallFormat.NewRequestId();
        Dictionary<string, string> headers = _host.Sign(target, requestId: id);

        SignedCallResponse one = await _host.SendAsync(target, headers);
        SignedCallResponse two = await _host.SendHttp2Async(target, headers);

        string expected = string.Join(
            '|',
            [
                _host.Edge,
                id,
                "example",
                "2f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25",
                "acct-1042",
                "/orders/a%2Fb c",
                "?state=open&customer=R%26D",
                "headers 0",
                "tasselli:call_caller,tasselli:call_id,tasselli:call_authority,tasselli:call_user,tasselli:call_account",
            ]
        );
        Assert.Equal((200, expected), (one.Status, one.Body));
        Assert.Equal((200, expected), (two.Status, two.Body));
    }

    [Fact]
    public async Task Every_refusal_is_the_same_401()
    {
        await _host.StartAsync();
        Dictionary<string, string> good = _host.Sign(Target);
        SignedCallResponse[] refused =
        [
            await _host.SendAsync(Target),
            await _host.SendAsync("/nothing-here"),
            await _host.SendHttp2Async("/nothing-here"),
            await _host.SendAsync(Target, method: "OPTIONS"),
            await _host.SendAsync("*", method: "OPTIONS"),
            await _host.SendAsync("/orders", _host.Sign("/billing")),
            await _host.SendAsync(Target, good, plain: true),
            await _host.SendAsync(
                Target,
                _host.Sign(Target, receiver: "orders-us")
            ),
            await _host.SendAsync(
                Target,
                _host.Sign(Target, age: TimeSpan.FromHours(1))
            ),
            await _host.SendAsync(Target, _host.Sign(Target, context: "{}")),
        ];

        string expected = JsonSerializer.Serialize(
            new ResultEnvelope<object>(
                false,
                null,
                Error.Unauthorized(
                    "SignedCalls.Unauthorized",
                    "The request is not a valid signed call."
                )
            )
            {
                TraceId = "-",
            },
            JsonSerializerOptions.Web
        );
        Assert.All(refused, response =>
        {
            Assert.Equal(401, response.Status);
            Assert.Equal(
                "TasselliSignedCall",
                response.Headers["WWW-Authenticate"]
            );
            Assert.Equal("no-store", response.Headers["Cache-Control"]);
            Assert.Equal(
                "application/json; charset=utf-8",
                response.Headers["Content-Type"]
            );
            JsonNode body = JsonNode.Parse(response.Body)!;
            Assert.NotEqual("", body["traceId"]!.GetValue<string>());
            body["traceId"] = "-";
            Assert.Equal(expected, body.ToJsonString());
        });
        Assert.Empty(_host.Reached);
        SignedCallResponse head = await _host.SendAsync(Target, method: "HEAD");
        Assert.Equal((401, ""), (head.Status, head.Body));
    }

    [Fact]
    public async Task A_copied_request_works_inside_the_window_only()
    {
        await _host.StartAsync();
        Dictionary<string, string> headers = _host.Sign(Target);

        SignedCallResponse first = await _host.SendAsync(Target, headers);
        _host.Now.Advance(TimeSpan.FromSeconds(60));
        SignedCallResponse copy = await _host.SendAsync(Target, headers);
        _host.Now.Advance(TimeSpan.FromSeconds(1));
        SignedCallResponse late = await _host.SendAsync(Target, headers);

        Assert.Equal((200, 200), (first.Status, copy.Status));
        Assert.Equal(first.Body, copy.Body);
        Assert.Equal(401, late.Status);
        Refused("age");
    }

    [Theory]
    [InlineData(60, 10, 60, -10)]
    [InlineData(300, 0, 300, 0)]
    [InlineData(10, 60, 10, -60)]
    public async Task Both_edges_of_the_window_follow_the_options(
        int maximumAge,
        int clockLead,
        int oldest,
        int newest
    )
    {
        _host.Options = options =>
        {
            options.MaximumAge = TimeSpan.FromSeconds(maximumAge);
            options.ClockLead = TimeSpan.FromSeconds(clockLead);
        };
        await _host.StartAsync();

        Assert.Equal(200, await StatusAsync(oldest));
        Assert.Equal(200, await StatusAsync(newest));
        Assert.Equal(401, await StatusAsync(oldest + 1));
        Assert.Equal(401, await StatusAsync(newest - 1));
        Refused("age", "age");

        async Task<int> StatusAsync(int seconds) =>
            (
                await _host.SendAsync(
                    Target,
                    _host.Sign(Target, age: TimeSpan.FromSeconds(seconds))
                )
            ).Status;
    }

    [Fact]
    public async Task A_time_beyond_every_calendar_is_refused()
    {
        await _host.StartAsync();

        SignedCallResponse response = await _host.SendAsync(
            Target,
            SignAnything(created: 999_999_999_999)
        );

        Assert.Equal(401, response.Status);
        Refused("age");
    }

    [Fact]
    public async Task A_call_for_another_receiver_is_refused()
    {
        await _host.StartAsync();

        SignedCallResponse response = await _host.SendAsync(
            Target,
            _host.Sign(Target, receiver: "Orders-EU")
        );

        Assert.Equal(401, response.Status);
        Refused("receiver");
    }

    [Theory]
    [InlineData("/orders/2?state=open", "GET")]
    [InlineData("/orders?state=closed", "GET")]
    [InlineData("/orders", "GET")]
    [InlineData("/Orders?state=open", "GET")]
    [InlineData("/orders?state=%6Fpen", "GET")]
    [InlineData("/orders?state=open&state=open", "GET")]
    [InlineData("/orders?state=open", "HEAD")]
    public async Task A_changed_target_or_method_is_refused(
        string target,
        string method
    )
    {
        await _host.StartAsync();

        SignedCallResponse response = await _host.SendAsync(
            target,
            _host.Sign(Target),
            method
        );

        Assert.Equal(401, response.Status);
        Refused("signature");
    }

    [Theory]
    [InlineData("X-Tasselli-Receiver", "orders-us")]
    [InlineData("X-Tasselli-User", "11111111-5b7a-4c39-9e40-8a6d3b1f7c25")]
    [InlineData("X-Tasselli-Account", "acct-1")]
    [InlineData("X-Tasselli-Context", ":e30=:")]
    [InlineData(
        "Content-Digest",
        "sha-256=:LCa0a2j/xo/5m0U8HTBBNBNCLXBkg7+g+YpeiGJm564=:"
    )]
    public async Task A_changed_header_is_refused(string name, string value)
    {
        await _host.StartAsync();
        Dictionary<string, string> headers = _host.Sign(Target);
        headers[name] = value;

        SignedCallResponse response = await _host.SendAsync(Target, headers);

        Assert.Equal(401, response.Status);
        Refused("signature");
    }

    [Fact]
    public async Task A_header_twice_missing_or_out_of_form_is_refused()
    {
        await _host.StartAsync();
        Dictionary<string, string> good = _host.Sign(Target);
        Dictionary<string, string> other = _host.Sign(
            Target,
            caller: _host.Other
        );
        int sent = 0;
        foreach (string name in SignedCallFormat.Headers)
        {
            await RefusedAsync([.. good, new(name, good[name])]);
            await RefusedAsync([new(name, other[name]), .. good]);
            await RefusedAsync([
                .. good.Where(header => header.Key != name),
                new(name, good[name] + ", " + other[name]),
            ]);
            await RefusedAsync([.. good.Where(header => header.Key != name)]);
            await RefusedAsync([
                .. good.Where(header => header.Key != name),
                new(name, ""),
            ]);
        }

        Refused([.. Enumerable.Repeat("malformed", sent)]);
        Assert.Empty(_host.Reached);

        async Task RefusedAsync(KeyValuePair<string, string>[] headers)
        {
            sent++;
            Assert.Equal(401, (await _host.SendAsync(Target, headers)).Status);
        }
    }

    [Fact]
    public async Task A_key_counts_only_for_the_caller_that_has_it()
    {
        await _host.StartAsync();

        // Its own key id with a key that is in no file, and the key of the
        // other caller under the name of the first one.
        SignedCallResponse unknown = await _host.SendAsync(
            Target,
            _host.Sign(
                Target,
                key: SignedCallReceiverFixture.NewKey(_host.Edge)
            )
        );
        Dictionary<string, string> borrowed = _host.Sign(
            Target,
            caller: _host.Other
        );
        borrowed["Signature-Input"] = borrowed["Signature-Input"]
            .Replace(_host.Other, _host.Edge, StringComparison.Ordinal);
        SignedCallResponse named = await _host.SendAsync(Target, borrowed);

        Assert.Equal((401, 401), (unknown.Status, named.Status));
        Refused("unknown-key", "unknown-key");
    }

    [Fact]
    public async Task A_removed_key_is_refused_after_the_next_read()
    {
        var clock = new StepClock();
        _host.Clock = clock;
        SignedCallSigningKey old = _host.AddKey(_host.Edge);
        await _host.StartAsync();
        Assert.Equal(200, await StatusAsync(old));

        SignedCallSigningKey replacement = _host.AddKey(_host.Edge);
        await ReadAgainAsync();
        Assert.Equal(401, await StatusAsync(old));
        Assert.Equal(200, await StatusAsync(replacement));

        _host.Write(_host.Edge, "none\n");
        await ReadAgainAsync();
        Assert.Equal(401, await StatusAsync(replacement));
        Refused("unknown-key", "unknown-key");
        Assert.Contains(_host.Logs.Of(LogLevel.Information), entry =>
            entry.Contains(_host.Edge + ": none", StringComparison.Ordinal)
        );

        async Task<int> StatusAsync(SignedCallSigningKey key) =>
            (
                await _host.SendAsync(Target, _host.Sign(Target, key: key))
            ).Status;

        async Task ReadAgainAsync()
        {
            SignedCallFileWatch watch = Assert.Single(
                _host
                    .Services.GetServices<IHostedService>()
                    .OfType<SignedCallFileWatch>()
            );
            Task check = watch.CheckAsync(default);
            clock.Advance(SignedCallFileWatch.Confirmation);
            await check;
        }
    }

    [Fact]
    public async Task A_body_is_refused_in_every_form()
    {
        await _host.StartAsync();
        Dictionary<string, string> good = _host.Sign(Target);

        Assert.Equal(200, await StatusAsync("Content-Length", "0", ""));
        Assert.Equal(401, await StatusAsync("Content-Length", "2", "{}"));
        Assert.Equal(
            401,
            await StatusAsync("Transfer-Encoding", "chunked", "0\r\n\r\n")
        );
        Assert.Equal(
            401,
            await StatusAsync(
                "Transfer-Encoding",
                "chunked",
                "0\r\nX-Tasselli-Account: acct-1\r\n\r\n"
            )
        );
        using var content = new StringContent("{}");
        Assert.Equal(
            401,
            (await _host.SendHttp2Async(Target, good, content: content)).Status
        );
        // The digest of another body, with a right signature.
        Assert.Equal(
            401,
            (
                await _host.SendAsync(
                    Target,
                    SignAnything(
                        digest: "sha-256=:LCa0a2j/xo/5m0U8HTBBNBNCLXBkg7+g+YpeiGJm564=:"
                    )
                )
            ).Status
        );
        Refused("body", "body", "body", "body", "body");

        async Task<int> StatusAsync(string name, string value, string body) =>
            (
                await _host.SendAsync(
                    Target,
                    [.. good, new(name, value)],
                    body: body
                )
            ).Status;
    }

    [Fact]
    public async Task Nothing_but_a_plain_read_is_accepted_even_with_a_signature()
    {
        await _host.StartAsync();
        const string open = "/health/live";

        foreach (string method in (string[])["DELETE", "POST", "OPTIONS"])
        {
            Assert.Equal(
                401,
                await StatusAsync(
                    Target,
                    method,
                    KeyValuePair.Create("X-Other", "1")
                )
            );
            Assert.Equal(
                401,
                await StatusAsync(
                    open,
                    method,
                    KeyValuePair.Create("X-Other", "1")
                )
            );
        }
        foreach (string target in (string[])[Target, open])
        {
            Assert.Equal(
                401,
                await StatusAsync(
                    target,
                    "GET",
                    KeyValuePair.Create("Connection", "Upgrade")
                )
            );
            Assert.Equal(
                401,
                await StatusAsync(
                    target,
                    "GET",
                    new("Connection", "keep-alive, upgrade"),
                    new("Upgrade", "websocket")
                )
            );
            Assert.Equal(
                401,
                await StatusAsync(
                    target,
                    "GET",
                    KeyValuePair.Create("X-HTTP-Method-Override", "DELETE")
                )
            );
            Assert.Equal(
                401,
                (
                    await _host.SendHttp2Async(
                        target,
                        _host.Sign(target, "CONNECT"),
                        "CONNECT",
                        protocol: "websocket"
                    )
                ).Status
            );
        }
        Assert.Equal(
            401,
            (
                await _host.SendAsync(
                    "/orders",
                    _host.Sign("/orders", "GET"),
                    "get"
                )
            ).Status
        );

        Refused([.. Enumerable.Repeat("method", 15)]);
        Assert.Empty(_host.Reached);

        async Task<int> StatusAsync(
            string target,
            string method,
            params KeyValuePair<string, string>[] more
        ) =>
            (
                await _host.SendAsync(
                    target,
                    [.. _host.Sign(target, method), .. more],
                    method
                )
            ).Status;
    }

    [Fact]
    public async Task The_target_counts_as_it_was_sent()
    {
        await _host.StartAsync();

        // The signature covers the text; routing reads the path behind it.
        const string dots = "/orders/x/../%7Ey";
        SignedCallResponse read = await _host.SendAsync(dots, _host.Sign(dots));
        SignedCallResponse again = await _host.SendAsync(
            "/orders/~y",
            _host.Sign(dots)
        );
        SignedCallResponse absolute = await _host.SendAsync(
            "https://localhost/orders",
            _host.Sign("/orders")
        );
        SignedCallResponse question = await _host.SendAsync(
            "/orders?",
            _host.Sign("/orders")
        );

        Assert.Equal(200, read.Status);
        Assert.Contains("|/orders/~y|", read.Body, StringComparison.Ordinal);
        Assert.Equal(
            (401, 401, 401),
            (again.Status, absolute.Status, question.Status)
        );
        Refused("signature", "malformed", "malformed");
    }

    [Fact]
    public async Task An_open_path_is_one_exact_target()
    {
        await _host.StartAsync();
        const string open = "/health/live";

        Assert.Equal("live 0", (await _host.SendAsync(open)).Body);
        Assert.Equal("live 0", (await _host.SendAsync(open, plain: true)).Body);
        Assert.Equal(
            "live 0",
            (await _host.SendAsync(open, _host.Sign(open))).Body
        );
        Assert.Empty(_host.Logs.Of(LogLevel.Warning));
        Assert.NotEqual(
            401,
            (await _host.SendAsync(open, method: "HEAD")).Status
        );
        foreach (
            string target in (string[])
                [
                    "/health/live/",
                    "/health/live?x=1",
                    "/Health/live",
                    "/health/%6Cive",
                    "/health/./live",
                    "/health/live/../../orders",
                    "https://localhost/health/live",
                ]
        )
        {
            Assert.Equal(401, (await _host.SendAsync(target)).Status);
        }
    }

    [Fact]
    public async Task RequireSignedCall_refuses_an_open_path_with_the_same_401()
    {
        _host.Map = app =>
        {
            app.MapGet("/health/live", SignedCallReceiverFixture.Echo)
                .RequireSignedCall(_host.Edge)
                .RequireHost("localhost");
            app.MapGet("/orders", SignedCallReceiverFixture.Echo)
                .RequireSignedCall(_host.Edge);
        };
        await _host.StartAsync();

        SignedCallResponse open = await _host.SendAsync(
            "/health/live",
            _host.Sign("/health/live")
        );
        SignedCallResponse closed = await _host.SendAsync("/orders");

        Assert.Equal((401, 401), (open.Status, closed.Status));
        Assert.Equal(WithoutIds(closed), WithoutIds(open));
        Assert.Equal(
            closed.Headers["WWW-Authenticate"],
            open.Headers["WWW-Authenticate"]
        );

        static string WithoutIds(SignedCallResponse response)
        {
            JsonNode body = JsonNode.Parse(response.Body)!;
            body["traceId"] = "-";
            return body.ToJsonString();
        }
    }

    [Fact]
    public async Task A_path_base_is_part_of_the_signed_target()
    {
        _host.Map = app =>
        {
            app.UsePathBase("/internal");
            app.UseRouting();
            app.UseAuthorization();
            app.MapGet("/orders", SignedCallReceiverFixture.Echo)
                .RequireSignedCall(_host.Edge);
        };
        await _host.StartAsync();

        SignedCallResponse whole = await _host.SendAsync(
            "/internal/orders",
            _host.Sign("/internal/orders")
        );
        SignedCallResponse part = await _host.SendAsync(
            "/internal/orders",
            _host.Sign("/orders")
        );

        Assert.Equal((200, 401), (whole.Status, part.Status));
    }

    [Fact]
    public async Task Plain_http_is_refused_whatever_a_header_says()
    {
        await _host.StartAsync();

        SignedCallResponse response = await _host.SendAsync(
            Target,
            [.. _host.Sign(Target), new("X-Forwarded-Proto", "https")],
            plain: true
        );

        Assert.Equal(401, response.Status);
        Refused("https");
    }

    [Fact]
    public async Task A_forwarded_credential_of_a_browser_changes_nothing()
    {
        _host.After = services =>
            services
                .AddAuthentication(SignedCallBrowserHandler.Name)
                .AddScheme<
                    Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions,
                    SignedCallBrowserHandler
                >(SignedCallBrowserHandler.Name, null);
        await _host.StartAsync();
        KeyValuePair<string, string>[] browser =
        [
            new("Cookie", "session=someone-else"),
            new("Authorization", "Bearer someone-else"),
        ];

        SignedCallResponse alone = await _host.SendAsync(Target, browser);
        SignedCallResponse both = await _host.SendAsync(
            Target,
            [.. browser, .. _host.Sign(Target)]
        );
        SignedCallResponse plain = await _host.SendAsync(
            Target,
            _host.Sign(Target)
        );

        Assert.Equal(401, alone.Status);
        Assert.Equal((200, 200), (both.Status, plain.Status));
        // The claims are those of the call alone, and the person is its own.
        Assert.Equal(Claims(plain), Claims(both));
        Assert.Contains(
            SignedCallReceiverFixture.User.ToString("D"),
            both.Body,
            StringComparison.Ordinal
        );

        static string Claims(SignedCallResponse response) =>
            response.Body.Split('|')[^1];
    }

    [Theory]
    [InlineData("routing", "Production", 503)]
    [InlineData("authentication", "Production", 503)]
    [InlineData("routing", "Development", 500)]
    [InlineData("authentication", "Development", 500)]
    public async Task A_check_that_runs_late_refuses_everything(
        string first,
        string environment,
        int status
    )
    {
        _host.Environment = environment;
        _host.Before = services =>
            services.AddSingleton<IStartupFilter>(new Early(first));
        await _host.StartAsync();

        SignedCallResponse call = await _host.SendAsync(
            Target,
            _host.Sign(Target)
        );
        SignedCallResponse open = await _host.SendAsync("/health/live");

        Assert.Equal((status, status), (call.Status, open.Status));
        Assert.Empty(_host.Reached);
        Assert.Single(_host.Logs.Of(LogLevel.Error));
        if (status == 503)
        {
            Assert.Equal("no-store", call.Headers["Cache-Control"]);
        }
    }

    [Fact]
    public async Task Correlation_that_is_registered_later_stops_the_start()
    {
        _host.After = services =>
            services.AddSingleton<IStartupFilter, Correlation>();

        string message = await _host.RefusedStartAsync();

        Assert.Contains(
            "Request correlation is registered after",
            message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task Correlation_that_is_registered_first_is_fine()
    {
        _host.Before = services =>
            services.AddSingleton<IStartupFilter, Correlation>();

        await _host.StartAsync();

        Assert.Equal(
            200,
            (await _host.SendAsync(Target, _host.Sign(Target))).Status
        );
    }

    [Theory]
    [InlineData("ASPNETCORE_FORWARDEDHEADERS_ENABLED")]
    [InlineData("FORWARDEDHEADERS_ENABLED")]
    public async Task Forwarded_headers_of_the_host_stop_the_start(string name)
    {
        _host.Settings[name] = "true";

        Assert.Contains(
            "FORWARDEDHEADERS_ENABLED",
            await _host.RefusedStartAsync(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task A_file_with_a_fault_stops_the_start()
    {
        _host.Write(_host.Edge, "");

        Assert.Contains(
            _host.PathOf(_host.Edge),
            await _host.RefusedStartAsync(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void A_host_that_registers_nothing_has_no_filter_and_no_scheme()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();

        Assert.DoesNotContain(builder.Services, service =>
            (
                service.ServiceType.FullName
                + service.ImplementationType?.FullName
            ).Contains("SignedCall", StringComparison.Ordinal)
        );
    }

    [Fact]
    public void A_host_is_one_receiver()
    {
        var services = new ServiceCollection();
        services.AddTasselliSignedCallReceiver(_ => { });

        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliSignedCallReceiver(_ => { })
        );
    }

    // The reasons in the log, one for each refusal so far.
    private void Refused(params string[] reasons) =>
        Assert.Equal(
            reasons,
            _host
                .Logs.Of(LogLevel.Warning)
                .Select(entry => entry.Split(": ")[1].Split('.')[0])
        );

    // Signs values that the signer of the package would not.
    private Dictionary<string, string> SignAnything(
        string? digest = null,
        long? created = null
    )
    {
        SignedCallSigningKey key = _host.KeyOf(_host.Edge);
        var headers = new SignedCallHeaders(
            digest ?? SignedCallFormat.EmptyDigest,
            SignedCallReceiverFixture.Name,
            SignedCallReceiverFixture.User.ToString("D"),
            SignedCallReceiverFixture.Account,
            ":" + Convert.ToBase64String("""{"channel":"web"}"""u8) + ":",
            new SignedCallParameters(
                created ?? _host.Now.Now.ToUnixTimeSeconds(),
                key.KeyId,
                SignedCallFormat.NewRequestId()
            ).ToHeader(),
            ""
        );
        byte[] text = SignedCallFormat.RentBase(
            "GET",
            Target,
            headers,
            out int length
        );
        byte[] signature = new byte[SignedCallFormat.SignatureBytes];
        key.Sign(text.AsSpan(0, length), signature);
        ArrayPool<byte>.Shared.Return(text);
        return new()
        {
            ["Content-Digest"] = headers.ContentDigest,
            ["X-Tasselli-Receiver"] = headers.Receiver,
            ["X-Tasselli-User"] = headers.User,
            ["X-Tasselli-Account"] = headers.Account,
            ["X-Tasselli-Context"] = headers.Context,
            ["Signature-Input"] = headers.SignatureInput,
            ["Signature"] =
                "tasselli=:" + Convert.ToBase64String(signature) + ":",
        };
    }

    // A startup filter that runs a part of the pipeline before the check.
    private sealed class Early(string what) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) =>
            app =>
            {
                if (what == "routing")
                {
                    // What routing does for a request that it matches.
                    app.Use(
                        (context, rest) =>
                        {
                            context.SetEndpoint(new(null, null, "early"));
                            return rest(context);
                        }
                    );
                }
                else
                {
                    app.UseAuthentication();
                }
                next(app);
            };
    }

    private sealed class Correlation
        : IStartupFilter,
            IRequestCorrelationStartupFilter
    {
        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) => next;
    }
}
