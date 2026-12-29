using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.SignedCalls;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class SignedCallClientTests : IAsyncLifetime, IDisposable
{
    private static readonly SignedCallPerson Person = new(
        new AuthenticationSubject("example", TestUserIds.Of("user-1")),
        "acct-1042"
    );

    private readonly string _folder = Directory
        .CreateTempSubdirectory("tasselli-callout-")
        .FullName;

    private readonly StepClock _clock = new();
    private readonly Records _log = new();
    private SignedCallTestServer _server = null!;

    private IHost? _host;

    public async Task InitializeAsync()
    {
        Write("key", SignedCallTestKeys.PrivatePem);
        Write("roots", SignedCallTestAuthority.FirstRoot);
        _server = await SignedCallTestServer.StartAsync();
    }

    public async Task DisposeAsync()
    {
        if (_host is not null)
        {
            await _host.StopAsync();
        }
        await _server.DisposeAsync();
    }

    public void Dispose()
    {
        _host?.Dispose();
        _log.Dispose();
        Directory.Delete(_folder, recursive: true);
    }

    [Theory]
    [InlineData("GET", 1)]
    [InlineData("HEAD", 1)]
    [InlineData("GET", 2)]
    public async Task A_call_arrives_with_a_signature_over_what_was_sent(
        string method,
        int version
    )
    {
        HttpClient client = await StartAsync();
        using var request = new HttpRequestMessage(
            new HttpMethod(method),
            "/orders?state=open"
        )
        {
            Version = new(version, version == 1 ? 1 : 0),
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        request.SignFor(
            Person,
            new Context("web", null),
            ContextJson.Default.Context
        );

        using HttpResponseMessage response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(version, response.Version.Major);
        SignedCallArrival arrival = Assert.Single(_server.Arrivals);
        SignedCallMessage call = Verified(arrival);
        Assert.Equal(method, arrival.Method);
        Assert.Equal("/orders?state=open", arrival.Target);
        Assert.Equal("edge", call.Parameters.Caller);
        Assert.Equal("orders-eu", call.Receiver);
        Assert.Equal(Person.Subject.UserId, call.User);
        Assert.Equal("acct-1042", call.Account);
        Assert.True(call.HasDigestOf([]));
        Assert.Equal(
            "{\"channel\":\"web\",\"locale\":null}",
            Encoding.UTF8.GetString(call.DecodeContext())
        );
        Assert.InRange(
            call.Parameters.AgeSeconds(DateTimeOffset.UtcNow),
            0,
            60
        );
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/a%2Fb/%c3%a9?q=a%20b&r=%2B+c")]
    [InlineData("/%41/é?name=è|x")]
    [InlineData("/a/../b//c/./d?x=?y?")]
    [InlineData("/orders?a=1#part")]
    public async Task The_signed_target_is_the_one_on_the_wire(string target)
    {
        HttpClient client = await StartAsync();

        using HttpResponseMessage response = await GetAsync(client, target);

        SignedCallMessage call = Verified(Assert.Single(_server.Arrivals));
        Assert.Equal("{}", Encoding.UTF8.GetString(call.DecodeContext()));
    }

    [Fact]
    public async Task Each_attempt_of_a_retry_handler_has_a_new_signature()
    {
        int attempts = 0;
        _server.Answer = http =>
        {
            http.Response.StatusCode =
                Interlocked.Increment(ref attempts) < 3 ? 503 : 200;
            return Task.CompletedTask;
        };
        HttpClient client = await StartAsync(more: builder =>
            builder.AddHttpMessageHandler(() => new Retry(3))
        );
        using var request = new HttpRequestMessage(HttpMethod.Get, "/orders");
        request.SignFor(Person);

        using HttpResponseMessage response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        SignedCallArrival[] arrivals = _server.Arrivals;
        Assert.Equal(3, arrivals.Length);
        Assert.Equal(
            3,
            arrivals
                .Select(item => Verified(item).Parameters.RequestId)
                .Distinct()
                .Count()
        );
        Assert.DoesNotContain(request.Headers, header =>
            SignedCallFormat.Headers.Contains(header.Key)
        );
    }

    [Theory]
    [InlineData("POST", 1)]
    [InlineData("PUT", 2)]
    [InlineData("PATCH", 1)]
    [InlineData("DELETE", 2)]
    public async Task Each_attempt_of_a_command_sends_the_signed_body(
        string method,
        int version
    )
    {
        ConcurrentQueue<byte[]> bodies = new();
        _server.Answer = async http =>
        {
            using var body = new MemoryStream();
            await http.Request.Body.CopyToAsync(body);
            bodies.Enqueue(body.ToArray());
            http.Response.StatusCode = bodies.Count < 3 ? 503 : 200;
        };
        HttpClient client = await StartAsync(more: builder =>
            builder.AddHttpMessageHandler(() => new Retry(3))
        );
        using var request = new HttpRequestMessage(
            new HttpMethod(method),
            "/orders"
        )
        {
            Version = new(version, 0),
            // Up to the limit, with the two quotes.
            Content = JsonContent.Create(new string('a', 65_534)),
        };
        request.Content.Headers.TryAddWithoutValidation(
            "X-Tasselli-Account",
            "acct-1"
        );
        request.SignFor(Person);

        using HttpResponseMessage response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        SignedCallMessage[] calls = [.. _server.Arrivals.Select(Verified)];
        Assert.Equal(3, calls.Length);
        Assert.All(calls.Zip(bodies), pair =>
            Assert.True(pair.First.HasDigestOf(pair.Second))
        );
        Assert.All(bodies, body => Assert.Equal(65_536, body.Length));
        Assert.Equal(
            3,
            calls.Select(call => call.Parameters.RequestId).Distinct().Count()
        );
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("DELETE")]
    public async Task A_command_without_a_body_signs_the_empty_one(
        string method
    )
    {
        HttpClient client = await StartAsync();
        using var request = new HttpRequestMessage(
            new HttpMethod(method),
            "/orders"
        );
        request.SignFor(Person);

        using HttpResponseMessage response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(Verified(Assert.Single(_server.Arrivals)).HasDigestOf([]));
    }

    // .NET repeats a request without a content by itself when a kept connection
    // turns out to be closed. A command may have run then.
    [Theory]
    [InlineData("GET", false, 3)]
    [InlineData("POST", true, 2)]
    [InlineData("POST", false, 2)]
    [InlineData("DELETE", false, 2)]
    public async Task A_closed_connection_does_not_send_a_command_twice(
        string method,
        bool body,
        int expected
    )
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        ConcurrentQueue<string> arrived = new();
        Task serving = ServeAsync();
        HttpClient client = await StartAsync(client: options =>
            options.BaseAddress = new(
                "https://localhost:" + ((IPEndPoint)listener.LocalEndpoint).Port
            )
        );

        await SendAsync();
        if (expected == 3)
        {
            await SendAsync();
        }
        else
        {
            await Assert.ThrowsAsync<HttpRequestException>(SendAsync);
        }

        Assert.Equal(expected, arrived.Count);
        Assert.Equal(2, arrived.Distinct().Count());
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => serving);

        async Task SendAsync()
        {
            using var request = new HttpRequestMessage(new(method), "/orders");
            if (body)
            {
                request.Content = JsonContent.Create("a");
            }
            request.SignFor(Person);
            using HttpResponseMessage response = await client.SendAsync(
                request,
                stop.Token
            );
            Assert.Equal(body, request.Content is not null);
        }

        // Answers the first request, and closes the connection after it has
        // read the second one.
        async Task ServeAsync()
        {
            while (true)
            {
                using TcpClient connection =
                    await listener.AcceptTcpClientAsync(stop.Token);
                await using var tls = new SslStream(connection.GetStream());
                await tls.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificateContext =
                            SignedCallTestAuthority.UnderFirst,
                    },
                    stop.Token
                );
                do
                {
                    arrived.Enqueue(await ReadAsync(tls));
                    if (arrived.Count != 2)
                    {
                        await tls.WriteAsync(
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"u8.ToArray(),
                            stop.Token
                        );
                    }
                } while (arrived.Count == 1);
                await tls.ShutdownAsync();
            }
        }

        // The signature of one request, read to its end.
        async Task<string> ReadAsync(SslStream tls)
        {
            using var reader = new StreamReader(tls, leaveOpen: true);
            string signature = "";
            int length = 0;
            while (
                await reader.ReadLineAsync(stop.Token) is { Length: > 0 } line
            )
            {
                string[] parts = line.Split(": ", 2);
                switch (parts[0])
                {
                    case "Signature":
                        signature = parts[1];
                        break;
                    case "Content-Length":
                        length = int.Parse(
                            parts[1],
                            CultureInfo.InvariantCulture
                        );
                        break;
                    default:
                        break;
                }
            }
            // A read of nothing would still wait for the next bytes.
            if (length > 0)
            {
                await reader.ReadBlockAsync(new char[length], stop.Token);
            }
            return signature;
        }
    }

    [Fact]
    public async Task Headers_that_somebody_else_wrote_are_replaced()
    {
        HttpClient client = await StartAsync();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/orders");
        foreach (string name in SignedCallFormat.Headers)
        {
            request.Headers.TryAddWithoutValidation(
                name.ToUpperInvariant(),
                "forged"
            );
        }
        request.SignFor(Person);

        using HttpResponseMessage response = await client.SendAsync(request);

        Verified(Assert.Single(_server.Arrivals));
    }

    // The primary handler signs, so a handler of the host that changes the
    // target runs before, and what it wrote is what is signed.
    [Fact]
    public async Task A_handler_of_the_host_cannot_change_a_signed_target()
    {
        using var never = new Never();
        HttpClient client = await StartAsync(more: builder =>
            builder
                .AddHttpMessageHandler(() => new Rewrite("/rewritten?by=host"))
                .ConfigurePrimaryHttpMessageHandler(() => never)
        );

        using HttpResponseMessage response = await GetAsync(client, "/orders");

        SignedCallArrival arrival = Assert.Single(_server.Arrivals);
        Assert.Equal("/rewritten?by=host", arrival.Target);
        Verified(arrival);
    }

    [Fact]
    public async Task A_target_that_changes_after_the_signature_is_not_verified()
    {
        using var rewrite = new Rewrite("/orders?state=all")
        {
            InnerHandler = Trusting(),
        };
        using HttpClient client = SignedCallTestClient.Create(
            Signer(),
            Client(),
            rewrite,
            TimeProvider.System
        );

        using HttpResponseMessage response = await GetAsync(
            client,
            "/orders?state=open"
        );

        SignedCallArrival arrival = Assert.Single(_server.Arrivals);
        Assert.Equal("/orders?state=all", arrival.Target);
        Assert.Null(arrival.Verify(SignedCallTestKeys.Public("edge")));
        Verified(arrival with { Target = "/orders?state=open" });
    }

    [Theory]
    [InlineData(300)]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(303)]
    [InlineData(307)]
    [InlineData(308)]
    [InlineData(401)]
    public async Task A_redirect_or_a_401_throws_and_nothing_follows(int status)
    {
        _server.Answer = http =>
        {
            http.Response.StatusCode = status;
            http.Response.Headers.Location = "/elsewhere-1042";
            return Task.CompletedTask;
        };
        HttpClient client = await StartAsync(more: builder =>
            builder.AddHttpMessageHandler(() => new Retry(3))
        );

        SignedCallException error =
            await Assert.ThrowsAsync<SignedCallException>(() =>
                GetAsync(client, "/orders")
            );

        Assert.Equal(status, (int)error.StatusCode);
        Assert.IsNotType<HttpRequestException>(error, exactMatch: false);
        Assert.Single(_server.Arrivals);
        Assert.Contains("orders-eu", error.Message, StringComparison.Ordinal);
        AssertNoValue(error.ToString());
        Assert.DoesNotContain(
            "elsewhere",
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(304)]
    [InlineData(403)]
    [InlineData(404)]
    [InlineData(500)]
    public async Task Any_other_status_is_the_answer(int status)
    {
        _server.Answer = http =>
        {
            http.Response.StatusCode = status;
            return Task.CompletedTask;
        };
        HttpClient client = await StartAsync();

        using HttpResponseMessage response = await GetAsync(client, "/orders");

        Assert.Equal(status, (int)response.StatusCode);
    }

    [Fact]
    public async Task A_request_that_breaks_a_rule_is_not_sent()
    {
        HttpClient client = await StartAsync();
        Uri address = _server.Address;

        await RefusedAsync(
            "BaseAddress",
            target: "http://localhost:" + address.Port
        );
        await RefusedAsync(
            "BaseAddress",
            target: "https://127.0.0.1:" + address.Port
        );
        await RefusedAsync("BaseAddress", target: "https://localhost:1/");
        await RefusedAsync("GET, HEAD, POST", method: "get");
        await RefusedAsync("GET, HEAD, POST", method: "post");
        await RefusedAsync("GET, HEAD, POST", method: "OPTIONS");
        await RefusedAsync("no body", change: request =>
            request.Content = new ByteArrayContent([])
        );
        foreach (
            string? type in new[]
            {
                null,
                "text/plain",
                "application/json; charset=utf-16",
            }
        )
        {
            await RefusedAsync("in UTF-8", "POST", change: request =>
            {
                request.Content = new ByteArrayContent([1]);
                request.Content.Headers.TryAddWithoutValidation(
                    "Content-Type",
                    type
                );
            });
        }
        await RefusedAsync("without an encoding", "PUT", change: request =>
        {
            request.Content = JsonContent.Create("a");
            request.Content.Headers.ContentEncoding.Add("gzip");
        });
        await RefusedAsync("65536 bytes", "PUT", change: request =>
            request.Content = JsonContent.Create(new string('a', 65_535))
        );
        await RefusedAsync("Expect", "DELETE", change: request =>
            request.Headers.ExpectContinue = true
        );
        using var kept = JsonContent.Create(new string('a', 65_535));
        await kept.LoadIntoBufferAsync();
        await RefusedAsync("65536 bytes", "PUT", change: request =>
            request.Content = kept
        );
        foreach (string name in new[] { "Host", "Authorization", "Cookie" })
        {
            await RefusedAsync("header of its own", change: request =>
                request.Headers.TryAddWithoutValidation(name, "a b, c;;")
            );
        }
        await RefusedAsync("question mark", target: "/orders?");
        await RefusedAsync("4096", target: "/" + new string('a', 4096));
        await RefusedAsync("4096 bytes", change: request =>
            request.SignFor(
                Person,
                new Context(new string('a', 4096), null),
                ContextJson.Default.Context
            )
        );
        await RefusedAsync(
            "account id",
            person: Person with
            {
                AccountId = "person@example.com",
            }
        );
        await RefusedAsync(
            "authority",
            person: Person with
            {
                Subject = Person.Subject with { Authority = "Example" },
            }
        );
        await RefusedAsync(
            "needs a user",
            person: Person with
            {
                Subject = Person.Subject with { UserId = Guid.Empty },
            }
        );
        using var unsigned = new HttpRequestMessage(HttpMethod.Get, "/orders");
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                client.SendAsync(unsigned)
            );
        Assert.Contains("SignFor", error.Message, StringComparison.Ordinal);
        using HttpRequestMessage late = Request("/orders");
        Assert.Throws<NotSupportedException>(() => client.Send(late));

        Assert.Empty(_server.Arrivals);

        async Task RefusedAsync(
            string reason,
            string method = "GET",
            string target = "/orders-1042",
            SignedCallPerson? person = null,
            Action<HttpRequestMessage>? change = null
        )
        {
            using var request = new HttpRequestMessage(
                new HttpMethod(method),
                target
            );
            request.SignFor(person ?? Person);
            change?.Invoke(request);
            InvalidOperationException refused =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    client.SendAsync(request)
                );
            Assert.Contains(reason, refused.Message, StringComparison.Ordinal);
            AssertNoValue(refused.ToString());
        }
    }

    [Fact]
    public async Task Credentials_of_the_client_itself_are_refused_too()
    {
        HttpClient client = await StartAsync(more: builder =>
            builder.ConfigureHttpClient(item =>
                item.DefaultRequestHeaders.Authorization = new("Bearer", "x")
            )
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            GetAsync(client, "/orders")
        );

        Assert.Empty(_server.Arrivals);
    }

    [Fact]
    public async Task Cookies_and_trace_headers_do_not_leave()
    {
        _server.Answer = http =>
        {
            http.Response.Cookies.Append("session", "stolen");
            return Task.CompletedTask;
        };
        HttpClient client = await StartAsync();
        // A listener makes .NET record the activities of its HTTP client.
        using var listener = new ActivityListener
        {
            ShouldListenTo = _ => true,
            Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded,
        };
        ActivitySource.AddActivityListener(listener);
        using var activity = new Activity("request of a person");
        activity.SetIdFormat(ActivityIdFormat.W3C);
        activity.AddBaggage("person", "secret");
        activity.TraceStateString = "vendor=secret";
        activity.Start();

        using HttpResponseMessage first = await GetAsync(client, "/orders");
        using HttpResponseMessage second = await GetAsync(client, "/orders");

        Assert.Equal(2, _server.Arrivals.Length);
        Assert.All(_server.Arrivals, arrival =>
            Assert.Equal(
                [.. SignedCallFormat.Headers.Append("Host").Order()],
                arrival.Headers.Keys.Order()
            )
        );
    }

    [Fact]
    public void A_connection_uses_no_proxy_and_lives_for_two_minutes()
    {
        using SocketsHttpHandler handler = SignedCallTransport.CreateHandler(
            null
        );

        Assert.False(handler.UseProxy);
        Assert.Equal(TimeSpan.FromMinutes(2), handler.PooledConnectionLifetime);
    }

    [Fact]
    public async Task The_roots_of_the_file_replace_those_of_the_system()
    {
        HttpClient client = await StartAsync();

        _server.Certificate = SignedCallTestAuthority.UnderSecond;
        await UntrustedAsync(client);
        _server.Certificate = SignedCallTestAuthority.OfAnotherHost;
        await UntrustedAsync(client);
        _server.Certificate = SignedCallTestAuthority.Expired;
        await UntrustedAsync(client);
        Assert.Empty(_server.Arrivals);

        _server.Certificate = SignedCallTestAuthority.UnderIntermediate;
        using HttpResponseMessage response = await GetAsync(client, "/orders");

        Verified(Assert.Single(_server.Arrivals));
    }

    [Fact]
    public async Task Without_a_roots_file_the_roots_of_the_system_decide()
    {
        HttpClient client = await StartAsync(client: options =>
            options.TrustedRootsFile = null
        );

        await UntrustedAsync(client);

        Assert.Empty(_server.Arrivals);
    }

    [Fact]
    public async Task A_roots_file_that_changes_counts_without_a_restart()
    {
        HttpClient client = await StartAsync();
        using HttpResponseMessage before = await GetAsync(client, "/orders");

        Write(
            "roots",
            SignedCallTestAuthority.FirstRoot
                + SignedCallTestAuthority.SecondRoot
        );
        await ReadAgainAsync();
        _server.Certificate = SignedCallTestAuthority.UnderSecond;
        using HttpResponseMessage added = await GetAsync(client, "/orders");
        Assert.Equal(2, _server.Arrivals.Length);

        // A fault keeps the roots in use, and never falls back.
        Write("roots", "no certificate");
        await ReadAgainAsync();
        using HttpResponseMessage kept = await GetAsync(client, "/orders");
        Assert.Contains(
            "has a fault",
            Assert.Single(_log.Of(LogLevel.Error)),
            StringComparison.Ordinal
        );

        // The connection is still open, but its root is no longer trusted.
        Write("roots", SignedCallTestAuthority.FirstRoot);
        await ReadAgainAsync();
        await UntrustedAsync(client);

        Assert.Equal(3, _server.Arrivals.Length);
    }

    [Fact]
    public async Task A_new_key_signs_without_a_restart_and_a_bad_one_does_not()
    {
        HttpClient client = await StartAsync();
        using HttpResponseMessage before = await GetAsync(client, "/orders");

        Write(
            "key",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
        );
        await ReadAgainAsync();
        using HttpResponseMessage kept = await GetAsync(client, "/orders");
        Assert.All(_server.Arrivals, item => Verified(item));

        (string secret, string key) = SignedCallTestKeys.New();
        Write("key", secret);
        await ReadAgainAsync();
        using HttpResponseMessage after = await GetAsync(client, "/orders");

        var keys = new SignedCallPublicKeys([new("edge", Write("edge", key))]);
        keys.Files[0].Load();
        SignedCallArrival last = _server.Arrivals[^1];
        Assert.Null(last.Verify(SignedCallTestKeys.Public("edge")));
        SignedCallPublicKey added = Assert.Single(
            ((SignedCallPublicKeyFile)keys.Files[0]).Keys
        );
        Assert.NotNull(last.Verify(added));
        Assert.Contains(_log.Of(LogLevel.Information), text =>
            text.Contains(added.KeyId, StringComparison.Ordinal)
        );
    }

    // Not started, so that only the test looks at the files.
    [Theory]
    [InlineData("key", 1)]
    [InlineData("roots", 0)]
    public async Task A_key_file_with_a_fault_for_an_hour_raises_a_signal(
        string file,
        int signals
    )
    {
        var writer = new Signals();
        _host = Host(services: services =>
            services.AddSingleton<ISecuritySignalWriter>(writer)
        );
        await Assert.Single(Watches()).StartingAsync(default);
        Write(file, "damaged");
        await ReadAgainAsync();
        Assert.Empty(writer.Written);

        _clock.Advance(TimeSpan.FromHours(1));
        await ReadAgainAsync();
        await ReadAgainAsync();

        Assert.Equal(2, _log.Of(LogLevel.Error).Length);
        Assert.Equal(signals, writer.Written.Count);
        Assert.All(writer.Written, signal =>
            Assert.Equal("tasselli.signed-call.keys", signal.Rule)
        );
    }

    [Fact]
    public async Task The_start_logs_what_is_in_use_and_no_secret()
    {
        HttpClient client = await StartAsync(LogLevel.Trace);
        using HttpResponseMessage response = await GetAsync(client, "/orders");

        string entry = Assert.Single(_log.Of(LogLevel.Information), text =>
            text.StartsWith("Signed calls", StringComparison.Ordinal)
        );
        Assert.Contains(
            SignedCallTestKeys.Public("edge").KeyId + "; orders roots: ",
            entry,
            StringComparison.Ordinal
        );
        // The handlers of IHttpClientFactory log the headers at this level.
        SignedCallArrival arrival = Assert.Single(_server.Arrivals);
        Assert.All(_log.All, text =>
        {
            AssertNoValue(text);
            Assert.DoesNotContain("PRIVATE", text, StringComparison.Ordinal);
            Assert.DoesNotContain(
                arrival.Headers[SignedCallFormat.SignatureHeader][0],
                text,
                StringComparison.Ordinal
            );
        });
    }

    [Fact]
    public async Task Options_or_files_with_a_fault_stop_the_start()
    {
        await StopsAsync("Name", signer: options => options.Name = "a b");
        await StopsAsync("KeyFile", signer: options => options.KeyFile = "");
        await StopsAsync("Authority", signer: options =>
            options.Authority = ""
        );
        await StopsAsync("Receiver", options => options.Receiver = "");
        await StopsAsync("BaseAddress", options => options.BaseAddress = null);
        await StopsAsync("BaseAddress", options =>
            options.BaseAddress = new("http://localhost")
        );
        await StopsAsync("BaseAddress", options =>
            options.BaseAddress = new("/orders", UriKind.Relative)
        );
        await StopsAsync("TrustedRootsFile", options =>
            options.TrustedRootsFile = ""
        );
        await StopsAsync("is missing", options =>
            options.TrustedRootsFile = Path.Combine(_folder, "nothing")
        );
        string empty = Write("empty", "text only\n");
        await StopsAsync("no certificate", options =>
            options.TrustedRootsFile = empty
        );
        await StopsAsync("damaged", signer: options => options.KeyFile = empty);

        async Task StopsAsync(
            string text,
            Action<SignedCallClientOptions>? client = null,
            Action<SignedCallSignerOptions>? signer = null
        )
        {
            using IHost host = Host(client: client, signer: signer);
            Exception error = await Assert.ThrowsAnyAsync<Exception>(() =>
                host.StartAsync()
            );
            Assert.Contains(text, error.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_client_without_a_signer_stops_the_start()
    {
        HostApplicationBuilder builder =
            Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(
                null
            );
        builder.Services.AddTasselliSignedCallClient("orders", Fill);
        using IHost host = builder.Build();

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync()
            );

        Assert.Contains(
            "AddTasselliSignedCallSigner",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task One_name_for_two_addresses_is_a_warning_at_start()
    {
        await StartAsync(services: services =>
        {
            services.AddTasselliSignedCallClient("same-address", Fill);
            services.AddTasselliSignedCallClient("billing", options =>
            {
                options.Receiver = "billing";
                options.BaseAddress = new("https://billing.example.internal");
            });
        });
        Assert.Empty(_log.Of(LogLevel.Warning));
        await _host!.StopAsync();
        _host.Dispose();

        await StartAsync(services: services =>
            services.AddTasselliSignedCallClient("staging", options =>
            {
                Fill(options);
                options.BaseAddress = new("https://staging.example.internal");
            })
        );

        string warning = Assert.Single(_log.Of(LogLevel.Warning));
        Assert.Contains(
            "clients orders, staging have different addresses and the same receiver name 'orders-eu'",
            warning,
            StringComparison.Ordinal
        );
    }

    // The files of the host are read once, however often it registers.
    [Fact]
    public async Task Repeated_registrations_share_one_reader()
    {
        HttpClient client = await StartAsync(services: services =>
        {
            services.AddTasselliSignedCallSigner(_ => { });
            services.AddTasselliSignedCallClient("orders", _ => { });
        });

        using HttpResponseMessage response = await GetAsync(client, "/orders");

        Verified(Assert.Single(_server.Arrivals));
        Assert.Single(Watches());
        Assert.Equal(
            2,
            _host!.Services.GetRequiredService<SignedCallCaller>().Files.Count
        );
    }

    [Fact]
    public async Task The_test_client_signs_for_the_receiver_of_a_test()
    {
        var clock = new ManualClock();
        SignedCallSignerOptions signer = Signer();
        string key = Write("edge", SignedCallTestClient.PublicKey(signer));
        var keys = new SignedCallPublicKeys([new("edge", key)]);
        keys.Files[0].Load();
        SignedCallClientOptions options = Client();
        options.TrustedRootsFile = "/not/read/by/a/test";
        using SocketsHttpHandler transport = Trusting();
        using HttpClient client = SignedCallTestClient.Create(
            signer,
            options,
            transport,
            clock
        );

        using HttpResponseMessage response = await GetAsync(client, "/orders");
        using var unsigned = new HttpRequestMessage(HttpMethod.Get, "/orders");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.SendAsync(unsigned)
        );
        using HttpRequestMessage late = Request("/orders");
        Assert.Throws<NotSupportedException>(() => client.Send(late));

        SignedCallArrival arrival = Assert.Single(_server.Arrivals);
        SignedCallMessage call = arrival.Verify(
            keys.Find(SignedCallTestKeys.Public("edge").KeyId)!
        )!;
        Assert.Equal(0, call.Parameters.AgeSeconds(clock.Now));
    }

    [Fact]
    public void The_test_client_refuses_what_stops_the_start_of_a_host()
    {
        using HttpMessageHandler transport = Trusting();
        SignedCallSignerOptions nameless = Signer();
        nameless.Name = "";
        SignedCallClientOptions plain = Client();
        plain.BaseAddress = new("http://localhost");
        SignedCallSignerOptions keyless = Signer();
        keyless.KeyFile = Path.Combine(_folder, "nothing");

        Assert.Throws<ArgumentException>(() => Create(nameless, Client()));
        Assert.Throws<ArgumentException>(() => Create(Signer(), plain));
        Assert.Throws<InvalidOperationException>(() =>
            Create(keyless, Client())
        );
        Assert.Throws<ArgumentException>(() =>
            SignedCallTestClient.PublicKey(nameless)
        );

        HttpClient Create(
            SignedCallSignerOptions signer,
            SignedCallClientOptions options
        ) =>
            SignedCallTestClient.Create(
                signer,
                options,
                transport,
                TimeProvider.System
            );
    }

    [Fact]
    public void A_person_and_its_request_show_no_value()
    {
        using HttpRequestMessage request = Request("/orders");

        AssertNoValue(Person.ToString());
        Assert.All(request.Options, option =>
            AssertNoValue(option.Value!.ToString()!)
        );
    }

    private static HttpRequestMessage Request(string target)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, target);
        request.SignFor(Person);
        return request;
    }

    private static async Task<HttpResponseMessage> GetAsync(
        HttpClient client,
        string target
    )
    {
        using HttpRequestMessage request = Request(target);
        return await client.SendAsync(request);
    }

    private static async Task UntrustedAsync(HttpClient client)
    {
        HttpRequestException error =
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                GetAsync(client, "/orders")
            );
        Assert.IsType<AuthenticationException>(error.InnerException);
    }

    private static SignedCallMessage Verified(SignedCallArrival arrival)
    {
        SignedCallMessage? call = arrival.Verify(
            SignedCallTestKeys.Public("edge")
        );
        Assert.NotNull(call);
        return call;
    }

    private static void AssertNoValue(string text)
    {
        Assert.DoesNotContain(
            Person.Subject.UserId.ToString("D"),
            text,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain("1042", text, StringComparison.Ordinal);
        Assert.DoesNotContain(
            "person@example.com",
            text,
            StringComparison.Ordinal
        );
    }

    // Trusts the one certificate of the server, without an authority.
    private SocketsHttpHandler Trusting()
    {
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
        handler.SslOptions.RemoteCertificateValidationCallback = (
            _,
            certificate,
            _,
            _
        ) =>
            certificate?.GetCertHashString()
            == _server.Certificate.TargetCertificate.GetCertHashString();
        return handler;
    }

    private SignedCallSignerOptions Signer() =>
        new()
        {
            Name = "edge",
            KeyFile = Path.Combine(_folder, "key"),
            Authority = "example",
        };

    private SignedCallClientOptions Client()
    {
        var options = new SignedCallClientOptions();
        Fill(options);
        return options;
    }

    private void Fill(SignedCallClientOptions options)
    {
        options.Receiver = "orders-eu";
        options.BaseAddress = _server.Address;
        options.TrustedRootsFile = Path.Combine(_folder, "roots");
    }

    private IHost Host(
        LogLevel level = LogLevel.Information,
        Action<SignedCallClientOptions>? client = null,
        Action<SignedCallSignerOptions>? signer = null,
        Action<IHttpClientBuilder>? more = null,
        Action<IServiceCollection>? services = null
    )
    {
        HostApplicationBuilder builder =
            Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(
                null
            );
        builder.Logging.AddProvider(_log).SetMinimumLevel(level);
        builder.Services.AddSingleton<TimeProvider>(_clock);
        builder.Services.AddTasselliSignedCallSigner(options =>
        {
            SignedCallSignerOptions values = Signer();
            options.Name = values.Name;
            options.KeyFile = values.KeyFile;
            options.Authority = values.Authority;
            signer?.Invoke(options);
        });
        IHttpClientBuilder added = builder.Services.AddTasselliSignedCallClient(
            "orders",
            options =>
            {
                Fill(options);
                client?.Invoke(options);
            }
        );
        more?.Invoke(added);
        services?.Invoke(builder.Services);
        return builder.Build();
    }

    private async Task<HttpClient> StartAsync(
        LogLevel level = LogLevel.Information,
        Action<SignedCallClientOptions>? client = null,
        Action<IHttpClientBuilder>? more = null,
        Action<IServiceCollection>? services = null
    )
    {
        _host = Host(level, client, null, more, services);
        await _host.StartAsync();
        return _host
            .Services.GetRequiredService<IHttpClientFactory>()
            .CreateClient("orders");
    }

    private SignedCallFileWatch[] Watches() =>
        [
            .. _host!
                .Services.GetServices<IHostedService>()
                .OfType<SignedCallFileWatch>(),
        ];

    // One look at the files, with the second read after five seconds.
    private async Task ReadAgainAsync()
    {
        Task check = Assert.Single(Watches()).CheckAsync(default);
        _clock.Advance(SignedCallFileWatch.Confirmation);
        await check;
    }

    private string Write(string name, string content)
    {
        string path = Path.Combine(_folder, name);
        File.WriteAllText(path, content);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite
            );
        }
        return path;
    }

    internal sealed record Context(string Channel, string? Locale);

    [JsonSourceGenerationOptions(
        PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase
    )]
    [JsonSerializable(typeof(Context))]
    internal sealed partial class ContextJson : JsonSerializerContext;

    // Sends the same message again after a failure, as retry handlers do.
    private sealed class Retry(int attempts) : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            for (int attempt = 1; ; attempt++)
            {
                try
                {
                    HttpResponseMessage response = await base.SendAsync(
                        request,
                        cancellationToken
                    );
                    if ((int)response.StatusCode < 500 || attempt == attempts)
                    {
                        return response;
                    }
                    response.Dispose();
                }
                catch (HttpRequestException) when (attempt < attempts) { }
            }
        }
    }

    private sealed class Rewrite(string target) : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            request.RequestUri = new(request.RequestUri!, target);
            return base.SendAsync(request, cancellationToken);
        }
    }

    // A primary handler of the host, which must not be used.
    private sealed class Never : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class Signals : ISecuritySignalWriter
    {
        public List<SecuritySignal> Written { get; } = [];

        public bool TryWrite(SecuritySignal signal)
        {
            Written.Add(signal);
            return true;
        }
    }

    private sealed class Records : ILoggerProvider, ILogger
    {
        private readonly ConcurrentQueue<(LogLevel Level, string Text)> _all =
            new();

        public string[] All => [.. _all.Select(entry => entry.Text)];

        public string[] Of(LogLevel level) =>
            [
                .. _all.Where(entry => entry.Level == level)
                    .Select(entry => entry.Text),
            ];

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => _all.Enqueue((logLevel, formatter(state, exception)));

        public void Dispose() { }
    }
}
