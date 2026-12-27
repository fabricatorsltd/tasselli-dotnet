using System.Net;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Tasselli.Kernel.AspNetCore;
using Xunit;

namespace Tasselli.Tests;

public sealed class ClientIpSecurityTests
{
    private const string TestSecret =
        "synthetic-test-secret-not-for-production";

    [Theory]
    [InlineData("198.51.100.2", "198.51.100.2")]
    [InlineData("::ffff:198.51.100.2", "198.51.100.2")]
    [InlineData("2001:db8::1234", "2001:db8::1234")]
    public async Task Only_authenticated_bff_forwarding_replaces_the_resolved_address(
        string forwarded,
        string expected
    )
    {
        DefaultHttpContext context = Context();
        context.Request.Headers["X-Bff-Client-IP"] = forwarded;
        context.Request.Headers["X-Bff-Secret"] = TestSecret;
        context.Request.Headers["X-Forwarded-For"] = "203.0.113.99";
        context.Request.Headers["CF-Connecting-IP"] = "203.0.113.100";
        string? downstream = null;
        var middleware = new BffClientIpMiddleware(
            ctx =>
            {
                Assert.False(ctx.Request.Headers.ContainsKey("X-Bff-Secret"));
                downstream = ctx.GetClientIp();
                return Task.CompletedTask;
            },
            Options()
        );

        await middleware.InvokeAsync(context);
        Assert.Equal(expected, downstream);
    }

    [Fact]
    public async Task A_second_registration_keeps_the_authenticated_address()
    {
        DefaultHttpContext context = Context();
        context.Request.Headers["X-Bff-Client-IP"] = "198.51.100.2";
        context.Request.Headers["X-Bff-Secret"] = TestSecret;
        BffClientIpFeature? seen = null;
        var inner = new BffClientIpMiddleware(
            ctx =>
            {
                seen = ctx.Features.Get<BffClientIpFeature>();
                return Task.CompletedTask;
            },
            Options()
        );
        var outer = new BffClientIpMiddleware(inner.InvokeAsync, Options());

        await outer.InvokeAsync(context);

        Assert.NotNull(seen);
        Assert.True(seen.ForwardingEnabled);
        Assert.Equal(
            IPAddress.Parse("198.51.100.2"),
            seen.AuthenticatedAddress
        );
        Assert.Equal("198.51.100.2", context.GetClientIp());
        Assert.False(context.Request.Headers.ContainsKey("X-Bff-Secret"));
    }

    [Fact]
    public async Task The_feature_records_the_socket_peer_the_address_replaced()
    {
        DefaultHttpContext context = Context();
        context.Request.Headers["X-Bff-Client-IP"] = "198.51.100.2";
        context.Request.Headers["X-Bff-Secret"] = TestSecret;
        BffClientIpFeature? seen = null;
        await new BffClientIpMiddleware(
            ctx =>
            {
                seen = ctx.Features.Get<BffClientIpFeature>();
                return Task.CompletedTask;
            },
            Options()
        ).InvokeAsync(context);

        Assert.NotNull(seen);
        Assert.Equal(IPAddress.Parse("192.0.2.1"), seen.Peer);
        Assert.Equal(
            IPAddress.Parse("198.51.100.2"),
            seen.AuthenticatedAddress
        );
        Assert.Equal(
            IPAddress.Parse("198.51.100.2"),
            context.Connection.RemoteIpAddress
        );
    }

    [Fact]
    public async Task The_feature_records_the_peer_without_forwarding_too()
    {
        DefaultHttpContext context = Context();
        BffClientIpFeature? seen = null;
        await new BffClientIpMiddleware(
            ctx =>
            {
                seen = ctx.Features.Get<BffClientIpFeature>();
                return Task.CompletedTask;
            },
            Options()
        ).InvokeAsync(context);

        Assert.NotNull(seen);
        Assert.Equal(IPAddress.Parse("192.0.2.1"), seen.Peer);
        Assert.Null(seen.AuthenticatedAddress);
    }

    [Fact]
    public void Peer_is_an_init_property_and_not_a_constructor_parameter()
    {
        Assert.Equal(
            2,
            typeof(BffClientIpFeature)
                .GetConstructors()
                .Single()
                .GetParameters()
                .Length
        );
        Assert.Null(new BffClientIpFeature(true, null).Peer);
    }

    [Fact]
    public async Task A_feature_set_before_the_middleware_stands_and_the_secret_is_still_removed()
    {
        DefaultHttpContext context = Context();
        context.Request.Headers["X-Bff-Client-IP"] = "198.51.100.2";
        context.Request.Headers["X-Bff-Secret"] = TestSecret;
        var preset = new BffClientIpFeature(false, null);
        context.Features.Set(preset);
        bool reached = false;
        await new BffClientIpMiddleware(
            ctx =>
            {
                reached = true;
                Assert.False(ctx.Request.Headers.ContainsKey("X-Bff-Secret"));
                return Task.CompletedTask;
            },
            Options()
        ).InvokeAsync(context);

        Assert.True(reached);
        Assert.Same(preset, context.Features.Get<BffClientIpFeature>());
        Assert.Equal("192.0.2.1", context.GetClientIp());
        Assert.False(context.Request.Headers.ContainsKey("X-Bff-Secret"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("wrong-secret")]
    public async Task Missing_or_wrong_proof_keeps_the_socket_peer_and_removes_the_secret(
        string? proof
    )
    {
        DefaultHttpContext context = Context();
        context.Request.Headers["X-Bff-Client-IP"] = "198.51.100.2";
        if (proof is not null)
            context.Request.Headers["X-Bff-Secret"] = proof;
        await new BffClientIpMiddleware(
            _ => Task.CompletedTask,
            Options()
        ).InvokeAsync(context);
        Assert.Equal("192.0.2.1", context.GetClientIp());
        Assert.False(context.Request.Headers.ContainsKey("X-Bff-Secret"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-an-ip")]
    [InlineData("198.51.100.2, 203.0.113.2")]
    [InlineData("fe80::1%eth0")]
    [InlineData("fe80::1%0")]
    [InlineData("198.51.100.2:443")]
    public async Task Malformed_forwarding_keeps_the_socket_peer_even_with_valid_proof(
        string? ip
    )
    {
        DefaultHttpContext context = Context();
        if (ip is not null)
            context.Request.Headers["X-Bff-Client-IP"] = ip;
        context.Request.Headers["X-Bff-Secret"] = TestSecret;
        await new BffClientIpMiddleware(
            _ => Task.CompletedTask,
            Options()
        ).InvokeAsync(context);
        Assert.Equal("192.0.2.1", context.GetClientIp());
    }

    [Theory]
    [InlineData("X-Bff-Secret")]
    [InlineData("X-Bff-Client-IP")]
    public async Task Repeated_values_are_not_accepted(string header)
    {
        DefaultHttpContext context = Context();
        context.Request.Headers["X-Bff-Client-IP"] = "198.51.100.2";
        context.Request.Headers["X-Bff-Secret"] = TestSecret;
        context.Request.Headers[header] = new StringValues([
            context.Request.Headers[header].ToString(),
            "extra",
        ]);
        await new BffClientIpMiddleware(
            _ => Task.CompletedTask,
            Options()
        ).InvokeAsync(context);
        Assert.Equal("192.0.2.1", context.GetClientIp());
        Assert.False(context.Request.Headers.ContainsKey("X-Bff-Secret"));
    }

    [Fact]
    public async Task Disabled_forwarding_still_strips_the_secret_and_ignores_all_forwarding_headers()
    {
        DefaultHttpContext context = Context();
        context.Request.Headers["X-Bff-Client-IP"] = "198.51.100.2";
        context.Request.Headers["X-Bff-Secret"] = TestSecret;
        context.Request.Headers["CF-Connecting-IP"] = "203.0.113.2";
        context.Request.Headers["X-Forwarded-For"] = "203.0.113.3";
        await new BffClientIpMiddleware(
            _ => Task.CompletedTask,
            new BffClientIpOptions()
        ).InvokeAsync(context);
        Assert.Equal("192.0.2.1", context.GetClientIp());
        Assert.False(context.Request.Headers.ContainsKey("X-Bff-Secret"));
        Assert.Equal(
            "ip:192.0.2.1",
            ApiKeyRateLimitPartition.ResolveClientKey(context, true)
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData("short")]
    [InlineData("                                ")]
    public void Enabled_forwarding_without_a_sufficient_secret_fails_at_startup(
        string? secret
    )
    {
        Assert.Throws<InvalidOperationException>(() =>
            new BffClientIpMiddleware(
                _ => Task.CompletedTask,
                new BffClientIpOptions
                {
                    TrustBffClientIpHeader = true,
                    BffClientIpSecret = secret,
                }
            )
        );
    }

    [Fact]
    public async Task Header_names_can_match_the_existing_consumer_bff_without_renaming_its_protocol()
    {
        DefaultHttpContext context = Context();
        context.Request.Headers["X-QA-Client-IP"] = "198.51.100.2";
        context.Request.Headers["X-QA-Bff-Secret"] = TestSecret;
        BffClientIpOptions options = Options();
        options.ClientIpHeaderName = "X-QA-Client-IP";
        options.SecretHeaderName = "X-QA-Bff-Secret";
        await new BffClientIpMiddleware(
            _ => Task.CompletedTask,
            options
        ).InvokeAsync(context);
        Assert.Equal("198.51.100.2", context.GetClientIp());
        Assert.False(context.Request.Headers.ContainsKey("X-QA-Bff-Secret"));
    }

    [Theory]
    [InlineData("192.0.2.1", "ip:192.0.2.1")]
    [InlineData("::ffff:192.0.2.1", "ip:192.0.2.1")]
    [InlineData("2001:db8:1:2::abcd", "ip:2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:2::ffff", "ip:2001:db8:1:2::/64")]
    [InlineData(null, "anonymous")]
    public void Rate_limits_use_canonical_addresses_and_ipv6_subnets(
        string? ip,
        string expected
    )
    {
        DefaultHttpContext context = Context();
        context.Connection.RemoteIpAddress = ip is null
            ? null
            : IPAddress.Parse(ip);
        Assert.Equal(
            expected,
            ApiKeyRateLimitPartition.ResolveClientKey(context)
        );
    }

    [Theory]
    [InlineData("FORWARDEDHEADERS_ENABLED")]
    [InlineData("ASPNETCORE_FORWARDEDHEADERS_ENABLED")]
    public void Automatic_host_forwarded_headers_are_rejected(string key)
    {
        IConfiguration config = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?> { [key] = "true" }
            )
            .Build();
        Assert.Throws<InvalidOperationException>(() =>
            ClientIpExtensions.EnsureHostForwardedHeadersOff(config)
        );
    }

    [Fact]
    public void Forwarded_headers_cannot_enable_xff_or_trust_every_peer()
    {
        Assert.Throws<InvalidOperationException>(() =>
            ClientIpExtensions.CreateForwardedHeadersOptions(options =>
                options.ForwardedHeaders |= ForwardedHeaders.XForwardedFor
            )
        );
        Assert.Throws<InvalidOperationException>(() =>
            ClientIpExtensions.CreateForwardedHeadersOptions(options =>
            {
                options.KnownProxies.Clear();
                options.KnownIPNetworks.Clear();
            })
        );
    }

    // Loopback is trusted from the start, for a proxy on the same machine; a
    // proxy elsewhere counts only once it is listed, and is logged until then.
    [Theory]
    [InlineData("127.0.0.1", false, "https")]
    [InlineData("10.0.0.10", false, "http")]
    [InlineData("10.0.0.10", true, "https")]
    public async Task A_proxy_that_is_not_listed_has_its_headers_ignored(
        string proxy,
        bool listed,
        string scheme
    )
    {
        using var logs = new ProxyLog();
        using var factory = LoggerFactory.Create(builder =>
            builder.SetMinimumLevel(LogLevel.Debug).AddProvider(logs)
        );
        var middleware = new ForwardedHeadersMiddleware(
            _ => Task.CompletedTask,
            factory,
            Microsoft.Extensions.Options.Options.Create(
                ClientIpExtensions.CreateForwardedHeadersOptions(options =>
                {
                    if (listed)
                    {
                        options.KnownProxies.Add(IPAddress.Parse(proxy));
                    }
                })
            )
        );
        DefaultHttpContext context = Context();
        context.Connection.RemoteIpAddress = IPAddress.Parse(proxy);
        context.Request.Scheme = "http";
        context.Request.Headers["X-Forwarded-Proto"] = "https";

        await middleware.Invoke(context);

        Assert.Equal(scheme, context.Request.Scheme);
        Assert.Equal(
            scheme == "http",
            logs.Lines.Any(line =>
                line.StartsWith("Unknown proxy", StringComparison.Ordinal)
                && line.Contains(proxy, StringComparison.Ordinal)
            )
        );
    }

    [Fact]
    public async Task Real_rate_limiter_separates_visitors_and_does_not_allow_spoofed_headers_to_evade_a_limit()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Configuration.AddInMemoryCollection(
            new Dictionary<string, string?>
            {
                ["Network:TrustBffClientIpHeader"] = "true",
                ["Network:BffClientIpSecret"] = TestSecret,
            }
        );
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.AddPolicy("visitor", context =>
                RateLimitPartition.GetFixedWindowLimiter(
                    context.GetClientIpPartition(),
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = 1,
                        Window = TimeSpan.FromHours(1),
                        QueueLimit = 0,
                    }
                )
            );
        });
        await using WebApplication app = builder.Build();
        app.Use(
            (context, next) =>
            {
                context.Connection.RemoteIpAddress = IPAddress.Loopback;
                return next(context);
            }
        );
        app.UseForwardedHeaders(
            ClientIpExtensions.CreateForwardedHeadersOptions()
        );
        app.UseBffClientIp(builder.Configuration);
        app.UseRouting();
        app.UseRateLimiter();
        app.MapGet("/limited", (HttpContext context) =>
            {
                Assert.False(
                    context.Request.Headers.ContainsKey("X-Bff-Secret")
                );
                return Results.Text(context.GetClientIp()!);
            })
            .RequireRateLimiting("visitor");
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();

        async Task<HttpResponseMessage> Send(
            string? ip,
            string? proof,
            string spoofed
        )
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                "/limited"
            );
            if (ip is not null)
                request.Headers.Add("X-Bff-Client-IP", ip);
            if (proof is not null)
                request.Headers.Add("X-Bff-Secret", proof);
            request.Headers.Add("CF-Connecting-IP", spoofed);
            request.Headers.Add("X-Forwarded-For", spoofed);
            return await client.SendAsync(request);
        }

        using HttpResponseMessage first = await Send(
            "198.51.100.1",
            TestSecret,
            "203.0.113.1"
        );
        using HttpResponseMessage same = await Send(
            "198.51.100.1",
            TestSecret,
            "203.0.113.2"
        );
        using HttpResponseMessage other = await Send(
            "198.51.100.2",
            TestSecret,
            "203.0.113.3"
        );
        using HttpResponseMessage direct = await Send(
            null,
            null,
            "203.0.113.4"
        );
        using HttpResponseMessage forged = await Send(
            "198.51.100.3",
            "invalid",
            "203.0.113.5"
        );

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal("198.51.100.1", await first.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.TooManyRequests, same.StatusCode);
        Assert.Equal(HttpStatusCode.OK, other.StatusCode);
        Assert.Equal(HttpStatusCode.OK, direct.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, forged.StatusCode);
    }

    private static DefaultHttpContext Context()
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.1");
        return context;
    }

    private static BffClientIpOptions Options() =>
        new() { TrustBffClientIpHeader = true, BffClientIpSecret = TestSecret };

    private sealed class ProxyLog : ILoggerProvider, ILogger
    {
        public List<string> Lines { get; } = [];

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
        ) => Lines.Add(formatter(state, exception));

        public void Dispose() { }
    }
}
