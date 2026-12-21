using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.AspNetCore;
using Xunit;

namespace Tasselli.Tests;

public sealed class ApiKeyAdmissionTests
{
    private const string UnavailableCode =
        "Authentication.ApiKeyCheckUnavailable";
    private const string OtherScheme = "Other";
    private const string SecondKeyScheme = "SecondKey";
    private const string SmartScheme = "Smart";

    [Fact]
    public async Task An_admitted_key_authenticates()
    {
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Admitted
        );

        using HttpResponseMessage response = await host.GetAsync("/key");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, host.Calls);
    }

    [Theory]
    [InlineData("/key")]
    [InlineData("/marked/key")]
    public async Task A_refusal_answers_as_an_unknown_key(string path)
    {
        await using Host host = await Host.StartAsync(_ => default);

        using HttpResponseMessage refused = await host.GetAsync(path);
        using HttpResponseMessage unknown = await host.GetAsync(path, "nope");

        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        Assert.Equal(await ErrorAsync(unknown), await ErrorAsync(refused));
        Assert.Equal(
            unknown.Headers.WwwAuthenticate.ToString(),
            refused.Headers.WwwAuthenticate.ToString()
        );
        Assert.Null(refused.Headers.RetryAfter);
        Assert.Equal(1, host.Calls);
        Assert.Equal(ApiKeyAdmission.Refused, default);
    }

    [Theory]
    [InlineData("/key")]
    [InlineData("/default")]
    [InlineData("/smart")]
    [InlineData("/marked/key")]
    [InlineData("/marked/default")]
    [InlineData("/marked/smart")]
    [InlineData("/marked/key-then-other")]
    [InlineData("/marked/other-then-key")]
    [InlineData("/marked/second-then-key")]
    [InlineData("/other-then-key")]
    [InlineData("/key-then-second")]
    public async Task An_unavailable_check_answers_503_with_retry_after(
        string path
    )
    {
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Unavailable(TimeSpan.FromSeconds(7))
        );

        using HttpResponseMessage response = await host.GetAsync(path);

        await AssertUnavailableAsync(response, 7);
        Assert.Equal(0, host.Handled);
        Assert.Equal(1, host.Calls);
    }

    [Theory]
    [InlineData("/key")]
    [InlineData("/marked/key")]
    public async Task An_unknown_key_keeps_its_401_and_never_reaches_the_check(
        string path
    )
    {
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Unavailable()
        );

        using HttpResponseMessage unknown = await host.GetAsync(path, "nope");
        using HttpResponseMessage missing = await host.GetAsync(path, null);

        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
        Assert.Null(unknown.Headers.RetryAfter);
        Assert.Equal(0, host.Calls);
    }

    [Theory]
    [InlineData("/second")]
    [InlineData("/marked/second")]
    public async Task An_unavailable_scheme_outside_the_policy_is_not_its_answer(
        string path
    )
    {
        // The default scheme runs on every request; this policy names another.
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Unavailable()
        );

        using HttpResponseMessage response = await host.GetAsync(path);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Null(response.Headers.RetryAfter);
        Assert.Equal(1, host.Calls);
    }

    [Theory]
    [InlineData(null, "30")]
    [InlineData(-5d, "1")]
    [InlineData(0d, "1")]
    [InlineData(0.2d, "1")]
    [InlineData(1.2d, "2")]
    [InlineData(3600d, "3600")]
    [InlineData(3600.5d, "3600")]
    [InlineData(double.MaxValue, "3600")]
    [InlineData(double.MinValue, "1")]
    public async Task The_retry_delay_is_whole_seconds_within_bounds(
        double? seconds,
        string expected
    )
    {
        TimeSpan? delay = seconds switch
        {
            null => null,
            double.MaxValue => TimeSpan.MaxValue,
            double.MinValue => TimeSpan.MinValue,
            { } value => TimeSpan.FromSeconds(value),
        };
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Unavailable(delay)
        );

        using HttpResponseMessage response = await host.GetAsync("/key");

        Assert.Equal(
            expected,
            Assert.Single(response.Headers.GetValues("Retry-After"))
        );
    }

    [Theory]
    [InlineData(typeof(InvalidOperationException))]
    [InlineData(typeof(TimeoutException))]
    [InlineData(typeof(OperationCanceledException))]
    [InlineData(typeof(TaskCanceledException))]
    public async Task An_exception_or_a_timeout_is_unavailable_and_logs_its_type_only(
        Type type
    )
    {
        await using Host host = await Host.StartAsync(_ =>
            throw (Exception)Activator.CreateInstance(type, "secret-detail")!
        );

        using HttpResponseMessage response = await host.GetAsync("/key");

        await AssertUnavailableAsync(response, 30);
        Assert.Equal(0, host.Handled);
        Assert.Contains(host.Logs.Entries, entry =>
            entry.Level == LogLevel.Warning
            && entry.Text.Contains(type.FullName!, StringComparison.Ordinal)
            && entry.Error is null
        );
        Assert.DoesNotContain(host.Logs.Entries, entry =>
            entry.Text.Contains("secret-detail", StringComparison.Ordinal)
            || entry.Error is not null
        );
    }

    [Fact]
    public async Task The_cancellation_of_the_request_passes_through()
    {
        await using Host host = await Host.StartAsync(_ => default);
        using CancellationTokenSource aborted = new();
        host.Evaluate = async (_, _, cancellationToken) =>
        {
            Assert.Equal(aborted.Token, cancellationToken);
            await aborted.CancelAsync();
            cancellationToken.ThrowIfCancellationRequested();
            return ApiKeyAdmission.Admitted;
        };
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        DefaultHttpContext context = new()
        {
            RequestServices = scope.ServiceProvider,
            RequestAborted = aborted.Token,
        };
        context.Request.Headers[ApiKeyDefaults.HeaderName] = "secret";

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            context.AuthenticateAsync(ApiKeyDefaults.AuthenticationScheme)
        );
        Assert.DoesNotContain(host.Logs.Entries, entry =>
            entry.Level >= LogLevel.Warning
        );
    }

    [Fact]
    public async Task An_unavailable_check_is_no_failure_and_runs_once_per_request()
    {
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Unavailable()
        );
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        DefaultHttpContext context = new()
        {
            RequestServices = scope.ServiceProvider,
        };
        context.Request.Headers[ApiKeyDefaults.HeaderName] = "secret";

        AuthenticateResult first = await context.AuthenticateAsync(
            ApiKeyDefaults.AuthenticationScheme
        );
        AuthenticateResult second = await context.AuthenticateAsync(
            ApiKeyDefaults.AuthenticationScheme
        );

        Assert.False(first.Succeeded);
        Assert.True(first.None);
        Assert.Null(first.Failure);
        Assert.Null(first.Principal);
        Assert.Same(first, second);
        Assert.Equal(1, host.Calls);
        // Authentication alone leaves the response as it was.
        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
        Assert.Empty(context.Response.Headers);
    }

    [Fact]
    public async Task An_anonymous_endpoint_runs_without_the_key_identity()
    {
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Unavailable()
        );

        using HttpResponseMessage response = await host.GetAsync("/anonymous");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("False", await response.Content.ReadAsStringAsync());
        Assert.Null(response.Headers.RetryAfter);
    }

    [Theory]
    [InlineData("/key-then-other")]
    [InlineData("/other-then-key")]
    [InlineData("/marked/key-then-other")]
    public async Task Another_scheme_that_succeeds_carries_the_request(
        string path
    )
    {
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Unavailable()
        );

        using HttpResponseMessage response = await host.GetAsync(
            path,
            other: true
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Null(response.Headers.RetryAfter);
    }

    [Theory]
    [InlineData("/scoped")]
    [InlineData("/marked/scoped")]
    public async Task A_forbid_with_an_unavailable_key_is_503_and_without_one_403(
        string path
    )
    {
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Unavailable(TimeSpan.FromSeconds(7))
        );

        using HttpResponseMessage withKey = await host.GetAsync(
            path,
            other: true
        );
        using HttpResponseMessage withoutKey = await host.GetAsync(
            path,
            key: null,
            other: true
        );

        await AssertUnavailableAsync(withKey, 7);
        Assert.Equal(HttpStatusCode.Forbidden, withoutKey.StatusCode);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_started_response_is_left_alone(bool forbid)
    {
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Unavailable()
        );

        using HttpResponseMessage response = await host.GetAsync(
            forbid ? "/started/forbid" : "/started/challenge"
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("started", await response.Content.ReadAsStringAsync());
        Assert.Null(response.Headers.RetryAfter);
    }

    [Fact]
    public async Task A_started_response_still_throws_without_an_unavailable_key()
    {
        await using Host host = await Host.StartAsync();

        await Assert.ThrowsAnyAsync<Exception>(() =>
            host.GetAsync("/started/challenge")
        );
    }

    [Theory]
    [InlineData("/second-then-key", HttpStatusCode.Unauthorized)]
    [InlineData("/key-then-second", HttpStatusCode.ServiceUnavailable)]
    [InlineData("/marked/second-then-key", HttpStatusCode.ServiceUnavailable)]
    public async Task The_first_api_key_scheme_answers_unless_the_endpoint_is_marked(
        string path,
        HttpStatusCode expected
    )
    {
        await using Host host = await Host.StartAsync(_ =>
            ApiKeyAdmission.Unavailable()
        );

        using HttpResponseMessage response = await host.GetAsync(path);

        Assert.Equal(expected, response.StatusCode);
    }

    [Fact]
    public async Task Setting_both_hooks_fails_options_validation()
    {
        await using ServiceProvider services = new ServiceCollection()
            .AddLogging()
            .AddAuthentication()
            .AddApiKey(options =>
            {
                options.AdmitAsync = (_, _, _) => ValueTask.FromResult(true);
                options.EvaluateAdmissionAsync = (_, _, _) =>
                    ValueTask.FromResult(ApiKeyAdmission.Admitted);
            })
            .Services.BuildServiceProvider();

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                services
                    .GetRequiredService<
                        IOptionsMonitor<ApiKeyAuthenticationOptions>
                    >()
                    .Get(ApiKeyDefaults.AuthenticationScheme)
            );
        Assert.Contains("not both", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/key")]
    [InlineData("/marked/key")]
    public async Task The_boolean_hook_keeps_its_401_on_an_exception(
        string path
    )
    {
        await using Host host = await Host.StartAsync(configure: options =>
            options.AdmitAsync = (_, _, _) => throw new TimeoutException()
        );

        using HttpResponseMessage response = await host.GetAsync(path);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Null(response.Headers.RetryAfter);
    }

    private static async Task AssertUnavailableAsync(
        HttpResponseMessage response,
        int seconds
    )
    {
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(
            seconds.ToString(CultureInfo.InvariantCulture),
            Assert.Single(response.Headers.GetValues("Retry-After"))
        );
        Assert.Empty(response.Headers.WwwAuthenticate);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Assert.False(json.RootElement.GetProperty("isSuccess").GetBoolean());
        Assert.NotEmpty(json.RootElement.GetProperty("traceId").GetString()!);
        JsonElement error = json.RootElement.GetProperty("error");
        Assert.Equal(UnavailableCode, error.GetProperty("code").GetString());
        Assert.Equal(
            seconds,
            error.GetProperty("retryAfterSeconds").GetInt32()
        );
    }

    private static async Task<string> ErrorAsync(HttpResponseMessage response)
    {
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return json.RootElement.GetProperty("error").GetRawText();
    }

    private sealed class Host : IAsyncDisposable
    {
        private WebApplication _app = null!;
        private HttpClient _client = null!;

        public LogSink Logs { get; } = new();

        public int Calls { get; private set; }

        public int Handled { get; private set; }

        public IServiceProvider Services => _app.Services;

        public Func<
            HttpContext,
            ClaimsPrincipal,
            CancellationToken,
            ValueTask<ApiKeyAdmission>
        > Evaluate { get; set; } = null!;

        public static async Task<Host> StartAsync(
            Func<HttpContext, ApiKeyAdmission>? check = null,
            Action<ApiKeyAuthenticationOptions>? configure = null
        )
        {
            Host host = new();
            if (check is not null)
            {
                host.Evaluate = (context, _, _) =>
                    ValueTask.FromResult(check(context));
            }
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            builder.Logging.ClearProviders().AddProvider(host.Logs);
            builder
                .Services.AddAuthentication(ApiKeyDefaults.AuthenticationScheme)
                .AddApiKey(options =>
                {
                    options.Keys = ["secret"];
                    if (check is not null)
                    {
                        options.EvaluateAdmissionAsync = (
                            context,
                            principal,
                            cancellationToken
                        ) =>
                        {
                            host.Calls++;
                            return host.Evaluate(
                                context,
                                principal,
                                cancellationToken
                            );
                        };
                    }
                    configure?.Invoke(options);
                })
                .AddApiKey(SecondKeyScheme, options => options.Keys = ["two"])
                .AddScheme<AuthenticationSchemeOptions, OtherHandler>(
                    OtherScheme,
                    _ => { }
                )
                .AddPolicyScheme(SmartScheme, null, options =>
                    options.ForwardDefaultSelector = _ =>
                        ApiKeyDefaults.AuthenticationScheme
                );
            builder.Services.AddAuthorization();
            builder.Services.AddTasselliAuthorizationResults();
            host._app = builder.Build();
            host._app.UseAuthentication();
            host._app.UseAuthorization();
            foreach (
                (string path, string[] schemes) in new (string, string[])[]
                {
                    ("default", []),
                    ("key", [ApiKeyDefaults.AuthenticationScheme]),
                    ("smart", [SmartScheme]),
                    ("second", [SecondKeyScheme]),
                    (
                        "key-then-other",
                        [ApiKeyDefaults.AuthenticationScheme, OtherScheme]
                    ),
                    (
                        "other-then-key",
                        [OtherScheme, ApiKeyDefaults.AuthenticationScheme]
                    ),
                    (
                        "key-then-second",
                        [ApiKeyDefaults.AuthenticationScheme, SecondKeyScheme]
                    ),
                    (
                        "second-then-key",
                        [SecondKeyScheme, ApiKeyDefaults.AuthenticationScheme]
                    ),
                }
            )
            {
                AuthorizationPolicy policy = new AuthorizationPolicyBuilder(
                    schemes
                )
                    .RequireAuthenticatedUser()
                    .Build();
                host.Map("/" + path, policy);
            }
            host.Map(
                "/scoped",
                new AuthorizationPolicyBuilder(
                    OtherScheme,
                    ApiKeyDefaults.AuthenticationScheme
                )
                    .RequireClaim("scope", "read")
                    .Build()
            );
            host._app.MapGet("/anonymous", (HttpContext context) =>
                (context.User.Identity?.IsAuthenticated ?? false).ToString()
            );
            host._app.MapGet(
                "/started/{action}",
                async (HttpContext context, string action) =>
                {
                    await context.Response.WriteAsync("started");
                    await (
                        action == "forbid"
                            ? context.ForbidAsync()
                            : context.ChallengeAsync()
                    );
                }
            );
            await host._app.StartAsync();
            host._client = host._app.GetTestClient();
            return host;
        }

        public async Task<HttpResponseMessage> GetAsync(
            string path,
            string? key = "secret",
            bool other = false
        )
        {
            using HttpRequestMessage request = new(HttpMethod.Get, path);
            if (key is not null)
            {
                request.Headers.Add(ApiKeyDefaults.HeaderName, key);
            }
            if (other)
            {
                request.Headers.Add(OtherHandler.Header, "user");
            }
            return await _client.SendAsync(request);
        }

        public async ValueTask DisposeAsync()
        {
            _client.Dispose();
            await _app.DisposeAsync();
        }

        private void Map(string path, AuthorizationPolicy policy)
        {
            Func<string> handle = () =>
            {
                Handled++;
                return "ok";
            };
            _app.MapGet(path, handle).RequireAuthorization(policy);
            _app.MapGet("/marked" + path, handle)
                .RequireAuthorization(policy)
                .WithTasselliDenials();
        }
    }

    // Challenges as the framework's bearer handler does: status and header.
    private sealed class OtherHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder
    )
        : AuthenticationHandler<AuthenticationSchemeOptions>(
            options,
            logger,
            encoder
        )
    {
        public const string Header = "X-Other";

        protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
            Task.FromResult(
                Request.Headers.ContainsKey(Header)
                    ? AuthenticateResult.Success(
                        new AuthenticationTicket(
                            new ClaimsPrincipal(
                                new ClaimsIdentity(Scheme.Name)
                            ),
                            Scheme.Name
                        )
                    )
                    : AuthenticateResult.NoResult()
            );

        protected override Task HandleChallengeAsync(
            AuthenticationProperties properties
        )
        {
            Response.StatusCode = StatusCodes.Status401Unauthorized;
            Response.Headers.Append("WWW-Authenticate", Scheme.Name);
            return Task.CompletedTask;
        }
    }

    private sealed class LogSink : ILoggerProvider, ILogger
    {
        private readonly List<(LogLevel, string, Exception?)> _entries = [];

        public IReadOnlyList<(
            LogLevel Level,
            string Text,
            Exception? Error
        )> Entries
        {
            get
            {
                lock (_entries)
                {
                    return [.. _entries];
                }
            }
        }

        public ILogger CreateLogger(string categoryName) => this;

        public void Dispose() { }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            lock (_entries)
            {
                _entries.Add(
                    (logLevel, formatter(state, exception), exception)
                );
            }
        }
    }
}
