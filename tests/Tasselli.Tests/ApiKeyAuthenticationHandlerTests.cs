using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Security;
using Xunit;

namespace Tasselli.Tests;

public sealed class ApiKeyAuthenticationHandlerTests
{
    [Fact]
    public async Task No_header_yields_no_result()
    {
        AuthenticateResult result = await AuthenticateAsync(
            new ApiKeyAuthenticationOptions { Keys = ["secret"] },
            header: null
        );

        Assert.True(result.None);
    }

    [Fact]
    public async Task Wrong_key_fails()
    {
        AuthenticateResult result = await AuthenticateAsync(
            new ApiKeyAuthenticationOptions { Keys = ["secret"] },
            header: "nope"
        );

        Assert.False(result.Succeeded);
        Assert.NotNull(result.Failure);
    }

    [Fact]
    public async Task Right_key_succeeds()
    {
        AuthenticateResult result = await AuthenticateAsync(
            new ApiKeyAuthenticationOptions { Keys = ["secret"] },
            header: "secret"
        );

        Assert.True(result.Succeeded);
    }

    [Fact]
    public async Task Reads_the_configured_header_name()
    {
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["secret"],
            HeaderName = "X-Brain-Auth",
        };

        Assert.True(
            (
                await AuthenticateAsync(
                    options,
                    header: "secret",
                    headerName: "X-Brain-Auth"
                )
            ).Succeeded
        );
        Assert.True(
            (
                await AuthenticateAsync(
                    options,
                    header: "secret",
                    headerName: "X-Api-Key"
                )
            ).None
        );
    }

    [Fact]
    public async Task Custom_validator_replaces_the_key_match()
    {
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["ignored"],
            Validator = key =>
                key == "open"
                    ? new ClaimsPrincipal(new ClaimsIdentity("ApiKey"))
                    : null,
        };

        Assert.True(
            (await AuthenticateAsync(options, header: "open")).Succeeded
        );
        Assert.False(
            (await AuthenticateAsync(options, header: "ignored")).Succeeded
        );
    }

    [Fact]
    public async Task Resolver_emits_stable_identity_and_scope_claims()
    {
        ApiKeyAuthenticationOptions options = new();
        StaticResolver resolver = new(key =>
            key == "resolved"
                ? new ApiKeyIdentity(
                    "consumer-1",
                    "Mirror",
                    "key-1",
                    ["sport:football:read"]
                )
                : null
        );

        AuthenticateResult result = await AuthenticateAsync(
            options,
            "resolved",
            resolver: resolver
        );

        Assert.True(result.Succeeded);
        Assert.Equal(
            "consumer-1",
            result.Principal?.FindFirstValue(TasselliClaimTypes.ConsumerId)
        );
        Assert.Equal(
            "Mirror",
            result.Principal?.FindFirstValue(TasselliClaimTypes.ConsumerName)
        );
        Assert.Equal(
            "key-1",
            result.Principal?.FindFirstValue(TasselliClaimTypes.KeyId)
        );
        Assert.Equal(
            "sport:football:read",
            result.Principal?.FindFirstValue(TasselliClaimTypes.Scope)
        );
    }

    // Beside a resolver the scheme's own keys and validator would be ignored:
    // the handler refuses to run, with the accepted key, with another one and
    // without any.
    [Theory]
    [InlineData(true, "legacy")]
    [InlineData(true, "resolved")]
    [InlineData(true, null)]
    [InlineData(false, "legacy")]
    public async Task Resolver_beside_keys_or_a_validator_is_refused(
        bool keys,
        string? header
    )
    {
        ApiKeyAuthenticationOptions options = keys
            ? new() { Keys = ["legacy"] }
            : new()
            {
                Validator = _ =>
                    throw new InvalidOperationException(
                        "validator must not run"
                    ),
            };

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                AuthenticateAsync(
                    options,
                    header,
                    resolver: new StaticResolver(_ =>
                        throw new InvalidOperationException(
                            "resolver must not run"
                        )
                    )
                )
            );

        Assert.Contains(
            keys ? "Remove Keys from" : "Remove Validator from",
            refused.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task Multiple_or_oversized_header_values_are_rejected_before_resolution()
    {
        ApiKeyAuthenticationOptions options = new() { MaximumKeyLength = 5 };
        StaticResolver resolver = new(_ =>
            throw new InvalidOperationException("resolver must not run")
        );
        (
            ApiKeyAuthenticationHandler multiHandler,
            DefaultHttpContext multiContext
        ) = CreateHandler(options, resolver);
        multiContext.Request.Headers[ApiKeyDefaults.HeaderName] =
            new StringValues(["one", "two"]);
        (
            ApiKeyAuthenticationHandler longHandler,
            DefaultHttpContext longContext
        ) = CreateHandler(options, resolver);
        longContext.Request.Headers[ApiKeyDefaults.HeaderName] = "too-long";

        Assert.False((await multiHandler.AuthenticateAsync()).Succeeded);
        Assert.False((await longHandler.AuthenticateAsync()).Succeeded);
    }

    [Fact]
    public async Task Admission_hook_sees_the_request_the_principal_and_the_token()
    {
        HttpContext? seenContext = null;
        ClaimsPrincipal? seenPrincipal = null;
        CancellationToken seenToken = default;
        ApiKeyAuthenticationOptions options = new()
        {
            AdmitAsync = (context, principal, cancellationToken) =>
            {
                seenContext = context;
                seenPrincipal = principal;
                seenToken = cancellationToken;
                return ValueTask.FromResult(true);
            },
        };
        StaticResolver resolver = new(key =>
            key == "resolved"
                ? new ApiKeyIdentity("consumer-1", "Mirror", "key-1", [])
                : null
        );
        (ApiKeyAuthenticationHandler handler, DefaultHttpContext context) =
            CreateHandler(options, resolver);
        using CancellationTokenSource aborted = new();
        context.RequestAborted = aborted.Token;
        context.Request.Headers[ApiKeyDefaults.HeaderName] = "resolved";

        AuthenticateResult result = await handler.AuthenticateAsync();

        Assert.True(result.Succeeded);
        Assert.Same(context, seenContext);
        Assert.Equal(aborted.Token, seenToken);
        Assert.Equal(
            "key-1",
            seenPrincipal?.FindFirstValue(TasselliClaimTypes.KeyId)
        );
        Assert.Equal(
            "consumer-1",
            seenPrincipal?.FindFirstValue(TasselliClaimTypes.ConsumerId)
        );
        Assert.Same(seenPrincipal, result.Principal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Admission_refusal_or_failure_looks_like_an_unknown_key(
        bool throws
    )
    {
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["secret"],
            AdmitAsync = (_, _, _) =>
                throws
                    ? throw new InvalidOperationException("suspended")
                    : ValueTask.FromResult(false),
        };

        AuthenticateResult refused = await AuthenticateAsync(
            options,
            header: "secret"
        );
        AuthenticateResult unknown = await AuthenticateAsync(
            new ApiKeyAuthenticationOptions { Keys = ["secret"] },
            header: "nope"
        );

        Assert.False(refused.Succeeded);
        Assert.False(refused.None);
        Assert.Equal(unknown.Failure?.Message, refused.Failure?.Message);
        Assert.Null(refused.Failure?.InnerException);
    }

    [Fact]
    public async Task A_failing_admission_hook_logs_its_type_and_never_its_message()
    {
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["secret"],
            AdmitAsync = (_, _, _) =>
                throw new InvalidOperationException("suspended plan-gold"),
        };
        using CapturingLoggerFactory logs = new();
        (ApiKeyAuthenticationHandler handler, DefaultHttpContext context) =
            CreateHandler(options, resolver: null, logs);
        context.Request.Headers[ApiKeyDefaults.HeaderName] = "secret";

        Assert.False((await handler.AuthenticateAsync()).Succeeded);

        Assert.Contains(logs.Messages, message =>
            message.Contains(
                nameof(InvalidOperationException),
                StringComparison.Ordinal
            )
        );
        Assert.DoesNotContain(logs.Messages, message =>
            message.Contains("suspended", StringComparison.Ordinal)
        );
        Assert.All(logs.Exceptions, Assert.Null);
    }

    [Fact]
    public async Task Admission_hook_runs_with_a_custom_validator_too()
    {
        int calls = 0;
        ApiKeyAuthenticationOptions options = new()
        {
            Validator = key =>
                key == "open"
                    ? new ClaimsPrincipal(new ClaimsIdentity("ApiKey"))
                    : null,
            AdmitAsync = (_, _, _) =>
            {
                calls++;
                return ValueTask.FromResult(false);
            },
        };

        Assert.False(
            (await AuthenticateAsync(options, header: "open")).Succeeded
        );
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Admission_hook_never_runs_without_a_matching_key()
    {
        int calls = 0;
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["secret"],
            MaximumKeyLength = 6,
            AdmitAsync = (_, _, _) =>
            {
                calls++;
                return ValueTask.FromResult(true);
            },
        };

        Assert.True((await AuthenticateAsync(options, header: null)).None);
        Assert.False(
            (await AuthenticateAsync(options, header: "nope")).Succeeded
        );
        Assert.False(
            (
                await AuthenticateAsync(options, header: "secret-too-long")
            ).Succeeded
        );
        Assert.False(
            (
                await AuthenticateAsync(
                    new ApiKeyAuthenticationOptions
                    {
                        MaximumKeyLength = options.MaximumKeyLength,
                        AdmitAsync = options.AdmitAsync,
                    },
                    header: "secret",
                    resolver: new StaticResolver(_ => null)
                )
            ).Succeeded
        );
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task Admission_hook_cancellation_follows_the_request()
    {
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["secret"],
            AdmitAsync = async (_, _, cancellationToken) =>
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
                return true;
            },
        };
        (ApiKeyAuthenticationHandler handler, DefaultHttpContext context) =
            CreateHandler(options, resolver: null);
        using CancellationTokenSource aborted = new();
        context.RequestAborted = aborted.Token;
        context.Request.Headers[ApiKeyDefaults.HeaderName] = "secret";

        Task<AuthenticateResult> pending = handler.AuthenticateAsync();
        await aborted.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
    }

    [Fact]
    public async Task A_cancellation_the_request_did_not_ask_for_refuses()
    {
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["secret"],
            AdmitAsync = (_, _, _) => throw new OperationCanceledException(),
        };

        AuthenticateResult result = await AuthenticateAsync(
            options,
            header: "secret"
        );

        Assert.False(result.Succeeded);
        Assert.Equal("Invalid API key.", result.Failure?.Message);
    }

    [Theory]
    [InlineData(
        false,
        StatusCodes.Status401Unauthorized,
        "Authentication.Unauthorized"
    )]
    [InlineData(
        true,
        StatusCodes.Status403Forbidden,
        "Authorization.Forbidden"
    )]
    public async Task Challenge_and_forbidden_write_result_envelopes(
        bool forbidden,
        int expectedStatus,
        string expectedCode
    )
    {
        (ApiKeyAuthenticationHandler handler, DefaultHttpContext context) =
            CreateHandler(new ApiKeyAuthenticationOptions(), resolver: null);

        if (forbidden)
        {
            await handler.ForbidAsync(new AuthenticationProperties());
        }
        else
        {
            await handler.ChallengeAsync(new AuthenticationProperties());
        }

        context.Response.Body.Position = 0;
        using JsonDocument json = await JsonDocument.ParseAsync(
            context.Response.Body
        );
        Assert.Equal(expectedStatus, context.Response.StatusCode);
        if (!forbidden)
        {
            Assert.Equal(
                ApiKeyDefaults.AuthenticationScheme,
                context.Response.Headers.WWWAuthenticate
            );
        }
        Assert.False(json.RootElement.GetProperty("isSuccess").GetBoolean());
        Assert.Equal(
            expectedCode,
            json.RootElement.GetProperty("error")
                .GetProperty("code")
                .GetString()
        );
    }

    private static async Task<AuthenticateResult> AuthenticateAsync(
        ApiKeyAuthenticationOptions options,
        string? header,
        string headerName = ApiKeyDefaults.HeaderName,
        IApiKeyResolver? resolver = null
    )
    {
        (ApiKeyAuthenticationHandler handler, DefaultHttpContext context) =
            CreateHandler(options, resolver);
        if (header is not null)
        {
            context.Request.Headers[headerName] = header;
        }

        return await handler.AuthenticateAsync();
    }

    private static (
        ApiKeyAuthenticationHandler Handler,
        DefaultHttpContext Context
    ) CreateHandler(
        ApiKeyAuthenticationOptions options,
        IApiKeyResolver? resolver,
        ILoggerFactory? loggerFactory = null
    )
    {
        ILoggerFactory logs = loggerFactory ?? NullLoggerFactory.Instance;
        ApiKeyAuthenticationHandler handler = resolver is null
            ? new ApiKeyAuthenticationHandler(
                new StaticOptionsMonitor(options),
                logs,
                UrlEncoder.Default
            )
            : new ApiKeyAuthenticationHandler(
                new StaticOptionsMonitor(options),
                logs,
                UrlEncoder.Default,
                resolver
            );

        DefaultHttpContext context = new()
        {
            RequestServices = new ServiceCollection()
                .AddOptions()
                .BuildServiceProvider(),
        };
        context.Response.Body = new MemoryStream();

        AuthenticationScheme scheme = new(
            ApiKeyDefaults.AuthenticationScheme,
            null,
            typeof(ApiKeyAuthenticationHandler)
        );
        handler.InitializeAsync(scheme, context).GetAwaiter().GetResult();
        return (handler, context);
    }

    private sealed class StaticOptionsMonitor(
        ApiKeyAuthenticationOptions options
    ) : IOptionsMonitor<ApiKeyAuthenticationOptions>
    {
        public ApiKeyAuthenticationOptions CurrentValue => options;

        public ApiKeyAuthenticationOptions Get(string? name) => options;

        public IDisposable? OnChange(
            Action<ApiKeyAuthenticationOptions, string?> listener
        ) => null;
    }

    // Keeps every rendered message and exception of every category.
    private sealed class CapturingLoggerFactory : ILoggerFactory, ILogger
    {
        public List<string> Messages { get; } = [];

        public List<Exception?> Exceptions { get; } = [];

        public ILogger CreateLogger(string categoryName) => this;

        public void AddProvider(ILoggerProvider provider) { }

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
            lock (Messages)
            {
                Messages.Add(formatter(state, exception));
                Exceptions.Add(exception);
            }
        }
    }

    private sealed class StaticResolver(Func<string, ApiKeyIdentity?> resolve)
        : IApiKeyResolver
    {
        public ApiKeyIdentity? Resolve(string presentedKey) =>
            resolve(presentedKey);
    }
}
