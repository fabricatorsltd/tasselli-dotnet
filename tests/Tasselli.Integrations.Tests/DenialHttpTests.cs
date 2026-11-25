using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Text.Json;
using System.Text.RegularExpressions;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.AspNetCore;
using Fabricators.Authentication.EntityFrameworkCore;
using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Common;
using Fabricators.Mcp;
using Fabricators.Mcp.AspNetCore;
using Fabricators.Mcp.Contracts;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    private const string FixtureApiKey = "denials-fixture-key";

    [Fact]
    public async Task DenialsUseTheEnvelopeOnlyOnMarkedEndpoints()
    {
        await using var host = new HttpFixture();
        await StartDenialsAsync(host, results: true);
        Assert.Equal(
            "Authentication.Unauthorized",
            await DenialAsync(
                await host.SendAsync("/denials/open", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Authentication.Unauthorized",
            await DenialAsync(
                await host.SendAsync("/denials/group/open", new { }),
                HttpStatusCode.Unauthorized
            )
        );

        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        using (
            HttpResponseMessage open = await caller.SendAsync(
                "/denials/open",
                new { }
            )
        )
        {
            open.EnsureSuccessStatusCode();
        }
        Assert.Equal(
            "Authorization.Forbidden",
            await DenialAsync(
                await caller.SendAsync("/denials/permission", new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(
            "Authentication.InvalidSession",
            await FlatCodeAsync(
                await caller.SendAsync("/denials/unmarked", new { }),
                HttpStatusCode.Forbidden
            )
        );

        // Rejected during authentication (failure feature) and admitted but
        // forbidden by RequireUnrestrictedSession (failure reason).
        host.State.Principals.Restriction = EnrollmentOnly;
        Assert.Equal(
            "Authentication.SessionRestricted",
            await DenialAsync(
                await caller.SendAsync("/denials/open", new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(
            "Authentication.SessionRestricted",
            await DenialAsync(
                await caller.SendAsync("/denials/strict", new { }),
                HttpStatusCode.Forbidden
            )
        );

        host.State.Principals.Restriction = null;
        host.State.Principals.Enabled = false;
        Assert.Equal(
            "Authentication.InvalidSession",
            await DenialAsync(
                await caller.SendAsync("/denials/open", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Authentication.InvalidSession",
            await FlatCodeAsync(
                await caller.SendAsync("/denials/unmarked", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        // The failed session is not the reason an API-key endpoint challenges.
        Assert.Equal(
            "Authentication.Unauthorized",
            await DenialAsync(
                await caller.SendAsync("/denials/marked-key"),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task UnmarkedEndpointsKeepTheirBytesWithTheDenialHandler()
    {
        string[] before;
        await using (var host = new HttpFixture())
        {
            await StartDenialsAsync(host, results: false);
            Assert.IsType<AuthorizationMiddlewareResultHandler>(
                host.App.Services.GetRequiredService<IAuthorizationMiddlewareResultHandler>()
            );
            before = await UnmarkedScriptAsync(host);
        }
        string[] after;
        await using (var host = new HttpFixture())
        {
            await StartDenialsAsync(host, results: true);
            Assert.IsType<FoundationAuthorizationResultHandler>(
                host.App.Services.GetRequiredService<IAuthorizationMiddlewareResultHandler>()
            );
            after = await UnmarkedScriptAsync(host);
        }

        Assert.Equal(before, after);
        // The API-key and MCP challenges keep their WWW-Authenticate header.
        Assert.Equal(
            2,
            before.Count(item =>
                item.Contains(
                    "WWW-Authenticate: ApiKey",
                    StringComparison.Ordinal
                )
            )
        );
    }

    [Theory]
    [InlineData("type")]
    [InlineData("instance")]
    [InlineData("factory")]
    public async Task AHostResultHandlerRegisteredEarlierIsWrappedOnce(
        string form
    )
    {
        await using var host = new HttpFixture();
        await StartDenialsAsync(
            host,
            results: true,
            before: services =>
            {
                switch (form)
                {
                    case "type":
                        services.AddScoped<
                            IAuthorizationMiddlewareResultHandler,
                            HostResultHandler
                        >();
                        break;
                    case "instance":
                        services.AddSingleton<IAuthorizationMiddlewareResultHandler>(
                            new HostResultHandler()
                        );
                        break;
                    default:
                        services.AddTransient<IAuthorizationMiddlewareResultHandler>(
                            _ => new HostResultHandler()
                        );
                        break;
                }
            },
            // A second call keeps the single wrap and passes the start check.
            after: services => services.AddFoundationAuthorizationResults()
        );
        using (
            HttpResponseMessage unmarked = await host.SendAsync(
                "/protected-write",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, unmarked.StatusCode);
            Assert.True(unmarked.Headers.Contains(HostResultHandler.Header));
        }
        using HttpResponseMessage marked = await host.SendAsync(
            "/denials/open",
            new { }
        );
        Assert.False(marked.Headers.Contains(HostResultHandler.Header));
        Assert.Equal(
            "Authentication.Unauthorized",
            await DenialAsync(marked, HttpStatusCode.Unauthorized)
        );
    }

    [Fact]
    public async Task AHostResultHandlerRegisteredLaterFailsAtStart()
    {
        await using var host = new HttpFixture();
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                StartDenialsAsync(host, results: true, after: services =>
                    services.AddSingleton<
                        IAuthorizationMiddlewareResultHandler,
                        HostResultHandler
                    >()
                )
            );
        Assert.Contains("Foundation wraps it", error.Message);
    }

    [Fact]
    public async Task AStaleSessionIsRejectedBeforeTheStepUpProofIsRedeemed()
    {
        await using var host = new HttpFixture();
        await StartAssuranceAsync(host);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        string proof = await StepUpAsync(caller);
        EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext> store =
            host.State.Base.Store;
        AuthenticationSubject subject = host.State.Base.Subject;
        AuthenticationAccount account = (
            await store.ReadAsync(subject, default)
        )!;
        long next = account.SecurityVersion + 1;

        // Bump the security version and move the proof with it, so only the
        // session is stale and the proof would still redeem if reached.
        Assert.True(
            await store.TryCommitAsync(
                new(
                    account with
                    {
                        SecurityVersion = next,
                        Completions =
                        [
                            .. account.Completions.Select(item =>
                                item with
                                {
                                    SecurityVersion = next,
                                }
                            ),
                        ],
                    },
                    account.Version,
                    null,
                    host.State.Base.Clock.GetUtcNow(),
                    1,
                    "Test.SecurityChanged"
                ),
                default
            )
        );
        Assert.True(await HasProofAsync(host, proof));

        Assert.Equal(
            "Authentication.InvalidSession",
            await FlatCodeAsync(
                await caller.SendAsync(
                    "/assurance/primary",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.True(await HasProofAsync(host, proof));
    }

    [Fact]
    public async Task AccessDeniedInTheAssuranceCheckIsAnswered403()
    {
        await using var host = new HttpFixture();
        DenyingAuthority authority = null!;
        await StartAssuranceAsync(host, more: services =>
            services.AddSingleton<IStrongAuthenticationAuthority>(
                authority = new DenyingAuthority(host.State.Base.Authority)
            )
        );
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        authority.Deny = true;
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync("/assurance/primary", new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/assurance/primary",
                    new { },
                    (StepUpHeader, AuthenticationRules.Token())
                ),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Fact]
    public async Task ExceptionHandlerSendsRetryAfterOnlyForAnOptedInException()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        app.UseFoundationExceptionHandler();
        app.MapGet("/throw/{kind}", IResult (string kind) => throw (
                kind switch
                {
                    "seconds" => new StrongAuthenticationException(
                        "Authentication.AttemptsExceeded"
                    )
                    {
                        RetryAfterSeconds = 30,
                    },
                    "none" => new StrongAuthenticationException(
                        "Authentication.AttemptsExceeded"
                    ),
                    "zero" => new StrongAuthenticationException(
                        "Authentication.AttemptsExceeded"
                    )
                    {
                        RetryAfterSeconds = 0,
                    },
                    "unmapped" => new StrongAuthenticationException(
                        "Authentication.FactorRequired"
                    )
                    {
                        RetryAfterSeconds = 30,
                    },
                    _ => new HostRetryException(),
                }
            ));
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();

        // The header carries the body's value, clamped to at least 1.
        foreach (
            (string kind, int seconds) in new[] { ("seconds", 30), ("zero", 1) }
        )
        {
            using HttpResponseMessage response = await client.GetAsync(
                "/throw/" + kind
            );
            Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
            Assert.Equal(
                TimeSpan.FromSeconds(seconds),
                response.Headers.RetryAfter?.Delta
            );
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            Assert.Equal(
                seconds,
                json.RootElement.GetProperty("error")
                    .GetProperty("retryAfterSeconds")
                    .GetInt32()
            );
        }
        foreach (
            (string kind, HttpStatusCode status) in new[]
            {
                ("none", HttpStatusCode.TooManyRequests),
                ("unmapped", HttpStatusCode.InternalServerError),
                ("host", HttpStatusCode.TooManyRequests),
            }
        )
        {
            using HttpResponseMessage response = await client.GetAsync(
                "/throw/" + kind
            );
            Assert.Equal(status, response.StatusCode);
            Assert.Null(response.Headers.RetryAfter);
        }
    }

    private static async Task StartDenialsAsync(
        HttpFixture host,
        bool results,
        Action<IServiceCollection>? before = null,
        Action<IServiceCollection>? after = null
    )
    {
        var mcp = new McpFixture();
        await host.StartAsync(
            services: services =>
            {
                before?.Invoke(services);
                if (results)
                {
                    services.AddFoundationAuthorizationResults();
                }
                after?.Invoke(services);
                services
                    .AddAuthentication()
                    .AddApiKey(options =>
                        options.Validator = key =>
                            key == FixtureApiKey
                                ? new ClaimsPrincipal(
                                    new ClaimsIdentity(
                                        [new Claim("sub", "service")],
                                        ApiKeyDefaults.AuthenticationScheme
                                    )
                                )
                                : null
                    );
                services.AddApiScopeAuthorization();
                services
                    .AddAuthorizationBuilder()
                    .AddPolicy("denials-mcp", policy =>
                        policy
                            .AddAuthenticationSchemes(
                                ApiKeyDefaults.AuthenticationScheme
                            )
                            .RequireAuthenticatedUser()
                    );
                services.AddSingleton<IMcpCallerBinder>(mcp);
                services.AddSingleton<IMcpToolAuthorization>(mcp);
                services.AddFabricatorsMcpHttp(
                    new([
                        new TypedMcpTool<McpProbe, string>(
                            "denials.probe.read",
                            "denials.probe",
                            "1.0.0",
                            "Read fixture",
                            true,
                            false,
                            ["read"],
                            (_, input, _, _) => Task.FromResult(input.Name)
                        ),
                    ])
                );
            },
            map: app =>
            {
                app.MapPost("/denials/open", () => Results.Ok())
                    .RequireAuthorization()
                    .WithFoundationDenials();
                app.MapPost("/denials/permission", () => Results.Ok())
                    .RequireFoundationPermission("test.secret.denied")
                    .WithFoundationDenials();
                app.MapPost("/denials/unmarked", () => Results.Ok())
                    .RequireFoundationPermission("test.secret.denied");
                app.MapPost("/denials/strict", () => Results.Ok())
                    .AllowRestrictedSession()
                    .RequireUnrestrictedSession()
                    .WithFoundationDenials();
                app.MapGroup("/denials/group")
                    .WithFoundationDenials()
                    .MapPost("/open", () => Results.Ok())
                    .RequireAuthorization();
                app.MapGet("/denials/api-key", () => Results.Ok())
                    .RequireApiScope("denials.read");
                app.MapGet("/denials/marked-key", () => Results.Ok())
                    .RequireApiScope("denials.read")
                    .WithFoundationDenials();
                app.MapFabricatorsMcp("/denials/mcp", "denials-mcp");
            }
        );
    }

    // Every 0.24 shape: session routes, an unmarked FoundationSession
    // endpoint (challenge, forbid, restricted, invalid), API key and MCP.
    private static async Task<string[]> UnmarkedScriptAsync(HttpFixture host)
    {
        var seen = new List<string>
        {
            await SnapshotAsync(await host.SendAsync("/auth/session/me")),
            await SnapshotAsync(
                await host.SendAsync("/protected-write", new { })
            ),
            await SnapshotAsync(await host.SendAsync("/denials/api-key")),
            await SnapshotAsync(
                await host.SendAsync(
                    "/denials/api-key",
                    headers: [(ApiKeyDefaults.HeaderName, FixtureApiKey)]
                )
            ),
            await SnapshotAsync(await host.SendAsync("/denials/mcp", new { })),
        };
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        seen.Add(
            await SnapshotAsync(
                await caller.SendAsync("/denials/unmarked", new { })
            )
        );
        host.State.Principals.Restriction = EnrollmentOnly;
        seen.Add(
            await SnapshotAsync(
                await caller.SendAsync("/denials/unmarked", new { })
            )
        );
        seen.Add(
            await SnapshotAsync(await caller.SendAsync("/restricted/strict"))
        );
        host.State.Principals.Restriction = null;
        host.State.Principals.Enabled = false;
        seen.Add(
            await SnapshotAsync(await caller.SendAsync("/auth/session/me"))
        );
        seen.Add(
            await SnapshotAsync(
                await caller.SendAsync("/denials/unmarked", new { })
            )
        );
        return [.. seen];
    }

    private static async Task<string> SnapshotAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            string body = TraceIdPattern()
                .Replace(
                    await response.Content.ReadAsStringAsync(),
                    "\"traceId\":\"*\""
                );
            return string.Join(
                '\n',
                [
                    ((int)response.StatusCode).ToString(
                        CultureInfo.InvariantCulture
                    ),
                    .. response
                        .Headers.Concat(response.Content.Headers)
                        .Select(header =>
                            header.Key + ": " + string.Join(", ", header.Value)
                        )
                        .Order(StringComparer.Ordinal),
                    body,
                ]
            );
        }
    }

    private static async Task<string> DenialAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        using (response)
        {
            Assert.Equal(status, response.StatusCode);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            Assert.False(
                json.RootElement.GetProperty("isSuccess").GetBoolean()
            );
            Assert.False(
                string.IsNullOrEmpty(
                    json.RootElement.GetProperty("traceId").GetString()
                )
            );
            return json
                .RootElement.GetProperty("error")
                .GetProperty("code")
                .GetString()!;
        }
    }

    private static async Task<string> FlatCodeAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        using (response)
        {
            Assert.Equal(status, response.StatusCode);
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            Assert.False(json.RootElement.TryGetProperty("isSuccess", out _));
            return json.RootElement.GetProperty("code").GetString()!;
        }
    }

    private static async Task<bool> HasProofAsync(
        HttpFixture host,
        string proof
    ) =>
        (
            await host.State.Base.Store.ReadAsync(
                host.State.Base.Subject,
                default
            )
        )!.Completions.Any(item =>
            item.TokenHash == AuthenticationRules.Hash(proof)
        );

    [GeneratedRegex("\"traceId\":\"[^\"]*\"")]
    private static partial Regex TraceIdPattern();

    public sealed record McpProbe(string Name);

    private sealed class McpFixture : IMcpCallerBinder, IMcpToolAuthorization
    {
        public Task<McpCaller> BindAsync(
            ClaimsPrincipal principal,
            CancellationToken cancellationToken
        ) => Task.FromResult(new McpCaller(principal, "tenant/denials"));

        public Task<bool> AllowsAsync(
            McpCaller caller,
            ToolDescriptor tool,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);
    }

    private sealed class HostResultHandler
        : IAuthorizationMiddlewareResultHandler
    {
        public const string Header = "X-Host-Results";
        private readonly AuthorizationMiddlewareResultHandler _inner = new();

        public Task HandleAsync(
            RequestDelegate next,
            HttpContext context,
            AuthorizationPolicy policy,
            PolicyAuthorizationResult authorizeResult
        )
        {
            context.Response.Headers[Header] = "1";
            return _inner.HandleAsync(next, context, policy, authorizeResult);
        }
    }

    private sealed class DenyingAuthority(IStrongAuthenticationAuthority inner)
        : IStrongAuthenticationAuthority
    {
        public bool Deny { get; set; }

        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => inner.GetActorAsync(cancellationToken);

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) =>
            Deny
                ? throw new StrongAuthenticationException(
                    "Authentication.AccessDenied"
                )
                : inner.AuthorizeAsync(
                    actor,
                    subject,
                    operation,
                    cancellationToken
                );
    }

    private sealed class HostRetryException : Exception, IClientErrorException
    {
        public Error? ClientError { get; } =
            new RetryAfterError("Fixture.Limited", "Limited.", 30);
    }
}
