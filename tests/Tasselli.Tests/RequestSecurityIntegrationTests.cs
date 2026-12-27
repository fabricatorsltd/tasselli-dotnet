using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.AspNetCore;
using Xunit;

namespace Tasselli.Tests;

public sealed class RequestSecurityIntegrationTests
{
    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    public async Task Json_writes_reject_missing_and_invalid_tokens_before_side_effects(
        string method
    )
    {
        await using SecurityHost host = await SecurityHost.StartAsync();
        using HttpResponseMessage missing = await host.SendAsync(
            "/write",
            method,
            user: "alice"
        );
        using HttpResponseMessage invalid = await host.SendAsync(
            "/write",
            method,
            "alice",
            "bogus",
            "bogus"
        );

        Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Contains(
            "Antiforgery.Invalid",
            await missing.Content.ReadAsStringAsync()
        );
        Assert.Equal("no-store", missing.Headers.CacheControl?.ToString());
        Assert.Equal(0, host.Writes);
    }

    [Fact]
    public async Task Real_token_pair_allows_a_json_write_but_each_half_alone_is_rejected()
    {
        await using SecurityHost host = await SecurityHost.StartAsync();
        (string token, string cookie) = await host.MintAsync("alice");
        using HttpResponseMessage noCookie = await host.SendAsync(
            "/write",
            "POST",
            "alice",
            token
        );
        using HttpResponseMessage noToken = await host.SendAsync(
            "/write",
            "POST",
            "alice",
            cookie: cookie
        );
        using HttpResponseMessage valid = await host.SendAsync(
            "/write",
            "POST",
            "alice",
            token,
            cookie
        );

        Assert.Equal(HttpStatusCode.BadRequest, noCookie.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, noToken.StatusCode);
        Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
        Assert.Equal(1, host.Writes);
    }

    [Fact]
    public async Task Authentication_failure_precedes_antiforgery_failure()
    {
        await using SecurityHost host = await SecurityHost.StartAsync();
        using HttpResponseMessage response = await host.SendAsync(
            "/write",
            "POST"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(0, host.Writes);
    }

    [Fact]
    public async Task Identity_changes_require_a_new_request_token_including_login_and_logout()
    {
        await using SecurityHost host = await SecurityHost.StartAsync();
        (string anonymousToken, string cookie) = await host.MintAsync();
        using HttpResponseMessage staleAnonymous = await host.SendAsync(
            "/write",
            "POST",
            "alice",
            anonymousToken,
            cookie
        );
        (string aliceToken, _) = await host.MintAsync("alice", cookie);
        using HttpResponseMessage signedIn = await host.SendAsync(
            "/write",
            "POST",
            "alice",
            aliceToken,
            cookie
        );
        using HttpResponseMessage changedUser = await host.SendAsync(
            "/write",
            "POST",
            "bob",
            aliceToken,
            cookie
        );
        using HttpResponseMessage signedOut = await host.SendAsync(
            "/anonymous-write",
            "POST",
            token: aliceToken,
            cookie: cookie
        );
        (string newAnonymousToken, _) = await host.MintAsync(cookie: cookie);
        using HttpResponseMessage newAnonymous = await host.SendAsync(
            "/anonymous-write",
            "POST",
            token: newAnonymousToken,
            cookie: cookie
        );

        Assert.Equal(HttpStatusCode.BadRequest, staleAnonymous.StatusCode);
        Assert.Equal(HttpStatusCode.OK, signedIn.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, changedUser.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, signedOut.StatusCode);
        Assert.Equal(HttpStatusCode.OK, newAnonymous.StatusCode);
        Assert.Equal(2, host.Writes);
    }

    [Fact]
    public async Task Anonymous_opt_in_and_last_explicit_metadata_are_enforced()
    {
        await using SecurityHost host = await SecurityHost.StartAsync();
        using HttpResponseMessage optedIn = await host.SendAsync(
            "/anonymous-write",
            "POST"
        );
        using HttpResponseMessage lastRequires = await host.SendAsync(
            "/require-last",
            "POST"
        );
        using HttpResponseMessage optedOut = await host.SendAsync(
            "/disable-last",
            "POST",
            "alice"
        );
        using HttpResponseMessage machine = await host.SendAsync(
            "/machine",
            "POST",
            "alice"
        );
        using HttpResponseMessage anonymous = await host.SendAsync(
            "/unprotected",
            "POST"
        );

        Assert.Equal(HttpStatusCode.BadRequest, optedIn.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, lastRequires.StatusCode);
        Assert.Equal(HttpStatusCode.OK, optedOut.StatusCode);
        Assert.Equal(HttpStatusCode.OK, machine.StatusCode);
        Assert.Equal(HttpStatusCode.OK, anonymous.StatusCode);
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("HEAD")]
    [InlineData("OPTIONS")]
    [InlineData("TRACE")]
    public async Task Safe_methods_do_not_require_a_token(string method)
    {
        await using SecurityHost host = await SecurityHost.StartAsync();
        using HttpResponseMessage response = await host.SendAsync(
            "/write",
            method,
            "alice"
        );
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Fallback_and_inline_authorization_policies_cannot_bypass_the_gate()
    {
        await using SecurityHost host = await SecurityHost.StartAsync(
            fallback: true
        );
        using HttpResponseMessage fallback = await host.SendAsync(
            "/fallback",
            "POST",
            "alice"
        );
        using HttpResponseMessage inline = await host.SendAsync(
            "/inline-policy",
            "POST",
            "alice"
        );
        Assert.Equal(HttpStatusCode.BadRequest, fallback.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, inline.StatusCode);
    }

    [Fact]
    public async Task An_authorization_requirement_alone_needs_a_token_too()
    {
        await using SecurityHost host = await SecurityHost.StartAsync();
        using HttpResponseMessage refused = await host.SendAsync(
            "/requirement",
            "POST",
            "alice"
        );
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(0, host.Writes);
        (string token, string cookie) = await host.MintAsync("alice");
        using HttpResponseMessage accepted = await host.SendAsync(
            "/requirement",
            "POST",
            "alice",
            token,
            cookie
        );
        Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
    }

    [Fact]
    public async Task A_positive_validation_feature_is_not_a_substitute_for_token_validation()
    {
        await using SecurityHost host = await SecurityHost.StartAsync();
        using HttpResponseMessage response = await host.SendAsync(
            "/positive-feature",
            "POST",
            "alice"
        );
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(0, host.Writes);
    }

    [Fact]
    public async Task Forwarded_proto_allows_secure_token_cookies_without_trusting_forwarded_for()
    {
        await using SecurityHost host = await SecurityHost.StartAsync();
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "http://localhost/token"
        );
        request.Headers.Add("X-Forwarded-Proto", "https");
        request.Headers.Add("X-Forwarded-For", "203.0.113.66");
        using HttpResponseMessage response = await host.Client.SendAsync(
            request
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        string cookie = Assert.Single(response.Headers.GetValues("Set-Cookie"));
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
    }

    internal sealed class SecurityHost(
        WebApplication app,
        HttpClient client,
        Counter counter
    ) : IAsyncDisposable
    {
        public HttpClient Client { get; } = client;
        public int Writes => counter.Value;

        public static async Task<SecurityHost> StartAsync(bool fallback = false)
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            builder.Logging.ClearProviders();
            builder
                .Services.AddAuthentication("test")
                .AddScheme<
                    AuthenticationSchemeOptions,
                    TestAuthenticationHandler
                >("test", _ => { });
            builder.Services.AddAuthorization(options =>
            {
                if (fallback)
                {
                    options.FallbackPolicy = new AuthorizationPolicyBuilder()
                        .RequireAuthenticatedUser()
                        .Build();
                }
            });
            builder.Services.AddAntiforgeryEnforcement(options =>
                options.Cookie.Name = "Test-XSRF"
            );
            WebApplication app = builder.Build();
            var counter = new Counter();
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
            app.UseRouting();
            app.UseAuthentication();
            app.UseAuthorization();
            app.UseAntiforgery();
            app.Use(
                (context, next) =>
                {
                    if (context.Request.Path == "/positive-feature")
                    {
                        context.Features.Set<IAntiforgeryValidationFeature>(
                            new PositiveFeature()
                        );
                    }
                    return next(context);
                }
            );
            app.UseAntiforgeryEnforcement();
            IResult Write()
            {
                Interlocked.Increment(ref counter.Value);
                return Results.Ok();
            }
            app.MapGet(
                    "/token",
                    (HttpContext context, IAntiforgery antiforgery) =>
                        Results.Json(
                            antiforgery.GetAndStoreTokens(context).RequestToken
                        )
                )
                .AllowAnonymous();
            app.MapMethods(
                    "/write",
                    [
                        "GET",
                        "HEAD",
                        "OPTIONS",
                        "TRACE",
                        "POST",
                        "PUT",
                        "PATCH",
                        "DELETE",
                    ],
                    Write
                )
                .RequireAuthorization();
            app.MapPost("/anonymous-write", Write)
                .AllowAnonymous()
                .RequireAntiforgery();
            app.MapPost("/require-last", Write)
                .AllowAnonymous()
                .DisableAntiforgery()
                .RequireAntiforgery();
            app.MapPost("/disable-last", Write)
                .RequireAuthorization()
                .RequireAntiforgery()
                .DisableAntiforgery();
            app.MapPost("/machine", Write)
                .RequireAuthorization()
                .DisableAntiforgery();
            app.MapPost("/unprotected", Write).AllowAnonymous();
            app.MapPost("/fallback", Write);
            app.MapPost("/inline-policy", Write)
                .RequireAuthorization(
                    new AuthorizationPolicyBuilder()
                        .RequireAuthenticatedUser()
                        .Build()
                );
            app.MapPost("/positive-feature", Write).RequireAuthorization();
            app.MapPost("/requirement", Write)
                .WithMetadata(new SignedInAttribute());
            await app.StartAsync();
            HttpClient client = app.GetTestClient();
            client.BaseAddress = new Uri("https://localhost");
            return new SecurityHost(app, client, counter);
        }

        public async Task<(string Token, string Cookie)> MintAsync(
            string? user = null,
            string? cookie = null
        )
        {
            using HttpResponseMessage response = await SendAsync(
                "/token",
                "GET",
                user,
                cookie: cookie
            );
            response.EnsureSuccessStatusCode();
            string token = (
                await response.Content.ReadFromJsonAsync<string>()
            )!;
            string actualCookie = response.Headers.TryGetValues(
                "Set-Cookie",
                out IEnumerable<string>? values
            )
                ? values.Single().Split(';')[0]
                : cookie!;
            return (token, actualCookie);
        }

        public async Task<HttpResponseMessage> SendAsync(
            string path,
            string method,
            string? user = null,
            string? token = null,
            string? cookie = null
        )
        {
            using var request = new HttpRequestMessage(
                new HttpMethod(method),
                path
            );
            if (user is not null)
                request.Headers.Add("X-Test-User", user);
            if (token is not null)
                request.Headers.Add("X-XSRF-TOKEN", token);
            if (cookie is not null)
                request.Headers.Add("Cookie", cookie);
            if (method is "POST" or "PUT" or "PATCH")
                request.Content = JsonContent.Create(new { value = "write" });
            return await Client.SendAsync(request);
        }

        public async ValueTask DisposeAsync()
        {
            Client.Dispose();
            await app.DisposeAsync();
        }
    }

    // Authorizes by a requirement alone, without an IAuthorizeData.
    [AttributeUsage(AttributeTargets.Method)]
    private sealed class SignedInAttribute
        : Attribute,
            IAuthorizationRequirementData
    {
        public IEnumerable<IAuthorizationRequirement> GetRequirements() =>
            [new DenyAnonymousAuthorizationRequirement()];
    }

    internal sealed class Counter
    {
        public int Value;
    }

    private sealed class PositiveFeature : IAntiforgeryValidationFeature
    {
        public bool IsValid => true;
        public Exception? Error => null;
    }

    private sealed class TestAuthenticationHandler(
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
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            string? user = Request.Headers["X-Test-User"].SingleOrDefault();
            if (user is null)
                return Task.FromResult(AuthenticateResult.NoResult());
            var principal = new ClaimsPrincipal(
                new ClaimsIdentity(
                    [new Claim(ClaimTypes.NameIdentifier, user)],
                    Scheme.Name
                )
            );
            return Task.FromResult(
                AuthenticateResult.Success(
                    new AuthenticationTicket(principal, Scheme.Name)
                )
            );
        }
    }
}
