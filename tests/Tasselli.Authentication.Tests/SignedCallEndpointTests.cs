using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// What an endpoint of a receiver may be, and whom it admits.
public sealed class SignedCallEndpointTests : IAsyncLifetime, IAsyncDisposable
{
    private const string Browser = SignedCallBrowserHandler.Name;

    private readonly SignedCallReceiverFixture _host = new();

    public Task InitializeAsync() => Task.CompletedTask;

    Task IAsyncLifetime.DisposeAsync() => DisposeAsync().AsTask();

    public ValueTask DisposeAsync() => _host.DisposeAsync();

    [Fact]
    public async Task Only_a_named_caller_reaches_an_endpoint()
    {
        _host.Map = app =>
        {
            app.MapGet("/one", SignedCallReceiverFixture.Echo)
                .RequireSignedCall(_host.Edge);
            RouteGroupBuilder group = app.MapGroup("/both")
                .RequireSignedCall(_host.Edge, _host.Other);
            group.MapGet("/", SignedCallReceiverFixture.Echo);
        };
        await _host.StartAsync();

        SignedCallResponse refused = await CallAsync("/one", _host.Other);

        Assert.Equal(200, (await CallAsync("/one", _host.Edge)).Status);
        Assert.Equal((403, ""), (refused.Status, refused.Body));
        Assert.Equal("no-store", refused.Headers["Cache-Control"]);
        Assert.Equal(200, (await CallAsync("/both", _host.Edge)).Status);
        Assert.Equal(200, (await CallAsync("/both", _host.Other)).Status);
        // Behind the check a path that does not exist is an ordinary 404.
        Assert.Equal(404, (await CallAsync("/none", _host.Edge)).Status);
    }

    [Fact]
    public async Task Policies_without_a_scheme_are_checked_against_the_call()
    {
        _host.Map = app =>
        {
            app.MapGet("/default", SignedCallReceiverFixture.Echo)
                .RequireAuthorization()
                .RequireSignedCall(_host.Edge);
            app.MapGet("/role", SignedCallReceiverFixture.Echo)
                .RequireAuthorization(policy => policy.RequireRole("admin"))
                .RequireSignedCall(_host.Edge);
        };
        _host.After = AddBrowser;
        await _host.StartAsync();

        Assert.Equal(200, (await CallAsync("/default", _host.Edge)).Status);
        // The cookie of an admin next to the signature gives no role.
        Assert.Equal(
            403,
            (
                await _host.SendAsync(
                    "/role",
                    [.. _host.Sign("/role"), new("Cookie", "session=admin")]
                )
            ).Status
        );
    }

    [Theory]
    [InlineData("none", "needs RequireSignedCall")]
    [InlineData("parameter", "needs RequireSignedCall")]
    [InlineData("part", "needs RequireSignedCall")]
    [InlineData("unknown", "names the caller 'nobody'")]
    [InlineData("case", "names the caller")]
    [InlineData("null", "names the caller ''")]
    [InlineData("twice", "has RequireSignedCall twice")]
    [InlineData("host", "has RequireHost")]
    [InlineData("anonymous", "has AllowAnonymous")]
    [InlineData("anonymous group", "has AllowAnonymous")]
    [InlineData("policy", "scheme Browser")]
    [InlineData("named policy", "scheme Browser")]
    [InlineData("attribute", "scheme Browser")]
    [InlineData("group policy", "scheme Browser")]
    public async Task An_endpoint_that_opens_a_way_around_stops_the_start(
        string kind,
        string expected
    )
    {
        _host.After = services =>
        {
            AddBrowser(services);
            services
                .AddAuthorizationBuilder()
                .AddPolicy("session", SessionPolicy());
        };
        _host.Map = app =>
        {
            // A good one, so that the message names the other.
            app.MapGet("/good", SignedCallReceiverFixture.Echo)
                .RequireSignedCall(_host.Edge);
            Map(app, kind);
        };

        string message = await _host.RefusedStartAsync();

        Assert.Contains(expected, message, StringComparison.Ordinal);
        Assert.DoesNotContain("/good", message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_default_policy_with_a_scheme_stops_the_start(
        bool provider
    )
    {
        _host.After = services =>
        {
            AddBrowser(services);
            if (provider)
            {
                services.AddSingleton<
                    IAuthorizationPolicyProvider,
                    HostPolicies
                >();
            }
            else
            {
                services
                    .AddAuthorizationBuilder()
                    .SetDefaultPolicy(SessionPolicy());
            }
        };

        Assert.Contains(
            "scheme Browser",
            await _host.RefusedStartAsync(),
            StringComparison.Ordinal
        );
    }

    // ASP.NET Core leaves the default policy out next to the one of
    // RequireSignedCall, so it would be dropped without a word.
    [Fact]
    public async Task A_default_policy_that_asks_for_more_stops_the_start()
    {
        _host.After = services =>
            services
                .AddAuthorizationBuilder()
                .SetDefaultPolicy(
                    new AuthorizationPolicyBuilder()
                        .RequireRole("admin")
                        .Build()
                );
        _host.Map = app =>
            app.MapGet("/orders", SignedCallReceiverFixture.Echo)
                .RequireAuthorization()
                .RequireSignedCall(_host.Edge);

        Assert.Contains(
            "default policy",
            await _host.RefusedStartAsync(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task An_open_path_may_be_anonymous_and_bound_to_a_host()
    {
        _host.Map = app =>
        {
            app.MapGet("health/live/", () => "live")
                .RequireHost("localhost")
                .AllowAnonymous();
            app.MapGet("/", () => "root");
        };
        _host.Options = options => options.OpenPaths.Add("/");
        await _host.StartAsync();

        Assert.Equal(200, (await _host.SendAsync("/health/live")).Status);
        Assert.Equal(200, (await _host.SendAsync("/")).Status);
    }

    [Fact]
    public void RequireSignedCall_without_a_name_throws()
    {
        WebApplication app = WebApplication.CreateBuilder().Build();

        Assert.Throws<ArgumentException>(() =>
            app.MapGet("/orders", () => "").RequireSignedCall()
        );
    }

    [Fact]
    public void RequireSignedCall_needs_a_receiver()
    {
        WebApplication app = WebApplication.CreateBuilder().Build();
        app.MapGet("/orders", () => "").RequireSignedCall("edge");

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                ((IEndpointRouteBuilder)app)
                    .DataSources.SelectMany(source => source.Endpoints)
                    .ToArray()
            );

        Assert.Contains(
            "AddTasselliSignedCallReceiver",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void A_request_without_a_call_has_none()
    {
        var http = new DefaultHttpContext();

        Assert.Throws<InvalidOperationException>(() => http.GetSignedCall());
        Assert.Throws<InvalidOperationException>(() =>
            http.GetSignedCallContext<CallContext>()
        );
    }

    [Theory]
    [InlineData("Name has")]
    [InlineData("The name of a caller")]
    [InlineData("needs PublicKeysFile")]
    [InlineData("needs Authority")]
    [InlineData("Callers has 16")]
    [InlineData("OpenPaths has 8")]
    [InlineData("An entry of OpenPaths", "health")]
    [InlineData("An entry of OpenPaths", "/health/../orders")]
    [InlineData("An entry of OpenPaths", "/health/%6Cive")]
    [InlineData("An entry of OpenPaths", "/health//live")]
    [InlineData("An entry of OpenPaths", "/health/live/")]
    [InlineData("An entry of OpenPaths", "/health?")]
    [InlineData("An entry of OpenPaths", "/orders?probe=1")]
    [InlineData("MaximumAge", "9")]
    [InlineData("MaximumAge", "301")]
    [InlineData("ClockLead", "-1")]
    [InlineData("ClockLead", "61")]
    public async Task An_option_outside_its_range_stops_the_start(
        string expected,
        string value = ""
    )
    {
        _host.Options = options =>
        {
            TimeSpan seconds = double.TryParse(value, out double number)
                ? TimeSpan.FromSeconds(number)
                : default;
            switch (expected)
            {
                case "Name has":
                    options.Name = "orders eu";
                    break;
                case "The name of a caller":
                    options.Callers["edge/1"] = new();
                    break;
                case "needs PublicKeysFile":
                    options.Callers[_host.Edge].PublicKeysFile = " ";
                    break;
                case "needs Authority":
                    options.Callers[_host.Edge].Authority = "";
                    break;
                case "Callers has 16":
                    for (int index = 0; index < 15; index++)
                    {
                        options.Callers["caller-" + index] = options.Callers[
                            _host.Edge
                        ];
                    }
                    break;
                case "OpenPaths has 8":
                    for (int index = 0; index < 8; index++)
                    {
                        options.OpenPaths.Add("/health/" + index);
                    }
                    break;
                case "An entry of OpenPaths":
                    options.OpenPaths.Add(value);
                    break;
                case "MaximumAge":
                    options.MaximumAge = seconds;
                    break;
                default:
                    options.ClockLead = seconds;
                    break;
            }
        };

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(
                _host.StartAsync
            );

        Assert.Contains(expected, error.Message, StringComparison.Ordinal);
    }

    private void Map(WebApplication app, string kind)
    {
        Delegate echo = SignedCallReceiverFixture.Echo;
        switch (kind)
        {
            case "none":
                app.MapGet("/orders", echo);
                break;
            case "parameter":
                app.MapGet("/health/{kind}", echo);
                break;
            case "part":
                app.MapGet("/health/live{more}", echo);
                break;
            case "unknown":
                app.MapGet("/orders", echo)
                    .RequireSignedCall(_host.Edge, "nobody");
                break;
            case "case":
                app.MapGet("/orders", echo)
                    .RequireSignedCall(_host.Edge.ToUpperInvariant());
                break;
            case "null":
                app.MapGet("/orders", echo).RequireSignedCall([null!]);
                break;
            case "twice":
                app.MapGroup("/a")
                    .RequireSignedCall(_host.Other)
                    .MapGet("/orders", echo)
                    .RequireSignedCall(_host.Edge);
                break;
            case "host":
                app.MapGet("/orders", echo)
                    .RequireSignedCall(_host.Edge)
                    .RequireHost("orders.example.internal");
                break;
            case "anonymous":
                app.MapGet("/orders", echo)
                    .RequireSignedCall(_host.Edge)
                    .AllowAnonymous();
                break;
            case "anonymous group":
                app.MapGroup("/a")
                    .AllowAnonymous()
                    .MapGet("/orders", echo)
                    .RequireSignedCall(_host.Edge);
                break;
            case "policy":
                app.MapGet("/orders", echo)
                    .RequireSignedCall(_host.Edge)
                    .RequireAuthorization(SessionPolicy());
                break;
            case "named policy":
                app.MapGet("/orders", echo)
                    .RequireSignedCall(_host.Edge)
                    .RequireAuthorization("session");
                break;
            case "attribute":
                app.MapGet(
                        "/orders",
                        [Authorize(AuthenticationSchemes = Browser)]
                        () => ""
                    )
                    .RequireSignedCall(_host.Edge);
                break;
            default:
                app.MapGroup("/a")
                    .RequireAuthorization(SessionPolicy())
                    .MapGet("/orders", echo)
                    .RequireSignedCall(_host.Edge);
                break;
        }
    }

    private Task<SignedCallResponse> CallAsync(string target, string caller) =>
        _host.SendAsync(target, _host.Sign(target, caller: caller));

    private static AuthorizationPolicy SessionPolicy() =>
        new AuthorizationPolicyBuilder(Browser)
            .RequireAuthenticatedUser()
            .Build();

    private static void AddBrowser(IServiceCollection services) =>
        services
            .AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, SignedCallBrowserHandler>(
                Browser,
                null
            );

    private sealed class HostPolicies : IAuthorizationPolicyProvider
    {
        public Task<AuthorizationPolicy> GetDefaultPolicyAsync() =>
            Task.FromResult(SessionPolicy());

        public Task<AuthorizationPolicy?> GetFallbackPolicyAsync() =>
            Task.FromResult<AuthorizationPolicy?>(null);

        public Task<AuthorizationPolicy?> GetPolicyAsync(string policyName) =>
            Task.FromResult<AuthorizationPolicy?>(null);
    }
}
