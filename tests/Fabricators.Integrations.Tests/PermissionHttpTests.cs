using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Security.Authorization;
using Fabricators.Observability;
using Fabricators.Observability.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Serilog.Core;
using Serilog.Events;

namespace Fabricators.Integrations.Tests;

[Collection("Process-wide Serilog")]
public sealed class PermissionHttpTests
{
    [Fact]
    public async Task QuietDisclosureRetainsAdditionalNamedPolicyRequirements()
    {
        var authority = new Authority();
        WebApplicationBuilder builder = Builder(
            Environments.Development,
            authority
        );
        builder.Services.AddFoundationDiagnosticDisclosure(options =>
        {
            options.Enabled = true;
            options.AllowedEnvironments = [Environments.Development];
        });
        builder.Services.AddAuthorization(options =>
        {
            AuthorizationPolicy policy = options.GetPolicy(
                FoundationDiagnosticDisclosure.Policy
            )!;
            options.AddPolicy(
                FoundationDiagnosticDisclosure.Policy,
                new AuthorizationPolicyBuilder(policy)
                    .RequireClaim("recent-step-up", "true")
                    .Build()
            );
        });
        await using WebApplication app = App(builder, authority);
        await app.StartAsync();
        using HttpClient client = Client(app);
        using HttpResponseMessage response = await client.GetAsync("/probe");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        AssertDisclosure(response, false);
        Assert.NotNull(authority.Last);
    }

    [Fact]
    public async Task OptionalDisclosureDenialIsQuietButEndpointDenialIsLogged()
    {
        var authority = new Authority { Allowed = false };
        var sink = new CaptureSink();
        WebApplicationBuilder builder = Builder(
            Environments.Production,
            authority
        );
        builder.AddFoundationObservability(
            options =>
            {
                options.ServiceName = "disclosure-fixture";
                options.EnableConsoleSink = false;
            },
            logger => logger.WriteTo.Sink(sink)
        );
        builder.Services.AddFoundationDiagnosticDisclosure(options =>
        {
            options.Enabled = true;
            options.AllowedEnvironments = [Environments.Production];
        });
        await using WebApplication app = App(builder, authority);
        await app.StartAsync();
        using HttpClient client = Client(app);
        using HttpResponseMessage ordinary = await client.GetAsync("/probe");
        Assert.Equal(HttpStatusCode.OK, ordinary.StatusCode);
        AssertDisclosure(ordinary, false);
        Assert.DoesNotContain(sink.Events, AuthorizationFailed);
        using HttpResponseMessage denied = await client.GetAsync("/protected");
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        Assert.Single(sink.Events, AuthorizationFailed);
    }

    [Theory]
    [InlineData(false, "Development", true, true, 2, false)]
    [InlineData(true, "Development", false, true, 2, false)]
    [InlineData(true, "Production", true, true, 2, false)]
    [InlineData(true, "development", true, true, 2, false)]
    [InlineData(true, "Development", true, false, 2, false)]
    [InlineData(true, "Development", true, true, 0, false)]
    [InlineData(true, "Development", true, true, 1, false)]
    [InlineData(true, "Development", true, true, 3, false)]
    [InlineData(true, "Development", true, true, 2, true)]
    public async Task TimingRequiresEnablementExactEnvironmentAuthenticationBindingAndCurrentPermission(
        bool enabled,
        string environment,
        bool authenticated,
        bool granted,
        int adapters,
        bool expected
    )
    {
        var authority = new Authority { Allowed = granted };
        WebApplicationBuilder builder = Builder(
            environment,
            authority,
            adapters
        );
        builder.Services.AddFoundationDiagnosticDisclosure(options =>
        {
            options.Enabled = enabled;
            options.AllowedEnvironments = ["Development"];
        });
        await using WebApplication app = App(builder, authority);
        await app.StartAsync();
        using HttpClient client = Client(app, authenticated);
        using HttpResponseMessage response = await client.GetAsync("/probe");
        response.EnsureSuccessStatusCode();
        AssertDisclosure(response, expected);
        Assert.Equal(expected ? 1 : 0, authority.Payloads);
    }

    [Fact]
    public async Task DefaultsDenyEvenDevelopmentWithAuthenticatedGrantedUser()
    {
        var authority = new Authority();
        WebApplicationBuilder builder = Builder(
            Environments.Development,
            authority
        );
        builder.Services.AddFoundationDiagnosticDisclosure();
        await using WebApplication app = App(builder, authority);
        await app.StartAsync();
        using HttpClient client = Client(app);
        using HttpResponseMessage response = await client.GetAsync("/probe");
        AssertDisclosure(response, false);
    }

    [Fact]
    public async Task RevocationAndReadmissionAffectTheSameSessionWithoutTokenRefresh()
    {
        var authority = new Authority();
        WebApplicationBuilder builder = Builder(
            Environments.Production,
            authority
        );
        builder.Services.AddFoundationDiagnosticDisclosure(options =>
        {
            options.Enabled = true;
            options.AllowedEnvironments = [Environments.Production];
        });
        await using WebApplication app = App(builder, authority);
        await app.StartAsync();
        using HttpClient client = Client(app);
        using HttpResponseMessage initial = await client.GetAsync("/probe");
        AssertDisclosure(initial, true);
        authority.Allowed = false;
        using HttpResponseMessage revoked = await client.GetAsync("/probe");
        AssertDisclosure(revoked, false);
        authority.Allowed = true;
        authority.BindingValid = false;
        using HttpResponseMessage disabled = await client.GetAsync("/probe");
        AssertDisclosure(disabled, false);
        Assert.Equal(1, authority.Payloads);
    }

    [Fact]
    public async Task EndpointPermissionsSupportThirdPartyDefinitionsButNeverImplicitRolesScopesOrUnknownIds()
    {
        var authority = new Authority();
        WebApplicationBuilder builder = Builder(
            Environments.Production,
            authority
        );
        builder.Services.AddFoundationDiagnosticDisclosure();
        await using WebApplication app = App(builder, authority);
        await app.StartAsync();
        using HttpClient anonymous = Client(app, false);
        using HttpResponseMessage unsigned = await anonymous.GetAsync(
            "/protected"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, unsigned.StatusCode);
        using HttpClient client = Client(app);
        using HttpResponseMessage allowed = await client.GetAsync("/protected");
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        Assert.Equal("cloud", authority.Last!.Actor.Authority);
        Assert.Equal("subject-1", authority.Last.Actor.Subject);
        Assert.Equal("tenant-a", authority.Last.Resource!.Scope);
        using HttpResponseMessage unknown = await client.GetAsync("/unknown");
        Assert.Equal(HttpStatusCode.Forbidden, unknown.StatusCode);
        authority.Allowed = false;
        using HttpResponseMessage denied = await client.GetAsync("/protected");
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
    }

    [Fact]
    public async Task EnvironmentConfigurationIsSnapshottedAndAnEmptyAllowlistDenies()
    {
        var authority = new Authority();
        WebApplicationBuilder builder = Builder(
            Environments.Development,
            authority
        );
        DiagnosticDisclosureOptions? captured = null;
        builder.Services.AddFoundationDiagnosticDisclosure(options =>
        {
            captured = options;
            options.Enabled = true;
        });
        captured!.AllowedEnvironments = [Environments.Development];
        await using WebApplication app = App(builder, authority);
        await app.StartAsync();
        using HttpClient client = Client(app);
        using HttpResponseMessage response = await client.GetAsync("/probe");
        AssertDisclosure(response, false);
    }

    [Fact]
    public async Task LowLevelDefaultDoesNotExposeAnonymousDevelopmentTiming()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions
            {
                EnvironmentName = Environments.Development,
            }
        );
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        app.UseFabricatorsRequestDiagnostics();
        app.MapGet("/", () => "ok");
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage response = await client.GetAsync("/");
        AssertDisclosure(response, false);
    }

    [Fact]
    public void DuplicateDefinitionsAndRepeatedCompositionAreRejected()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentException>(() =>
            services.AddFoundationAuthorization(
                new PermissionDefinition(
                    FoundationPermissions.DiagnosticsRead,
                    "other",
                    "Hijack operation"
                )
            )
        );
        services.AddFoundationAuthorization();
        Assert.Throws<InvalidOperationException>(() =>
            services.AddFoundationAuthorization()
        );
        Assert.Throws<ArgumentException>(() =>
            services.AddFoundationDiagnosticDisclosure(options =>
                options.AllowedEnvironments = ["\n"]
            )
        );
    }

    [Fact]
    public async Task PermissionPolicyKeepsAdditionalAssuranceRequirements()
    {
        var authority = new Authority();
        WebApplicationBuilder builder = Builder(
            Environments.Production,
            authority
        );
        builder.Services.AddFoundationDiagnosticDisclosure();
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("step-up", policy =>
                policy.RequireClaim("recent-step-up", "true")
            );
        await using WebApplication app = App(builder, authority);
        app.MapGet("/sensitive", () => "ok")
            .RequireFoundationPermission("acme.helpdesk.read")
            .RequireAuthorization("step-up");
        await app.StartAsync();
        using HttpClient client = Client(app);
        using HttpResponseMessage response = await client.GetAsync(
            "/sensitive"
        );
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    private static WebApplicationBuilder Builder(
        string environment,
        Authority authority,
        int adapters = 2
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions { EnvironmentName = environment }
        );
        builder.WebHost.UseTestServer();
        builder
            .Services.AddAuthentication("fixture")
            .AddScheme<AuthenticationSchemeOptions, Authentication>(
                "fixture",
                _ => { }
            );
        builder.Services.AddFoundationAuthorization(
            new PermissionDefinition(
                "acme.helpdesk.read",
                "acme.helpdesk",
                "Read an admitted ticket"
            )
        );
        if (adapters is 1 or 2)
        {
            builder.Services.AddScoped<IPermissionRequestBinder>(_ =>
                authority
            );
        }
        if (adapters is 2 or 3)
        {
            builder.Services.AddScoped<IPermissionAuthorizer>(_ => authority);
        }
        return builder;
    }

    private static WebApplication App(
        WebApplicationBuilder builder,
        Authority authority
    )
    {
        WebApplication app = builder.Build();
        app.UseRouting();
        app.UseFoundationRequestDiagnostics(options =>
        {
            // These low-level settings must not bypass the public policy.
            options.ExposeInDevelopment = true;
            options.DisclosurePolicy = "unregistered-bypass";
            options.DisclosurePredicate = (_, _) => Task.FromResult(true);
            options.JsonHeaderName = "X-Permission-Timing";
            options.JsonPayloadFactory = report =>
            {
                authority.Payloads++;
                return report;
            };
        });
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/probe", () => "ok");
        app.MapGet("/protected", () => "ok")
            .RequireFoundationPermission("acme.helpdesk.read");
        app.MapGet("/unknown", () => "ok")
            .RequireFoundationPermission("unknown.read");
        return app;
    }

    private static HttpClient Client(
        WebApplication app,
        bool authenticated = true
    )
    {
        HttpClient client = app.GetTestClient();
        if (authenticated)
        {
            client.DefaultRequestHeaders.Add("X-Fixture-User", "subject-1");
        }
        return client;
    }

    private static bool AuthorizationFailed(LogEvent value) =>
        value.MessageTemplate.Text.StartsWith(
            "Authorization failed",
            StringComparison.Ordinal
        );

    private static void AssertDisclosure(
        HttpResponseMessage response,
        bool expected
    )
    {
        Assert.Equal(expected, response.Headers.Contains("Server-Timing"));
        Assert.Equal(
            expected,
            response.Headers.Contains("X-Permission-Timing")
        );
        if (expected)
        {
            Assert.True(response.Headers.CacheControl!.NoStore);
        }
        if (!expected)
        {
            Assert.False(response.Headers.Contains("X-Fabricators-TraceId"));
        }
    }

    private sealed class CaptureSink : ILogEventSink
    {
        public ConcurrentQueue<LogEvent> Events { get; } = new();

        public void Emit(LogEvent logEvent) => Events.Enqueue(logEvent);
    }

    private sealed class Authority
        : IPermissionRequestBinder,
            IPermissionAuthorizer
    {
        public bool Allowed { get; set; } = true;
        public bool BindingValid { get; set; } = true;
        public int Payloads { get; set; }
        public PermissionRequest? Last { get; private set; }

        public Task<PermissionBinding?> BindAsync(
            ClaimsPrincipal principal,
            object? resource,
            CancellationToken cancellationToken = default
        ) =>
            Task.FromResult<PermissionBinding?>(
                BindingValid
                    ? new(
                        new(
                            "cloud",
                            principal.FindFirstValue(
                                ClaimTypes.NameIdentifier
                            )!,
                            PermissionActorKind.Human
                        ),
                        new("request", "fixture", "tenant-a")
                    )
                    : null
            );

        public Task<bool> IsGrantedAsync(
            PermissionRequest request,
            CancellationToken cancellationToken = default
        )
        {
            Last = request;
            return Task.FromResult(Allowed);
        }
    }

    private sealed class Authentication(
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
            string subject = Request.Headers["X-Fixture-User"].ToString();
            return Task.FromResult(
                string.IsNullOrEmpty(subject)
                    ? AuthenticateResult.NoResult()
                    : AuthenticateResult.Success(
                        new AuthenticationTicket(
                            new ClaimsPrincipal(
                                new ClaimsIdentity(
                                    [
                                        new Claim(
                                            ClaimTypes.NameIdentifier,
                                            subject
                                        ),
                                        new Claim(ClaimTypes.Role, "Owner"),
                                        new Claim(
                                            "scope",
                                            "foundation.diagnostics.read acme.helpdesk.read"
                                        ),
                                    ],
                                    "fixture"
                                )
                            ),
                            "fixture"
                        )
                    )
            );
        }
    }
}
