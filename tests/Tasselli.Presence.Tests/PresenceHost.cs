using System.Globalization;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Presence;
using Tasselli.Infrastructure.Presence;
using Tasselli.Integrations.Tests;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Presence.AspNetCore;
using static Tasselli.Presence.Tests.PresenceHarness;

namespace Tasselli.Presence.Tests;

// A web host with presence routes and the presence hub over the memory store.
// X-Caller "user:session" (":imp" for an impersonation) signs in a Tasselli
// session; X-ApiKey signs in an API key principal; X-Scope "none" makes the
// scope source answer null and "fail" makes it throw.
internal sealed class PresenceHost : IAsyncDisposable
{
    public const string Prefix = "/presence";
    public const string HubRoute = "/hubs/presence";

    public WebApplication App { get; }

    public ManualClock Clock => App.Services.GetRequiredService<ManualClock>();

    public ScriptedAuthorizer Authorizer =>
        App.Services.GetRequiredService<ScriptedAuthorizer>();

    public LogSink Logs => App.Services.GetRequiredService<LogSink>();

    private PresenceHost(WebApplication app) => App = app;

    public static async Task<PresenceHost> StartAsync(
        Action<IServiceCollection>? services = null,
        bool hubFirst = false
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Host.UseDefaultServiceProvider(options =>
        {
            options.ValidateScopes = true;
            options.ValidateOnBuild = true;
        });
        builder.Services.AddSingleton<LogSink>();
        builder.Services.AddSingleton<ILoggerProvider>(provider =>
            provider.GetRequiredService<LogSink>()
        );
        ManualClock clock = new();
        builder.Services.AddSingleton(clock);
        builder.Services.AddSingleton<TimeProvider>(clock);
        ScriptedAuthorizer authorizer = new();
        builder.Services.AddSingleton(authorizer);
        builder.Services.AddSingleton<IPresenceAuthorizer>(authorizer);
        builder.Services.AddSingleton<IPresenceScopeSource, HeaderScope>();
        if (hubFirst)
        {
            builder.Services.AddTasselliPresenceHub();
        }
        builder.Services.AddTasselliPresence();
        builder.Services.AddTasselliPresenceMemoryStore();
        if (!hubFirst)
        {
            builder.Services.AddTasselliPresenceHub();
        }
        services?.Invoke(builder.Services);
        builder
            .Services.AddAuthentication(CallerAuthentication.SchemeName)
            .AddScheme<AuthenticationSchemeOptions, CallerAuthentication>(
                CallerAuthentication.SchemeName,
                null
            );
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("app-user", policy => policy.RequireAuthenticatedUser());
        builder.Services.AddRateLimiter(options =>
            options.AddPolicy("presence", _ =>
                RateLimitPartition.GetNoLimiter("presence")
            )
        );
        WebApplication app = builder.Build();
        app.UseTasselliExceptionHandler();
        app.UseWebSockets();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapTasselliPresence(Prefix, "app-user", "presence");
        app.MapTasselliPresenceHub(HubRoute, "app-user");
        app.MapGet("/throws", () =>
        {
            throw new PresenceException(PresenceErrors.Unavailable);
        });
        await app.StartAsync();
        return new PresenceHost(app);
    }

    public static string Caller(
        int user,
        int session = 1,
        bool impersonated = false
    ) =>
        user.ToString(CultureInfo.InvariantCulture)
        + ":"
        + session.ToString(CultureInfo.InvariantCulture)
        + (impersonated ? ":imp" : "");

    public HttpClient Client(string? caller = null, string? scope = null)
    {
        HttpClient client = App.GetTestClient();
        if (caller is not null)
        {
            client.DefaultRequestHeaders.Add("X-Caller", caller);
        }
        if (scope is not null)
        {
            client.DefaultRequestHeaders.Add("X-Scope", scope);
        }
        return client;
    }

    public HubConnection Connect(string caller, string? scope = null) =>
        new HubConnectionBuilder()
            .WithUrl("http://localhost" + HubRoute, options =>
            {
                options.HttpMessageHandlerFactory = _ =>
                    App.GetTestServer().CreateHandler();
                options.Transports = HttpTransportType.LongPolling;
                options.Headers["X-Caller"] = caller;
                if (scope is not null)
                {
                    options.Headers["X-Scope"] = scope;
                }
            })
            .Build();

    public async ValueTask DisposeAsync()
    {
        await App.StopAsync();
        await App.DisposeAsync();
    }

    internal sealed class HeaderScope : IPresenceScopeSource
    {
        public int Calls { get; private set; }

        public ValueTask<PresenceScope?> ResolveAsync(
            ClaimsPrincipal user,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            return user.FindFirst("scope")?.Value switch
            {
                "none" => ValueTask.FromResult<PresenceScope?>(null),
                "fail" => throw new InvalidOperationException("t-42"),
                { } tenant => ValueTask.FromResult<PresenceScope?>(
                    new(tenant, "c-7", "crm")
                ),
                _ => ValueTask.FromResult<PresenceScope?>(
                    new("t-42", "c-7", "crm")
                ),
            };
        }
    }

    // Writes the claims InteractiveSessionHandler writes, from X-Caller.
    internal sealed class CallerAuthentication(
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
        public const string SchemeName = "caller";

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            List<Claim> claims = [];
            if (Request.Headers.TryGetValue("X-Scope", out StringValues scope))
            {
                claims.Add(new Claim("scope", scope.ToString()));
            }
            if (Request.Headers.ContainsKey("X-ApiKey"))
            {
                claims.Add(
                    new Claim("tasselli:credential_authority", Authority)
                );
                claims.Add(new Claim("tasselli:user_id", Id(1).ToString("D")));
                return Success(new ClaimsIdentity(claims, "TasselliApiKey"));
            }
            if (
                !Request.Headers.TryGetValue(
                    "X-Caller",
                    out StringValues caller
                )
            )
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }
            string[] parts = caller.ToString().Split(':');
            int user = int.Parse(parts[0], CultureInfo.InvariantCulture);
            int session = int.Parse(parts[1], CultureInfo.InvariantCulture);
            PresenceCaller presence = PresenceHarness.Caller(user, session);
            claims.Add(
                new Claim(ClaimTypes.NameIdentifier, "subject-key-hash")
            );
            claims.Add(
                new Claim("tasselli:authority", presence.Subject.Authority)
            );
            claims.Add(
                new Claim(
                    "tasselli:user_id",
                    presence.Subject.UserId.ToString("D")
                )
            );
            claims.Add(
                new Claim(
                    "tasselli:session_id",
                    presence.SessionId.ToString("N")
                )
            );
            if (parts.Length > 2)
            {
                claims.Add(new Claim("tasselli:actor_key", "staff-key-hash"));
            }
            return Success(new ClaimsIdentity(claims, "TasselliSession"));
        }

        private Task<AuthenticateResult> Success(ClaimsIdentity identity) =>
            Task.FromResult(
                AuthenticateResult.Success(
                    new AuthenticationTicket(
                        new ClaimsPrincipal(identity),
                        SchemeName
                    )
                )
            );
    }
}
