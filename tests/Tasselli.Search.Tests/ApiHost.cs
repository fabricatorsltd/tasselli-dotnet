using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Scoping;
using Tasselli.Application.Search;
using Tasselli.Application.Usage;
using Tasselli.Infrastructure.Search;
using Tasselli.Infrastructure.Usage;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Security.Authorization;
using Tasselli.Search.AspNetCore;

namespace Tasselli.Search.Tests;

// A web host with the search and usage routes over scripted providers and the
// memory usage store. X-Caller "user[:imp][:res]" signs in a Tasselli session,
// impersonated with imp and restricted with res, as a route that admits
// restricted sessions would;
// X-ApiKey signs in an API key principal; X-Scope "none" makes the scope
// source answer null and "fail" makes it throw; X-Bind "none" makes the binder
// answer null, "fail" makes it throw.
internal sealed class ApiHost : IAsyncDisposable
{
    public const string SearchPath = "/search";
    public const string UsagePath = "/usage";

    public WebApplication App { get; }

    public AnyClock Clock => App.Services.GetRequiredService<AnyClock>();

    public Scripts Scripts => App.Services.GetRequiredService<Scripts>();

    public ScriptedResolver Resolver =>
        App.Services.GetRequiredService<ScriptedResolver>();

    public ScriptedPermissions Permissions =>
        App.Services.GetRequiredService<ScriptedPermissions>();

    public LogSink Logs => App.Services.GetRequiredService<LogSink>();

    public Recorder Seen => App.Services.GetRequiredService<Recorder>();

    private ApiHost(WebApplication app) => App = app;

    public static async Task<ApiHost> StartAsync(
        Action<SearchOptions>? search = null,
        Action<IServiceCollection>? services = null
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
        AnyClock clock = new();
        builder.Services.AddSingleton(clock);
        builder.Services.AddSingleton<TimeProvider>(clock);
        builder.Services.AddSingleton(new Scripts());
        builder.Services.AddSingleton<Recorder>();
        ScriptedPermissions permissions = new();
        builder.Services.AddSingleton(permissions);
        builder.Services.AddSingleton<IPermissionAuthorizer>(permissions);
        builder.Services.AddTasselliAuthorization(
            new PermissionDefinition("orders.read", "test", "Orders."),
            new PermissionDefinition("customers.read", "test", "Customers."),
            new PermissionDefinition("invoices.read", "test", "Invoices."),
            new PermissionDefinition("everyone.search", "test", "Everyone.")
        );
        builder.Services.AddScoped<IPermissionRequestBinder, HeaderBinder>();
        builder.Services.AddSingleton<IWorkScopeSource, HeaderScope>();
        builder.Services.AddTasselliSearch(search);
        builder.Services.AddTasselliSearchProvider<ScriptedProvider<TagA>>(
            new("orders", ["orders.read"], ["order"])
        );
        builder.Services.AddScoped(provider =>
            ScriptedProvider<TagA>.Create(
                provider.GetRequiredService<Scripts>(),
                provider
            )
        );
        builder.Services.AddTasselliSearchProvider<ScriptedProvider<TagB>>(
            new("invoices", ["invoices.read"], ["invoice"])
        );
        builder.Services.AddScoped(provider =>
            ScriptedProvider<TagB>.Create(
                provider.GetRequiredService<Scripts>(),
                provider
            )
        );
        ScriptedResolver resolver = new();
        builder.Services.AddSingleton(resolver);
        builder.Services.AddSingleton<IUsageItemResolver>(resolver);
        builder.Services.AddTasselliUsage();
        builder.Services.AddTasselliUsageMemoryStore();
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
        {
            options.AddPolicy("search", _ =>
                RateLimitPartition.GetNoLimiter("search")
            );
            options.AddPolicy("usage", _ =>
                RateLimitPartition.GetNoLimiter("usage")
            );
        });
        WebApplication app = builder.Build();
        app.Use(
            async (context, next) =>
            {
                context
                    .RequestServices.GetRequiredService<Recorder>()
                    .Requests.Enqueue(
                        context.Request.Method
                            + " "
                            + context.Request.Path
                            + context.Request.QueryString
                    );
                await next();
            }
        );
        app.UseTasselliExceptionHandler();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapTasselliSearch(SearchPath, "app-user", "search");
        app.MapTasselliUsage(UsagePath, "app-user", "usage");
        app.MapGet(
            "/throws",
            (Func<IResult>)(
                () => throw new SearchException(SearchErrors.Unavailable)
            )
        );
        app.MapGet(
            "/throws-usage",
            (Func<IResult>)(
                () => throw new UsageException(UsageErrors.Unavailable)
            )
        );
        await app.StartAsync();
        // The hosted start checks ran with the host.
        return new ApiHost(app);
    }

    public static string Caller(
        int user = 1,
        bool impersonated = false,
        bool restricted = false
    ) =>
        user.ToString(CultureInfo.InvariantCulture)
        + (impersonated ? ":imp" : "")
        + (restricted ? ":res" : "");

    public HttpClient Client(
        string? caller = null,
        string? scope = null,
        string? bind = null
    )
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
        if (bind is not null)
        {
            client.DefaultRequestHeaders.Add("X-Bind", bind);
        }
        return client;
    }

    public async ValueTask DisposeAsync()
    {
        await App.StopAsync();
        await App.DisposeAsync();
    }

    internal sealed class Recorder
    {
        public ConcurrentQueue<string> Requests { get; } = [];

        public ConcurrentQueue<object?> BoundResources { get; } = [];
    }

    internal sealed class HeaderScope : IWorkScopeSource
    {
        public ValueTask<WorkScope?> ResolveAsync(
            ClaimsPrincipal user,
            CancellationToken cancellationToken
        ) =>
            user.FindFirst("scope")?.Value switch
            {
                "none" => ValueTask.FromResult<WorkScope?>(null),
                "bad" => ValueTask.FromResult<WorkScope?>(
                    new("", "c-7", "crm")
                ),
                "fail" => throw new InvalidOperationException("t-42"),
                { } tenant => ValueTask.FromResult<WorkScope?>(
                    new(tenant, "c-7", "crm")
                ),
                _ => ValueTask.FromResult<WorkScope?>(
                    new("t-42", "c-7", "crm")
                ),
            };
    }

    internal sealed class HeaderBinder(Recorder recorder)
        : IPermissionRequestBinder
    {
        public Task<PermissionBinding?> BindAsync(
            ClaimsPrincipal principal,
            object? resource,
            CancellationToken cancellationToken = default
        )
        {
            recorder.BoundResources.Enqueue(resource);
            return principal.FindFirst("bind")?.Value switch
            {
                "none" => Task.FromResult<PermissionBinding?>(null),
                "fail" => throw new InvalidOperationException("db down"),
                _ => Task.FromResult<PermissionBinding?>(
                    new PermissionBinding(
                        new PermissionActor(
                            SearchHarness.Authority,
                            "user-1",
                            PermissionActorKind.Human
                        )
                    )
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
            foreach (
                (string header, string claim) in new[]
                {
                    ("X-Scope", "scope"),
                    ("X-Bind", "bind"),
                }
            )
            {
                if (Request.Headers.TryGetValue(header, out StringValues value))
                {
                    claims.Add(new Claim(claim, value.ToString()));
                }
            }
            if (Request.Headers.ContainsKey("X-ApiKey"))
            {
                claims.Add(
                    new Claim(
                        "tasselli:credential_authority",
                        SearchHarness.Authority
                    )
                );
                claims.Add(
                    new Claim(
                        "tasselli:user_id",
                        SearchHarness.Id(1).ToString("D")
                    )
                );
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
            claims.Add(
                new Claim(ClaimTypes.NameIdentifier, "subject-key-hash")
            );
            claims.Add(
                new Claim("tasselli:authority", SearchHarness.Authority)
            );
            claims.Add(
                new Claim(
                    "tasselli:user_id",
                    SearchHarness.Id(user).ToString("D")
                )
            );
            claims.Add(
                new Claim(
                    "tasselli:session_id",
                    SearchHarness.Id(user * 1000 + 1).ToString("N")
                )
            );
            if (parts.Contains("imp"))
            {
                claims.Add(new Claim("tasselli:actor_key", "staff-key-hash"));
            }
            if (parts.Contains("res"))
            {
                claims.Add(
                    new Claim("tasselli:session_restriction", "SetupRequired")
                );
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
