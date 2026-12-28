using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Credentials;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Realtime.SignalR;

namespace Tasselli.Integrations.Tests;

// Hub connections opened with an API key: the periodic check is the only
// thing that ends them after a revocation.
public sealed class RealtimeCredentialTests
{
    private const string Key = "a-key-of-this-test";

    [Fact]
    public async Task ARevokedPersonalTokenClosesItsConnection()
    {
        var store = new Store();
        await using WebApplication app = await HostAsync(store);
        IssuedCredential issued = await store.IssueAsync(app);
        await using RealtimeHost.Watch watch = await ConnectAsync(
            app,
            HttpTransportType.WebSockets,
            ("Authorization", "Bearer " + issued.Secret)
        );
        await Task.Delay(TimeSpan.FromSeconds(2.5));
        await RealtimeHost.StayOpenAsync(watch);

        store.Record = store.Record! with { RevokedAt = DateTimeOffset.UtcNow };

        await watch.ClosesAsync(TimeSpan.FromSeconds(15));
    }

    [Fact]
    public async Task ThePersonalTokenTellsItsExpiryToTheHub()
    {
        var store = new Store { Lifetime = TimeSpan.FromSeconds(20) };
        await using WebApplication app = await HostAsync(store, options =>
            options.ReauthenticationInterval = null
        );
        IssuedCredential issued = await store.IssueAsync(app);
        await using RealtimeHost.Watch watch = await ConnectAsync(
            app,
            HttpTransportType.WebSockets,
            ("Authorization", "Bearer " + issued.Secret)
        );
        await RealtimeHost.StayOpenAsync(watch);

        await watch.ClosesAsync(TimeSpan.FromSeconds(60));
    }

    [Fact]
    public async Task AnApiKeyThatNoLongerMatchesClosesItsConnection()
    {
        bool known = true;
        await using WebApplication app = await HostAsync(
            new Store(),
            key: options =>
                options.Validator = value =>
                    known && value == Key ? Consumer() : null
        );
        await using RealtimeHost.Watch watch = await ConnectAsync(
            app,
            HttpTransportType.WebSockets,
            ("X-Api-Key", Key)
        );
        await Task.Delay(TimeSpan.FromSeconds(2.5));
        await RealtimeHost.StayOpenAsync(watch);

        known = false;

        await watch.ClosesAsync(TimeSpan.FromSeconds(15));
    }

    [Fact]
    public async Task TheAdmissionCheckSeesTheHandshakeAndAnOutageKeepsTheConnection()
    {
        int checks = 0;
        bool sameRequest = true;
        await using WebApplication app = await HostAsync(
            new Store(),
            key: options =>
            {
                options.Validator = value => value == Key ? Consumer() : null;
                options.EvaluateAdmissionAsync = (http, _, _) =>
                {
                    sameRequest &=
                        http.Request.Headers["X-Tenant"] == "one"
                        && http.Request.Path.StartsWithSegments("/hub/one")
                        && (string?)http.GetRouteValue("tenant") == "one"
                        && http.Features.Get<BffClientIpFeature>() is not null;
                    // The negotiation and the connection, then the checks.
                    return ValueTask.FromResult(
                        Interlocked.Increment(ref checks) <= 2
                            ? ApiKeyAdmission.Admitted
                            : ApiKeyAdmission.Unavailable()
                    );
                };
            }
        );
        await using RealtimeHost.Watch watch = await ConnectAsync(
            app,
            HttpTransportType.WebSockets,
            ("X-Api-Key", Key),
            ("X-Tenant", "one")
        );

        await Task.Delay(TimeSpan.FromSeconds(3.5));

        await RealtimeHost.StayOpenAsync(watch);
        Assert.True(Volatile.Read(ref checks) > 2);
        Assert.True(sameRequest);
    }

    [Fact]
    public async Task ACheckThatHangsDoesNotStopTheOthers()
    {
        int hung = 0;
        bool revoked = false;
        await using WebApplication app = await HostAsync(
            new Store(),
            key: options =>
            {
                options.Validator = value => value == Key ? Consumer() : null;
                options.EvaluateAdmissionAsync = async (http, _, _) =>
                {
                    bool hangs = http.Request.Headers["X-Tenant"] == "hangs";
                    if (hangs && Interlocked.Increment(ref hung) > 2)
                    {
                        // It does not even look at the token.
                        await Task.Delay(Timeout.Infinite, default);
                    }
                    return !hangs && Volatile.Read(ref revoked)
                        ? ApiKeyAdmission.Refused
                        : ApiKeyAdmission.Admitted;
                };
            }
        );
        await using RealtimeHost.Watch stuck = await ConnectAsync(
            app,
            HttpTransportType.WebSockets,
            ("X-Api-Key", Key),
            ("X-Tenant", "hangs")
        );
        await using RealtimeHost.Watch other = await ConnectAsync(
            app,
            HttpTransportType.WebSockets,
            ("X-Api-Key", Key),
            ("X-Tenant", "one")
        );
        await UntilAsync(() => Volatile.Read(ref hung) > 2);

        Volatile.Write(ref revoked, true);

        await other.ClosesAsync(TimeSpan.FromSeconds(20));
        await RealtimeHost.StayOpenAsync(stuck);
    }

    [Fact]
    public async Task EachConnectionIsCheckedOncePerInterval()
    {
        var checks = new ConcurrentQueue<string>();
        bool counts = false;
        await using WebApplication app = await HostAsync(
            new Store(),
            key: options =>
            {
                options.Validator = value => value == Key ? Consumer() : null;
                options.EvaluateAdmissionAsync = (http, _, _) =>
                {
                    if (Volatile.Read(ref counts))
                    {
                        checks.Enqueue(http.Request.Headers["X-Tenant"]!);
                    }
                    return ValueTask.FromResult(ApiKeyAdmission.Admitted);
                };
            }
        );
        var watches = new List<RealtimeHost.Watch>();
        var slices = new Dictionary<string, int>();
        try
        {
            foreach (int index in Enumerable.Range(0, 6))
            {
                string name = index.ToString(CultureInfo.InvariantCulture);
                RealtimeHost.Watch watch = await ConnectAsync(
                    app,
                    HttpTransportType.WebSockets,
                    ("X-Api-Key", Key),
                    ("X-Tenant", name)
                );
                watches.Add(watch);
                slices[name] = RealtimeSessionSweep.SliceOf(
                    watch.Connection.ConnectionId!
                );
            }
            Volatile.Write(ref counts, true);
            await UntilAsync(() =>
                slices.Keys.All(name =>
                    checks.Count(value => value == name) >= 5
                )
            );
            string[] seen = [.. checks];

            // Two connections of different slices take turns in every round.
            foreach (string one in slices.Keys)
            {
                foreach (
                    string two in slices.Keys.Where(name =>
                        slices[name] > slices[one]
                    )
                )
                {
                    string[] turns =
                    [
                        .. seen.Where(name => name == one || name == two),
                    ];
                    Assert.All(turns.Zip(turns.Skip(1)), pair =>
                        Assert.NotEqual(pair.First, pair.Second)
                    );
                }
            }
        }
        finally
        {
            foreach (RealtimeHost.Watch watch in watches)
            {
                await watch.DisposeAsync();
            }
        }
    }

    private static async Task UntilAsync(Func<bool> done)
    {
        using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        while (!done())
        {
            await Task.Delay(50, guard.Token);
        }
    }

    private static ClaimsPrincipal Consumer() =>
        new(new ClaimsIdentity([new Claim("name", "consumer")], "own-type"));

    private static async Task<WebApplication> HostAsync(
        Store store,
        Action<TasselliRealtimeOptions>? realtime = null,
        Action<ApiKeyAuthenticationOptions>? key = null
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<ICredentialStore>(store);
        builder.Services.AddSingleton<ICredentialAuthority>(store);
        builder.Services.AddTasselliCredentials();
        builder
            .Services.AddAuthentication(CredentialHttpDefaults.Scheme)
            .AddTasselliCredentialBearer(options =>
            {
                options.Audience = "api";
                options.ClientIpSource = CredentialClientIpSource.DirectSocket;
            })
            .AddApiKey(key ?? (options => options.Keys = ["unused"]));
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("hub", policy =>
                policy
                    .AddAuthenticationSchemes(
                        CredentialHttpDefaults.Scheme,
                        ApiKeyDefaults.AuthenticationScheme
                    )
                    .RequireAuthenticatedUser()
            );
        builder.Services.AddTasselliRealtime<RealtimeHost.SessionHub>(
            realtime
                ?? (
                    options =>
                        options.ReauthenticationInterval = TimeSpan.FromSeconds(
                            1
                        )
                )
        );
#pragma warning disable CA2000 // The test disposes the host.
        WebApplication app = builder.Build();
#pragma warning restore CA2000
        app.Use(
            (http, next) =>
            {
                http.Connection.RemoteIpAddress = IPAddress.Loopback;
                return next(http);
            }
        );
        app.UseBffClientIp(new BffClientIpOptions());
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapTasselliRealtime<RealtimeHost.SessionHub>(
            "/hub/{tenant}",
            "hub"
        );
        await app.StartAsync();
        return app;
    }

    private static async Task<RealtimeHost.Watch> ConnectAsync(
        WebApplication app,
        HttpTransportType transport,
        params (string Name, string Value)[] headers
    )
    {
        Microsoft.AspNetCore.TestHost.TestServer server = app.GetTestServer();
        HubConnection connection = new HubConnectionBuilder()
            .WithUrl("https://localhost/hub/one", options =>
            {
                options.Transports = transport;
                options.HttpMessageHandlerFactory = _ => server.CreateHandler();
                foreach ((string name, string value) in headers)
                {
                    options.Headers[name] = value;
                }
                options.WebSocketFactory = async (context, token) =>
                {
                    WebSocketClient client = server.CreateWebSocketClient();
                    client.ConfigureRequest = request =>
                    {
                        foreach ((string name, string value) in headers)
                        {
                            request.Headers[name] = value;
                        }
                    };
                    return await client.ConnectAsync(context.Uri, token);
                };
            })
            .Build();
        var watch = new RealtimeHost.Watch(connection);
        await connection.StartAsync();
        return watch;
    }

    private sealed class Store : ICredentialStore, ICredentialAuthority
    {
        private static readonly CredentialAdmission Admission = new(
            1,
            ["read"]
        );

        public TimeSpan Lifetime { get; init; } = TimeSpan.FromDays(1);

        public CredentialRecord? Record { get; set; }

        public async Task<IssuedCredential> IssueAsync(WebApplication app)
        {
            await using AsyncServiceScope scope =
                app.Services.CreateAsyncScope();
            return await scope
                .ServiceProvider.GetRequiredService<CredentialService>()
                .IssueAsync(
                    new("test", "admin", Guid.NewGuid()),
                    new(
                        CredentialKind.PersonalAccessToken,
                        new(CredentialOwnerKind.User, "test", "owner"),
                        "integration",
                        "api",
                        ["read"],
                        DateTimeOffset.UtcNow + Lifetime,
                        new(CredentialNetworkMode.Unrestricted, [])
                    )
                );
        }

        public Task<CredentialAdmission?> AuthorizeCreationAsync(
            CredentialActor actor,
            CredentialIssueRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(Admission);

        public Task<CredentialAdmission?> ResolveAsync(
            CredentialOwner owner,
            string audience,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(Admission);

        public Task<bool> TryCreateAsync(
            CredentialActor actor,
            CredentialRecord record,
            int maximumActive,
            CancellationToken cancellationToken
        )
        {
            Record = record;
            return Task.FromResult(true);
        }

        public Task<CredentialRecord?> FindAsync(
            string id,
            CancellationToken cancellationToken
        ) => Task.FromResult(Record);

        public Task<bool> TryAddAccessAsync(
            MachineAccessRecord access,
            long ownerVersion,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<MachineAccessRecord?> FindAccessAsync(
            string hash,
            CancellationToken cancellationToken
        ) => Task.FromResult<MachineAccessRecord?>(null);

        public Task<bool> RevokeAsync(
            CredentialActor actor,
            string id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);
    }
}
