using System.Collections.Concurrent;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Realtime.SignalR;

namespace Tasselli.Integrations.Tests;

// A hub host over a real session store, authenticated by the Tasselli
// session scheme with native clients, and the helpers the funnel tests share.
internal sealed class RealtimeHost : IAsyncDisposable
{
    public const string Policy = "realtime";

    public WebApplication App { get; }

    public StrongAuthenticationTests.TestClock Clock { get; }

    public IServiceProvider Services => App.Services;

    public RealtimeConnectionRegistry Registry =>
        App.Services.GetRequiredService<RealtimeConnectionRegistry>();

    public RealtimePrincipals Principals =>
        App.Services.GetRequiredService<RealtimePrincipals>();

    public StrongAuthenticationTests.TestAuthority Authority =>
        App.Services.GetRequiredService<StrongAuthenticationTests.TestAuthority>();

    private RealtimeHost(
        WebApplication app,
        StrongAuthenticationTests.TestClock clock
    )
    {
        App = app;
        Clock = clock;
    }

    public static async Task<RealtimeHost> StartAsync<TStore>(
        TStore store,
        StrongAuthenticationTests.TestClock clock,
        IInteractiveSessionStore? sessions = null,
        Action<TasselliRealtimeOptions>? configure = null,
        Action<IServiceCollection>? services = null
    )
        where TStore : IStrongAuthenticationStore, IInteractiveSessionStore
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        var authority = new StrongAuthenticationTests.TestAuthority(
            new(
                null,
                "unbound",
                clock.GetUtcNow(),
                AuthenticationAssurance.Primary,
                0
            )
        );
        authority.Policy = authority.Policy with
        {
            Methods =
                authority.Policy.Methods | StrongAuthenticationMethods.Primary,
            RequiredAssurance = AuthenticationAssurance.Primary,
        };
        builder.Services.AddSingleton<TimeProvider>(clock);
        builder.Services.AddSingleton<IStrongAuthenticationStore>(store);
        builder.Services.AddSingleton(sessions ?? store);
        builder.Services.AddSingleton<RealtimePrincipals>();
        builder.Services.AddSingleton<ISessionPrincipalSource>(provider =>
            provider.GetRequiredService<RealtimePrincipals>()
        );
        builder.Services.AddSingleton(authority);
        builder.Services.AddSingleton<IStrongAuthenticationAuthority>(
            authority
        );
        builder.Services.AddStrongAuthentication(options =>
        {
            options.Authority = "cloud";
            options.Issuer = "Test";
            options.Methods =
                StrongAuthenticationMethods.Primary
                | StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery;
        });
        builder.Services.AddInteractiveSessions(options =>
        {
            options.Authority = "cloud";
            options.ApplicationId = "test-product";
        });
        builder.Services.AddAuthentication(InteractiveSessionDefaults.Scheme);
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy(Policy, policy =>
                policy
                    .AddAuthenticationSchemes(InteractiveSessionDefaults.Scheme)
                    .RequireAuthenticatedUser()
            );
        builder.Services.AddTasselliSessionHttp(options =>
        {
            options.BrowserOrigins = ["https://example.test"];
            options.NativeClients =
            [
                new(
                    "ios",
                    NativePlatform.Ios,
                    "TEAM123456.com.example.ios",
                    [],
                    ["capacitor://localhost"]
                ),
            ];
        });
        builder.Services.AddSingleton<IAuthenticationStateProtector>(
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            )
        );
        builder.Services.AddTasselliRealtime<SessionHub>(
            configure ?? (options => options.ReauthenticationInterval = null)
        );
        services?.Invoke(builder.Services);
        WebApplication app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapTasselliRealtime<SessionHub>("/hub", Policy);
        await app.StartAsync();
        return new(app, clock);
    }

    public async Task<Session> LoginAsync(AuthenticationSubject subject)
    {
        var client = new SessionClient(
            SessionProfile.Native,
            "ios",
            AuthenticationRules.Token()
        );
        Authority.Actor = Authority.Actor with
        {
            Subject = subject,
            SessionBinding = client.Binding,
            AuthenticatedAt = Clock.GetUtcNow(),
        };
        await using AsyncServiceScope scope = Services.CreateAsyncScope();
        AuthenticationTicket proof = await scope
            .ServiceProvider.GetRequiredService<StrongAuthenticationService>()
            .CompletePrimaryLoginAsync();
        SessionGrant grant = await scope
            .ServiceProvider.GetRequiredService<InteractiveSessionService>()
            .LoginAsync(
                subject,
                proof.Token,
                InteractiveSessionService.NewRequestId(),
                client
            );
        return new(subject, grant, ClientOf(grant));
    }

    // The store issues the binding a session's client presents.
    public static SessionClient ClientOf(SessionGrant grant) =>
        new(grant.Session.Profile, grant.Session.ClientId, grant.Binding);

    // The factor actor of a session, as the identity routes bind it.
    public void ActAs(Session session) =>
        Authority.Actor = Authority.Actor with
        {
            Subject = session.Subject,
            SessionBinding = session.Client.Binding,
            AuthenticatedAt = Clock.GetUtcNow(),
            SessionId = session.Grant.Session.Id,
        };

    public async Task UseAsync<T>(Func<T, Task> action)
        where T : notnull
    {
        await using AsyncServiceScope scope = Services.CreateAsyncScope();
        await action(scope.ServiceProvider.GetRequiredService<T>());
    }

    public async Task<TResult> UseAsync<T, TResult>(
        Func<T, Task<TResult>> action
    )
        where T : notnull
    {
        await using AsyncServiceScope scope = Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<T>());
    }

    public async Task<Watch> ConnectAsync(
        Session session,
        HttpTransportType transport = HttpTransportType.LongPolling
    )
    {
        Watch watch = Open(session, transport);
        await watch.Connection.StartAsync();
        // The client starts before the server registers the connection. A call
        // runs only after that, so its answer says the connection is known.
        await watch.Connection.InvokeAsync(nameof(SessionHub.Ready));
        return watch;
    }

    public Watch Open(
        Session session,
        HttpTransportType transport = HttpTransportType.LongPolling
    )
    {
        string binding;
        using (IServiceScope scope = Services.CreateScope())
        {
            binding = scope
                .ServiceProvider.GetRequiredService<SessionHttpTransport>()
                .WriteGrant(new DefaultHttpContext(), session.Grant);
        }
        var headers = new Dictionary<string, string>
        {
            ["Authorization"] = "Bearer " + session.Grant.AccessToken,
            [SessionHttpTransport.BindingHeader] = binding,
        };
        HubConnection connection = new HubConnectionBuilder()
            .WithUrl("https://localhost/hub", options =>
            {
                options.HttpMessageHandlerFactory = _ =>
                    App.GetTestServer().CreateHandler();
                options.Transports = transport;
                foreach (KeyValuePair<string, string> header in headers)
                {
                    options.Headers[header.Key] = header.Value;
                }
                if (transport == HttpTransportType.WebSockets)
                {
                    options.SkipNegotiation = true;
                    options.WebSocketFactory = (context, token) =>
                    {
                        WebSocketClient client = App.GetTestServer()
                            .CreateWebSocketClient();
                        client.ConfigureRequest = request =>
                        {
                            foreach (
                                KeyValuePair<string, string> header in headers
                            )
                            {
                                request.Headers[header.Key] = header.Value;
                            }
                        };
                        return new(client.ConnectAsync(context.Uri, token));
                    };
                }
            })
            .Build();
        return new(connection);
    }

    public async ValueTask DisposeAsync()
    {
        await App.StopAsync();
        await App.DisposeAsync();
    }

    public static async Task StayOpenAsync(params Watch[] watches)
    {
        await Task.Delay(TimeSpan.FromMilliseconds(300));
        foreach (Watch watch in watches)
        {
            Assert.False(watch.Closed.IsCompleted);
            Assert.Equal(HubConnectionState.Connected, watch.Connection.State);
        }
    }

    public sealed record Session(
        AuthenticationSubject Subject,
        SessionGrant Grant,
        SessionClient Client
    )
    {
        public string AccessToken => Grant.AccessToken;

        public Guid Id => Grant.Session.Id;
    }

    public sealed class Watch : IAsyncDisposable
    {
        private readonly TaskCompletionSource<Exception?> _closed = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public HubConnection Connection { get; }

        public Task<Exception?> Closed => _closed.Task;

        public Watch(HubConnection connection)
        {
            Connection = connection;
            connection.Closed += error =>
            {
                _closed.TrySetResult(error);
                return Task.CompletedTask;
            };
        }

        // RT 4.2: a matching connection closes within one second.
        public Task<Exception?> ClosesAsync(TimeSpan? within = null) =>
            Closed.WaitAsync(within ?? TimeSpan.FromSeconds(1));

        public ValueTask DisposeAsync() => Connection.DisposeAsync();
    }

    public sealed class SessionHub : Hub
    {
        public Task Ready() => Task.CompletedTask;
    }
}

// Every subject of the "cloud" authority resolves, unless disabled.
internal sealed class RealtimePrincipals : ISessionPrincipalSource
{
    private readonly ConcurrentDictionary<
        AuthenticationSubject,
        bool
    > _disabled = new();

    public void Disable(AuthenticationSubject subject) =>
        _disabled[subject] = true;

    public Task<SessionPrincipal?> ResolveAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            subject.Authority != "cloud" || _disabled.ContainsKey(subject)
                ? null
                : new SessionPrincipal(
                    subject,
                    ["member"],
                    new(
                        AuthenticationAssurance.Primary,
                        StrongAuthenticationMethods.Primary
                            | StrongAuthenticationMethods.Passkey
                            | StrongAuthenticationMethods.Totp,
                        TimeSpan.FromDays(30)
                    )
                )
        );
}

// A store that is not the EF store's type: every member forwards, so the
// funnels are shown to sit in the services, not in the EF store.
internal sealed class ForwardingSessionStore(IInteractiveSessionStore inner)
    : IInteractiveSessionStore
{
    public Task InvalidateSubjectAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => inner.InvalidateSubjectAsync(subject, eventId, now, cancellationToken);

    public Task InvalidateSubjectAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        string actorKey,
        CancellationToken cancellationToken
    ) =>
        inner.InvalidateSubjectAsync(
            subject,
            eventId,
            now,
            actorKey,
            cancellationToken
        );

    public Task<
        IReadOnlyList<EndedImpersonation>
    > InvalidateSubjectReportingAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        string? actorKey,
        CancellationToken cancellationToken
    ) =>
        inner.InvalidateSubjectReportingAsync(
            subject,
            eventId,
            now,
            actorKey,
            cancellationToken
        );

    public Task<SessionGrant> StartSessionAsync(
        SessionStart request,
        CancellationToken cancellationToken
    ) => inner.StartSessionAsync(request, cancellationToken);

    public Task<SessionGrant?> RefreshSessionAsync(
        SessionRefresh request,
        CancellationToken cancellationToken
    ) => inner.RefreshSessionAsync(request, cancellationToken);

    public Task<SessionState?> ReadSessionAsync(
        string tokenHash,
        bool refresh,
        string applicationId,
        SessionClient client,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        inner.ReadSessionAsync(
            tokenHash,
            refresh,
            applicationId,
            client,
            now,
            cancellationToken
        );

    public Task RevokeSessionAsync(
        SessionState initiator,
        Guid targetSessionId,
        DateTimeOffset now,
        bool all,
        CancellationToken cancellationToken
    ) =>
        inner.RevokeSessionAsync(
            initiator,
            targetSessionId,
            now,
            all,
            cancellationToken
        );

    public Task RevokeOtherSessionsAsync(
        SessionState initiator,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => inner.RevokeOtherSessionsAsync(initiator, now, cancellationToken);

    public Task<IReadOnlyList<EndedImpersonation>> RevokeSessionReportingAsync(
        SessionState initiator,
        Guid targetSessionId,
        DateTimeOffset now,
        bool all,
        CancellationToken cancellationToken
    ) =>
        inner.RevokeSessionReportingAsync(
            initiator,
            targetSessionId,
            now,
            all,
            cancellationToken
        );

    public Task<
        IReadOnlyList<EndedImpersonation>
    > RevokeOtherSessionsReportingAsync(
        SessionState initiator,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        inner.RevokeOtherSessionsReportingAsync(
            initiator,
            now,
            cancellationToken
        );

    public Task<IReadOnlyList<SessionListEntry>> ListSessionsAsync(
        SessionState initiator,
        DateTimeOffset now,
        int limit,
        CancellationToken cancellationToken
    ) => inner.ListSessionsAsync(initiator, now, limit, cancellationToken);

    public Task<bool> LiftSessionRestrictionAsync(
        SessionState session,
        DateTimeOffset now,
        string? actorKey,
        CancellationToken cancellationToken
    ) =>
        inner.LiftSessionRestrictionAsync(
            session,
            now,
            actorKey,
            cancellationToken
        );

    public Task<SessionGrant> StartImpersonationAsync(
        ImpersonationStart request,
        CancellationToken cancellationToken
    ) => inner.StartImpersonationAsync(request, cancellationToken);

    public Task<SessionState> SelectSessionContextAsync(
        SessionState session,
        SessionClient client,
        string? contextId,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        inner.SelectSessionContextAsync(
            session,
            client,
            contextId,
            now,
            cancellationToken
        );

    public Task<SessionState> ElevateSessionAsync(
        SessionElevationRequest request,
        CancellationToken cancellationToken
    ) => inner.ElevateSessionAsync(request, cancellationToken);

    public Task<SessionGrant?> RaiseSessionAssuranceAsync(
        SessionAssuranceRaise request,
        CancellationToken cancellationToken
    ) => inner.RaiseSessionAssuranceAsync(request, cancellationToken);

    public Task<int> PruneSessionsAsync(
        DateTimeOffset now,
        int batchSize,
        CancellationToken cancellationToken
    ) => inner.PruneSessionsAsync(now, batchSize, cancellationToken);
}
