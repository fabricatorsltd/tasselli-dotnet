using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Realtime.SignalR;
using static Tasselli.Integrations.Tests.RealtimeHost;
using Store = Tasselli.Integrations.Tests.RealtimeFunnelTests.Store;

namespace Tasselli.Integrations.Tests;

// Delivery of session ends across processes and through failing channels,
// the periodic re-authentication, the password funnel, the close a client
// sees and the old constructors.
[Collection("Session end meters")]
public sealed class RealtimeDeliveryTests
{
    private static readonly AuthenticationSubject Bob = new(
        "cloud",
        TestUserIds.Of("realtime-bob")
    );

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnEndOnOneHostClosesTheConnectionOnAnother(bool dropped)
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        var channel = new FakeDistributedChannel { Dropped = dropped };
        await using RealtimeHost revoking = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            services: services =>
                services.AddSingleton<ISessionEndChannel>(channel)
        );
        await using RealtimeHost serving = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            configure: options =>
                options.ReauthenticationInterval = TimeSpan.FromSeconds(1),
            services: services =>
                services.AddSingleton<ISessionEndChannel>(channel)
        );
        channel.Registries = [revoking.Registry, serving.Registry];
        Session session = await revoking.LoginAsync(data.Subject);
        Session other = await revoking.LoginAsync(Bob);
        await using Watch watch = await serving.ConnectAsync(session);
        await using Watch kept = await serving.ConnectAsync(other);

        await revoking.UseAsync<InteractiveSessionService>(sessions =>
            sessions.LogoutAsync(session.Grant.RefreshToken, session.Client)
        );

        // Delivered: at once. Dropped: the periodic check, within one
        // interval plus its slices.
        await watch.ClosesAsync(
            dropped ? TimeSpan.FromSeconds(4) : TimeSpan.FromSeconds(1)
        );
        await StayOpenAsync(kept);
    }

    [Fact]
    public async Task AThrowingOrHangingChannelNeverFailsTheRevocation()
    {
        using var counts = new SessionEndCounts();
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            services: services =>
            {
                services.AddSingleton<ISessionEndChannel, ThrowingChannel>();
                services.AddSingleton<ISessionEndChannel, HangingChannel>();
            }
        );
        Session session = await host.LoginAsync(data.Subject);
        await using Watch watch = await host.ConnectAsync(session);

        var timer = Stopwatch.StartNew();
        await host.UseAsync<InteractiveSessionService>(sessions =>
            sessions.LogoutAsync(session.Grant.RefreshToken, session.Client)
        );
        timer.Stop();

        // Bounded by the 2 second limit, not by the hanging channel.
        Assert.InRange(timer.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(5));
        await watch.ClosesAsync();
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            host.UseAsync<InteractiveSessionService, SessionIdentity>(
                sessions =>
                    sessions.AuthenticateAsync(
                        session.AccessToken,
                        session.Client
                    )
            )
        );
        Assert.Equal(1, counts.Failures);
        Assert.Equal(1, counts.Timeouts);
    }

    [Theory]
    [InlineData(RealtimeReauthenticationMode.Full)]
    [InlineData(RealtimeReauthenticationMode.StoreOnly)]
    public async Task ThePeriodicCheckClosesAnIneligibleSessionInFullModeOnly(
        RealtimeReauthenticationMode mode
    )
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            configure: options =>
            {
                options.ReauthenticationInterval = TimeSpan.FromSeconds(1);
                options.ReauthenticationMode = mode;
            }
        );
        Session session = await host.LoginAsync(data.Subject);
        Session other = await host.LoginAsync(Bob);
        // WebSockets: the handshake context ends with the socket, so the
        // check runs on the credentials copied at registration.
        await using Watch watch = await host.ConnectAsync(
            session,
            HttpTransportType.WebSockets
        );
        await using Watch kept = await host.ConnectAsync(
            other,
            HttpTransportType.WebSockets
        );
        // Several sweeps pass while the session is valid.
        await Task.Delay(TimeSpan.FromSeconds(2.5));
        await StayOpenAsync(watch, kept);

        host.Principals.Disable(data.Subject);

        if (mode == RealtimeReauthenticationMode.Full)
        {
            await watch.ClosesAsync(TimeSpan.FromSeconds(4));
        }
        else
        {
            // The store-only check reads no principal.
            await Task.Delay(TimeSpan.FromSeconds(2.5));
            await StayOpenAsync(watch);
        }
        await StayOpenAsync(kept);
    }

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task APasswordWriteClosesBySessionEffect(Store store) =>
        PasswordAsync(store);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPasswordWriteClosesBySessionEffect() =>
        PasswordAsync(Store.Postgres);

    // Without any channel, the store-only check alone catches the security
    // version a password write moved.
    [Fact]
    public async Task TheStoreOnlyCheckCatchesAMissedPasswordEnd()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            f.Store,
            f.Clock,
            configure: options =>
            {
                options.ReauthenticationInterval = TimeSpan.FromSeconds(1);
                options.ReauthenticationMode =
                    RealtimeReauthenticationMode.StoreOnly;
            }
        );
        Session session = await host.LoginAsync(f.Subject);
        Session other = await host.LoginAsync(Bob);
        await using Watch watch = await host.ConnectAsync(
            session,
            HttpTransportType.WebSockets
        );
        await using Watch kept = await host.ConnectAsync(other);

        await f.Passwords.SetPasswordAsync(
            f.Subject,
            "another correct horse battery",
            "test:admin"
        );

        await watch.ClosesAsync(TimeSpan.FromSeconds(4));
        await StayOpenAsync(kept);
    }

    [Theory]
    [InlineData(HttpTransportType.LongPolling)]
    [InlineData(HttpTransportType.WebSockets)]
    public async Task TheClientSeesAPlainCloseOrANamedOneAtRegistration(
        HttpTransportType transport
    )
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock
        );
        Session live = await host.LoginAsync(data.Subject);
        Session late = await host.LoginAsync(data.Subject);
        await using Watch watch = await host.ConnectAsync(live, transport);

        // A connected socket: SignalR has no public call that names the
        // close, so the client gets a close without an error and does not
        // reconnect on its own.
        host.Registry.Apply(End(data.Subject, live.Id));
        Assert.Null(await watch.ClosesAsync());
        Assert.Equal(
            Microsoft.AspNetCore.SignalR.Client.HubConnectionState.Disconnected,
            watch.Connection.State
        );

        // An end that lands between the handshake and the registration: the
        // filter refuses the connection and the close names the code.
        host.Registry.Apply(End(data.Subject, late.Id));
        await using Watch refused = host.Open(late, transport);
        Exception? error;
        try
        {
            // The handshake may answer before OnConnectedAsync throws.
            await refused.Connection.StartAsync();
            error = await refused.ClosesAsync();
        }
        catch (Exception thrown)
        {
            error = thrown;
        }
        Assert.Contains(
            "Authentication.SessionRevoked",
            error?.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task RequireDistributedChannelFailsAStartWithTheLocalChannelOnly()
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            RealtimeHost.StartAsync(
                data.Store,
                data.Clock,
                configure: options => options.RequireDistributedChannel = true
            )
        );
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            configure: options => options.RequireDistributedChannel = true,
            services: services =>
                services.AddSingleton<ISessionEndChannel>(
                    new FakeDistributedChannel()
                )
        );
    }

    [Fact]
    public async Task TheOldConstructorsStillResolveAndPublishNothing()
    {
        Type[] options = [typeof(IOptions<InteractiveSessionOptions>)];
        Type[] head =
        [
            typeof(IInteractiveSessionStore),
            typeof(ISessionPrincipalSource),
            .. options,
            typeof(TimeProvider),
        ];
        Type[] flow =
        [
            .. head,
            typeof(IEnumerable<IPostLoginHook>),
            typeof(LoginFlowScope),
        ];
        foreach (
            Type[] signature in new Type[][]
            {
                head,
                flow,
                [
                    .. flow,
                    typeof(IImpersonationAuthorizer),
                    typeof(IEnumerable<ISecurityEventObserver>),
                ],
                [
                    .. flow,
                    typeof(Application.Security.Detection.IDecoyCatalog),
                    typeof(IEnumerable<IAuthenticationAttemptObserver>),
                    typeof(IImpersonationAuthorizer),
                    typeof(IEnumerable<ISecurityEventObserver>),
                ],
            }
        )
        {
            Assert.NotNull(
                typeof(InteractiveSessionService).GetConstructor(signature)
            );
        }
        Type[] strong =
        [
            typeof(IStrongAuthenticationStore),
            typeof(IStrongAuthenticationAuthority),
            typeof(IOptions<StrongAuthenticationOptions>),
            typeof(TimeProvider),
        ];
        foreach (
            Type[] signature in new Type[][]
            {
                [.. strong, typeof(IPasskeyVerifier)],
                [
                    .. strong,
                    typeof(AuthenticationActorScope),
                    typeof(IPasskeyVerifier),
                ],
                [
                    .. strong,
                    typeof(AuthenticationActorScope),
                    typeof(IEnumerable<ISecurityEventObserver>),
                    typeof(IPasskeyVerifier),
                ],
                [
                    .. strong,
                    typeof(AuthenticationActorScope),
                    typeof(IEnumerable<ISecurityEventObserver>),
                    typeof(IAccountDisplayNameSource),
                    typeof(IPasskeyVerifier),
                ],
            }
        )
        {
            Assert.NotNull(
                typeof(StrongAuthenticationService).GetConstructor(signature)
            );
        }

        // Built the 0.31 way, a service revokes as before and publishes
        // nothing: the connection stays until its expiry close. WebSockets
        // only: a long polling request after the logout is refused by itself.
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock
        );
        Session session = await host.LoginAsync(data.Subject);
        await using Watch watch = await host.ConnectAsync(
            session,
            HttpTransportType.WebSockets
        );
        var old = new InteractiveSessionService(
            data.Store,
            host.Principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            data.Clock
        );
        await old.LogoutAsync(session.Grant.RefreshToken, session.Client);
        await StayOpenAsync(watch);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            old.AuthenticateAsync(session.AccessToken, session.Client)
        );
    }

    [Fact]
    public Task SubjectErasureClosesTheSubject() => ErasureAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresSubjectErasureClosesTheSubject() => ErasureAsync(true);

    [Fact]
    public async Task APasswordChangeKeepsTheCurrentSessionOpen()
    {
        var channel = new FakeDistributedChannel();
        await using var f = new PasswordFixture(more: services =>
            services.AddSingleton<ISessionEndChannel>(channel)
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            f.Store,
            f.Clock
        );
        channel.Registries = [host.Registry];
        Session current = await host.LoginAsync(f.Subject);
        Session other = await host.LoginAsync(f.Subject);
        Session bob = await host.LoginAsync(Bob);
        await using Watch kept = await host.ConnectAsync(current);
        await using Watch closing = await host.ConnectAsync(other);
        await using Watch untouched = await host.ConnectAsync(bob);

        Assert.True(
            await f.Passwords.ChangePasswordAsync(
                PasswordFixture.Password,
                "another correct horse battery",
                PasswordFixture.Network,
                current.Id
            )
        );

        await closing.ClosesAsync();
        await StayOpenAsync(kept, untouched);
    }

    // A connection whose access token expired is left to the hub's expiry
    // close, which lets the client reconnect, instead of a plain abort.
    // WebSockets only: every long polling request is authorized again, so
    // that transport ends at the expiry by itself.
    [Fact]
    public async Task ThePeriodicCheckLeavesAnExpiringConnectionToTheExpiryClose()
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            configure: options =>
                options.ReauthenticationInterval = TimeSpan.FromSeconds(1)
        );
        Session session = await host.LoginAsync(data.Subject);
        await using Watch watch = await host.ConnectAsync(
            session,
            HttpTransportType.WebSockets
        );
        await Task.Delay(TimeSpan.FromSeconds(1.5));

        data.Clock.Advance(TimeSpan.FromMinutes(6));

        // The store now refuses the token; the hub's wall-clock expiry close
        // has not fired, and the check must not abort in its place.
        await Task.Delay(TimeSpan.FromSeconds(2.5));
        await StayOpenAsync(watch);
    }

    private static async Task ErasureAsync(bool postgres)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            postgres
        );
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            h.F.Store,
            h.F.Clock
        );
        Session one = await host.LoginAsync(h.A);
        Session two = await host.LoginAsync(h.A);
        Session other = await host.LoginAsync(h.B);
        await using Watch first = await host.ConnectAsync(one);
        await using Watch second = await host.ConnectAsync(two);
        await using Watch kept = await host.ConnectAsync(other);
        var eraser = new SubjectEraser(
            new EfIdentityErasure<ErasureContext>(
                h.F.Store,
                Options.Create(h.Limits),
                Options.Create(new PasswordCredentialOptions()),
                Options.Create(new TasselliIdentityOptions()),
                new ServiceCollection().BuildServiceProvider()
            ),
            [],
            [],
            Options.Create(new SubjectErasureOptions()),
            h.F.Clock,
            host.Services.GetServices<ISessionEndChannel>()
        );

        await eraser.EraseAsync(new(h.A, "staff-1"), default);

        await Task.WhenAll(first.ClosesAsync(), second.ClosesAsync());
        await StayOpenAsync(kept);
    }

    private static async Task PasswordAsync(Store store)
    {
        var channel = new FakeDistributedChannel();
        await using var f = new PasswordFixture(
            postgres: store == Store.Postgres,
            more: services => services.AddSingleton<ISessionEndChannel>(channel)
        );
        await f.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            f.Store,
            f.Clock,
            store == Store.Custom ? new ForwardingSessionStore(f.Store) : null
        );
        channel.Registries = [host.Registry];
        Session one = await host.LoginAsync(f.Subject);
        Session two = await host.LoginAsync(f.Subject);
        Session bob = await host.LoginAsync(Bob);
        await using Watch first = await host.ConnectAsync(one);
        await using Watch second = await host.ConnectAsync(two);
        await using Watch other = await host.ConnectAsync(bob);

        await f.Passwords.SetPasswordAsync(
            f.Subject,
            PasswordFixture.Password,
            "test:admin",
            FactorChangeSessionEffect.Preserve
        );
        await StayOpenAsync(first, second, other);

        await f.Passwords.SetPasswordAsync(
            f.Subject,
            "another correct horse battery",
            "test:admin"
        );

        await Task.WhenAll(first.ClosesAsync(), second.ClosesAsync());
        await StayOpenAsync(other);
    }

    private static SessionEnd End(
        AuthenticationSubject subject,
        Guid session
    ) =>
        new(
            subject,
            session,
            null,
            DateTimeOffset.UnixEpoch,
            SessionEndReasons.Revoked
        );

    // A transport that reaches every hub process, the sender included.
    private sealed class FakeDistributedChannel : ISessionEndChannel
    {
        public bool Dropped { get; init; }

        public RealtimeConnectionRegistry[] Registries { get; set; } = [];

        public Task PublishAsync(
            SessionEnd end,
            CancellationToken cancellationToken
        )
        {
            if (!Dropped)
            {
                foreach (RealtimeConnectionRegistry registry in Registries)
                {
                    registry.Apply(end);
                }
            }
            return Task.CompletedTask;
        }
    }

    private sealed class ThrowingChannel : ISessionEndChannel
    {
        public Task PublishAsync(
            SessionEnd end,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("Channel down.");
    }

    private sealed class HangingChannel : ISessionEndChannel
    {
        // Ignores the token on purpose: the publisher must bound it anyway.
        public Task PublishAsync(
            SessionEnd end,
            CancellationToken cancellationToken
        ) => Task.Delay(Timeout.Infinite, CancellationToken.None);
    }

    private sealed class SessionEndCounts : IDisposable
    {
        private readonly MeterListener _listener = new();
        private int _failures;
        private int _timeouts;

        public int Failures => Volatile.Read(ref _failures);

        public int Timeouts => Volatile.Read(ref _timeouts);

        public SessionEndCounts()
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Authentication"
                    && instrument.Name.StartsWith(
                        "tasselli.session_end.",
                        StringComparison.Ordinal
                    )
                )
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (instrument, value, _, _) =>
                {
                    if (
                        instrument.Name
                        == "tasselli.session_end.channel_failures"
                    )
                    {
                        Interlocked.Add(ref _failures, (int)value);
                    }
                    else
                    {
                        Interlocked.Add(ref _timeouts, (int)value);
                    }
                }
            );
            _listener.Start();
        }

        public void Dispose() => _listener.Dispose();
    }
}

[CollectionDefinition("Session end meters", DisableParallelization = true)]
public sealed class SessionEndMeterCollection;
