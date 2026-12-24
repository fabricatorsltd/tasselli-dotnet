using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// IRequestRefusalObserver: what a host learns of a request that
// EvaluateEveryRequest refuses, and that the answer stays the same.
public sealed partial class SessionHttpTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ARefusedRequestIsReportedOnceForItsSessionAndEndpoint(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var refusals = new RefusalObserver();
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, extra: refusals.AddTo);
        Caller caller = await Caller.LoginAsync(host, profile);
        await AllowedAsync(caller);
        Assert.Empty(refusals.Seen);

        peer.Address = ZoneOutside;
        await DeniedAsync(caller);
        await DeniedAsync(caller);
        await DeniedAsync(caller);

        RequestRefusal refusal = Assert.Single(refusals.Seen);
        Assert.Equal(host.State.Base.Subject, refusal.Subject);
        Assert.Equal(
            Guid.Parse(
                caller
                    .Login.GetProperty("session")
                    .GetProperty("id")
                    .GetString()!
            ),
            refusal.SessionId
        );
        Assert.Null(refusal.Actor);
        Assert.Equal(AccessOutcome.Deny, refusal.Decision.Outcome);
        Assert.Equal(AccessReason.OutsideZone, refusal.Decision.Reason);
        Assert.Equal("refresh-deny", refusal.Decision.RuleId);
        Assert.False(refusal.Decision.Unavailable);
        Assert.Equal(RequestDenied, refusal.Code);
        Assert.Equal(403, refusal.Status);
        Assert.Equal(RequestMe, refusal.RoutePattern);
        Assert.Contains(RequestMe, refusal.Endpoint, StringComparison.Ordinal);
        Assert.Equal(host.State.Base.Clock.GetUtcNow(), refusal.OccurredAt);
        Assert.Equal(1, refusal.Count);
        Assert.DoesNotContain(
            ZoneOutside,
            JsonSerializer.Serialize(refusal),
            StringComparison.Ordinal
        );

        using HttpResponseMessage other = await caller.SendAsync(
            RequestEnvelope
        );
        Assert.Equal(HttpStatusCode.Forbidden, other.StatusCode);
        Assert.Equal(
            [RequestMe, RequestEnvelope],
            refusals.Seen.Select(item => item.RoutePattern)
        );
    }

    [Fact]
    public async Task AnUnavailablePolicyIsReportedApartFromARefusal()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var refusals = new RefusalObserver();
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, extra: refusals.AddTo);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;
        peer.OriginalFor = true;
        for (int request = 0; request < 2; request++)
        {
            Assert.Equal(
                ZoneUnavailable,
                await ErrorAsync(
                    await caller.SendAsync(RequestMe),
                    HttpStatusCode.ServiceUnavailable
                )
            );
        }
        peer.OriginalFor = false;
        await DeniedAsync(caller);

        Assert.Equal(
            [(503, ZoneUnavailable, true), (403, RequestDenied, false)],
            refusals.Seen.Select(item =>
                (item.Status, item.Code, item.Decision.Unavailable)
            )
        );
    }

    // The session is refused whatever the route answers, and a path that no
    // route matches is not in the report.
    [Fact]
    public async Task ARouteWithoutTheSessionAndAnUnknownPathAreReported()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var refusals = new RefusalObserver();
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, extra: refusals.AddTo);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        using HttpResponseMessage anonymous = await caller.SendAsync(
            RequestAnonymous
        );
        using HttpResponseMessage first = await caller.SendAsync("/unknown/1");
        using HttpResponseMessage second = await caller.SendAsync("/unknown/2");

        Assert.Equal(HttpStatusCode.OK, anonymous.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, first.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, second.StatusCode);
        Assert.Equal(
            [(RequestAnonymous, 403), (null, 403)],
            refusals.Seen.Select(item => (item.RoutePattern, item.Status))
        );
        Assert.Null(refusals.Seen.Last().Endpoint);
    }

    [Fact]
    public async Task ARefusedImpersonationIsReportedWithBothSubjects()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var refusals = new RefusalObserver();
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
        {
            ZoneServices(
                host,
                peer,
                ZoneRule(AccessOutcome.Deny),
                null,
                options => options.EvaluateEveryRequest = true
            )(services);
            refusals.AddTo(services);
        });
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        peer.Address = ZoneOutside;
        await DeniedAsync(caller);

        RequestRefusal refusal = Assert.Single(refusals.Seen);
        Assert.Equal(Target, refusal.Subject);
        Assert.Equal(host.State.Base.Subject, refusal.Actor);
    }

    // The decision asks for a factor, and the session has one.
    [Fact]
    public async Task ARequestThatGoesOnIsNotReported()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var refusals = new RefusalObserver();
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), more: services =>
        {
            ZoneServices(
                host,
                peer,
                ZoneRule(AccessOutcome.RequireMultiFactor),
                null,
                options => options.EvaluateEveryRequest = true
            )(services);
            refusals.AddTo(services);
        });
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        await AllowedAsync(caller);

        Assert.Empty(refusals.Seen);
    }

    [Theory]
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    public async Task WithoutTheObserverOrTheOptionNothingIsKept(
        bool registered,
        bool option,
        bool kept
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var refusals = new RefusalObserver();
        await using var host = new HttpFixture();
        await StartRequestAsync(
            host,
            peer,
            configure: options => options.EvaluateEveryRequest = option,
            extra: services =>
            {
                if (registered)
                {
                    refusals.AddTo(services);
                }
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        await (option ? DeniedAsync(caller) : AllowedAsync(caller));

        Assert.Equal(kept ? 1 : 0, refusals.Seen.Count);
        Type state = typeof(TasselliAccess).Assembly.GetType(
            "Tasselli.Authentication.AspNetCore.AccessGateState",
            true
        )!;
        Assert.Equal(
            kept,
            state
                .GetProperty(
                    "Refusals",
                    BindingFlags.Instance | BindingFlags.NonPublic
                )!
                .GetValue(host.App.Services.GetRequiredService(state))
                is not null
        );
    }

    // With the scopes validated or not, the start names the registration.
    [Theory]
    [InlineData(ServiceLifetime.Scoped, false)]
    [InlineData(ServiceLifetime.Scoped, true)]
    [InlineData(ServiceLifetime.Transient, false)]
    public async Task AnObserverThatIsNoSingletonFailsTheStart(
        ServiceLifetime lifetime,
        bool validateScopes
    )
    {
        await using var host = new AccessGateHost();

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(
                    AccessGateHost.Socket(),
                    services =>
                        services.Add(
                            new ServiceDescriptor(
                                typeof(IRequestRefusalObserver),
                                typeof(RefusalObserver),
                                lifetime
                            )
                        ),
                    validateScopes: validateScopes
                )
            );

        Assert.Equal(
            [
                "Register every IRequestRefusalObserver as a singleton: it lives as long as the host. Open a scope with IServiceScopeFactory for scoped services.",
            ],
            error.Failures
        );
    }

    // A StrongAuthenticationException that reached the session scheme would
    // turn the 403 into a 401.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnObserverThatThrowsChangesNoAnswerAndLeaksNothing(
        bool authentication
    )
    {
        const string secret = "ada@example.test from 203.0.113.50";
        AccessPeer peer = new() { Address = ZoneInside };
        using var logs = new AccessLogSink();
        var refusals = new RefusalObserver
        {
            Then = _ =>
                throw (
                    authentication
                        ? new StrongAuthenticationException(secret)
                        : new InvalidOperationException(secret)
                ),
        };
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, extra: services =>
        {
            refusals.AddTo(services);
            services.AddSingleton<ILoggerProvider>(logs);
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        await DeniedAsync(caller);
        await DeniedAsync(caller);

        Assert.Single(refusals.Seen);
        Assert.Equal(
            (
                LogLevel.Error,
                "The request refusal observer RefusalObserver failed ("
                    + (
                        authentication
                            ? nameof(StrongAuthenticationException)
                            : nameof(InvalidOperationException)
                    )
                    + "); the request was refused as without it."
            ),
            Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Error)
        );
        peer.Address = ZoneInside;
        await AllowedAsync(caller);
    }

    [Fact]
    public async Task AnObserverThatHangsStillLeavesTheRefusal()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var refusals = new RefusalObserver
        {
            Then = _ => new TaskCompletionSource().Task,
        };
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, extra: refusals.AddTo);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        await DeniedAsync(caller).WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Single(refusals.Seen);
    }

    // Who holds a stolen session must not end its report by hanging up.
    [Fact]
    public async Task AClientThatDisconnectsDoesNotCancelTheReport()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var disconnected = new CancellationTokenSource();
        var cancelled = new TaskCompletionSource<bool>();
        var refusals = new RefusalObserver
        {
            Then = async token =>
            {
                await disconnected.CancelAsync();
                cancelled.SetResult(token.IsCancellationRequested);
            },
        };
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, extra: services =>
        {
            refusals.AddTo(services);
            services.AddSingleton<IStartupFilter>(
                new FirstFilter(app =>
                    app.Use(
                        (http, call) =>
                        {
                            http.RequestAborted = disconnected.Token;
                            return call(http);
                        }
                    )
                )
            );
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        // The answer has nobody to go to: only the report matters.
        _ = await Record.ExceptionAsync(() => caller.SendAsync(RequestMe));

        Assert.False(await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(30)));
    }

    // The refusal carries no address; a host that captures it finds it in the
    // access context of the request.
    [Fact]
    public async Task AnObserverReadsTheAddressFromTheAccessContext()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        IAccessContextAccessor? accessor = null;
        string? address = null;
        var refusals = new RefusalObserver
        {
            Then = _ =>
            {
                address = accessor!.Current?.IpAddress;
                return Task.CompletedTask;
            },
        };
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, extra: services =>
        {
            refusals.AddTo(services);
            services.AddTasselliAccessContext(options =>
                options.CaptureIpAddress = true
            );
            services.AddSingleton<IStartupFilter>(
                new FirstFilter(app => app.UseTasselliAccessContext())
            );
        });
        accessor =
            host.App.Services.GetRequiredService<IAccessContextAccessor>();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        await DeniedAsync(caller);

        Assert.Equal(ZoneOutside, address);
    }

    private sealed class RefusalObserver : IRequestRefusalObserver
    {
        public ConcurrentQueue<RequestRefusal> Seen { get; } = new();

        public Func<CancellationToken, Task>? Then { get; init; }

        public void AddTo(IServiceCollection services) =>
            services.AddSingleton<IRequestRefusalObserver>(this);

        public Task OnRequestRefusedAsync(
            RequestRefusal refusal,
            CancellationToken cancellationToken
        )
        {
            Seen.Enqueue(refusal);
            return Then?.Invoke(cancellationToken) ?? Task.CompletedTask;
        }
    }

    // Runs before the pipeline of the host, after the peer is set.
    private sealed class FirstFilter(Action<IApplicationBuilder> first)
        : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) =>
            app =>
            {
                first(app);
                next(app);
            };
    }
}
