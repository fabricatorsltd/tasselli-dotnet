using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

public sealed class PostLoginHookTests
{
    [Fact]
    public async Task HookRunsOnceForAHostLoginWithoutSetAndNotOnTheReplay()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var hook = new RecordingHook();
        InteractiveSessionService sessions = Sessions(f, new(), hook);
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        string requestId = InteractiveSessionService.NewRequestId();

        SessionGrant first = await sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            requestId,
            client,
            null
        );
        SessionGrant replay = await sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            requestId,
            client,
            null
        );

        Assert.False(first.Replayed);
        Assert.True(replay.Replayed);
        Assert.Equal(first.Session.Id, replay.Session.Id);
        PostLoginContext context = Assert.Single(hook.Calls);
        Assert.Equal(first.Session.Id, context.Session.Id);
        Assert.Equal(LoginMethods.None, context.Method);
        Assert.False(context.SecondFactor);
        Assert.Null(context.ProductContext);
    }

    [Fact]
    public async Task SetValuesReachTheHookAndApplyToOneLoginOnly()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var hook = new RecordingHook();
        var flow = new LoginFlowScope();
        InteractiveSessionService sessions = Sessions(f, flow, hook);
        using var product = JsonDocument.Parse("""{"invite":"abc"}""");
        flow.Set(
            LoginMethods.EmailLink,
            secondFactor: true,
            emailLinkLogin: "alice@example.com",
            productContext: product.RootElement.Clone()
        );

        await LoginAsync(f, sessions);
        await LoginAsync(f, sessions);

        Assert.Equal(2, hook.Calls.Count);
        PostLoginContext first = hook.Calls.First();
        Assert.Equal(LoginMethods.EmailLink, first.Method);
        Assert.True(first.SecondFactor);
        Assert.Equal("alice@example.com", first.EmailLinkLogin);
        Assert.Equal(
            "abc",
            first.ProductContext!.Value.GetProperty("invite").GetString()
        );
        PostLoginContext second = hook.Calls.Last();
        Assert.Equal(LoginMethods.None, second.Method);
        Assert.Null(second.ProductContext);
        Assert.Equal(LoginMethods.None, flow.Method);
    }

    [Fact]
    public async Task ThrowingAndCancelledHooksAreCountedAndTheLoginSucceeds()
    {
        long failures = 0;
        using MeterListener listener = Listen(
            "tasselli.post_login.failures",
            value => Interlocked.Add(ref failures, value)
        );
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var after = new RecordingHook();
        using var cancel = new CancellationTokenSource();
        InteractiveSessionService sessions = Sessions(
            f,
            new(),
            new ThrowingHook(),
            new CancellingHook(cancel),
            after
        );
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);

        SessionGrant grant = await sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null,
            cancel.Token
        );

        Assert.Equal(2, Interlocked.Read(ref failures));
        Assert.Single(after.Calls);
        SessionIdentity identity = await sessions.AuthenticateAsync(
            grant.AccessToken,
            f.Client(grant)
        );
        Assert.Equal(grant.Session.Id, identity.Session.Id);
    }

    [Fact]
    public async Task RolesGrantedByTheHookApplyFromTheNextRequest()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var hook = new RecordingHook(_ => f.Principals.Roles = ["invited"]);
        InteractiveSessionService sessions = Sessions(f, new(), hook);

        SessionGrant grant = await LoginAsync(f, sessions);

        SessionIdentity identity = await sessions.AuthenticateAsync(
            grant.AccessToken,
            f.Client(grant)
        );
        Assert.Equal("invited", Assert.Single(identity.Roles));
    }

    [Fact]
    public void ReplayedIsNeverStoredOrReadFromAStoredGrant()
    {
        var state = new SessionState(
            Guid.NewGuid(),
            "test-product",
            SessionProfile.Browser,
            "browser",
            "hash",
            new(
                new("cloud", TestUserIds.Of("user-1")),
                StrongAuthenticationMethods.Primary,
                AuthenticationAssurance.Primary,
                DateTimeOffset.UnixEpoch,
                0,
                0
            ),
            DateTimeOffset.UnixEpoch,
            DateTimeOffset.UnixEpoch.AddDays(1),
            DateTimeOffset.UnixEpoch.AddDays(1),
            null
        );
        var grant = new SessionGrant(
            "a",
            "r",
            "b",
            DateTimeOffset.UnixEpoch,
            DateTimeOffset.UnixEpoch,
            state
        )
        {
            Replayed = true,
        };

        string json = JsonSerializer.Serialize(grant);
        SessionGrant forged = JsonSerializer.Deserialize<SessionGrant>(
            json.Replace(
                "\"AccessToken\"",
                "\"Replayed\":true,\"AccessToken\"",
                StringComparison.Ordinal
            )
        )!;

        Assert.DoesNotContain("Replayed", json, StringComparison.Ordinal);
        Assert.False(forged.Replayed);
    }

    [Fact]
    public async Task ContainerResolvesTheHookConstructorWithValidateOnBuild()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var hook = new RecordingHook();
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(f.Base.Clock);
        services.AddSingleton<IInteractiveSessionStore>(f.Base.Store);
        services.AddSingleton<ISessionPrincipalSource>(f.Principals);
        services.AddSingleton<IPostLoginHook>(hook);
        services.AddInteractiveSessions(options =>
        {
            options.Authority = "cloud";
            options.ApplicationId = "test-product";
        });
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            }
        );
        using IServiceScope scope = provider.CreateScope();
        scope
            .ServiceProvider.GetRequiredService<LoginFlowScope>()
            .Set(LoginMethods.Password);

        await LoginAsync(
            f,
            scope.ServiceProvider.GetRequiredService<InteractiveSessionService>()
        );

        Assert.Equal(LoginMethods.Password, Assert.Single(hook.Calls).Method);
    }

    internal static MeterListener Listen(string name, Action<long> record)
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meters) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Authentication"
                    && instrument.Name == name
                )
                {
                    meters.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) => record(value)
        );
        listener.Start();
        return listener;
    }

    private static InteractiveSessionService Sessions(
        SessionFixture f,
        LoginFlowScope flow,
        params IPostLoginHook[] hooks
    ) =>
        new(
            f.Base.Store,
            f.Principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock,
            hooks,
            flow
        );

    private static async Task<SessionGrant> LoginAsync(
        SessionFixture f,
        InteractiveSessionService sessions
    )
    {
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        return await sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null
        );
    }

    internal sealed class RecordingHook(Action<PostLoginContext>? action = null)
        : IPostLoginHook
    {
        public ConcurrentQueue<PostLoginContext> Calls { get; } = new();

        public Task OnLoginAsync(
            PostLoginContext context,
            CancellationToken cancellationToken
        )
        {
            Calls.Enqueue(context);
            action?.Invoke(context);
            return Task.CompletedTask;
        }
    }

    private sealed class ThrowingHook : IPostLoginHook
    {
        public Task OnLoginAsync(
            PostLoginContext context,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("product failure");
    }

    // The request is aborted after the session committed.
    private sealed class CancellingHook(CancellationTokenSource cancel)
        : IPostLoginHook
    {
        public async Task OnLoginAsync(
            PostLoginContext context,
            CancellationToken cancellationToken
        )
        {
            await cancel.CancelAsync();
            cancellationToken.ThrowIfCancellationRequested();
        }
    }
}
