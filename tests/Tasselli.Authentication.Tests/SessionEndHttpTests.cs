using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// session.endsAt and serverTime of /state. Each limit is proven through the
// routes: one tick before endsAt the session refreshes and reads its state,
// at endsAt both are refused.
public sealed partial class SessionHttpTests
{
    private const string ClientExpired = "Authentication.ClientRejected";
    private const string SignInTooOld =
        "Authentication.ReauthenticationRequired";

    private static readonly TimeSpan Tick = TimeSpan.FromTicks(1);

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task TheStateEndsAtTheAbsoluteExpiry(SessionProfile profile)
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), options =>
            options.SessionMaximumAuthenticationAge = TimeSpan.FromDays(90)
        );
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        Caller caller = await Caller.LoginAsync(host, profile);

        await EndsAsync(
            host,
            caller,
            started + TimeSpan.FromDays(30),
            ClientExpired
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task TheStateEndsAtTheMaximumAgeOfTheSignIn(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), options =>
            options.SessionMaximumAuthenticationAge = TimeSpan.FromHours(1)
        );
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        Caller caller = await Caller.LoginAsync(host, profile);

        await EndsAsync(
            host,
            caller,
            started + TimeSpan.FromHours(1) + Tick,
            SignInTooOld
        );
    }

    [Fact]
    public async Task TheStateEndsAtTheExpiryOfARestriction()
    {
        await using var host = new HttpFixture();
        IdentityFactsSource facts = Admitted(host);
        Restrict(host, facts, EnrollmentOnly);
        await StartIdentityAsync(host, facts);
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        await EndsAsync(
            host,
            caller,
            started + EnrollmentOnly.MaximumLifetime,
            ClientExpired
        );
    }

    [Fact]
    public async Task TheStateEndsAtTheAgeOfThePolicyARestrictionCarries()
    {
        await using var host = new HttpFixture();
        IdentityFactsSource facts = Admitted(host);
        Restrict(host, facts, Carrying(TimeSpan.FromMinutes(7)));
        await StartIdentityAsync(host, facts);
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        await EndsAsync(
            host,
            caller,
            started + TimeSpan.FromMinutes(7) + Tick,
            SignInTooOld
        );
    }

    // A host with its own principal source sets the age in the policy it
    // returns, not in the options.
    [Fact]
    public async Task TheStateEndsAtTheAgeOfThePolicyOfTheHost()
    {
        await using var host = new HttpFixture();
        host.State.Principals.Policy = host.State.Principals.Policy with
        {
            MaximumAuthenticationAge = TimeSpan.FromMinutes(20),
        };
        await StartIdentityAsync(host, Admitted(host), more: services =>
            services.AddSingleton<ISessionPrincipalSource>(
                host.State.Principals
            )
        );
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        await EndsAsync(
            host,
            caller,
            started + TimeSpan.FromMinutes(20) + Tick,
            SignInTooOld
        );
    }

    [Fact]
    public async Task TheStateOfAnImpersonationEndsWithItsGrant()
    {
        await using var host = new HttpFixture();
        var authorizer = new Authorizer();
        await StartImpersonationAsync(host, authorizer);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        Assert.Equal(
            started + TimeSpan.FromHours(1),
            Ends(await ReadStateAsync(caller))
        );

        // A refresh that renews a shorter grant brings the end forward.
        authorizer.Lifetime = TimeSpan.FromMinutes(20);
        await caller.RefreshAsync();

        await EndsAsync(
            host,
            caller,
            started + TimeSpan.FromMinutes(20),
            ClientExpired
        );
    }

    // The session on the target carries the time the staff member signed in.
    [Fact]
    public async Task TheStateOfAnImpersonationEndsAtTheAgeOfTheStaffSignIn()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer(), options =>
            options.SessionMaximumAuthenticationAge = TimeSpan.FromMinutes(30)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        DateTimeOffset signedIn = host.State.Base.Clock.GetUtcNow();
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(4));
        caller.Adopt(
            await ValueAsync(
                await caller.SendAsync(
                    Impersonation + caller.Path,
                    Start("user-2")
                )
            )
        );

        await EndsAsync(
            host,
            caller,
            signedIn + TimeSpan.FromMinutes(30) + Tick,
            SignInTooOld
        );
    }

    [Fact]
    public async Task OnlyANewSignInMovesTheEndOfTheState()
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), options =>
        {
            options.SessionMaximumAuthenticationAge = TimeSpan.FromHours(1);
            options.ElevationLifetime = TimeSpan.FromMinutes(5);
        });
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host, caller);
        host.State.Base.Clock.Advance();

        // The proof opens an elevation window and leaves the sign-in as old
        // as it was, as a refresh does.
        await ElevateAsync(caller, await PasskeyStepUpAsync(caller, device));
        await caller.RefreshAsync();
        JsonElement state = await ReadStateAsync(caller);
        Assert.Equal(
            JsonValueKind.Object,
            state.GetProperty("session").GetProperty("elevation").ValueKind
        );
        Assert.Equal(started + TimeSpan.FromHours(1) + Tick, Ends(state));

        host.State.Base.Clock.Advance();
        Caller again = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        Assert.Equal(
            host.State.Base.Clock.GetUtcNow() + TimeSpan.FromHours(1) + Tick,
            Ends(await ReadStateAsync(again))
        );
    }

    // The restricted session keeps its 10 minute cap after the lift.
    [Theory]
    [InlineData(8, SignInTooOld)]
    [InlineData(60, ClientExpired)]
    public async Task ALiftedRestrictionMovesTheEndToTheLimitsThatStay(
        int optionsMinutes,
        string refusal
    )
    {
        await using var host = new HttpFixture();
        IdentityFactsSource facts = Admitted(host);
        AuthenticationPrincipalFacts free = facts.Principals[
            host.State.Base.Subject
        ];
        Restrict(host, facts, Carrying(TimeSpan.FromMinutes(7)));
        await StartIdentityAsync(host, facts, options =>
            options.SessionMaximumAuthenticationAge = TimeSpan.FromMinutes(
                optionsMinutes
            )
        );
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        Assert.Equal(
            started + TimeSpan.FromMinutes(7) + Tick,
            Ends(await ReadStateAsync(caller))
        );

        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        facts.Principals[host.State.Base.Subject] = free;
        using HttpResponseMessage lifted = await caller.SendAsync(
            "/restricted/lift",
            new { }
        );
        Assert.Equal("true", await lifted.Content.ReadAsStringAsync());

        await EndsAsync(
            host,
            caller,
            optionsMinutes == 8
                ? started + TimeSpan.FromMinutes(8) + Tick
                : started + EnrollmentOnly.MaximumLifetime,
            refusal
        );
    }

    [Fact]
    public async Task APasswordChangeLeavesTheEndOfTheSessionThatSurvives()
    {
        await using LoginHost host = await LoginHost.StartAsync(options =>
            options.SessionMaximumAuthenticationAge = TimeSpan.FromHours(1)
        );
        await host.SeedAsync();
        DateTimeOffset started = host.F.Clock.GetUtcNow();
        LoginClient kept = await host.ClientAsync(SessionProfile.Native);
        kept.Remember(await LoginHost.ValueAsync(await kept.LoginAsync()));
        LoginClient other = await host.ClientAsync(SessionProfile.Native);
        other.Remember(await LoginHost.ValueAsync(await other.LoginAsync()));
        host.F.Clock.Advance(TimeSpan.FromMinutes(1));

        JsonElement changed = await LoginHost.ValueAsync(
            await kept.PostAsync(
                Identity + "/password",
                new
                {
                    currentPassword = PasswordFixture.Password,
                    newPassword = "Brand New Passphrase 1",
                }
            )
        );

        Assert.True(changed.GetProperty("otherSessionsRevoked").GetBoolean());
        Assert.Equal(
            started + TimeSpan.FromHours(1) + Tick,
            Ends(
                await LoginHost.ValueAsync(
                    await kept.SendAsync(Identity + "/state")
                )
            )
        );
        using HttpResponseMessage revoked = await other.SendAsync(
            Identity + "/state"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, revoked.StatusCode);
    }

    // The store of this package never writes a restriction that ends before
    // the session; the contract lets another store do it.
    [Fact]
    public async Task TheStateEndsAtARestrictionShorterThanTheSession()
    {
        await using var host = new HttpFixture();
        IdentityFactsSource facts = Admitted(host);
        Restrict(host, facts, EnrollmentOnly);
        await StartIdentityAsync(host, facts, more: services =>
            services.AddSingleton(_ =>
                ShortRestrictionStore.Create(host.State.Base.Store)
            )
        );
        DateTimeOffset expected =
            host.State.Base.Clock.GetUtcNow() + ShortRestrictionStore.Lifetime;
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        host.State.Base.Clock.Advance(ShortRestrictionStore.Lifetime - Tick);
        JsonElement state = await ReadStateAsync(caller);
        Assert.Equal(expected, Ends(state));
        Assert.True(
            expected
                < state
                    .GetProperty("session")
                    .GetProperty("absoluteExpiresAt")
                    .GetDateTimeOffset()
        );

        host.State.Base.Clock.Advance(Tick);
        using HttpResponseMessage refused = await caller.SendAsync(
            Identity + "/state"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
    }

    // An identity a host builds itself is judged under the options and the
    // policy a product restriction carries.
    [Theory]
    [InlineData(40, null, null, 20)]
    [InlineData(10, null, null, 10)]
    [InlineData(40, 5, null, 5)]
    [InlineData(40, null, 7, 7)]
    [InlineData(40, null, 30, 20)]
    public async Task AnIdentityOfTheHostEndsUnderTheOptions(
        int absoluteMinutes,
        int? restrictionMinutes,
        int? carriedMinutes,
        int expectedMinutes
    )
    {
        await using var host = new HttpFixture();
        IdentityFactsSource facts = Admitted(host);
        if (carriedMinutes is { } carried)
        {
            Restrict(host, facts, Carrying(TimeSpan.FromMinutes(carried)));
        }
        await StartIdentityAsync(host, facts, options =>
            options.SessionMaximumAuthenticationAge = TimeSpan.FromMinutes(20)
        );
        DateTimeOffset now = host.State.Base.Clock.GetUtcNow();
        var session = new SessionState(
            Guid.NewGuid(),
            "test-product",
            SessionProfile.Native,
            "ios",
            "binding",
            new(
                host.State.Base.Subject,
                StrongAuthenticationMethods.Primary,
                AuthenticationAssurance.Primary,
                now,
                0,
                0
            ),
            now,
            now.AddMinutes(absoluteMinutes),
            now.AddMinutes(absoluteMinutes),
            null
        )
        {
            Restriction = restrictionMinutes is { } minutes
                ? new(
                    SessionRestrictionKind.EnrollmentOnly,
                    now.AddMinutes(minutes)
                )
                : null,
        };
        await using AsyncServiceScope scope =
            host.App.Services.CreateAsyncScope();

        AuthenticationStateV2 state = await scope
            .ServiceProvider.GetRequiredService<AuthenticationStateService>()
            .ReadAsync(new(session, []), null);

        DateTimeOffset expected = now.AddMinutes(expectedMinutes);
        Assert.Equal(
            expectedMinutes is 20 or 7 ? expected + Tick : expected,
            state.Session.EndsAt
        );
        Assert.Equal(now, state.ServerTime);
    }

    private static SessionRestrictionPolicy Carrying(TimeSpan age) =>
        EnrollmentOnly with
        {
            Policy = new(
                AuthenticationAssurance.Primary,
                StrongAuthenticationMethods.Primary,
                age
            ),
        };

    private static void Restrict(
        HttpFixture host,
        IdentityFactsSource facts,
        SessionRestrictionPolicy restriction
    ) =>
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = restriction,
        };

    private static async Task<JsonElement> ReadStateAsync(Caller caller) =>
        await ValueAsync(await caller.SendAsync(Identity + "/state"));

    private static DateTimeOffset Ends(JsonElement state) =>
        state.GetProperty("session").GetProperty("endsAt").GetDateTimeOffset();

    private static async Task EndsAsync(
        HttpFixture host,
        Caller caller,
        DateTimeOffset expected,
        string refusal
    )
    {
        StrongAuthenticationTests.TestClock clock = host.State.Base.Clock;
        Assert.Equal(expected, Ends(await ReadStateAsync(caller)));
        // The session never idles, so only the end under test can refuse it.
        while (expected - clock.GetUtcNow() > TimeSpan.FromDays(10))
        {
            clock.Advance(TimeSpan.FromDays(10));
            await caller.ReturnAsync();
            await caller.RefreshAsync();
        }

        clock.Advance(expected - Tick - clock.GetUtcNow());
        await caller.ReturnAsync();
        await caller.RefreshAsync();
        JsonElement last = await ReadStateAsync(caller);
        Assert.Equal(expected, Ends(last));
        Assert.Equal(
            expected - Tick,
            last.GetProperty("serverTime").GetDateTimeOffset()
        );

        clock.Advance(Tick);
        using HttpResponseMessage state = await caller.SendAsync(
            Identity + "/state"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, state.StatusCode);
        using HttpResponseMessage refresh = await caller.SendRefreshAsync();
        Assert.Contains(refusal, await refresh.Content.ReadAsStringAsync());
    }

    // Forwards every call to the store and ends the restriction of a session
    // it reads earlier. Not sealed: DispatchProxy derives from it.
    public class ShortRestrictionStore : DispatchProxy
    {
        public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(3);

        private IInteractiveSessionStore _inner = null!;

        public static IInteractiveSessionStore Create(
            IInteractiveSessionStore inner
        )
        {
            IInteractiveSessionStore proxy = Create<
                IInteractiveSessionStore,
                ShortRestrictionStore
            >();
            ((ShortRestrictionStore)(object)proxy)._inner = inner;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            object? result = method!.Invoke(_inner, args);
            return
                method.Name == nameof(IInteractiveSessionStore.ReadSessionAsync)
                ? ShortenAsync((Task<SessionState?>)result!)
                : result;
        }

        private static async Task<SessionState?> ShortenAsync(
            Task<SessionState?> read
        ) =>
            await read is { Restriction: { } restriction } state
                ? state with
                {
                    Restriction = restriction with
                    {
                        ExpiresAt = state.CreatedAt + Lifetime,
                    },
                }
                : null;
    }
}
