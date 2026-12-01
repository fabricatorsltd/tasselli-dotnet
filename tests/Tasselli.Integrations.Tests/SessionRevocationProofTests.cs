using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// Negative paths of the revocation step-up proof.
public sealed partial class SessionHttpTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ARevocationThatLosesTheProofRaceAnswersConflict(
        SessionProfile profile
    )
    {
        var race = new ProofRace();
        await using var host = new HttpFixture();
        await host.StartAsync(services: services =>
            services.AddSingleton(_ =>
                ProofRaceStore.Create(host.State.Base.Store, race)
            )
        );
        Caller first = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller caller = await Caller.LoginAsync(host, profile);
        string prefix = "/auth/session/" + caller.Path;
        await AgeAsync(host, caller);

        foreach (
            string route in new[]
            {
                "/revoke/" + SessionId(first.Login),
                "/revoke-others",
                "/revoke-all",
            }
        )
        {
            // The commit that spends the proof loses its compare-and-set,
            // as when another request redeemed the same proof first.
            race.Armed = true;
            Assert.Equal(
                (HttpStatusCode.Conflict, "Authentication.Conflict"),
                await CodeAsync(
                    caller.SendAsync(
                        prefix + route,
                        new { },
                        (StepUpHeader, await StepUpAsync(caller))
                    )
                )
            );
            Assert.False(race.Armed);
            Assert.Equal(
                HttpStatusCode.NoContent,
                await StatusAsync(
                    caller.SendAsync(
                        prefix + route,
                        new { },
                        (StepUpHeader, await StepUpAsync(caller))
                    )
                )
            );
        }
    }

    [Fact]
    public async Task TwoRevocationsWithOneProofRevokeOnce()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        Caller first = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller second = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await AgeAsync(host, caller);
        string proof = await StepUpAsync(caller);

        (HttpStatusCode, string?)[] results = await Task.WhenAll(
            new[] { first, second }.Select(target =>
                OutcomeAsync(
                    caller.SendAsync(
                        "/auth/session/native/revoke/"
                            + SessionId(target.Login),
                        new { },
                        (StepUpHeader, proof)
                    )
                )
            )
        );

        Assert.Single(results, result =>
            result.Item1 == HttpStatusCode.NoContent
        );
        Assert.Single(results, result =>
            result
                is
                    (HttpStatusCode.Conflict, "Authentication.Conflict")
                    or
                    (HttpStatusCode.BadRequest, "Authentication.InvalidProof")
        );
    }

    [Fact]
    public async Task AProofBelowTheRevocationPolicyIsSpentAndRefused()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        host.State.Principals.Policy = host.State.Principals.Policy with
        {
            Revocation = new(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(10)
            ),
        };
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await AgeAsync(host, caller);
        // A Primary proof meets the host step-up policy, not this one.
        string proof = await StepUpAsync(caller);
        Assert.Equal(
            (HttpStatusCode.Unauthorized, "Authentication.StepUpRequired"),
            await CodeAsync(
                caller.SendAsync(
                    "/auth/session/native/revoke-others",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
        Assert.Equal(
            (HttpStatusCode.BadRequest, "Authentication.InvalidProof"),
            await CodeAsync(
                caller.SendAsync(
                    "/auth/session/native/revoke-others",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
    }

    [Fact]
    public async Task AnExpiredOrMalformedProofIsRefusedAndAGoodOneIsKept()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await AgeAsync(host, caller);
        string route = "/auth/session/native/revoke-others";

        string expired = await StepUpAsync(caller);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(
            (HttpStatusCode.BadRequest, "Authentication.InvalidProof"),
            await CodeAsync(
                caller.SendAsync(route, new { }, (StepUpHeader, expired))
            )
        );

        string proof = await StepUpAsync(caller);
        foreach (
            (string Name, string Value)[] headers in new[]
            {
                [(StepUpHeader, proof), (StepUpHeader, proof)],
                new[] { (StepUpHeader, " ") },
            }
        )
        {
            Assert.Equal(
                (HttpStatusCode.BadRequest, "Authentication.InvalidInput"),
                await CodeAsync(caller.SendAsync(route, new { }, headers))
            );
        }
        Assert.Equal(
            HttpStatusCode.NoContent,
            await StatusAsync(
                caller.SendAsync(route, new { }, (StepUpHeader, proof))
            )
        );
    }

    [Fact]
    public async Task TheRevocationRoutesReadTheConfiguredStepUpHeader()
    {
        await using var host = new HttpFixture();
        await host.StartAsync(services: services =>
            services.AddTasselliAssurance(options =>
                options.StepUpHeader = "X-Product-Step-Up"
            )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await AgeAsync(host, caller);
        string proof = await StepUpAsync(caller);
        string route = "/auth/session/native/revoke-others";

        Assert.Equal(
            (HttpStatusCode.Unauthorized, "Authentication.StepUpRequired"),
            await CodeAsync(
                caller.SendAsync(route, new { }, (StepUpHeader, proof))
            )
        );
        Assert.Equal(
            HttpStatusCode.NoContent,
            await StatusAsync(
                caller.SendAsync(route, new { }, ("X-Product-Step-Up", proof))
            )
        );
    }

    [Fact]
    public async Task ABrowserRevocationWithoutCsrfLeavesTheProofUnspent()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        var browser = new Browser(host);
        await browser.BeginAsync();
        await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        await browser.JsonAsync(
            "/auth/session/browser/refresh",
            new { requestId = InteractiveSessionService.NewRequestId() }
        );
        string proof;
        using (
            HttpResponseMessage minted = await browser.SendAsync(
                "/fixture/step-up",
                new { }
            )
        )
        {
            minted.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await minted.Content.ReadAsStringAsync()
            );
            proof = json.RootElement.GetProperty("token").GetString()!;
        }

        using (
            HttpResponseMessage forged = await browser.SendAsync(
                "/auth/session/browser/revoke-others",
                new { },
                csrf: false,
                headers: [(StepUpHeader, proof)]
            )
        )
        {
            Assert.False(forged.IsSuccessStatusCode);
        }
        using HttpResponseMessage revoked = await browser.SendAsync(
            "/auth/session/browser/revoke-others",
            new { },
            headers: [(StepUpHeader, proof)]
        );
        Assert.Equal(HttpStatusCode.NoContent, revoked.StatusCode);
    }

    private static async Task AgeAsync(HttpFixture host, Caller caller)
    {
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        await caller.RefreshAsync();
    }

    private static async Task<(HttpStatusCode, string?)> OutcomeAsync(
        Task<HttpResponseMessage> request
    )
    {
        using HttpResponseMessage response = await request;
        string body = await response.Content.ReadAsStringAsync();
        return (
            response.StatusCode,
            body.Length == 0
                ? null
                : JsonDocument
                    .Parse(body)
                    .RootElement.GetProperty("code")
                    .GetString()
        );
    }

    // Forwards every call to the store; while armed, the next commit that
    // spends a proof reports a lost compare-and-set and writes nothing.
    // Not sealed: DispatchProxy derives from it.
    public class ProofRaceStore : DispatchProxy
    {
        private IStrongAuthenticationStore _inner = null!;
        private ProofRace _race = null!;

        public static IStrongAuthenticationStore Create(
            IStrongAuthenticationStore inner,
            object race
        )
        {
            IStrongAuthenticationStore proxy = Create<
                IStrongAuthenticationStore,
                ProofRaceStore
            >();
            var self = (ProofRaceStore)(object)proxy;
            self._inner = inner;
            self._race = (ProofRace)race;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (
                method?.Name
                    == nameof(IStrongAuthenticationStore.TryCommitAsync)
                && _race.Armed
                && args?[0]
                    is AuthenticationCommit
                    {
                        EventCode: "Authentication.ProofRedeemed",
                    }
            )
            {
                _race.Armed = false;
                return Task.FromResult(false);
            }
            try
            {
                return method!.Invoke(_inner, args);
            }
            catch (TargetInvocationException error)
                when (error.InnerException is not null)
            {
                throw error.InnerException;
            }
        }
    }

    private sealed class ProofRace
    {
        public bool Armed { get; set; }
    }
}
