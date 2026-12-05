using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    private const string LegacyHeader = "X-Identity-Step-Up";

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task StepUpHeaderIsRedeemedOnceAndOnlyAfterAuthorization(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartAssuranceAsync(host);
        Caller caller = await OldSessionAsync(host, profile);
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/assurance/primary", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        string proof = await StepUpAsync(caller);

        // A permission denial, an endpoint without assurance and an
        // insufficient proof all leave the proof unconsumed.
        using (
            HttpResponseMessage denied = await caller.SendAsync(
                "/assurance/denied",
                new { },
                (StepUpHeader, proof)
            )
        )
        {
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        }
        using (
            HttpResponseMessage plain = await caller.SendAsync(
                "/assurance/plain",
                new { },
                (StepUpHeader, proof)
            )
        )
        {
            plain.EnsureSuccessStatusCode();
        }
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/assurance/mfa",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );

        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/assurance/primary",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/assurance/primary",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Fact]
    public async Task AProofOlderThanTheEndpointAgeIsNotConsumed()
    {
        await using var host = new HttpFixture();
        await StartAssuranceAsync(host);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        string proof = await StepUpAsync(caller);
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(20));

        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/assurance/ten-seconds",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/assurance/primary",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
    }

    [Fact]
    public async Task LegacyHeaderIsIgnoredAndOneProofIsAllowed()
    {
        await using var host = new HttpFixture();
        await StartAssuranceAsync(host);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        string proof = await StepUpAsync(caller);
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/assurance/primary",
                    new { },
                    (LegacyHeader, proof)
                ),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/assurance/accept",
                    new { },
                    (StepUpHeader, proof),
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/assurance/primary",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
    }

    [Fact]
    public async Task GroupAndEndpointConventionsFoldIntoOneRedemption()
    {
        await using var host = new HttpFixture();
        await StartAssuranceAsync(host);
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        await caller.RefreshAsync();
        using (
            HttpResponseMessage elevated = await caller.SendAsync(
                "/auth/session/native/elevate",
                new { proof = await StepUpAsync(caller) }
            )
        )
        {
            elevated.EnsureSuccessStatusCode();
        }

        // The session is too old for both; the group alone accepts the
        // elevation, the endpoint entry (1 minute, no elevation) does not.
        using (
            HttpResponseMessage group = await caller.SendAsync(
                "/assurance/group/open",
                new { }
            )
        )
        {
            group.EnsureSuccessStatusCode();
        }
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/assurance/group/folded", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/assurance/group/folded",
                    new { },
                    (StepUpHeader, await StepUpAsync(caller))
                )
            )
        );
    }

    [Fact]
    public async Task AssuranceComposesWithPermissionAndRestrictedSession()
    {
        await using var host = new HttpFixture();
        await StartAssuranceAsync(host);
        host.State.Principals.Restriction = EnrollmentOnly;
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/assurance/chain", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        string proof = await ProofAsync(
            await caller.SendAsync("/assurance/step-up", new { })
        );

        using (
            HttpResponseMessage denied = await caller.SendAsync(
                "/assurance/chain-denied",
                new { },
                (StepUpHeader, proof)
            )
        )
        {
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        }
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/assurance/chain",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
        using HttpResponseMessage blocked = await caller.SendAsync(
            "/assurance/primary",
            new { },
            (StepUpHeader, proof)
        );
        Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);
    }

    [Fact]
    public async Task OverlayReachesAHostActorSetByAFilterAndMvcActions()
    {
        await using var host = new HttpFixture();
        await StartAssuranceAsync(host);
        Caller caller = await OldSessionAsync(host, SessionProfile.Browser);

        // The filter sets an example product-style host actor from the session; the
        // handler's own check sees the redeemed proof on it.
        using (
            HttpResponseMessage response = await caller.SendAsync(
                "/assurance/filter",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }
        using (
            HttpResponseMessage response = await caller.SendAsync(
                "/assurance/filter",
                new { },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            response.EnsureSuccessStatusCode();
        }

        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/assurance/mvc", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/assurance/mvc",
                    new { },
                    (StepUpHeader, await StepUpAsync(caller))
                )
            )
        );
    }

    [Fact]
    public async Task AnotherSchemeOnAMixedPolicyIsUnauthorized()
    {
        await using var host = new HttpFixture();
        await StartAssuranceAsync(host);
        Assert.Equal(
            "Authentication.Unauthorized",
            await EnvelopeAsync(
                await host.SendAsync(
                    "/assurance/mixed",
                    new { },
                    headers: [(OtherScheme.Header, "user-1")]
                ),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task CustomDenialWriterIsUsed()
    {
        await using var host = new HttpFixture();
        await StartAssuranceAsync(host, options => options.WriteDenial = (
                http,
                error,
                status
            ) =>
            {
                http.Response.StatusCode = status;
                return http.Response.WriteAsJsonAsync(
                    new { code = error.Code, custom = true }
                );
            });
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        using HttpResponseMessage response = await caller.SendAsync(
            "/assurance/primary",
            new { }
        );
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            json.RootElement.GetProperty("code").GetString()
        );
        Assert.True(json.RootElement.GetProperty("custom").GetBoolean());
    }

    [Fact]
    public async Task AssuranceEndpointsRequireTheRegistration()
    {
        await using var host = new HttpFixture();
        await host.StartAsync(map: app =>
            app.MapPost("/assurance/primary", StepUpSeen)
                .RequireTasselliAssurance(
                    AuthenticationAssurance.Primary,
                    TimeSpan.FromMinutes(5)
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                caller.SendAsync("/assurance/primary", new { })
            );
        Assert.Contains("AddTasselliAssurance", error.Message);
    }

    [Fact]
    public void AssuranceOptionsRejectInvalidHeaders()
    {
        Assert.True(new TasselliAssuranceOptions().IsValid());
        Assert.False(
            new TasselliAssuranceOptions { StepUpHeader = "" }.IsValid()
        );
        Assert.False(
            new TasselliAssuranceOptions
            {
                StepUpHeader = "X-Step Up",
            }.IsValid()
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RouteGroupProbe().RequireTasselliAssurance(
                AuthenticationAssurance.Recovery,
                TimeSpan.FromMinutes(5)
            )
        );
    }

    private static async Task<string?> StepUpSeenAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.GetProperty("stepUp").GetString();
        }
    }

    private sealed class RouteGroupProbe : IEndpointConventionBuilder
    {
        public void Add(Action<EndpointBuilder> convention) { }
    }
}
