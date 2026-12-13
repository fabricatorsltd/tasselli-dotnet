using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.Common;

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

        // A permission denial and an endpoint without assurance leave the
        // proof unconsumed.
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
        // An authentic proof below the level is spent and answered as no
        // proof is: a forged or a spent one stays InvalidProof.
        Assert.Equal(
            await EnvelopeAsync(
                await caller.SendAsync("/assurance/mfa", new { }),
                HttpStatusCode.Unauthorized
            ),
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/assurance/mfa",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.Unauthorized
            )
        );
        foreach (string refused in new[] { proof, "x." + new string('a', 43) })
        {
            Assert.Equal(
                "Authentication.InvalidProof",
                await EnvelopeAsync(
                    await caller.SendAsync(
                        "/assurance/primary",
                        new { },
                        (StepUpHeader, refused)
                    ),
                    HttpStatusCode.BadRequest
                )
            );
        }

        proof = await StepUpAsync(caller);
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

    // A host authority may raise the refusal itself, through the public
    // constructor, which carries no client error: the default and a custom
    // denial writer both get the impersonation refusal.
    [Fact]
    public async Task AnImpersonationRefusalTheHostRaisesIsAConflict()
    {
        await using var host = new HttpFixture();
        await StartAssuranceAsync(host, more: Refusing(host));
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            ImpersonationRefusedError.DefaultCode,
            await EnvelopeAsync(
                await caller.SendAsync("/assurance/primary", new { }),
                HttpStatusCode.Conflict
            )
        );

        await using var custom = new HttpFixture();
        await StartAssuranceAsync(
            custom,
            options =>
                options.WriteDenial = (http, error, status) =>
                {
                    http.Response.StatusCode = status;
                    return http.Response.WriteAsJsonAsync(
                        new { code = error.Code }
                    );
                },
            Refusing(custom)
        );
        Caller other = await Caller.LoginAsync(custom, SessionProfile.Native);
        using HttpResponseMessage response = await other.SendAsync(
            "/assurance/primary",
            new { }
        );
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            ImpersonationRefusedError.DefaultCode,
            json.RootElement.GetProperty("code").GetString()
        );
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

    [Fact]
    public void AssuranceOptionsAcceptAHeaderOfExactlySixtyFourCharacters()
    {
        Assert.True(
            new TasselliAssuranceOptions
            {
                StepUpHeader = "X-" + new string('a', 62),
            }.IsValid()
        );
        Assert.False(
            new TasselliAssuranceOptions
            {
                StepUpHeader = "X-" + new string('a', 63),
            }.IsValid()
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

    private static Action<IServiceCollection> Refusing(HttpFixture host) =>
        services =>
            services.AddSingleton<IStrongAuthenticationAuthority>(
                new RefusingAuthority(host.State.Base.Authority)
            );

    // Refuses every step-up check as an impersonation refusal.
    private sealed class RefusingAuthority(IStrongAuthenticationAuthority inner)
        : IStrongAuthenticationAuthority
    {
        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => inner.GetActorAsync(cancellationToken);

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) =>
            operation == AuthenticationOperation.StepUp
                ? throw new StrongAuthenticationException(
                    ImpersonationRefusedError.DefaultCode
                )
                : inner.AuthorizeAsync(
                    actor,
                    subject,
                    operation,
                    cancellationToken
                );
    }

    private sealed class RouteGroupProbe : IEndpointConventionBuilder
    {
        public void Add(Action<EndpointBuilder> convention) { }
    }
}
