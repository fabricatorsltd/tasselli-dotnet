using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.AspNetCore;
using Fabricators.Kernel.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    private const string StepUpHeader = "X-Fabricators-Step-Up";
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
    public async Task LegacyHeaderIsReadOnlyWhenConfiguredAndOneProofIsAllowed()
    {
        await using (var host = new HttpFixture())
        {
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

        await using (var host = new HttpFixture())
        {
            await StartAssuranceAsync(host, options =>
                options.LegacyStepUpHeader = LegacyHeader
            );
            Caller caller = await OldSessionAsync(host, SessionProfile.Native);
            string proof = await StepUpAsync(caller);
            Assert.Equal(
                "Authentication.InvalidInput",
                await EnvelopeAsync(
                    await caller.SendAsync(
                        "/assurance/primary",
                        new { },
                        (StepUpHeader, proof),
                        (LegacyHeader, proof)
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
                        (LegacyHeader, proof)
                    )
                )
            );
        }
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
                .RequireFoundationAssurance(
                    AuthenticationAssurance.Primary,
                    TimeSpan.FromMinutes(5)
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                caller.SendAsync("/assurance/primary", new { })
            );
        Assert.Contains("AddFoundationAssurance", error.Message);
    }

    [Fact]
    public void AssuranceOptionsRejectInvalidHeaders()
    {
        Assert.True(new FoundationAssuranceOptions().IsValid());
        Assert.False(
            new FoundationAssuranceOptions { StepUpHeader = "" }.IsValid()
        );
        Assert.False(
            new FoundationAssuranceOptions
            {
                StepUpHeader = "X-Step Up",
            }.IsValid()
        );
        Assert.False(
            new FoundationAssuranceOptions
            {
                LegacyStepUpHeader = "x-fabricators-step-up",
            }.IsValid()
        );
        Assert.True(
            new FoundationAssuranceOptions
            {
                LegacyStepUpHeader = LegacyHeader,
            }.IsValid()
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RouteGroupProbe().RequireFoundationAssurance(
                AuthenticationAssurance.Recovery,
                TimeSpan.FromMinutes(5)
            )
        );
    }

    private static Task StartAssuranceAsync(
        HttpFixture host,
        Action<FoundationAssuranceOptions>? configure = null,
        Action<IServiceCollection>? more = null
    ) =>
        host.StartAsync(
            services: services =>
            {
                more?.Invoke(services);
                services.AddFoundationAssurance(configure);
                services
                    .AddAuthentication()
                    .AddScheme<AuthenticationSchemeOptions, OtherScheme>(
                        OtherScheme.Name,
                        _ => { }
                    );
                services
                    .AddControllers()
                    .AddApplicationPart(
                        typeof(AssuranceProbeController).Assembly
                    );
            },
            map: MapAssuranceFixtures
        );

    private static async Task<Caller> OldSessionAsync(
        HttpFixture host,
        SessionProfile profile
    )
    {
        Caller caller = await Caller.LoginAsync(host, profile);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        await caller.RefreshAsync();
        return caller;
    }

    private static void MapAssuranceFixtures(WebApplication app)
    {
        var five = TimeSpan.FromMinutes(5);
        app.MapPost("/assurance/primary", StepUpSeen)
            .RequireFoundationAssurance(AuthenticationAssurance.Primary, five);
        app.MapPost("/assurance/ten-seconds", StepUpSeen)
            .RequireFoundationAssurance(
                AuthenticationAssurance.Primary,
                TimeSpan.FromSeconds(10)
            );
        app.MapPost("/assurance/mfa", StepUpSeen)
            .RequireFoundationAssurance(
                AuthenticationAssurance.MultiFactor,
                five
            );
        app.MapPost("/assurance/accept", StepUpSeen).AcceptFoundationStepUp();
        app.MapPost("/assurance/plain", StepUpSeen).RequireAuthorization();
        app.MapPost("/assurance/denied", StepUpSeen)
            .RequireFoundationAssurance(AuthenticationAssurance.Primary, five)
            .RequireFoundationPermission("test.secret.denied");
        foreach (
            (string path, string permission) in new[]
            {
                ("/assurance/chain", "test.secret.read"),
                ("/assurance/chain-denied", "test.secret.denied"),
            }
        )
        {
            app.MapPost(path, StepUpSeen)
                .RequireFoundationAssurance(
                    AuthenticationAssurance.Primary,
                    five,
                    allowElevation: true
                )
                .RequireFoundationPermission(permission)
                .AllowRestrictedSession(SessionRestrictionKind.EnrollmentOnly);
        }
        // A step-up through the seam that restricted sessions may also use.
        app.MapPost(
                "/assurance/step-up",
                async (
                    HttpContext http,
                    IStrongAuthenticationStore store,
                    AuthenticationActorScope scope,
                    StrongAuthenticationService authentication,
                    TimeProvider clock
                ) =>
                {
                    SessionHttpIdentityFeature feature =
                        http.Features.Get<SessionHttpIdentityFeature>()!;
                    AuthenticationSubject subject = feature
                        .Identity
                        .Session
                        .Authentication
                        .Subject;
                    AuthenticationAccount account = (
                        await store.ReadAsync(subject, http.RequestAborted)
                    )!;
                    return Results.Ok(
                        await scope.RunAsAsync(
                            new AuthenticationActor(
                                subject,
                                feature.Client.Binding,
                                clock.GetUtcNow(),
                                AuthenticationAssurance.Primary,
                                account.SecurityVersion
                            ),
                            () =>
                                authentication.CompletePrimaryStepUpAsync(
                                    account.CredentialVersion,
                                    account.SessionVersion
                                )
                        )
                    );
                }
            )
            .RequireAuthorization()
            .AllowRestrictedSession();
        app.MapPost("/assurance/mixed", StepUpSeen)
            .RequireAuthorization(
                new AuthorizeAttribute
                {
                    AuthenticationSchemes = OtherScheme.Name,
                }
            )
            .RequireFoundationAssurance(AuthenticationAssurance.Primary, five);
        RouteGroupBuilder group = app.MapGroup("/assurance/group")
            .RequireFoundationAssurance(
                AuthenticationAssurance.Primary,
                TimeSpan.FromMinutes(10),
                allowElevation: true
            );
        group.MapPost("/open", StepUpSeen);
        group
            .MapPost("/folded", StepUpSeen)
            .RequireFoundationAssurance(
                AuthenticationAssurance.Primary,
                TimeSpan.FromMinutes(1)
            );
        app.MapPost(
                "/assurance/filter",
                async (
                    HttpContext http,
                    StrongAuthenticationService authentication
                ) =>
                {
                    await authentication.RequireCurrentAssuranceAsync(
                        new AssuranceRequirement(
                            AuthenticationAssurance.Primary,
                            five
                        ),
                        false,
                        http.RequestAborted
                    );
                    return Results.Ok();
                }
            )
            .AddEndpointFilter(
                async (context, next) =>
                {
                    HttpContext http = context.HttpContext;
                    SessionHttpIdentityFeature feature =
                        http.Features.Get<SessionHttpIdentityFeature>()!;
                    SessionAuthentication login = feature
                        .Identity
                        .Session
                        .Authentication;
                    (
                        (StrongAuthenticationTests.TestAuthority)
                            http.RequestServices.GetRequiredService<IStrongAuthenticationAuthority>()
                    ).Actor = new(
                        login.Subject,
                        feature.Client.Binding,
                        login.AuthenticatedAt,
                        login.Assurance,
                        login.SecurityVersion
                    );
                    return await next(context);
                }
            )
            .AcceptFoundationStepUp();
        app.MapControllers()
            .RequireFoundationAssurance(AuthenticationAssurance.Primary, five);
    }

    private static IResult StepUpSeen(AuthenticationActorScope scope) =>
        Results.Json(new { stepUp = scope.StepUp?.Assurance.ToString() });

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

    // Reads the ResultEnvelope written by the wrapper, which the fixture's
    // {code} catch-all never writes.
    private static async Task<string> EnvelopeAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        using (response)
        {
            Assert.Equal(status, response.StatusCode);
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            Assert.False(
                json.RootElement.GetProperty("isSuccess").GetBoolean()
            );
            return json
                .RootElement.GetProperty("error")
                .GetProperty("code")
                .GetString()!;
        }
    }

    private sealed class RouteGroupProbe : IEndpointConventionBuilder
    {
        public void Add(Action<EndpointBuilder> convention) { }
    }

    private sealed class OtherScheme(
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
        public const string Name = "Other";
        public const string Header = "X-Other-User";

        protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
            Task.FromResult(
                Request.Headers.TryGetValue(
                    Header,
                    out Microsoft.Extensions.Primitives.StringValues user
                )
                    ? AuthenticateResult.Success(
                        new Microsoft.AspNetCore.Authentication.AuthenticationTicket(
                            new ClaimsPrincipal(
                                new ClaimsIdentity(
                                    [
                                        new Claim(
                                            ClaimTypes.NameIdentifier,
                                            user.ToString()
                                        ),
                                    ],
                                    Name
                                )
                            ),
                            Name
                        )
                    )
                    : AuthenticateResult.NoResult()
            );
    }
}

public sealed class AssuranceProbeController : ControllerBase
{
    [HttpPost("/assurance/mvc")]
    public IActionResult Post([FromServices] AuthenticationActorScope scope) =>
        new JsonResult(new { stepUp = scope.StepUp?.Assurance.ToString() });
}
