using System.Net;
using System.Text.Json;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.AspNetCore;
using Fabricators.Kernel.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task TenantMfaUsesTheSessionLoginAndIgnoresStepUpAndElevation(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var facts = new IdentityFactsSource();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        );
        facts.Tenants["strict"] = new("strict", [])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };
        facts.Tenants["open"] = new("open", [])
        {
            Mfa = TenantMfaMode.Optional,
        };
        await host.StartAsync(
            services: services =>
            {
                services.AddSingleton<IAuthenticationFactsSource>(facts);
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= StrongAuthenticationMethods.Totp
                );
                services.AddFoundationIdentity(_ => { }, passwords: false);
            },
            map: app => MapTenantFixtures(app, host)
        );
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, profile);

        Assert.Equal(
            "Authentication.MfaSetupRequired",
            await TenantAsync(caller, "strict", HttpStatusCode.Forbidden)
        );
        Assert.Equal(
            "Authentication.AccessDenied",
            await TenantAsync(caller, "missing", HttpStatusCode.Forbidden)
        );
        using (
            HttpResponseMessage open = await caller.SendAsync(
                "/tenant/open",
                new { }
            )
        )
        {
            open.EnsureSuccessStatusCode();
        }

        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await TenantAsync(caller, "strict", HttpStatusCode.Unauthorized)
        );

        // A MultiFactor step-up proof is redeemed for the request and still
        // does not change the session's own login.
        host.State.Base.Clock.Advance();
        string proof = await ProofAsync(
            await caller.SendAsync(
                "/tenant/totp-proof",
                new { secret = totp.SharedSecret }
            )
        );
        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await TenantAsync(
                caller,
                "strict",
                HttpStatusCode.Unauthorized,
                (StepUpHeader, proof)
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/tenant/strict",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );

        // A MultiFactor elevation passes an elevation-aware MultiFactor
        // endpoint and still leaves the tenant rule unmet.
        host.State.Base.Clock.Advance();
        using (
            HttpResponseMessage elevated = await caller.SendAsync(
                "/auth/session/" + caller.Path + "/elevate",
                new
                {
                    proof = await ProofAsync(
                        await caller.SendAsync(
                            "/tenant/totp-proof",
                            new { secret = totp.SharedSecret }
                        )
                    ),
                }
            )
        )
        {
            elevated.EnsureSuccessStatusCode();
        }
        using (
            HttpResponseMessage mfa = await caller.SendAsync(
                "/tenant/elevated",
                new { }
            )
        )
        {
            mfa.EnsureSuccessStatusCode();
        }
        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await TenantAsync(caller, "strict", HttpStatusCode.Unauthorized)
        );
    }

    private static async Task<string> TenantAsync(
        Caller caller,
        string tenant,
        HttpStatusCode status,
        params (string Name, string Value)[] headers
    )
    {
        using HttpResponseMessage response = await caller.SendAsync(
            "/tenant/" + tenant,
            new { },
            headers
        );
        Assert.Equal(status, response.StatusCode);
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return json.RootElement.GetProperty("code").GetString()!;
    }

    private static void MapTenantFixtures(WebApplication app, HttpFixture host)
    {
        // Answers as UseFoundationExceptionHandler does: the exception's
        // ClientError at its ErrorHttpStatus.
        app.MapPost("/tenant/{id}", async (HttpContext http, string id) =>
            {
                try
                {
                    await http.RequireFoundationTenantMfaAsync(id);
                    return Results.Ok();
                }
                catch (StrongAuthenticationException error)
                    when (error.ClientError is { } client)
                {
                    return Results.Json(
                        new { code = client.Code },
                        statusCode: ErrorHttpStatus.Resolve(client)
                    );
                }
            })
            .AcceptFoundationStepUp();
        app.MapPost("/tenant/elevated", () => Results.Ok())
            .RequireFoundationAssurance(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(5),
                allowElevation: true
            );
        // Stands in for a TOTP step-up on the session.
        app.MapPost(
                "/tenant/totp-proof",
                async (HttpContext http, IStrongAuthenticationStore store) =>
                {
                    SessionHttpIdentityFeature feature =
                        http.Features.Get<SessionHttpIdentityFeature>()!;
                    SessionAuthentication login = feature
                        .Identity
                        .Session
                        .Authentication;
                    host.State.Base.Authority.Actor = new(
                        login.Subject,
                        feature.Client.Binding,
                        login.AuthenticatedAt,
                        login.Assurance,
                        login.SecurityVersion
                    );
                    StrongAuthenticationService totp =
                        host.State.Base.CreateService(
                            StrongAuthenticationMethods.Totp
                                | StrongAuthenticationMethods.Primary
                        );
                    AuthenticationOptions challenge =
                        await totp.BeginVerificationAsync(
                            StrongAuthenticationMethods.Totp
                        );
                    using var body = JsonDocument.Parse(
                        await new StreamReader(
                            http.Request.Body
                        ).ReadToEndAsync()
                    );
                    return Results.Ok(
                        await totp.CompleteVerificationAsync(
                            challenge.ChallengeId,
                            host.State.Base.Code(
                                body.RootElement.GetProperty("secret")
                                    .GetString()!
                            )
                        )
                    );
                }
            )
            .RequireAuthorization();
    }
}
