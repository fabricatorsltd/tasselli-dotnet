using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The convention over HTTP. The action filter is slice 5: until then it
// refuses every request with the exception these tests use as the sign that
// the request reached it and nothing else answered first.
public sealed partial class SessionHttpTests
{
    private const string FilterStub =
        "Action confirmation filter not implemented";

    [Fact]
    public async Task TheAssuranceWrapperStandsAsideOnAnActionEndpoint()
    {
        await using var host = new HttpFixture();
        await StartActionAsync(host, MapActionFixtures);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);

        // The same group still enforces on an endpoint without an action.
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/ac/plain", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        // On the action endpoint the request reaches the filter.
        Assert.Equal(
            FilterStub,
            (
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    caller.SendAsync("/ac/action", new { })
                )
            ).Message
        );
    }

    [Fact]
    public async Task AnActionEndpointNeverRedeemsTheStepUpHeader()
    {
        await using var host = new HttpFixture();
        await StartActionAsync(host, MapActionFixtures);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        string proof = await PasswordProofAsync(caller);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            caller.SendAsync("/ac/action", new { }, (StepUpHeader, proof))
        );

        // The proof is still redeemable, once, where the wrapper enforces.
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/ac/plain",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/ac/plain",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Fact]
    public async Task AnActionEndpointDoesNotRefuseImpersonationInTheWrapper()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services => services.AddTasselliActionConfirmation(),
            map: MapActionFixtures
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.StepUp),
            await RefusalAsync(await caller.SendAsync("/ac/plain", new { }))
        );
        // With and without a proof, the wrapper does not answer first.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            caller.SendAsync("/ac/action", new { })
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            caller.SendAsync(
                "/ac/action",
                new { },
                (StepUpHeader, new string('a', 43))
            )
        );
    }

    [Fact]
    public async Task TheActionFilterIsOutermostAmongGroupAndEndpointFilters()
    {
        await using var host = new HttpFixture();
        var hits = new List<string>();
        await StartActionAsync(host, app =>
        {
            RouteGroupBuilder ordered = app.MapGroup("/order")
                .AddEndpointFilter(
                    async (context, next) =>
                    {
                        hits.Add("group");
                        return await next(context);
                    }
                );
            ordered.MapPost("/control", () => "ok");
            ordered
                .MapPost("/before", () => "ok")
                .AddEndpointFilter(
                    async (context, next) =>
                    {
                        hits.Add("endpoint-before");
                        return await next(context);
                    }
                )
                .RequireTasselliActionConfirmation(
                    "order.before",
                    ActionConfirmationConventionTests.Stubs
                );
            ordered
                .MapPost("/after", () => "ok")
                .RequireTasselliActionConfirmation(
                    "order.after",
                    ActionConfirmationConventionTests.Stubs
                )
                .AddEndpointFilter(
                    async (context, next) =>
                    {
                        hits.Add("endpoint-after");
                        return await next(context);
                    }
                );
            // The convention on the group itself, filters on both sides.
            RouteGroupBuilder onGroup = app.MapGroup("/order-group")
                .AddEndpointFilter(
                    async (context, next) =>
                    {
                        hits.Add("group-first");
                        return await next(context);
                    }
                )
                .RequireTasselliActionConfirmation(
                    "order.group",
                    ActionConfirmationConventionTests.Stubs
                )
                .AddEndpointFilter(
                    async (context, next) =>
                    {
                        hits.Add("group-second");
                        return await next(context);
                    }
                );
            onGroup.MapPost("/only", () => "ok");
        });

        using (
            HttpResponseMessage control = await host.SendAsync(
                "/order/control",
                new { }
            )
        )
        {
            control.EnsureSuccessStatusCode();
        }
        Assert.Equal(["group"], hits);
        hits.Clear();

        foreach (
            string path in new[]
            {
                "/order/before",
                "/order/after",
                "/order-group/only",
            }
        )
        {
            Assert.Equal(
                FilterStub,
                (
                    await Assert.ThrowsAsync<InvalidOperationException>(() =>
                        host.SendAsync(path, new { })
                    )
                ).Message
            );
        }
        // None of the filters inside it ran.
        Assert.Empty(hits);
    }

    [Fact]
    public async Task TwoEndpointsWithOneActionNameFailEveryRequest()
    {
        await using var host = new HttpFixture();
        await StartActionAsync(host, app =>
        {
            app.UseTasselliActionConfirmation();
            app.MapPost("/u/one", () => "ok")
                .RequireTasselliActionConfirmation(
                    "same",
                    ActionConfirmationConventionTests.Stubs
                );
            app.MapPost("/u/two", () => "ok")
                .RequireTasselliActionConfirmation(
                    "same",
                    ActionConfirmationConventionTests.Stubs
                );
            app.MapPost("/u/plain", () => "ok");
        });

        foreach (string path in new[] { "/u/one", "/u/plain" })
        {
            Assert.Equal(
                "Action names must be unique per host; used more than once: same.",
                (
                    await Assert.ThrowsAsync<InvalidOperationException>(() =>
                        host.SendAsync(path, new { })
                    )
                ).Message
            );
        }
    }

    [Fact]
    public async Task AnInvalidActionStopsTheHostAtStart()
    {
        await using var host = new HttpFixture();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartActionAsync(host, app =>
                {
                    app.UseTasselliActionConfirmation();
                    app.MapPost("/u/accept", () => "ok")
                        .AcceptTasselliStepUp()
                        .RequireTasselliActionConfirmation(
                            "accept",
                            ActionConfirmationConventionTests.Stubs
                        );
                })
            );
        Assert.Contains("AcceptTasselliStepUp", error.Message);
    }

    [Fact]
    public async Task DistinctActionNamesLeaveRequestsToTheEndpoints()
    {
        await using var host = new HttpFixture();
        await StartActionAsync(host, app =>
        {
            app.UseTasselliActionConfirmation();
            app.MapPost("/u/one", () => "ok")
                .RequireTasselliActionConfirmation(
                    "one",
                    ActionConfirmationConventionTests.Stubs
                );
            app.MapPost("/u/two", () => "ok")
                .RequireTasselliActionConfirmation(
                    "two",
                    ActionConfirmationConventionTests.Stubs
                );
            app.MapPost("/u/plain", () => "ok");
        });

        using (
            HttpResponseMessage plain = await host.SendAsync(
                "/u/plain",
                new { }
            )
        )
        {
            plain.EnsureSuccessStatusCode();
        }
        Assert.Equal(
            FilterStub,
            (
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    host.SendAsync("/u/two", new { })
                )
            ).Message
        );
    }

    [Fact]
    public async Task StartFailsWhenTheTicketOutlivesTheStepUpAge()
    {
        await using var host = new HttpFixture();
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                StartActionAsync(
                    host,
                    _ => { },
                    identity: options =>
                        options.StepUpMaximumAge = TimeSpan.FromMinutes(1)
                )
            );
        Assert.Contains(
            "TicketLifetime must not exceed StepUpMaximumAge.",
            error.Failures
        );

        await using var equal = new HttpFixture();
        await StartActionAsync(
            equal,
            _ => { },
            identity: options =>
                options.StepUpMaximumAge = TimeSpan.FromMinutes(1),
            options: options => options.TicketLifetime = TimeSpan.FromMinutes(1)
        );
    }

    [Fact]
    public async Task StartNeedsTheAssuranceAndTheIdentityRegistrations()
    {
        await using var host = new HttpFixture();
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(services: services =>
                    services.AddTasselliActionConfirmation()
                )
            );
        string[] failures = [.. error.Failures];
        // The harness registers strong authentication and the session routes.
        Assert.DoesNotContain(
            "Call AddStrongAuthentication with AddTasselliActionConfirmation.",
            failures
        );
        Assert.DoesNotContain(
            "Call AddTasselliSessionHttp with AddTasselliActionConfirmation.",
            failures
        );
        Assert.Contains(
            "Call AddTasselliAssurance with AddTasselliActionConfirmation.",
            failures
        );
        Assert.Contains(
            "Call AddTasselliIdentity with AddTasselliActionConfirmation.",
            failures
        );
    }

    private static Task StartActionAsync(
        HttpFixture host,
        Action<WebApplication> map,
        Action<TasselliIdentityOptions>? identity = null,
        Action<TasselliActionConfirmationOptions>? options = null
    ) =>
        StartIdentityAsync(
            host,
            Admitted(host),
            identity,
            more: services =>
            {
                var passwords = new MemoryPasswords();
                passwords.Set(host.State.Base.Subject, StoredPassword);
                services.AddSingleton<IPasswordCredentialStore>(passwords);
                services.AddTasselliActionConfirmation(options);
            },
            map: map
        );

    private static void MapActionFixtures(WebApplication app)
    {
        RouteGroupBuilder group = app.MapGroup("/ac")
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                TimeSpan.FromMinutes(5)
            );
        group
            .MapPost("/action", StepUpSeen)
            .RequireTasselliActionConfirmation(
                "wrapper.skip",
                ActionConfirmationConventionTests.Stubs
            );
        group.MapPost("/plain", StepUpSeen);
    }
}
