using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The convention over HTTP. The stub action resolves nothing, so a request
// that reaches the filter with a session answers 404 and one without a
// session 401, and nothing else answered first.
public sealed partial class SessionHttpTests
{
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
        using HttpResponseMessage action = await caller.SendAsync(
            "/ac/action",
            new { }
        );
        Assert.Equal(HttpStatusCode.NotFound, action.StatusCode);
    }

    [Fact]
    public async Task AnActionEndpointNeverRedeemsTheStepUpHeader()
    {
        await using var host = new HttpFixture();
        await StartActionAsync(host, MapActionFixtures);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        string proof = await PasswordProofAsync(caller);

        using (
            HttpResponseMessage action = await caller.SendAsync(
                "/ac/action",
                new { },
                (StepUpHeader, proof)
            )
        )
        {
            Assert.Equal(HttpStatusCode.NotFound, action.StatusCode);
        }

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
    public async Task AnActionEndpointRefusesImpersonationInTheFilter()
    {
        await using var host = new HttpFixture();

        await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services =>
            {
                services.AddTasselliActionConfirmation();
                AddActionStore(services);
            },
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
        // With and without a proof, the filter refuses it for the action.
        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.ActionConfirmation),
            await RefusalAsync(await caller.SendAsync("/ac/action", new { }))
        );
        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.ActionConfirmation),
            await RefusalAsync(
                await caller.SendAsync(
                    "/ac/action",
                    new { },
                    (StepUpHeader, new string('a', 43))
                )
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
                "Authentication.Unauthorized",
                await EnvelopeAsync(
                    await host.SendAsync(path, new { }),
                    HttpStatusCode.Unauthorized
                )
            );
        }
        // None of the filters inside it ran.
        Assert.Empty(hits);
    }

    [Fact]
    public async Task APreflightThatReachesAnActionIsRefusedBeforeTheSession()
    {
        await using var host = new HttpFixture();
        await StartActionAsync(host, app =>
        {
            app.UseTasselliActionConfirmation();
            // A preflight the routing admits, with no CORS middleware to
            // answer it.
            app.MapPost("/preflight", () => "ok")
                .WithMetadata(new HttpMethodMetadata(["POST"], true))
                .RequireTasselliActionConfirmation(
                    "preflight",
                    ActionConfirmationConventionTests.Stubs
                );
        });
        using var request = new HttpRequestMessage(
            HttpMethod.Options,
            "https://example.test/preflight"
        );
        request.Headers.Add("Origin", "https://example.test");
        request.Headers.Add("Access-Control-Request-Method", "POST");
        using HttpResponseMessage response = await host.Client.SendAsync(
            request
        );
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(response, HttpStatusCode.MethodNotAllowed)
        );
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
            "Authentication.Unauthorized",
            await EnvelopeAsync(
                await host.SendAsync("/u/two", new { }),
                HttpStatusCode.Unauthorized
            )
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

    // A session signed in with a recovery code reaches neither an action
    // nor the verification route.
    [Fact]
    public async Task ARecoverySessionIsRefusedAtTheActionAndTheVerification()
    {
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
            {
                services.AddTasselliAssurance();
                services.AddTasselliActionConfirmation();
                AddActionStore(services);
            },
            map: app =>
            {
                app.UseTasselliActionConfirmation();
                app.MapPost("/recovered", () => Results.Ok())
                    .RequireTasselliActionConfirmation(
                        "project.recovered",
                        action =>
                        {
                            action.Describe = _ =>
                                new(
                                    [new("project", "a")],
                                    ActionPayload.Create()
                                );
                            action.Resolve = (_, _, _) =>
                                ValueTask.FromResult<ActionState?>(
                                    new ActionState([new("1", "a")])
                                );
                        }
                    );
            }
        );
        await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;
        client.Remember(
            await LoginHost.ValueAsync(
                await client.SecondFactorAsync(
                    "recovery",
                    continuation,
                    "0123456789ABCDEF0123456789ABCDEF",
                    InteractiveSessionService.NewRequestId()
                )
            )
        );

        foreach (
            (string path, object body) in new (string, object)[]
            {
                ("/recovered", new { }),
                (Verify, new { challengeId = new string('a', 22) }),
            }
        )
        {
            Assert.Equal(
                "Authentication.ActionConfirmationUnavailable",
                (
                    await LoginHost.ErrorAsync(
                        await client.PostAsync(path, body),
                        HttpStatusCode.Forbidden
                    )
                )
                    .GetProperty("code")
                    .GetString()
            );
        }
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
        Action<TasselliActionConfirmationOptions>? options = null,
        IAuthenticationFactsSource? facts = null,
        Action<IServiceCollection>? more = null,
        bool password = true
    )
    {
        return StartIdentityAsync(
            host,
            facts ?? Admitted(host),
            identity,
            more: services =>
            {
                var passwords = new MemoryPasswords();
                if (password)
                {
                    passwords.Set(host.State.Base.Subject, StoredPassword);
                }
                services.AddSingleton<IPasswordCredentialStore>(passwords);
                services.AddTasselliActionConfirmation(options);
                AddActionStore(services);
                more?.Invoke(services);
            },
            map: map
        );
    }

    // The confirmation tables in their own SQLite file, as a host whose
    // identity tables live in another database maps them. The container
    // disposes the fixture, which deletes the file, with the host.
    private static void AddActionStore(IServiceCollection services)
    {
        services.AddSingleton<IDbContextFactory<ActionConfirmationContext>>(_ =>
        {
            var store = new ActionConfirmationFixture(
                postgres: false,
                identity: false
            );
            using ActionConfirmationContext context = store.CreateDbContext();
            context.Database.EnsureCreated();
            return store;
        });
        services.AddScoped(provider =>
            provider
                .GetRequiredService<
                    IDbContextFactory<ActionConfirmationContext>
                >()
                .CreateDbContext()
        );
        services.AddTasselliActionConfirmationStore<ActionConfirmationContext>();
    }

    private static ActionConfirmationFixture ActionStore(HttpFixture host) =>
        (ActionConfirmationFixture)
            host.App.Services.GetRequiredService<
                IDbContextFactory<ActionConfirmationContext>
            >();

    private static void MapActionFixtures(WebApplication app)
    {
        app.UseTasselliActionConfirmation();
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
