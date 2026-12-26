using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0017, A tenant chosen during the request: RunInTasselliTenantAsync.
public sealed partial class SessionHttpTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AHandlerRunsWorkInTheTenantsItNamesOneAfterTheOther(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        AssertionClaims claims = await StartTenantScopeAsync(host, work: work);
        ITenantScope tenants =
            host.App.Services.GetRequiredService<ITenantScope>();
        Caller caller = await Caller.LoginAsync(host, profile);
        await SelectAsync(caller, "team-a");
        claims.Checks.Clear();
        List<string?> seen = [];
        work.Run = async http =>
        {
            foreach (string id in new[] { "team-b", "team-a" })
            {
                await http.RunInTasselliTenantAsync(
                    id,
                    async cancellationToken =>
                    {
                        Assert.Equal(http.RequestAborted, cancellationToken);
                        await Task.Yield();
                        seen.Add(tenants.Current);
                        // The same tenant again asks nobody.
                        await http.RunInTasselliTenantAsync(id, _ =>
                        {
                            seen.Add(tenants.Current);
                            return Task.CompletedTask;
                        });
                        seen.Add(tenants.Current);
                    }
                );
                seen.Add(tenants.Current);
            }
            // The context of the session is not touched.
            seen.Add(
                http.Features.Get<SessionHttpIdentityFeature>()!.Identity.Session.ContextId
            );
        };

        await InTenantAsync(caller, "/plain", null);

        Assert.Equal(
            [
                "team-b",
                "team-b",
                "team-b",
                null,
                "team-a",
                "team-a",
                "team-a",
                null,
                "team-a",
            ],
            seen
        );
        Assert.Equal(["team-b", "team-a"], claims.Checks);
    }

    [Theory]
    [InlineData("team-c")]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("team\n")]
    [InlineData("over")]
    public async Task ATenantThePersonMayNotUseRefusesAndNothingRuns(
        string tenantId
    )
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        AssertionClaims claims = await StartTenantScopeAsync(host, work: work);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        bool ran = false;
        string id = tenantId == "over" ? new string('t', 129) : tenantId;
        // An id no tenant can have is refused without asking the host.
        claims.Allowed.Add(id);
        if (id == "team-c")
        {
            claims.Allowed.Remove(id);
        }
        work.Run = http => http.RunInTasselliTenantAsync(id, _ =>
            {
                ran = true;
                return Task.CompletedTask;
            });

        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync("/plain", new { }),
                HttpStatusCode.Forbidden
            )
        );

        Assert.False(ran);
        Assert.Equal(id == "team-c" ? ["team-c"] : [], claims.Checks);
    }

    [Fact]
    public async Task TheRulesOfTheNamedTenantHoldTheWork()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var work = new TenantWork();
        await StartTenantScopeAsync(host, peer, FreshTenants(), work);
        var facts = (IdentityFactsSource)
            host.App.Services.GetRequiredService<IAuthenticationFactsSource>();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        int ran = 0;
        work.Run = http => http.RunInTasselliTenantAsync("team-a", _ =>
            {
                ran++;
                return Task.CompletedTask;
            });
        facts.Tenants["team-a"] = new("team-a", [])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };
        Assert.Equal(
            "Authentication.MfaSetupRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/plain", new { }),
                HttpStatusCode.Forbidden
            )
        );
        facts.Tenants["team-a"] = new("team-a", []);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        KeepBlocksFresh(host);
        string proof = await TotpProofAsync(caller, totp);
        peer.Address = ZoneOutside;
        Assert.Equal(
            StepUpRequired,
            await EnvelopeAsync(
                await caller.SendAsync("/plain", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(0, ran);

        using HttpResponseMessage met = await caller.SendAsync(
            "/plain",
            new { },
            (StepUpHeader, proof)
        );

        Assert.Equal(HttpStatusCode.OK, met.StatusCode);
        Assert.Equal(1, ran);
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/plain",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(1, ran);
    }

    // The endpoint redeemed the proof before the tenant was known: the rule of
    // the tenant measures that proof and never asks for a second one.
    [Theory]
    [InlineData(15, true)]
    [InlineData(45, false)]
    public async Task AProofTheEndpointRedeemedIsMeasuredByTheTenant(
        int age,
        bool met
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var work = new TenantWork();
        await StartTenantScopeAsync(host, peer, FreshTenants(), work);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        string proof = await TotpProofAsync(caller, totp);
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(age));
        KeepBlocksFresh(host);
        peer.Address = ZoneOutside;
        bool ran = false;
        work.Run = http => http.RunInTasselliTenantAsync("team-a", _ =>
            {
                ran = true;
                return Task.CompletedTask;
            });

        using HttpResponseMessage response = await caller.SendAsync(
            "/run/assured",
            new { },
            (StepUpHeader, proof)
        );

        Assert.Equal(met, ran);
        Assert.Equal(
            met ? HttpStatusCode.OK : HttpStatusCode.Unauthorized,
            response.StatusCode
        );
        if (!met)
        {
            Assert.Contains(
                StepUpRequired,
                await response.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }
    }

    // One proof serves the tenants a request enters in turn, and is redeemed
    // once.
    [Fact]
    public async Task OneProofServesBothTenantsOfARequest()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        CountingTenants tenants = FreshTenants();
        tenants.Set(
            "team-b",
            TenantPolicy(
                "team-b",
                AccessOutcome.RequireFreshStepUp,
                AccessPoint.StepUp
            )
        );
        await using var host = new HttpFixture();
        var work = new TenantWork();
        await StartTenantScopeAsync(host, peer, tenants, work);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        KeepBlocksFresh(host);
        string proof = await TotpProofAsync(caller, totp);
        peer.Address = ZoneOutside;
        List<string> ran = [];
        work.Run = async http =>
        {
            foreach (string id in new[] { "team-a", "team-b" })
            {
                await http.RunInTasselliTenantAsync(id, _ =>
                {
                    ran.Add(id);
                    return Task.CompletedTask;
                });
            }
        };

        using HttpResponseMessage met = await caller.SendAsync(
            "/plain",
            new { },
            (StepUpHeader, proof)
        );

        Assert.Equal(HttpStatusCode.OK, met.StatusCode);
        Assert.Equal(["team-a", "team-b"], ran);
    }

    [Fact]
    public async Task ASecondTenantBesideOrInsideTheFirstIsRefusedUnasked()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        AssertionClaims claims = await StartTenantScopeAsync(host, work: work);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        claims.Checks.Clear();
        int ran = 0;
        work.Run = async http =>
        {
            var release = new TaskCompletionSource(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            var entered = new TaskCompletionSource(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            Task first = http.RunInTasselliTenantAsync("team-a", async _ =>
            {
                ran++;
                await RefusedInsideAsync(http, "team-b");
                entered.SetResult();
                await release.Task;
            });
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
            // Beside the running call, also for the tenant it is in: this
            // flow is outside it.
            await RefusedInsideAsync(http, "team-b");
            await RefusedInsideAsync(http, "team-a");
            release.SetResult();
            await first;
            // The refused calls changed nothing for the next one.
            await http.RunInTasselliTenantAsync("team-b", _ =>
            {
                ran++;
                return Task.CompletedTask;
            });
        };

        await InTenantAsync(caller, "/plain", null);
        Assert.Equal(2, ran);
        Assert.Equal(["team-a", "team-b"], claims.Checks);

        // On a marked endpoint the tenant of the session is the first one,
        // and its own is a nested call.
        claims.Checks.Clear();
        work.Run = async http =>
        {
            await RefusedInsideAsync(http, "team-b");
            await http.RunInTasselliTenantAsync("team-a", _ =>
            {
                ran++;
                return Task.CompletedTask;
            });
        };
        await InTenantAsync(caller, TenantRoute, "team-a");
        Assert.Equal(3, ran);
        Assert.Equal(["team-a"], claims.Checks);
    }

    // ITenantScope.RunAsync trusts its caller: being inside a tenant that way
    // is no admission of the person.
    [Fact]
    public async Task ATenantTheHostOpenedDoesNotAdmitThePerson()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        AssertionClaims claims = await StartTenantScopeAsync(host, work: work);
        ITenantScope tenants =
            host.App.Services.GetRequiredService<ITenantScope>();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        bool ran = false;
        string opened = "team-c";
        work.Run = http =>
            tenants.RunAsync(
                opened,
                _ => http.RunInTasselliTenantAsync("team-c", _ =>
                    {
                        ran = true;
                        return Task.CompletedTask;
                    }),
                http.RequestAborted
            );

        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync("/plain", new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(["team-c"], claims.Checks);

        // From inside another tenant, and from the work across tenants,
        // nobody is even asked.
        claims.Checks.Clear();
        opened = "team-b";
        Assert.Equal(
            Kernel.AspNetCore.TasselliExceptionHandler.ErrorCode,
            await EnvelopeAsync(
                await caller.SendAsync("/plain", new { }),
                HttpStatusCode.InternalServerError
            )
        );
        work.Run = http =>
            TenantFrame.RunAcrossAsync(
                _ => RefusedInsideAsync(http, "team-a"),
                http.RequestAborted
            );
        await InTenantAsync(caller, "/plain", null);
        Assert.Empty(claims.Checks);
        Assert.False(ran);
    }

    [Fact]
    public async Task ASourceThatHangsRefusesTheNamedTenantAndHoldsTheRequest()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        var hanging = new StubbornClaims();
        await StartTenantScopeAsync(host, work: work, extra: services =>
        {
            services.AddSingleton<TimeProvider>(
                new QuickLimit(host.State.Base.Clock, () =>
                    !hanging.Answer.Task.IsCompleted
                )
            );
            services.AddSingleton<ISessionClaimsSource>(hanging);
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        bool ran = false;
        Task Enter(HttpContext http) =>
            http.RunInTasselliTenantAsync("team-a", _ =>
            {
                ran = true;
                return Task.CompletedTask;
            });
        work.Run = async http =>
        {
            TenantUnavailableException error =
                await Assert.ThrowsAsync<TenantUnavailableException>(() =>
                    Enter(http)
                );
            Assert.IsType<TimeoutException>(error.InnerException);
            Assert.False(ran);
            // The source ignored the cancellation and may still use the
            // services of the request.
            await RefusedInsideAsync(http, "team-a");
            Assert.False(ran);
            hanging.Answer.SetResult(true);
            // Free again a moment after the source ended.
            using var guard = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            while (!ran)
            {
                try
                {
                    await Enter(http);
                }
                catch (InvalidOperationException)
                {
                    await Task.Delay(10, guard.Token);
                }
            }
        };

        await InTenantAsync(caller, "/plain", null);
    }

    [Fact]
    public async Task AFailureOrACancellationEndsTheTenant()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        await StartTenantScopeAsync(host, work: work);
        ITenantScope tenants =
            host.App.Services.GetRequiredService<ITenantScope>();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        work.Run = async http =>
        {
            foreach (
                Exception failure in new Exception[]
                {
                    new InvalidOperationException("The work failed."),
                    new OperationCanceledException(),
                }
            )
            {
                Assert.Same(
                    failure,
                    await Assert.ThrowsAnyAsync<Exception>(() =>
                        http.RunInTasselliTenantAsync("team-a", async _ =>
                        {
                            await Task.Yield();
                            throw failure;
                        })
                    )
                );
                Assert.Null(tenants.Current);
            }
            string? next = null;
            await http.RunInTasselliTenantAsync("team-b", _ =>
            {
                next = tenants.Current;
                return Task.CompletedTask;
            });
            Assert.Equal("team-b", next);
        };

        await InTenantAsync(caller, "/plain", null);
    }

    [Fact]
    public async Task WorkTheHandlerDidNotAwaitLosesItsTenantWithTheRequest()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        AssertionClaims claims = await StartTenantScopeAsync(host, work: work);
        ITenantScope tenants =
            host.App.Services.GetRequiredService<ITenantScope>();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        var ended = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task<(string? Before, string? After)> running = null!;
        work.Run = async http =>
        {
            var entered = new TaskCompletionSource(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            var seen = new TaskCompletionSource<(
                string? Before,
                string? After
            )>(TaskCreationOptions.RunContinuationsAsynchronously);
            running = seen.Task;
            _ = http.RunInTasselliTenantAsync("team-a", async _ =>
            {
                string? before = tenants.Current;
                entered.SetResult();
                await ended.Task;
                seen.SetResult((before, tenants.Current));
            });
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        };

        await InTenantAsync(caller, "/plain", null);
        await EndedAsync(host);
        ended.SetResult();

        Assert.Equal(
            ("team-a", null),
            await running.WaitAsync(TimeSpan.FromSeconds(30))
        );
        Assert.Equal(["team-a"], claims.Checks);
    }

    // Calls inside one tenant may run in parallel. The response keeps its
    // callbacks without a lock, so one of its own for each call would lose
    // some of them, and the work of those calls would keep its tenant.
    [Theory]
    [InlineData(TenantRoute)]
    [InlineData("/plain")]
    public async Task ParallelCallsNobodyAwaitedLoseTheirTenantWithTheRequest(
        string path
    )
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        await StartTenantScopeAsync(host, work: work);
        ITenantScope tenants =
            host.App.Services.GetRequiredService<ITenantScope>();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        var ended = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var seen = new ConcurrentQueue<(string? Before, string? After)>();
        Task[] running = [];
        work.Run = async http =>
        {
            IHttpResponseFeature server =
                http.Features.GetRequiredFeature<IHttpResponseFeature>();
            var unguarded = new UnguardedResponse();
            http.Response.OnCompleted(unguarded.CompleteAsync);
            http.Features.Set<IHttpResponseFeature>(unguarded);
            // Read once here: the context keeps the feature it found.
            Assert.False(http.Response.HasStarted);
            async Task StartAsync(CancellationToken cancellationToken)
            {
                TaskCompletionSource[] entered =
                [
                    .. Enumerable
                        .Range(0, 16)
                        .Select(_ => new TaskCompletionSource(
                            TaskCreationOptions.RunContinuationsAsynchronously
                        )),
                ];
                running =
                [
                    .. entered.Select(own =>
                        Task.Run(() =>
                            http.RunInTasselliTenantAsync("team-a", async _ =>
                            {
                                string? before = tenants.Current;
                                own.SetResult();
                                await ended.Task;
                                seen.Enqueue((before, tenants.Current));
                            })
                        )
                    ),
                ];
                await Task.WhenAll(entered.Select(own => own.Task))
                    .WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
            }
            await (
                path == TenantRoute
                    ? StartAsync(http.RequestAborted)
                    : http.RunInTasselliTenantAsync("team-a", StartAsync)
            );
            http.Features.Set(server);
        };

        await InTenantAsync(
            caller,
            path,
            path == TenantRoute ? "team-a" : null
        );
        await EndedAsync(host);
        ended.SetResult();
        await Task.WhenAll(running).WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(
            Enumerable.Repeat<(string?, string?)>(("team-a", null), 16),
            seen
        );
    }

    // The host answers the membership after the request is over: the work does
    // not start on a context that may serve another request.
    [Fact]
    public async Task AnAdmissionThatEndsAfterTheRequestRunsNothing()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        var late = new StubbornClaims();
        await StartTenantScopeAsync(host, work: work, extra: services =>
            services.AddSingleton<ISessionClaimsSource>(late)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        bool ran = false;
        Task entering = null!;
        work.Run = http =>
        {
            entering = http.RunInTasselliTenantAsync("team-a", _ =>
            {
                ran = true;
                return Task.CompletedTask;
            });
            return Task.CompletedTask;
        };

        await InTenantAsync(caller, "/plain", null);
        await EndedAsync(host);
        late.Answer.SetResult(true);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            entering.WaitAsync(TimeSpan.FromSeconds(30))
        );
        Assert.False(ran);
    }

    // A context whose request is over admits nobody and runs nothing.
    [Fact]
    public async Task ACallThatStartsAfterTheRequestRunsNothing()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        AssertionClaims claims = await StartTenantScopeAsync(host, work: work);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        HttpContext ended = null!;
        work.Run = http =>
        {
            ended = http;
            return Task.CompletedTask;
        };
        await InTenantAsync(caller, "/plain", null);
        await EndedAsync(host);
        // The server lets go of the context a moment after its callbacks.
        using (
            var guard = new CancellationTokenSource(TimeSpan.FromSeconds(30))
        )
        {
            while (Record.Exception(() => ended.Features) is null)
            {
                await Task.Delay(10, guard.Token);
            }
        }
        bool ran = false;

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() =>
            ended.RunInTasselliTenantAsync("team-a", _ =>
            {
                ran = true;
                return Task.CompletedTask;
            })
        );

        Assert.False(ran);
        Assert.Empty(claims.Checks);
    }

    // The proof of the first admission may be spent, so it does not stand for
    // the one of a marked endpoint that runs inside the call.
    [Fact]
    public async Task AMarkedEndpointInsideTheCallNeverRuns()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        await StartStepUpTenantAsync(
            host,
            TenantSigning,
            new AccessPeer { Address = ZoneInside },
            OpenTenants(),
            extra: services =>
            {
                services.AddTasselliTenantScope();
                services.AddScoped<TenantAtBirth>();
            },
            map: app =>
            {
                app.Use(
                    (http, next) =>
                        http.Request.Headers.ContainsKey("X-Wrap")
                            ? http.RunInTasselliTenantAsync("team-a", _ =>
                                next(http)
                            )
                            : next(http)
                );
                MapTenantWork(app, work, exceptionHandler: false);
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        await InTenantAsync(caller, TenantRoute, "team-a");
        bool ran = false;
        work.Run = _ =>
        {
            ran = true;
            return Task.CompletedTask;
        };

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                caller.SendAsync(TenantRoute, new { }, ("X-Wrap", "1"))
            );

        Assert.Contains(
            "RunInTasselliTenantAsync",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.False(ran);
    }

    [Theory]
    [InlineData("AddTasselliTenantScope")]
    [InlineData("ISessionClaimsSource")]
    [InlineData("AddTasselliIdentity")]
    public async Task AMissingRegistrationThrowsAndNothingRuns(string missing)
    {
        await using var host = new HttpFixture();
        void Register(IServiceCollection services)
        {
            if (missing != "AddTasselliTenantScope")
            {
                services.AddTasselliTenantScope();
            }
            if (missing != "ISessionClaimsSource")
            {
                services.AddSingleton<ISessionClaimsSource>(
                    new AssertionClaims()
                );
            }
        }
        bool ran = false;
        void Map(WebApplication app) =>
            app.MapPost("/run", async (HttpContext http) =>
                    (
                        await Assert.ThrowsAsync<InvalidOperationException>(
                            () =>
                                http.RunInTasselliTenantAsync("team-a", _ =>
                                {
                                    ran = true;
                                    return Task.CompletedTask;
                                })
                        )
                    ).Message
                )
                .RequireAuthorization();
        await (
            missing == "AddTasselliIdentity"
                ? host.StartAsync(services: Register, map: Map)
                : StartIdentityAsync(
                    host,
                    Admitted(host),
                    more: Register,
                    map: Map
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        using HttpResponseMessage response = await caller.SendAsync(
            "/run",
            new { }
        );

        Assert.Contains(
            missing,
            await response.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        Assert.False(ran);
    }

    [Fact]
    public async Task TheChosenTenantChecksItsArguments()
    {
        var http = new DefaultHttpContext();
        static Task Nothing(CancellationToken cancellationToken) =>
            Task.CompletedTask;

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            TasselliTenant.RunInTasselliTenantAsync(null!, "team-a", Nothing)
        );
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            http.RunInTasselliTenantAsync(null!, Nothing)
        );
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            http.RunInTasselliTenantAsync("team-a", null!)
        );
    }

    private static async Task RefusedInsideAsync(
        HttpContext http,
        string tenantId
    ) =>
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            http.RunInTasselliTenantAsync(tenantId, _ =>
                throw new NotSupportedException("The work ran.")
            )
        );

    // The callbacks of a response run after the client has its answer: the
    // next request is not enough, so the test waits for the one it registers
    // first, which runs last.
    private static async Task EndedAsync(HttpFixture host)
    {
        RequestEnds ends = host.App.Services.GetRequiredService<RequestEnds>();
        await ends.Last.Task.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // Answers when the test says so, whatever its cancellation token says.
    private sealed class StubbornClaims : ISessionClaimsSource
    {
        public TaskCompletionSource<bool> Answer { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<SessionClaims?> GetAsync(
            SessionClaimsRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<SessionClaims?>(null);

        public Task<bool> CanSelectContextAsync(
            AuthenticationSubject subject,
            string applicationId,
            string contextId,
            AuthenticationSubject? actor,
            CancellationToken cancellationToken
        ) => Answer.Task;
    }

    // A server that keeps the callbacks of a response in a plain stack, as
    // Kestrel does, at its worst: of the calls that write at the same time
    // only the last one stays.
    private sealed class UnguardedResponse : HttpResponseFeature
    {
        private Func<Task> _kept = () => Task.CompletedTask;

        public override void OnCompleted(
            Func<object, Task> callback,
            object state
        )
        {
            // Time for the other calls to get here, unless they have to wait.
            Thread.Sleep(50);
            _kept = () => callback(state);
        }

        public Task CompleteAsync() => _kept();
    }

    // Set once the callbacks of the last request to /plain ran.
    private sealed class RequestEnds
    {
        public TaskCompletionSource Last { get; set; } = new();
    }
}
