using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Idempotency;

namespace Tasselli.Integrations.Tests;

// The Idempotency-Key of a person: whose response a repeat gets, and what a
// confirmation of the same request does with it. One header serves both.
public sealed partial class SessionHttpTests
{
    private const string ReplayedHeader = "Idempotency-Replayed";

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ARepeatOfAPersonIsReplayedAlsoInAnotherSession(
        SessionProfile profile
    )
    {
        await using var keyed = new KeyedRequests();
        await using var host = new HttpFixture();
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: keyed.Add,
            map: keyed.Map
        );
        Caller caller = await Caller.LoginAsync(host, profile);

        // A client can ask before it relies on a key.
        using (
            HttpResponseMessage state = await caller.SendAsync(
                Identity + "/state"
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, state.StatusCode);
            using var document = System.Text.Json.JsonDocument.Parse(
                await state.Content.ReadAsStringAsync()
            );
            Assert.Equal(
                """{"actionConfirmation":false,"idempotencyKey":true}""",
                document
                    .RootElement.GetProperty("value")
                    .GetProperty("features")
                    .GetRawText()
            );
        }

        Assert.Equal((1, false), await keyed.SendAsync(caller));
        Assert.Equal((1, true), await keyed.SendAsync(caller));
        Caller later = await Caller.LoginAsync(host, profile);
        Assert.Equal((1, true), await keyed.SendAsync(later));
        Assert.Equal(
            [AuthenticationRules.SubjectKey(host.State.Base.Subject)],
            await keyed.SubjectsAsync()
        );

        // Without a session the endpoint answers before the key is read.
        using HttpResponseMessage anonymous = await host.SendAsync(
            KeyedRequests.Path,
            new { },
            headers: [(KeyHeader, OperationKey)]
        );
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
    }

    // Three callers with one key: the staff member, the person, and the staff
    // member who impersonates the person.
    [Fact]
    public async Task TwoPeopleAndAnImpersonationHaveKeysOfTheirOwn()
    {
        await using var keyed = new KeyedRequests();
        await using var host = new HttpFixture();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: keyed.Add,
            map: app =>
            {
                keyed.Map(app);
                // The primary proof of the fixture, for the other person.
                app.MapPost(
                        "/keyed-primary",
                        (
                            HttpContext http,
                            SessionHttpTransport transport,
                            StrongAuthenticationService authentication,
                            AuthenticationActorScope scope,
                            TimeProvider clock
                        ) =>
                            scope.RunAsAsync(
                                new(
                                    Target,
                                    transport
                                        .ReadClient(http, SessionProfile.Native)
                                        .Binding,
                                    clock.GetUtcNow(),
                                    AuthenticationAssurance.Primary,
                                    0
                                ),
                                () => authentication.CompletePrimaryLoginAsync()
                            )
                    )
                    .AllowAnonymous();
            }
        );
        Caller person = await Caller.LoginAsync(host, SessionProfile.Native);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        Assert.Equal((1, false), await keyed.SendAsync(staff));
        Caller impersonating = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        Assert.Equal((2, false), await keyed.SendAsync(impersonating));
        Assert.Equal((2, true), await keyed.SendAsync(impersonating));

        string binding = await host.NativeContextAsync("ios");
        JsonElement proof = await host.JsonAsync(
            "/keyed-primary",
            new { },
            binding
        );
        person.Adopt(
            await host.JsonAsync(
                "/auth/session/native/login",
                new
                {
                    userId = TestUserIds.Text("user-2"),
                    proof = proof.GetProperty("token").GetString(),
                    requestId = InteractiveSessionService.NewRequestId(),
                },
                binding
            )
        );
        Assert.Equal((3, false), await keyed.SendAsync(person));
        Assert.Equal((3, true), await keyed.SendAsync(person));
        Assert.Equal((2, true), await keyed.SendAsync(impersonating));
        Assert.Equal((1, true), await keyed.SendAsync(staff));
        // The erasure of the person finds what was done in its name.
        Assert.Equal(
            new[]
            {
                AuthenticationRules.SubjectKey(host.State.Base.Subject),
                AuthenticationRules.SubjectKey(Target),
                AuthenticationRules.SubjectKey(Target),
            }.Order(StringComparer.Ordinal),
            (await keyed.SubjectsAsync()).Order(StringComparer.Ordinal)
        );
    }

    // In the tenant of the session, and on an endpoint that does not enter it.
    [Theory]
    [InlineData(KeyedRequests.TenantPath)]
    [InlineData(KeyedRequests.Path)]
    public async Task ATenantOfThePersonHasKeysOfItsOwn(string path)
    {
        await using var keyed = new KeyedRequests { Tenants = true };
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartStepUpTenantAsync(
            host,
            TenantSigning,
            new AccessPeer { Address = ZoneInside },
            OpenTenants(),
            null,
            null,
            null,
            services =>
            {
                services.AddTasselliTenantScope();
                keyed.Add(services);
            },
            app =>
            {
                app.UseTasselliTenant();
                keyed.Map(app);
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        Assert.Equal((1, false), await keyed.SendAsync(caller, path));
        await SelectAsync(caller, "team-b");
        Assert.Equal((2, false), await keyed.SendAsync(caller, path));
        await SelectAsync(caller, "team-a");
        Assert.Equal((1, true), await keyed.SendAsync(caller, path));
        Assert.NotEmpty(claims.Checks);
    }

    // What a handler checks is not checked on a repeat: here the membership of
    // a tenant it enters by itself. RequireTasselliTenant, or a filter added
    // before the key, refuses the repeat.
    [Fact]
    public async Task ATenantTheHandlerEntersIsNotAskedOnARepeat()
    {
        await using var keyed = new KeyedRequests { Tenants = true };
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartStepUpTenantAsync(
            host,
            TenantSigning,
            new AccessPeer { Address = ZoneInside },
            OpenTenants(),
            extra: services =>
            {
                services.AddTasselliTenantScope();
                keyed.Add(services);
            },
            map: app =>
            {
                app.UseTasselliTenant();
                keyed.Map(app);
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        Assert.Equal(
            (1, false),
            await keyed.SendAsync(caller, KeyedRequests.EnteredPath)
        );
        Assert.Equal(
            (2, false),
            await keyed.SendAsync(caller, KeyedRequests.TenantPath)
        );

        claims.Allowed.Remove("team-a");

        Assert.Equal(
            (1, true),
            await keyed.SendAsync(caller, KeyedRequests.EnteredPath)
        );
        using HttpResponseMessage refused = await caller.SendAsync(
            KeyedRequests.TenantPath,
            new { },
            (KeyHeader, OperationKey)
        );
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.False(refused.Headers.Contains(ReplayedHeader));
    }

    // The confirmation comes first, on every request: the recorded response is
    // behind it.
    [Fact]
    public async Task AConfirmedActionIsRecordedBehindItsConfirmation()
    {
        await using var keyed = new KeyedRequests();
        await using var host = new HttpFixture();
        var projects = new Projects();
        var signals = new RecordingSignalWriter();
        await StartProjectsAsync(
            host,
            projects,
            signals,
            more: keyed.Add,
            map: app =>
                app.MapPost(
                        "/keyed/{id:guid}/close",
                        async (Guid id, HttpContext http) =>
                        {
                            await http.ConsumeTasselliActionTicketAsync();
                            projects.Effect();
                            return Results.Ok(projects.Effects);
                        }
                    )
                    // The order of the two calls does not matter.
                    .AcceptTasselliIdempotencyKey("project.close")
                    .RequireTasselliActionConfirmation(
                        "project.close",
                        action => Acknowledge(action, projects)
                    )
        );
        Guid id = projects.Add("Billing API");
        string path = "/keyed/" + id + "/close";
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        // A challenge is not a response of the operation.
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { }, (KeyHeader, OperationKey))
        );
        Assert.Empty(await keyed.SubjectsAsync());
        string ticket = await TicketAsync(caller, challenge, null);
        using (
            HttpResponseMessage done = await caller.SendAsync(
                path,
                new { },
                (KeyHeader, OperationKey),
                (TicketHeader, ticket)
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, done.StatusCode);
            Assert.False(done.Headers.Contains(ReplayedHeader));
        }
        Assert.Equal(
            [AuthenticationRules.SubjectKey(host.State.Base.Subject)],
            await keyed.SubjectsAsync()
        );

        // The answer was lost: the confirmation says that it is done.
        Assert.Equal(
            "Authentication.ActionAlreadyCompleted",
            await EnvelopeAsync(
                await caller.SendAsync(
                    path,
                    new { },
                    (KeyHeader, OperationKey),
                    (TicketHeader, ticket)
                ),
                HttpStatusCode.Conflict
            )
        );
        // Without the ticket nothing but a new challenge; once confirmed, the
        // recorded response, and no second effect.
        challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { }, (KeyHeader, OperationKey))
        );
        ticket = await TicketAsync(caller, challenge, null);
        using HttpResponseMessage replay = await caller.SendAsync(
            path,
            new { },
            (KeyHeader, OperationKey),
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.OK, replay.StatusCode);
        Assert.True(replay.Headers.Contains(ReplayedHeader));
        Assert.Equal(1, projects.Effects);
        // The repeat spent its ticket, and nobody forgot to.
        Assert.Empty(signals.Signals);
        Assert.Equal(
            "Authentication.ActionAlreadyCompleted",
            await EnvelopeAsync(
                await caller.SendAsync(
                    path,
                    new { },
                    (KeyHeader, OperationKey),
                    (TicketHeader, ticket)
                ),
                HttpStatusCode.Conflict
            )
        );
    }

    // The session puts no-store on every response; only the one that the
    // endpoint sets keeps a response out of the record.
    [Fact]
    public async Task AnEndpointsOwnNoStoreIsNotRecordedInASession()
    {
        await using var keyed = new KeyedRequests();
        await using var host = new HttpFixture();
        int runs = 0;
        await host.StartAsync(services: keyed.Add, map: app =>
        {
            keyed.Map(app);
            app.MapPost("/keyed-secret", (HttpContext http) =>
                {
                    http.Response.Headers.CacheControl = "no-store";
                    return Results.Ok(++runs);
                })
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("keyed.secret");
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        using (
            HttpResponseMessage first = await caller.SendAsync(
                "/keyed-secret",
                new { },
                (KeyHeader, OperationKey)
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, first.StatusCode);
            Assert.True(first.Headers.CacheControl!.NoStore);
        }
        Assert.Equal(
            IdempotencyErrors.ResponseNotRecorded,
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/keyed-secret",
                    new { },
                    (KeyHeader, OperationKey)
                ),
                HttpStatusCode.Conflict
            )
        );
        Assert.Equal(1, runs);
        Assert.Equal((1, false), await keyed.SendAsync(caller));
        Assert.Equal((1, true), await keyed.SendAsync(caller));
    }

    // The handler answers 200 to a refused ticket; the confirmation does not,
    // and nothing is recorded.
    [Fact]
    public async Task ARefusedTicketThatTheHandlerSwallowsIsNotRecorded()
    {
        await using var keyed = new KeyedRequests();
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects, more: keyed.Add, map: app =>
            app.MapPost(
                    "/keyed/{id:guid}/swallow",
                    async (Guid id, HttpContext http) =>
                    {
                        try
                        {
                            await http.ConsumeTasselliActionTicketAsync();
                        }
                        catch (ActionConfirmationException)
                        {
                            return Results.Ok("swallowed");
                        }
                        return Results.Ok();
                    }
                )
                .RequireTasselliActionConfirmation("keyed.swallow", action =>
                    Acknowledge(action, projects)
                )
                .AcceptTasselliIdempotencyKey("keyed.swallow")
        );
        Guid id = projects.Add("Billing API");
        string path = "/keyed/" + id + "/swallow";
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync(path, new { }, (KeyHeader, OperationKey))
            ),
            null
        );
        projects.DenyInTransaction = true;

        using HttpResponseMessage refused = await caller.SendAsync(
            path,
            new { },
            (KeyHeader, OperationKey),
            (TicketHeader, ticket)
        );

        Assert.False(refused.IsSuccessStatusCode);
        Assert.Empty(await keyed.SubjectsAsync());
    }

    private sealed class KeyedContext(DbContextOptions<KeyedContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliIdempotency();
    }

    // A host that accepts a key on /keyed, with its records in SQLite.
    private sealed class KeyedRequests : IAsyncDisposable
    {
        public const string Path = "/keyed";
        public const string TenantPath = "/keyed-tenant";
        public const string EnteredPath = "/keyed-entered";

        private readonly string _file = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-keyed-" + Guid.NewGuid().ToString("N") + ".db"
        );
        private int _runs;

        public bool Tenants { get; init; }

        public void Add(IServiceCollection services)
        {
            using (KeyedContext context = Open())
            {
                context.Database.EnsureCreated();
            }
            services.AddDbContextFactory<KeyedContext>(Use);
            services.AddSingleton<IBinarySecretProtector, PlainProtector>();
            services.AddTasselliIdempotency();
            services.AddTasselliIdempotencyStore<KeyedContext>();
        }

        public void Map(WebApplication app)
        {
            Func<int> run = () => Interlocked.Increment(ref _runs);
            app.MapPost(Path, run)
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("keyed");
            if (Tenants)
            {
                app.MapPost(TenantPath, run)
                    .RequireAuthorization()
                    .AcceptTasselliIdempotencyKey("keyed.tenant")
                    .RequireTasselliTenant();
                app.MapPost(EnteredPath, async (HttpContext http) =>
                    {
                        await http.RunInTasselliTenantAsync("team-a", _ =>
                            Task.CompletedTask
                        );
                        return Results.Ok(run());
                    })
                    .RequireAuthorization()
                    .AcceptTasselliIdempotencyKey("keyed.entered");
            }
        }

        // The number of the run whose response came back.
        public async Task<(int Run, bool Replayed)> SendAsync(
            Caller caller,
            string path = Path
        )
        {
            using HttpResponseMessage response = await caller.SendAsync(
                path,
                new { },
                (KeyHeader, OperationKey)
            );
            string body = await response.Content.ReadAsStringAsync();
            Assert.True(response.IsSuccessStatusCode, body);
            return (
                int.Parse(
                    body,
                    System.Globalization.CultureInfo.InvariantCulture
                ),
                response.Headers.Contains(ReplayedHeader)
            );
        }

        public async Task<List<string>> SubjectsAsync()
        {
            await using KeyedContext context = Open();
            return await context
                .Database.SqlQueryRaw<string>(
                    "SELECT SubjectKey AS Value FROM idempotency_requests"
                )
                .ToListAsync();
        }

        public ValueTask DisposeAsync()
        {
            File.Delete(_file);
            return ValueTask.CompletedTask;
        }

        private KeyedContext Open()
        {
            var options = new DbContextOptionsBuilder<KeyedContext>();
            Use(options);
            return new KeyedContext(options.Options);
        }

        private void Use(DbContextOptionsBuilder options) =>
            options.UseSqlite("Data Source=" + _file + ";Pooling=False");
    }

    private sealed class PlainProtector : IBinarySecretProtector
    {
        public byte[] Protect(
            SecretProtectionScope scope,
            ReadOnlySpan<byte> plaintext,
            int maximumPlaintextBytes
        ) => plaintext.ToArray();

        public byte[] Unprotect(
            SecretProtectionScope scope,
            byte[] ciphertext,
            int maximumPlaintextBytes
        ) => ciphertext;
    }
}
