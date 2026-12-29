using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    internal const string Identity = "/auth/identity";

    internal const string StepUpHeader = "X-Tasselli-Step-Up";

    internal const string StoredPassword = "correct horse battery";

    internal const string Impersonation = Identity + "/impersonation/";

    internal static readonly AuthenticationSubject Target = new(
        "cloud",
        TestUserIds.Of("user-2")
    );

    internal static readonly SessionRestrictionPolicy EnrollmentOnly = new(
        SessionRestrictionKind.EnrollmentOnly,
        TimeSpan.FromMinutes(10)
    );

    private static Task StartIdentityAsync(
        HttpFixture host,
        IAuthenticationFactsSource facts,
        Action<TasselliIdentityOptions>? configure = null,
        Action<IServiceCollection>? more = null,
        bool passwords = true,
        Action<WebApplication>? map = null,
        Action<IServiceCollection>? after = null
    )
    {
        host.PrimaryThroughSeam = true;
        return host.StartAsync(
            services: services =>
            {
                services.RemoveAll<IStrongAuthenticationAuthority>();
                services.RemoveAll<ISessionPrincipalSource>();
                services.AddSingleton(facts);
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |=
                        StrongAuthenticationMethods.Totp
                        | StrongAuthenticationMethods.Recovery
                );
                services.AddSingleton<IPasswordHasher>(new PlainHasher());
                services.AddSingleton<IAuthenticationAttemptLimiter>(
                    new MemoryLimiter()
                );
                more?.Invoke(services);
                services.TryAddSingleton<IPasswordCredentialStore>(
                    new MemoryPasswords()
                );
                services.AddTasselliIdentity(
                    configure ?? (_ => { }),
                    passwords
                );
                after?.Invoke(services);
            },
            map: app =>
            {
                app.MapTasselliIdentity();
                map?.Invoke(app);
            }
        );
    }

    private static IdentityFactsSource Admitted(HttpFixture host)
    {
        var facts = new IdentityFactsSource();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        );
        return facts;
    }

    private static object PasskeyLogin(
        JsonElement options,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        using var credential = JsonDocument.Parse(
            device.Assert(options.GetProperty("publicKey").GetRawText())
        );
        return new
        {
            challengeId = options.GetProperty("challengeId").GetString(),
            credential = credential.RootElement.Clone(),
            requestId = InteractiveSessionService.NewRequestId(),
        };
    }

    private static async Task<string> TotpStepUpAsync(
        Caller caller,
        HttpFixture host,
        string secret
    )
    {
        JsonElement challenge = await ValueAsync(
            await caller.SendAsync(Identity + "/step-up/totp", new { })
        );
        JsonElement proof = await ValueAsync(
            await caller.SendAsync(
                Identity + "/step-up/totp/complete",
                new
                {
                    challengeId = challenge
                        .GetProperty("challengeId")
                        .GetString(),
                    code = host.State.Base.Code(secret),
                }
            )
        );
        Assert.Equal("multiFactor", proof.GetProperty("assurance").GetString());
        return proof.GetProperty("proof").GetString()!;
    }

    private static async Task<JsonElement> ValueAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            string body = await response.Content.ReadAsStringAsync();
            Assert.True(response.IsSuccessStatusCode, body);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            using var json = JsonDocument.Parse(body);
            Assert.True(json.RootElement.GetProperty("isSuccess").GetBoolean());
            return json.RootElement.GetProperty("value").Clone();
        }
    }

    private static async Task<IdentityFactsSource> StartImpersonationAsync(
        HttpFixture host,
        Authorizer authorizer,
        Action<TasselliIdentityOptions>? configure = null,
        Action<IServiceCollection>? more = null,
        Action<WebApplication>? map = null
    )
    {
        var facts = new IdentityFactsSource();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            ["staff"]
        );
        facts.Principals[Target] = new(Target, ["customer"]);
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        passwords.Set(Target, StoredPassword);
        await StartIdentityAsync(
            host,
            facts,
            configure: options =>
            {
                options.Impersonation.Enabled = true;
                configure?.Invoke(options);
            },
            more: services =>
            {
                services.AddSingleton<IPasswordCredentialStore>(passwords);
                services.AddSingleton<IImpersonationAuthorizer>(authorizer);
                more?.Invoke(services);
            },
            map: app =>
            {
                app.MapTasselliImpersonation();
                map?.Invoke(app);
            }
        );
        return facts;
    }

    // A passkey enrolled by the staff member from a primary session.
    private static async Task<PasskeyTests.SoftwareAuthenticator> StaffDeviceAsync(
        HttpFixture host,
        Caller? primary = null
    )
    {
        var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            primary ?? await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        return device;
    }

    // A fresh staff passkey login that starts impersonating user-2.
    private static async Task<Caller> ImpersonatingAsync(
        HttpFixture host,
        SessionProfile profile,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        Caller caller = await Caller.PasskeyLoginAsync(host, profile, device);
        caller.Adopt(
            await ValueAsync(
                await caller.SendAsync(
                    Impersonation + caller.Path,
                    Start("user-2")
                )
            )
        );
        return caller;
    }

    // The status and, for a ResultEnvelope, the refused action; the flat
    // /auth/session body carries only the code.
    private static async Task<(HttpStatusCode, string?)> RefusalAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            JsonElement root = json.RootElement;
            if (root.TryGetProperty("error", out JsonElement error))
            {
                Assert.Equal(
                    ImpersonationRefusedError.DefaultCode,
                    error.GetProperty("code").GetString()
                );
                return (
                    response.StatusCode,
                    error.GetProperty("action").GetString()
                );
            }
            Assert.Equal(
                ImpersonationRefusedError.DefaultCode,
                root.GetProperty("code").GetString()
            );
            return (response.StatusCode, null);
        }
    }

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

    private static void AddRestrictionFixtures(IServiceCollection services)
    {
        services.AddTasselliAuthorization(
            new PermissionDefinition(
                "test.secret.read",
                "test",
                "Read a secret in the restriction fixture."
            ),
            new PermissionDefinition(
                "test.secret.denied",
                "test",
                "A permission no fixture user holds."
            )
        );
        services.AddScoped<IPermissionRequestBinder, AnyUserBinder>();
        services.AddScoped<IPermissionAuthorizer, GrantAll>();
    }

    private static void MapRestrictionFixtures(WebApplication app)
    {
        app.MapGet("/restricted/enroll", (ClaimsPrincipal user) =>
                user.FindFirstValue(InteractiveSessionDefaults.RestrictionClaim)
            )
            .RequireAuthorization()
            .AllowRestrictedSession(SessionRestrictionKind.EnrollmentOnly);
        app.MapGet("/restricted/setup", () => "setup")
            .RequireAuthorization()
            .AllowRestrictedSession(SessionRestrictionKind.SetupRequired);
        app.MapGet("/restricted/strict", () => "strict")
            .AllowRestrictedSession()
            .RequireUnrestrictedSession();
        app.MapGet("/restricted/permission", () => "secret")
            .RequireTasselliPermission("test.secret.read");
        app.MapPost(
                "/restricted/lift",
                async (
                    HttpContext http,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport
                ) =>
                {
                    SessionClient client = transport.ReadCurrent(http);
                    try
                    {
                        return Results.Ok(
                            await sessions.LiftRestrictionAsync(
                                transport.AccessToken(http, client),
                                client
                            )
                        );
                    }
                    catch (StrongAuthenticationException error)
                    {
                        return Results.Json(
                            new { code = error.Code },
                            statusCode: 403
                        );
                    }
                }
            )
            .RequireAuthorization()
            .AllowRestrictedSession();
    }

    private static async Task<string> StepUpAsync(Caller caller) =>
        await ProofAsync(await caller.SendAsync("/fixture/step-up", new { }));

    // Stands in for the host's step-up flow (OIDC reauthentication, TOTP or
    // passkey) and for a sensitive endpoint that builds its actor from the
    // validated session, copying the elevation.
    private static void MapElevationFixtures(WebApplication app)
    {
        app.MapPost(
                "/fixture/step-up",
                async (
                    HttpContext http,
                    IStrongAuthenticationAuthority authority,
                    IStrongAuthenticationStore store,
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
                    ((StrongAuthenticationTests.TestAuthority)authority).Actor =
                        new(
                            subject,
                            feature.Client.Binding,
                            clock.GetUtcNow(),
                            AuthenticationAssurance.Primary,
                            account.SecurityVersion
                        );
                    return Results.Ok(
                        await authentication.CompletePrimaryStepUpAsync(
                            account.CredentialVersion,
                            account.SessionVersion
                        )
                    );
                }
            )
            .RequireAuthorization();
        app.MapPost(
                "/fixture/elevated-action",
                async (
                    HttpContext http,
                    IStrongAuthenticationAuthority authority,
                    StrongAuthenticationService authentication
                ) =>
                {
                    SessionHttpIdentityFeature feature =
                        http.Features.Get<SessionHttpIdentityFeature>()!;
                    SessionAuthentication login = feature
                        .Identity
                        .Session
                        .Authentication;
                    ((StrongAuthenticationTests.TestAuthority)authority).Actor =
                        new(
                            login.Subject,
                            feature.Client.Binding,
                            login.AuthenticatedAt,
                            login.Assurance,
                            login.SecurityVersion
                        )
                        {
                            Elevation = feature.Identity.Session.Elevation,
                        };
                    await authentication.RequireCurrentAssuranceAsync(
                        http.RequestAborted
                    );
                    return Results.Text(
                        http.User.FindFirst(
                            InteractiveSessionDefaults.ElevatedUntilClaim
                        )?.Value
                    );
                }
            )
            .RequireAuthorization();
    }

    private static async Task EnrollPasskeyAsync(
        Caller caller,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        JsonElement registration = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/passkeys/enrollment",
                new { }
            )
        );
        using var credential = JsonDocument.Parse(
            device.Register(registration.GetProperty("publicKey").GetRawText())
        );
        caller.AdoptRaised(
            await ValueAsync(
                await caller.SendAsync(
                    Identity + "/factors/passkeys/enrollment/complete",
                    new
                    {
                        challengeId = registration
                            .GetProperty("challengeId")
                            .GetString(),
                        credential = credential.RootElement.Clone(),
                        name = "Laptop",
                    }
                )
            )
        );
    }

    private static object Start(string userId) =>
        new
        {
            userId = TestUserIds.Text(userId),
            reasonCode = "support",
            requestId = InteractiveSessionService.NewRequestId(),
        };

    private static async Task<string> ProofAsync(HttpResponseMessage response)
    {
        using (response)
        {
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.GetProperty("token").GetString()!;
        }
    }

    private static Task StartAssuranceAsync(
        HttpFixture host,
        Action<TasselliAssuranceOptions>? configure = null,
        Action<IServiceCollection>? more = null
    ) =>
        host.StartAsync(
            services: services =>
            {
                more?.Invoke(services);
                services.AddTasselliAssurance(configure);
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

    private static void MapAssuranceFixtures(WebApplication app)
    {
        var five = TimeSpan.FromMinutes(5);
        app.MapPost("/assurance/primary", StepUpSeen)
            .RequireTasselliAssurance(AuthenticationAssurance.Primary, five);
        app.MapPost("/assurance/ten-seconds", StepUpSeen)
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                TimeSpan.FromSeconds(10)
            );
        app.MapPost("/assurance/mfa", StepUpSeen)
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                five
            );
        app.MapPost("/assurance/accept", StepUpSeen).AcceptTasselliStepUp();
        app.MapPost("/assurance/plain", StepUpSeen).RequireAuthorization();
        app.MapPost("/assurance/denied", StepUpSeen)
            .RequireTasselliAssurance(AuthenticationAssurance.Primary, five)
            .RequireTasselliPermission("test.secret.denied");
        foreach (
            (string path, string permission) in new[]
            {
                ("/assurance/chain", "test.secret.read"),
                ("/assurance/chain-denied", "test.secret.denied"),
            }
        )
        {
            app.MapPost(path, StepUpSeen)
                .RequireTasselliAssurance(
                    AuthenticationAssurance.Primary,
                    five,
                    allowElevation: true
                )
                .RequireTasselliPermission(permission)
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
            .RequireTasselliAssurance(AuthenticationAssurance.Primary, five);
        RouteGroupBuilder group = app.MapGroup("/assurance/group")
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                TimeSpan.FromMinutes(10),
                allowElevation: true
            );
        group.MapPost("/open", StepUpSeen);
        group
            .MapPost("/folded", StepUpSeen)
            .RequireTasselliAssurance(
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
            .AcceptTasselliStepUp();
        app.MapControllers()
            .RequireTasselliAssurance(AuthenticationAssurance.Primary, five);
    }

    private static IResult StepUpSeen(AuthenticationActorScope scope) =>
        Results.Json(new { stepUp = scope.StepUp?.Assurance.ToString() });

    // A JSON body sent exactly as written.
    private sealed record RawJson(string Text);

    private sealed class UppercaseGuidConverter
        : System.Text.Json.Serialization.JsonConverter<Guid>
    {
        public override Guid Read(
            ref Utf8JsonReader reader,
            Type typeToConvert,
            JsonSerializerOptions options
        ) => reader.GetGuid();

        public override void Write(
            Utf8JsonWriter writer,
            Guid value,
            JsonSerializerOptions options
        ) => writer.WriteStringValue(value.ToString("D").ToUpperInvariant());
    }

    private sealed class Browser(HttpFixture host)
    {
        private readonly Dictionary<string, string> _cookies = new(
            StringComparer.Ordinal
        );
        public string Csrf { get; set; } = "";

        public string? CookieValue(string name) =>
            _cookies.GetValueOrDefault(name);

        public async Task BeginAsync()
        {
            using HttpResponseMessage response = await SendAsync(
                "/auth/session/browser/context"
            );
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            Csrf = json.RootElement.GetProperty("csrfToken").GetString()!;
        }

        public async Task<string> PrimaryProofAsync()
        {
            using HttpResponseMessage response = await SendAsync(
                "/fixture/browser/primary",
                new { }
            );
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.GetProperty("token").GetString()!;
        }

        public async Task<JsonElement> JsonAsync(string path, object body)
        {
            using HttpResponseMessage response = await SendAsync(path, body);
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            if (
                json.RootElement.TryGetProperty(
                    "csrfToken",
                    out JsonElement csrf
                )
            )
            {
                Csrf = csrf.GetString()!;
            }
            return json.RootElement.Clone();
        }

        public async Task<HttpResponseMessage> SendAsync(
            string path,
            object? body = null,
            bool csrf = true,
            (string Name, string Value)[]? headers = null,
            HttpMethod? method = null
        )
        {
            HttpResponseMessage response = await host.SendAsync(
                path,
                body,
                cookie: _cookies.Count == 0
                    ? null
                    : string.Join(
                        "; ",
                        _cookies.Select(value => value.Key + "=" + value.Value)
                    ),
                origin: "https://example.test",
                csrf: csrf ? Csrf : null,
                headers: headers,
                method: method
            );
            if (
                response.Headers.TryGetValues(
                    "Set-Cookie",
                    out IEnumerable<string>? values
                )
            )
            {
                foreach (string value in values)
                {
                    string[] pair = value.Split(';')[0].Split('=', 2);
                    if (pair[1].Length == 0)
                    {
                        _cookies.Remove(pair[0]);
                    }
                    else
                    {
                        _cookies[pair[0]] = pair[1];
                    }
                }
            }
            return response;
        }
    }

    private sealed class HttpFixture : IAsyncDisposable
    {
        // A host with access audits the Deny of its session /login.
        public SessionFixture State { get; } = new(access: true);
        public WebApplication App { get; private set; } = null!;
        public HttpClient Client { get; private set; } = null!;
        public int Writes { get; private set; }

        /// <summary>The store the access tests register, which keeps the access evaluations it was asked to record.</summary>
        public IStrongAuthenticationStore? Audit { get; set; }

        /// <summary>Runs the fixture primary login through AuthenticationActorScope.RunAsAsync.</summary>
        public bool PrimaryThroughSeam { get; set; }

        /// <summary>The socket peer of every request; null leaves the one an earlier middleware set.</summary>
        public string? Peer { get; set; } = "192.0.2.45";

        /// <summary>Lets an AsyncLocal of the test, such as AccessMetrics, reach the request pipeline.</summary>
        public bool PreserveContext { get; set; }

        public async Task StartAsync(
            Action<SessionHttpOptions>? configure = null,
            Action<IServiceCollection>? services = null,
            Action<WebApplication>? map = null
        )
        {
            await State.InitializeAsync();
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer(server =>
                server.PreserveExecutionContext = PreserveContext
            );
            builder.Services.AddSingleton<TimeProvider>(State.Base.Clock);
            builder.Services.AddSingleton<IStrongAuthenticationStore>(
                State.Base.Store
            );
            builder.Services.AddSingleton<IInteractiveSessionStore>(
                State.Base.Store
            );
            builder.Services.AddSingleton<ISessionPrincipalSource>(
                State.Principals
            );
            builder.Services.AddSingleton<IStrongAuthenticationAuthority>(
                State.Base.Authority
            );
            builder.Services.AddStrongAuthentication(options =>
            {
                options.Authority = "cloud";
                options.Issuer = "Test";
                options.Methods =
                    StrongAuthenticationMethods.Passkey
                    | StrongAuthenticationMethods.Primary;
            });
            builder.Services.AddInteractiveSessions(options =>
            {
                options.Authority = "cloud";
                options.ApplicationId = "test-product";
            });
            builder.Services.AddNativePasskeys(options =>
            {
                options.RelyingPartyId = "example.test";
                options.Origins =
                [
                    "https://example.test",
                    "https://login.example.test",
                ];
            });
            builder.Services.AddAuthentication(
                InteractiveSessionDefaults.Scheme
            );
            builder.Services.AddAuthorization();
            AddRestrictionFixtures(builder.Services);
            builder.Services.AddTasselliSessionHttp(options =>
            {
                options.BrowserOrigins = ["https://example.test"];
                options.NativeClients =
                [
                    new(
                        "ios",
                        NativePlatform.Ios,
                        "TEAM123456.com.example.ios",
                        [],
                        ["capacitor://localhost"]
                    ),
                    new(
                        "android",
                        NativePlatform.Android,
                        "com.example.android",
                        [string.Join(':', Enumerable.Repeat("11", 32))],
                        ["https://localhost"]
                    ),
                ];
                configure?.Invoke(options);
            });
            builder.Services.AddSingleton<IAuthenticationStateProtector>(
                new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                )
            );
            services?.Invoke(builder.Services);
            App = builder.Build();
            App.UseRouting();
            App.Use(
                async (http, next) =>
                {
                    if (Peer is not null)
                    {
                        http.Connection.RemoteIpAddress = IPAddress.Parse(Peer);
                    }
                    try
                    {
                        await next(http);
                    }
                    catch (StrongAuthenticationException error)
                    {
                        http.Response.StatusCode = 401;
                        await http.Response.WriteAsJsonAsync(
                            new { code = error.Code }
                        );
                    }
                }
            );
            App.UseCors();
            App.UseAuthentication();
            App.UseAuthorization();
            App.MapTasselliSessions();
            App.MapTasselliAppAssociations();
            App.MapPost("/protected-write", () =>
                {
                    Writes++;
                    return Results.Ok();
                })
                .RequireAuthorization();
            MapRestrictionFixtures(App);
            MapElevationFixtures(App);
            map?.Invoke(App);
            App.MapGet("/fixture/ticket-expiry", async (HttpContext http) =>
                    (
                        await http.AuthenticateAsync(
                            InteractiveSessionDefaults.Scheme
                        )
                    )
                        .Properties
                        ?.ExpiresUtc
                )
                .RequireAuthorization();
            // These fixture endpoints simulate a separately verified primary identity.
            // Production hosts must bind their real directory/OIDC/password authority.
            App.MapPost(
                    "/fixture/{profile}/primary",
                    async (
                        HttpContext http,
                        string profile,
                        SessionHttpTransport transport,
                        StrongAuthenticationService authentication,
                        AuthenticationActorScope scope
                    ) =>
                    {
                        SessionClient client = transport.ReadClient(
                            http,
                            profile == "native"
                                ? SessionProfile.Native
                                : SessionProfile.Browser
                        );
                        if (client.Profile == SessionProfile.Browser)
                        {
                            transport.ValidateBrowserWrite(http, client);
                        }
                        SetActor(client, primary: true);
                        // Through the seam only for hosts on the Tasselli
                        // default authority; the others keep the 0.24 path.
                        return Results.Ok(
                            PrimaryThroughSeam
                                ? await scope.RunAsAsync(
                                    State.Base.Authority.Actor,
                                    () =>
                                        authentication.CompletePrimaryLoginAsync()
                                )
                                : await authentication.CompletePrimaryLoginAsync()
                        );
                    }
                )
                .AllowAnonymous();
            foreach (bool enroll in new[] { true, false })
            {
                string route = enroll ? "enroll" : "login";
                App.MapPost(
                        "/fixture/{profile}/" + route + "/options",
                        async (
                            HttpContext http,
                            string profile,
                            SessionHttpTransport transport,
                            StrongAuthenticationService authentication
                        ) =>
                        {
                            SessionClient client = transport.ReadClient(
                                http,
                                profile == "native"
                                    ? SessionProfile.Native
                                    : SessionProfile.Browser
                            );
                            if (client.Profile == SessionProfile.Browser)
                            {
                                transport.ValidateBrowserWrite(http, client);
                            }
                            SetActor(client, enroll);
                            return Results.Ok(
                                enroll
                                    ? await authentication.BeginPasskeyEnrollmentAsync()
                                    : await authentication.BeginPasskeyLoginAsync()
                            );
                        }
                    )
                    .AllowAnonymous();
                App.MapPost(
                        "/fixture/{profile}/" + route + "/complete",
                        async (
                            HttpContext http,
                            string profile,
                            SessionHttpTransport transport,
                            StrongAuthenticationService authentication
                        ) =>
                        {
                            SessionClient client = transport.ReadClient(
                                http,
                                profile == "native"
                                    ? SessionProfile.Native
                                    : SessionProfile.Browser
                            );
                            if (client.Profile == SessionProfile.Browser)
                            {
                                transport.ValidateBrowserWrite(http, client);
                            }
                            SetActor(client, enroll);
                            JsonElement json =
                                await http.Request.ReadFromJsonAsync<JsonElement>();
                            string id = json.GetProperty("challengeId")
                                .GetString()!;
                            string credential = json.GetProperty("credential")
                                .GetString()!;
                            if (enroll)
                            {
                                await authentication.CompletePasskeyEnrollmentAsync(
                                    id,
                                    credential,
                                    "Native key"
                                );
                                return Results.Ok(new { enrolled = true });
                            }
                            return Results.Ok(
                                await authentication.CompletePasskeyLoginAsync(
                                    id,
                                    credential
                                )
                            );
                        }
                    )
                    .AllowAnonymous();
            }
            await App.StartAsync();
            Client = App.GetTestClient();
            Client.BaseAddress = new Uri("https://example.test");
        }

        public async Task<string> NativeContextAsync(string id)
        {
            JsonElement json = await JsonAsync(
                "/auth/session/native/" + id + "/context",
                new { }
            );
            return json.GetProperty("binding").GetString()!;
        }

        public async Task<JsonElement> JsonAsync(
            string path,
            object body,
            string? binding = null
        )
        {
            using HttpResponseMessage response = await SendAsync(
                path,
                body,
                binding
            );
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.Clone();
        }

        public async Task<HttpResponseMessage> SendAsync(
            string path,
            object? body = null,
            string? binding = null,
            string? access = null,
            string? cookie = null,
            string? origin = null,
            string? csrf = null,
            bool insecure = false,
            (string Name, string Value)[]? headers = null,
            HttpMethod? method = null
        )
        {
            using var request = new HttpRequestMessage(
                method ?? (body is null ? HttpMethod.Get : HttpMethod.Post),
                (insecure ? "http://example.test" : "https://example.test")
                    + path
            );
            if (body is not null)
            {
                // A body the test shapes byte by byte is sent as is.
                request.Content = body is RawJson raw
                    ? new StringContent(
                        raw.Text,
                        System.Text.Encoding.UTF8,
                        "application/json"
                    )
                    : JsonContent.Create(body);
            }
            if (binding is not null)
            {
                request.Headers.Add(
                    SessionHttpTransport.BindingHeader,
                    binding
                );
            }
            if (access is not null)
            {
                request.Headers.Authorization = new("Bearer", access);
            }
            if (cookie is not null)
            {
                request.Headers.Add("Cookie", cookie);
            }
            if (origin is not null)
            {
                request.Headers.Add("Origin", origin);
            }
            if (csrf is not null && csrf.Length > 0)
            {
                request.Headers.Add(SessionHttpTransport.CsrfHeader, csrf);
            }
            foreach ((string name, string value) in headers ?? [])
            {
                request.Headers.Add(name, value);
            }
            return await Client.SendAsync(request);
        }

        public async ValueTask DisposeAsync()
        {
            Client?.Dispose();
            if (App is not null)
            {
                await App.DisposeAsync();
            }
            await State.DisposeAsync();
        }

        private void SetActor(SessionClient client, bool primary) =>
            State.Base.Authority.Actor = new(
                primary ? State.Base.Subject : null,
                client.Binding,
                primary ? State.Base.Clock.GetUtcNow() : null,
                primary
                    ? AuthenticationAssurance.Primary
                    : AuthenticationAssurance.None,
                primary ? 0 : null
            );
    }

    private sealed class Caller
    {
        private Browser? _browser;
        private HttpFixture _host = null!;
        private string? _binding;
        private string? _access;
        private string? _refresh;

        public JsonElement Login { get; private set; }
        public string Path => _browser is null ? "native" : "browser";

        public static async Task<Caller> LoginAsync(
            HttpFixture host,
            SessionProfile profile,
            string client = "ios"
        )
        {
            var caller = new Caller { _host = host };
            if (profile == SessionProfile.Browser)
            {
                caller._browser = new Browser(host);
                await caller._browser.BeginAsync();
                caller.Login = await caller._browser.JsonAsync(
                    "/auth/session/browser/login",
                    new
                    {
                        userId = TestUserIds.Text("user-1"),
                        proof = await caller._browser.PrimaryProofAsync(),
                        requestId = InteractiveSessionService.NewRequestId(),
                    }
                );
                return caller;
            }
            string binding = await host.NativeContextAsync(client);
            JsonElement proof = await host.JsonAsync(
                "/fixture/native/primary",
                new { },
                binding
            );
            caller.Login = await host.JsonAsync(
                "/auth/session/native/login",
                new
                {
                    userId = TestUserIds.Text("user-1"),
                    proof = proof.GetProperty("token").GetString(),
                    requestId = InteractiveSessionService.NewRequestId(),
                },
                binding
            );
            caller.Remember(caller.Login);
            return caller;
        }

        // A discoverable passkey login of the device's subject.
        public static async Task<Caller> PasskeyLoginAsync(
            HttpFixture host,
            SessionProfile profile,
            PasskeyTests.SoftwareAuthenticator device
        )
        {
            var caller = new Caller { _host = host };
            if (profile == SessionProfile.Browser)
            {
                caller._browser = new Browser(host);
                await caller._browser.BeginAsync();
                JsonElement options = await ValueAsync(
                    await caller._browser.SendAsync(
                        Identity + "/passkey-login/browser/begin",
                        new { }
                    )
                );
                caller.Adopt(
                    await ValueAsync(
                        await caller._browser.SendAsync(
                            Identity + "/passkey-login/browser/complete",
                            PasskeyLogin(options, device)
                        )
                    )
                );
                return caller;
            }
            string binding = await host.NativeContextAsync("ios");
            JsonElement begin = await ValueAsync(
                await host.SendAsync(
                    Identity + "/passkey-login/native/begin",
                    new { },
                    binding
                )
            );
            caller.Adopt(
                await ValueAsync(
                    await host.SendAsync(
                        Identity + "/passkey-login/native/complete",
                        PasskeyLogin(begin, device),
                        binding
                    )
                )
            );
            return caller;
        }

        public string? BrowserCookie(string name) =>
            _browser?.CookieValue(name);

        // Takes over the credentials of a grant this caller received.
        public void Adopt(JsonElement grant)
        {
            Login = grant;
            if (_browser is not null)
            {
                _browser.Csrf = grant.GetProperty("csrfToken").GetString()!;
            }
            else
            {
                Remember(grant);
            }
        }

        // Takes over the grant of an enrollment that raised the session;
        // a response without one leaves the credentials as they were.
        public void AdoptRaised(JsonElement value)
        {
            if (value.TryGetProperty("session", out _))
            {
                Adopt(value);
            }
        }

        public Task<HttpResponseMessage> SendAsync(
            string path,
            object? body = null,
            params (string Name, string Value)[] headers
        ) =>
            _browser is not null
                ? _browser.SendAsync(path, body, headers: headers)
                : _host.SendAsync(
                    path,
                    body,
                    _binding,
                    _access,
                    headers: headers
                );

        public Task<HttpResponseMessage> SendAsync(
            HttpMethod method,
            string path,
            object? body,
            params (string Name, string Value)[] headers
        ) =>
            _browser is not null
                ? _browser.SendAsync(
                    path,
                    body,
                    headers: headers,
                    method: method
                )
                : _host.SendAsync(
                    path,
                    body,
                    _binding,
                    _access,
                    headers: headers,
                    method: method
                );

        public Task<HttpResponseMessage> RequestAsync(
            HttpMethod method,
            string path,
            object? body = null
        ) =>
            _browser is not null
                ? _browser.SendAsync(path, body, method: method)
                : _host.SendAsync(
                    path,
                    body,
                    _binding,
                    _access,
                    method: method
                );

        public Task<HttpResponseMessage> PatchAsync(string path, object body) =>
            _browser is not null
                ? _browser.SendAsync(path, body, method: HttpMethod.Patch)
                : _host.SendAsync(
                    path,
                    body,
                    _binding,
                    _access,
                    method: HttpMethod.Patch
                );

        public Task<HttpResponseMessage> DeleteAsync(
            string path,
            params (string Name, string Value)[] headers
        ) =>
            _browser is not null
                ? _browser.SendAsync(
                    path,
                    headers: headers,
                    method: HttpMethod.Delete
                )
                : _host.SendAsync(
                    path,
                    binding: _binding,
                    access: _access,
                    headers: headers,
                    method: HttpMethod.Delete
                );

        // A write of this browser whose CSRF token the other site cannot
        // know: none, or one it made up.
        public async Task<HttpResponseMessage> ForgedAsync(
            string path,
            string? csrf
        )
        {
            string own = _browser!.Csrf;
            _browser.Csrf = csrf ?? "";
            try
            {
                return await _browser.SendAsync(path, new { });
            }
            finally
            {
                _browser.Csrf = own;
            }
        }

        public Task<HttpResponseMessage> SendRefreshAsync() =>
            _browser is not null
                ? _browser.SendAsync(
                    "/auth/session/browser/refresh",
                    new { requestId = InteractiveSessionService.NewRequestId() }
                )
                : _host.SendAsync(
                    "/auth/session/native/refresh",
                    new
                    {
                        refreshToken = _refresh,
                        requestId = InteractiveSessionService.NewRequestId(),
                    },
                    _binding
                );

        public Task<HttpResponseMessage> LogoutAsync() =>
            _browser is not null
                ? _browser.SendAsync("/auth/session/browser/logout", new { })
                : _host.SendAsync(
                    "/auth/session/native/logout",
                    new { refreshToken = _refresh },
                    _binding
                );

        // A new CSRF token for a browser that was away longer than one lives.
        public Task ReturnAsync() =>
            _browser?.BeginAsync() ?? Task.CompletedTask;

        public async Task<JsonElement> RefreshAsync()
        {
            using HttpResponseMessage response = await SendRefreshAsync();
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            JsonElement value = json.RootElement.Clone();
            if (_browser is not null)
            {
                _browser.Csrf = value.GetProperty("csrfToken").GetString()!;
            }
            else
            {
                Remember(value);
            }
            return value;
        }

        private void Remember(JsonElement grant)
        {
            _binding = grant.GetProperty("binding").GetString();
            _access = grant.GetProperty("accessToken").GetString();
            _refresh = grant.GetProperty("refreshToken").GetString();
        }
    }

    private sealed class Authorizer : IImpersonationAuthorizer
    {
        // Null denies.
        public TimeSpan? Lifetime { get; set; } = TimeSpan.FromHours(1);

        public List<ImpersonationRequest> Requests { get; } = [];

        public Task<ImpersonationGrant?> AuthorizeAsync(
            ImpersonationRequest request,
            CancellationToken cancellationToken
        )
        {
            Requests.Add(request);
            return Task.FromResult(
                Lifetime is { } lifetime
                    ? new ImpersonationGrant(lifetime)
                    : null
            );
        }
    }

    private sealed class PlainHasher : IPasswordHasher
    {
        public string Hash(string password) => "plain$" + password;

        public PasswordVerification Verify(
            string password,
            string expectedHash
        ) =>
            expectedHash == Hash(password)
                ? PasswordVerification.Success
                : PasswordVerification.Failed;

        public bool IsSupportedHash(string storedHash) =>
            storedHash.StartsWith("plain$", StringComparison.Ordinal);
    }

    private sealed class MemoryPasswords : IPasswordCredentialStore
    {
        private readonly ConcurrentDictionary<
            AuthenticationSubject,
            PasswordCredential
        > _credentials = new();

        public void Set(AuthenticationSubject subject, string password) =>
            _credentials[subject] = new(
                subject,
                "plain$" + password,
                1,
                DateTimeOffset.UnixEpoch
            );

        public Task<PasswordCredential?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult(_credentials.GetValueOrDefault(subject));

        public Task<PasswordWriteStatus> WriteAsync(
            PasswordWrite write,
            CancellationToken cancellationToken
        )
        {
            _credentials[write.Subject] = new(
                write.Subject,
                write.Hash,
                (_credentials.GetValueOrDefault(write.Subject)?.Version ?? 0)
                    + 1,
                write.Now
            );
            return Task.FromResult(PasswordWriteStatus.Written);
        }

        public Task RecordRejectionAsync(
            string authority,
            AuthenticationSubject? subject,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }

    private sealed class MemoryLimiter : IAuthenticationAttemptLimiter
    {
        private readonly Dictionary<
            (string, string, TimeSpan),
            List<DateTimeOffset>
        > _attempts = [];

        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            lock (_attempts)
            {
                (ActionLimitKey key, List<DateTimeOffset> list)[] windows =
                [
                    .. keys.Select(key =>
                    {
                        List<DateTimeOffset> list = _attempts.GetValueOrDefault(
                            (key.Name, key.Partition, key.Window)
                        ) ?? [];
                        list.RemoveAll(at => at <= now - key.Window);
                        _attempts[(key.Name, key.Partition, key.Window)] = list;
                        return (key, list);
                    }),
                ];
                if (windows.Any(item => item.list.Count >= item.key.Max))
                {
                    return Task.FromResult(
                        Result.Failure(
                            new RetryAfterError(
                                "Authentication.AttemptsExceeded",
                                "Too many attempts.",
                                60
                            )
                        )
                    );
                }
                foreach ((_, List<DateTimeOffset> list) in windows)
                {
                    list.Add(now);
                }
                return Task.FromResult(Result.Success());
            }
        }

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        )
        {
            lock (_attempts)
            {
                foreach (ActionLimitKey key in keys)
                {
                    _attempts
                        .GetValueOrDefault(
                            (key.Name, key.Partition, key.Window)
                        )
                        ?.Remove(acquiredAt);
                }
            }
            return Task.CompletedTask;
        }
    }

    private sealed class AnyUserBinder : IPermissionRequestBinder
    {
        public Task<PermissionBinding?> BindAsync(
            ClaimsPrincipal principal,
            object? resource,
            CancellationToken cancellationToken = default
        ) =>
            Task.FromResult<PermissionBinding?>(
                new(
                    new(
                        "cloud",
                        principal.FindFirstValue(
                            Tasselli.Kernel.Security.TasselliClaimTypes.UserId
                        ) ?? "none",
                        PermissionActorKind.Human
                    )
                )
            );
    }

    private sealed class GrantAll : IPermissionAuthorizer
    {
        public Task<bool> IsGrantedAsync(
            PermissionRequest request,
            CancellationToken cancellationToken = default
        ) => Task.FromResult(request.Permission.Id != "test.secret.denied");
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
