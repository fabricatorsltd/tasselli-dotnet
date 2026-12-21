using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

public static class SessionEndpoints
{
    private static readonly JsonSerializerOptions Json =
        new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            RespectNullableAnnotations = true,
            RespectRequiredConstructorParameters = true,
            MaxDepth = 16,
        }.AddErrorPolymorphism();

    // A rejected proof on /elevate leaves the session valid, so it must not
    // look like an expired session to client interceptors.
    private static readonly string[] ElevationInputErrors =
    [
        "Authentication.InvalidProof",
        "Authentication.InvalidInput",
    ];

    // A step-up proof the revocation routes could not redeem.
    private static readonly string[] RevocationInputErrors =
    [
        "Authentication.InvalidProof",
        "Authentication.InvalidInput",
        "Authentication.MethodUnavailable",
    ];

    // Another request redeemed the same step-up proof first: 409 as on
    // AcceptTasselliStepUp, so a client never reads it as an expired session.
    private static readonly string[] RevocationConflicts =
    [
        "Authentication.Conflict",
    ];

    // The 403 codes of the session /login and /elevate (RFC 0002, HTTP and
    // wire changes); /refresh lists none, a Deny there is 401 InvalidSession.
    private static readonly string[] LoginForbidden =
    [
        "Authentication.AccessDenied",
        "Authentication.MfaSetupRequired",
    ];

    private static readonly string[] ElevationForbidden =
    [
        "Authentication.AccessDenied",
    ];

    private static readonly string[] CredentialRelations =
    [
        "delegate_permission/common.get_login_creds",
    ];

    public static IServiceCollection AddTasselliSessionHttp(
        this IServiceCollection services,
        Action<SessionHttpOptions> configure
    )
    {
        services.AddCors();
        services
            .AddOptions<Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions>()
            .Configure<IOptions<SessionHttpOptions>>(
                (cors, settings) =>
                {
                    SessionHttpOptions options = settings.Value;
                    string[] native =
                    [
                        .. options
                            .NativeClients.SelectMany(client =>
                                client.WebViewOrigins
                            )
                            .Distinct(StringComparer.Ordinal),
                    ];
                    cors.AddPolicy(
                        InteractiveSessionDefaults.BrowserCors,
                        policy =>
                            policy
                                .WithOrigins(options.BrowserOrigins)
                                .AllowAnyHeader()
                                .AllowAnyMethod()
                                .AllowCredentials()
                    );
                    cors.AddPolicy(
                        InteractiveSessionDefaults.NativeCors,
                        policy =>
                            policy
                                .WithOrigins(native)
                                .AllowAnyHeader()
                                .AllowAnyMethod()
                    );
                    cors.AddPolicy(
                        InteractiveSessionDefaults.ReadCors,
                        policy =>
                            policy
                                .WithOrigins([
                                    .. options
                                        .BrowserOrigins.Concat(native)
                                        .Distinct(StringComparer.Ordinal),
                                ])
                                .AllowAnyHeader()
                                .WithMethods("GET")
                                .AllowCredentials()
                    );
                }
            );
        services
            .AddOptions<SessionHttpOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Configure explicit browser origins and native clients."
            )
            .ValidateOnStart();
        services.AddProtectedAuthenticationState();
        services.AddScoped<SessionHttpTransport>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                Microsoft.AspNetCore.Authorization.IAuthorizationHandler,
                UnrestrictedSessionHandler
            >()
        );
        services
            .AddAuthentication()
            .AddScheme<
                Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions,
                InteractiveSessionHandler
            >(InteractiveSessionDefaults.Scheme, _ => { });
        return services;
    }

    public static RouteGroupBuilder MapTasselliSessions(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/session"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        RouteServices.Require(
            endpoints,
            nameof(MapTasselliSessions),
            typeof(InteractiveSessionService),
            typeof(SessionHttpTransport)
        );
        RouteGroupBuilder group = endpoints
            .MapGroup(prefix)
            .RequireCors(InteractiveSessionDefaults.ReadCors);
        group
            .MapGet(
                "/browser/context",
                (HttpContext http, SessionHttpTransport transport) =>
                    HandleAsync(http, () =>
                    {
                        SessionClient client = transport.BeginBrowser(http);
                        return Task.FromResult<IResult>(
                            Results.Ok(
                                new
                                {
                                    csrfToken = transport.CreateCsrf(client),
                                    requestId = InteractiveSessionService.NewRequestId(),
                                }
                            )
                        );
                    })
            )
            .AllowAnonymous()
            .RequireCors(InteractiveSessionDefaults.BrowserCors);
        group
            .MapPost(
                "/native/{clientId}/context",
                (
                    HttpContext http,
                    string clientId,
                    SessionHttpTransport transport
                ) =>
                    HandleAsync(http, () =>
                        Task.FromResult<IResult>(
                            Results.Ok(
                                new
                                {
                                    binding = transport.BeginNative(
                                        http,
                                        clientId
                                    ),
                                    requestId = InteractiveSessionService.NewRequestId(),
                                }
                            )
                        )
                    )
            )
            .AllowAnonymous()
            .RequireCors(InteractiveSessionDefaults.NativeCors);
        MapProfile(group, "browser", SessionProfile.Browser);
        MapProfile(group, "native", SessionProfile.Native);
        group
            .MapGet("/me", (HttpContext http) =>
                Results.Ok(
                    Info(
                        http.Features.Get<SessionHttpIdentityFeature>()!.Identity.Session
                    )
                )
            )
            .RequireAuthorization(
                new Microsoft.AspNetCore.Authorization.AuthorizeAttribute
                {
                    AuthenticationSchemes = InteractiveSessionDefaults.Scheme,
                }
            )
            .AllowRestrictedSession();
        return group;
    }

    public static IEndpointRouteBuilder MapTasselliAppAssociations(
        this IEndpointRouteBuilder endpoints
    )
    {
        endpoints
            .MapGet(
                "/.well-known/apple-app-site-association",
                (
                    HttpContext http,
                    IOptions<NativePasskeyOptions> passkeys,
                    IOptions<SessionHttpOptions> clients
                ) =>
                {
                    RequireAssociationHost(http, passkeys.Value);
                    return Results.Json(
                        new
                        {
                            webcredentials = new
                            {
                                apps = clients
                                    .Value.NativeClients.Where(client =>
                                        client.Platform == NativePlatform.Ios
                                    )
                                    .Select(client => client.ApplicationId)
                                    .ToArray(),
                            },
                        }
                    );
                }
            )
            .AllowAnonymous();
        endpoints
            .MapGet(
                "/.well-known/assetlinks.json",
                (
                    HttpContext http,
                    IOptions<NativePasskeyOptions> passkeys,
                    IOptions<SessionHttpOptions> clients
                ) =>
                {
                    RequireAssociationHost(http, passkeys.Value);
                    return Results.Json(
                        clients
                            .Value.NativeClients.Where(client =>
                                client.Platform == NativePlatform.Android
                            )
                            .Select(client => new
                            {
                                relation = CredentialRelations,
                                target = new
                                {
                                    @namespace = "android_app",
                                    package_name = client.ApplicationId,
                                    sha256_cert_fingerprints = client.CertificateFingerprints,
                                },
                            })
                    );
                }
            )
            .AllowAnonymous();
        return endpoints;
    }

    internal static SessionClient ClientForWrite(
        HttpContext http,
        SessionHttpTransport transport,
        SessionProfile profile
    )
    {
        SessionClient client = transport.ReadClient(http, profile);
        if (profile == SessionProfile.Browser)
        {
            transport.ValidateBrowserWrite(http, client);
        }
        return client;
    }

    // Writes the grant to the transport and returns the login response value.
    // Only with AddTasselliSessionAssertions: the assertion cookie (browser)
    // or the "context" member (native, null when none was issued).
    internal static async Task<object> GrantAsync(
        HttpContext http,
        SessionHttpTransport transport,
        SessionGrant grant
    )
    {
        string binding = transport.WriteGrant(http, grant);
        SessionAssertionIssuer? issuer =
            http.RequestServices.GetService<SessionAssertionIssuer>();
        string? assertion = null;
        if (issuer is not null)
        {
            (SessionState current, bool confirmed) = await issuer.CurrentAsync(
                grant,
                http.RequestAborted
            );
            assertion = confirmed
                ? await issuer.IssueAsync(
                    current,
                    grant.AccessExpiresAt,
                    http.RequestAborted
                )
                : null;
            if (grant.Session.Profile == SessionProfile.Browser)
            {
                transport.WriteContext(
                    http,
                    assertion,
                    grant.AccessExpiresAt,
                    grant.Session.Persistent
                );
            }
        }
        if (grant.Session.Profile == SessionProfile.Browser)
        {
            return new
            {
                session = Info(grant.Session),
                csrfToken = transport.CreateCsrf(
                    new(
                        grant.Session.Profile,
                        grant.Session.ClientId,
                        grant.Binding
                    )
                ),
            };
        }
        return issuer is null
            ? new
            {
                session = Info(grant.Session),
                accessToken = grant.AccessToken,
                refreshToken = grant.RefreshToken,
                binding,
                grant.AccessExpiresAt,
                grant.RefreshExpiresAt,
            }
            : new
            {
                session = Info(grant.Session),
                accessToken = grant.AccessToken,
                refreshToken = grant.RefreshToken,
                binding,
                grant.AccessExpiresAt,
                grant.RefreshExpiresAt,
                context = assertion,
            };
    }

    // Logout and revoke-all; the assertion cookie only when assertions are
    // registered, so 0.25 responses keep their header set.
    internal static void ClearBrowser(
        HttpContext http,
        SessionHttpTransport transport
    )
    {
        transport.ClearBrowser(http);
        if (
            http.RequestServices.GetService<SessionAssertionIssuer>()
            is not null
        )
        {
            transport.WriteContext(http, null, default, false);
        }
    }

    // Reads at most maximumBytes of JSON with the session reader rules.
    internal static async Task<T> ReadAsync<T>(
        HttpContext http,
        int maximumBytes = 8192
    )
    {
        if (!http.Request.HasJsonContentType())
        {
            throw new BadHttpRequestException("JSON required.");
        }
        // The declared length only sizes the first buffer: the cap counts the
        // bytes read, and a body past its declared length still fits.
        byte[] buffer = new byte[
            (int)
                Math.Clamp(
                    http.Request.ContentLength ?? maximumBytes,
                    0,
                    maximumBytes
                ) + 1
        ];
        try
        {
            int length = 0,
                read;
            while (
                (
                    read = await http.Request.Body.ReadAsync(
                        buffer.AsMemory(length),
                        http.RequestAborted
                    )
                ) > 0
            )
            {
                length += read;
                if (length > maximumBytes)
                {
                    throw new BadHttpRequestException("Input too large.");
                }
                if (length == buffer.Length)
                {
                    byte[] larger = new byte[maximumBytes + 1];
                    buffer.CopyTo(larger, 0);
                    CryptographicOperations.ZeroMemory(buffer);
                    buffer = larger;
                }
            }
            return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, length), Json)
                ?? throw new BadHttpRequestException("JSON required.");
        }
        finally
        {
            // The body can hold passwords and tokens.
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    // An account change proof belongs to its change (RFC 0010): /elevate
    // refuses it unspent before the session store is asked, whatever that
    // store does with the completion.
    private static async Task RefuseAccountChangeProofAsync(
        HttpContext http,
        string? proof
    )
    {
        if (
            string.IsNullOrEmpty(proof)
            || proof.Length > 128
            || http.Features.Get<SessionHttpIdentityFeature>()
                is not { } feature
            || http.RequestServices.GetService<IStrongAuthenticationStore>()
                is not { } store
        )
        {
            return;
        }
        string hash = AuthenticationRules.Hash(proof);
        AuthenticationAccount? account = await store.ReadAsync(
            feature.Identity.Session.Authentication.Subject,
            http.RequestAborted
        );
        if (
            account is not null
            && account.Completions.Any(completion =>
                completion.TokenHash == hash && completion.AccountChange
            )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidProof"
            );
        }
    }

    // The Login point of the session /login, judged once the proof is spent.
    // A host with access always judges it: a LoginAccess that is missing or
    // not active on the route fails closed instead of skipping.
    private static Func<
        SessionAuthentication,
        CancellationToken,
        Task
    >? LoginAdmission(HttpContext http, SessionClient client)
    {
        if (http.RequestServices.GetService<IAccessRequestContext>() is null)
        {
            return null;
        }
        LoginAccess access =
            http.RequestServices.GetRequiredService<LoginAccess>();
        string? clientId = TasselliAssurance.NativeClientId(client);
        return access.Active
            ? (login, token) => access.AdmitProofAsync(login, clientId, token)
            : (_, _) => throw LoginAccess.Unavailable();
    }

    private static void MapProfile(
        RouteGroupBuilder group,
        string path,
        SessionProfile profile
    )
    {
        group = group
            .MapGroup("/" + path)
            .RequireCors(
                profile == SessionProfile.Browser
                    ? InteractiveSessionDefaults.BrowserCors
                    : InteractiveSessionDefaults.NativeCors
            );
        group
            .MapPost(
                "/login",
                (
                    HttpContext http,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport,
                    IOptions<InteractiveSessionOptions> options
                ) =>
                    HandleAsync(
                        http,
                        async () =>
                        {
                            SessionClient client = ClientForWrite(
                                http,
                                transport,
                                profile
                            );
                            await AnonymousAccess.RequireLoginAsync(
                                http,
                                "Authentication.InvalidProof"
                            );
                            LoginInput input = await ReadAsync<LoginInput>(
                                http
                            );
                            SessionGrant grant =
                                await sessions.LoginWithInformationAsync(
                                    new(
                                        options.Value.Authority,
                                        AuthenticationRules.ParseUserId(
                                            input.UserId
                                        )
                                    ),
                                    input.Proof,
                                    input.RequestId,
                                    client,
                                    transport.ReadLoginInformation(
                                        http,
                                        input.LoginInformation
                                    ),
                                    new SessionLoginOptions
                                    {
                                        Persistent = input.Persistent ?? true,
                                        // After the proof is spent: a
                                        // refusal before it would tell an
                                        // unauthenticated caller what a
                                        // user id is allowed.
                                        Admission = LoginAdmission(
                                            http,
                                            client
                                        ),
                                    },
                                    http.RequestAborted
                                );
                            return await ReplyAsync(http, transport, grant);
                        },
                        forbiddenCodes: LoginForbidden
                    )
            )
            .AllowAnonymous();
        group
            .MapPost(
                "/refresh",
                (
                    HttpContext http,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        // Blocks only, before the body and the refresh token.
                        AnonymousAccess.RequireNotBlocked(http);
                        string token,
                            requestId;
                        if (profile == SessionProfile.Browser)
                        {
                            RefreshInput input = await ReadAsync<RefreshInput>(
                                http
                            );
                            token = transport.BrowserRefreshToken(http);
                            requestId = input.RequestId;
                        }
                        else
                        {
                            NativeRefreshInput input =
                                await ReadAsync<NativeRefreshInput>(http);
                            token = input.RefreshToken;
                            requestId = input.RequestId;
                        }
                        // After the blocks: the Refresh point runs inside
                        // the service, before anything rotates.
                        SessionGrant grant = await sessions.RefreshAsync(
                            token,
                            requestId,
                            client,
                            SessionAccess.RefreshCheck(http),
                            http.RequestAborted
                        );
                        return await ReplyAsync(http, transport, grant);
                    })
            )
            .AllowAnonymous();
        group
            .MapPost(
                "/logout",
                (
                    HttpContext http,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        string token =
                            profile == SessionProfile.Browser
                                ? transport.BrowserRefreshToken(http)
                                : (
                                    await ReadAsync<LogoutInput>(http)
                                ).RefreshToken;
                        await sessions.LogoutAsync(
                            token,
                            client,
                            http.RequestAborted
                        );
                        if (profile == SessionProfile.Browser)
                        {
                            ClearBrowser(http, transport);
                        }
                        return Results.NoContent();
                    })
            )
            .AllowAnonymous();
        group
            .MapPost(
                "/elevate",
                (
                    HttpContext http,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport
                ) =>
                    HandleAsync(
                        http,
                        async () =>
                        {
                            SessionClient client = ClientForWrite(
                                http,
                                transport,
                                profile
                            );
                            // Before the body: without its gate an
                            // access point answers 503 whatever it carries.
                            Func<
                                ElevateAccessContext,
                                CancellationToken,
                                ValueTask
                            >? access = SessionAccess.ElevateCheck(http);
                            ElevateInput input = await ReadAsync<ElevateInput>(
                                http
                            );
                            await RefuseAccountChangeProofAsync(
                                http,
                                input.Proof
                            );
                            SessionState state = await sessions.ElevateAsync(
                                transport.AccessToken(http, client),
                                client,
                                input.Proof,
                                access,
                                ZoneStepUpAccess.ZoneOf(http),
                                http.RequestAborted
                            );
                            return Results.Ok(new { session = Info(state) });
                        },
                        ElevationInputErrors,
                        null,
                        ElevationForbidden
                    )
            )
            .RequireAuthorization(
                new Microsoft.AspNetCore.Authorization.AuthorizeAttribute
                {
                    AuthenticationSchemes = InteractiveSessionDefaults.Scheme,
                }
            );
        group
            .MapPost(
                "/revoke-all",
                (
                    HttpContext http,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport
                ) =>
                    HandleAsync(
                        http,
                        async () =>
                        {
                            SessionClient client = ClientForWrite(
                                http,
                                transport,
                                profile
                            );
                            await sessions.RevokeAsync(
                                transport.AccessToken(http, client),
                                client,
                                null,
                                true,
                                await RevocationStepUpAsync(http),
                                http.RequestAborted
                            );
                            if (profile == SessionProfile.Browser)
                            {
                                ClearBrowser(http, transport);
                            }
                            return Results.NoContent();
                        },
                        RevocationInputErrors,
                        RevocationConflicts
                    )
            )
            .RequireAuthorization(
                new Microsoft.AspNetCore.Authorization.AuthorizeAttribute
                {
                    AuthenticationSchemes = InteractiveSessionDefaults.Scheme,
                }
            );
        group
            .MapPost(
                "/revoke-others",
                (
                    HttpContext http,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport
                ) =>
                    HandleAsync(
                        http,
                        async () =>
                        {
                            SessionClient client = ClientForWrite(
                                http,
                                transport,
                                profile
                            );
                            // The other devices lose their remembered
                            // factors too; with RememberedFactor the asking
                            // device keeps the one it presents.
                            string? kept =
                                http
                                    .RequestServices.GetService<
                                        IOptions<TasselliAccessOptions>
                                    >()
                                    ?.Value.RememberedFactor
                                    is not null
                                && transport.ReadRememberedFactor(http)
                                    is { } secret
                                    ? RememberedFactorAccess.Hash(secret)
                                    : null;
                            await sessions.RevokeOtherSessionsAsync(
                                transport.AccessToken(http, client),
                                client,
                                await RevocationStepUpAsync(http),
                                kept,
                                http.RequestAborted
                            );
                            return Results.NoContent();
                        },
                        RevocationInputErrors,
                        RevocationConflicts
                    )
            )
            .RequireAuthorization(
                new Microsoft.AspNetCore.Authorization.AuthorizeAttribute
                {
                    AuthenticationSchemes = InteractiveSessionDefaults.Scheme,
                }
            );
        group
            .MapGet(
                "/sessions",
                (
                    HttpContext http,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = transport.ReadClient(
                            http,
                            profile
                        );
                        IReadOnlyList<SessionListEntry> listed =
                            await sessions.ListSessionsAsync(
                                transport.AccessToken(http, client),
                                client,
                                http.RequestAborted
                            );
                        return Results.Json(
                            new { sessions = listed.Select(Listed).ToArray() },
                            Json
                        );
                    })
            )
            .RequireAuthorization(
                new Microsoft.AspNetCore.Authorization.AuthorizeAttribute
                {
                    AuthenticationSchemes = InteractiveSessionDefaults.Scheme,
                }
            );
        group
            .MapPost(
                "/revoke/{sessionId:guid}",
                (
                    HttpContext http,
                    Guid sessionId,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport
                ) =>
                    HandleAsync(
                        http,
                        async () =>
                        {
                            SessionClient client = ClientForWrite(
                                http,
                                transport,
                                profile
                            );
                            await sessions.RevokeAsync(
                                transport.AccessToken(http, client),
                                client,
                                sessionId,
                                false,
                                await RevocationStepUpAsync(http),
                                http.RequestAborted
                            );
                            return Results.NoContent();
                        },
                        RevocationInputErrors,
                        RevocationConflicts
                    )
            )
            .RequireAuthorization(
                new Microsoft.AspNetCore.Authorization.AuthorizeAttribute
                {
                    AuthenticationSchemes = InteractiveSessionDefaults.Scheme,
                }
            );
    }

    // The revocation routes redeem a step-up proof sent in the step-up header,
    // after CSRF and with the same checks as AcceptTasselliStepUp: the
    // session's binding and subject, the StepUp purpose, single use, expiry
    // and the host's AuthenticationOperation.StepUp policy. The proof is spent
    // even when the revocation is then refused. None sent: null.
    private static async Task<VerifiedAuthentication?> RevocationStepUpAsync(
        HttpContext http
    )
    {
        IServiceProvider services = http.RequestServices;
        string header = services
            .GetService<IOptions<TasselliAssuranceOptions>>()
            ?.Value.StepUpHeader
            ?? "X-Tasselli-Step-Up";
        StringValues values = http.Request.Headers[header];
        if (values.Count == 0)
        {
            return null;
        }
        if (values.Count > 1 || string.IsNullOrEmpty(values[0]))
        {
            throw new BadHttpRequestException(
                "Send at most one step-up proof."
            );
        }
        SessionHttpIdentityFeature feature =
            http.Features.Get<SessionHttpIdentityFeature>()
            ?? throw new StrongAuthenticationException(
                "Authentication.InvalidSession"
            );
        if (feature.Identity.Session.Actor is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.StepUp
            );
        }
        SessionAuthentication login = feature.Identity.Session.Authentication;
        AuthenticationActorScope scope =
            services.GetService<AuthenticationActorScope>() ?? new();
        StrongAuthenticationService authentication = TasselliAssurance.Service(
            services,
            null,
            scope
        );
        scope.StepUpHeaderRedeemed = true;
        try
        {
            // Null: an authentic proof below the step-up policy or the
            // session, spent; the revocation is judged as one without a proof.
            return await scope.RunAsAsync(
                TasselliAssurance.SessionActor(feature, http),
                () =>
                    authentication.RedeemStepUpAsync(
                        values[0]!,
                        login.Subject,
                        null,
                        login.Assurance,
                        http.RequestAborted
                    )
            );
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.MethodUnavailable")
        {
            // As the assurance wrapper answers it.
            throw new StrongAuthenticationException(
                "Authentication.InvalidProof"
            );
        }
    }

    private static async Task<IResult> ReplyAsync(
        HttpContext http,
        SessionHttpTransport transport,
        SessionGrant grant
    ) => Results.Ok(await GrantAsync(http, transport, grant));

    // The 0.25 shape; an impersonation session alone gains "actor", so no
    // other body carries "actor": null.
    private static object Info(SessionState state) =>
        state.Actor is { } actor
            ? new
            {
                state.Id,
                UserId = AuthenticationRules.UserId(
                    state.Authentication.Subject.UserId
                ),
                state.Authentication.Subject.Authority,
                state.Authentication.Assurance,
                state.Authentication.AuthenticatedAt,
                state.AbsoluteExpiresAt,
                state.LoginInformation,
                state.Restriction,
                ElevatedUntil = state.Elevation?.ExpiresAt,
                ElevatedAssurance = state.Elevation?.Assurance,
                Actor = new
                {
                    UserId = AuthenticationRules.UserId(actor.Subject.UserId),
                },
            }
            : new
            {
                state.Id,
                UserId = AuthenticationRules.UserId(
                    state.Authentication.Subject.UserId
                ),
                state.Authentication.Subject.Authority,
                state.Authentication.Assurance,
                state.Authentication.AuthenticatedAt,
                state.AbsoluteExpiresAt,
                state.LoginInformation,
                state.Restriction,
                ElevatedUntil = state.Elevation?.ExpiresAt,
                ElevatedAssurance = state.Elevation?.Assurance,
            };

    // Serialized with the fixed Json options, as the identity routes do, so a
    // host naming policy cannot rename these members. The IP address and the
    // client-reported location are never listed: only /me shows them, and
    // only for the caller's own session.
    private static object Listed(SessionListEntry entry) =>
        new
        {
            id = entry.Id,
            profile = entry.Profile switch
            {
                SessionProfile.Browser => "browser",
                SessionProfile.Native => "native",
                _ => throw new InvalidOperationException(
                    "Unknown session profile."
                ),
            },
            clientId = entry.ClientId,
            createdAt = entry.CreatedAt,
            lastRefreshedAt = entry.LastRefreshedAt,
            absoluteExpiresAt = entry.AbsoluteExpiresAt,
            refreshExpiresAt = entry.RefreshExpiresAt,
            persistent = entry.Persistent,
            current = entry.Current,
            impersonation = entry.Impersonation,
            loginInformation = entry.LoginInformation
                is { UserAgent: null, DeviceName: null, ClientVersion: null }
                    or null
                ? null
                : new
                {
                    userAgent = entry.LoginInformation.UserAgent,
                    deviceName = entry.LoginInformation.DeviceName,
                    clientVersion = entry.LoginInformation.ClientVersion,
                },
        };

    private static async Task<IResult> HandleAsync(
        HttpContext http,
        Func<Task<IResult>> action,
        string[]? badRequestCodes = null,
        string[]? conflictCodes = null,
        string[]? forbiddenCodes = null
    )
    {
        http.Response.Headers.CacheControl = "no-store";
        try
        {
            return await action();
        }
        catch (StrongAuthenticationException error)
        {
            int status =
                error.Code == AccessPolicyUnavailableError.DefaultCode ? 503
                : error.Code == "Authentication.InvalidLoginInformation"
                || badRequestCodes?.Contains(error.Code) == true
                    ? 400
                : error.Code
                    is "Authentication.RefreshConflict"
                        or "Authentication.RefreshSuperseded"
                        or ImpersonationRefusedError.DefaultCode
                || conflictCodes?.Contains(error.Code) == true
                    ? 409
                : error.Code
                    is "Authentication.ClientRejected"
                        or "Authentication.CsrfRejected"
                        or "Authentication.ElevationUnavailable"
                        or "Authentication.RevocationDenied"
                        or "Authentication.SessionRestricted"
                || forbiddenCodes?.Contains(error.Code) == true
                    ? 403
                : 401;
            // The device key hint of an MfaSetupRequired, only when true.
            return Results.Json(
                error.ClientError
                    is MfaSetupRequiredError { FactorElsewhere: true }
                    ? new
                    {
                        code = error.Code,
                        factorElsewhere = true,
                        traceId = TasselliTraceId.Get(http),
                    }
                    : (object)
                        new
                        {
                            code = error.Code,
                            traceId = TasselliTraceId.Get(http),
                        },
                statusCode: status
            );
        }
        catch (Exception error)
            when (error is JsonException or BadHttpRequestException)
        {
            return Results.Json(
                new
                {
                    code = "Authentication.InvalidInput",
                    traceId = TasselliTraceId.Get(http),
                },
                statusCode: 400
            );
        }
    }

    private static void RequireAssociationHost(
        HttpContext http,
        NativePasskeyOptions options
    )
    {
        if (
            !http.Request.IsHttps
            || !http.Request.Host.Host.Equals(
                options.RelyingPartyId,
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            throw new BadHttpRequestException("Invalid relying-party host.");
        }
        http.Response.Headers.CacheControl = "public, max-age=3600";
    }

    private sealed record LoginInput(
        string UserId,
        string Proof,
        string RequestId,
        SessionClientInformation? LoginInformation = null,
        bool? Persistent = null
    );

    private sealed record RefreshInput(string RequestId);

    private sealed record NativeRefreshInput(
        string RefreshToken,
        string RequestId
    );

    private sealed record LogoutInput(string RefreshToken);

    private sealed record ElevateInput(string Proof);
}
