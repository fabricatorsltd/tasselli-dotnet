using System.Text.Json;
using System.Text.Json.Serialization;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Kernel.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication.AspNetCore;

public static class SessionEndpoints
{
    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    )
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 16,
    };

    // A rejected proof on /elevate leaves the session valid, so it must not
    // look like an expired session to client interceptors.
    private static readonly string[] ElevationInputErrors =
    [
        "Authentication.InvalidProof",
        "Authentication.InvalidInput",
    ];
    private static readonly string[] CredentialRelations =
    [
        "delegate_permission/common.get_login_creds",
    ];

    public static IServiceCollection AddFoundationSessionHttp(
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

    public static RouteGroupBuilder MapFoundationSessions(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/session"
    )
    {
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

    public static IEndpointRouteBuilder MapFoundationAppAssociations(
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
    internal static object Grant(
        HttpContext http,
        SessionHttpTransport transport,
        SessionGrant grant
    )
    {
        string binding = transport.WriteGrant(http, grant);
        return grant.Session.Profile == SessionProfile.Browser
            ? (
                new
                {
                    session = Info(grant.Session),
                    csrfToken = transport.CreateCsrf(
                        new(
                            grant.Session.Profile,
                            grant.Session.ClientId,
                            grant.Binding
                        )
                    ),
                }
            )
            : new
            {
                session = Info(grant.Session),
                accessToken = grant.AccessToken,
                refreshToken = grant.RefreshToken,
                binding,
                grant.AccessExpiresAt,
                grant.RefreshExpiresAt,
            };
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
        byte[] buffer = new byte[maximumBytes + 1];
        int length = 0,
            read;
        while (
            length < buffer.Length
            && (
                read = await http.Request.Body.ReadAsync(
                    buffer.AsMemory(length),
                    http.RequestAborted
                )
            ) > 0
        )
        {
            length += read;
        }
        if (length > maximumBytes)
        {
            throw new BadHttpRequestException("Input too large.");
        }
        return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, length), Json)
            ?? throw new BadHttpRequestException("JSON required.");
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
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        LoginInput input = await ReadAsync<LoginInput>(http);
                        SessionGrant grant =
                            await sessions.LoginWithInformationAsync(
                                new(options.Value.Authority, input.UserId),
                                input.Proof,
                                input.RequestId,
                                client,
                                transport.ReadLoginInformation(
                                    http,
                                    input.LoginInformation
                                ),
                                http.RequestAborted
                            );
                        return Reply(http, transport, grant);
                    })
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
                        SessionGrant grant = await sessions.RefreshAsync(
                            token,
                            requestId,
                            client,
                            http.RequestAborted
                        );
                        return Reply(http, transport, grant);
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
                            transport.ClearBrowser(http);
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
                            ElevateInput input = await ReadAsync<ElevateInput>(
                                http
                            );
                            SessionState state = await sessions.ElevateAsync(
                                transport.AccessToken(http, client),
                                client,
                                input.Proof,
                                http.RequestAborted
                            );
                            return Results.Ok(new { session = Info(state) });
                        },
                        ElevationInputErrors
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
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        await sessions.RevokeAsync(
                            transport.AccessToken(http, client),
                            client,
                            all: true,
                            cancellationToken: http.RequestAborted
                        );
                        if (profile == SessionProfile.Browser)
                        {
                            transport.ClearBrowser(http);
                        }
                        return Results.NoContent();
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
                "/revoke-others",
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
                        await sessions.RevokeOtherSessionsAsync(
                            transport.AccessToken(http, client),
                            client,
                            http.RequestAborted
                        );
                        return Results.NoContent();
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
                ) => HandleAsync(http, async () =>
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
                            cancellationToken: http.RequestAborted
                        );
                        return Results.NoContent();
                    })
            )
            .RequireAuthorization(
                new Microsoft.AspNetCore.Authorization.AuthorizeAttribute
                {
                    AuthenticationSchemes = InteractiveSessionDefaults.Scheme,
                }
            );
    }

    private static IResult Reply(
        HttpContext http,
        SessionHttpTransport transport,
        SessionGrant grant
    ) => Results.Ok(Grant(http, transport, grant));

    private static object Info(SessionState state) =>
        new
        {
            state.Id,
            state.Authentication.Subject.UserId,
            state.Authentication.Subject.Authority,
            state.Authentication.Assurance,
            state.Authentication.AuthenticatedAt,
            state.AbsoluteExpiresAt,
            state.LoginInformation,
            state.Restriction,
            ElevatedUntil = state.Elevation?.ExpiresAt,
            ElevatedAssurance = state.Elevation?.Assurance,
        };

    private static async Task<IResult> HandleAsync(
        HttpContext http,
        Func<Task<IResult>> action,
        string[]? badRequestCodes = null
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
                error.Code == "Authentication.InvalidLoginInformation"
                || badRequestCodes?.Contains(error.Code) == true
                    ? 400
                : error.Code
                    is "Authentication.RefreshConflict"
                        or "Authentication.RefreshSuperseded"
                    ? 409
                : error.Code
                    is "Authentication.ClientRejected"
                        or "Authentication.CsrfRejected"
                        or "Authentication.ElevationUnavailable"
                        or "Authentication.RevocationDenied"
                        or "Authentication.SessionRestricted"
                    ? 403
                : 401;
            return Results.Json(
                new
                {
                    code = error.Code,
                    traceId = FoundationTraceId.Get(http),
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
                    traceId = FoundationTraceId.Get(http),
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
        SessionClientInformation? LoginInformation = null
    );

    private sealed record RefreshInput(string RequestId);

    private sealed record NativeRefreshInput(
        string RefreshToken,
        string RequestId
    );

    private sealed record LogoutInput(string RefreshToken);

    private sealed record ElevateInput(string Proof);
}
