using System.Collections.Immutable;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Credentials;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Authentication.AspNetCore;

public enum CredentialClientIpSource
{
    DirectSocket,
    AuthenticatedBff,
}

public sealed class CredentialHttpOptions : AuthenticationSchemeOptions
{
    public string Audience { get; set; } = "";
    public CredentialClientIpSource ClientIpSource { get; set; } =
        CredentialClientIpSource.AuthenticatedBff;
    public string RateLimitPolicy { get; set; } = "TasselliCredentials";
}

public static class CredentialHttpDefaults
{
    public const string Scheme = "TasselliCredential";
    public const string KindClaim = "tasselli:credential_owner_kind";
    public const string IdClaim = "tasselli:credential_id";
    public const string AuthorityClaim = "tasselli:credential_authority";
    public const string ScopeClaim = "scope";
}

public sealed class CredentialBearerHandler(
    IOptionsMonitor<CredentialHttpOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    CredentialService credentials
) : AuthenticationHandler<CredentialHttpOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.ContainsKey("Authorization"))
        {
            return AuthenticateResult.NoResult();
        }
        string? header =
            Request.Headers.Authorization.Count == 1
                ? Request.Headers.Authorization[0]
                : null;
        if (
            !Request.IsHttps
            || header is not { Length: > 7 and <= 263 }
            || !header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
        )
        {
            return AuthenticateResult.Fail("Invalid credential.");
        }
        try
        {
            CredentialIdentity identity = await credentials.AuthenticateAsync(
                header[7..],
                Options.Audience,
                CredentialHttpExtensions.ClientAddress(Context, Options),
                Context.RequestAborted
            );
            Context.Features.Set(identity);
            Claim[] claims =
            [
                new(ClaimTypes.NameIdentifier, identity.Owner.SubjectId),
                new(
                    CredentialHttpDefaults.AuthorityClaim,
                    identity.Owner.Authority
                ),
                new(
                    CredentialHttpDefaults.KindClaim,
                    identity.Owner.Kind.ToString()
                ),
                new(CredentialHttpDefaults.IdClaim, identity.CredentialId),
                .. identity.Scopes.Select(scope => new Claim(
                    CredentialHttpDefaults.ScopeClaim,
                    scope
                )),
            ];
            ClaimsPrincipal principal = new(
                new ClaimsIdentity(claims, Scheme.Name)
            );
            RevocableCredentialMark.Set(
                Context,
                Scheme.Name,
                principal,
                identity.ExpiresAt
            );
            return AuthenticateResult.Success(
                new AuthenticationTicket(
                    principal,
                    new AuthenticationProperties
                    {
                        ExpiresUtc = identity.ExpiresAt,
                    },
                    Scheme.Name
                )
            );
        }
        catch (CredentialException)
        {
            return AuthenticateResult.Fail("Invalid credential.");
        }
    }

    protected override Task HandleChallengeAsync(
        AuthenticationProperties properties
    )
    {
        Response.StatusCode = 401;
        Response.Headers.WWWAuthenticate = "Bearer";
        Response.Headers.CacheControl = "no-store";
        return Task.CompletedTask;
    }
}

public static class CredentialHttpExtensions
{
    public static AuthenticationBuilder AddTasselliCredentialBearer(
        this AuthenticationBuilder builder,
        Action<CredentialHttpOptions> configure
    )
    {
        builder
            .Services.AddOptions<CredentialHttpOptions>(
                CredentialHttpDefaults.Scheme
            )
            .Validate(
                value =>
                    !string.IsNullOrWhiteSpace(value.Audience)
                    && value.Audience.Length <= 128
                    && Enum.IsDefined(value.ClientIpSource)
                    && !string.IsNullOrWhiteSpace(value.RateLimitPolicy),
                "Credential audience, client address source and limiter are required."
            )
            .ValidateOnStart();
        return builder.AddScheme<
            CredentialHttpOptions,
            CredentialBearerHandler
        >(CredentialHttpDefaults.Scheme, configure);
    }

    /// <summary>OAuth client_credentials subset. No browser cookies, refresh grant or anonymous issuance.</summary>
    public static RouteHandlerBuilder MapTasselliClientCredentials(
        this IEndpointRouteBuilder endpoints,
        string path = "/oauth/token"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        RouteServices.Require(
            endpoints,
            nameof(MapTasselliClientCredentials),
            typeof(CredentialService),
            typeof(TimeProvider)
        );
        CredentialHttpOptions options = endpoints
            .ServiceProvider.GetRequiredService<
                IOptionsMonitor<CredentialHttpOptions>
            >()
            .Get(CredentialHttpDefaults.Scheme);
        return endpoints
            .MapPost(path, ExchangeAsync)
            .AllowAnonymous()
            .DisableAntiforgery()
            .RequireDeclaredRateLimit(options.RateLimitPolicy);
    }

    internal static IPAddress? ClientAddress(
        HttpContext context,
        CredentialHttpOptions options
    )
    {
        BffClientIpFeature? feature =
            context.Features.Get<BffClientIpFeature>();
        return options.ClientIpSource switch
        {
            CredentialClientIpSource.AuthenticatedBff => feature
                is { ForwardingEnabled: true }
                ? feature.AuthenticatedAddress
                : null,
            CredentialClientIpSource.DirectSocket => feature
                is { ForwardingEnabled: true }
                ? null
                : context.Connection.RemoteIpAddress,
            _ => null,
        };
    }

    private static async Task<IResult> ExchangeAsync(
        HttpContext context,
        CredentialService credentials,
        IOptionsMonitor<CredentialHttpOptions> monitor,
        TimeProvider time
    )
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
        try
        {
            if (
                !context.Request.IsHttps
                || context.Request.QueryString.HasValue
                || !string.Equals(
                    context.Request.ContentType?.Split(';')[0].Trim(),
                    "application/x-www-form-urlencoded",
                    StringComparison.OrdinalIgnoreCase
                )
                || context.Request.ContentLength is > 8192
            )
            {
                return Results.Json(
                    new
                    {
                        error = "invalid_request",
                        traceId = TasselliTraceId.Get(context),
                    },
                    statusCode: 400
                );
            }
            IFormCollection form = await context.Request.ReadFormAsync(
                new FormOptions
                {
                    ValueCountLimit = 4,
                    KeyLengthLimit = 32,
                    ValueLengthLimit = 4096,
                },
                context.RequestAborted
            );
            if (
                form.Any(pair => pair.Value.Count != 1)
                || form.Keys.Any(key =>
                    key
                        is not (
                            "grant_type"
                            or "scope"
                            or "client_id"
                            or "client_secret"
                        )
                )
            )
            {
                return Results.Json(
                    new
                    {
                        error = "invalid_request",
                        traceId = TasselliTraceId.Get(context),
                    },
                    statusCode: 400
                );
            }
            if (form["grant_type"] != "client_credentials")
            {
                return Results.Json(
                    new
                    {
                        error = "unsupported_grant_type",
                        traceId = TasselliTraceId.Get(context),
                    },
                    statusCode: 400
                );
            }
            string clientId = form["client_id"].ToString();
            string secret = form["client_secret"].ToString();
            if (context.Request.Headers.ContainsKey("Authorization"))
            {
                if (
                    clientId.Length != 0
                    || secret.Length != 0
                    || context.Request.Headers.Authorization.Count != 1
                )
                {
                    throw new CredentialException(
                        "Credentials.InvalidCredential"
                    );
                }
                string header = context.Request.Headers.Authorization[0] ?? "";
                if (
                    !header.StartsWith(
                        "Basic ",
                        StringComparison.OrdinalIgnoreCase
                    )
                    || header.Length > 1024
                )
                {
                    throw new CredentialException(
                        "Credentials.InvalidCredential"
                    );
                }
                string decoded = Encoding.UTF8.GetString(
                    Convert.FromBase64String(header[6..])
                );
                int separator = decoded.IndexOf(':');
                if (separator < 1)
                {
                    throw new CredentialException(
                        "Credentials.InvalidCredential"
                    );
                }
                clientId = WebUtility.UrlDecode(decoded[..separator]);
                secret = WebUtility.UrlDecode(decoded[(separator + 1)..]);
            }
            ImmutableArray<string> scopes =
            [
                .. form["scope"]
                    .ToString()
                    .Split(' ', StringSplitOptions.RemoveEmptyEntries),
            ];
            CredentialHttpOptions options = monitor.Get(
                CredentialHttpDefaults.Scheme
            );
            MachineAccessGrant grant = await credentials.ExchangeAsync(
                clientId,
                secret,
                options.Audience,
                scopes,
                ClientAddress(context, options),
                context.RequestAborted
            );
            return Results.Json(
                new
                {
                    access_token = grant.AccessToken,
                    token_type = "Bearer",
                    expires_in = Math.Max(
                        0,
                        (int)(grant.ExpiresAt - time.GetUtcNow()).TotalSeconds
                    ),
                    scope = string.Join(' ', grant.Scopes),
                }
            );
        }
        catch (Exception exception)
            when (exception is CredentialException or FormatException)
        {
            context.Response.Headers.WWWAuthenticate = "Basic";
            return Results.Json(
                new
                {
                    error = "invalid_client",
                    traceId = TasselliTraceId.Get(context),
                },
                statusCode: 401
            );
        }
        catch (InvalidDataException)
        {
            return Results.Json(
                new
                {
                    error = "invalid_request",
                    traceId = TasselliTraceId.Get(context),
                },
                statusCode: 400
            );
        }
    }
}
