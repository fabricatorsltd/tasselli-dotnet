using System.Globalization;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Kernel.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication.AspNetCore;

public static class InteractiveSessionDefaults
{
    public const string Scheme = "FoundationSession";
    public const string BrowserCors = "FoundationSession.Browser";
    public const string NativeCors = "FoundationSession.Native";
    public const string ReadCors = "FoundationSession.Read";
    public const string AuthorityClaim = "fabricators:authority";
    public const string AssuranceClaim = "fabricators:assurance";
    public const string AuthenticationTimeClaim =
        "fabricators:authentication_time";
    public const string SecurityVersionClaim =
        "fabricators:strong_security_version";
    public const string SessionIdClaim = "fabricators:session_id";
}

public sealed record SessionHttpIdentityFeature(
    SessionIdentity Identity,
    SessionClient Client
);

public sealed class InteractiveSessionHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    InteractiveSessionService sessions,
    SessionHttpTransport transport
) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (
            !Request.Headers.ContainsKey("Authorization")
            && !Request.Cookies.ContainsKey(transport.AccessCookie)
        )
        {
            return AuthenticateResult.NoResult();
        }
        try
        {
            SessionClient client = transport.ReadCurrent(Context);
            SessionIdentity identity = await sessions.AuthenticateAsync(
                transport.AccessToken(Context, client),
                client,
                Context.RequestAborted
            );
            if (
                client.Profile == SessionProfile.Browser
                && Request.Method is not ("GET" or "HEAD" or "OPTIONS")
            )
            {
                transport.ValidateBrowserWrite(Context, client);
            }
            Context.Features.Set(
                new SessionHttpIdentityFeature(identity, client)
            );
            SessionAuthentication proof = identity.Session.Authentication;
            Claim[] claims =
            [
                new(
                    ClaimTypes.NameIdentifier,
                    AuthenticationRules.SubjectKey(proof.Subject)
                ),
                new(FabricatorsClaimTypes.UserId, proof.Subject.UserId),
                new(
                    FabricatorsClaimTypes.SessionVersion,
                    proof.SessionVersion.ToString(CultureInfo.InvariantCulture)
                ),
                new(
                    InteractiveSessionDefaults.AuthorityClaim,
                    proof.Subject.Authority
                ),
                new(
                    InteractiveSessionDefaults.AssuranceClaim,
                    proof.Assurance.ToString()
                ),
                new(
                    InteractiveSessionDefaults.SecurityVersionClaim,
                    proof.SecurityVersion.ToString(CultureInfo.InvariantCulture)
                ),
                new(
                    InteractiveSessionDefaults.AuthenticationTimeClaim,
                    proof
                        .AuthenticatedAt.ToUnixTimeSeconds()
                        .ToString(CultureInfo.InvariantCulture)
                ),
                new(
                    InteractiveSessionDefaults.SessionIdClaim,
                    identity.Session.Id.ToString("N")
                ),
                .. identity.Roles.Select(role => new Claim(
                    FabricatorsClaimTypes.Role,
                    role
                )),
            ];
            var principal = new ClaimsPrincipal(
                new ClaimsIdentity(
                    claims,
                    Scheme.Name,
                    FabricatorsClaimTypes.UserId,
                    FabricatorsClaimTypes.Role
                )
            );
            return AuthenticateResult.Success(
                new Microsoft.AspNetCore.Authentication.AuthenticationTicket(
                    principal,
                    new AuthenticationProperties
                    {
                        ExpiresUtc = identity.Session.TokenExpiresAt,
                    },
                    Scheme.Name
                )
            );
        }
        catch (StrongAuthenticationException)
        {
            return AuthenticateResult.Fail("Invalid session.");
        }
    }

    protected override Task HandleChallengeAsync(
        AuthenticationProperties properties
    ) => RejectAsync(401);

    protected override Task HandleForbiddenAsync(
        AuthenticationProperties properties
    ) => RejectAsync(403);

    private Task RejectAsync(int status)
    {
        Response.StatusCode = status;
        Response.Headers.CacheControl = "no-store";
        return Response.WriteAsJsonAsync(
            new { code = "Authentication.InvalidSession" },
            Context.RequestAborted
        );
    }
}
