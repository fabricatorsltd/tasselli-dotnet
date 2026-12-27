using System.Globalization;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Net;
using Tasselli.Kernel.Security;

namespace Tasselli.Authentication.AspNetCore;

public static class InteractiveSessionDefaults
{
    public const string Scheme = "TasselliSession";
    public const string BrowserCors = "TasselliSession.Browser";
    public const string NativeCors = "TasselliSession.Native";
    public const string ReadCors = "TasselliSession.Read";

    /// <summary>CORS policy of the MapTasselliIdentity routes, served by AddTasselliIdentity.</summary>
    public const string IdentityCors = "TasselliSession.Identity";
    public const string AuthorityClaim = "tasselli:authority";
    public const string AssuranceClaim = "tasselli:assurance";
    public const string AuthenticationTimeClaim =
        "tasselli:authentication_time";
    public const string SecurityVersionClaim =
        "tasselli:strong_security_version";
    public const string SessionIdClaim = "tasselli:session_id";
    public const string RestrictionClaim = "tasselli:session_restriction";

    /// <summary>Impersonation sessions only: the account key of the staff subject, so the realtime registry closes the session with the staff account's ends.</summary>
    public const string ActorKeyClaim = "tasselli:actor_key";

    /// <summary>Advisory only: the end of the session's elevation window in Unix seconds. Authorize sensitive operations with StrongAuthenticationService.RequireCurrentAssuranceAsync, never with this claim.</summary>
    public const string ElevatedUntilClaim = "tasselli:elevated_until";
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
    // The failure HandleChallengeAsync answers when it is not the 401.
    private static readonly object RefusedKey = new();

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (
            !Request.Headers.ContainsKey("Authorization")
            && RequestCookies.Read(
                Request.Headers.Cookie,
                transport.AccessCookie,
                out _
            ) == 0
        )
        {
            return AuthenticateResult.NoResult();
        }
        try
        {
            SessionClient client = transport.ReadCurrent(Context);
            string token = transport.AccessToken(Context, client);
            // The realtime registry's store-only check of a live connection.
            SessionIdentity identity =
                Context.Features.Get<SessionReauthenticationFeature>()
                    is { StoreOnly: true }
                    ? await sessions.AuthenticateStoredAsync(
                        token,
                        client,
                        Context.RequestAborted
                    )
                    : await sessions.AuthenticateAsync(
                        token,
                        client,
                        Context.RequestAborted
                    );
            // Refused, not signed out: a 401 would make the client refresh,
            // and a refresh from outside the zone may end the session.
            if (
                await RequestAccess.RefusalAsync(Context, identity) is
                { } refusal
            )
            {
                return Refuse(
                    refusal.Code,
                    refusal.Status,
                    "Refused by the access policy."
                );
            }
            if (
                client.Profile == SessionProfile.Browser
                && Request.Method is not ("GET" or "HEAD" or "OPTIONS")
            )
            {
                transport.ValidateBrowserWrite(Context, client);
            }
            if (
                identity.Session.Restriction is { } restriction
                && !Admits(restriction.Kind)
                && !await AdmitsAccountChangeAsync(restriction.Kind, identity)
            )
            {
                return Refuse(
                    "Authentication.SessionRestricted",
                    StatusCodes.Status403Forbidden,
                    "Restricted session."
                );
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
                new(
                    TasselliClaimTypes.UserId,
                    AuthenticationRules.UserId(proof.Subject.UserId)
                ),
                new(
                    TasselliClaimTypes.SessionVersion,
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
                    TasselliClaimTypes.Role,
                    role
                )),
                .. identity.Session.Restriction is { } kind
                    ? new[]
                    {
                        new Claim(
                            InteractiveSessionDefaults.RestrictionClaim,
                            kind.Kind.ToString()
                        ),
                    }
                    : [],
                .. identity.Session.Actor is { } actor
                    ? new[]
                    {
                        new Claim(
                            InteractiveSessionDefaults.ActorKeyClaim,
                            AuthenticationRules.SubjectKey(actor.Subject)
                        ),
                    }
                    : [],
                .. identity.Session.Elevation is { } elevation
                    ? new[]
                    {
                        new Claim(
                            InteractiveSessionDefaults.ElevatedUntilClaim,
                            elevation
                                .ExpiresAt.ToUnixTimeSeconds()
                                .ToString(CultureInfo.InvariantCulture)
                        ),
                    }
                    : [],
            ];
            var principal = new ClaimsPrincipal(
                new ClaimsIdentity(
                    claims,
                    Scheme.Name,
                    TasselliClaimTypes.UserId,
                    TasselliClaimTypes.Role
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
            Context.Features.Set<ITasselliAuthenticationFailureFeature>(
                new SessionFailure(
                    Scheme.Name,
                    "Authentication.InvalidSession",
                    StatusCodes.Status401Unauthorized
                )
            );
            return AuthenticateResult.Fail("Invalid session.");
        }
    }

    protected override Task HandleChallengeAsync(
        AuthenticationProperties properties
    ) =>
        Context.Items.TryGetValue(RefusedKey, out object? refused)
        && refused is SessionFailure failure
            ? RejectAsync(failure.Status, failure.Code)
            : RejectAsync(401);

    protected override Task HandleForbiddenAsync(
        AuthenticationProperties properties
    ) =>
        Context.Features.Get<SessionHttpIdentityFeature>()
            is { Identity.Session.Restriction: not null }
            ? RejectAsync(403, "Authentication.SessionRestricted")
            : RejectAsync(403);

    // A valid session this request may not use: no identity reaches the
    // endpoint, and the challenge answers this code instead of the 401.
    private AuthenticateResult Refuse(string code, int status, string message)
    {
        var failure = new SessionFailure(Scheme.Name, code, status);
        Context.Items[RefusedKey] = failure;
        Context.Features.Set<ITasselliAuthenticationFailureFeature>(failure);
        return AuthenticateResult.Fail(message);
    }

    // Restricted sessions are rejected unless the routed endpoint opts in;
    // no endpoint (authentication before routing) also rejects, and so does
    // an empty configured set (RefuseRestrictedSessionMetadata).
    private bool Admits(SessionRestrictionKind kind) =>
        Context
            .GetEndpoint()
            ?.Metadata.GetMetadata<IAllowRestrictedSessionMetadata>()
            is { } allowed
                and not RefuseRestrictedSessionMetadata
        && (allowed.Kinds.Count == 0 || allowed.Kinds.Contains(kind));

    // RFC 0010: a step-up route lets a PasswordChangeRequired session through
    // only for a subject whose rule is FreshFactor, and its filter holds it
    // to an account change proof. Any other subject is refused here, as the
    // route refuses that kind in Session mode.
    private async Task<bool> AdmitsAccountChangeAsync(
        SessionRestrictionKind kind,
        SessionIdentity identity
    ) =>
        kind == SessionRestrictionKind.PasswordChangeRequired
        // An impersonation session never steps up; it is refused here, as before.
        && identity.Session.Actor is null
        && Context
            .GetEndpoint()
            ?.Metadata.GetMetadata<AccountChangeStepUpMetadata>()
            is not null
        && await FreshFactorAsync(identity.Session.Authentication.Subject);

    // A rule that cannot be read admits nothing: the session is refused as
    // the route refuses its kind, not signed out.
    private async Task<bool> FreshFactorAsync(AuthenticationSubject subject)
    {
        try
        {
            return await TasselliAssurance
                .Service(Context.RequestServices, null)
                .AccountChangeRuleAsync(subject, Context.RequestAborted)
                is { FreshFactor: true };
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            InteractiveSessionLog.AccountChangeRuleUnavailable(Logger, error);
            return false;
        }
    }

    private Task RejectAsync(
        int status,
        string code = "Authentication.InvalidSession"
    )
    {
        Response.StatusCode = status;
        Response.Headers.CacheControl = "no-store";
        return Response.WriteAsJsonAsync(
            new { code, traceId = TasselliTraceId.Get(Context) },
            Context.RequestAborted
        );
    }
}

// Read by the Tasselli denial handler on opted-in endpoints; the flat body
// written by this scheme is unchanged.
internal sealed record SessionFailure(string Scheme, string Code, int Status)
    : ITasselliAuthenticationFailureFeature;

internal static partial class InteractiveSessionLog
{
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The account change rule could not be read; the restricted session is refused on the step-up route."
    )]
    internal static partial void AccountChangeRuleUnavailable(
        ILogger logger,
        Exception error
    );
}
