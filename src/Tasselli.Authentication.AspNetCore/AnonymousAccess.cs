using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// The pre-session checks of the routes without a session (RFC 0002, Gate
// position in the request pipeline). Each route calls one before it reads its
// body, an account or an attempt window, and answers a Deny in its own shape:
// the code a wrong credential gets, so a blocked caller learns nothing more
// than a wrong one. Unavailable is 503 on every route. Without AddTasselliAccess
// the checks pass and the route behaves as before. The gate counts every
// non-Allow decision (AccessTelemetry.Decision), so the routes count nothing
// themselves; the hourly block and country rows and signals hook in there.
internal static class AnonymousAccess
{
    /// <summary>False when the Anonymous point denies the request (a block, a host country or an Anonymous Deny rule); the route then answers its own refusal. Throws Authentication.AccessPolicyUnavailable when the policy or the gate is unavailable.</summary>
    internal static async Task<bool> AllowsAsync(HttpContext http)
    {
        AccessGateFeature? gate = http.RequireAccessGate();
        if (gate is null)
        {
            return true;
        }
        PreSessionResult result = await gate.PreSessionAsync(
            AccessPoint.Anonymous,
            http.RequestAborted
        );
        return result.Status switch
        {
            PreSessionStatus.Allow => true,
            PreSessionStatus.Deny => false,
            _ => throw AccessGateExtensions.Unavailable(),
        };
    }

    /// <summary>The check of a route that takes a credential: a Deny throws deniedCode, the code that route gives a wrong credential. A null deniedCode throws Authentication.AccessDenied (403), for a route that takes none.</summary>
    internal static async Task RequireAsync(
        HttpContext http,
        string? deniedCode
    )
    {
        if (await AllowsAsync(http))
        {
            return;
        }
        throw deniedCode is null
            ? AuthenticationPolicyEvaluator.Denied()
            : new StrongAuthenticationException(deniedCode);
    }

    /// <summary>The check of a route that is a Login point: the Anonymous check of RequireAsync, then the Login point named on the request's access context, so the services judge the login with the subject once it is known. A Login policy that cannot be read throws Authentication.AccessPolicyUnavailable here, before any credential, so a 503 never follows a correct one. A Login Deny does not answer here: the route reads its credential first, so a refusal spends what a wrong credential spends.</summary>
    internal static async Task RequireLoginAsync(
        HttpContext http,
        string? deniedCode
    )
    {
        await RequireAsync(http, deniedCode);
        AccessGateFeature? gate = http.RequireAccessGate();
        if (gate is null)
        {
            return;
        }
        http.RequestServices.GetService<AccessRequestContext>()
            ?.UsePoint(AccessPoint.Login);
        // Not counted: the decision of the login is the one the services
        // make with the subject. Only an outage is read from it, and counted
        // once on the Login point, as no subject decision follows it.
        AccessDecision decision;
        try
        {
            decision = await http
                .RequestServices.GetRequiredService<IAccessPolicyEvaluator>()
                .EvaluateAsync(
                    new AccessRequest(
                        AccessPoint.Login,
                        null,
                        gate.Address,
                        LoginMethods.None,
                        []
                    ),
                    http.RequestAborted
                );
        }
        catch (OperationCanceledException)
            when (http.RequestAborted.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A policy that cannot be read refuses the request; it never lets it through.
        catch (Exception)
#pragma warning restore CA1031
        {
            decision = StepUpAccess.Failed();
        }
        if (decision.Unavailable)
        {
            AccessTelemetry.Decision(AccessPoint.Login, decision);
            throw AccessGateExtensions.Unavailable();
        }
    }

    /// <summary>The check of /refresh: the block lookup only, before the body and the refresh token. A block throws Authentication.InvalidSession and revokes nothing.</summary>
    internal static void RequireNotBlocked(HttpContext http)
    {
        AccessGateFeature? gate = http.RequireAccessGate();
        if (gate is null)
        {
            return;
        }
        switch (gate.Blocks.Status)
        {
            case PreSessionStatus.Allow:
                return;
            case PreSessionStatus.Deny:
                throw new StrongAuthenticationException(
                    "Authentication.InvalidSession"
                );
            default:
                throw AccessGateExtensions.Unavailable();
        }
    }

    /// <summary>Holds a refused request of a padded route for the route's minimum duration, so the 202 of a blocked source takes as long as the 202 of any other.</summary>
    internal static Task PadAsync(
        HttpContext http,
        long started,
        TimeSpan minimum
    ) =>
        minimum > TimeSpan.Zero
            ? ResponsePadding.UntilAsync(
                http.RequestServices.GetRequiredService<TimeProvider>(),
                started,
                minimum,
                http.RequestAborted
            )
            : Task.CompletedTask;
}
