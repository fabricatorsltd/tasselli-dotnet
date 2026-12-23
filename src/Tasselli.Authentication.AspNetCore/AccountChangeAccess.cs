using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

// Set by Tasselli on its own account change routes: in FreshFactor mode the
// step-up header there is redeemed as an account change proof, which raises
// no actor, and every other proof is refused unspent.
internal sealed class AccountChangeRouteMetadata
{
    internal static AccountChangeRouteMetadata Instance { get; } = new();
}

// RFC 0010 on the routes the assurance wrapper does not cover.
internal static class AccountChangeAccess
{
    internal const string Purpose = "accountChange";

    // POST /password: in FreshFactor mode the step-up header holds the
    // account change proof of the change, refused as the assurance wrapper
    // refuses it on the other account change routes (more than one header
    // value is InvalidInput); in Session mode the header is left alone, as
    // before.
    internal static async Task RedeemAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature
    )
    {
        IServiceProvider services = http.RequestServices;
        string header = services
            .GetService<IOptions<TasselliAssuranceOptions>>()
            ?.Value.StepUpHeader
            ?? new TasselliAssuranceOptions().StepUpHeader;
        StringValues values = http.Request.Headers[header];
        AuthenticationActorScope scope =
            services.GetRequiredService<AuthenticationActorScope>();
        if (values.Count == 0 || scope.StepUpHeaderRedeemed)
        {
            return;
        }
        StrongAuthenticationService authentication = TasselliAssurance.Service(
            services,
            null,
            scope
        );
        AuthenticationSubject subject = feature
            .Identity
            .Session
            .Authentication
            .Subject;
        if (
            await authentication.AccountChangeRuleAsync(
                subject,
                http.RequestAborted
            )
            is not { FreshFactor: true }
        )
        {
            return;
        }
        if (values.Count > 1)
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        scope.StepUpHeaderRedeemed = true;
        try
        {
            scope.SetAccountChange(
                await scope.RunAsAsync(
                    TasselliAssurance.SessionActor(feature, http),
                    () =>
                        authentication.RedeemAccountChangeAsync(
                            values[0]!,
                            subject,
                            http.RequestAborted
                        )
                )
            );
        }
        // As the assurance wrapper answers on the other account change
        // routes: a proof of a method the policy no longer allows is invalid.
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.MethodUnavailable")
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidProof"
            );
        }
    }

    // The purpose of a step-up or reauthentication: null, or accountChange
    // for a subject whose rule is FreshFactor; anything else is
    // Authentication.InvalidInput, as the member was before RFC 0010.
    internal static async Task<bool> RequestedAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string? purpose
    )
    {
        if (purpose is null)
        {
            return false;
        }
        if (purpose != Purpose || !await FreshFactorAsync(http, feature))
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        return true;
    }

    // A step-up route admits PasswordChangeRequired sessions for an account
    // change proof when the identity routes let them repair and the route
    // admits restricted sessions at all (decision 5). The kinds metadata is
    // left as configured; the session scheme reads AccountChangeStepUpMetadata.
    // challengeMember is the member of a completion that names its challenge.
    internal static RouteHandlerBuilder AdmitAccountChangeStepUp(
        this RouteHandlerBuilder builder,
        TasselliIdentityRouteOptions routes,
        bool complete,
        int maximumBytes = 8192,
        string challengeMember = "challengeId"
    )
    {
        if (
            routes.SetupKinds.Count == 0
            || !routes.RepairKinds.Contains(
                SessionRestrictionKind.PasswordChangeRequired
            )
            || routes.SetupKinds.Contains(
                SessionRestrictionKind.PasswordChangeRequired
            )
        )
        {
            return builder;
        }
        return builder
            .WithMetadata(AccountChangeStepUpMetadata.Instance)
            .AddEndpointFilter(
                async (context, next) =>
                    await AdmitsAsync(
                        context.HttpContext,
                        complete,
                        maximumBytes,
                        challengeMember
                    )
                        ? await next(context)
                        : await RejectAsync(context.HttpContext)
            );
    }

    // Whether the request may go on: any session but a PasswordChangeRequired
    // one, or that one for an accountChange begin or the completion of an
    // accountChange challenge of a FreshFactor subject. Read before the
    // handler, so a refusal reads nothing else, spends nothing and writes
    // no audit row.
    private static async Task<bool> AdmitsAsync(
        HttpContext http,
        bool complete,
        int maximumBytes,
        string challengeMember
    )
    {
        if (
            http.Features.Get<SessionHttpIdentityFeature>() is not { } feature
            || feature.Identity.Session.Restriction
                is not { Kind: SessionRestrictionKind.PasswordChangeRequired }
        )
        {
            return true;
        }
        if (!await FreshFactorAsync(http, feature))
        {
            return false;
        }
        http.Request.EnableBuffering();
        JsonElement body;
        try
        {
            body = await SessionEndpoints.ReadAsync<JsonElement>(
                http,
                maximumBytes
            );
        }
        catch (Exception error)
            when (error is JsonException or BadHttpRequestException)
        {
            return false;
        }
        finally
        {
            http.Request.Body.Position = 0;
        }
        if (body.ValueKind != JsonValueKind.Object)
        {
            return false;
        }
        if (!complete)
        {
            return body.TryGetProperty("purpose", out JsonElement purpose)
                && purpose.ValueKind == JsonValueKind.String
                && purpose.GetString() == Purpose;
        }
        return body.TryGetProperty(challengeMember, out JsonElement challenge)
            && challenge.ValueKind == JsonValueKind.String
            && await TasselliAssurance
                .Service(http.RequestServices, null)
                .AccountChangeChallengeAsync(
                    challenge.GetString()!,
                    http.RequestAborted
                );
    }

    // The refusal a route that does not admit the kind gives: the denial
    // envelope on a route marked WithTasselliDenials, else the session
    // scheme's flat body.
    private static async Task<object?> RejectAsync(HttpContext http)
    {
        if (
            http.GetEndpoint()?.Metadata.GetMetadata<TasselliDenialMetadata>()
            is not null
        )
        {
            await TasselliDenials.WriteAsync(
                http,
                Error.Forbidden(
                    "Authentication.SessionRestricted",
                    "The session is restricted."
                ),
                StatusCodes.Status403Forbidden
            );
            return Results.Empty;
        }
        http.Response.StatusCode = StatusCodes.Status403Forbidden;
        http.Response.Headers.CacheControl = "no-store";
        await http.Response.WriteAsJsonAsync(
            new
            {
                code = "Authentication.SessionRestricted",
                traceId = TasselliTraceId.Get(http),
            },
            http.RequestAborted
        );
        return Results.Empty;
    }

    private static async Task<bool> FreshFactorAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature
    ) =>
        await TasselliAssurance
            .Service(http.RequestServices, null)
            .AccountChangeRuleAsync(
                feature.Identity.Session.Authentication.Subject,
                http.RequestAborted
            )
            is { FreshFactor: true };
}

// Set on a step-up route that admits PasswordChangeRequired sessions for an
// account change proof; AccountChangeAccess refuses every other use.
internal sealed class AccountChangeStepUpMetadata
{
    internal static AccountChangeStepUpMetadata Instance { get; } = new();
}
