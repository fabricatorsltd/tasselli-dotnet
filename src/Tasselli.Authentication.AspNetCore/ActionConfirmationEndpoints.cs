using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

// POST /action-confirmations/verify (RFC 0001, "The verification endpoint").
public static partial class IdentityEndpoints
{
    private const int ActionVerifyBodyBytes = 2 * 1024;

    private static void MapActionConfirmation(RouteGroupBuilder group) =>
        group
            .MapPost(
                "/action-confirmations/verify",
                (Func<HttpContext, Task<IResult>>)(
                    http => HandleAsync(http, async () =>
                        {
                            try
                            {
                                return await VerifyActionAsync(http);
                            }
                            // Fail closed: no ticket without the store.
                            catch (Exception error)
                                when (ActionConfirmationFilter.IsDatabaseFailure(
                                        error
                                    )
                                )
                            {
                                return ActionUnavailable(
                                    http,
                                    ActionConfirmationFilter.StoreFailure()
                                );
                            }
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.ActionConfirmation);

    private static async Task<IResult> VerifyActionAsync(HttpContext http)
    {
        IServiceProvider services = http.RequestServices;
        if (
            !services
                .GetRequiredService<ActionConfirmationState>()
                .PipelineReady
        )
        {
            LogActionPipelineMissing(
                services
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger(ActionConfirmationFilter.LoggerName)
            );
            return ActionUnavailable(
                http,
                Error.Failure(
                    "Authentication.ActionConfirmationUnavailable",
                    "Action confirmation is not set up on this host."
                )
            );
        }
        SessionHttpIdentityFeature feature = Feature(http);
        RefuseImpersonation(http, feature);
        SessionState session = feature.Identity.Session;
        SessionAuthentication login = session.Authentication;
        // The session handler refuses restricted sessions on this route; a
        // Recovery session is not a restriction and is refused here.
        if (
            session.Restriction is not null
            || login.Assurance == AuthenticationAssurance.Recovery
        )
        {
            return Failure(http, ActionConfirmationFilter.Unavailable());
        }
        ActionVerifyInput input =
            await SessionEndpoints.ReadAsync<ActionVerifyInput>(
                http,
                ActionVerifyBodyBytes
            );
        if (input.ChallengeId is not { Length: > 0 } challengeId)
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        IActionConfirmationStore store =
            services.GetRequiredService<IActionConfirmationStore>();
        TimeProvider clock = services.GetService<TimeProvider>()
            ?? TimeProvider.System;
        CancellationToken cancellationToken = http.RequestAborted;

        // 1. One answer for unknown, foreign, expired, verified or locked.
        ActionChallenge? challenge = await store.FindChallengeAsync(
            challengeId,
            login.Subject,
            session.Id,
            clock.GetUtcNow(),
            cancellationToken
        );
        if (challenge is null)
        {
            return Failure(http, ChallengeExpired());
        }
        string action = challenge.Action;

        // The StepUp point, on this request: the tenant the challenge
        // recorded, before the cooldown or the phrase is read, so a Deny, an
        // unreadable policy or a row that cannot be written spends no attempt
        // and redeems no proof. A stricter outcome than the one at issuance
        // raises the requirement the proof is held to.
        (AssuranceRequirement? requirement, bool allowElevation) = (
            challenge.Assurance,
            challenge.AllowElevation
        );
        if (
            await ActionConfirmationAccess.EvaluateAsync(
                http,
                feature,
                challenge.TenantId,
                StepUpAccess.HasProof(http)
            ) is
            { } access
        )
        {
            (requirement, allowElevation) = ActionConfirmationAccess.Fold(
                requirement,
                allowElevation,
                access.Decision
            );
        }

        // 2. The cooldown of the subject and action, before the phrase.
        if (challenge.CooldownRemaining is { } wait)
        {
            ActionTelemetry.Verified(action, "limited");
            return Failure(http, ActionConfirmationFilter.Limit(wait));
        }

        // 3. The phrase; the proof is not redeemed on a mismatch.
        if (!challenge.PhraseRequired)
        {
            if (!string.IsNullOrEmpty(input.Phrase))
            {
                ActionTelemetry.Verified(action, "invalid");
                throw new StrongAuthenticationException(
                    "Authentication.InvalidInput"
                );
            }
        }
        else if (!challenge.PhraseMatches(input.Phrase))
        {
            ActionMismatchOutcome mismatch = await store.RecordMismatchAsync(
                challenge,
                clock.GetUtcNow(),
                cancellationToken
            );
            switch (mismatch.Status)
            {
                case ActionMismatchStatus.Mismatch:
                    ActionTelemetry.Verified(action, "mismatch");
                    return Failure(
                        http,
                        new ActionPhraseMismatchError(mismatch.AttemptsLeft)
                    );
                case ActionMismatchStatus.Locked:
                    ActionTelemetry.Verified(action, "locked");
                    ActionConfirmationFilter.Signal(
                        http,
                        SecurityRules.ActionLocked,
                        SecuritySeverity.Medium,
                        login.Subject,
                        action
                    );
                    return Failure(
                        http,
                        ActionConfirmationFilter.Limit(mismatch.RetryAfter)
                    );
                default:
                    ActionTelemetry.Verified(action, "expired");
                    return Failure(http, ChallengeExpired());
            }
        }

        // 4. The assurance the challenge recorded.
        ActionVerification verification;
        try
        {
            verification = await ActionAssuranceAsync(
                http,
                feature,
                requirement,
                allowElevation,
                clock.GetUtcNow(),
                challenge.ChallengeId
            );
        }
        catch (StrongAuthenticationException)
        {
            ActionTelemetry.Verified(action, "assurance");
            throw;
        }

        // 5. One conditional update, and the ticket.
        ActionTicket? ticket = await store.VerifyAsync(
            challenge,
            verification,
            clock.GetUtcNow(),
            cancellationToken
        );
        if (ticket is null)
        {
            ActionTelemetry.Verified(action, "expired");
            return Failure(http, ChallengeExpired());
        }
        ActionTelemetry.Verified(action, "verified");
        return Ok(new { ticket = ticket.Value, ticket.ExpiresAt });
    }

    // The session's own authentication, the elevation window when the
    // requirement allows it, or a step-up proof from X-Tasselli-Step-Up,
    // against the requirement and the host step-up policy, as the assurance
    // wrapper checks them. Returns the instant and level the ticket records.
    private static async Task<ActionVerification> ActionAssuranceAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AssuranceRequirement? required,
        bool allowElevation,
        DateTimeOffset now,
        string actionChallengeId
    )
    {
        SessionAuthentication login = feature.Identity.Session.Authentication;
        if (required is not { } requirement)
        {
            return new(
                login.AuthenticatedAt,
                login.Assurance,
                login.SecurityVersion
            );
        }
        IServiceProvider services = http.RequestServices;
        StringValues header = http.Request.Headers[
            services
                .GetRequiredService<IOptions<TasselliAssuranceOptions>>()
                .Value.StepUpHeader
        ];
        if (header.Count > 1)
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        AuthenticationActor actor = TasselliAssurance.SessionActor(
            feature,
            http
        );
        AuthenticationActorScope scope = Scope(http);
        StrongAuthenticationService authentication = TasselliAssurance.Service(
            services,
            null
        );
        CancellationToken cancellationToken = http.RequestAborted;
        VerifiedAuthentication? proof = null;
        if (header.Count == 1)
        {
            scope.StepUpHeaderRedeemed = true;
            try
            {
                proof = await scope.RunAsAsync(actor, () =>
                    authentication.RedeemStepUpAsync(
                        header[0]!,
                        login.Subject,
                        requirement,
                        login.Assurance,
                        cancellationToken,
                        actionChallengeId
                    )
                );
            }
            // As the assurance wrapper answers them.
            catch (StrongAuthenticationException error)
                when (error.Code
                        is "Authentication.MethodUnavailable"
                            or "Authentication.AssuranceInsufficient"
                )
            {
                throw new StrongAuthenticationException(
                    "Authentication.InvalidProof"
                );
            }
            // Null: an authentic proof below the level, spent; verified as
            // a request without one.
            if (proof is not null)
            {
                scope.SetStepUp(proof, login.Assurance, feature.Client.Binding);
            }
        }
        await scope.RunAsAsync(actor, () =>
            authentication.RequireCurrentAssuranceAsync(
                requirement,
                allowElevation,
                cancellationToken
            )
        );
        if (proof is not null)
        {
            return new(
                proof.AuthenticatedAt,
                proof.Assurance,
                login.SecurityVersion
            )
            {
                Method = MethodName(proof.Method),
            };
        }
        if (
            AuthenticationRules.Meets(login.Assurance, requirement.Level)
            && now - login.AuthenticatedAt <= requirement.MaximumAge
        )
        {
            return new(
                login.AuthenticatedAt,
                login.Assurance,
                login.SecurityVersion
            );
        }
        // Only the elevation window met it: the ticket records the step-up
        // that opened the window, so the filter and the consume measure the
        // age from it. With no window it records the session's own
        // authentication, never this verification's instant.
        SessionElevation? elevation = feature.Identity.Session.Elevation;
        return new(
            elevation?.AuthenticatedAt ?? login.AuthenticatedAt,
            elevation?.Assurance ?? login.Assurance,
            login.SecurityVersion
        )
        {
            Method = elevation is null ? null : "elevation",
        };
    }

    private static string? MethodName(StrongAuthenticationMethods method) =>
        method switch
        {
            StrongAuthenticationMethods.Primary => "primary",
            StrongAuthenticationMethods.Totp => "totp",
            StrongAuthenticationMethods.Passkey => "passkey",
            StrongAuthenticationMethods.DeviceKey => "deviceKey",
            StrongAuthenticationMethods.DeviceKeyApproval =>
                "deviceKeyApproval",
            StrongAuthenticationMethods.Recovery => "recovery",
            _ => null,
        };

    // The capabilities a client checks. Action confirmation needs its services
    // registered and the guard middleware in the pipeline.
    private static AuthenticationStateV2 WithFeatures(
        HttpContext http,
        AuthenticationStateV2 state
    )
    {
        bool confirmation =
            http.RequestServices.GetService<ActionConfirmationRegistration>()
                is not null
            && http.RequestServices.GetRequiredService<ActionConfirmationState>().PipelineReady;
        bool keys = TasselliIdempotency.IsRegistered(http.RequestServices);
        return confirmation || keys
            ? state with
            {
                Features = new(confirmation) { IdempotencyKey = keys },
            }
            : state;
    }

    private static IResult ActionUnavailable(HttpContext http, Error error) =>
        Results.Json(
            new ResultEnvelope<object>(false, null, error)
            {
                TraceId = Kernel.AspNetCore.TasselliTraceId.Get(http),
            },
            Json,
            statusCode: StatusCodes.Status503ServiceUnavailable
        );

    private static Error ChallengeExpired() =>
        Error.Conflict(
            "Authentication.ActionChallengeExpired",
            "The confirmation is no longer open; ask again."
        );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "An action confirmation was verified without UseTasselliActionConfirmation in the pipeline; call it after UseRouting."
    )]
    private static partial void LogActionPipelineMissing(ILogger logger);

    private sealed record ActionVerifyInput(
        string? ChallengeId,
        string? Phrase = null
    )
    {
        public override string ToString() => "[action verification input]";
    }
}
