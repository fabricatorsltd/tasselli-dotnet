using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

public static partial class IdentityEndpoints
{
    /// <summary>
    /// Maps the email confirmation routes under prefix + /email-confirmation,
    /// for the session subject: POST /request (also the resend) mails a
    /// confirmation of the address IEmailConfirmationTarget names and answers
    /// 202 with the mode, the expiry and, in Code mode, the code format and
    /// the challenge id; POST /code takes that challenge id and the code;
    /// POST /link takes a link token the client read from the confirmation
    /// page. The reason, the current or a new address, comes from the target
    /// and from the confirmation, never from the client. The request answers
    /// alike whether a mail was sent, throttled, failed or had no address.
    /// Full sessions only (browsers send X-Session-CSRF), impersonation
    /// refused. Same group conventions as MapTasselliIdentity. Requires AddTasselliIdentity,
    /// AddTasselliEmailConfirmation and an IEmailConfirmationTarget; a missing
    /// dependency throws InvalidOperationException here.
    /// </summary>
    public static RouteGroupBuilder MapTasselliEmailConfirmation(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/identity"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        Registered(endpoints, nameof(MapTasselliEmailConfirmation));
        IServiceProviderIsService services =
            endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        if (
            !services.IsService(typeof(EmailConfirmationService))
            || !services.IsService(typeof(IEmailConfirmationTarget))
        )
        {
            throw new InvalidOperationException(
                "Tasselli email confirmation routes need AddTasselliEmailConfirmation and an IEmailConfirmationTarget."
            );
        }
        RouteGroupBuilder group = Group(endpoints, prefix);
        RouteGroupBuilder confirmation = group.MapGroup("/email-confirmation");
        confirmation
            .MapPost(
                "/request",
                (
                    HttpContext http,
                    EmailConfirmationService service,
                    IEmailConfirmationTarget target
                ) => HandleAsync(http, async () =>
                    {
                        AuthenticationSubject subject = ConfirmingSubject(http);
                        await SessionEndpoints.ReadAsync<EmptyInput>(http);
                        PendingEmailAddress? pending =
                            await target.PendingAsync(
                                subject,
                                http.RequestAborted
                            );
                        if (
                            pending?.Reason
                                == EmailConfirmationReason.NewAddress
                            && !target.SupportsNewAddress
                        )
                        {
                            throw new InvalidOperationException(
                                "The IEmailConfirmationTarget names a new address and its SupportsNewAddress is false."
                            );
                        }
                        EmailConfirmationChallenge challenge =
                            await service.RequestPendingAsync(
                                subject,
                                pending,
                                http.RequestAborted
                            );
                        bool code =
                            challenge.Mode == EmailConfirmationMode.Code;
                        return Results.Json(
                            new ResultEnvelope<object>(
                                true,
                                new
                                {
                                    mode = Name(challenge.Mode),
                                    codeFormat = code
                                        ? Name(service.CodeFormat)
                                        : null,
                                    challengeId = challenge.ChallengeId,
                                    challenge.ExpiresAt,
                                },
                                null
                            ),
                            Json,
                            statusCode: StatusCodes.Status202Accepted
                        );
                    })
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.EmailConfirmation);
        confirmation
            .MapPost(
                "/code",
                (
                    HttpContext http,
                    EmailConfirmationService service,
                    IEmailConfirmationTarget target
                ) => HandleAsync(http, async () =>
                    {
                        AuthenticationSubject subject = ConfirmingSubject(http);
                        ConfirmationCodeInput input =
                            await SessionEndpoints.ReadAsync<ConfirmationCodeInput>(
                                http
                            );
                        return await ConfirmedAsync(
                            http,
                            target,
                            subject,
                            await service.ConfirmCodeCoreAsync(
                                subject,
                                input.ChallengeId ?? "",
                                input.Code ?? "",
                                Expected(target),
                                http.RequestAborted
                            )
                        );
                    })
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.EmailConfirmation);
        confirmation
            .MapPost(
                "/link",
                (
                    HttpContext http,
                    EmailConfirmationService service,
                    IEmailConfirmationTarget target
                ) => HandleAsync(http, async () =>
                    {
                        AuthenticationSubject subject = ConfirmingSubject(http);
                        ConfirmationLinkInput input =
                            await SessionEndpoints.ReadAsync<ConfirmationLinkInput>(
                                http
                            );
                        return await ConfirmedAsync(
                            http,
                            target,
                            subject,
                            await service.ConfirmLinkCoreAsync(
                                input.Token ?? "",
                                subject,
                                Expected(target),
                                http.RequestAborted
                            )
                        );
                    })
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.EmailConfirmation);
        return group;
    }

    private static AuthenticationSubject ConfirmingSubject(HttpContext http)
    {
        SessionHttpIdentityFeature feature = Feature(http);
        RefuseImpersonation(http, feature);
        return feature.Identity.Session.Authentication.Subject;
    }

    // Null takes either reason. A target that does not know NewAddress would
    // record it as the current address, so such a confirmation is refused
    // before it is spent.
    private static EmailConfirmationReason? Expected(
        IEmailConfirmationTarget target
    ) =>
        target.SupportsNewAddress
            ? null
            : EmailConfirmationReason.CurrentAddress;

    // Only Confirmed reaches the product; every other status was decided
    // after the challenge or link matched this subject, except Invalid,
    // which tells nothing.
    private static async Task<IResult> ConfirmedAsync(
        HttpContext http,
        IEmailConfirmationTarget target,
        AuthenticationSubject subject,
        EmailConfirmationResult result
    )
    {
        if (
            result is
            {
                Status: EmailConfirmationStatus.Confirmed,
                Address: { } address,
                Reason: { } reason
            }
        )
        {
            await target.ConfirmedAsync(
                subject,
                address,
                reason,
                http.RequestAborted
            );
            return Ok(new { confirmed = true, address });
        }
        return Failure(
            http,
            result.Status switch
            {
                EmailConfirmationStatus.WrongCode => Error.Failure(
                    "Authentication.EmailConfirmationWrongCode",
                    "The code is wrong; try again."
                ),
                EmailConfirmationStatus.Expired => Error.Failure(
                    "Authentication.EmailConfirmationExpired",
                    "The confirmation expired; request a new one."
                ),
                EmailConfirmationStatus.Exhausted => Error.Failure(
                    "Authentication.EmailConfirmationExhausted",
                    "Too many wrong codes; request a new one."
                ),
                EmailConfirmationStatus.AlreadyUsed => Error.Conflict(
                    "Authentication.EmailConfirmationUsed",
                    "The confirmation was already used."
                ),
                _ => Error.Failure(
                    "Authentication.InvalidProof",
                    "The proof is invalid or expired."
                ),
            }
        );
    }

    private sealed record ConfirmationCodeInput(
        string? ChallengeId,
        string? Code
    )
    {
        public override string ToString() => "[email confirmation code input]";
    }

    private sealed record ConfirmationLinkInput(string? Token)
    {
        public override string ToString() => "[email confirmation link input]";
    }
}
