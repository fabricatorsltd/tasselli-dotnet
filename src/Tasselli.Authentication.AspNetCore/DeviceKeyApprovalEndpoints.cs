using System.Collections.Immutable;
using System.Net;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

// The approval routes (RFC 0011, "Routes"): a browser asks and polls, the
// native app of the same subject answers. Mapped by MapTasselliIdentity and
// MapTasselliLogin when AddTasselliDeviceKeyApprovals is registered.
public static partial class IdentityEndpoints
{
    private static void MapDeviceKeyApprovals(
        RouteGroupBuilder group,
        TasselliIdentityRouteOptions routes
    )
    {
        MapDeviceKeyApprovalStepUp(group, routes);
        MapDeviceKeyApprovalApp(group);
        if (
            (
                (IEndpointRouteBuilder)group
            ).ServiceProvider.GetService<ApprovalWakeQueue>()
            is not null
        )
        {
            MapApprovalPush(group);
        }
    }

    // What wakes the phone of the app, stored on its own key.
    private static void MapApprovalPush(RouteGroupBuilder group) =>
        group
            .MapPost(
                "/device-key-approvals/push",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireDeviceKeyClient(http, feature);
                            ApprovalPushInput input =
                                await SessionEndpoints.ReadAsync<ApprovalPushInput>(
                                    http,
                                    DeviceKeyBodyBytes
                                );
                            await service.SetPushHandleAsync(
                                input.KeyId,
                                input.Handle,
                                http.RequestAborted
                            );
                            return Results.NoContent();
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp);

    private static void MapDeviceKeyApprovalStepUp(
        RouteGroupBuilder group,
        TasselliIdentityRouteOptions routes
    )
    {
        group
            .MapPost(
                "/step-up/device-key-approval",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireBrowserSession(feature);
                            ApprovalStepUpInput input =
                                await SessionEndpoints.ReadAsync<ApprovalStepUpInput>(
                                    http,
                                    DeviceKeyBodyBytes
                                );
                            bool accountChange =
                                await AccountChangeAccess.RequestedAsync(
                                    http,
                                    feature,
                                    input.Purpose
                                );
                            return Ok(
                                ApprovalStartedAnswer(
                                    await service.BeginDeviceKeyApprovalStepUpAsync(
                                        input.ActionChallengeId,
                                        accountChange,
                                        RequesterAddress(http),
                                        input.Push,
                                        http.RequestAborted
                                    )
                                )
                            );
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp)
            .AllowRestrictedSessionKinds(routes.SetupKinds)
            .AdmitAccountChangeStepUp(routes, false, DeviceKeyBodyBytes);
        group
            .MapPost(
                "/step-up/device-key-approval/complete",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireBrowserSession(feature);
                            ApprovalInput input =
                                await SessionEndpoints.ReadAsync<ApprovalInput>(
                                    http,
                                    DeviceKeyBodyBytes
                                );
                            DeviceKeyApprovalPoll poll =
                                await service.PollDeviceKeyApprovalStepUpAsync(
                                    input.ApprovalId,
                                    http.RequestAborted,
                                    // Judged by the poll that mints, before it
                                    // spends the approval: judged on every
                                    // poll, a waiting browser would write an
                                    // audit row each time.
                                    () =>
                                        StepUpAccess.RequireMintAsync(
                                            http,
                                            feature
                                        )
                                );
                            return poll.Ticket is { } proof
                                ? Ok(Proof(proof))
                                : Waiting(poll.Status, poll.RetryAfterSeconds);
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp)
            .AllowRestrictedSessionKinds(routes.SetupKinds)
            .AdmitAccountChangeStepUp(
                routes,
                true,
                DeviceKeyBodyBytes,
                "approvalId"
            );
    }

    // No restricted session is admitted: an approval raises another session,
    // so the one that gives it is a full one.
    private static void MapDeviceKeyApprovalApp(RouteGroupBuilder group)
    {
        group
            .MapPost(
                "/device-key-approvals/pending",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireDeviceKeyClient(http, feature);
                            await SessionEndpoints.ReadAsync<ApprovalPendingInput>(
                                http,
                                DeviceKeyBodyBytes
                            );
                            ImmutableArray<DeviceKeyApprovalRequest> requests =
                                await service.PendingDeviceKeyApprovalsAsync(
                                    http.RequestAborted
                                );
                            return Ok(
                                new
                                {
                                    requests = requests.Select(request => new
                                    {
                                        request.ApprovalId,
                                        purpose = DeviceKeyApprovalMessage.Name(
                                            request.Purpose
                                        ),
                                        request.RequestedAt,
                                        request.ExpiresAt,
                                    }),
                                }
                            );
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp);
        group
            .MapPost(
                "/device-key-approvals/open",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireDeviceKeyClient(http, feature);
                            ApprovalInput input =
                                await SessionEndpoints.ReadAsync<ApprovalInput>(
                                    http,
                                    DeviceKeyBodyBytes
                                );
                            DeviceKeyApprovalDetails details =
                                await service.OpenDeviceKeyApprovalAsync(
                                    input.ApprovalId,
                                    http.RequestAborted
                                );
                            return Ok(
                                new
                                {
                                    details.ApprovalId,
                                    // As the purpose line of the message, which
                                    // the app compares with it.
                                    purpose = DeviceKeyApprovalMessage.Name(
                                        details.Purpose
                                    ),
                                    details.Origin,
                                    details.Action,
                                    details.RequestedAt,
                                    details.ExpiresAt,
                                    location = details.Location is { } place
                                        ? new
                                        {
                                            place.Country,
                                            place.Region,
                                            place.City,
                                            place.RadiusKilometers,
                                            place.Latitude,
                                            place.Longitude,
                                        }
                                        : null,
                                }
                            );
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp);
        group
            .MapPost(
                "/device-key-approvals/begin",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireDeviceKeyClient(http, feature);
                            ApprovalNumberInput input =
                                await SessionEndpoints.ReadAsync<ApprovalNumberInput>(
                                    http,
                                    DeviceKeyBodyBytes
                                );
                            DeviceKeyChallenge challenge =
                                await service.BeginDeviceKeyApprovalAsync(
                                    input.ApprovalId,
                                    input.KeyId,
                                    input.Number,
                                    http.RequestAborted
                                );
                            return Ok(
                                new { challenge.Message, challenge.ExpiresAt }
                            );
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp);
        group
            .MapPost(
                "/device-key-approvals/complete",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireDeviceKeyClient(http, feature);
                            ApprovalSignatureInput input =
                                await SessionEndpoints.ReadAsync<ApprovalSignatureInput>(
                                    http,
                                    DeviceKeyBodyBytes
                                );
                            await service.CompleteDeviceKeyApprovalAsync(
                                input.ApprovalId,
                                input.Signature,
                                http.RequestAborted
                            );
                            return Results.NoContent();
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp);
        group
            .MapPost(
                "/device-key-approvals/refuse",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireDeviceKeyClient(http, feature);
                            ApprovalRefusalInput input =
                                await SessionEndpoints.ReadAsync<ApprovalRefusalInput>(
                                    http,
                                    DeviceKeyBodyBytes
                                );
                            await service.RefuseDeviceKeyApprovalAsync(
                                input.ApprovalId,
                                input.Reason switch
                                {
                                    "notMe" => true,
                                    "cancelled" => false,
                                    _ =>
                                        throw new StrongAuthenticationException(
                                            "Authentication.InvalidInput"
                                        ),
                                },
                                http.RequestAborted
                            );
                            return Results.NoContent();
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp);
    }

    private static void MapDeviceKeyApprovalSecondFactor(
        RouteGroupBuilder factor,
        SessionProfile profile
    )
    {
        factor
            .MapPost(
                "/device-key-approval",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    LoginFlowService flow
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        await AnonymousAccess.RequireAsync(
                            http,
                            "Authentication.InvalidProof"
                        );
                        ApprovalLoginInput input =
                            await SessionEndpoints.ReadAsync<ApprovalLoginInput>(
                                http,
                                DeviceKeyBodyBytes
                            );
                        return Ok(
                            ApprovalStartedAnswer(
                                await flow.BeginDeviceKeyApprovalSecondFactorAsync(
                                    input.Continuation,
                                    client,
                                    http.GetClientIpPartition(),
                                    RequesterAddress(http),
                                    input.Push,
                                    http.RequestAborted
                                )
                            )
                        );
                    })
            )
            .AllowAnonymous();
        factor
            .MapPost(
                "/device-key-approval/complete",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    LoginFlowService flow
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        await AnonymousAccess.RequireLoginAsync(
                            http,
                            "Authentication.InvalidProof"
                        );
                        ApprovalLoginCompleteInput input =
                            await SessionEndpoints.ReadAsync<ApprovalLoginCompleteInput>(
                                http,
                                DeviceKeyBodyBytes
                            );
                        DeviceKeyApprovalLogin answer =
                            await flow.CompleteDeviceKeyApprovalSecondFactorAsync(
                                input.Continuation,
                                input.ApprovalId,
                                SecondFactorStart(
                                    http,
                                    transport,
                                    client,
                                    input.RequestId,
                                    input.LoginInformation,
                                    // No grant is remembered after an approval.
                                    false
                                ),
                                http.RequestAborted
                            );
                        return answer.Step is { } step
                            ? Ok(await LoginValueAsync(http, transport, step))
                            : Waiting(answer.Status, answer.RetryAfterSeconds);
                    })
            )
            .AllowAnonymous();
    }

    // Only a browser asks for an approval; a native session is answered
    // before the body is read.
    private static void RequireBrowserSession(
        SessionHttpIdentityFeature feature
    )
    {
        if (feature.Client.Profile != SessionProfile.Browser)
        {
            throw new StrongAuthenticationException(
                "Authentication.MethodUnavailable"
            );
        }
    }

    // The address the server saw the browser at. With the BFF forwarding on
    // and no address it vouched for, the peer is the BFF: unknown.
    private static IPAddress? RequesterAddress(HttpContext http) =>
        http.Features.Get<BffClientIpFeature>()
            is { ForwardingEnabled: true, AuthenticatedAddress: null }
        || http.GetClientIp() is not { } address
            ? null
            : IPAddress.Parse(address);

    private static ApprovalStartedOutput ApprovalStartedAnswer(
        DeviceKeyApprovalStarted started
    ) =>
        new(
            started.ApprovalId,
            started.Link,
            started.Number,
            started.ExpiresAt,
            started.RetryAfterSeconds,
            started.Notified
        );

    // 202: the app has not approved yet.
    private static IResult Waiting(
        DeviceKeyApprovalStatus status,
        int retryAfterSeconds
    ) =>
        Results.Json(
            new ResultEnvelope<object>(
                true,
                new { status = Name(status), retryAfterSeconds },
                null
            ),
            Json,
            statusCode: StatusCodes.Status202Accepted
        );

    private sealed record ApprovalStepUpInput(
        string? ActionChallengeId = null,
        string? Purpose = null,
        bool Push = true
    );

    // notified is there only with the push registered.
    private sealed record ApprovalStartedOutput(
        string ApprovalId,
        string Link,
        string Number,
        DateTimeOffset ExpiresAt,
        int RetryAfterSeconds,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
            bool? Notified
    )
    {
        public override string ToString() => "[device key approval output]";
    }

    // Handle has no default: only an explicit null takes the stored one away.
    private sealed record ApprovalPushInput(string KeyId, string? Handle)
    {
        public override string ToString() => "[approval push input]";
    }

    private sealed record ApprovalPendingInput;

    private sealed record ApprovalInput(string ApprovalId)
    {
        public override string ToString() => "[device key approval input]";
    }

    private sealed record ApprovalNumberInput(
        string ApprovalId,
        string KeyId,
        string Number
    )
    {
        public override string ToString() =>
            "[device key approval number input]";
    }

    private sealed record ApprovalSignatureInput(
        string ApprovalId,
        string Signature
    )
    {
        public override string ToString() =>
            "[device key approval signature input]";
    }

    private sealed record ApprovalRefusalInput(string ApprovalId, string Reason)
    {
        public override string ToString() =>
            "[device key approval refusal input]";
    }

    private sealed record ApprovalLoginInput(
        string Continuation,
        bool Push = true
    )
    {
        public override string ToString() =>
            "[device key approval login input]";
    }

    private sealed record ApprovalLoginCompleteInput(
        string Continuation,
        string ApprovalId,
        string RequestId,
        SessionClientInformation? LoginInformation = null
    )
    {
        public override string ToString() =>
            "[device key approval login input]";
    }
}
