using System.Buffers.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

// The device key routes (RFC 0006, "Routes"): enrollment and step-up of a
// native app. Mapped by MapTasselliIdentity when AddTasselliDeviceKeys is
// registered.
public static partial class IdentityEndpoints
{
    private const int DeviceKeyBodyBytes = 4 * 1024;

    private static void MapDeviceKeys(
        RouteGroupBuilder group,
        TasselliIdentityRouteOptions routes
    )
    {
        group
            .MapPost(
                "/factors/device-keys/enrollment",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireDeviceKeyClient(http, feature);
                            DeviceKeyEnrollmentInput input =
                                await SessionEndpoints.ReadAsync<DeviceKeyEnrollmentInput>(
                                    http,
                                    DeviceKeyBodyBytes
                                );
                            return Ok(
                                DeviceKeyChallengeAnswer(
                                    await service.BeginDeviceKeyEnrollmentAsync(
                                        input.Name,
                                        input.Replaces,
                                        http.RequestAborted
                                    )
                                )
                            );
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.FactorManagement)
            .AllowRestrictedSessionKinds(routes.RepairKinds)
            .AcceptTasselliStepUp()
            .WithMetadata(AccountChangeRouteMetadata.Instance);
        group
            .MapPost(
                "/factors/device-keys/enrollment/complete",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            DeviceKeyOptions options = http
                                .RequestServices.GetRequiredService<
                                    IOptions<DeviceKeyOptions>
                                >()
                                .Value;
                            RequireDeviceKeyClient(http, feature);
                            // The evidence travels as base64url, a third larger
                            // than the bytes the option bounds.
                            DeviceKeyEnrollmentCompleteInput input =
                                await SessionEndpoints.ReadAsync<DeviceKeyEnrollmentCompleteInput>(
                                    http,
                                    DeviceKeyBodyBytes
                                        + (options.MaximumAttestationBytes + 2)
                                            / 3
                                            * 4
                                );
                            ChallengeStepUp? begun =
                                await service.RecordedStepUpAsync(
                                    input.ChallengeId,
                                    AuthenticationPurpose.DeviceKeyEnrollment,
                                    StrongAuthenticationMethods.DeviceKey,
                                    http.RequestAborted
                                );
                            DeviceKeyEnrolled enrolled =
                                await service.CompleteDeviceKeyEnrollmentAsync(
                                    input.ChallengeId,
                                    input.PublicKey,
                                    input.Signature,
                                    Evidence(input.Attestation),
                                    http.RequestAborted
                                );
                            var value = (JsonObject)
                                JsonSerializer.SerializeToNode(
                                    await EnrolledAsync(
                                        http,
                                        feature,
                                        StrongAuthenticationMethods.DeviceKey,
                                        begun
                                    ),
                                    Json
                                )!;
                            value.Add("keyId", enrolled.KeyId);
                            if (!enrolled.RecoveryCodes.IsDefaultOrEmpty)
                            {
                                value.Add(
                                    "recoveryCodes",
                                    JsonSerializer.SerializeToNode(
                                        enrolled.RecoveryCodes,
                                        Json
                                    )
                                );
                            }
                            return Ok(value);
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.FactorManagement)
            .AllowRestrictedSessionKinds(routes.RepairKinds)
            .AcceptTasselliStepUp()
            .WithMetadata(AccountChangeRouteMetadata.Instance);
        group
            .MapPost(
                "/step-up/device-key",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireDeviceKeyClient(http, feature);
                            DeviceKeyStepUpInput input =
                                await SessionEndpoints.ReadAsync<DeviceKeyStepUpInput>(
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
                                DeviceKeyChallengeAnswer(
                                    await service.BeginDeviceKeyStepUpAsync(
                                        input.KeyId,
                                        input.ActionChallengeId,
                                        accountChange,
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
                "/step-up/device-key/complete",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            RequireDeviceKeyClient(http, feature);
                            await StepUpAccess.RequireMintAsync(http, feature);
                            DeviceKeyStepUpCompleteInput input =
                                await SessionEndpoints.ReadAsync<DeviceKeyStepUpCompleteInput>(
                                    http,
                                    DeviceKeyBodyBytes
                                );
                            return Ok(
                                Proof(
                                    await service.CompleteDeviceKeyStepUpAsync(
                                        input.ChallengeId,
                                        input.Signature,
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
            .AdmitAccountChangeStepUp(routes, true, DeviceKeyBodyBytes);
    }

    // Every device key route needs a session of a listed native client; a
    // browser session or another client is answered before the body is read.
    private static void RequireDeviceKeyClient(
        HttpContext http,
        SessionHttpIdentityFeature feature
    )
    {
        if (
            TasselliAssurance.NativeClientId(feature.Client) is not { } client
            || !http
                .RequestServices.GetRequiredService<
                    IOptions<DeviceKeyOptions>
                >()
                .Value.Clients.Contains(client)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.MethodUnavailable"
            );
        }
    }

    private static object DeviceKeyChallengeAnswer(
        DeviceKeyChallenge challenge
    ) =>
        new
        {
            challenge.ChallengeId,
            challenge.Message,
            challenge.ExpiresAt,
        };

    private static DeviceKeyAttestationEvidence? Evidence(
        DeviceKeyAttestationInput? attestation
    )
    {
        if (attestation is null)
        {
            return null;
        }
        try
        {
            return new(
                attestation.Format,
                Base64Url.DecodeFromChars(attestation.Data)
            );
        }
        catch (Exception error)
            when (error is FormatException or ArgumentNullException)
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
    }

    private sealed record DeviceKeyEnrollmentInput(
        string Name,
        string? Replaces = null
    );

    private sealed record DeviceKeyAttestationInput(string Format, string Data)
    {
        public override string ToString() => "[device key attestation input]";
    }

    private sealed record DeviceKeyEnrollmentCompleteInput(
        string ChallengeId,
        string PublicKey,
        string Signature,
        DeviceKeyAttestationInput? Attestation = null
    );

    private sealed record DeviceKeyStepUpInput(
        string KeyId,
        string? ActionChallengeId = null,
        string? Purpose = null
    );

    private sealed record DeviceKeyStepUpCompleteInput(
        string ChallengeId,
        string Signature
    );
}
