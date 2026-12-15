using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// RFC 0006, Audit, detection and metrics: the dedicated audit codes, the
// three signals and the two counters. The meter is process wide, so these
// tests run alone.
[Collection(AccessMetricsCollection.Name)]
public sealed class DeviceKeyTelemetryTests
{
    private const string Verified = "Authentication.DeviceKeyVerified";

    [Fact]
    public async Task AStepUpAndAnActionAreAuditedAsDeviceKeyVerifiedAndCounted()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        var session = Guid.NewGuid();
        h.F.Authority.Actor = h.F.Authority.Actor with { SessionId = session };
        var row = Guid.NewGuid();
        h.Actions.Open = FakeActions.Challenge(row, session);
        var counted = new ConcurrentQueue<Measurement>();
        using MeterListener listener = Listen(counted);

        await h.EnrollAsync(key);
        string id = DeviceKeyHarness.KeyId(key);
        DeviceKeyChallenge stepUp = await h.Service.BeginDeviceKeyStepUpAsync(
            id
        );
        await h.Service.CompleteDeviceKeyStepUpAsync(
            stepUp.ChallengeId,
            DeviceKeyHarness.Sign(key, stepUp)
        );
        DeviceKeyChallenge action = await h.Service.BeginDeviceKeyStepUpAsync(
            id,
            FakeActions.IdOf(row)
        );
        await h.Service.CompleteDeviceKeyStepUpAsync(
            action.ChallengeId,
            DeviceKeyHarness.Sign(key, action)
        );

        string[] audit = await h.AuditAsync();
        Assert.Equal(2, audit.Count(code => code == Verified));
        Assert.DoesNotContain("Authentication.Verified", audit);
        Assert.Equal(
            [
                ("tasselli.device_key.enrollments", null, "enrolled"),
                ("tasselli.device_key.verifications", "step-up", "verified"),
                ("tasselli.device_key.verifications", "action", "verified"),
            ],
            counted.Select(item => (item.Name, item.Purpose, item.Outcome))
        );
    }

    [Fact]
    public async Task ABadSignatureIsCountedAndSignalsOncePerSubjectAndHour()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        using ECDsa other = h.NewKey();
        await h.SeedAsync(h.Credential(key));
        var counted = new ConcurrentQueue<Measurement>();
        using MeterListener listener = Listen(counted);
        string id = DeviceKeyHarness.KeyId(key);

        // A signature that is not DER is only a failed attempt.
        DeviceKeyChallenge garbled = await h.Service.BeginDeviceKeyStepUpAsync(
            id
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyStepUpAsync(
                    garbled.ChallengeId,
                    "AAAA"
                )
            )
        );
        Assert.Empty(h.Signals.Written);

        await Refused(h, id, other);
        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(SecurityRules.DeviceKeySignature, signal.Rule);
        Assert.Equal(SecuritySeverity.Medium, signal.Severity);
        Assert.Equal(
            AuthenticationRules.SubjectKey(h.F.Subject),
            signal.SubjectKey
        );
        Assert.DoesNotContain(id, signal.Detail!);
        Assert.Contains(
            "Authentication.VerificationRejected",
            await h.AuditAsync()
        );

        await Refused(h, id, other);
        Assert.Single(h.Signals.Written);
        Later(h);
        await Refused(h, id, other);
        Assert.Equal(2, h.Signals.Written.Count);
        Assert.All(counted, item =>
            Assert.Equal(
                ("tasselli.device_key.verifications", "step-up", "invalid"),
                (item.Name, item.Purpose, item.Outcome)
            )
        );
        Assert.Equal(4, counted.Count);
    }

    [Fact]
    public async Task AKeyOfAnotherClientOrSubjectRaisesTheForeignSignalOncePerHour()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa own = h.NewKey();
        using ECDsa android = h.NewKey();
        using ECDsa stranger = h.NewKey();
        await h.SeedAsync(
            h.Credential(own),
            h.Credential(android, "android", "Pixel")
        );
        var other = new AuthenticationSubject(
            h.F.Subject.Authority,
            Guid.NewGuid()
        );
        Assert.True(
            await h.F.Store.TryCommitAsync(
                new(
                    AuthenticationRules.Empty(other) with
                    {
                        DeviceKeys = [h.Credential(stranger)],
                    },
                    -1,
                    null,
                    h.F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        var counted = new ConcurrentQueue<Measurement>();
        using MeterListener listener = Listen(counted);

        // An id nobody holds is not foreign.
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync("unknown")
            )
        );
        Assert.Empty(h.Signals.Written);

        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync(
                    DeviceKeyHarness.KeyId(android)
                )
            )
        );
        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(SecurityRules.DeviceKeyForeign, signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal(
            AuthenticationRules.SubjectKey(h.F.Subject),
            signal.SubjectKey
        );

        // The same rule and subject in the same hour is not signalled again,
        // whichever foreign key it names.
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync(
                    DeviceKeyHarness.KeyId(stranger)
                )
            )
        );
        Assert.Single(h.Signals.Written);
        Later(h);
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync(
                    DeviceKeyHarness.KeyId(stranger)
                )
            )
        );
        Assert.Equal(2, h.Signals.Written.Count);
        Assert.Empty(counted);
    }

    [Fact]
    public async Task AStoreThatFailsTheForeignLookupLeavesTheRefusalAndNoSignal()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa own = h.NewKey();
        await h.SeedAsync(h.Credential(own));
        IStrongAuthenticationStore store = DispatchProxy.Create<
            IStrongAuthenticationStore,
            FailingLookup
        >();
        ((FailingLookup)(object)store).Inner = h.F.Store;
        h.Service = h.Create(
            h.F.Authority,
            new DeviceKeySupport(
                h.Options,
                h.Attestation,
                h.Actions,
                h.Limiter,
                h.Policies
            )
            {
                Signals = h.Signals,
            },
            store
        );

        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync("unknown")
            )
        );
        Assert.Empty(h.Signals.Written);
    }

    [Fact]
    public async Task ARejectedAttestationIsAuditedSignalledAndCounted()
    {
        await using var h = new DeviceKeyHarness(options =>
            options.Attestation = DeviceKeyAttestationMode.Required
        );
        h.AttestationTimeout = TimeSpan.FromMilliseconds(100);
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        var evidence = new DeviceKeyAttestationEvidence(
            "apple-app-attest",
            "\t"u8.ToArray()
        );
        var counted = new ConcurrentQueue<Measurement>();
        using MeterListener listener = Listen(counted);

        // Missing evidence under Required and a rejecting verdict are both
        // rejections; the signal is one per subject and hour.
        Assert.Equal(
            "Authentication.AttestationRejected",
            await h.CodeAsync(() => h.EnrollAsync(key))
        );
        h.Attestation.Behavior = _ =>
            Task.FromResult(new DeviceKeyVerdict(false, ""));
        Assert.Equal(
            "Authentication.AttestationRejected",
            await h.CodeAsync(() => h.EnrollAsync(key, attestation: evidence))
        );
        string[] audit = await h.AuditAsync();
        Assert.Equal(
            2,
            audit.Count(code =>
                code == "Authentication.DeviceKeyAttestationRejected"
            )
        );
        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(SecurityRules.DeviceKeyAttestation, signal.Rule);
        Assert.Equal(SecuritySeverity.Medium, signal.Severity);
        Assert.Equal(
            AuthenticationRules.SubjectKey(h.F.Subject),
            signal.SubjectKey
        );

        // A verifier outage fails closed and is not a rejection.
        h.Attestation.Behavior = _ =>
            throw new InvalidOperationException("The service is down.");
        Later(h);
        Assert.Equal(
            "Authentication.AttestationUnavailable",
            await h.CodeAsync(() => h.EnrollAsync(key, attestation: evidence))
        );
        Assert.Equal(
            2,
            (await h.AuditAsync()).Count(code =>
                code == "Authentication.DeviceKeyAttestationRejected"
            )
        );
        Assert.Equal(
            [
                SecurityRules.DeviceKeyAttestation,
                SecurityRules.DeviceKeyAttestationUnavailable,
            ],
            h.Signals.Written.Select(item => item.Rule)
        );

        // A malformed key is invalid, and a good enrollment is enrolled.
        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyEnrollmentAsync("iPhone");
        Assert.Equal(
            "Authentication.InvalidInput",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    challenge.ChallengeId,
                    "not-a-key",
                    DeviceKeyHarness.Sign(key, challenge)
                )
            )
        );
        h.Attestation.Behavior = _ =>
            Task.FromResult(new DeviceKeyVerdict(true, "device.ok"));
        await h.EnrollAsync(key, attestation: evidence);

        Assert.Equal(
            [
                "attestation_rejected",
                "attestation_rejected",
                "unavailable",
                "invalid",
                "enrolled",
            ],
            counted.Select(item => item.Outcome)
        );
        Assert.All(counted, item =>
            Assert.Equal("tasselli.device_key.enrollments", item.Name)
        );
    }

    [Fact]
    public async Task AFailingVerifierIsAuditedAndSignalsLowOncePerSubjectAndHour()
    {
        await using var h = new DeviceKeyHarness(options =>
            options.Attestation = DeviceKeyAttestationMode.Required
        );
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        var evidence = new DeviceKeyAttestationEvidence(
            "apple-app-attest",
            "\t"u8.ToArray()
        );
        h.Attestation.Behavior = _ =>
            throw new InvalidOperationException("The service is down.");

        Assert.Equal(
            "Authentication.AttestationUnavailable",
            await h.CodeAsync(() => h.EnrollAsync(key, attestation: evidence))
        );
        Assert.Equal(
            1,
            (await h.AuditAsync()).Count(code =>
                code == "Authentication.DeviceKeyAttestationUnavailable"
            )
        );
        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(
            SecurityRules.DeviceKeyAttestationUnavailable,
            signal.Rule
        );
        Assert.Equal(SecuritySeverity.Low, signal.Severity);
        Assert.Equal(
            AuthenticationRules.SubjectKey(h.F.Subject),
            signal.SubjectKey
        );

        // An accepted verdict that is not a valid string is a verifier
        // failure too; the row is written again, the signal is not.
        h.Attestation.Behavior = _ =>
            Task.FromResult(new DeviceKeyVerdict(true, "Not Valid"));
        Assert.Equal(
            "Authentication.AttestationUnavailable",
            await h.CodeAsync(() => h.EnrollAsync(key, attestation: evidence))
        );
        Assert.Equal(
            2,
            (await h.AuditAsync()).Count(code =>
                code == "Authentication.DeviceKeyAttestationUnavailable"
            )
        );
        Assert.Single(h.Signals.Written);
        Assert.Null(await h.F.Store.ReadAsync(h.F.Subject, default));
    }

    [Fact]
    public async Task ALoginIsAuditedAsDeviceKeyVerifiedCountedAndASignalsABadSignature()
    {
        var signals = new RecordingSignals();
        await using LoginHost host = await DeviceKeyLoginHttpTests.StartAsync(
            keys: options => options.AllowLoginSecondFactor = true,
            more: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
        );
        using ECDsa key = DeviceKeyLoginHttpTests.NewKey();
        using ECDsa other = DeviceKeyLoginHttpTests.NewKey();
        await host.SeedAsync();
        await DeviceKeyLoginHttpTests.SeedKeyAsync(host, key);
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        string keyId = DeviceKeyHarness.KeyId(key);
        var counted = new ConcurrentQueue<Measurement>();
        using MeterListener listener = Listen(counted);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync(deviceKey: keyId)
        );
        string continuation = prompt.GetProperty("continuation").GetString()!;
        JsonElement challenge = await DeviceKeyLoginHttpTests.BeginAsync(
            client,
            continuation,
            keyId
        );

        Assert.Equal(
            "Authentication.InvalidProof",
            await DeviceKeyLoginHttpTests.CodeAsync(
                await DeviceKeyLoginHttpTests.CompleteAsync(
                    client,
                    continuation,
                    challenge,
                    other
                ),
                HttpStatusCode.BadRequest
            )
        );
        SecuritySignal signal = Assert.Single(signals.Written);
        Assert.Equal(SecurityRules.DeviceKeySignature, signal.Rule);
        Assert.Equal(0, await host.F.AuditCountAsync(Verified));

        JsonElement value = await LoginHost.ValueAsync(
            await DeviceKeyLoginHttpTests.CompleteAsync(
                client,
                continuation,
                challenge,
                key
            )
        );

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.Equal(1, await host.F.AuditCountAsync(Verified));
        Assert.Equal(
            0,
            await host.F.AuditCountAsync("Authentication.Verified")
        );
        Assert.Equal(
            [
                ("tasselli.device_key.verifications", "login", "invalid"),
                ("tasselli.device_key.verifications", "login", "verified"),
            ],
            counted.Select(item => (item.Name, item.Purpose, item.Outcome))
        );
    }

    [Fact]
    public async Task ALoginThatNamesAKeyOfAnotherClientRaisesTheForeignSignal()
    {
        var signals = new RecordingSignals();
        await using LoginHost host = await DeviceKeyLoginHttpTests.StartAsync(
            keys: options =>
            {
                options.Clients = ["ios", "android"];
                options.AllowLoginSecondFactor = true;
            },
            more: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
        );
        using ECDsa ios = DeviceKeyLoginHttpTests.NewKey();
        using ECDsa android = DeviceKeyLoginHttpTests.NewKey();
        await host.SeedAsync();
        await DeviceKeyLoginHttpTests.SeedKeyAsync(host, ios);
        await DeviceKeyLoginHttpTests.SeedKeyAsync(host, android, "android");
        LoginClient client = await host.ClientAsync(
            SessionProfile.Native,
            "android"
        );
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync(deviceKey: DeviceKeyHarness.KeyId(android))
        );

        using HttpResponseMessage refused = await client.PostAsync(
            client.Path("/second-factor/device-key"),
            new
            {
                continuation = prompt.GetProperty("continuation").GetString(),
                keyId = DeviceKeyHarness.KeyId(ios),
            }
        );

        Assert.Equal(
            "Authentication.MethodUnavailable",
            (await LoginHost.ErrorAsync(refused, HttpStatusCode.Forbidden))
                .GetProperty("code")
                .GetString()
        );
        SecuritySignal signal = Assert.Single(signals.Written);
        Assert.Equal(SecurityRules.DeviceKeyForeign, signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
    }

    // An hour on, with the session as fresh as it was.
    private static void Later(DeviceKeyHarness h)
    {
        h.F.Clock.Advance(TimeSpan.FromHours(1));
        h.F.Authority.Actor = h.F.Authority.Actor with
        {
            AuthenticatedAt = h.F.Clock.GetUtcNow(),
        };
    }

    private static async Task Refused(
        DeviceKeyHarness h,
        string keyId,
        ECDsa signer
    )
    {
        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyStepUpAsync(keyId);
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyStepUpAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.Sign(signer, challenge)
                )
            )
        );
    }

    private static MeterListener Listen(ConcurrentQueue<Measurement> counted)
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, source) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Authentication"
                    && instrument.Name.StartsWith(
                        "tasselli.device_key.",
                        StringComparison.Ordinal
                    )
                )
                {
                    source.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, _, tags, _) =>
            {
                string? purpose = null;
                string? outcome = null;
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    if (tag.Key == "purpose")
                    {
                        purpose = (string?)tag.Value;
                    }
                    else if (tag.Key == "outcome")
                    {
                        outcome = (string?)tag.Value;
                    }
                }
                counted.Enqueue(new(instrument.Name, purpose, outcome));
            }
        );
        listener.Start();
        return listener;
    }

    // A store whose cross-account key lookup is down.
    public class FailingLookup : DispatchProxy
    {
        public IStrongAuthenticationStore Inner { get; set; } = null!;

        protected override object? Invoke(
            MethodInfo? targetMethod,
            object?[]? args
        )
        {
            ArgumentNullException.ThrowIfNull(targetMethod);
            if (
                targetMethod.Name
                == nameof(IStrongAuthenticationStore.HoldsDeviceKeyAsync)
            )
            {
                return Task.FromException<bool>(
                    new InvalidOperationException("The store is down.")
                );
            }
            try
            {
                return targetMethod.Invoke(Inner, args);
            }
            catch (TargetInvocationException error)
            {
                ExceptionDispatchInfo.Capture(error.InnerException!).Throw();
                throw;
            }
        }
    }

    private sealed record Measurement(
        string Name,
        string? Purpose,
        string? Outcome
    );
}
