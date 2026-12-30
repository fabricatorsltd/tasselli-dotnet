using System.Buffers.Text;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Text.Json;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

public sealed partial class StrongAuthenticationService
{
    /// <summary>
    /// Starts the enrollment of a device key from a native
    /// session of a listed client. Factor management applies as for a
    /// passkey, with device keys counted on every client, so a subject with
    /// no factor at all enrolls under a fresh Primary session when the
    /// bootstrap rule and its AllowedFactors allow it. The returned message
    /// is what the device signs; replaces names a key of the same client that
    /// the completion removes in the same commit.
    /// </summary>
    public async Task<DeviceKeyChallenge> BeginDeviceKeyEnrollmentAsync(
        string name,
        string? replaces = null,
        CancellationToken cancellationToken = default
    )
    {
        DeviceKeySupport support = Support();
        ManagementContext context = await ManagementAsync(
            AuthenticationOperation.EnrollFactor,
            cancellationToken
        );
        RequireMethod(context.Policy, StrongAuthenticationMethods.DeviceKey);
        string client = OwnClient(context.Actor, support);
        AuthenticationAccount account = context.Account;
        AuthenticationRules.Text(name, 80);
        if (
            replaces is not null
            && !account.DeviceKeys.Any(key =>
                key.Id == replaces && key.ClientId == client
            )
        )
        {
            throw Error("Authentication.InvalidInput");
        }
        if (
            Bootstrap(context)
            && (
                support.Policies is not { } policies
                || (
                    (
                        await policies.MfaPolicyAsync(
                            account.Subject,
                            cancellationToken
                        )
                    ).AllowedFactors & StrongAuthenticationMethods.DeviceKey
                ) == 0
            )
        )
        {
            throw Error("Authentication.MethodUnavailable");
        }
        _ = await IssuesRecoveryAsync(
            support,
            context.Actor,
            account,
            replaces,
            cancellationToken
        );
        await AdmitAsync(
            support,
            DeviceKeyOptions.EnrollmentKey,
            support.Options.EnrollmentLimit,
            account.Subject,
            cancellationToken
        );
        if (
            account.DeviceKeys.Length - (replaces is null ? 0 : 1)
            >= support.Options.MaximumPerSubject
        )
        {
            throw Error("Authentication.FactorLimit");
        }
        AuthenticationChallenge challenge = Challenge(
            context.Actor,
            context.Policy,
            account.Subject,
            AuthenticationPurpose.DeviceKeyEnrollment,
            StrongAuthenticationMethods.DeviceKey,
            account.SecurityVersion,
            "",
            _options.EnrollmentLifetime,
            account.CredentialVersion
        );
        byte[] message = DeviceKeyMessage.Write(
            DeviceKeyMessagePurpose.Enroll,
            client,
            null,
            context.Actor.SessionBinding,
            challenge.Id,
            challenge.ExpiresAt,
            null,
            null
        );
        challenge = challenge with
        {
            VerifierState = JsonSerializer.Serialize(
                new DeviceKeyState(Base64Url.EncodeToString(message), client)
                {
                    Name = name,
                    Replaces = replaces,
                }
            ),
            StepUp = Record(context),
        };
        await store.CreateChallengeAsync(challenge, cancellationToken);
        return new(
            challenge.Id,
            Base64Url.EncodeToString(message),
            challenge.ExpiresAt
        );
    }

    /// <summary>
    /// Completes the enrollment with the public key (base64url
    /// SubjectPublicKeyInfo of 91 bytes) and the ES256 signature of the
    /// enroll message (base64url ASN.1 DER). A malformed key or evidence is
    /// Authentication.InvalidInput; a bad signature spends an attempt. The
    /// key id is derived here, never taken from the client. Recovery codes
    /// are issued in the same commit when MFA is required and this key would
    /// be the subject's only allowed factor and the account has none.
    /// </summary>
    public async Task<DeviceKeyEnrolled> CompleteDeviceKeyEnrollmentAsync(
        string challengeId,
        string publicKey,
        string signature,
        DeviceKeyAttestationEvidence? attestation = null,
        CancellationToken cancellationToken = default
    )
    {
        try
        {
            DeviceKeyEnrolled enrolled = await EnrollCoreAsync(
                challengeId,
                publicKey,
                signature,
                attestation,
                cancellationToken
            );
            DeviceKeyTelemetry.Enrolled("enrolled");
            return enrolled;
        }
        catch (StrongAuthenticationException error)
        {
            DeviceKeyTelemetry.Enrolled(
                DeviceKeyTelemetry.EnrollmentOutcome(error)
            );
            throw;
        }
    }

    /// <summary>
    /// Starts a step-up with a device key of the session's
    /// client. With actionChallengeId (an RFC 0001 action challenge of this
    /// subject and session that is still open) the message names that action
    /// and the proof is accepted only by the verification of that challenge.
    /// It needs no biometric and changes nothing on the account.
    /// </summary>
    public Task<DeviceKeyChallenge> BeginDeviceKeyStepUpAsync(
        string keyId,
        string? actionChallengeId = null,
        CancellationToken cancellationToken = default
    ) =>
        BeginDeviceKeyStepUpAsync(
            keyId,
            actionChallengeId,
            false,
            cancellationToken
        );

    /// <summary>
    /// Verifies the signature of the message of a step-up
    /// challenge and mints a one-use MultiFactor proof, as a TOTP code does.
    /// A proof of an action challenge carries it and is redeemed only by that
    /// action's verification.
    /// </summary>
    public async Task<AuthenticationTicket> CompleteDeviceKeyStepUpAsync(
        string challengeId,
        string signature,
        CancellationToken cancellationToken = default
    )
    {
        using Activity? activity = StartStepUp("device-key");
        string purpose = "step-up";
        try
        {
            AuthenticationTicket ticket =
                await CompleteDeviceKeyStepUpCoreAsync(
                    challengeId,
                    signature,
                    value => purpose = value,
                    cancellationToken
                );
            DeviceKeyTelemetry.Verified(purpose, "verified");
            return ticket;
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
        catch (StrongAuthenticationException error)
        {
            DeviceKeyTelemetry.Verified(
                purpose,
                DeviceKeyTelemetry.VerificationOutcome(error)
            );
            throw;
        }
    }

    // accountChange begins an account change proof (RFC 0010); the message
    // keeps purpose:step-up, and an action cannot be named with it.
    internal async Task<DeviceKeyChallenge> BeginDeviceKeyStepUpAsync(
        string keyId,
        string? actionChallengeId,
        bool accountChange,
        CancellationToken cancellationToken
    )
    {
        if (accountChange && actionChallengeId is not null)
        {
            throw Error("Authentication.InvalidInput");
        }
        DeviceKeySupport support = Support();
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        RefuseImpersonation(actor, AuthenticationPurpose.StepUp);
        if (accountChange)
        {
            await RequireAccountChangePurposeAsync(subject, cancellationToken);
        }
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.StepUp,
            cancellationToken
        );
        RequireMethod(policy, StrongAuthenticationMethods.DeviceKey);
        string client = OwnClient(actor, support);
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        RequireVerificationActor(
            actor,
            policy,
            AuthenticationPurpose.StepUp,
            account
        );
        AuthenticationRules.Text(keyId, 64);
        if (
            !account.DeviceKeys.Any(key =>
                key.Id == keyId && key.ClientId == client
            )
        )
        {
            await SignalForeignAsync(
                support,
                account,
                keyId,
                cancellationToken
            );
            throw Error("Authentication.MethodUnavailable");
        }
        string? action = null;
        if (actionChallengeId is not null)
        {
            action = await OpenActionAsync(
                support,
                actor,
                subject,
                actionChallengeId,
                cancellationToken
            );
        }
        AuthenticationChallenge challenge = Challenge(
            actor,
            policy,
            subject,
            AuthenticationPurpose.StepUp,
            StrongAuthenticationMethods.DeviceKey,
            account.SecurityVersion,
            "",
            _options.VerificationLifetime,
            account.CredentialVersion
        );
        byte[] message = DeviceKeyMessage.Write(
            action is null
                ? DeviceKeyMessagePurpose.StepUp
                : DeviceKeyMessagePurpose.Action,
            client,
            keyId,
            actor.SessionBinding,
            challenge.Id,
            challenge.ExpiresAt,
            action,
            actionChallengeId
        );
        challenge = challenge with
        {
            VerifierState = JsonSerializer.Serialize(
                new DeviceKeyState(Base64Url.EncodeToString(message), client)
                {
                    KeyId = keyId,
                    ActionChallengeId = actionChallengeId,
                }
            ),
            AccountChange = accountChange,
        };
        await store.CreateChallengeAsync(challenge, cancellationToken);
        return new(
            challenge.Id,
            Base64Url.EncodeToString(message),
            challenge.ExpiresAt
        );
    }

    /// <summary>The login flow's second factor: begins a sign-in signature with a device key of the continuation's client. The account read that stamps the challenge must still be at epoch; a policy, when given, replaces the authority's.</summary>
    internal async Task<DeviceKeyChallenge> BeginDeviceKeyLoginAsync(
        string keyId,
        LoginEpoch epoch,
        AuthenticationPolicy? policyOverride,
        CancellationToken cancellationToken
    )
    {
        DeviceKeySupport support = Support();
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        RefuseImpersonation(actor, AuthenticationPurpose.Login);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.Login,
            policyOverride,
            cancellationToken
        );
        RequireMethod(policy, StrongAuthenticationMethods.DeviceKey);
        string client = OwnClient(actor, support);
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        CheckLoginEpoch(epoch, account);
        RequireVerificationActor(
            actor,
            policy,
            AuthenticationPurpose.Login,
            account
        );
        AuthenticationRules.Text(keyId, 64);
        if (
            !account.DeviceKeys.Any(key =>
                key.Id == keyId && key.ClientId == client
            )
        )
        {
            await SignalForeignAsync(
                support,
                account,
                keyId,
                cancellationToken
            );
            throw Error("Authentication.MethodUnavailable");
        }
        AuthenticationChallenge challenge = Challenge(
            actor,
            policy,
            subject,
            AuthenticationPurpose.Login,
            StrongAuthenticationMethods.DeviceKey,
            account.SecurityVersion,
            "",
            _options.VerificationLifetime,
            account.CredentialVersion
        );
        byte[] message = DeviceKeyMessage.Write(
            DeviceKeyMessagePurpose.Login,
            client,
            keyId,
            actor.SessionBinding,
            challenge.Id,
            challenge.ExpiresAt,
            null,
            null
        );
        challenge = challenge with
        {
            VerifierState = JsonSerializer.Serialize(
                new DeviceKeyState(Base64Url.EncodeToString(message), client)
                {
                    KeyId = keyId,
                }
            ),
        };
        await store.CreateChallengeAsync(challenge, cancellationToken);
        return new(
            challenge.Id,
            Base64Url.EncodeToString(message),
            challenge.ExpiresAt
        );
    }

    /// <summary>The login flow's second factor: verifies the signature and mints a MultiFactor proof for the session login. Without mint the challenge is spent and the key's use recorded, but no proof is minted (null).</summary>
    internal async Task<AuthenticationTicket?> CompleteDeviceKeyLoginAsync(
        string challengeId,
        string signature,
        LoginEpoch epoch,
        AuthenticationPolicy? policyOverride,
        bool mint,
        CancellationToken cancellationToken
    )
    {
        try
        {
            AuthenticationTicket? ticket = await LoginCoreAsync(
                challengeId,
                signature,
                epoch,
                policyOverride,
                mint,
                cancellationToken
            );
            DeviceKeyTelemetry.Verified("login", "verified");
            return ticket;
        }
        catch (StrongAuthenticationException error)
        {
            DeviceKeyTelemetry.Verified(
                "login",
                DeviceKeyTelemetry.VerificationOutcome(error)
            );
            throw;
        }
    }

    private async Task<AuthenticationTicket?> LoginCoreAsync(
        string challengeId,
        string signature,
        LoginEpoch epoch,
        AuthenticationPolicy? policyOverride,
        bool mint,
        CancellationToken cancellationToken
    )
    {
        DeviceKeySupport support = Support();
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        RefuseImpersonation(actor, AuthenticationPurpose.Login);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.Login,
            policyOverride,
            cancellationToken
        );
        RequireMethod(policy, StrongAuthenticationMethods.DeviceKey);
        string client = OwnClient(actor, support);
        AuthenticationAccount current = await AccountAsync(
            subject,
            cancellationToken
        );
        RequireVerificationActor(
            actor,
            policy,
            AuthenticationPurpose.Login,
            current
        );
        AuthenticationChallenge challenge = await BoundChallengeAsync(
            challengeId,
            actor,
            policy,
            AuthenticationPurpose.Login,
            StrongAuthenticationMethods.DeviceKey,
            cancellationToken
        );
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        CheckEpoch(challenge, account);
        CheckLoginEpoch(epoch, account);
        DeviceKeyState state = ReadState(challenge, client);
        DeviceKeyCredential key = account.DeviceKeys.FirstOrDefault(value =>
            value.Id == state.KeyId && value.ClientId == client
        ) ?? throw Error("Authentication.InvalidProof");
        byte[] message = Base64Url.DecodeFromChars(state.Message);
        await RequireSignatureAsync(
            support,
            challenge,
            account.Subject,
            key,
            message,
            signature,
            cancellationToken
        );
        AuthenticationAssurance achieved = AuthenticationAssurance.MultiFactor;
        RequireAssurance(achieved, policy, challenge);
        DateTimeOffset usedAt = clock.GetUtcNow();
        AuthenticationAccount Apply(AuthenticationAccount fresh) =>
            fresh.DeviceKeys.FirstOrDefault(value => value.Id == key.Id)
                is { } stored
                ? fresh with
                {
                    DeviceKeys = fresh.DeviceKeys.Replace(
                        stored,
                        stored with
                        {
                            LastUsedAt = mint ? usedAt : stored.LastUsedAt,
                        }
                    ),
                }
                : throw Error("Authentication.InvalidProof");
        if (!mint)
        {
            await CommitRetryingAsync(
                account,
                challenge,
                "Authentication.DeviceKeyVerified",
                Apply,
                cancellationToken,
                stored: account
            );
            return null;
        }
        return await TicketAsync(
            Apply(account),
            account.Version,
            actor,
            policy,
            challenge,
            achieved,
            Apply,
            cancellationToken,
            eventCode: "Authentication.DeviceKeyVerified",
            stored: account
        );
    }

    private async Task<DeviceKeyEnrolled> EnrollCoreAsync(
        string challengeId,
        string publicKey,
        string signature,
        DeviceKeyAttestationEvidence? attestation,
        CancellationToken cancellationToken
    )
    {
        DeviceKeySupport support = Support();
        ManagementContext context = await ManagementAsync(
            AuthenticationOperation.EnrollFactor,
            cancellationToken,
            (
                challengeId,
                AuthenticationPurpose.DeviceKeyEnrollment,
                StrongAuthenticationMethods.DeviceKey
            )
        );
        RequireMethod(context.Policy, StrongAuthenticationMethods.DeviceKey);
        string client = OwnClient(context.Actor, support);
        if (
            !DeviceKeyEncoding.TryParsePublicKey(publicKey, out byte[] spki)
            || attestation is not null
                && (
                    support.Options.Attestation == DeviceKeyAttestationMode.None
                    || !ValidFormat(attestation.Format)
                    || attestation.Data.IsEmpty
                    || attestation.Data.Length
                        > support.Options.MaximumAttestationBytes
                )
        )
        {
            throw Error("Authentication.InvalidInput");
        }
        AuthenticationChallenge challenge = await BoundChallengeAsync(
            challengeId,
            context.Actor,
            context.Policy,
            AuthenticationPurpose.DeviceKeyEnrollment,
            StrongAuthenticationMethods.DeviceKey,
            cancellationToken
        );
        CheckEpoch(challenge, context.Account);
        CheckCarried(challenge, context);
        DeviceKeyState state = ReadState(challenge, client);
        byte[] message = Base64Url.DecodeFromChars(state.Message);
        if (
            !DeviceKeyEncoding.TryParseSignature(signature, out byte[] der)
            || !DeviceKeyEncoding.Verify(spki, message, der)
        )
        {
            await FailedAsync(challenge, cancellationToken);
        }
        string keyId = DeviceKeyEncoding.KeyId(spki);
        AuthenticationAccount account = context.Account;
        if (account.DeviceKeys.Any(key => key.Id == keyId))
        {
            throw Error("Authentication.FactorAlreadyExists");
        }
        string? replaces = state.Replaces;
        bool issue = await IssuesRecoveryAsync(
            support,
            context.Actor,
            account,
            replaces,
            cancellationToken
        );
        DeviceKeyAttestationResult? verdict = await AttestAsync(
            support,
            challenge,
            account.Subject,
            client,
            spki,
            message,
            attestation,
            cancellationToken
        );
        bool replacing = Replacing(context);
        (Guid? keep, bool bump) =
            replaces is not null && replacing
                ? EndOthers(context)
                : (null, false);
        (AuthenticationAssurance? level, DateTimeOffset? start) = Enrolled(
            context
        );
        DeviceKeyCredential enrolled = new(
            keyId,
            state.Name!,
            publicKey,
            "ES256",
            client,
            clock.GetUtcNow()
        )
        {
            Attestation = verdict,
            EnrollmentAssurance = level,
            CooldownStartsAt = start,
        };
        ImmutableArray<string> codes = [];
        await CommitRetryingAsync(
            account,
            challenge,
            replacing
                ? "Authentication.RecoveryDeviceKeyEnrolled"
                : "Authentication.DeviceKeyEnrolled",
            fresh =>
            {
                ImmutableArray<DeviceKeyCredential> kept =
                [
                    .. fresh.DeviceKeys.Where(key => key.Id != replaces),
                ];
                if (
                    replaces is not null
                    && kept.Length == fresh.DeviceKeys.Length
                )
                {
                    throw Error("Authentication.InvalidProof");
                }
                if (kept.Length >= support.Options.MaximumPerSubject)
                {
                    throw Error("Authentication.FactorLimit");
                }
                if (kept.Any(key => key.Id == keyId))
                {
                    throw Error("Authentication.FactorAlreadyExists");
                }
                // The codes of each attempt: the answer carries those of the
                // commit that won.
                codes = [];
                ImmutableArray<string> hashes = fresh.RecoveryHashes;
                if (issue && hashes.IsEmpty)
                {
                    codes = NewRecoveryCodes();
                    hashes = [.. codes.Select(AuthenticationRules.Hash)];
                }
                AuthenticationAccount changed = Bumped(
                    ChangedCredentials(fresh, context.Policy),
                    bump
                ) with
                {
                    DeviceKeys = kept.Add(enrolled),
                    RecoveryHashes = hashes,
                };
                // Codes of a first-factor commit count as old (RFC 0010).
                return codes.IsEmpty
                    ? changed
                    : changed with
                    {
                        RecoveryIssuedAt = null,
                        RecoveryIssueAssurance = null,
                        RecoveryCooldownStartsAt = null,
                    };
            },
            cancellationToken,
            keep,
            () => codes.IsEmpty ? [] : ["Authentication.RecoveryRegenerated"]
        );
        await EmitAsync(
            SecurityEventKind.FactorEnrolled,
            account.Subject,
            StrongAuthenticationMethods.DeviceKey,
            null,
            cancellationToken,
            replacing
        );
        if (replaces is not null)
        {
            await EmitAsync(
                SecurityEventKind.FactorRemoved,
                account.Subject,
                StrongAuthenticationMethods.DeviceKey,
                null,
                cancellationToken,
                replacing
            );
        }
        if (!codes.IsEmpty)
        {
            await EmitAsync(
                SecurityEventKind.RecoveryCodesRegenerated,
                account.Subject,
                StrongAuthenticationMethods.Recovery,
                null,
                cancellationToken
            );
        }
        return new(keyId, codes);
    }

    private async Task<AuthenticationTicket> CompleteDeviceKeyStepUpCoreAsync(
        string challengeId,
        string signature,
        Action<string> purposeKnown,
        CancellationToken cancellationToken
    )
    {
        DeviceKeySupport support = Support();
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        RefuseImpersonation(actor, AuthenticationPurpose.StepUp);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.StepUp,
            cancellationToken
        );
        RequireMethod(policy, StrongAuthenticationMethods.DeviceKey);
        string client = OwnClient(actor, support);
        AuthenticationAccount current = await AccountAsync(
            subject,
            cancellationToken
        );
        RequireVerificationActor(
            actor,
            policy,
            AuthenticationPurpose.StepUp,
            current
        );
        AuthenticationChallenge challenge = await BoundChallengeAsync(
            challengeId,
            actor,
            policy,
            AuthenticationPurpose.StepUp,
            StrongAuthenticationMethods.DeviceKey,
            cancellationToken
        );
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        CheckEpoch(challenge, account);
        DeviceKeyState state = ReadState(challenge, client);
        purposeKnown(state.ActionChallengeId is null ? "step-up" : "action");
        DeviceKeyCredential key = account.DeviceKeys.FirstOrDefault(value =>
            value.Id == state.KeyId && value.ClientId == client
        ) ?? throw Error("Authentication.InvalidProof");
        byte[] message = Base64Url.DecodeFromChars(state.Message);
        await RequireSignatureAsync(
            support,
            challenge,
            account.Subject,
            key,
            message,
            signature,
            cancellationToken
        );
        AuthenticationAssurance achieved = AuthenticationAssurance.MultiFactor;
        RequireAssurance(achieved, policy, challenge);
        DateTimeOffset usedAt = clock.GetUtcNow();
        AuthenticationAccount Apply(AuthenticationAccount fresh) =>
            fresh.DeviceKeys.FirstOrDefault(value => value.Id == key.Id)
                is { } stored
                ? fresh with
                {
                    DeviceKeys = fresh.DeviceKeys.Replace(
                        stored,
                        stored with
                        {
                            LastUsedAt = usedAt,
                        }
                    ),
                }
                : throw Error("Authentication.InvalidProof");
        return await TicketAsync(
            Apply(account),
            account.Version,
            actor,
            policy,
            challenge,
            achieved,
            Apply,
            cancellationToken,
            actionChallengeId: state.ActionChallengeId,
            eventCode: "Authentication.DeviceKeyVerified",
            factorId: key.Id,
            stored: account
        );
    }

    private async Task RequireSignatureAsync(
        DeviceKeySupport support,
        AuthenticationChallenge challenge,
        AuthenticationSubject subject,
        DeviceKeyCredential key,
        byte[] message,
        string signature,
        CancellationToken token
    )
    {
        if (!Signed(support, subject, key, message, signature))
        {
            await FailedAsync(challenge, token);
        }
    }

    // A signature that parses but does not verify for the enrolled key is the
    // signal; one that does not parse, or a stored key that cannot be read,
    // is only a failed attempt.
    private bool Signed(
        DeviceKeySupport support,
        AuthenticationSubject subject,
        DeviceKeyCredential key,
        byte[] message,
        string signature
    )
    {
        if (
            !DeviceKeyEncoding.TryParsePublicKey(key.PublicKey, out byte[] spki)
            || !DeviceKeyEncoding.TryParseSignature(signature, out byte[] der)
        )
        {
            return false;
        }
        if (DeviceKeyEncoding.Verify(spki, message, der))
        {
            return true;
        }
        support.Signal(
            SecurityRules.DeviceKeySignature,
            SecuritySeverity.Medium,
            subject,
            clock.GetUtcNow(),
            "A well-formed signature failed for an enrolled device key."
        );
        return false;
    }

    // A key id this session cannot use that does exist: on another client of
    // the subject or on another account. Best effort: a store that fails the
    // lookup raises no signal and never changes the refusal.
    private async Task SignalForeignAsync(
        DeviceKeySupport support,
        AuthenticationAccount account,
        string keyId,
        CancellationToken token
    )
    {
        if (support.Signals is null)
        {
            return;
        }
        if (!account.DeviceKeys.Any(key => key.Id == keyId))
        {
            bool held;
#pragma warning disable CA1031 // The signal is best effort; the caller refuses anyway.
            try
            {
                held = await store.HoldsDeviceKeyAsync(
                    account.Subject.Authority,
                    keyId,
                    token
                );
            }
            catch (Exception error)
                when (error is not OperationCanceledException)
            {
                return;
            }
#pragma warning restore CA1031
            if (!held)
            {
                return;
            }
        }
        support.Signal(
            SecurityRules.DeviceKeyForeign,
            SecuritySeverity.High,
            account.Subject,
            clock.GetUtcNow(),
            "A device key id of another subject or client was named."
        );
    }

    // The enrollment is refused: one audit row and one signal, then the error
    // to throw. The caller has already spent the attempt.
    private async Task<StrongAuthenticationException> RejectAttestationAsync(
        DeviceKeySupport support,
        AuthenticationChallenge challenge,
        AuthenticationSubject subject,
        CancellationToken token
    )
    {
        DateTimeOffset now = clock.GetUtcNow();
        await store.RecordSubjectEventAsync(
            challenge.Authority,
            subject,
            "Authentication.DeviceKeyAttestationRejected",
            now,
            token
        );
        support.Signal(
            SecurityRules.DeviceKeyAttestation,
            SecuritySeverity.Medium,
            subject,
            now,
            "The attestation evidence of a device key enrollment was rejected."
        );
        return Error("Authentication.AttestationRejected");
    }

    // The verifier failed: one audit row and one Low signal, then the error
    // to throw. No attempt is spent and no key is enrolled.
    private async Task<StrongAuthenticationException> AttestationUnavailableAsync(
        DeviceKeySupport support,
        AuthenticationChallenge challenge,
        AuthenticationSubject subject,
        CancellationToken token
    )
    {
        DateTimeOffset now = clock.GetUtcNow();
        await store.RecordSubjectEventAsync(
            challenge.Authority,
            subject,
            "Authentication.DeviceKeyAttestationUnavailable",
            now,
            token
        );
        support.Signal(
            SecurityRules.DeviceKeyAttestationUnavailable,
            SecuritySeverity.Low,
            subject,
            now,
            "The attestation verifier of a device key enrollment failed."
        );
        return Error("Authentication.AttestationUnavailable");
    }

    private DeviceKeySupport Support() =>
        DeviceKeys ?? throw Error("Authentication.MethodUnavailable");

    // The native client of the actor's session, which must be one the device
    // key option lists.
    private static string OwnClient(
        AuthenticationActor actor,
        DeviceKeySupport support
    ) =>
        actor.ClientId is { } client
        && support.Options.Clients.Contains(client, StringComparer.Ordinal)
            ? client
            : throw Error("Authentication.MethodUnavailable");

    // A subject with no factor (HoldsFactor) and a policy that lets it
    // enroll one under a Primary session.
    private bool Bootstrap(ManagementContext context) =>
        !HoldsFactor(context.Account)
        && context.Policy.AllowBootstrapEnrollment;

    // Whether MFA is required for the subject and this key would be its only
    // allowed factor: then recovery sessions and factor replacement must be
    // possible (Authentication.RecoveryUnavailable otherwise) and the
    // completion issues recovery codes when the account has none.
    private async Task<bool> IssuesRecoveryAsync(
        DeviceKeySupport support,
        AuthenticationActor actor,
        AuthenticationAccount account,
        string? replaces,
        CancellationToken token
    )
    {
        if (support.Policies is not { } policies)
        {
            return false;
        }
        MfaPolicy mfa = await policies.MfaPolicyAsync(account.Subject, token);
        if (
            (mfa.AllowedFactors & StrongAuthenticationMethods.DeviceKey) == 0
            || await policies.RequirementsAsync(
                account.Subject,
                false,
                actor.Assurance,
                null,
                null,
                token
            )
                is not { MfaRequired: true }
            || (mfa.AllowedFactors & StrongAuthenticationMethods.Totp) != 0
                && account.Totp is not null
            || (mfa.AllowedFactors & StrongAuthenticationMethods.Passkey) != 0
                && !account.Passkeys.IsEmpty
            || account.DeviceKeys.Any(key =>
                key.Id != replaces
                && support.Options.Clients.Contains(
                    key.ClientId,
                    StringComparer.Ordinal
                )
            )
        )
        {
            return false;
        }
        return mfa.AllowRecoverySessions && mfa.AllowRecoveryFactorReplacement
            ? true
            : throw Error("Authentication.RecoveryUnavailable");
    }

    // One attempt of the subject against a begin limit.
    private async Task AdmitAsync(
        DeviceKeySupport support,
        string name,
        AttemptLimit limit,
        AuthenticationSubject subject,
        CancellationToken token
    )
    {
        IAuthenticationAttemptLimiter limiter = support.Limiter
            ?? throw new InvalidOperationException(
                "Device keys need an IAuthenticationAttemptLimiter."
            );
        Result admitted = await limiter.TryAcquireAsync(
            [
                new(
                    name,
                    AuthenticationRules.SubjectKey(subject),
                    limit.Window,
                    limit.Max
                ),
            ],
            clock.GetUtcNow(),
            token
        );
        if (admitted.IsFailure)
        {
            throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = admitted.Error is RetryAfterError retry
                    ? retry.RetryAfterSeconds
                    : 1,
            };
        }
    }

    // The action of an RFC 0001 challenge that is still open for this
    // subject and session.
    private async Task<string> OpenActionAsync(
        DeviceKeySupport support,
        AuthenticationActor actor,
        AuthenticationSubject subject,
        string actionChallengeId,
        CancellationToken token
    )
    {
        if (support.Actions is not { } actions)
        {
            throw Error("Authentication.InvalidInput");
        }
        if (!ActionTickets.TryParseSelector(actionChallengeId, out _))
        {
            throw Error("Authentication.InvalidInput");
        }
        return (
            actor.SessionId is { } session
                ? await actions.FindChallengeAsync(
                    actionChallengeId,
                    subject,
                    session,
                    clock.GetUtcNow(),
                    token
                )
                : null
        )?.Action
            ?? throw Error("Authentication.ActionChallengeExpired");
    }

    // Evidence is optional, required or refused by the mode; a verifier that
    // fails or runs over its budget refuses the enrollment, never admits it.
    private async Task<DeviceKeyAttestationResult?> AttestAsync(
        DeviceKeySupport support,
        AuthenticationChallenge challenge,
        AuthenticationSubject subject,
        string client,
        byte[] spki,
        byte[] message,
        DeviceKeyAttestationEvidence? evidence,
        CancellationToken token
    )
    {
        if (evidence is null)
        {
            if (
                support.Options.Attestation != DeviceKeyAttestationMode.Required
            )
            {
                return null;
            }
            await store.RegisterFailureAsync(
                challenge,
                clock.GetUtcNow(),
                _options.MaximumAttempts,
                token
            );
            throw await RejectAttestationAsync(
                support,
                challenge,
                subject,
                token
            );
        }
        IDeviceKeyAttestationRunner runner = support.Attestation
            ?? throw new InvalidOperationException(
                "Device key attestation needs an IDeviceKeyAttestationVerifier."
            );
        DeviceKeyVerdict outcome;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(
            token
        );
        budget.CancelAfter(support.AttestationTimeout);
#pragma warning disable CA1031 // A verifier failure of any kind refuses the enrollment.
        try
        {
            outcome = await runner.VerifyAsync(
                subject,
                client,
                spki,
                message,
                evidence.Format,
                evidence.Data,
                budget.Token
            );
        }
        catch (Exception) when (!token.IsCancellationRequested)
        {
            throw await AttestationUnavailableAsync(
                support,
                challenge,
                subject,
                token
            );
        }
#pragma warning restore CA1031
        if (outcome.Accepted && !ValidVerdict(outcome.Verdict))
        {
            throw await AttestationUnavailableAsync(
                support,
                challenge,
                subject,
                token
            );
        }
        if (!outcome.Accepted)
        {
            await store.RegisterFailureAsync(
                challenge,
                clock.GetUtcNow(),
                _options.MaximumAttempts,
                token
            );
            throw await RejectAttestationAsync(
                support,
                challenge,
                subject,
                token
            );
        }
        return new(evidence.Format, outcome.Verdict, clock.GetUtcNow());
    }

    // The state a device key challenge was created with; a challenge of
    // another client or without a message is not this session's.
    private static DeviceKeyState ReadState(
        AuthenticationChallenge challenge,
        string client
    )
    {
        DeviceKeyState? state;
        try
        {
            state = JsonSerializer.Deserialize<DeviceKeyState>(
                challenge.VerifierState
            );
        }
        catch (JsonException)
        {
            throw Error("Authentication.InvalidProof");
        }
        return state is { Message.Length: > 0 } && state.ClientId == client
            ? state
            : throw Error("Authentication.InvalidProof");
    }

    private static bool ValidFormat(string value) =>
        value is { Length: >= 1 and <= 32 }
        && value.All(item =>
            item is >= 'a' and <= 'z' or >= '0' and <= '9' or '-'
        );

    private static bool ValidVerdict(string value) =>
        value is { Length: >= 1 and <= 64 }
        && value.All(item =>
            item is >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '-'
        );

    // A key of a client the option no longer lists counts nowhere: not for
    // the bootstrap, the last factor or the recovery codes beside it.
    private bool HoldsFactor(AuthenticationAccount account) =>
        account.Totp is not null
        || !account.Passkeys.IsEmpty
        || HoldsListedKey(account);

    // A factor that can count for the subject: TOTP, a passkey, or a device
    // key of a listed client when the subject's AllowedFactors include
    // DeviceKey.
    private async Task<bool> HoldsCountingFactorAsync(
        AuthenticationAccount account,
        CancellationToken token
    ) =>
        account.Totp is not null
        || !account.Passkeys.IsEmpty
        || HoldsListedKey(account)
            && DeviceKeys?.Policies is { } policies
            && (
                (
                    await policies.MfaPolicyAsync(account.Subject, token)
                ).AllowedFactors & StrongAuthenticationMethods.DeviceKey
            ) != 0;

    // A factor the account can give on a session of this client.
    private async Task<bool> HoldsFactorForAsync(
        AuthenticationAccount account,
        string? clientId,
        CancellationToken token
    ) =>
        account.Totp is not null
        || !account.Passkeys.IsEmpty
        || ListedKeyOn(account, clientId)
        || clientId is null && await HoldsApprovalAsync(account, token);

    // A browser session of the subject can be given an approval: the
    // subject's policy allows it and a listed client holds a key.
    private async Task<bool> HoldsApprovalAsync(
        AuthenticationAccount account,
        CancellationToken token
    ) =>
        HoldsListedKey(account)
        && DeviceKeys is { Approvals: not null, Policies: { } policies }
        && await policies.AllowsApprovalAsync(account.Subject, token);

    // A device key of any client the option lists.
    private bool HoldsListedKey(AuthenticationAccount account) =>
        DeviceKeys is { } support
        && DeviceKeySupport.HasListedKey(account, support.Options.Clients);

    // A device key of this client, which the option lists.
    private bool ListedKeyOn(AuthenticationAccount account, string? clientId) =>
        DeviceKeys is { } support
        && DeviceKeySupport.HasKeyOn(
            account,
            clientId,
            support.Options.Clients
        );

    private ImmutableArray<string> NewRecoveryCodes() =>
        [
            .. Enumerable
                .Range(0, _options.RecoveryCodeCount)
                .Select(_ =>
                    Convert.ToHexString(
                        System.Security.Cryptography.RandomNumberGenerator.GetBytes(
                            16
                        )
                    )
                ),
        ];

    // The message, the client and what the challenge was begun for.
    private sealed record DeviceKeyState(string Message, string ClientId)
    {
        public string? KeyId { get; init; }
        public string? ActionChallengeId { get; init; }
        public string? Name { get; init; }
        public string? Replaces { get; init; }
    }
}
