using System.Buffers.Text;
using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// RFC 0011: a browser asks for an approval, the native app of the same
// subject opens it, checks the number and signs it with its device key, and
// the browser's own poll redeems it. Every move of the row is one conditional
// write at the version it was judged at, and a lost write is judged again.
public sealed partial class StrongAuthenticationService
{
    // The approvals of one account the app finds without a scan.
    private const int MaximumPending = 3;

    // The browser's step-up begin. actionChallengeId names an RFC 0001 action
    // of this subject and session, accountChange an RFC 0010 account change;
    // not both. The new approval is the browser's only current one. requester
    // is the address the server saw the browser at, or null when unknown.
    internal async Task<DeviceKeyApprovalStarted> BeginDeviceKeyApprovalStepUpAsync(
        string? actionChallengeId,
        bool accountChange,
        IPAddress? requester,
        CancellationToken cancellationToken
    )
    {
        if (accountChange && actionChallengeId is not null)
        {
            throw Error("Authentication.InvalidInput");
        }
        (DeviceKeySupport support, DeviceKeyApprovalSupport approvals) =
            ApprovalSupport();
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        RefuseImpersonation(actor, AuthenticationPurpose.StepUp);
        RequireBrowser(actor);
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
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        await RequireApprovableAsync(policy, account, cancellationToken);
        RequireVerificationActor(
            actor,
            policy,
            AuthenticationPurpose.StepUp,
            account
        );
        string? action = actionChallengeId is null
            ? null
            : await OpenActionAsync(
                support,
                actor,
                subject,
                actionChallengeId,
                cancellationToken
            );
        DeviceKeyApprovalPurpose purpose =
            action is not null ? DeviceKeyApprovalPurpose.Action
            : accountChange ? DeviceKeyApprovalPurpose.AccountChange
            : DeviceKeyApprovalPurpose.StepUp;
        (AuthenticationChallenge approval, DeviceKeyApprovalStarted started) =
            await StartApprovalAsync(
                support,
                approvals,
                actor,
                policy,
                account,
                new(
                    purpose,
                    DeviceKeyApprovalMessage.RequesterHash(
                        actor.SessionBinding
                    ),
                    NewNumber(),
                    account.SessionVersion,
                    DeviceKeyApprovalStatus.Pending
                )
                {
                    ActionChallengeId = actionChallengeId,
                    Action = action,
                },
                null,
                requester,
                cancellationToken
            );
        string? replaced = await PointAsync(approval, cancellationToken);
        await RefuseReplacedApprovalAsync(replaced, cancellationToken);
        await ListApprovalAsync(approval, replaced, cancellationToken);
        DeviceKeyApprovalTelemetry.Requested(purpose);
        return started;
    }

    // The browser's step-up poll: what it waits for, or the proof of an
    // approved request, which this spends. The proof is MultiFactor, bound to
    // the action or the account change the approval was begun for. redeeming is
    // as in PollDeviceKeyApprovalLoginAsync.
    internal async Task<DeviceKeyApprovalPoll> PollDeviceKeyApprovalStepUpAsync(
        string approvalId,
        CancellationToken cancellationToken,
        Func<Task>? redeeming = null
    )
    {
        (_, DeviceKeyApprovalSupport approvals) = ApprovalSupport();
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        RefuseImpersonation(actor, AuthenticationPurpose.StepUp);
        RequireBrowser(actor);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.StepUp,
            cancellationToken
        );
        RequireMethod(policy, StrongAuthenticationMethods.DeviceKeyApproval);
        return await PollAsync(
            approvals,
            approvalId,
            actor,
            policy,
            AuthenticationPurpose.StepUp,
            null,
            null,
            true,
            cancellationToken,
            redeeming
        );
    }

    // The login flow's begin for a continuation of a verified primary. The
    // approval is current only once the caller has reserved the continuation's
    // attempt with its id (LoginContinuation.ChallengeId); it then hands the
    // id that reservation replaced to RefuseReplacedApprovalAsync and the row
    // to ListApprovalAsync. notAfter is the continuation's expiry, requester
    // as at a step-up.
    internal async Task<DeviceKeyApprovalStarted> BeginDeviceKeyApprovalLoginAsync(
        Guid continuationId,
        DateTimeOffset notAfter,
        LoginEpoch epoch,
        AuthenticationPolicy? policyOverride,
        IPAddress? requester,
        CancellationToken cancellationToken
    )
    {
        (DeviceKeySupport support, DeviceKeyApprovalSupport approvals) =
            ApprovalSupport();
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        RequireBrowser(actor);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.Login,
            policyOverride,
            cancellationToken
        );
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        CheckLoginEpoch(epoch, account);
        await RequireApprovableAsync(policy, account, cancellationToken);
        RequireVerificationActor(
            actor,
            policy,
            AuthenticationPurpose.Login,
            account
        );
        (_, DeviceKeyApprovalStarted started) = await StartApprovalAsync(
            support,
            approvals,
            actor,
            policy,
            account,
            new(
                DeviceKeyApprovalPurpose.SignIn,
                DeviceKeyApprovalMessage.RequesterHash(actor.SessionBinding),
                NewNumber(),
                account.SessionVersion,
                DeviceKeyApprovalStatus.Pending
            )
            {
                ContinuationId = continuationId,
            },
            notAfter,
            requester,
            cancellationToken
        );
        return started;
    }

    // The login flow's poll. Without mint an approved request is spent but no
    // proof is minted (a null ticket). redeeming runs once the request is
    // approved and before anything is spent; what it throws leaves the
    // approval as it was. A lost write runs it again.
    internal async Task<DeviceKeyApprovalPoll> PollDeviceKeyApprovalLoginAsync(
        string approvalId,
        Guid continuationId,
        LoginEpoch epoch,
        AuthenticationPolicy? policyOverride,
        bool mint,
        CancellationToken cancellationToken,
        Func<Task>? redeeming = null
    )
    {
        (_, DeviceKeyApprovalSupport approvals) = ApprovalSupport();
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        RequireBrowser(actor);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.Login,
            policyOverride,
            cancellationToken
        );
        RequireMethod(policy, StrongAuthenticationMethods.DeviceKeyApproval);
        return await PollAsync(
            approvals,
            approvalId,
            actor,
            policy,
            AuthenticationPurpose.Login,
            continuationId,
            epoch,
            mint,
            cancellationToken,
            redeeming
        );
    }

    // Marks an approval that is no longer current as refused. Best effort: the
    // pointer that moved already refuses it at every step.
    internal async Task RefuseReplacedApprovalAsync(
        string? approvalId,
        CancellationToken cancellationToken
    )
    {
#pragma warning disable CA1031 // Best effort; the moved pointer decides.
        try
        {
            if (
                await ReadApprovalAsync(approvalId, cancellationToken)
                    is ({ } challenge, { } state)
                && state.Status != DeviceKeyApprovalStatus.Refused
            )
            {
                await UpdateApprovalAsync(
                    challenge,
                    state with
                    {
                        Status = DeviceKeyApprovalStatus.Refused,
                    },
                    null,
                    cancellationToken
                );
            }
        }
        catch (Exception error) when (error is not OperationCanceledException)
        { }
#pragma warning restore CA1031
    }

    // Puts a current approval among those the app of its subject finds without
    // a scan, and takes out the one it replaced. False when that failed: the
    // approval is still good, and its QR code opens it.
    internal async Task<bool> ListApprovalAsync(
        AuthenticationChallenge approval,
        string? replaced,
        CancellationToken cancellationToken
    )
    {
#pragma warning disable CA1031 // Best effort; the QR code needs no list.
        try
        {
            await AddPendingAsync(approval, replaced, cancellationToken);
            return true;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
#pragma warning restore CA1031
    }

    // The approvals the app's session could open now, newest first. It claims
    // and changes nothing.
    internal async Task<
        ImmutableArray<DeviceKeyApprovalRequest>
    > PendingDeviceKeyApprovalsAsync(CancellationToken cancellationToken)
    {
        Approver approver = await ApproverAsync(cancellationToken);
        AuthenticationAccount account = await AccountAsync(
            approver.Subject,
            cancellationToken
        );
        RequireListedKey(account, approver);
        AuthenticationChallenge? list = await store.ReadChallengeAsync(
            PendingId(
                _options.Authority,
                approver.ApplicationId,
                approver.Subject
            ),
            cancellationToken
        );
        ImmutableArray<DeviceKeyApprovalRequest>.Builder requests =
            ImmutableArray.CreateBuilder<DeviceKeyApprovalRequest>();
        foreach (string id in PendingIds(list))
        {
            if (
                await ReadApprovalAsync(id, cancellationToken)
                    is ({ } challenge, { } state)
                && await AnswerableAsync(
                    approver,
                    challenge,
                    state,
                    () => Task.FromResult(account),
                    cancellationToken
                )
                    is not null
            )
            {
                requests.Add(
                    new(
                        challenge.Id,
                        state.Purpose,
                        challenge.CreatedAt,
                        challenge.ExpiresAt
                    )
                );
            }
        }
        return requests.ToImmutable();
    }

    // The app opens a scanned approval of its own subject: the first session
    // to open it is the only one that can answer it, and may open it again.
    // Anything else is Authentication.InvalidProof, as an unknown id is.
    internal async Task<DeviceKeyApprovalDetails> OpenDeviceKeyApprovalAsync(
        string approvalId,
        CancellationToken cancellationToken
    )
    {
        Approver approver = await ApproverAsync(cancellationToken);
        RequireListedKey(
            await AccountAsync(approver.Subject, cancellationToken),
            approver
        );
        (AuthenticationChallenge challenge, DeviceKeyApprovalState state) =
            await AnswerAsync(
                approver,
                approvalId,
                (_, _, state) =>
                    Task.FromResult(
                        state.Status == DeviceKeyApprovalStatus.Opened
                            ? new ApprovalMove(null)
                            : new(
                                state with
                                {
                                    Status = DeviceKeyApprovalStatus.Opened,
                                    ApproverBindingHash = approver.BindingHash,
                                }
                            )
                    ),
                cancellationToken
            );
        return new(
            challenge.Id,
            state.Purpose,
            Origin(approver.Approvals),
            state.Action,
            challenge.CreatedAt,
            challenge.ExpiresAt,
            state.Location
        );
    }

    // The app names its key and the number the person typed. A wrong number is
    // stored as spent before it is answered, and the last one refuses the
    // approval; the right one stores and returns the message to sign.
    internal async Task<DeviceKeyChallenge> BeginDeviceKeyApprovalAsync(
        string approvalId,
        string keyId,
        string number,
        CancellationToken cancellationToken
    )
    {
        Approver approver = await ApproverAsync(cancellationToken);
        AuthenticationRules.Text(keyId, 64);
        if (!DeviceKeyApprovalMessage.ValidNumber(number))
        {
            throw Error("Authentication.InvalidInput");
        }
        (AuthenticationChallenge challenge, DeviceKeyApprovalState state) =
            await AnswerAsync(
                approver,
                approvalId,
                async (account, challenge, state) =>
                {
                    RequireOpened(challenge, state);
                    if (
                        !account.DeviceKeys.Any(key =>
                            key.Id == keyId && key.ClientId == approver.Client
                        )
                    )
                    {
                        await SignalForeignAsync(
                            approver.Support,
                            account,
                            keyId,
                            cancellationToken
                        );
                        throw Error("Authentication.MethodUnavailable");
                    }
                    return CryptographicOperations.FixedTimeEquals(
                        Encoding.ASCII.GetBytes(number),
                        Encoding.ASCII.GetBytes(state.Number)
                    )
                        ? new(
                            state with
                            {
                                ApproverKeyId = keyId,
                                Message = Base64Url.EncodeToString(
                                    DeviceKeyApprovalMessage.Write(
                                        state.Purpose,
                                        approver.Client,
                                        keyId,
                                        approver.Actor.SessionBinding,
                                        challenge.Id,
                                        challenge.ExpiresAt,
                                        state.RequesterBindingHash,
                                        Origin(approver.Approvals),
                                        number,
                                        state.Action,
                                        state.ActionChallengeId
                                    )
                                ),
                            }
                        )
                        : Mismatched(approver.Approvals, state);
                },
                cancellationToken
            );
        return new(challenge.Id, state.Message!, challenge.ExpiresAt);
    }

    // The app's signature over the stored message approves the request; the
    // browser's poll redeems it. A bad signature spends one of the row's
    // attempts, as for any device key message.
    internal async Task CompleteDeviceKeyApprovalAsync(
        string approvalId,
        string signature,
        CancellationToken cancellationToken
    )
    {
        Approver approver = await ApproverAsync(cancellationToken);
        bool used = false;
        await AnswerAsync(
            approver,
            approvalId,
            async (account, challenge, state) =>
            {
                RequireOpened(challenge, state);
                if (
                    state.Message is not { } message
                    || account.DeviceKeys.FirstOrDefault(value =>
                        value.Id == state.ApproverKeyId
                        && value.ClientId == approver.Client
                    )
                        is not { } key
                )
                {
                    throw Error("Authentication.InvalidProof");
                }
                if (
                    !Signed(
                        approver.Support,
                        approver.Subject,
                        key,
                        Base64Url.DecodeFromChars(message),
                        signature
                    )
                )
                {
                    // The last attempt ends the approval, so the browser
                    // stops waiting for it.
                    return new(
                        challenge.Attempts + 1 < _options.MaximumAttempts
                            ? state
                            : state with
                            {
                                Status = DeviceKeyApprovalStatus.Refused,
                            },
                        "Authentication.VerificationRejected",
                        Error("Authentication.InvalidProof")
                    )
                    {
                        SpendsAttempt = true,
                    };
                }
                // Before the approval, so a failure here approves nothing and
                // the browser's redemption never races this account write.
                if (!used)
                {
                    await RecordUseAsync(account, key.Id, cancellationToken);
                    used = true;
                }
                return new(
                    state with
                    {
                        Status = DeviceKeyApprovalStatus.Approved,
                    },
                    "Authentication.DeviceKeyApproved"
                )
                {
                    Outcome = DeviceKeyApprovalTelemetry.Approved,
                };
            },
            cancellationToken
        );
    }

    // The app refuses the request; notMe is the person saying that the
    // request is not theirs.
    internal async Task RefuseDeviceKeyApprovalAsync(
        string approvalId,
        bool notMe,
        CancellationToken cancellationToken
    ) =>
        await AnswerAsync(
            await ApproverAsync(cancellationToken),
            approvalId,
            (_, _, state) =>
                Task.FromResult(
                    new ApprovalMove(
                        state with
                        {
                            Status = DeviceKeyApprovalStatus.Refused,
                        },
                        notMe
                            ? "Authentication.DeviceKeyApprovalReported"
                            : "Authentication.DeviceKeyApprovalRefused"
                    )
                    {
                        Outcome = notMe
                            ? DeviceKeyApprovalTelemetry.Reported
                            : DeviceKeyApprovalTelemetry.Refused,
                    }
                ),
            cancellationToken
        );

    private (DeviceKeySupport, DeviceKeyApprovalSupport) ApprovalSupport() =>
        DeviceKeys is { Approvals: { } approvals } support
        && (_options.Methods & StrongAuthenticationMethods.DeviceKeyApproval)
            != 0
            ? (support, approvals)
            : throw Error("Authentication.MethodUnavailable");

    // The app answers with a key of its own client.
    private void RequireListedKey(
        AuthenticationAccount account,
        Approver approver
    )
    {
        if (!ListedKeyOn(account, approver.Client))
        {
            throw Error("Authentication.MethodUnavailable");
        }
    }

    // Only a browser asks for an approval.
    private static void RequireBrowser(AuthenticationActor actor)
    {
        if (actor.ClientId is not null)
        {
            throw Error("Authentication.MethodUnavailable");
        }
    }

    // The policy accepts the method, a MultiFactor proof is enough for it,
    // the subject may use an approval and the account has a key that can sign
    // on a listed client.
    private async Task RequireApprovableAsync(
        AuthenticationPolicy policy,
        AuthenticationAccount account,
        CancellationToken token
    )
    {
        RequireMethod(policy, StrongAuthenticationMethods.DeviceKeyApproval);
        if (
            !AuthenticationRules.Meets(
                AuthenticationAssurance.MultiFactor,
                policy.RequiredAssurance
            ) || !await HoldsApprovalAsync(account, token)
        )
        {
            throw Error("Authentication.MethodUnavailable");
        }
    }

    // The begin limit, the location of the browser, then the row, which ends
    // at notAfter at the latest however long the lookup took.
    private async Task<(
        AuthenticationChallenge,
        DeviceKeyApprovalStarted
    )> StartApprovalAsync(
        DeviceKeySupport support,
        DeviceKeyApprovalSupport approvals,
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AuthenticationAccount account,
        DeviceKeyApprovalState state,
        DateTimeOffset? notAfter,
        IPAddress? requester,
        CancellationToken token
    )
    {
        DeviceKeyApprovalOptions options = approvals.Options;
        await AdmitAsync(
            support,
            "device-key-approval.begin.subject",
            options.BeginLimit,
            account.Subject,
            token
        );
        ApproximateLocation? location = await ApproximateLocations.ResolveAsync(
            approvals.Locate,
            requester,
            options.LocationTimeout,
            token
        );
        TimeSpan lifetime = options.Lifetime;
        if (notAfter - clock.GetUtcNow() is { } left && left < lifetime)
        {
            lifetime =
                left > TimeSpan.Zero
                    ? left
                    : throw Error("Authentication.InvalidProof");
        }
        AuthenticationChallenge challenge = Challenge(
            actor,
            policy,
            account.Subject,
            AuthenticationPurpose.DeviceKeyApproval,
            StrongAuthenticationMethods.DeviceKeyApproval,
            account.SecurityVersion,
            JsonSerializer.Serialize(state with { Location = location }),
            lifetime,
            account.CredentialVersion
        ) with
        {
            AccountChange =
                state.Purpose == DeviceKeyApprovalPurpose.AccountChange,
        };
        await store.CreateChallengeAsync(challenge, token);
        return (
            challenge,
            new(
                challenge.Id,
                options.LinkTo(challenge.Id),
                state.Number,
                challenge.ExpiresAt,
                options.RetryAfterSeconds
            )
            {
                Row = challenge,
            }
        );
    }

    // Makes the approval the current one of its browser and returns the id it
    // replaced, if any. The pointer is one row per browser, so of two begins
    // at once the later write wins.
    private async Task<string?> PointAsync(
        AuthenticationChallenge approval,
        CancellationToken token
    )
    {
        string id = PointerId(approval);
        long started = clock.GetTimestamp();
        for (int attempt = 1; ; attempt++)
        {
            DateTimeOffset now = clock.GetUtcNow();
            AuthenticationChallenge? stored = await store.ReadChallengeAsync(
                id,
                token
            );
            AuthenticationChallenge? live =
                stored?.ExpiresAt > now ? stored : null;
            // Method None: no completion of any factor accepts the row.
            if (
                await store.UpdateChallengeAsync(
                    approval with
                    {
                        Id = id,
                        Method = StrongAuthenticationMethods.None,
                        VerifierState = approval.Id,
                        AccountChange = false,
                        CreatedAt = live?.CreatedAt ?? now,
                    },
                    live?.Version ?? -1,
                    now,
                    null,
                    token
                )
            )
            {
                // A retried commit can find its own pointer already stored.
                return live?.VerifierState == approval.Id
                    ? null
                    : live?.VerifierState;
            }
            await BackoffAsync(attempt, started, token);
        }
    }

    // 64 hex digits, so it is never the shape of an approval id either.
    private static string PointerId(AuthenticationChallenge approval) =>
        AuthenticationRules.Hash(
            "device-key-approval-current:"
                + approval.Authority
                + "\0"
                + approval.ApplicationId
                + "\0"
                + approval.SessionBinding
        );

    // The newest approvals of the account, newest first, in one row that ends
    // with the last of them. As for the pointer, a lost write is made again.
    private async Task AddPendingAsync(
        AuthenticationChallenge approval,
        string? replaced,
        CancellationToken token
    )
    {
        string id = PendingId(
            approval.Authority,
            approval.ApplicationId,
            approval.Subject!
        );
        long started = clock.GetTimestamp();
        for (int attempt = 1; ; attempt++)
        {
            DateTimeOffset now = clock.GetUtcNow();
            AuthenticationChallenge? stored = await store.ReadChallengeAsync(
                id,
                token
            );
            AuthenticationChallenge? live =
                stored?.ExpiresAt > now ? stored : null;
            string[] ids =
            [
                .. PendingIds(live)
                    .Where(item => item != replaced)
                    .Prepend(approval.Id)
                    .Distinct()
                    .Take(MaximumPending),
            ];
            if (
                await store.UpdateChallengeAsync(
                    approval with
                    {
                        Id = id,
                        Method = StrongAuthenticationMethods.None,
                        VerifierState = JsonSerializer.Serialize(ids),
                        AccountChange = false,
                        CreatedAt = live?.CreatedAt ?? now,
                        ExpiresAt =
                            live?.ExpiresAt > approval.ExpiresAt
                                ? live.ExpiresAt
                                : approval.ExpiresAt,
                    },
                    live?.Version ?? -1,
                    now,
                    null,
                    token
                )
            )
            {
                return;
            }
            await BackoffAsync(attempt, started, token);
        }
    }

    private static string[] PendingIds(AuthenticationChallenge? list) =>
        list
            is {
                Purpose: AuthenticationPurpose.DeviceKeyApproval,
                Method: StrongAuthenticationMethods.None
            }
            ? JsonSerializer.Deserialize<string[]>(list.VerifierState) ?? []
            : [];

    // 64 hex digits, as the pointer's.
    private static string PendingId(
        string authority,
        string applicationId,
        AuthenticationSubject subject
    ) =>
        AuthenticationRules.Hash(
            "device-key-approval-pending:"
                + authority
                + "\0"
                + applicationId
                + "\0"
                + AuthenticationRules.SubjectKey(subject)
        );

    // Whether the approval is still the one its continuation or browser names,
    // at the account versions it was begun at. A revoke-all or a factor change
    // moves those, so it refuses every open approval of the subject.
    private async Task<bool> CurrentAsync(
        DeviceKeyApprovalSupport approvals,
        AuthenticationChallenge approval,
        DeviceKeyApprovalState state,
        AuthenticationAccount account,
        CancellationToken token
    )
    {
        if (
            approval.SecurityVersion != account.SecurityVersion
            || approval.CredentialVersion != account.CredentialVersion
            || state.SessionVersion != account.SessionVersion
        )
        {
            return false;
        }
        if (state.Purpose != DeviceKeyApprovalPurpose.SignIn)
        {
            return await store.ReadChallengeAsync(PointerId(approval), token)
                    is {
                        Purpose: AuthenticationPurpose.DeviceKeyApproval,
                        Method: StrongAuthenticationMethods.None
                    } pointer
                && pointer.VerifierState == approval.Id;
        }
        return approvals.Continuations is { } continuations
            && state.ContinuationId is { } id
            && await continuations.FindAsync(id, token)
                is { ConsumedAt: null } continuation
            && continuation.ExpiresAt > clock.GetUtcNow()
            && continuation.Subject == approval.Subject
            && continuation.ChallengeId == approval.Id;
    }

    // An approval row of this authority, whatever its state; null for any
    // other id, the pointer rows included.
    private async Task<(
        AuthenticationChallenge Challenge,
        DeviceKeyApprovalState State
    )?> ReadApprovalAsync(string? approvalId, CancellationToken token)
    {
        if (approvalId is null || !DeviceKeyMessage.Token(approvalId, 43))
        {
            return null;
        }
        AuthenticationChallenge? challenge = await store.ReadChallengeAsync(
            approvalId,
            token
        );
        if (
            challenge
                is not {
                    Purpose: AuthenticationPurpose.DeviceKeyApproval,
                    Method: StrongAuthenticationMethods.DeviceKeyApproval
                }
            || challenge.Authority != _options.Authority
            || challenge.CreatedAt > clock.GetUtcNow()
        )
        {
            return null;
        }
        return
            JsonSerializer.Deserialize<DeviceKeyApprovalState>(
                challenge.VerifierState
            )
                is { } state
            ? (challenge, state)
            : null;
    }

    // Only an approval the app can still open keeps its location. An approved
    // one loses it here because its redemption never rewrites the state.
    private Task<bool> UpdateApprovalAsync(
        AuthenticationChallenge challenge,
        DeviceKeyApprovalState state,
        string? eventCode,
        CancellationToken token
    ) =>
        store.UpdateChallengeAsync(
            challenge with
            {
                VerifierState = JsonSerializer.Serialize(
                    state.Status
                        is DeviceKeyApprovalStatus.Pending
                            or DeviceKeyApprovalStatus.Opened
                        ? state
                        : state with
                        {
                            Location = null,
                        }
                ),
            },
            challenge.Version,
            clock.GetUtcNow(),
            eventCode,
            token
        );

    // The native session that answers approvals. Its assurance does not
    // matter: the signature is the factor.
    private async Task<Approver> ApproverAsync(CancellationToken token)
    {
        (DeviceKeySupport support, DeviceKeyApprovalSupport approvals) =
            ApprovalSupport();
        AuthenticationActor actor = await ActorAsync(token);
        AuthenticationSubject subject = RequireSubject(actor);
        // As a step-up for every purpose: an approval raises a session.
        RefuseImpersonation(actor, AuthenticationPurpose.StepUp);
        string client = OwnClient(actor, support);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.StepUp,
            token
        );
        return new(
            support,
            approvals,
            actor,
            subject,
            client,
            DeviceKeyMessage.BindingHash(actor.SessionBinding),
            policy.ApplicationId
        );
    }

    // One answer of the app to an open approval of its subject: judged on a
    // fresh read, written at the version it was judged at and judged again
    // when that write lost. Whatever the app cannot answer is
    // Authentication.InvalidProof.
    private async Task<(
        AuthenticationChallenge,
        DeviceKeyApprovalState
    )> AnswerAsync(
        Approver approver,
        string approvalId,
        Func<
            AuthenticationAccount,
            AuthenticationChallenge,
            DeviceKeyApprovalState,
            Task<ApprovalMove>
        > judge,
        CancellationToken token
    )
    {
        long started = clock.GetTimestamp();
        for (int attempt = 1; ; attempt++)
        {
            if (
                await ReadApprovalAsync(approvalId, token)
                is not
                ({ } challenge, { } state)
            )
            {
                throw Error("Authentication.InvalidProof");
            }
            // A code of another subject: the same answer as an unknown id. The
            // signal names the session's subject, as for a foreign key id: it
            // is the one that acted.
            if (challenge.Subject != approver.Subject)
            {
                approver.Support.Signal(
                    SecurityRules.DeviceKeyApprovalForeign,
                    SecuritySeverity.Low,
                    approver.Subject,
                    clock.GetUtcNow(),
                    "A session named the approval of another subject."
                );
                throw Error("Authentication.InvalidProof");
            }
            if (
                await AnswerableAsync(
                    approver,
                    challenge,
                    state,
                    () => AccountAsync(approver.Subject, token),
                    token
                )
                is not { } account
            )
            {
                throw Error("Authentication.InvalidProof");
            }
            ApprovalMove move = await judge(account, challenge, state);
            if (
                move.State is not { } next
                || await UpdateApprovalAsync(
                    move.SpendsAttempt
                        ? challenge with
                        {
                            Attempts = challenge.Attempts + 1,
                        }
                        : challenge,
                    next,
                    move.EventCode,
                    token
                )
            )
            {
                if (move.Outcome is { } outcome)
                {
                    Settled(
                        approver,
                        state.Purpose,
                        outcome,
                        state.Location?.Country
                    );
                }
                return move.Refusal is { } refusal
                    ? throw refusal
                    : (challenge, move.State ?? state);
            }
            await BackoffAsync(attempt, started, token);
        }
    }

    // The account of an approval this session may open or answer now, or null.
    // read is not called for one that fails on its row alone.
    private async Task<AuthenticationAccount?> AnswerableAsync(
        Approver approver,
        AuthenticationChallenge challenge,
        DeviceKeyApprovalState state,
        Func<Task<AuthenticationAccount>> read,
        CancellationToken token
    )
    {
        if (
            challenge.Subject != approver.Subject
            || challenge.ApplicationId != approver.ApplicationId
            || challenge.ExpiresAt <= clock.GetUtcNow()
            || state.Status
                is not (
                    DeviceKeyApprovalStatus.Pending
                    or DeviceKeyApprovalStatus.Opened
                )
            || state.ApproverBindingHash is { } opener
                && opener != approver.BindingHash
        )
        {
            return null;
        }
        AuthenticationAccount account = await read();
        return await CurrentAsync(
            approver.Approvals,
            challenge,
            state,
            account,
            token
        )
            ? account
            : null;
    }

    // Counts and signals an answer once its write is stored, so a lost write
    // that is judged again never reports twice.
    private void Settled(
        Approver approver,
        DeviceKeyApprovalPurpose purpose,
        string outcome,
        string? country
    )
    {
        DeviceKeyApprovalTelemetry.Ended(purpose, outcome);
        if (outcome == DeviceKeyApprovalTelemetry.Reported)
        {
            approver.Support.Signal(
                SecurityRules.DeviceKeyApprovalReported,
                SecuritySeverity.High,
                approver.Subject,
                clock.GetUtcNow(),
                // In the detail: a placement key would merge the alerts of
                // several people.
                "The person refused an approval as not theirs."
                    + (country is null ? "" : " Country: " + country + ".")
            );
        }
        else if (outcome == DeviceKeyApprovalTelemetry.Mismatch)
        {
            approver.Support.Signal(
                SecurityRules.DeviceKeyApprovalMismatch,
                SecuritySeverity.Medium,
                approver.Subject,
                clock.GetUtcNow(),
                "Wrong numbers refused an approval."
            );
        }
    }

    // Opened, with a signature attempt left.
    private void RequireOpened(
        AuthenticationChallenge challenge,
        DeviceKeyApprovalState state
    )
    {
        if (
            state.Status != DeviceKeyApprovalStatus.Opened
            || challenge.Attempts >= _options.MaximumAttempts
        )
        {
            throw Error("Authentication.InvalidProof");
        }
    }

    // A wrong number: one attempt less, or the refusal at the last one.
    private static ApprovalMove Mismatched(
        DeviceKeyApprovalSupport approvals,
        DeviceKeyApprovalState state
    )
    {
        DeviceKeyApprovalState spent = state with
        {
            NumberAttempts = state.NumberAttempts + 1,
        };
        return spent.NumberAttempts < approvals.Options.MaximumNumberAttempts
            ? new(spent, null, Error("Authentication.ApprovalMismatch"))
            : new(
                spent with
                {
                    Status = DeviceKeyApprovalStatus.Refused,
                },
                "Authentication.DeviceKeyApprovalRefused",
                Error("Authentication.ApprovalRefused")
            )
            {
                Outcome = DeviceKeyApprovalTelemetry.Mismatch,
            };
    }

    // The key's LastUsedAt, under the audit code of a verified signature.
    private Task RecordUseAsync(
        AuthenticationAccount account,
        string keyId,
        CancellationToken token
    )
    {
        DateTimeOffset usedAt = clock.GetUtcNow();
        return CommitRetryingAsync(
            account,
            null,
            "Authentication.DeviceKeyVerified",
            fresh =>
                fresh.DeviceKeys.FirstOrDefault(value => value.Id == keyId)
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
                    : throw Error("Authentication.InvalidProof"),
            token,
            stored: account
        );
    }

    // A poll of the browser that asked. An id that is not this browser's, or
    // whose approval was already redeemed, is Authentication.InvalidProof and
    // changes nothing.
    private async Task<DeviceKeyApprovalPoll> PollAsync(
        DeviceKeyApprovalSupport approvals,
        string approvalId,
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AuthenticationPurpose purpose,
        Guid? continuationId,
        LoginEpoch? epoch,
        bool mint,
        CancellationToken token,
        Func<Task>? redeeming = null
    )
    {
        long started = clock.GetTimestamp();
        for (int attempt = 1; ; attempt++)
        {
            if (
                await ReadApprovalAsync(approvalId, token)
                    is not
                    ({ } challenge, { } state)
                || challenge.Subject is not { } subject
                || subject != actor.Subject
                || challenge.ApplicationId != policy.ApplicationId
                || challenge.SessionBinding != actor.SessionBinding
                || state.Purpose == DeviceKeyApprovalPurpose.SignIn
                    != (purpose == AuthenticationPurpose.Login)
                || state.ContinuationId != continuationId
            )
            {
                throw Error("Authentication.InvalidProof");
            }
            if (state.Status == DeviceKeyApprovalStatus.Refused)
            {
                throw Error("Authentication.ApprovalRefused");
            }
            DateTimeOffset now = clock.GetUtcNow();
            if (challenge.ExpiresAt <= now)
            {
                if (approvals.TryClaimExpiry(challenge.Id, challenge.ExpiresAt))
                {
                    DeviceKeyApprovalTelemetry.Ended(
                        state.Purpose,
                        DeviceKeyApprovalTelemetry.Expired
                    );
                }
                throw Error("Authentication.ApprovalExpired");
            }
            AuthenticationAccount account = await AccountAsync(subject, token);
            if (
                !await CurrentAsync(approvals, challenge, state, account, token)
            )
            {
                throw Error("Authentication.ApprovalRefused");
            }
            RequireVerificationActor(actor, policy, purpose, account);
            if (state.Status != DeviceKeyApprovalStatus.Approved)
            {
                return new(
                    state.Status,
                    approvals.Options.RetryAfterSeconds,
                    null
                );
            }
            RequireAssurance(
                AuthenticationAssurance.MultiFactor,
                policy,
                challenge
            );
            if (redeeming is not null)
            {
                await redeeming();
            }
            if (
                await store.TryReserveAttemptAsync(
                    challenge,
                    now,
                    _options.MaximumAttempts,
                    token
                ) is
                { } reserved
            )
            {
                AuthenticationTicket? ticket = await RedeemApprovalAsync(
                    reserved with
                    {
                        Purpose = purpose,
                    },
                    state,
                    actor,
                    policy,
                    account,
                    epoch,
                    mint,
                    token
                );
                DeviceKeyApprovalTelemetry.Ended(
                    state.Purpose,
                    DeviceKeyApprovalTelemetry.Redeemed
                );
                return new(DeviceKeyApprovalStatus.Consumed, 0, ticket);
            }
            await BackoffAsync(attempt, started, token);
        }
    }

    // Consumes the reserved approval in the commit that mints the proof, or
    // in one of its own without mint. challenge carries the purpose of the
    // proof, not the approval's.
    private async Task<AuthenticationTicket?> RedeemApprovalAsync(
        AuthenticationChallenge challenge,
        DeviceKeyApprovalState state,
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AuthenticationAccount account,
        LoginEpoch? epoch,
        bool mint,
        CancellationToken token
    )
    {
        if (mint)
        {
            return await TicketAsync(
                account,
                account.Version,
                actor,
                policy,
                challenge,
                AuthenticationAssurance.MultiFactor,
                static fresh => fresh,
                token,
                actionChallengeId: state.ActionChallengeId,
                factorId: state.ApproverKeyId,
                stored: account,
                epoch: epoch
            );
        }
        await CommitRetryingAsync(
            account,
            challenge,
            "Authentication.Verified",
            static fresh => fresh,
            token,
            stored: account
        );
        return null;
    }

    private static string Origin(DeviceKeyApprovalSupport approvals) =>
        approvals.Options.Origin
        ?? throw new InvalidOperationException(
            "Device key approvals need an origin."
        );

    // Uniform in 10 to 99.
    private static string NewNumber() =>
        RandomNumberGenerator
            .GetInt32(10, 100)
            .ToString(CultureInfo.InvariantCulture);

    private sealed record Approver(
        DeviceKeySupport Support,
        DeviceKeyApprovalSupport Approvals,
        AuthenticationActor Actor,
        AuthenticationSubject Subject,
        string Client,
        string BindingHash,
        string ApplicationId
    );

    // What an answer does to the row: State is its next state, or null to
    // leave it, and Refusal is thrown once that is stored.
    private sealed record ApprovalMove(
        DeviceKeyApprovalState? State,
        string? EventCode = null,
        StrongAuthenticationException? Refusal = null
    )
    {
        // A signature attempt of the row.
        public bool SpendsAttempt { get; init; }

        // What the approval ends as (DeviceKeyApprovalTelemetry), reported
        // once the state is stored.
        public string? Outcome { get; init; }
    }
}
