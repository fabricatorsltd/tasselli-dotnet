using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// The handles of the phones and who is woken when.
public sealed partial class StrongAuthenticationService
{
    // Lists a current approval for the app and, with the push registered and
    // wake true, wakes the phones of its subject. Best effort but for a
    // cancelled request: Notified says whether a wake-up was queued.
    internal async Task<DeviceKeyApprovalStarted> AnnounceApprovalAsync(
        DeviceKeyApprovalStarted started,
        string? replaced,
        bool wake,
        CancellationToken cancellationToken
    )
    {
        bool listed = await BestEffortAsync(
            async () =>
            {
                await AddPendingAsync(started.Row, replaced, cancellationToken);
                return true;
            },
            cancellationToken
        );
        if (DeviceKeys?.Approvals?.Push is not { } push)
        {
            return started;
        }
        // An app that wakes up to an empty list is worse than none.
        return started with
        {
            Notified =
                listed
                && wake
                && await BestEffortAsync(
                    () => QueueWakesAsync(push, started.Row, cancellationToken),
                    cancellationToken
                ),
        };
    }

    // The app stores what wakes its phone on its own key, or takes it away
    // with null. No version moves but the account's own: an open approval
    // stays good.
    internal async Task SetPushHandleAsync(
        string keyId,
        string? handle,
        CancellationToken cancellationToken
    )
    {
        Approver approver = await ApproverAsync(cancellationToken);
        if (approver.Approvals.Push is null)
        {
            throw Error("Authentication.MethodUnavailable");
        }
        AuthenticationRules.Text(keyId, 64);
        if (handle is not null && !DeviceKeyMessage.Token(handle, 43))
        {
            throw Error("Authentication.InvalidInput");
        }
        // Its end ends the wake-ups, so the host's authority has to name it.
        if (handle is not null && approver.Actor.SessionId is null)
        {
            throw Error("Authentication.MethodUnavailable");
        }
        Guid? session = handle is null ? null : approver.Actor.SessionId;
        AuthenticationAccount account = await AccountAsync(
            approver.Subject,
            cancellationToken
        );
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
        DeviceKeyCredential current = account.DeviceKeys.First(key =>
            key.Id == keyId
        );
        // The same handle from a new sign-in goes on with that session.
        if (
            current.PushHandle == handle
            && (handle is null || current.PushSessionId == session)
        )
        {
            return;
        }
        await CommitRetryingAsync(
            account,
            null,
            "Authentication.PushHandleChanged",
            fresh =>
                fresh.DeviceKeys.Any(key => key.Id == keyId)
                    ? fresh with
                    {
                        DeviceKeys =
                        [
                            .. fresh.DeviceKeys.Select(key =>
                                key.Id == keyId
                                    ? key with
                                    {
                                        PushHandle = handle,
                                        PushSessionId = session,
                                    }
                                // The key that this phone had before.
                                : handle is not null && key.PushHandle == handle
                                    ? key with
                                    {
                                        PushHandle = null,
                                        PushSessionId = null,
                                    }
                                : key
                            ),
                        ],
                    }
                    : throw Error("Authentication.MethodUnavailable"),
            cancellationToken,
            stored: account
        );
    }

    // Removes a handle that wakes nobody any more, unless the app has already
    // stored another one. For the hosted service: there is no session.
    internal async Task ForgetPushHandleAsync(
        AuthenticationSubject subject,
        string handle,
        CancellationToken cancellationToken
    )
    {
        if (
            await store.ReadAsync(subject, cancellationToken) is not { } account
            || !account.DeviceKeys.Any(key => key.PushHandle == handle)
        )
        {
            return;
        }
        await CommitRetryingAsync(
            account,
            null,
            "Authentication.PushHandleForgotten",
            fresh =>
                fresh with
                {
                    DeviceKeys =
                    [
                        .. fresh.DeviceKeys.Select(key =>
                            key.PushHandle == handle
                                ? key with
                                {
                                    PushHandle = null,
                                    PushSessionId = null,
                                }
                                : key
                        ),
                    ],
                },
            cancellationToken,
            stored: account
        );
    }

    // After a stored "this wasn't me": whoever asks again gets no wake-up for
    // a while. It never fails the refusal, and an app that goes away does not
    // stop it.
    private async Task PausePushAsync(Approver approver)
    {
        if (
            approver.Approvals.Push
                is not { Options.PauseAfterReport: var pause }
            || pause == TimeSpan.Zero
        )
        {
            return;
        }
        await BestEffortAsync(
            async () =>
            {
                // An account that was erased meanwhile is not made again.
                if (
                    await store.ReadAsync(
                        approver.Subject,
                        CancellationToken.None
                    )
                    is not { } account
                )
                {
                    return false;
                }
                DateTimeOffset until = clock.GetUtcNow() + pause;
                await CommitRetryingAsync(
                    account,
                    null,
                    "Authentication.PushPaused",
                    fresh => fresh with { PushPausedUntil = until },
                    CancellationToken.None,
                    stored: account
                );
                return true;
            },
            CancellationToken.None
        );
    }

    // False when nobody is to be woken: no phone with a handle and a live
    // session, a pause, a full limit or a full queue. Only an approval that would wake a phone
    // counts for the limit.
    private async Task<bool> QueueWakesAsync(
        ApprovalPushSupport push,
        AuthenticationChallenge approval,
        CancellationToken token
    )
    {
        DeviceKeySupport support = DeviceKeys!;
        AuthenticationSubject subject = approval.Subject!;
        AuthenticationAccount account = await AccountAsync(subject, token);
        if (account.PushPausedUntil > clock.GetUtcNow())
        {
            return false;
        }
        DeviceKeyCredential[] keys =
        [
            .. account.DeviceKeys.Where(key =>
                key is { PushHandle: not null, PushSessionId: not null }
                && support.Options.Clients.Contains(
                    key.ClientId,
                    StringComparer.Ordinal
                )
            ),
        ];
        if (keys.Length == 0 || push.FindLive is not { } findLive)
        {
            return false;
        }
        IReadOnlyList<Guid> live = await findLive(
            subject,
            [.. keys.Select(key => key.PushSessionId!.Value).Distinct()],
            clock.GetUtcNow(),
            token
        );
        string[] handles =
        [
            .. keys.Where(key => live.Contains(key.PushSessionId!.Value))
                .Select(key => key.PushHandle!),
        ];
        if (handles.Length == 0)
        {
            return false;
        }
        await AdmitAsync(
            support,
            ApprovalPushOptions.WakeKey,
            push.Options.WakeLimit,
            subject,
            token
        );
        bool queued = false;
        foreach (string handle in handles)
        {
            queued |= push.Queue.TryAdd(
                new(subject, handle, approval.ExpiresAt)
            );
        }
        return queued;
    }

    // False for any failure but a cancelled request.
    private static async Task<bool> BestEffortAsync(
        Func<Task<bool>> action,
        CancellationToken token
    )
    {
#pragma warning disable CA1031 // The approval is good without it: its QR code works.
        try
        {
            return await action();
        }
        catch (Exception) when (!token.IsCancellationRequested)
        {
            return false;
        }
#pragma warning restore CA1031
    }
}
