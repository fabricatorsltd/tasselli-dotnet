using System.Net;
using System.Text.Json.Serialization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// Consumed is what a poll answers when it redeemed the approval; a consumed
// row is never read, so no stored state holds it.
internal enum DeviceKeyApprovalStatus
{
    Pending,
    Opened,
    Approved,
    Refused,
    Consumed,
}

// What a browser shows for a new approval.
internal sealed record DeviceKeyApprovalStarted(
    string ApprovalId,
    string Link,
    string Number,
    DateTimeOffset ExpiresAt,
    int RetryAfterSeconds
)
{
    // The stored approval, for the steps after it became current.
    public required AuthenticationChallenge Row { get; init; }

    // Whether a wake-up of a phone was queued; null without the push.
    public bool? Notified { get; init; }

    public override string ToString() => "[device key approval]";
}

// What the app lists of an approval it has not opened: never the number, nor
// what only an open shows.
internal sealed record DeviceKeyApprovalRequest(
    string ApprovalId,
    DeviceKeyApprovalPurpose Purpose,
    DateTimeOffset RequestedAt,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[device key approval request]";
}

// What the app shows for an approval it opened: never the number.
internal sealed record DeviceKeyApprovalDetails(
    string ApprovalId,
    DeviceKeyApprovalPurpose Purpose,
    string Origin,
    string? Action,
    DateTimeOffset RequestedAt,
    DateTimeOffset ExpiresAt,
    ApproximateLocation? Location
)
{
    public override string ToString() => "[device key approval details]";
}

// The answer to a browser's poll: Pending or Opened with the time to wait, or
// Consumed with the proof, which is null when none was to be minted.
internal sealed record DeviceKeyApprovalPoll(
    DeviceKeyApprovalStatus Status,
    int RetryAfterSeconds,
    AuthenticationTicket? Ticket
)
{
    public override string ToString() => "[device key approval poll]";
}

// The answer to a browser's poll at sign-in: Pending or Opened with the time to
// wait, or Consumed with the login step it completed.
internal sealed record DeviceKeyApprovalLogin(
    DeviceKeyApprovalStatus Status,
    int RetryAfterSeconds,
    LoginStep? Step
)
{
    public override string ToString() => "[device key approval login]";
}

// The protected state of an approval's challenge row. The challenge itself
// holds the browser's binding and the security and credential versions.
internal sealed record DeviceKeyApprovalState(
    DeviceKeyApprovalPurpose Purpose,
    string RequesterBindingHash,
    string Number,
    long SessionVersion,
    DeviceKeyApprovalStatus Status
)
{
    public Guid? ContinuationId { get; init; }
    public string? ActionChallengeId { get; init; }
    public string? Action { get; init; }

    // Set when the app opens it: only that session answers it.
    public string? ApproverBindingHash { get; init; }
    public int NumberAttempts { get; init; }

    // Set by the right number: the key and the message it signs, base64url.
    public string? ApproverKeyId { get; init; }
    public string? Message { get; init; }

    // Where the browser seems to be, for the app that opens it; gone once the
    // approval is approved or refused. Omitted without one.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ApproximateLocation? Location { get; init; }

    public override string ToString() => "[device key approval state]";
}

// What the service reads of the approval registration, per request scope. The
// continuation store names the current approval of a sign-in; without one no
// sign-in approval is current.
internal sealed record DeviceKeyApprovalSupport(
    DeviceKeyApprovalOptions Options,
    ILoginContinuationStore? Continuations
)
{
    // Apart from the signals, whose hours an entry here must never clear.
    internal DeviceKeySignalState Expired { get; init; } = new();

    // The host's lookup, or null: no approval has a location then.
    internal Func<
        IPAddress,
        CancellationToken,
        Task<ApproximateLocation?>
    >? Locate { get; init; }

    // The push registration; null without AddTasselliApprovalPush.
    internal ApprovalPushSupport? Push { get; init; }

    // An expired row takes no write, so the process remembers which ones it
    // counted: true once per approval, however often a browser polls it.
    internal bool TryClaimExpiry(string approvalId, DateTimeOffset expiresAt) =>
        Expired.TryClaim(
            AuthenticationRules.Hash(approvalId),
            "expired",
            expiresAt
        );

    internal static DeviceKeyApprovalSupport? From(IServiceProvider services) =>
        services.GetService<DeviceKeyApprovalsRegistered>()
            is not { } registered
            ? null
            : new(
                services
                    .GetRequiredService<IOptions<DeviceKeyApprovalOptions>>()
                    .Value,
                services.GetService<ILoginContinuationStore>()
            )
            {
                Expired = registered.Expired,
                Locate = ApproximateLocations.From(services),
                Push = ApprovalPushSupport.From(services),
            };
}
