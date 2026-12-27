using System.Collections.Immutable;
using System.Security.Claims;
using System.Text.Json;
using Tasselli.Kernel.Common;

namespace Tasselli.Webhooks;

/// <summary>One occurrence of an event type in one scope.</summary>
/// <param name="Scope">The tenant scope.</param>
/// <param name="Type">A declared type key.</param>
/// <param name="Data">A JSON object.</param>
/// <param name="SourceKey">Makes publication idempotent within the scope.</param>
public sealed record WebhookEvent(
    string Scope,
    string Type,
    JsonElement Data,
    string SourceKey
)
{
    /// <summary>When it happened; the publish time when null.</summary>
    public DateTimeOffset? OccurredAt { get; init; }

    /// <summary>Account keys of the people the data is about, at most 8; used by subject erasure.</summary>
    public ImmutableArray<string> SubjectKeys { get; init; } = [];

    /// <summary>Redacted.</summary>
    public override string ToString() => "[webhook event]";
}

/// <summary>What publishing a webhook event answered.</summary>
/// <param name="MessageId">The message id, which is the webhook-id the receiver sees.</param>
/// <param name="Duplicate">Whether the source key was already stored in the scope.</param>
public sealed record WebhookPublishResult(string MessageId, bool Duplicate);

/// <summary>The state of a subscription.</summary>
public enum WebhookSubscriptionState
{
    /// <summary>Receives deliveries.</summary>
    Enabled = 0,

    /// <summary>Receives nothing but a test message or a challenge.</summary>
    Disabled = 1,

    /// <summary>Waits for the proof of its URL and receives nothing but a challenge; see VerifyEndpoints.</summary>
    Unverified = 2,
}

/// <summary>Why a subscription is disabled.</summary>
public enum WebhookDisableReason
{
    /// <summary>A person disabled it.</summary>
    Person = 0,

    /// <summary>It kept failing.</summary>
    Failing = 1,

    /// <summary>The endpoint kept answering 410, or answered one that DisableOnStatus matches.</summary>
    Gone = 2,

    /// <summary>The host's delivery gate answered Disable.</summary>
    Host = 3,

    /// <summary>The endpoint answered a status that DisableOnStatus matches.</summary>
    Rejected = 4,
}

/// <summary>The class of one delivery attempt.</summary>
public enum WebhookAttemptClass
{
    /// <summary>A 2xx answer.</summary>
    Delivered = 0,

    /// <summary>A 410 answer.</summary>
    Gone = 1,

    /// <summary>Any other status, redirects included.</summary>
    Status = 2,

    /// <summary>No answer within the timeout.</summary>
    Timeout = 3,

    /// <summary>A refused address, or a DNS, connect or TLS failure.</summary>
    Unreachable = 4,
}

/// <summary>The state of one delivery.</summary>
public enum WebhookDeliveryState
{
    /// <summary>Waits for its due time.</summary>
    Pending = 0,

    /// <summary>A dispatcher holds it.</summary>
    Leased = 1,

    /// <summary>The receiver answered 2xx, or the delivery ended with Collapsed.</summary>
    Delivered = 2,

    /// <summary>Ended without a 2xx, or with Unconfirmed; see the end reason.</summary>
    Failed = 3,
}

/// <summary>Why a delivery ended Failed or, for Collapsed, Delivered without a request of its own.</summary>
public enum WebhookDeliveryEndReason
{
    /// <summary>It outlived MaximumAge.</summary>
    Expired = 0,

    /// <summary>Its subscription was disabled or not verified.</summary>
    Disabled = 1,

    /// <summary>The subscription URL changed after the message was created.</summary>
    UrlChanged = 2,

    /// <summary>A test message or a challenge whose single attempt failed, or whose gate check failed before it was sent.</summary>
    Attempted = 3,

    /// <summary>The stored payload did not open.</summary>
    Unreadable = 4,

    /// <summary>The host's delivery gate answered Skip or Disable; nothing was sent.</summary>
    Refused = 5,

    /// <summary>A challenge answered 2xx, but not 200 with the challenge echoed; the subscription is not verified.</summary>
    Unconfirmed = 6,

    /// <summary>Ended Delivered with no request of its own: it waited while another delivery of its CollapsePending type got a 2xx. Attempts and the last status are those it had before.</summary>
    Collapsed = 7,
}

/// <summary>An endpoint URL and the types it selects.</summary>
/// <param name="Url">The https endpoint.</param>
/// <param name="Types">The selected type keys.</param>
public sealed record WebhookSubscriptionRequest(
    Uri Url,
    ImmutableArray<string> Types
)
{
    /// <summary>Selects every type; Types must then be empty.</summary>
    public bool AllTypes { get; init; }

    /// <summary>At most 200 characters.</summary>
    public string? Description { get; init; }

    /// <summary>Redacted: the URL may carry a token.</summary>
    public override string ToString() => "[webhook subscription request]";
}

/// <summary>One signing secret as listed, without its value.</summary>
/// <param name="Id">The secret id.</param>
/// <param name="CreatedAt">When it was created.</param>
/// <param name="ExpiresAt">When it stops signing, or null.</param>
public sealed record WebhookSecretInfo(
    Guid Id,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ExpiresAt
);

/// <summary>A new secret, shown once.</summary>
/// <param name="SecretId">The secret id.</param>
/// <param name="Secret">The "whsec_" value.</param>
public sealed record WebhookSecretIssued(Guid SecretId, string Secret)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[webhook secret]";
}

/// <summary>A subscription as listed; never holds a secret value.</summary>
public sealed record WebhookSubscription(
    Guid Id,
    string Scope,
    Uri Url,
    ImmutableArray<string> Types,
    bool AllTypes,
    string? Description,
    WebhookSubscriptionState State,
    WebhookDisableReason? DisabledReason,
    DateTimeOffset CreatedAt,
    DateTimeOffset UrlChangedAt,
    DateTimeOffset? FailingSince,
    DateTimeOffset? PausedUntil,
    ImmutableArray<WebhookSecretInfo> Secrets,
    long Version
)
{
    /// <summary>When the current URL was verified by a challenge, or null.</summary>
    public DateTimeOffset? VerifiedAt { get; init; }

    /// <summary>Redacted: the URL may carry a token.</summary>
    public override string ToString() => "[webhook subscription]";
}

/// <summary>What a create with a request key answered.</summary>
/// <param name="Subscription">The subscription of the key.</param>
/// <param name="Secret">The first secret, shown once; null when the subscription was there already.</param>
public sealed record WebhookSubscriptionCreated(
    WebhookSubscription Subscription,
    WebhookSecretIssued? Secret
)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[webhook subscription created]";
}

/// <summary>Filters the delivery log.</summary>
/// <param name="State">Only this state, or null.</param>
/// <param name="Type">Only this event type, or null.</param>
public sealed record WebhookDeliveryFilter(
    WebhookDeliveryState? State = null,
    string? Type = null
)
{
    /// <summary>Items per page, 1 to 100; default 50.</summary>
    public int Limit { get; init; } = 50;
}

/// <summary>One delivery in the log.</summary>
public sealed record WebhookDeliverySummary(
    Guid Id,
    string MessageId,
    string Type,
    WebhookDeliveryState State,
    WebhookDeliveryEndReason? EndReason,
    int Attempts,
    DateTimeOffset CreatedAt,
    DateTimeOffset? NextDue,
    WebhookAttemptClass? LastClass,
    int? LastStatusCode,
    DateTimeOffset? CompletedAt
);

/// <summary>A page of the delivery log, newest first.</summary>
/// <param name="Items">The deliveries.</param>
/// <param name="NextAfter">The cursor of the next page, or null.</param>
public sealed record WebhookDeliveryPage(
    IReadOnlyList<WebhookDeliverySummary> Items,
    string? NextAfter
);

/// <summary>One attempt of a delivery.</summary>
public sealed record WebhookAttemptInfo(
    int Number,
    DateTimeOffset At,
    WebhookAttemptClass Class,
    int? StatusCode,
    int? DurationMilliseconds,
    string? Excerpt
);

/// <summary>A delivery and its attempts.</summary>
public sealed record WebhookDeliveryDetail(
    WebhookDeliverySummary Delivery,
    IReadOnlyList<WebhookAttemptInfo> Attempts
);

/// <summary>What a recovery did.</summary>
/// <param name="Inserted">Deliveries created for messages the subscription never got.</param>
/// <param name="Reset">Failed deliveries sent again.</param>
/// <param name="Skipped">Messages whose delivery was Delivered, Pending or Leased.</param>
/// <param name="HasMore">Whether more messages than the cap are left; call again.</param>
public sealed record WebhookRecovery(
    int Inserted,
    int Reset,
    int Skipped,
    bool HasMore
);

/// <summary>
/// The management operations of one tenant's webhook subscriptions. Every
/// member takes the scope and reads rows of that scope only; an id of another
/// scope answers Webhooks.NotFound. It does no authorization: the host's
/// IWebhookAccess decides.
/// </summary>
public interface IWebhookSubscriptions
{
    /// <summary>The types visible to the scope.</summary>
    Task<IReadOnlyList<WebhookTypeInfo>> TypesAsync(
        string scope,
        CancellationToken cancellationToken
    );

    /// <summary>Every subscription of the scope.</summary>
    Task<IReadOnlyList<WebhookSubscription>> ListAsync(
        string scope,
        CancellationToken cancellationToken
    );

    /// <summary>One subscription, or null.</summary>
    Task<WebhookSubscription?> GetAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    );

    /// <summary>Creates a subscription and its first secret, shown once.</summary>
    Task<(
        WebhookSubscription Subscription,
        WebhookSecretIssued Secret
    )> CreateAsync(
        string scope,
        WebhookSubscriptionRequest request,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Creates a subscription once for each request key of the scope, so a
    /// caller that got no answer can ask again. While the subscription exists,
    /// the same key and content return it as it is now, without a secret; other
    /// content, also after an UpdateAsync, answers Webhooks.Conflict. The key
    /// has the grammar of a source key and names no person or secret. An
    /// implementation of the host's own that lacks it throws
    /// NotSupportedException.
    /// </summary>
    Task<WebhookSubscriptionCreated> CreateAsync(
        string scope,
        WebhookSubscriptionRequest request,
        string requestKey,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    /// <summary>Changes the URL, types or description; a stale version answers Webhooks.Conflict. A new URL clears VerifiedAt and, with VerifyEndpoints on, makes an enabled subscription Unverified.</summary>
    Task<WebhookSubscription> UpdateAsync(
        string scope,
        Guid id,
        WebhookSubscriptionRequest request,
        long version,
        CancellationToken cancellationToken
    );

    /// <summary>Enables or disables; enabling clears the failure state. With VerifyEndpoints on, enabling a subscription whose URL is not verified makes it Unverified, unless it is enabled already.</summary>
    Task<WebhookSubscription> SetEnabledAsync(
        string scope,
        Guid id,
        bool enabled,
        long version,
        CancellationToken cancellationToken
    );

    /// <summary>Deletes the subscription with its secrets, deliveries and attempts.</summary>
    Task DeleteAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    );

    /// <summary>Adds a secret; older ones keep signing for the overlap.</summary>
    Task<WebhookSecretIssued> RotateSecretAsync(
        string scope,
        Guid id,
        TimeSpan? overlap,
        CancellationToken cancellationToken
    );

    /// <summary>Adds a secret the host holds already, such as one migrated from another system.</summary>
    Task<WebhookSecretIssued> ImportSecretAsync(
        string scope,
        Guid id,
        string secret,
        TimeSpan? overlap,
        CancellationToken cancellationToken
    );

    /// <summary>Ends one secret at once; refused when it is the last live one.</summary>
    Task ExpireSecretAsync(
        string scope,
        Guid id,
        Guid secretId,
        CancellationToken cancellationToken
    );

    /// <summary>Queues a test message and returns its delivery id. With VerifyEndpoints on, a subscription that is neither verified nor enabled answers Webhooks.NotVerified.</summary>
    Task<Guid> SendTestAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    );

    /// <summary>A page of the delivery log of a subscription.</summary>
    Task<WebhookDeliveryPage> ListDeliveriesAsync(
        string scope,
        Guid id,
        WebhookDeliveryFilter filter,
        string? after,
        CancellationToken cancellationToken
    );

    /// <summary>One delivery with its attempts, or null.</summary>
    Task<WebhookDeliveryDetail?> GetDeliveryAsync(
        string scope,
        Guid deliveryId,
        CancellationToken cancellationToken
    );

    /// <summary>Sends a Delivered or Failed delivery again with the same webhook-id.</summary>
    Task RedeliverAsync(
        string scope,
        Guid deliveryId,
        CancellationToken cancellationToken
    );

    /// <summary>Sends again every failed or missing delivery since a date; acrossUrlChange also reaches messages older than the last URL change.</summary>
    Task<WebhookRecovery> RecoverAsync(
        string scope,
        Guid id,
        DateTimeOffset since,
        bool acrossUrlChange,
        CancellationToken cancellationToken
    );

    /// <summary>Deletes every row of the scope; the host calls it when it removes a tenant.</summary>
    Task PurgeScopeAsync(string scope, CancellationToken cancellationToken);
}

/// <summary>
/// Verifies the endpoint of a subscription when VerifyEndpoints is on. As
/// IWebhookSubscriptions, it reads rows of the given scope only and does no
/// authorization.
/// </summary>
public interface IWebhookVerification
{
    /// <summary>
    /// Queues a challenge and returns its delivery id. The endpoint is
    /// verified when it answers 200 with a JSON object that echoes the
    /// challenge. Webhooks.Conflict when the option is off or the URL is
    /// already verified; Webhooks.TestPending while a test message or another
    /// challenge is pending or less than a minute old.
    /// </summary>
    Task<Guid> SendChallengeAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Puts scopes in groups that share the cap PerGroupInFlight, such as the
/// clients of one account. It is for the host's own code, not for a tenant: it
/// does no authorization and has no route.
/// </summary>
public interface IWebhookScopeGroups
{
    /// <summary>
    /// Puts the scope in a group, or moves it there; null takes it out. What
    /// is in flight counts for the new group from the next claim. The group is
    /// an opaque text of 1 to 200 characters that names no person, since the
    /// subject erasure does not read it, and is compared as the database
    /// compares it. Needs ApplyTasselliWebhookGroups in the database of the
    /// scope.
    /// </summary>
    Task SetAsync(
        string scope,
        string? group,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Finds the webhooks that a request published, by its trace id. It is for
/// the host's own code, such as a support page, not for a tenant: it does no
/// authorization and has no route.
/// </summary>
public interface IWebhookTraceReader
{
    /// <summary>
    /// The deliveries of the messages of the scope with this trace id, newest
    /// message first, at most 100. A message without a delivery gives one item
    /// with null ids: it is not fanned out yet, or no subscription wants it.
    /// Webhooks.NotFound for an unknown scope; an InvalidOperationException
    /// without ApplyTasselliWebhookTraceId in the database of the scope.
    /// </summary>
    /// <param name="scope">The scope to search in.</param>
    /// <param name="traceId">The trace id of a request, as in X-Tasselli-TraceId.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>The matches; empty when nothing has this id.</returns>
    Task<IReadOnlyList<WebhookTraceMatch>> FindAsync(
        string scope,
        string traceId,
        CancellationToken cancellationToken
    );
}

/// <summary>A webhook message of a request, with one of its deliveries.</summary>
/// <param name="MessageId">The id of the message, the webhook-id of its deliveries.</param>
/// <param name="Type">The type of the event, or of a test message or challenge.</param>
/// <param name="PublishedAt">When the message was stored.</param>
/// <param name="SubscriptionId">The subscription of the delivery, or null.</param>
/// <param name="DeliveryId">The delivery, for GetDeliveryAsync, or null.</param>
public sealed record WebhookTraceMatch(
    string MessageId,
    string Type,
    DateTimeOffset PublishedAt,
    Guid? SubscriptionId,
    Guid? DeliveryId
);

/// <summary>What a reseal of a scope's signing secrets did; counts only.</summary>
/// <param name="Resealed">Secrets now sealed by the current protector.</param>
/// <param name="Unreadable">Secrets the protector could not open, left as they were.</param>
public sealed record WebhookSecretReseal(int Resealed, int Unreadable);

/// <summary>
/// Seals the stored signing secrets again, so a host can retire a protector
/// key without rotating the secrets its receivers hold. It is for the host's
/// own maintenance, not for a tenant: it does no authorization and has no
/// route.
/// </summary>
public interface IWebhookSecretResealer
{
    /// <summary>
    /// Opens every live signing secret of the scope and seals it with the
    /// current protector; the values do not change. It commits per
    /// subscription and can be repeated. A failure of the protector or the
    /// database fails the call and keeps what was committed.
    /// </summary>
    Task<WebhookSecretReseal> ResealAsync(
        string scope,
        CancellationToken cancellationToken
    );
}

/// <summary>Decides whether a caller may manage a scope's webhooks; Tasselli never decides that.</summary>
public interface IWebhookAccess
{
    /// <summary>Whether the caller may manage the scope's webhooks.</summary>
    ValueTask<bool> CanManageAsync(
        ClaimsPrincipal caller,
        string scope,
        CancellationToken cancellationToken
    );
}

/// <summary>What the host's delivery gate decides about one attempt. Zero is not a decision: a default value counts as a failed check.</summary>
public enum WebhookGateDecision
{
    /// <summary>The attempt goes on.</summary>
    Send = 1,

    /// <summary>Ends this delivery with Refused and leaves the subscription alone.</summary>
    Skip = 2,

    /// <summary>Ends this delivery with Refused and disables the subscription with the reason Host.</summary>
    Disable = 3,
}

/// <summary>The attempt a delivery gate is asked about.</summary>
/// <param name="Scope">The tenant scope.</param>
/// <param name="SubscriptionId">The subscription the attempt is for.</param>
/// <param name="MessageId">The message id, which is the webhook-id the receiver sees.</param>
/// <param name="Type">The event type; a test message and a challenge have reserved ones.</param>
/// <param name="MessageCreatedAt">When the message was created.</param>
public sealed record WebhookDeliveryCheck(
    string Scope,
    Guid SubscriptionId,
    string MessageId,
    string Type,
    DateTimeOffset MessageCreatedAt
);

/// <summary>
/// Asked before every delivery attempt, test messages and challenges included,
/// in the process that dispatches. Optional: register one singleton to use it.
/// It has 5 seconds and holds a sending slot meanwhile, so answer from memory
/// or one indexed read.
/// </summary>
public interface IWebhookDeliveryGate
{
    /// <summary>
    /// Decides one attempt. Answer Skip for what will not heal, and throw only
    /// for a passing failure: after an exception, a timeout or an undefined
    /// value nothing is sent, and the delivery is asked about again later until
    /// it is older than MaximumAge. A test message or a challenge ends at once
    /// instead.
    /// </summary>
    ValueTask<WebhookGateDecision> CheckAsync(
        WebhookDeliveryCheck check,
        CancellationToken cancellationToken
    );
}

/// <summary>Tells the host when a subscription fails for long or is disabled.</summary>
public interface IWebhookSubscriptionObserver
{
    /// <summary>The subscription has been failing for WarnAfter.</summary>
    Task FailingAsync(
        WebhookSubscriptionNotice notice,
        CancellationToken cancellationToken
    );

    /// <summary>The subscription was disabled for Failing, Gone, Host or Rejected, not by a person. Told at most once: a crash, or a commit whose answer is lost, loses the notice, and the audit entry webhooks.subscription-auto-disabled is the record.</summary>
    Task DisabledAsync(
        WebhookSubscriptionNotice notice,
        CancellationToken cancellationToken
    );
}

/// <summary>What the observer is told; carries the URL origin, never its path or query. When the reason is Host, FailingSince is the time of the disabling unless the subscription was failing, and LastClass says nothing about the reason: ignore it.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage(
    "Design",
    "CA1054:URI parameters should not be strings",
    Justification = "The origin is display text with no path or query."
)]
public sealed record WebhookSubscriptionNotice(
    string Scope,
    Guid SubscriptionId,
    string UrlOrigin,
    WebhookDisableReason? Reason,
    DateTimeOffset FailingSince,
    int? LastStatusCode,
    WebhookAttemptClass LastClass
);

/// <summary>The error codes of webhook management.</summary>
public static class WebhookErrors
{
    /// <summary>Unknown, another scope, or access refused.</summary>
    public const string NotFound = "Webhooks.NotFound";

    /// <summary>Any URL refusal, with no detail.</summary>
    public const string InvalidUrl = "Webhooks.InvalidUrl";

    /// <summary>A type that is not registered or not visible.</summary>
    public const string UnknownType = "Webhooks.UnknownType";

    /// <summary>Subscriptions, types or secrets over their limit.</summary>
    public const string LimitReached = "Webhooks.LimitReached";

    /// <summary>A stale version, a request key used with other content, or a challenge that is not needed: VerifyEndpoints is off or the URL is already verified.</summary>
    public const string Conflict = "Webhooks.Conflict";

    /// <summary>A test message or a challenge of the subscription is pending.</summary>
    public const string TestPending = "Webhooks.TestPending";

    /// <summary>A test message for an endpoint that is not verified.</summary>
    public const string NotVerified = "Webhooks.NotVerified";

    /// <summary>The delivery cannot be sent again.</summary>
    public const string NotRedeliverable = "Webhooks.NotRedeliverable";

    /// <summary>Expiring the only live secret.</summary>
    public const string LastSecret = "Webhooks.LastSecret";

    /// <summary>The request is malformed.</summary>
    public const string Invalid = "Webhooks.Invalid";

    /// <summary>The writer got a context of another database: a programming error.</summary>
    public const string WrongStore = "Webhooks.WrongStore";

    /// <summary>An inbound webhook was refused: a missing, malformed, wrong or stale signature, or unknown keys. Answered 401 with no detail.</summary>
    public const string InvalidSignature = "Webhooks.InvalidSignature";

    /// <summary>Another request is processing the same inbound message. Answered 409 with Retry-After.</summary>
    public const string InProgress = "Webhooks.InProgress";
}

/// <summary>A webhook operation refused with a stable code.</summary>
public sealed class WebhookException : Exception, IClientErrorException
{
    /// <summary>The code.</summary>
    public string Code { get; }

    /// <summary>The client error of the code, the one the routes answer; null for WrongStore, a programming error that stays a 500.</summary>
    public Error? ClientError =>
        Code switch
        {
            WebhookErrors.NotFound => Error.NotFound(
                Code,
                "The webhook resource was not found."
            ),
            WebhookErrors.InvalidUrl => Error.Failure(
                Code,
                "The URL is not valid."
            ),
            WebhookErrors.UnknownType => Error.Failure(
                Code,
                "The event type is not known."
            ),
            WebhookErrors.Invalid => Error.Failure(
                Code,
                "The request is not valid."
            ),
            WebhookErrors.LimitReached => Error.Conflict(
                Code,
                "A limit was reached."
            ),
            WebhookErrors.Conflict => Error.Conflict(
                Code,
                "The subscription changed; read it again."
            ),
            WebhookErrors.TestPending => Error.Conflict(
                Code,
                "A test message is pending."
            ),
            WebhookErrors.NotVerified => Error.Conflict(
                Code,
                "The endpoint is not verified."
            ),
            WebhookErrors.NotRedeliverable => Error.Conflict(
                Code,
                "The delivery cannot be sent again."
            ),
            WebhookErrors.LastSecret => Error.Conflict(
                Code,
                "The last live secret cannot be expired."
            ),
            _ => null,
        };

    /// <summary>Creates the exception for a code of WebhookErrors.</summary>
    public WebhookException(string code)
        : base("Webhook error " + code + ".") => Code = code;
}

/// <summary>Encodes the sent JSON.</summary>
internal static class WebhookJson
{
    public static readonly JsonSerializerOptions Options = new(
        JsonSerializerDefaults.Web
    );
}
