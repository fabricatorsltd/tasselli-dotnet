using System.Collections.Immutable;
using System.Data.Common;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common.Pagination;

namespace Tasselli.Application.Mailing;

/// <summary>
/// One mail to persist before delivery. Model holds the template data and is
/// encrypted at rest. Context is opaque, non-secret product data of at most
/// 2000 characters that reaches the locale resolver, the renderer and the
/// observer.
/// </summary>
public sealed record MailOutboxItem(
    string AppId,
    string TemplateKey,
    string Recipient,
    JsonElement Model
)
{
    public const int MaximumKeyLength = 100;
    public const int MaximumContextLength = 2000;

    public string? Locale { get; init; }

    /// <summary>A connection id for IConnectedMailTransport; null uses the system IMailTransport.</summary>
    public string? Sender { get; init; }

    /// <summary>Null uses MailOutboxOptions.DefaultFrom.</summary>
    public string? From { get; init; }
    public ImmutableArray<string> Cc { get; init; } = [];
    public ImmutableArray<string> Bcc { get; init; } = [];
    public ImmutableArray<string> ReplyTo { get; init; } = [];
    public MailListUnsubscribe? ListUnsubscribe { get; init; }
    public ImmutableArray<MailInlineImage> Images { get; init; } = [];

    /// <summary>
    /// Files sent with the mail, by value or by reference, at most
    /// MailAttachment.MaximumCount. The writer checks them against the
    /// attachment policy and refuses an item that does not fit. By-value
    /// bytes are stored encrypted with the item; a reference is resolved and
    /// verified against its SHA-256 on every attempt.
    /// </summary>
    public ImmutableArray<MailAttachment> Attachments { get; init; } = [];

    /// <summary>A newer item with the same key replaces this one until it is submitted.</summary>
    public string? SupersedeKey { get; init; }

    /// <summary>Written as a marker; a second item with the same key is reported as a duplicate.</summary>
    public string? DeduplicationKey { get; init; }
    public string? CorrelationKey { get; init; }
    public string? Context { get; init; }
    public DateTimeOffset? NotBefore { get; init; }

    /// <summary>
    /// The account the mail is for, when known. The outbox stores only its
    /// account key, and the subject erasure then finds the mail by that key
    /// even when the product no longer knows the recipient spelling, and never
    /// redacts it by spelling for another subject.
    /// </summary>
    public AuthenticationSubject? Subject { get; init; }

    // The origin of a mail that a worker queues for somebody's request. Null
    // means the activity that queues it; an origin without an id means none.
    internal MailTraceOrigin? Origin { get; init; }

    public override string ToString() => "[mail outbox item]";
}

internal readonly record struct MailTraceOrigin(string? TraceId);

public enum MailOutboxState
{
    Pending = 0,
    Leased = 1,
    Submitting = 2,
    Accepted = 3,
    Failed = 4,
    UnknownOutcome = 5,
    Superseded = 6,
    Cancelled = 7,
}

/// <summary>The stored item without its model or rendered content.</summary>
public sealed record MailOutboxEntry(
    Guid Id,
    string AppId,
    string TemplateKey,
    string Recipient,
    string? Locale,
    string? Sender,
    string MessageId,
    MailOutboxState State,
    int Attempts,
    string? CorrelationKey,
    string? Context,
    DateTimeOffset CreatedAt
)
{
    /// <summary>The database the row was read in; set by the dispatcher, null on a host without tenant databases.</summary>
    public short? DatabaseIndex { get; init; }

    /// <summary>
    /// The trace id of the request that queued the mail, 32 lowercase hex
    /// characters. QueryAsync sets it when the host calls
    /// ApplyTasselliMailTraceId; null for a mail queued before that or without
    /// a trace, and always null in the dispatcher, so no mail carries it.
    /// </summary>
    public string? TraceId { get; init; }

    public override string ToString() => "[mail outbox entry]";
}

/// <summary>Duplicate is true when the deduplication key already had a marker; ItemId is then the marked item, or empty.</summary>
public sealed record MailEnqueueResult(
    Guid ItemId,
    string MessageId,
    bool Duplicate
);

public enum MailRequeueResult
{
    Requeued,
    NotFound,
    WrongState,
    PayloadPurged,
}

/// <summary>Exact-match filters combined with AND; From is inclusive and To exclusive on the creation time.</summary>
public sealed record MailOutboxFilter
{
    public MailOutboxState? State { get; init; }
    public string? AppId { get; init; }
    public string? TemplateKey { get; init; }
    public string? Recipient { get; init; }
    public string? CorrelationKey { get; init; }
    public DateTimeOffset? From { get; init; }
    public DateTimeOffset? To { get; init; }

    /// <summary>
    /// The trace id of a request, as in X-Tasselli-TraceId. Without
    /// ApplyTasselliMailTraceId in the context the query throws an
    /// InvalidOperationException.
    /// </summary>
    public string? TraceId { get; init; }

    public override string ToString() => "[mail outbox filter]";
}

/// <summary>Sampled payloads the probe tried to decrypt, and how many failed.</summary>
public sealed record MailKeyRingProbe(int Sampled, int Failed);

/// <summary>
/// Context-free outbox operations. Hosts that enqueue inside their own
/// transaction use IMailOutboxWriter from Tasselli.Infrastructure instead.
/// </summary>
public interface IMailOutbox
{
    /// <summary>Saves the item in its own context; a deduplication race returns Duplicate.</summary>
    Task<MailEnqueueResult> EnqueueAndSaveAsync(
        MailOutboxItem item,
        CancellationToken cancellationToken = default
    );

    /// <summary>Cancels a Pending item; false in any other state.</summary>
    Task<bool> CancelAsync(
        Guid id,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Sends an UnknownOutcome item again with the same Message-ID and a fresh
    /// attempt budget. Receivers are not guaranteed to drop the duplicate.
    /// </summary>
    Task<MailRequeueResult> RequeueUnknownAsync(
        Guid id,
        CancellationToken cancellationToken = default
    );

    /// <summary>Marks an UnknownOutcome item Failed; the observer is not called.</summary>
    Task<bool> AbandonUnknownAsync(
        Guid id,
        CancellationToken cancellationToken = default
    );

    Task<OffsetPage<MailOutboxEntry>> QueryAsync(
        MailOutboxFilter filter,
        OffsetPaginationRequest page,
        CancellationToken cancellationToken = default
    );

    /// <summary>Decrypts up to sampleSize stored payloads; run it before changing keys or the application name.</summary>
    Task<MailKeyRingProbe> ProbeKeyRingAsync(
        int sampleSize,
        CancellationToken cancellationToken = default
    );
}

/// <summary>
/// Chooses the locale of an item that has none; null uses the template
/// default. Like the renderer, it can throw MailOutboxRejectedException to
/// refuse the item for good. The two share one limit of 30 seconds.
/// </summary>
public interface IMailOutboxLocaleResolver
{
    ValueTask<string?> ResolveAsync(
        MailOutboxEntry item,
        CancellationToken cancellationToken
    );
}

/// <summary>Chooses the template variant of an item; null renders the common texts.</summary>
public interface IMailOutboxVariantResolver
{
    /// <summary>
    /// The same entry must give the same variant on every node: the send and a
    /// later preview both ask.
    /// </summary>
    MailTemplateVariant? Resolve(MailOutboxEntry entry);
}

/// <summary>Rendered parts and every inline image the mail references.</summary>
public sealed record MailOutboxRendering(
    LocalizedMail Mail,
    ImmutableArray<MailInlineImage> Images
)
{
    public override string ToString() => "[mail outbox rendering]";
}

/// <summary>
/// Renders an outbox item for the dispatcher and the redacted preview. The
/// dispatcher renders once and stores the result, so every attempt sends the
/// same content. Take every secret from the given model: a value loaded from
/// elsewhere is invisible to the preview's leak check. Throw
/// MailOutboxRejectedException to refuse the item for good. Observe the token:
/// it is cancelled after 30 seconds, and the dispatcher goes on without a
/// renderer that ignores it. After a slow rendering, other mail with the same
/// sender, template and variant or Context waits for a minute or longer.
/// </summary>
public interface IMailOutboxRenderer
{
    Task<MailOutboxRendering> RenderAsync(
        MailOutboxEntry entry,
        JsonElement model,
        string? locale,
        ImmutableArray<MailInlineImage> itemImages,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// The default renderer: LocalizedMailTemplates plus the layout images the
/// rendered HTML references by cid.
/// </summary>
// A null second argument stays a call of this constructor.
[method: OverloadResolutionPriority(1)]
public sealed class TemplateMailOutboxRenderer(
    LocalizedMailTemplates templates,
    IMailLayoutImages? layoutImages = null
) : IMailOutboxRenderer
{
    private readonly IMailOutboxVariantResolver? _variants;

    /// <summary>Also asks the resolver for the template variant of each item.</summary>
    public TemplateMailOutboxRenderer(
        LocalizedMailTemplates templates,
        IMailOutboxVariantResolver variants,
        IMailLayoutImages? layoutImages = null
    )
        : this(templates, layoutImages)
    {
        ArgumentNullException.ThrowIfNull(variants);
        _variants = variants;
    }

    public async Task<MailOutboxRendering> RenderAsync(
        MailOutboxEntry entry,
        JsonElement model,
        string? locale,
        ImmutableArray<MailInlineImage> itemImages,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(entry);
        MailTemplateVariant? variant = _variants?.Resolve(entry);
        LocalizedMail mail = variant is null
            ? await templates.RenderAsync(
                entry.AppId,
                entry.TemplateKey,
                locale,
                model,
                cancellationToken
            )
            : await templates.RenderAsync(
                entry.AppId,
                entry.TemplateKey,
                locale,
                model,
                variant,
                cancellationToken
            );
        ImmutableArray<MailInlineImage> images = itemImages.IsDefault
            ? []
            : itemImages;
        if (
            mail.LayoutKey is { } layout
            && layoutImages is not null
            && mail.HtmlBody is { } html
        )
        {
            foreach (
                MailInlineImage image in layoutImages.For(entry.AppId, layout)
            )
            {
                if (
                    !html.Contains(
                        "cid:" + image.ContentId,
                        StringComparison.OrdinalIgnoreCase
                    )
                )
                {
                    continue;
                }
                if (
                    images.Any(existing =>
                        string.Equals(
                            existing.ContentId,
                            image.ContentId,
                            StringComparison.OrdinalIgnoreCase
                        )
                    )
                )
                {
                    throw new InvalidOperationException(
                        "A layout image uses the content id of an item image."
                    );
                }
                images = images.Add(image);
            }
        }
        return new(mail, images);
    }
}

public enum MailRetryDecision
{
    Retry,
    Fail,
    Unknown,
}

public enum MailFailureStage
{
    Prepare,
    Render,
    Submit,
}

/// <summary>SubmissionStarted is true once the item reached Submitting; Error may hold personal data and is never stored.</summary>
public sealed record MailFailureContext(
    MailOutboxEntry Item,
    int Attempt,
    MailFailureStage Stage,
    Exception Error,
    bool SubmissionStarted
)
{
    /// <summary>The database of the row; set by the dispatcher, null on a host without tenant databases.</summary>
    public short? DatabaseIndex { get; init; }

    public override string ToString() => "[mail failure context]";
}

/// <summary>
/// Reason is stored and logged, so it must not contain personal data.
/// PauseSender holds new claims for the item's sender on this node.
/// </summary>
public sealed record MailFailureVerdict(
    MailRetryDecision Decision,
    string Reason,
    TimeSpan? RetryAfter = null,
    TimeSpan? PauseSender = null
)
{
    /// <summary>
    /// False gives the attempt back, so the item waits however many it has
    /// spent: it is tried again after RetryAfter, or BackOffBase without one,
    /// and at most MaxRetryAfter. Counts only for Retry; the classifier decides
    /// when the wait ends.
    /// </summary>
    public bool SpendsAttempt { get; init; } = true;
}

/// <summary>
/// Decides what happens after a failed attempt. After submission started, the
/// dispatcher turns any verdict into Unknown unless the error is a
/// MailSubmissionException whose failure is not UnknownOutcome;
/// ResendUnknownOutcome then decides whether it is resent. An invalid verdict
/// falls back to the default classifier.
/// </summary>
public interface IMailFailureClassifier
{
    MailFailureVerdict Classify(MailFailureContext context);
}

/// <summary>
/// The default classifier. Database, timeout and I/O errors while preparing
/// or rendering are retried, as is a missing template; other render errors,
/// a regular expression that ran out of time included, fail. A transport
/// UnknownOutcome stays unknown, a failure with Hold is tried again every 15
/// minutes without spending an attempt, Rejected and MessageTooLarge fail, and
/// every other transport failure is retried. An attachment that is not allowed,
/// does not match its digest or is too large fails; one the source cannot
/// return yet is retried, a missing one only on the first attempt. Any other
/// error during submission, a cancellation included, is unknown.
/// </summary>
public sealed class DefaultMailFailureClassifier(MailOutboxOptions options)
    : IMailFailureClassifier
{
    private static readonly TimeSpan HoldInterval = TimeSpan.FromMinutes(15);

    public MailFailureVerdict Classify(MailFailureContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        Exception error = context.Error;
        if (error is MailSubmissionException submission)
        {
            return submission.Failure switch
            {
                MailFailure.UnknownOutcome => new(
                    MailRetryDecision.Unknown,
                    "UnknownOutcome",
                    submission.RetryAfter
                ),
                _ when submission.Hold => new(
                    MailRetryDecision.Retry,
                    "Held",
                    HoldInterval
                )
                {
                    SpendsAttempt = false,
                },
                MailFailure.Rejected or MailFailure.MessageTooLarge => new(
                    MailRetryDecision.Fail,
                    submission.Failure.ToString()
                ),
                _ => new(
                    MailRetryDecision.Retry,
                    submission.Failure.ToString(),
                    submission.RetryAfter,
                    Pause(submission)
                ),
            };
        }
        if (error is MailAttachmentException attachment)
        {
            return attachment.Failure switch
            {
                MailAttachmentFailure.Missing
                    when !attachment.NoSource && context.Attempt <= 1 => new(
                    MailRetryDecision.Retry,
                    "AttachmentMissing"
                ),
                MailAttachmentFailure.Missing => new(
                    MailRetryDecision.Fail,
                    "AttachmentMissing"
                ),
                MailAttachmentFailure.Mismatch => new(
                    MailRetryDecision.Fail,
                    "AttachmentMismatch"
                ),
                MailAttachmentFailure.TooLarge => new(
                    MailRetryDecision.Fail,
                    "AttachmentTooLarge"
                ),
                MailAttachmentFailure.NotAllowed => new(
                    MailRetryDecision.Fail,
                    "AttachmentNotAllowed"
                ),
                _ => new(MailRetryDecision.Retry, "AttachmentUnavailable"),
            };
        }
        if (context.Stage == MailFailureStage.Submit)
        {
            // A cancellation proves nothing once bytes may have left.
            return new(
                MailRetryDecision.Unknown,
                error is OperationCanceledException
                    ? "Cancelled"
                    : "UnknownError"
            );
        }
        if (Chain(error).Any(item => item is CryptographicException))
        {
            return new(MailRetryDecision.Fail, "PayloadUnreadable");
        }
        if (error is MailTemplateNotFoundException)
        {
            return new(MailRetryDecision.Retry, "TemplateNotFound");
        }
        // A regular expression that ran out of time would do so again.
        return Chain(error)
            .Any(item =>
                item is DbException or TimeoutException or IOException
                && item is not RegexMatchTimeoutException
            )
            ? new(MailRetryDecision.Retry, "Transient")
            : new(MailRetryDecision.Fail, "RenderFailed");
    }

    // Only a 429, an SMTP 421 or an explicit Retry-After pauses the sender.
    private TimeSpan? Pause(MailSubmissionException error) =>
        error.Failure == MailFailure.Throttled
        && (error.StatusCode is 429 or 421 || error.RetryAfter is not null)
            ? error.RetryAfter is { } after
                ? after < options.MaxRetryAfter
                    ? after
                    : options.MaxRetryAfter
                : options.BackOffBase
            : null;

    private static IEnumerable<Exception> Chain(Exception error)
    {
        Exception? current = error;
        for (int depth = 0; current is not null && depth < 8; depth++)
        {
            yield return current;
            current = current.InnerException;
        }
    }
}

/// <summary>A template or layout row is missing; the default classifier retries it.</summary>
public sealed class MailTemplateNotFoundException()
    : InvalidOperationException("Mail template not found.");

/// <summary>
/// An IMailOutboxRenderer throws it to refuse an item for good, such as a
/// limit per recipient or a blocked address. It counts also from an
/// IMailOutboxLocaleResolver and as the inner exception of another error. The
/// item is not retried and the failure classifier is not asked: it ends Failed,
/// or UnknownOutcome when an earlier attempt may have been delivered. Thrown
/// while sending, it is an ordinary error.
/// </summary>
public sealed class MailOutboxRejectedException : Exception
{
    /// <summary>The code of the refusal.</summary>
    public string Reason { get; }

    /// <summary>A reason of 1 to 64 ASCII letters, digits, dots, hyphens and underscores.</summary>
    /// <param name="reason">The code stored on the row and in the delivery log and given to the observer; never personal data.</param>
    public MailOutboxRejectedException(string reason)
        : base("The renderer rejected the mail.")
    {
        if (
            reason is not { Length: > 0 and <= 64 }
            || !reason.All(character =>
                char.IsAsciiLetterOrDigit(character)
                || character is '.' or '-' or '_'
            )
        )
        {
            throw new ArgumentException(
                "A rejection reason is 1 to 64 ASCII letters, digits, dots, hyphens and underscores.",
                nameof(reason)
            );
        }
        Reason = reason;
    }
}

/// <summary>
/// Outbox items that fill places of their own in every batch, so a backlog of
/// other mail does not hold them back. An item belongs to the lane when its app
/// id is one of AppIds or its template key is one of TemplateKeys. A lane names
/// at least one app id or template key.
/// </summary>
public sealed class MailOutboxLane
{
    /// <summary>The most lanes of one outbox.</summary>
    public const int MaximumLanes = 8;

    /// <summary>The most app ids, and the most template keys, of one lane.</summary>
    public const int MaximumKeys = 32;

    /// <summary>App ids whose items belong to the lane.</summary>
    public IList<string> AppIds { get; } = [];

    /// <summary>Template keys whose items belong to the lane.</summary>
    public IList<string> TemplateKeys { get; } = [];

    /// <summary>Places of every batch the lane fills before other items; at least 1, the default. The places it does not need go to the others.</summary>
    public int Reserved { get; set; } = 1;

    /// <summary>Redacted.</summary>
    public override string ToString() => "[mail outbox lane]";

    internal bool IsValid() =>
        Reserved is >= 1 and < 100
        && AppIds.Count + TemplateKeys.Count > 0
        && AppIds.Count <= MaximumKeys
        && TemplateKeys.Count <= MaximumKeys
        && AppIds.All(LocalizedMailTemplates.IsIdentifier)
        && TemplateKeys.All(LocalizedMailTemplates.IsIdentifier);
}

/// <summary>
/// Trusted host configuration of the outbox and its dispatcher. Validation
/// runs at start; DefaultFrom is required only when the dispatcher is
/// registered.
/// </summary>
public sealed class MailOutboxOptions
{
    public string MessageIdDomain { get; set; } = "";
    public string? DefaultFrom { get; set; }
    public int BatchSize { get; set; } = 10;
    public int Parallelism { get; set; } = 1;

    /// <summary>
    /// Items that keep places in every batch, such as security notices next to
    /// a newsletter. Empty by default: the items due first go first. At most
    /// MailOutboxLane.MaximumLanes, whose Reserved places add up to less than
    /// BatchSize: the others are for the items of no lane.
    /// </summary>
    public IList<MailOutboxLane> Lanes { get; } = [];
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(5);
    public TimeSpan SubmitTimeout { get; set; } = TimeSpan.FromSeconds(60);
    public TimeSpan MaxClockSkew { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// At least twice SubmitTimeout plus MailAttachment.MaximumCount times
    /// MailAttachmentOptions.SourceTimeout plus MaxClockSkew: 7.5 minutes with
    /// the defaults, so an item can wait for attachment memory for half of it.
    /// </summary>
    public TimeSpan Lease { get; set; } = TimeSpan.FromMinutes(10);
    public int MaxAttempts { get; set; } = 6;
    public TimeSpan BackOffBase { get; set; } = TimeSpan.FromSeconds(30);
    public TimeSpan BackOffMax { get; set; } = TimeSpan.FromHours(1);
    public TimeSpan MaxRetryAfter { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// Off by default. When on, an unknown outcome goes back to Pending with
    /// the same Message-ID and rendered content while attempts remain, so a
    /// receiver may get the mail twice.
    /// </summary>
    public bool ResendUnknownOutcome { get; set; }
    public TimeSpan MaximumNotBefore { get; set; } = TimeSpan.FromDays(365);
    public TimeSpan CompletedRetention { get; set; } = TimeSpan.FromDays(30);
    public TimeSpan UnknownPayloadRetention { get; set; } =
        TimeSpan.FromDays(7);

    /// <summary>Null, the default, never purges markers.</summary>
    public TimeSpan? MarkerRetention { get; set; }

    /// <summary>Null, the default, leaves delivery log purging to the host.</summary>
    public TimeSpan? DeliveryLogRetention { get; set; }
    public int MaximumModelBytes { get; set; } = 1024 * 1024;
    public int MaximumPayloadBytes { get; set; } = 12 * 1024 * 1024;
    public string ProtectionAuthority { get; set; } = "mail";
    public TimeSpan MaintenanceInterval { get; set; } = TimeSpan.FromMinutes(5);
    public int PurgeBatchSize { get; set; } = 500;

    /// <summary>Observer deliveries per item before the outbox gives up and logs the item id.</summary>
    public int MaxObserverAttempts { get; set; } = 10;

    /// <summary>Valid with the default MailAttachmentOptions.SourceTimeout.</summary>
    public bool IsValid() => IsValid(new MailAttachmentOptions().SourceTimeout);

    /// <summary>Valid against the configured MailAttachmentOptions.SourceTimeout.</summary>
    public bool IsValid(TimeSpan attachmentSourceTimeout) =>
        MessageIdDomain is { Length: > 0 and <= 180 }
        && MessageIdDomain.All(character =>
            char.IsAsciiLetterOrDigit(character) || character is '.' or '-'
        )
        && BatchSize is >= 1 and <= 100
        && Parallelism is >= 1 and <= 16
        && Lanes.Count <= MailOutboxLane.MaximumLanes
        && Lanes.All(lane => lane?.IsValid() == true)
        && (Lanes.Count == 0 || Lanes.Sum(lane => lane.Reserved) < BatchSize)
        && Within(PollInterval, TimeSpan.FromMilliseconds(100), Minutes(5))
        && Within(SubmitTimeout, TimeSpan.FromSeconds(5), Minutes(10))
        && Within(MaxClockSkew, TimeSpan.Zero, Minutes(5))
        && Lease
            >= 2 * SubmitTimeout
                + MailAttachment.MaximumCount * attachmentSourceTimeout
                + MaxClockSkew
        && Lease <= TimeSpan.FromHours(1)
        && MaxAttempts is >= 1 and <= 50
        && BackOffBase > TimeSpan.Zero
        && BackOffBase <= BackOffMax
        && BackOffMax <= TimeSpan.FromHours(24)
        && Within(MaxRetryAfter, TimeSpan.FromSeconds(1), Hours(24))
        && Within(MaximumNotBefore, TimeSpan.Zero, Days(3650))
        && Within(CompletedRetention, TimeSpan.FromHours(1), Days(3650))
        && Within(UnknownPayloadRetention, TimeSpan.FromHours(1), Days(3650))
        && (
            MarkerRetention is null
            || Within(MarkerRetention.Value, Days(1), Days(3650))
        )
        && (
            DeliveryLogRetention is null
            || Within(DeliveryLogRetention.Value, Days(1), Days(3650))
        )
        && MaximumPayloadBytes is >= 6 * 1024 * 1024 and <= 16 * 1024 * 1024
        && MaximumModelBytes >= 1
        && MaximumModelBytes <= MaximumPayloadBytes / 2
        && ProtectionAuthority is { Length: > 0 and <= 200 }
        && !ProtectionAuthority.Any(char.IsControl)
        && Within(MaintenanceInterval, TimeSpan.FromMinutes(1), Hours(24))
        && PurgeBatchSize is >= 1 and <= 5000
        && MaxObserverAttempts is >= 1 and <= 100;

    /// <summary>The dispatcher also needs DefaultFrom.</summary>
    public bool IsValidForDispatch() =>
        IsValidForDispatch(new MailAttachmentOptions().SourceTimeout);

    /// <summary>The dispatcher also needs DefaultFrom.</summary>
    public bool IsValidForDispatch(TimeSpan attachmentSourceTimeout) =>
        IsValid(attachmentSourceTimeout)
        && DefaultFrom is { Length: > 0 and <= 320 }
        && !DefaultFrom.Any(char.IsControl);

    public override string ToString() => "[mail outbox options]";

    private static bool Within(TimeSpan value, TimeSpan low, TimeSpan high) =>
        value >= low && value <= high;

    private static TimeSpan Minutes(int value) => TimeSpan.FromMinutes(value);

    private static TimeSpan Hours(int value) => TimeSpan.FromHours(value);

    private static TimeSpan Days(int value) => TimeSpan.FromDays(value);
}
