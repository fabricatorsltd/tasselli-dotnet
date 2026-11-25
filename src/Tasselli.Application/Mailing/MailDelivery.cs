using Fabricators.Kernel.Common.Pagination;

namespace Fabricators.Application.Mailing;

/// <summary>The stored value of each status is fixed: Accepted is 0, Failed is 1 and UnknownOutcome is 2.</summary>
public enum MailDeliveryStatus
{
    Accepted = 0,
    Failed = 1,
    UnknownOutcome = 2,
}

/// <summary>
/// One submission attempt. Recipient and Subject are personal data. Error is
/// synthesized from the failure, status and provider codes, never from an
/// exception message or a server reply.
/// </summary>
public sealed record MailDeliveryRecord(
    string Recipient,
    string TemplateKey,
    string Locale,
    string Subject,
    MailDeliveryStatus Status,
    DateTimeOffset AttemptedAt
)
{
    /// <summary>Null generates a version 7 Guid when the record is written.</summary>
    public Guid? Id { get; init; }
    public string? AppId { get; init; }
    public string? Error { get; init; }
    public MailFailure? Failure { get; init; }
    public int? StatusCode { get; init; }
    public string? ProviderErrorCode { get; init; }
    public string? Transport { get; init; }
    public string? ConnectionId { get; init; }
    public string? MessageId { get; init; }
    public string? ProviderMessageId { get; init; }
    public Guid? ProviderRequestId { get; init; }
    public Guid? OutboxItemId { get; init; }
    public int? Attempt { get; init; }
    public string? TemplateRevision { get; init; }
    public string? LayoutRevision { get; init; }
    public string? CorrelationKey { get; init; }

    public override string ToString() => "[mail delivery record]";
}

public sealed record MailDeliveryEntry(Guid Id, MailDeliveryRecord Record)
{
    public override string ToString() => "[mail delivery entry]";
}

/// <summary>
/// Exact-match filters combined with AND. From is inclusive and To exclusive.
/// A filter on a column the host does not map is rejected.
/// </summary>
public sealed record MailDeliveryFilter
{
    public DateTimeOffset? From { get; init; }
    public DateTimeOffset? To { get; init; }
    public string? Recipient { get; init; }
    public string? TemplateKey { get; init; }
    public MailDeliveryStatus? Status { get; init; }
    public MailFailure? Failure { get; init; }
    public Guid? OutboxItemId { get; init; }
    public string? CorrelationKey { get; init; }
    public string? MessageId { get; init; }

    public override string ToString() => "[mail delivery filter]";
}

/// <summary>
/// The delivery log: one row per submission attempt, newest first. Pages hold
/// at most 100 rows. Purging is left to the host unless the outbox sets a
/// retention.
/// </summary>
public interface IMailDeliveryLog
{
    Task RecordAsync(
        MailDeliveryRecord record,
        CancellationToken cancellationToken = default
    );

    Task<OffsetPage<MailDeliveryEntry>> QueryAsync(
        MailDeliveryFilter filter,
        OffsetPaginationRequest page,
        CancellationToken cancellationToken = default
    );

    /// <summary>Deletes rows attempted before the instant, in bounded batches, and returns the count.</summary>
    Task<int> PurgeAsync(
        DateTimeOffset before,
        CancellationToken cancellationToken = default
    );
}
