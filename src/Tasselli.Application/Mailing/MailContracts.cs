using System.Collections.Immutable;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Tasselli.Application.Mailing;

public sealed record OutgoingMail(
    string MessageId,
    string From,
    ImmutableArray<string> To,
    string Subject,
    string TextBody,
    string? HtmlBody = null
)
{
    public ImmutableArray<string> Cc { get; init; } = [];
    public ImmutableArray<string> Bcc { get; init; } = [];
    public ImmutableArray<string> ReplyTo { get; init; } = [];
    public string? InReplyTo { get; init; }
    public ImmutableArray<string> References { get; init; } = [];

    /// <summary>Images referenced from HtmlBody as cid:ContentId; each must be referenced.</summary>
    public ImmutableArray<MailInlineImage> InlineImages { get; init; } = [];

    /// <summary>
    /// Files sent as attachments, at most MailAttachment.MaximumCount. An
    /// explicit default array fails the send, as for InlineImages.
    /// </summary>
    public ImmutableArray<MailAttachment> Attachments { get; init; } = [];

    /// <summary>Written as the RFC 2369 List-Unsubscribe header and, with OneClick, the RFC 8058 List-Unsubscribe-Post header.</summary>
    public MailListUnsubscribe? ListUnsubscribe { get; init; }

    public override string ToString() => "[outgoing mail]";
}

/// <summary>An absolute https URL and an optional bare mailbox such as unsubscribe@example.com, without a name or query.</summary>
public sealed record MailListUnsubscribe(Uri Url)
{
    public const int MaximumUrlLength = 512;
    public const int MaximumMailToLength = 320;

    public string? MailTo { get; init; }

    /// <summary>The URL must accept POST List-Unsubscribe=One-Click without cookies or authentication, idempotently.</summary>
    public bool OneClick { get; init; }

    public override string ToString() => "[list unsubscribe]";
}

/// <summary>A PNG, JPEG or GIF body part sent with Content-Disposition: inline.</summary>
public sealed record MailInlineImage(
    string ContentId,
    string MediaType,
    ImmutableArray<byte> Content
)
{
    public const int MaximumCount = 10;
    public const int MaximumContentIdLength = 128;
    public const int MaximumContentBytes = 1024 * 1024;
    public const int MaximumTotalContentBytes = 4 * 1024 * 1024;

    public string? FileName { get; init; }

    public override string ToString() => "[inline image]";
}

// Acceptance by an SMTP server is not a delivery receipt.
public sealed record MailSubmission(string MessageId, DateTimeOffset AcceptedAt)
{
    public Guid? ProviderRequestId { get; init; }

    /// <summary>A bounded provider message ID such as a Gmail message id; not a delivery receipt.</summary>
    public string? ProviderMessageId { get; init; }

    /// <summary>The adapter that accepted the mail, such as MailTransportNames.Smtp; null when a custom transport sets none.</summary>
    public string? Transport { get; init; }
}

/// <summary>
/// Names the Tasselli adapters set on MailSubmission.Transport and
/// MailSubmissionException.Transport. A custom transport may set any name of
/// 1 to 32 lower-case letters, digits or hyphens.
/// </summary>
public static partial class MailTransportNames
{
    public const int MaximumLength = 32;
    public const string Smtp = "smtp";
    public const string Graph = "graph";
    public const string Gmail = "gmail";

    public static bool IsValid(string? value) =>
        value is not null && Format().IsMatch(value);

    [GeneratedRegex("^[a-z0-9-]{1,32}\\z")]
    private static partial Regex Format();
}

public interface IMailTransport
{
    /// <summary>
    /// Throws MailSubmissionException for a known outcome. A failure other
    /// than UnknownOutcome must mean the mail was not sent. Report anything
    /// that might have reached the server, a cancellation or timeout after
    /// sending started included, as UnknownOutcome.
    /// </summary>
    Task<MailSubmission> SubmitAsync(
        OutgoingMail message,
        CancellationToken cancellationToken = default
    );
}

public enum TemplateOutputKind
{
    Text,
    Html,

    /// <summary>Trusted templates explicitly encode untrusted values with html.escape.</summary>
    HtmlExplicitEscaping,
}

public interface ITemplateRenderer
{
    Task<string> RenderAsync(
        string source,
        JsonElement data,
        TemplateOutputKind kind,
        CancellationToken cancellationToken = default
    );
}
