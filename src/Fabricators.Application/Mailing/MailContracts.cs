using System.Collections.Immutable;
using System.Text.Json;

namespace Fabricators.Application.Mailing;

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

    public override string ToString() => "[outgoing mail]";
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
}

public interface IMailTransport
{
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
