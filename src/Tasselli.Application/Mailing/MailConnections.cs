using System.Collections.Immutable;
using System.Runtime.ExceptionServices;

namespace Fabricators.Application.Mailing;

public enum MailProvider
{
    Smtp,
    MicrosoftGraph,
    Imap,
}

public enum MailboxOwnership
{
    Service,
    User,
}

public enum MailAuthentication
{
    Anonymous,
    Password,
    DelegatedOAuth,
    ApplicationOAuth,
}

[Flags]
public enum MailCapability
{
    None = 0,
    Send = 1,
    Read = 2,
    VerifyConnection = 4,
}

/// <summary>A server-resolved snapshot, not proof supplied by an API caller.</summary>
public sealed record MailConnection(
    string Id,
    long Revision,
    MailProvider Provider,
    MailboxOwnership Ownership,
    MailAuthentication Authentication,
    string MailboxId,
    MailCapability Capabilities,
    ImmutableArray<string> AllowedSenders
)
{
    /// <summary>Optional trusted connection ceiling; never raises a host limit.</summary>
    public long? MaximumMimeBytes { get; init; }

    public override string ToString() => "[mail connection]";
}

/// <summary>Resolve current ownership/grants from trusted product context; deny absent access.</summary>
public interface IMailConnectionAuthority
{
    Task<MailConnection?> ResolveAsync(
        string connectionId,
        MailCapability capability,
        CancellationToken cancellationToken
    );

    /// <summary>Revalidate all snapshot fields, revision, enabled state and caller grants before I/O.</summary>
    Task EnsureCurrentAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    );
}

public interface IConnectedMailTransport
{
    /// <summary>
    /// Throws MailSubmissionException for a known outcome. A failure other
    /// than UnknownOutcome must mean the mail was not sent. Report anything
    /// that might have reached the server, a cancellation or timeout after
    /// sending started included, as UnknownOutcome.
    /// </summary>
    Task<MailSubmission> SubmitAsync(
        string connectionId,
        OutgoingMail message,
        CancellationToken cancellationToken = default
    );
}

/// <summary>Provider adapter; current authority must be rechecked before external submission.</summary>
public interface IMailConnectionTransport
{
    MailProvider Provider { get; }

    Task<MailSubmission> SubmitAsync(
        MailConnection connection,
        OutgoingMail message,
        CancellationToken cancellationToken = default
    );
}

public enum MailTokenAudience
{
    MicrosoftGraph,
    Smtp,
    Imap,
}

/// <summary>Runtime-only bearer lease. Never serialize, persist or log its revealed value.</summary>
public sealed class MailAccessToken(
    string connectionId,
    long connectionRevision,
    MailTokenAudience audience,
    DateTimeOffset expiresAt,
    string value
)
{
    private readonly string _value = value;

    public string ConnectionId { get; } = connectionId;
    public long ConnectionRevision { get; } = connectionRevision;
    public MailTokenAudience Audience { get; } = audience;
    public DateTimeOffset ExpiresAt { get; } = expiresAt;

    public string Reveal() => _value;

    public override string ToString() => "[mail access token]";
}

/// <summary>Host-owned token acquisition/cache; serialize refresh, encrypt persistence and fence disconnects.</summary>
public interface IMailAccessTokenSource
{
    Task<MailAccessToken> GetAsync(
        MailConnection connection,
        MailTokenAudience audience,
        CancellationToken cancellationToken
    );
}

public enum MailFailure
{
    Unavailable,
    InvalidConfiguration,
    AuthenticationRequired,
    AccessDenied,
    Throttled,
    Rejected,
    UnknownOutcome,
    MessageTooLarge,
}

public sealed class MailSubmissionException(
    MailFailure failure,
    TimeSpan? retryAfter = null,
    int? statusCode = null
) : Exception("Mail submission failed: " + failure)
{
    public MailFailure Failure { get; } = failure;
    public TimeSpan? RetryAfter { get; } = retryAfter;
    public int? StatusCode { get; } = statusCode;
    public MailFailureDiagnostics? Diagnostics { get; init; }
    public MailSizeViolation? SizeViolation { get; init; }

    /// <summary>A bounded provider error code such as a Graph error.code; never a response body.</summary>
    public string? ProviderErrorCode { get; init; }

    /// <summary>The adapter that reported the failure, such as MailTransportNames.Graph; null when a custom transport sets none.</summary>
    public string? Transport { get; init; }

    /// <summary>
    /// This failure named after an adapter: the same instance when Transport
    /// is already set, otherwise a copy with every field and the original
    /// stack trace.
    /// </summary>
    public MailSubmissionException WithTransport(string transport)
    {
        if (!MailTransportNames.IsValid(transport))
        {
            throw new ArgumentException(
                "Invalid transport name.",
                nameof(transport)
            );
        }
        if (Transport is not null)
        {
            return this;
        }
        var copy = new MailSubmissionException(Failure, RetryAfter, StatusCode)
        {
            Diagnostics = Diagnostics,
            SizeViolation = SizeViolation,
            ProviderErrorCode = ProviderErrorCode,
            Transport = transport,
        };
        return StackTrace is { } trace
            ? (MailSubmissionException)
                ExceptionDispatchInfo.SetRemoteStackTrace(copy, trace)
            : copy;
    }
}
