using System.Collections.Immutable;
using System.Runtime.ExceptionServices;

namespace Tasselli.Application.Mailing;

public enum MailProvider
{
    Smtp,
    MicrosoftGraph,
    Imap,
    Gmail,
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

    /// <summary>
    /// Shows the names of every folder. Give it to the screen that configures
    /// the connection, not to the job that reads messages.
    /// </summary>
    ListFolders = 8,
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

    /// <summary>
    /// The database the authority read the connection in; null on a host
    /// without tenant databases. A tenant authority must set it.
    /// </summary>
    public short? DatabaseIndex { get; init; }

    /// <summary>
    /// The folders MailCapability.Read may read, by exact id; the folders
    /// inside them are not included. Empty or unset means none, EveryFolder
    /// all. An authority that compares snapshots must compare its ids too.
    /// </summary>
    public ImmutableArray<string> ReadableFolders { get; init; } = [];

    /// <summary>The entry of ReadableFolders that allows every folder. It equals no folder id, since those have no control characters.</summary>
    public const string EveryFolder = "\u0001every-folder";

    public override string ToString() => "[mail connection]";
}

/// <summary>Resolve current ownership/grants from trusted product context; deny absent access.</summary>
public interface IMailConnectionAuthority
{
    /// <summary>
    /// The connection with this id in the named database, with
    /// MailConnection.DatabaseIndex set to it; null when that database holds
    /// none. A connection id is unique only within its database, so never
    /// search another one. databaseIndex is null on a host without tenant
    /// databases.
    /// </summary>
    Task<MailConnection?> ResolveAsync(
        string connectionId,
        short? databaseIndex,
        MailCapability capability,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Revalidate all snapshot fields, revision, enabled state and caller
    /// grants before I/O. Refuse with MailSubmissionException; during a send
    /// any other error counts as Unavailable.
    /// </summary>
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
    /// sending started included, as UnknownOutcome. databaseIndex names the
    /// database the connection lives in, null on a host without tenant
    /// databases; it is never taken from the running request.
    /// </summary>
    Task<MailSubmission> SubmitAsync(
        string connectionId,
        short? databaseIndex,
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
    Gmail,
}

/// <summary>Runtime-only bearer lease. Never serialize, persist or log its revealed value.</summary>
public sealed class MailAccessToken(
    string connectionId,
    short? databaseIndex,
    long connectionRevision,
    MailTokenAudience audience,
    DateTimeOffset expiresAt,
    string value
)
{
    private readonly string _value = value;

    public string ConnectionId { get; } = connectionId;

    /// <summary>The database of the connection the token was issued for; key a token cache on it.</summary>
    public short? DatabaseIndex { get; } = databaseIndex;

    public long ConnectionRevision { get; } = connectionRevision;
    public MailTokenAudience Audience { get; } = audience;
    public DateTimeOffset ExpiresAt { get; } = expiresAt;

    // What the consent behind the token covers; null when nobody knows. A
    // token can carry more, such as a permission given to an earlier consent.
    internal MailCapability? Consented { get; init; }

    // The one mailbox that consent is for; null when nobody knows.
    internal string? ConsentedMailbox { get; init; }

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

    /// <summary>
    /// Whether this connection may send a mail over the request limit of
    /// Graph; null leaves it to GraphMailOptions.LargeMessages. The Graph
    /// transport asks only for such a mail, before it asks for a token. A
    /// source that passes requests on to another one passes this one on too.
    /// Any error other than a MailSubmissionException counts as Unavailable.
    /// </summary>
    Task<bool?> AllowsLargeMessagesAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    ) => Task.FromResult<bool?>(null);

    /// <summary>
    /// Whether the consent of this connection covers a capability; null when
    /// that is unknown, and then the provider decides. The Graph reader asks
    /// before it asks for a token, and fails with AuthenticationRequired on
    /// false. A source that passes requests on to another one passes this one
    /// on too.
    /// </summary>
    Task<bool?> AllowsAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    ) => Task.FromResult<bool?>(null);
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
    /// True when the mail should wait for a person, as after the end of a
    /// consent: the default classifier of the outbox tries it again every 15
    /// minutes and spends no attempt. The token source sets it, and stops
    /// setting it when the wait is over. Ignored with UnknownOutcome.
    /// </summary>
    public bool Hold { get; init; }

    /// <summary>
    /// The type name of the error of the host's own code that this failure
    /// stands for, such as SocketException for a database that did not answer;
    /// null for any other failure. Never a message.
    /// </summary>
    public string? HostErrorType { get; init; }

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
            Hold = Hold,
            HostErrorType = HostErrorType,
        };
        return StackTrace is { } trace
            ? (MailSubmissionException)
                ExceptionDispatchInfo.SetRemoteStackTrace(copy, trace)
            : copy;
    }
}
