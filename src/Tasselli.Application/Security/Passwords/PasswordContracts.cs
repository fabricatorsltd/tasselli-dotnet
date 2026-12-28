using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Application.Security.Passwords;

/// <summary>A stored password hash and the version of its row.</summary>
public sealed record PasswordCredential(
    AuthenticationSubject Subject,
    string Hash,
    long Version,
    DateTimeOffset UpdatedAt
)
{
    public override string ToString() => "[password credential]";
}

/// <summary>
/// A known account that may not sign in. A 403 whose <see cref="Reason"/> is a product code the client turns into a
/// message. Register it with <c>ErrorPolymorphism.Register</c> (AddTasselliPasswords and AddTasselliIdentity do).
/// </summary>
public sealed record AccountBlockedError : Error
{
    public const string DefaultCode = "Authentication.AccountBlocked";

    public AccountBlockedError(string? reason)
        : base(DefaultCode, "The account cannot sign in.", ErrorType.Forbidden)
    {
        Reason = reason;
    }

    /// <summary>Product reason code; null when the product gave none.</summary>
    public string? Reason { get; }
}

public enum PasswordWriteKind
{
    Set,
    Reset,
    Import,
    Rehash,
}

/// <summary>
/// One password change. Set, Reset and a changing Replace import bump the
/// credential version and clear completions; an import into an empty slot and
/// a rehash change no account version.
/// </summary>
public sealed record PasswordWrite(
    AuthenticationSubject Subject,
    PasswordWriteKind Kind,
    string Hash,
    DateTimeOffset Now
)
{
    public long? ExpectedCredentialVersion { get; init; }

    /// <summary>Rehash only: the row version the verified hash was read at.</summary>
    public long? ExpectedPasswordVersion { get; init; }

    /// <summary>Rehash only: the hash that was verified.</summary>
    public string? ExpectedHash { get; init; }

    /// <summary>Import only: keep a different stored hash instead of replacing it.</summary>
    public bool OnlyIfAbsent { get; init; }

    public FactorChangeSessionEffect SessionEffect { get; init; } =
        FactorChangeSessionEffect.Preserve;

    /// <summary>Opaque key of the trusted operator or service, never an email or name.</summary>
    public string? ActorKey { get; init; }

    /// <summary>Required with FactorChangeSessionEffect.RevokeOthers: the session that stays signed in.</summary>
    public Guid? KeepSessionId { get; init; }

    /// <summary>Set: the subject changed its own password with the current one (audited as Authentication.PasswordChanged).</summary>
    public bool SelfService { get; init; }

    public override string ToString() => "[password write]";
}

public enum PasswordWriteStatus
{
    Written,
    Unchanged,
    Present,
    Conflict,
}

/// <summary>A password write status and the impersonation sessions the write ended.</summary>
public sealed record PasswordWriteReport(
    PasswordWriteStatus Status,
    IReadOnlyList<EndedImpersonation> EndedImpersonations
);

public interface IPasswordCredentialStore
{
    Task<PasswordCredential?> ReadAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Applies the write, its account change and one audit row in one
    /// transaction. Set, Reset and a changing Import also clear the
    /// password-change marker. RevokeOthers is sent only when
    /// SupportsRevokeOthers is true.
    /// </summary>
    Task<PasswordWriteStatus> WriteAsync(
        PasswordWrite write,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// WriteAsync that also returns the impersonation sessions the write
    /// ended in its transaction: those the subject started as staff and, with
    /// RevokeOthers, those of the subject as target. The default calls
    /// WriteAsync and returns none.
    /// </summary>
    async Task<PasswordWriteReport> WriteReportingAsync(
        PasswordWrite write,
        CancellationToken cancellationToken
    ) => new(await WriteAsync(write, cancellationToken), []);

    /// <summary>True when WriteAsync handles FactorChangeSessionEffect.RevokeOthers inside its transaction.</summary>
    bool SupportsRevokeOthers => false;

    /// <summary>
    /// Records whether the current password met the policy at a login: sets
    /// (compliant false) or clears the account's password-change marker,
    /// only while the account credential version still equals
    /// expectedCredentialVersion. Changes no account version. False when the
    /// condition failed. The default throws NotSupportedException, and the
    /// login then completes without the re-check.
    /// </summary>
    Task<bool> MarkComplianceAsync(
        AuthenticationSubject subject,
        long expectedCredentialVersion,
        bool compliant,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement password compliance markers."
        );

    /// <summary>One Authentication.PasswordRejected audit row; subject null writes a row without an account key.</summary>
    Task RecordRejectionAsync(
        string authority,
        AuthenticationSubject? subject,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    /// <summary>One Authentication.LoginBlocked audit row: a correct password for a blocked account. The default writes nothing. Passkey and email link sign-ins and reset completions write theirs through IStrongAuthenticationStore.</summary>
    Task RecordLoginBlockedAsync(
        string authority,
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;

    /// <summary>
    /// One audit row for the subject with eventCode and actorKey, committed
    /// before it returns. Changes no account version. The default throws
    /// NotSupportedException, and a staff-issued reset then fails before its
    /// link is mailed.
    /// </summary>
    Task RecordEventAsync(
        AuthenticationSubject subject,
        string eventCode,
        string? actorKey,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement password audit events."
        );

    /// <summary>
    /// The actor key of the subject's Authentication.PasswordResetIssued
    /// audit row whose actor key digest starts with actorDigest (32
    /// lower-case hex characters of its SHA-256); null when none matches.
    /// The default throws NotSupportedException.
    /// </summary>
    Task<string?> FindResetIssuerAsync(
        AuthenticationSubject subject,
        string actorDigest,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement password audit events."
        );
}

/// <summary>At most Max attempts per sliding Window.</summary>
public sealed record AttemptLimit(TimeSpan Window, int Max);

/// <summary>
/// Counts authentication attempts in its own transaction, committed before
/// the caller continues. An attempt counts when it is admitted, success or
/// not; only a caller that releases it gives it back.
/// </summary>
public interface IAuthenticationAttemptLimiter
{
    /// <summary>All keys or none; a full key fails with a RetryAfterError.</summary>
    Task<Result> TryAcquireAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    /// <summary>Removes one acquisition made at acquiredAt from each key, in its own committed transaction; a key without one is unchanged.</summary>
    Task ReleaseAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset acquiredAt,
        CancellationToken cancellationToken
    );
}

public enum AccountResolutionStatus
{
    Active,
    Blocked,
}

/// <summary>A resolved account. Blocked accounts still verify their password, so the answer reveals nothing without it.</summary>
public sealed record AccountResolution(
    AuthenticationSubject Subject,
    AccountResolutionStatus Status
)
{
    /// <summary>Product reason code, 1 to 64 of [A-Za-z0-9._-]; returned to the client only after a correct proof.</summary>
    public string? Reason { get; init; }

    /// <summary>
    /// The stored address that matched the login, never the login as typed;
    /// null when the resolver gives none. 1 to 256 characters, not blank,
    /// without control characters. Only an email login link carries it, as
    /// EmailLoginLink.Address: with a value outside this rule no link goes
    /// out. Tasselli stores it neither with the link nor with the login, and
    /// never logs it.
    /// </summary>
    public string? Address { get; init; }

    public override string ToString() => "[account resolution]";
}

/// <summary>Product account resolution. A miss should cost about the same as a hit (one indexed read).</summary>
public interface IAuthenticationAccountResolver
{
    /// <summary>
    /// Login name or email to an admitted subject; null when unknown, disabled
    /// or not eligible. Compare logins exactly, or by one canonical form that
    /// the product computes and stores; a database collation that treats
    /// different characters as equal is neither.
    /// </summary>
    Task<AuthenticationSubject?> FindByLoginAsync(
        string login,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Password and email link login resolution. Compare logins as
    /// FindByLoginAsync says. The default answers FindByLoginAsync as Active;
    /// override it to report known but blocked accounts, which then answer
    /// Blocked only after every factor the login needs. A blocked account is
    /// mailed its link as an active one is. A blocked, an active and an
    /// unknown login must cost the same (one indexed read each), or the
    /// timing tells them apart. A password reset
    /// request keeps using FindByLoginAsync, so return null there for
    /// blocked accounts; its completion asks ResolveSubjectAsync, then
    /// FindByLoginAsync again for the login requested. A link whose login
    /// resolves to no account or to another one is refused. An email link
    /// request asks twice, so read the stored values each time, never a
    /// tracked copy. Override ResolveSubjectAsync with it: a resolver that
    /// overrides only one of the two fails when Tasselli first resolves it.
    /// </summary>
    async Task<AccountResolution?> ResolveLoginAsync(
        string login,
        CancellationToken cancellationToken
    ) =>
        await FindByLoginAsync(login, cancellationToken) is { } subject
            ? new AccountResolution(subject, AccountResolutionStatus.Active)
            : null;

    /// <summary>
    /// Resolution of a subject a sign-in learned without a login name: a
    /// discoverable passkey, an email link whose intent store keeps no
    /// login, or the account of a password reset link at completion, which
    /// a Blocked answer refuses. The default answers Active; override it with ResolveLoginAsync
    /// to report the same blocked accounts (a resolver that overrides only
    /// one of the two fails when Tasselli first resolves it). The answer
    /// must name the subject asked about. Null leaves the sign-in to the
    /// session principal source.
    /// </summary>
    Task<AccountResolution?> ResolveSubjectAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult<AccountResolution?>(
            new AccountResolution(subject, AccountResolutionStatus.Active)
        );
}

/// <summary>
/// Optional product check of a candidate password after the declarative policy
/// passed: blocklist, context words, breach corpus, a composition rule. Runs on
/// set, change, reset and the login re-check. Must not log or store the value.
/// </summary>
public interface IPasswordCandidateCheck
{
    ValueTask<bool> IsAcceptableAsync(
        string candidate,
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    );
}

public enum PasswordImportMode
{
    IfAbsent,
    Replace,
}

public enum PasswordImportStatus
{
    Imported,
    Unchanged,
    Skipped,
    UnsupportedHash,
}

/// <summary>Trusted import of existing hashes; plaintext is never accepted.</summary>
public interface IPasswordCredentialImporter
{
    Task<PasswordImportStatus> ImportAsync(
        AuthenticationSubject subject,
        string storedHash,
        string actorKey,
        PasswordImportMode mode = PasswordImportMode.IfAbsent,
        FactorChangeSessionEffect replaceEffect =
            FactorChangeSessionEffect.RevokeAll,
        CancellationToken cancellationToken = default
    );
}

public sealed record PasswordLoginRequest(
    string Login,
    string Password,
    SessionClient Client
)
{
    /// <summary>The client network, for example from GetClientIpPartition; null or "anonymous" skips network-scoped limits.</summary>
    public string? NetworkPartition { get; init; }

    public override string ToString() => "[password login request]";
}

public enum PasswordLoginStatus
{
    Succeeded,
    SecondFactorRequired,
    Failed,
    Throttled,

    /// <summary>A correct password for a blocked account. With HasSecondFactor, reveal it only after every factor succeeded.</summary>
    Blocked,
}

public sealed record PasswordLoginResult(PasswordLoginStatus Status)
{
    /// <summary>Succeeded: a Login proof for InteractiveSessionService.</summary>
    public AuthenticationTicket? Proof { get; init; }

    /// <summary>Succeeded, SecondFactorRequired and Blocked.</summary>
    public AuthenticationSubject? Subject { get; init; }

    /// <summary>Succeeded, SecondFactorRequired and Blocked: the account versions read before the password was verified, for LoginFlowService.</summary>
    public LoginEpoch? Epoch { get; init; }

    /// <summary>Succeeded, SecondFactorRequired and Blocked: the AuthenticatedAt of the Primary actor for the second-factor step.</summary>
    public DateTimeOffset? VerifiedAt { get; init; }

    /// <summary>SecondFactorRequired and Blocked: the SecurityVersion of that actor.</summary>
    public long? SecurityVersion { get; init; }

    /// <summary>Blocked: the product reason code, or null when the product gave none.</summary>
    public string? BlockedReason { get; init; }

    /// <summary>
    /// Blocked: the subject has a TOTP or passkey factor. Then never reveal
    /// Blocked or the reason to the client until every factor succeeded;
    /// LoginFlowService defers it so.
    /// </summary>
    public bool HasSecondFactor { get; init; }

    /// <summary>Throttled.</summary>
    public int? RetryAfterSeconds { get; init; }

    public override string ToString() => "[password login result]";
}

/// <summary>Who asked for a reset link.</summary>
public enum PasswordResetIssuerKind
{
    /// <summary>The user, through PasswordResetService.RequestAsync.</summary>
    SelfService,

    /// <summary>A staff member, through PasswordResetService.IssueForSubjectAsync.</summary>
    Staff,
}

/// <summary>Who asked for a reset link: the user, or a staff member with the actor key passed to IssueForSubjectAsync.</summary>
public sealed record PasswordResetIssuer
{
    private PasswordResetIssuer(PasswordResetIssuerKind kind, string? actorKey)
    {
        Kind = kind;
        ActorKey = actorKey;
    }

    /// <summary>A link the user requested.</summary>
    public static PasswordResetIssuer SelfService { get; } =
        new(PasswordResetIssuerKind.SelfService, null);

    /// <summary>SelfService or Staff.</summary>
    public PasswordResetIssuerKind Kind { get; }

    /// <summary>Staff: the opaque actor key of the staff member. SelfService: null.</summary>
    public string? ActorKey { get; }

    /// <summary>A link a staff member issued; actorKey is the opaque key passed to IssueForSubjectAsync.</summary>
    public static PasswordResetIssuer Staff(string actorKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actorKey);
        return new(PasswordResetIssuerKind.Staff, actorKey);
    }

    public override string ToString() => "[password reset issuer]";
}

/// <summary>A reset link for the product to deliver. The token is never stored; only its digest is.</summary>
public sealed record PasswordResetLink(
    AuthenticationSubject Subject,
    string Token,
    DateTimeOffset ExpiresAt
)
{
    /// <summary>The most entries a reset mail context may hold.</summary>
    public const int MaximumContextEntries = 16;

    /// <summary>The longest key of a reset mail context, in UTF-16 code units; keys are 1 to 64 long.</summary>
    public const int MaximumContextKeyLength = 64;

    /// <summary>The longest value of a reset mail context, in UTF-16 code units; values are 0 to 256 long.</summary>
    public const int MaximumContextValueLength = 256;

    /// <summary>Who asked for the link. SelfService unless a staff member issued it.</summary>
    public PasswordResetIssuer Issuer
    {
        get;
        init => field = value ?? throw new ArgumentNullException(nameof(value));
    } = PasswordResetIssuer.SelfService;

    /// <summary>
    /// Product data for the mail, as the caller of RequestAsync or IssueForSubjectAsync passed it; null when it
    /// passed none. A read-only copy, never stored, never put in the token and never logged.
    /// </summary>
    public IReadOnlyDictionary<string, string>? Context { get; init; }

    public override string ToString() => "[password reset link]";
}

/// <summary>
/// Product delivery of reset links. It runs inside the padded request window,
/// so it must only enqueue, for example with IMailOutbox.EnqueueAndSaveAsync,
/// and never send inline. The product looks up the address it stores for
/// Subject, never a copy read earlier in the request, sends there and builds the link URL; an exception is swallowed so
/// the caller sees the unknown-login result.
/// A staff-issued link (PasswordResetService.IssueForSubjectAsync) comes
/// through the same method; there the exception reaches the staff caller.
/// PasswordResetLink.Issuer tells the two apart and Context carries the
/// caller's product data for the mail.
/// </summary>
public interface IPasswordResetMailer
{
    Task SendAsync(PasswordResetLink link, CancellationToken cancellationToken);
}

/// <summary>
/// An email login link for the product to deliver to Address or, when that is
/// null, to the address it stores for Subject. Login is the text typed in the
/// request, not a recipient. The token is never stored; only its digest is.
/// </summary>
public sealed record EmailLoginLink(
    AuthenticationSubject Subject,
    [property: Obsolete(
        "The typed text proves no address. Send to Address, or look it up by Subject."
    )]
        string Login,
    string Token,
    DateTimeOffset ExpiresAt
)
{
    /// <summary>The AccountResolution.Address of the login, the recipient of the link; null when the resolver gave none: look it up by Subject.</summary>
    public string? Address { get; init; }

    public override string ToString() => "[email login link]";
}

/// <summary>
/// Product delivery of email login links, under the IPasswordResetMailer
/// rules: it sends to the Address of the link or, when that is null, to the
/// address the product stores for Subject, never to Login; it runs inside the
/// padded request window, so it must only enqueue, and an exception is
/// swallowed. Put the token in the URL fragment, so it never reaches server
/// logs or Referer.
/// </summary>
public interface IEmailLinkLoginMailer
{
    Task SendAsync(EmailLoginLink link, CancellationToken cancellationToken);
}
