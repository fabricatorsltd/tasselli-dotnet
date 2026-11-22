using Fabricators.Application.Security.ActionLimits;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Kernel.Common;

namespace Fabricators.Application.Security.Passwords;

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

    public override string ToString() => "[password write]";
}

public enum PasswordWriteStatus
{
    Written,
    Unchanged,
    Present,
    Conflict,
}

public interface IPasswordCredentialStore
{
    Task<PasswordCredential?> ReadAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );

    /// <summary>Applies the write, its account change and one audit row in one transaction.</summary>
    Task<PasswordWriteStatus> WriteAsync(
        PasswordWrite write,
        CancellationToken cancellationToken
    );

    /// <summary>One Authentication.PasswordRejected audit row; subject null writes a row without an account key.</summary>
    Task RecordRejectionAsync(
        string authority,
        AuthenticationSubject? subject,
        DateTimeOffset now,
        CancellationToken cancellationToken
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

/// <summary>Product account resolution. A miss should cost about the same as a hit (one indexed read).</summary>
public interface IAuthenticationAccountResolver
{
    /// <summary>Login name or email to an admitted subject; null when unknown, disabled or not eligible.</summary>
    Task<AuthenticationSubject?> FindByLoginAsync(
        string login,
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
}

public sealed record PasswordLoginResult(PasswordLoginStatus Status)
{
    /// <summary>Succeeded: a Login proof for InteractiveSessionService.</summary>
    public AuthenticationTicket? Proof { get; init; }

    /// <summary>Succeeded and SecondFactorRequired.</summary>
    public AuthenticationSubject? Subject { get; init; }

    /// <summary>SecondFactorRequired: the AuthenticatedAt of the Primary actor for the second-factor step.</summary>
    public DateTimeOffset? VerifiedAt { get; init; }

    /// <summary>SecondFactorRequired: the SecurityVersion of that actor.</summary>
    public long? SecurityVersion { get; init; }

    /// <summary>Throttled.</summary>
    public int? RetryAfterSeconds { get; init; }

    public override string ToString() => "[password login result]";
}

/// <summary>A reset link for the product to deliver. The token is never stored; only its digest is.</summary>
public sealed record PasswordResetLink(
    AuthenticationSubject Subject,
    string Token,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[password reset link]";
}

/// <summary>
/// Product delivery of reset links. It runs inside the padded request window,
/// so it must only enqueue, for example with IMailOutbox.EnqueueAndSaveAsync,
/// and never send inline. The product resolves the recipient and builds the
/// link URL; an exception is swallowed so the caller sees the unknown-login result.
/// </summary>
public interface IPasswordResetMailer
{
    Task SendAsync(PasswordResetLink link, CancellationToken cancellationToken);
}
