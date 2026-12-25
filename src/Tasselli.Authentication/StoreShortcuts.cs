using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// The EF account store's commit, for the services of this package.
// credentialsUnchanged: the commit keeps the passkey and device key ids of
// the account stored at its expected version, so the credential index rows
// already match and are not read or rewritten.
internal interface IAccountCommitStore
{
    Task<bool> TryCommitAsync(
        AuthenticationCommit commit,
        bool credentialsUnchanged,
        CancellationToken cancellationToken
    );
}

// The EF account store, for a sign-in: ReadAsync with the password-change
// marker, which only the row of the account holds.
internal interface IMarkedAccountReader
{
    Task<(
        AuthenticationAccount? Account,
        bool PasswordChangeRequired
    )> ReadMarkedAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );
}

// The EF password store: whether a subject has a password, without reading
// or decrypting its hash. For what the UI shows; a check that protects the
// last login method reads the credential, so a hash that cannot be decrypted
// never counts as one there.
internal interface IPasswordPresence
{
    Task<bool> HasPasswordAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );
}

// The EF login continuation store, for the login flow. accountExists: the
// flow read the subject's account through the registered account store, so
// the create skips its own existence read. TryReserveAsync is
// TryReserveAttemptAsync without the read back: the flow builds the
// reserved continuation from the one it holds at that version.
internal interface ILoginContinuationShortcuts
{
    Task CreateAsync(
        LoginContinuation continuation,
        bool accountExists,
        CancellationToken cancellationToken
    );

    Task<bool> TryReserveAsync(
        Guid id,
        long version,
        string challengeId,
        string? requestHash,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    );
}

// The EF session store, for InteractiveSessionService. AccountSource is the
// context factory of the store: the factor summary it reads stands in for
// the account store's own read only when both name the same one.
internal interface ISessionShortcuts : IAccountSource
{
    // ReadSessionAsync with the factor summary of the same account row, null
    // when the row has none stored. The summary is handed to one principal
    // read and never kept.
    Task<SessionRead?> ReadSessionWithFactorsAsync(
        string tokenHash,
        bool refresh,
        string applicationId,
        SessionClient client,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    // RefreshSessionAsync for a token whose session the caller just read:
    // the store locks the account of subject instead of looking it up (null),
    // and refuses under that lock a token of any other account.
    Task<SessionGrant?> RefreshSessionAsync(
        SessionRefresh request,
        AuthenticationSubject? subject,
        CancellationToken cancellationToken
    );
}

// The EF attempt limiter: whether ReleaseAsync may run beside other work of
// the request. A host limiter may share the request's context, so it is
// always awaited in line.
internal interface IParallelRelease
{
    bool ReleasesInParallel { get; }
}

// What a password check hands to the login flow of the same request. The
// account is the one read before the hash, set once the password verified;
// disposing waits for the release of the name windows, which never throws.
internal sealed class LoginRead : IAsyncDisposable
{
    public AuthenticationAccount? Account { get; set; }

    public Task Release { get; set; } = Task.CompletedTask;

    public ValueTask DisposeAsync() => new(Release);
}

internal interface IAccountSource
{
    object AccountSource { get; }
}

internal sealed record SessionRead(
    SessionState State,
    AuthenticationFactorSummary? Factors
);

// A factor summary read with the session, for one principal read of that
// subject.
internal sealed record FactorSeed(
    AuthenticationSubject Subject,
    AuthenticationFactorSummary Summary,
    object AccountSource
);
