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
