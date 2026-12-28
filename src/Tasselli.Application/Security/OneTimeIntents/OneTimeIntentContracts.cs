using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.OneTimeIntents;

/// <summary>
/// A stored single-use intent. Only a SHA-256 digest of the token secret is
/// kept; the subject should be an opaque user ID, never an email address.
/// </summary>
public sealed record OneTimeIntent(
    Guid Id,
    string Purpose,
    AuthenticationSubject Subject,
    long CredentialVersion,
    string TokenHash,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt
)
{
    public DateTimeOffset? ConsumedAt { get; init; }
    public DateTimeOffset? FinishedAt { get; init; }

    /// <summary>The login typed to request an email login or password reset link, or the address of an email confirmation; null for a link that staff issued. Personal data: the store clears it at consumption, and stores that predate it may keep null.</summary>
    public string? Login { get; init; }

    public override string ToString() => "[one-time intent]";
}

public interface IOneTimeIntentStore
{
    Task AddAsync(OneTimeIntent intent, CancellationToken cancellationToken);

    Task<OneTimeIntent?> FindAsync(
        Guid id,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// One conditional write: true for exactly one caller while the intent is
    /// unconsumed, unexpired and bound to this purpose and credential version.
    /// The same write clears Login.
    /// </summary>
    Task<bool> TryConsumeAsync(
        Guid id,
        string tokenHash,
        string purpose,
        long credentialVersion,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    Task<bool> TryFinishAsync(
        Guid id,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    /// <summary>Deletes intents that expired before the cutoff.</summary>
    Task<int> PurgeAsync(
        DateTimeOffset expiredBefore,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Deletes the subject's unconsumed intents in one statement and returns
    /// how many. With purpose, only that purpose and the purposes that start
    /// with it and a dot; with null, every purpose. Consumed intents are
    /// kept. The default throws NotSupportedException.
    /// </summary>
    Task<int> RevokeForSubjectAsync(
        AuthenticationSubject subject,
        string? purpose,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement intent revocation."
        );

    /// <summary>
    /// Adds intent, whose Purpose is purpose or starts with it and a dot, and
    /// deletes the intent the previous replacement for the same subject and
    /// purpose added while it is unconsumed, in one transaction. Replacements
    /// for the same subject and purpose run one after the other, so concurrent
    /// ones leave one intent outstanding; replacements for other subjects do
    /// not wait for them. Intents added otherwise are not revoked. The default
    /// throws NotSupportedException: revoking and adding in two calls would
    /// silently let concurrent replacements leave two intents.
    /// </summary>
    Task ReplaceForSubjectAsync(
        OneTimeIntent intent,
        string purpose,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement intent replacement."
        );

    /// <summary>
    /// Deletes one intent while it is unconsumed; false when it is unknown or
    /// already consumed. The default throws NotSupportedException.
    /// </summary>
    Task<bool> TryRevokeAsync(Guid id, CancellationToken cancellationToken) =>
        throw new NotSupportedException(
            "The store must implement intent revocation."
        );
}
