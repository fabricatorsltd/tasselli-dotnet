using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Application.Security.OneTimeIntents;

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

    /// <summary>Email login links only: the login the link was mailed to. Personal data: the store clears it at consumption, and stores that predate it may keep null.</summary>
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
}
