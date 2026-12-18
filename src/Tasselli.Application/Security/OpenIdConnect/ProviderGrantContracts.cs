using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.OpenIdConnect;

/// <summary>Since 0.36.0: bounds of the provider grant store of AddTasselliProviderGrantStore.</summary>
public sealed class ProviderGrantStoreOptions
{
    /// <summary>How long a Login grant may stay unbound to a subject before the pruner revokes it; 5 minutes to 1 day, default 1 hour. With Tasselli identity external provider logins, at least five minutes longer than TasselliIdentityOptions.OidcRegistrationLifetime.</summary>
    public TimeSpan UnboundLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>When true, a subject erasure deletes the grants a provider did not revoke (Rejected or Unavailable) instead of staying Incomplete; each is audited and signalled as abandoned. Rows kept while the account hash key cannot be read stay. Default false.</summary>
    public bool DeleteUnrevokedOnErasure { get; set; }

    /// <summary>Revocation attempts of an unlink or an unbound grant before the row is deleted as abandoned; 1 to 100, default 12.</summary>
    public int MaximumUnlinkAttempts { get; set; } = 12;

    /// <summary>True when the bounds are valid.</summary>
    public bool IsValid() =>
        UnboundLifetime >= TimeSpan.FromMinutes(5)
        && UnboundLifetime <= TimeSpan.FromDays(1)
        && MaximumUnlinkAttempts is >= 1 and <= 100;

    /// <summary>Redacted.</summary>
    public override string ToString() => "[provider grant store options]";
}

/// <summary>
/// Since 0.36.0: the Tasselli-owned store of provider revocation material,
/// one row per account and OAuth client, registered by
/// AddTasselliProviderGrantStore. It is also an IProviderTokenSink.
/// </summary>
public interface IProviderGrantStore
{
    /// <summary>Binds every active client row of the account to subject, replacing an earlier binding; for registrations finished outside Tasselli identity. Throws InvalidOperationException while the account hash key cannot be read or its row is missing.</summary>
    Task BindAsync(
        ProviderAccountKey account,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );

    /// <summary>Queues the revocation of the subject's rows of providerId, or of every provider when null, and wakes the pruner.</summary>
    Task QueueRevocationAsync(
        AuthenticationSubject subject,
        string? providerId,
        CancellationToken cancellationToken
    );

    /// <summary>For hosts that refresh tokens themselves: replaces the stored material of one client with token. A row that does not exist is left alone. Throws InvalidOperationException while the account hash key cannot be read or its row is missing, and DbUpdateConcurrencyException when other writes to the row conflicted five times in a row.</summary>
    Task ReplaceAsync(
        ProviderAccountKey account,
        string oauthClientId,
        string token,
        ProviderTokenType type,
        CancellationToken cancellationToken
    );
}
