using System.Text;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.Access;

/// <summary>Why a presented remembered factor does not count; the reasons the audit rows of RFC 0002 name.</summary>
public enum RememberedFactorRejection
{
    /// <summary>The grant was not rejected.</summary>
    None = 0,

    /// <summary>The grant is past its ExpiresAt, or its factor was verified longer ago than the session maximum authentication age allows.</summary>
    Expired = 1,

    /// <summary>The SecurityVersion or the CredentialVersion of the subject differs from the one stored with the grant.</summary>
    Version = 2,

    /// <summary>The current address is not inside the zone the grant was issued in.</summary>
    OutsideZone = 3,

    /// <summary>Any other refusal: a revoked grant, another account's grant, a zone that is no longer listed or whose networks changed, a role that is now excluded, a factor kind the subject no longer has, or an access outcome other than Allow.</summary>
    Policy = 4,
}

/// <summary>A remembered factor as the store keeps it, without the secret or its hash. A grant is valid for one subject, one host zone and the two versions it was issued at.</summary>
public sealed record RememberedFactorGrant(
    Guid Id,
    AuthenticationSubject Subject,
    string? ZoneId,
    string? ZoneFingerprint,
    StrongAuthenticationMethods Method,
    DateTimeOffset FactorVerifiedAt,
    DateTimeOffset ExpiresAt,
    long SecurityVersion,
    long CredentialVersion,
    DateTimeOffset CreatedAt
)
{
    /// <summary>When the grant was revoked; null while it is not.</summary>
    public DateTimeOffset? RevokedAt { get; init; }
}

/// <summary>What the login flow asks the store to remember: the SHA-256 hash of the device secret (the secret itself never reaches the store), the zone and its fingerprint at issue, the factor, its verification time and the two versions. ExpiresAt is FactorVerifiedAt plus the configured lifetime.</summary>
public sealed record RememberedFactorIssue(
    AuthenticationSubject Subject,
    string SecretHash,
    string? ZoneId,
    string? ZoneFingerprint,
    StrongAuthenticationMethods Method,
    DateTimeOffset FactorVerifiedAt,
    DateTimeOffset ExpiresAt,
    long SecurityVersion,
    long CredentialVersion,
    int MaximumPerSubject
)
{
    // The hash of a device secret never appears in a log line.
    private bool PrintMembers(StringBuilder builder)
    {
        builder
            .Append("Subject = ")
            .Append(Subject)
            .Append(", ZoneId = ")
            .Append(ZoneId);
        return true;
    }
}

/// <summary>
/// The durable remembered factors of RFC 0002. A grant is found by the
/// SHA-256 hash of its device secret, which is the only way to present one;
/// the store never sees the secret. The store judges nothing: the login flow
/// compares versions, zone and expiry, and tells the store what to audit.
/// Every method that writes also writes its audit row
/// (Authentication.RememberedFactorIssued, Used, Rejected and Revoked) in the
/// same transaction.
/// </summary>
public interface IRememberedFactorStore
{
    /// <summary>Stores a grant and returns it. Under the claim of the subject's account it deletes the oldest unexpired, unrevoked grants so that at most MaximumPerSubject remain, the new one included, and writes an Authentication.RememberedFactorRevoked row for each. Throws Authentication.InvalidSession when the account does not exist.</summary>
    Task<RememberedFactorGrant> IssueAsync(
        RememberedFactorIssue issue,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>The grant with this secret hash of any subject, expired or revoked ones included; null for an unknown hash. The caller compares the subject.</summary>
    Task<RememberedFactorGrant?> FindAsync(
        string secretHash,
        CancellationToken cancellationToken = default
    );

    /// <summary>The grant with this id, expired or revoked ones included; null when it does not exist.</summary>
    Task<RememberedFactorGrant?> FindByIdAsync(
        Guid id,
        CancellationToken cancellationToken = default
    );

    /// <summary>Writes the Used row of a login the grant admits, in a transaction that holds the grant row, and returns true. Returns false and writes nothing when the grant was revoked or expired or no longer exists by then, so a revocation that commits first always wins and the caller falls back to the second factor. The grant itself does not change.</summary>
    Task<bool> RecordUsedAsync(
        RememberedFactorGrant grant,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Writes the Rejected row of a presented grant with the reason, under the grant's own subject; the reason must not be None.</summary>
    Task RecordRejectedAsync(
        RememberedFactorGrant grant,
        RememberedFactorRejection reason,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Revokes the grant, by its id and subject, and writes the Revoked row with its zone; false when it was already revoked or does not exist.</summary>
    Task<bool> RevokeAsync(
        RememberedFactorGrant grant,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Revokes every unrevoked, unexpired grant of the subject under the claim of the account and returns how many; writes one Revoked row with the count when it is not zero.</summary>
    Task<int> RevokeAllAsync(
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Deletes the grants that expired or were revoked 30 days before now and returns how many.</summary>
    Task<int> PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );
}

// What the access hosted work needs to purge remembered factors: the EF store
// registers it next to IRememberedFactorStore, as a singleton, because the
// hosted work has no request scope. Internal, like IAccessHostedStore.
internal interface IRememberedFactorPurge
{
    // Deletes the grants that expired or were revoked 30 days before now.
    Task<int> PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    );
}
