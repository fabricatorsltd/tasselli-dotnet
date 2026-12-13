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
    string ZoneId,
    string ZoneFingerprint,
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
    string ZoneId,
    string ZoneFingerprint,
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
    /// <summary>Stores a grant and returns it. Under a claim on the subject it deletes or revokes the oldest grants so that at most MaximumPerSubject unexpired, unrevoked grants remain.</summary>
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

    /// <summary>Writes the Used row of a login the grant admitted; the grant itself does not change.</summary>
    Task RecordUsedAsync(
        RememberedFactorGrant grant,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Writes the Rejected row of a presented grant with the reason.</summary>
    Task RecordRejectedAsync(
        RememberedFactorGrant grant,
        RememberedFactorRejection reason,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Revokes one grant; false when it was already revoked or does not exist.</summary>
    Task<bool> RevokeAsync(
        RememberedFactorGrant grant,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Revokes every unrevoked grant of the subject and returns how many.</summary>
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
