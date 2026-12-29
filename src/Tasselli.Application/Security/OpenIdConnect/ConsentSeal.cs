using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Application.Security.OpenIdConnect;

// What a sealed consent holds: the refresh token, the client it was issued to,
// the scopes asked for and the account. A feature adds what else it needs. The
// bounds are those of a ProviderTokenRevocationRequest, so every one that was
// sealed can be revoked.
internal abstract class ConsentSecret
{
    private const int MaximumTokenLength = 16_384;
    private const int MaximumScopes = 64;
    private readonly string _refreshToken;

    // Google's issuer in its https spelling; Microsoft's oid as the subject.
    public ProviderAccountKey Account { get; }
    public string ClientId { get; }
    public ImmutableArray<string> Scopes { get; }

    protected ConsentSecret(
        ProviderAccountKey account,
        string clientId,
        ImmutableArray<string> scopes,
        string refreshToken
    )
    {
        if (
            !IsAccount(account)
            || !Text(clientId, 256)
            || scopes.IsDefaultOrEmpty
            || scopes.Length > MaximumScopes
            || scopes.Any(scope => !Text(scope, 256) || scope.Contains(' '))
            || !Text(refreshToken, MaximumTokenLength)
        )
        {
            throw new ArgumentException("Invalid consent.");
        }
        Account = account;
        ClientId = clientId;
        Scopes = scopes;
        _refreshToken = refreshToken;
    }

    public string RevealRefreshToken() => _refreshToken;

    // The provider id is left out: two clients can share one account.
    public bool IsSameAccount(ProviderAccountKey other) =>
        string.Equals(Account.Issuer, other.Issuer, StringComparison.Ordinal)
        && string.Equals(
            Account.Subject,
            other.Subject,
            StringComparison.Ordinal
        );

    // Whether both open the same thing at that account.
    public abstract bool IsSameTarget(ConsentSecret other);

    public abstract ConsentSecret WithRefreshToken(string refreshToken);

    public override string ToString() => "[consent secret]";

    internal static bool IsAccount(ProviderAccountKey? account) =>
        account is not null
        && account.ExternalAccount is null
        && ConsentGrants.IsProviderId(account.ProviderId)
        && Text(account.Issuer, 512)
        && Text(account.Subject, 256);

    private static bool Text(string? value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl);
}

// Seals the secret for one row, so that a copied row opens nowhere else: a
// grant for its database and connection, a revocation for its database and id,
// both for their feature alone. The stored text is that of the feature.
internal abstract class ConsentSeal(ConsentNames names)
{
    // No hexadecimal text, so no connection has it.
    internal const string AccountKey = "account-hash-key";

    public SecretProtectionScope Grant(
        string connectionId,
        short? databaseIndex
    ) => Scope("grant", databaseIndex, connectionId);

    public SecretProtectionScope Revocation(Guid id, short? databaseIndex) =>
        Scope("revocation", databaseIndex, id.ToString("D"));

    // For the key of the account hashes of one database.
    public SecretProtectionScope Key(short? databaseIndex) =>
        Scope(AccountKey, databaseIndex);

    public string Protect(
        ISecretProtector protector,
        SecretProtectionScope scope,
        ConsentSecret secret
    ) => protector.Protect(scope, Write(secret));

    // Null when the value can never be read: a lost key, another row, damage.
    // Any other failure passes, such as a key store that does not answer,
    // because callers delete or give up what cannot be read. keysLost is for a
    // recovery whose operator can say that the keys are gone.
    public ConsentSecret? Open(
        ISecretProtector protector,
        SecretProtectionScope scope,
        string protectedPayload,
        bool keysLost = false
    )
    {
        if (protectedPayload.Length == 0)
        {
            return null;
        }
        string value;
        try
        {
            value = protector.Unprotect(scope, protectedPayload);
        }
        catch (Exception error) when (CannotRead(error, keysLost))
        {
            return null;
        }
        try
        {
            return Read(value);
        }
        catch (Exception error)
            when (error is JsonException or ArgumentException)
        {
            return null;
        }
    }

    public override string ToString() => "[consent seal]";

    // Data Protection reports every failure as cryptographic, with the cause
    // inside. Only a cause that says nothing else is certain: an
    // InvalidOperationException can be a key ring without keys, but also a
    // connection pool that is full or a missing registration. With keysLost it
    // counts too, but never a service that was disposed.
    internal static bool CannotRead(Exception error, bool keysLost)
    {
        for (Exception? cause = error; cause is not null; )
        {
            if (
                cause is not (CryptographicException or FormatException)
                && !(
                    keysLost
                    && cause
                        is ArgumentException
                            or InvalidOperationException
                            and not ObjectDisposedException
                )
            )
            {
                return false;
            }
            cause = cause.InnerException;
        }
        return true;
    }

    protected abstract string Write(ConsentSecret secret);

    // Null for a format it does not know; JsonException and ArgumentException
    // mean damage.
    protected abstract ConsentSecret? Read(string value);

    private SecretProtectionScope Scope(
        string what,
        short? databaseIndex,
        params string[] row
    ) =>
        new(
            names.SealAuthority,
            [
                what,
                "v1",
                databaseIndex?.ToString(CultureInfo.InvariantCulture) ?? "none",
                .. row,
            ]
        );
}
