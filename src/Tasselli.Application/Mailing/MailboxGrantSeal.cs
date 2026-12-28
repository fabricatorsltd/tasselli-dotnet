using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Application.Mailing;

// What a sealed grant holds: the refresh token, the client it was issued to,
// the scopes asked for, the account and a shared mailbox. The bounds are those
// of a ProviderTokenRevocationRequest, so every one that was sealed can be
// revoked.
internal sealed class MailboxGrantSecret
{
    private const int MaximumTokenLength = 16_384;
    private const int MaximumScopes = 64;
    private readonly string _refreshToken;

    // Google's issuer in its https spelling; Microsoft's oid as the subject.
    public ProviderAccountKey Account { get; }
    public string ClientId { get; }
    public ImmutableArray<string> Scopes { get; }

    // The address of a shared mailbox; null for the one of the account, as in
    // every grant stored before there were others.
    public string? SharedMailbox { get; }

    public MailboxGrantSecret(
        ProviderAccountKey account,
        string clientId,
        ImmutableArray<string> scopes,
        string refreshToken,
        string? sharedMailbox = null
    )
    {
        if (
            !IsAccount(account)
            || !Text(clientId, 256)
            || scopes.IsDefaultOrEmpty
            || scopes.Length > MaximumScopes
            || scopes.Any(scope => !Text(scope, 256) || scope.Contains(' '))
            || !Text(refreshToken, MaximumTokenLength)
            || sharedMailbox is not null
                && !MailboxConsentRequest.IsSharedMailbox(sharedMailbox)
        )
        {
            throw new ArgumentException("Invalid mailbox grant.");
        }
        Account = account;
        ClientId = clientId;
        Scopes = scopes;
        SharedMailbox = sharedMailbox;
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

    public bool IsSameMailbox(string? sharedMailbox) =>
        string.Equals(
            SharedMailbox,
            sharedMailbox,
            StringComparison.OrdinalIgnoreCase
        );

    public MailboxGrantSecret WithRefreshToken(string refreshToken) =>
        new(Account, ClientId, Scopes, refreshToken, SharedMailbox);

    public override string ToString() => "[mailbox grant secret]";

    internal static bool IsAccount(ProviderAccountKey? account) =>
        account is not null
        && account.ExternalAccount is null
        && MailboxGrant.IsProviderId(account.ProviderId)
        && Text(account.Issuer, 512)
        && Text(account.Subject, 256);

    private static bool Text(string? value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl);
}

// Seals the secret for one row, so that a copied row opens nowhere else: a
// grant for its database and connection, a revocation for its database and id.
internal static class MailboxGrantSeal
{
    private const string Authority = "mailbox-grants";
    private const int Format = 1;

    public static SecretProtectionScope Grant(
        string connectionId,
        short? databaseIndex
    ) => new(Authority, ["grant", "v1", Database(databaseIndex), connectionId]);

    public static SecretProtectionScope Revocation(
        Guid id,
        short? databaseIndex
    ) =>
        new(
            Authority,
            ["revocation", "v1", Database(databaseIndex), id.ToString("D")]
        );

    public static string Protect(
        ISecretProtector protector,
        SecretProtectionScope scope,
        MailboxGrantSecret secret
    ) =>
        protector.Protect(
            scope,
            JsonSerializer.Serialize(
                new Payload(
                    Format,
                    secret.Account.ProviderId,
                    secret.Account.Issuer,
                    secret.Account.Subject,
                    secret.ClientId,
                    secret.Scopes,
                    secret.RevealRefreshToken(),
                    secret.SharedMailbox
                )
            )
        );

    // Null when the value can never be read: a lost key, another row, damage.
    // Any other failure passes, such as a key store that does not answer,
    // because callers delete or give up what cannot be read. keysLost is for a
    // recovery whose operator can say that the keys are gone.
    public static MailboxGrantSecret? Open(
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
            Payload? payload = JsonSerializer.Deserialize<Payload>(value);
            return payload is { Version: Format }
                ? new(
                    new(payload.ProviderId, payload.Issuer, payload.Subject),
                    payload.ClientId,
                    payload.Scopes,
                    payload.RefreshToken,
                    payload.SharedMailbox
                )
                : null;
        }
        catch (Exception error)
            when (error is JsonException or ArgumentException)
        {
            return null;
        }
    }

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

    private static string Database(short? index) =>
        index?.ToString(CultureInfo.InvariantCulture) ?? "none";

    private sealed record Payload(
        int Version,
        string ProviderId,
        string Issuer,
        string Subject,
        string ClientId,
        ImmutableArray<string> Scopes,
        string RefreshToken,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
            string? SharedMailbox = null
    )
    {
        public override string ToString() => "[mailbox grant payload]";
    }
}

// Renews a grant at its provider: the one implementation is in the package of
// the providers, and the token source and the pass over idle grants call it.
internal interface IMailboxGrantRenewal
{
    // Asks for a new access token and stores what changed: a new refresh token
    // or the time through TryRenewAsync, the end of the consent through
    // TryEndAsync. A caller that needs to know whether it ended reads the grant
    // again. Throws MailSubmissionException only, never with Hold, and
    // OperationCanceledException when the caller cancels.
    Task<MailboxRenewal> RenewAsync(
        MailboxGrant grant,
        CancellationToken cancellationToken
    );
}

// Audience says whose token it is, so that one of Google never goes to Graph.
internal sealed class MailboxRenewal(
    MailTokenAudience audience,
    string accessToken,
    DateTimeOffset expiresAt
)
{
    public MailTokenAudience Audience { get; } = audience;
    public DateTimeOffset ExpiresAt { get; } = expiresAt;

    // Of the grant that was renewed, which can be newer than the one read.
    public MailCapability? Capabilities { get; init; }

    // The one mailbox at Microsoft the consent is for: the shared one or that
    // of the account. Null at Google, whose tokens open no other mailbox.
    public string? MailboxId { get; init; }

    public string RevealAccessToken() => accessToken;

    public override string ToString() => "[mailbox renewal]";
}
