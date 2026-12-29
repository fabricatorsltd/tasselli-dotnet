using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Application.Mailing;

// A sealed consent of a mailbox: that of every feature, and a shared mailbox.
internal sealed class MailboxGrantSecret : ConsentSecret
{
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
        : base(account, clientId, scopes, refreshToken)
    {
        if (
            sharedMailbox is not null
            && !MailboxConsentRequest.IsSharedMailbox(sharedMailbox)
        )
        {
            throw new ArgumentException("Invalid mailbox grant.");
        }
        SharedMailbox = sharedMailbox;
    }

    public bool IsSameMailbox(string? sharedMailbox) =>
        string.Equals(
            SharedMailbox,
            sharedMailbox,
            StringComparison.OrdinalIgnoreCase
        );

    // Own and shared, or two shared ones, are not the same.
    public override bool IsSameTarget(ConsentSecret other) =>
        other is MailboxGrantSecret mailbox
        && IsSameMailbox(mailbox.SharedMailbox);

    public override MailboxGrantSecret WithRefreshToken(string refreshToken) =>
        new(Account, ClientId, Scopes, refreshToken, SharedMailbox);

    public override string ToString() => "[mailbox grant secret]";
}

// The seal of the mailboxes and their stored text, which keeps its names and
// their order.
internal static class MailboxGrantSeal
{
    public static ConsentNames Names { get; } = new("mailbox");
    public static ConsentSeal Consents { get; } = new Text();

    public static SecretProtectionScope Grant(
        string connectionId,
        short? databaseIndex
    ) => Consents.Grant(connectionId, databaseIndex);

    public static SecretProtectionScope Revocation(
        Guid id,
        short? databaseIndex
    ) => Consents.Revocation(id, databaseIndex);

    public static string Protect(
        ISecretProtector protector,
        SecretProtectionScope scope,
        MailboxGrantSecret secret
    ) => Consents.Protect(protector, scope, secret);

    public static MailboxGrantSecret? Open(
        ISecretProtector protector,
        SecretProtectionScope scope,
        string protectedPayload,
        bool keysLost = false
    ) =>
        (MailboxGrantSecret?)
            Consents.Open(protector, scope, protectedPayload, keysLost);

    private sealed class Text() : ConsentSeal(Names)
    {
        private const int Format = 1;

        protected override string Write(ConsentSecret secret) =>
            JsonSerializer.Serialize(
                new Payload(
                    Format,
                    secret.Account.ProviderId,
                    secret.Account.Issuer,
                    secret.Account.Subject,
                    secret.ClientId,
                    secret.Scopes,
                    secret.RevealRefreshToken(),
                    ((MailboxGrantSecret)secret).SharedMailbox
                )
            );

        protected override ConsentSecret? Read(string value) =>
            JsonSerializer.Deserialize<Payload>(value)
                is { Version: Format } payload
                ? new MailboxGrantSecret(
                    new(payload.ProviderId, payload.Issuer, payload.Subject),
                    payload.ClientId,
                    payload.Scopes,
                    payload.RefreshToken,
                    payload.SharedMailbox
                )
                : null;
    }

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
