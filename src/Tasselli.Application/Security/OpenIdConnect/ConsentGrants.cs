namespace Tasselli.Application.Security.OpenIdConnect;

// What the shared engine reads of a stored consent, whatever it is for.
internal interface IConsentGrant
{
    string ConnectionId { get; }
    short? DatabaseIndex { get; }
    long Version { get; }
    string ProviderId { get; }
    string? SubjectKey { get; }
    DateTimeOffset RenewedAt { get; }
    DateTimeOffset? EndedAt { get; }
    string? ProtectedPayload { get; }

    bool IsValid();
}

// The three writes of the public store of a feature.
internal interface IConsentGrants<TGrant>
    where TGrant : class, IConsentGrant
{
    Task<TGrant?> FindAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken
    );

    Task<bool> TryRenewAsync(
        TGrant grant,
        string protectedPayload,
        DateTimeOffset renewedAt,
        CancellationToken cancellationToken
    );

    Task<bool> TryEndAsync(
        TGrant grant,
        DateTimeOffset endedAt,
        CancellationToken cancellationToken
    );
}

internal static class ConsentGrants
{
    internal const int MaximumPayloadLength = 256 * 1024;
    internal const int MaximumConnectionIdLength = 200;

    // The seal opens with the ids of the grant, so a store that answers with
    // the row of another connection is noticed only here.
    internal static bool IsFor(
        this IConsentGrant grant,
        string connectionId,
        short? databaseIndex
    ) =>
        string.Equals(
            grant.ConnectionId,
            connectionId,
            StringComparison.Ordinal
        )
        && grant.DatabaseIndex == databaseIndex;

    // A grant without its payload or person can only be an ended one.
    internal static bool IsWhole(this IConsentGrant grant) =>
        IsConnectionId(grant.ConnectionId)
        && grant.DatabaseIndex is null or >= 0
        && grant.Version > 0
        && IsProviderId(grant.ProviderId)
        && (
            grant.SubjectKey is null
                ? grant.EndedAt is not null
                : grant.SubjectKey.Length == 64
                    && grant.SubjectKey.All(char.IsAsciiHexDigitLower)
        )
        && (
            grant.ProtectedPayload is null
                ? grant.EndedAt is not null
                : grant.ProtectedPayload.Length
                    is > 0
                        and <= MaximumPayloadLength
        );

    // The bounds of MailConnection.Id and of MailOutboxItem.Sender.
    internal static bool IsConnectionId(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= MaximumConnectionIdLength
        && !value.Any(char.IsControl);

    // The ids OidcProvider accepts.
    internal static bool IsProviderId(string? value) =>
        value is { Length: > 0 and <= 64 }
        && value.All(character =>
            char.IsAsciiLetterLower(character)
            || char.IsAsciiDigit(character)
            || character == '-'
        );
}
