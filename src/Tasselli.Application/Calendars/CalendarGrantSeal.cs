using System.Collections.Immutable;
using System.Text.Json;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Application.Calendars;

// A sealed consent of calendars: that of every feature and nothing more, since
// it opens every calendar of the account.
internal sealed class CalendarGrantSecret(
    ProviderAccountKey account,
    string clientId,
    ImmutableArray<string> scopes,
    string refreshToken
) : ConsentSecret(account, clientId, scopes, refreshToken)
{
    public override bool IsSameTarget(ConsentSecret other) =>
        other is CalendarGrantSecret;

    public override CalendarGrantSecret WithRefreshToken(string refreshToken) =>
        new(Account, ClientId, Scopes, refreshToken);

    public override string ToString() => "[calendar grant secret]";
}

// The seal of the calendars and their stored text, whose names and order stay.
internal static class CalendarGrantSeal
{
    public static ConsentNames Names { get; } = new("calendar");
    public static ConsentSeal Consents { get; } = new Text();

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
                    secret.RevealRefreshToken()
                )
            );

        protected override ConsentSecret? Read(string value) =>
            JsonSerializer.Deserialize<Payload>(value)
                is { Version: Format } payload
                ? new CalendarGrantSecret(
                    new(payload.ProviderId, payload.Issuer, payload.Subject),
                    payload.ClientId,
                    payload.Scopes,
                    payload.RefreshToken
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
        string RefreshToken
    )
    {
        public override string ToString() => "[calendar grant payload]";
    }
}

// Renews a grant at its provider: the one implementation is in the package of
// the providers, and the token source and the pass over idle grants call it.
internal interface ICalendarGrantRenewal
{
    // Asks for a new access token and stores what changed: a new refresh token
    // or the time through TryRenewAsync, the end of the consent through
    // TryEndAsync. A caller that needs to know whether it ended reads the grant
    // again. Throws CalendarException only, and OperationCanceledException when
    // the caller cancels.
    Task<CalendarRenewal> RenewAsync(
        CalendarGrant grant,
        CancellationToken cancellationToken
    );
}

// Provider and account are those the token was issued for, so that one of
// Google never goes to Graph and none reads the calendars of another account.
internal sealed class CalendarRenewal(
    CalendarProvider provider,
    string accountId,
    CalendarCapability capabilities,
    string accessToken,
    DateTimeOffset expiresAt
)
{
    public CalendarProvider Provider { get; } = provider;
    public string AccountId { get; } = accountId;

    // Of the grant that was renewed, which can be newer than the one read.
    public CalendarCapability Capabilities { get; } = capabilities;
    public DateTimeOffset ExpiresAt { get; } = expiresAt;

    public string RevealAccessToken() => accessToken;

    public override string ToString() => "[calendar renewal]";
}
