using System.Collections.Immutable;
using System.Text.Json;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// A second feature with consents, which only the tests have: what it stores.
internal static class Notebooks
{
    public static ConsentNames Names { get; } = new("notebook");
    public static ConsentSeal Seal { get; } = new Text();

    private sealed class Text() : ConsentSeal(Names)
    {
        protected override string Write(ConsentSecret secret) =>
            JsonSerializer.Serialize(
                new Payload(
                    secret.Account,
                    secret.ClientId,
                    secret.Scopes,
                    secret.RevealRefreshToken()
                )
            );

        protected override ConsentSecret? Read(string value) =>
            JsonSerializer.Deserialize<Payload>(value) is { } payload
                ? new NotebookSecret(
                    payload.Account,
                    payload.ClientId,
                    payload.Scopes,
                    payload.RefreshToken
                )
                : null;
    }

    private sealed record Payload(
        ProviderAccountKey Account,
        string ClientId,
        ImmutableArray<string> Scopes,
        string RefreshToken
    );
}

internal sealed class NotebookSecret(
    ProviderAccountKey account,
    string clientId,
    ImmutableArray<string> scopes,
    string refreshToken
) : ConsentSecret(account, clientId, scopes, refreshToken)
{
    public override bool IsSameTarget(ConsentSecret other) => true;

    public override ConsentSecret WithRefreshToken(string refreshToken) =>
        new NotebookSecret(Account, ClientId, Scopes, refreshToken);
}

internal sealed record NotebookGrant(
    string ConnectionId,
    short? DatabaseIndex,
    long Version,
    string ProviderId,
    string? SubjectKey,
    bool Writes,
    DateTimeOffset RenewedAt,
    DateTimeOffset? EndedAt,
    string? ProtectedPayload
) : IConsentGrant
{
    public bool IsValid() => this.IsWhole();
}
