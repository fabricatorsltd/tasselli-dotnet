using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

// The token endpoint of a mailbox provider, for a code and for a renewal. The
// address is a constant of the profile and, for Microsoft, the directory.
internal sealed class MailboxTokenEndpoint(
    FixedRevocationTransport transport,
    TimeProvider clock
)
{
    private const int MaximumTokenLength = 16_384;
    private const int MaximumIdTokenLength = 64 * 1024;

    // grant is the form without client_id and client_secret. tenant is a
    // directory id or "organizations"; Google has none and ignores it. Never
    // throws for an answer of the provider.
    internal async Task<MailboxTokenAnswer> PostAsync(
        OidcProvider provider,
        string tenant,
        IEnumerable<KeyValuePair<string, string>> grant,
        string secret,
        CancellationToken cancellationToken
    )
    {
        (HttpClient client, Uri endpoint) = Destination(provider, tenant);
        DateTimeOffset now = clock.GetUtcNow();
        try
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Post,
                endpoint
            )
            {
                Content = new FormUrlEncodedContent([
                    .. grant,
                    new("client_id", provider.ClientId),
                    new("client_secret", secret),
                ]),
            };
            using HttpResponseMessage response = await client.SendAsync(
                request,
                cancellationToken
            );
            return await ReadAsync(response, now, cancellationToken);
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            // A timeout, a network failure, a refused redirect or a body over
            // the bound.
            return new();
        }
    }

    // A directory id as the issuers of Microsoft spell it.
    internal static bool IsDirectory(string? tenant) =>
        Guid.TryParseExact(tenant, "D", out Guid id)
        && id != Guid.Empty
        && id.ToString("D") == tenant;

    private (HttpClient Client, Uri Endpoint) Destination(
        OidcProvider provider,
        string tenant
    ) =>
        provider.Profile switch
        {
            OidcProviderProfile.Google => (
                transport.Client(FixedRevocationTransport.GoogleToken),
                FixedRevocationTransport.GoogleToken
            ),
            OidcProviderProfile.Microsoft
                when tenant == "organizations" || IsDirectory(tenant) => (
                transport.Microsoft(),
                FixedRevocationTransport.MicrosoftToken(tenant)
            ),
            _ => throw new ArgumentException("Invalid mailbox token endpoint."),
        };

    private async Task<MailboxTokenAnswer> ReadAsync(
        HttpResponseMessage response,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        int status = (int)response.StatusCode;
        TimeSpan? retryAfter = Rfc7009Client.RetryAfter(response, clock);
        byte[] body = await response.Content.ReadAsByteArrayAsync(
            cancellationToken
        );
        try
        {
            using var document = JsonDocument.Parse(
                body,
                new JsonDocumentOptions { MaxDepth = 16 }
            );
            JsonElement root = document.RootElement;
            if (root.ValueKind == JsonValueKind.Object)
            {
                return status == 200
                    ? Tokens(root, now)
                    : new()
                    {
                        StatusCode = status,
                        RetryAfter = retryAfter,
                        Error = Rfc7009Client.ErrorCode(Text(root, "error")),
                    };
            }
        }
        catch (Exception error)
            when (error is JsonException or InvalidOperationException)
        {
            // No JSON, or a string that is no valid text.
        }
        return new() { StatusCode = status, RetryAfter = retryAfter };
    }

    // A value out of its bounds reads as absent.
    private static MailboxTokenAnswer Tokens(
        JsonElement root,
        DateTimeOffset now
    )
    {
        bool bearer = string.Equals(
            Text(root, "token_type"),
            "Bearer",
            StringComparison.OrdinalIgnoreCase
        );
        return new(
            bearer ? Token(root, "access_token", MaximumTokenLength) : null,
            Token(root, "refresh_token", MaximumTokenLength),
            Token(root, "id_token", MaximumIdTokenLength)
        )
        {
            StatusCode = 200,
            ExpiresAt = Seconds(root) is { } seconds and >= 60 and <= 86400
                ? now + TimeSpan.FromSeconds(seconds)
                : null,
            Scopes = Text(root, "scope") is { } scopes
                ? [.. scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries)]
                : null,
        };
    }

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out JsonElement value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static string? Token(JsonElement root, string name, int maximum) =>
        Text(root, name) is { Length: > 0 } token
        && token.Length <= maximum
        && !token.Any(character =>
            char.IsWhiteSpace(character) || char.IsControl(character)
        )
            ? token
            : null;

    private static long? Seconds(JsonElement root) =>
        root.TryGetProperty("expires_in", out JsonElement value)
            ? value.ValueKind switch
            {
                JsonValueKind.Number when value.TryGetInt64(out long number) =>
                    number,
                JsonValueKind.String
                    when long.TryParse(
                        value.GetString(),
                        NumberStyles.None,
                        CultureInfo.InvariantCulture,
                        out long number
                    ) => number,
                _ => null,
            }
            : null;
}

// What a token endpoint said. The tokens are methods, so no serializer or log
// reads them.
internal sealed class MailboxTokenAnswer(
    string? accessToken = null,
    string? refreshToken = null,
    string? idToken = null
)
{
    // The OAuth code of a refusal, never the description.
    public string? Error { get; init; }

    // Null: no answer.
    public int? StatusCode { get; init; }
    public TimeSpan? RetryAfter { get; init; }
    public DateTimeOffset? ExpiresAt { get; init; }

    // Null: the answer has none, which means all those asked for.
    public ImmutableArray<string>? Scopes { get; init; }

    public string? RevealAccessToken() => accessToken;

    public string? RevealRefreshToken() => refreshToken;

    public string? RevealIdToken() => idToken;

    public override string ToString() => "[mailbox token answer]";
}
