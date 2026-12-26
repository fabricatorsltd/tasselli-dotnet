using System.Net.Http.Headers;
using System.Text.Json;

namespace Tasselli.Authentication.OpenIdConnect;

// The address of a Microsoft mailbox. The email claim of the ID token is
// changeable and not guaranteed, so Graph is asked once, for this alone.
internal static class MailboxProfile
{
    internal static readonly Uri Endpoint = new(
        "https://graph.microsoft.com/v1.0/me?$select=id,mail"
    );

    private const int MaximumBody = 16 * 1024;

    // Null when the answer is not about objectId or names no address. The
    // client is pinned to the endpoint and follows no redirect.
    internal static async Task<string?> AddressAsync(
        FixedRevocationTransport transport,
        string accessToken,
        string objectId,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Endpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            accessToken
        );
        using HttpResponseMessage response = await transport
            .Client(Endpoint)
            .SendAsync(request, cancellationToken);
        byte[] body = await response.Content.ReadAsByteArrayAsync(
            cancellationToken
        );
        if ((int)response.StatusCode != 200 || body.Length > MaximumBody)
        {
            return null;
        }
        using var document = JsonDocument.Parse(
            body,
            new JsonDocumentOptions { MaxDepth = 8 }
        );
        JsonElement root = document.RootElement;
        return
            root.ValueKind == JsonValueKind.Object
            && string.Equals(
                Text(root, "id"),
                objectId,
                StringComparison.OrdinalIgnoreCase
            )
            ? Text(root, "mail")
            : null;
    }

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out JsonElement value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
