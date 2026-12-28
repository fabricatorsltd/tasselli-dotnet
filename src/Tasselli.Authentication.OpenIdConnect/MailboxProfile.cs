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

    // The status of the answer and its address. The address is null when the
    // answer is not about objectId, empty when it names none: whoever connects
    // a shared mailbox may have none. The client is pinned to the endpoint and
    // follows no redirect.
    internal static async Task<(int Status, string? Address)> AddressAsync(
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
        int status = (int)response.StatusCode;
        if (status != 200 || body.Length > MaximumBody)
        {
            return (status, null);
        }
        using var document = JsonDocument.Parse(
            body,
            new JsonDocumentOptions { MaxDepth = 8 }
        );
        JsonElement root = document.RootElement;
        string? address =
            root.ValueKind == JsonValueKind.Object
            && string.Equals(
                Text(root, "id"),
                objectId,
                StringComparison.OrdinalIgnoreCase
            )
                ? Text(root, "mail") ?? ""
                : null;
        return (status, address);
    }

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out JsonElement value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
