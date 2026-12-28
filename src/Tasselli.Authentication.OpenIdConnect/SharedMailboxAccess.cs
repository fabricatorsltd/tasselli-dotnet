using System.Net.Http.Headers;

namespace Tasselli.Authentication.OpenIdConnect;

// Whether the person can open a shared mailbox. Microsoft gives the permission
// for shared mailboxes without looking at any of them, so one is asked for. It
// proves reading alone: no request proves the right to send.
internal static class SharedMailboxAccess
{
    // The status of the answer; null when there was none. The address was
    // checked with the request and comes from the state of the flow.
    internal static async Task<int?> StatusAsync(
        FixedRevocationTransport transport,
        string accessToken,
        string sharedMailbox,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            new Uri(
                "https://graph.microsoft.com/v1.0/users/"
                    + Uri.EscapeDataString(sharedMailbox)
                    + "/mailFolders/inbox?$select=id"
            )
        );
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            accessToken
        );
        try
        {
            using HttpResponseMessage response = await transport
                .Graph()
                .SendAsync(request, cancellationToken);
            return (int)response.StatusCode;
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            // A timeout, a network failure or a refused redirect.
            return null;
        }
    }
}
