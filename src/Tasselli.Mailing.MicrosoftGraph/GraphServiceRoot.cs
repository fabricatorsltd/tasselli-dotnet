using System.Net;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>The one rule for a Graph address that a bearer token may go to.</summary>
internal static class GraphServiceRoot
{
    public static bool IsValid(Uri? root, bool allowUnencryptedLoopback) =>
        root is { IsAbsoluteUri: true }
        && root.UserInfo.Length == 0
        && root.Query.Length == 0
        && root.Fragment.Length == 0
        && root.AbsolutePath == "/v1.0/"
        && (
            root.Scheme == "https"
                && root.Host == "graph.microsoft.com"
                && root.IsDefaultPort
            || allowUnencryptedLoopback
                && root.Scheme == "http"
                && IPAddress.TryParse(root.Host, out IPAddress? address)
                && IPAddress.IsLoopback(address)
        );
}
