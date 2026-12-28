using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.SignalR;
using Tasselli.Kernel.Security;

namespace Tasselli.Kernel.AspNetCore;

// The mark of RevocableCredentials for a scheme that reads the request. It is
// made while the server still has the whole request: the one a hub keeps for
// long polling has no route values and no client certificate.
internal static class RevocableCredentialMark
{
    internal static void Set(
        HttpContext http,
        string scheme,
        ClaimsPrincipal principal,
        DateTimeOffset? expiresAt
    )
    {
        // Only a hub outlives its request. Without an endpoint the routing
        // comes later, so it can still be one.
        if (
            http.GetEndpoint() is { } endpoint
            && endpoint.Metadata.GetMetadata<HubMetadata>() is null
        )
        {
            return;
        }
        RevocableCredentials.Add(
            http.Items,
            new(
                scheme,
                [
                    .. principal
                        .Identities.Select(identity =>
                            identity.AuthenticationType
                        )
                        .OfType<string>(),
                ],
                [.. Features(http)],
                expiresAt
            )
        );
    }

    private static IEnumerable<KeyValuePair<Type, object>> Features(
        HttpContext http
    )
    {
        if (http.Features.Get<BffClientIpFeature>() is { } address)
        {
            yield return new(typeof(BffClientIpFeature), address);
        }
        if (http.Request.RouteValues.Count > 0)
        {
            // A copy: the server uses its own again for another request.
            yield return new(
                typeof(IRouteValuesFeature),
                new RouteValuesFeature
                {
                    RouteValues = new RouteValueDictionary(
                        http.Request.RouteValues
                    ),
                }
            );
        }
        if (
            http.Features.Get<ITlsConnectionFeature>()?.ClientCertificate is
            { } certificate
        )
        {
            yield return new(
                typeof(ITlsConnectionFeature),
                new TlsConnectionFeature { ClientCertificate = certificate }
            );
        }
    }
}
