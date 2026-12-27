using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Extensions.DependencyInjection;

namespace Tasselli.Authentication.AspNetCore;

// The endpoint metadata of RequireSignedCall.
internal sealed record SignedCallEndpoint(string[] Callers);

// Reads all endpoints at start, so that a new caller reaches only those that
// name it and nothing weakens the list.
internal static class SignedCallEndpointCheck
{
    public static void Run(
        IServiceProvider services,
        SignedCallReceiverOptions options
    )
    {
        HashSet<string> open = new(
            options.OpenPaths.Select(SignedCallOpenPath.PathOf),
            StringComparer.OrdinalIgnoreCase
        );
        using IServiceScope scope = services.CreateScope();
        IAuthorizationPolicyProvider policies =
            scope.ServiceProvider.GetRequiredService<IAuthorizationPolicyProvider>();
        List<string> faults = [];
        foreach (
            Endpoint endpoint in services
                .GetService<EndpointDataSource>()
                ?.Endpoints
                ?? []
        )
        {
            if (FaultOf(endpoint, options, open, policies) is { } fault)
            {
                faults.Add($"{endpoint.DisplayName ?? "An endpoint"} {fault}");
            }
        }
        if (faults.Count > 0)
        {
            throw new InvalidOperationException(
                "Signed calls cannot protect these endpoints. "
                    + string.Join(" ", faults)
            );
        }
    }

    private static string? FaultOf(
        Endpoint endpoint,
        SignedCallReceiverOptions options,
        HashSet<string> open,
        IAuthorizationPolicyProvider policies
    )
    {
        EndpointMetadataCollection metadata = endpoint.Metadata;
        bool isOpen =
            endpoint is RouteEndpoint route
            && LiteralPath(route.RoutePattern) is { } path
            && open.Contains(path);
        IReadOnlyList<SignedCallEndpoint> required =
            metadata.GetOrderedMetadata<SignedCallEndpoint>();
        if (required.Count == 0)
        {
            return isOpen
                ? null
                : "needs RequireSignedCall with its callers, or an entry in OpenPaths.";
        }
        if (required.Count > 1)
        {
            return "has RequireSignedCall twice: use it on the endpoint or on its group.";
        }
        string[] unknown =
        [
            .. required[0]
                .Callers.Where(caller =>
                    caller is null || !options.Callers.ContainsKey(caller)
                ),
        ];
        if (unknown.Length > 0)
        {
            return $"names the caller '{unknown[0]}', which Callers does not have.";
        }
        if (
            !isOpen
            && metadata.GetMetadata<IHostMetadata>() is { Hosts.Count: > 0 }
        )
        {
            return "has RequireHost, and no signature covers the host.";
        }
        if (metadata.GetMetadata<IAllowAnonymous>() is not null)
        {
            return "has AllowAnonymous, which switches RequireSignedCall off.";
        }
        // As the authorization middleware joins them for a request. It leaves
        // the default policy out next to another one, so that one is looked at
        // apart: what it asks for would be dropped without a word.
        AuthorizationPolicy? policy = AuthorizationPolicy
            .CombineAsync(
                policies,
                metadata.GetOrderedMetadata<IAuthorizeData>(),
                metadata.GetOrderedMetadata<AuthorizationPolicy>()
            )
            .GetAwaiter()
            .GetResult();
        AuthorizationPolicy standard = policies
            .GetDefaultPolicyAsync()
            .GetAwaiter()
            .GetResult();
        if (
            standard.Requirements.Any(requirement =>
                requirement is not DenyAnonymousAuthorizationRequirement
            )
        )
        {
            return "would not be checked against the default policy, which asks for more than a caller: give that policy a name and use it on the endpoint.";
        }
        return
            (policy?.AuthenticationSchemes ?? [])
                .Concat(standard.AuthenticationSchemes)
                .FirstOrDefault(scheme => scheme != SignedCallDefaults.Scheme)
                is { } other
            ? $"has a policy with the scheme {other}, its own or the default one, and a signed call stands alone."
            : null;
    }

    // Null for a pattern with a parameter: it also has targets that are not
    // open.
    private static string? LiteralPath(RoutePattern pattern) =>
        pattern.Parameters.Count > 0
            ? null
            : string.Join(
                '/',
                pattern.PathSegments.Select(segment =>
                    string.Concat(
                        segment
                            .Parts.OfType<RoutePatternLiteralPart>()
                            .Select(part => part.Content)
                    )
                )
            );
}
