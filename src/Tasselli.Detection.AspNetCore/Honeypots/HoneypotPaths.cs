using System.Collections.Immutable;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.AspNetCore.Routing.Template;

namespace Tasselli.Detection.AspNetCore.Honeypots;

// The configured paths: exact (trailing slash ignored) or a prefix ending in
// "*", compared case-insensitively. A run of slashes counts as one, in the
// configured paths and in the request path alike, and an encoded slash
// ("%2F", which the server leaves encoded in the path) counts as a slash.
internal sealed class HoneypotPaths
{
    private readonly Dictionary<string, string> _exact = new(
        StringComparer.OrdinalIgnoreCase
    );
    private readonly List<string> _prefixes = [];

    public bool IsEmpty => _exact.Count == 0 && _prefixes.Count == 0;

    public HoneypotPaths(ImmutableArray<string> paths)
    {
        if (paths.IsDefaultOrEmpty)
        {
            return;
        }
        foreach (string path in paths)
        {
            if (string.IsNullOrWhiteSpace(path) || path[0] != '/')
            {
                throw new ArgumentException(
                    "Honeypot paths must start with '/'.",
                    nameof(paths)
                );
            }
            if (path[^1] == '*')
            {
                _prefixes.Add(Collapse(path[..^1]));
            }
            else
            {
                _exact[Trim(Collapse(path))] = path;
            }
        }
    }

    // The configured entry the request path matches, or null.
    public string? Match(PathString path)
    {
        string value = Collapse(path.Value ?? string.Empty);
        if (_exact.TryGetValue(Trim(value), out string? exact))
        {
            return exact;
        }
        foreach (string prefix in _prefixes)
        {
            if (value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return prefix + "*";
            }
        }
        return null;
    }

    // Throws when a mapped endpoint answers a honeypot path. Fallback and
    // catch-all endpoints (a catch-all parameter preceded only by parameter
    // segments) are ignored: an unknown path reaches them like any other.
    // A parameter constraint is evaluated with the resolved constraint; a
    // constraint that cannot be resolved or evaluated counts as not matching.
    public void EnsureNoMappedEndpoint(
        IEnumerable<EndpointDataSource> sources,
        IInlineConstraintResolver? constraints = null
    )
    {
        foreach (EndpointDataSource source in sources)
        {
            foreach (Endpoint endpoint in source.Endpoints)
            {
                if (
                    endpoint is not RouteEndpoint route
                    || IsCatchAll(route.RoutePattern)
                )
                {
                    continue;
                }
                string? entry = Conflict(route.RoutePattern, constraints);
                if (entry is not null)
                {
                    throw new InvalidOperationException(
                        $"The honeypot path '{entry}' matches the mapped endpoint '{route.RoutePattern.RawText}'. Remove the endpoint or the honeypot path."
                    );
                }
            }
        }
    }

    private string? Conflict(
        RoutePattern pattern,
        IInlineConstraintResolver? constraints
    )
    {
        var matcher = new TemplateMatcher(
            new RouteTemplate(pattern),
            new RouteValueDictionary(pattern.Defaults)
        );
        foreach ((string path, string entry) in _exact)
        {
            if (Matches(pattern, matcher, path, constraints))
            {
                return entry;
            }
        }
        string literal = LiteralLead(pattern);
        foreach (string prefix in _prefixes)
        {
            if (
                literal.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                || Matches(pattern, matcher, prefix, constraints)
                || Matches(pattern, matcher, prefix + "x", constraints)
            )
            {
                return prefix + "*";
            }
        }
        return null;
    }

    private static bool Matches(
        RoutePattern pattern,
        TemplateMatcher matcher,
        string path,
        IInlineConstraintResolver? constraints
    )
    {
        var values = new RouteValueDictionary();
        if (!matcher.TryMatch(new PathString(path), values))
        {
            return false;
        }
        foreach (RoutePatternParameterPart parameter in pattern.Parameters)
        {
            // An optional parameter left out of the path has nothing to check.
            if (parameter.IsOptional && !values.ContainsKey(parameter.Name))
            {
                continue;
            }
            foreach (
                RoutePatternParameterPolicyReference policy in parameter.ParameterPolicies
            )
            {
                IRouteConstraint? constraint =
                    policy.ParameterPolicy as IRouteConstraint
                    ?? (
                        policy.Content is { } content
                            ? constraints?.ResolveConstraint(content)
                            : null
                    );
                try
                {
                    if (
                        constraint is null
                        || !constraint.Match(
                            null,
                            null,
                            parameter.Name,
                            values,
                            RouteDirection.IncomingRequest
                        )
                    )
                    {
                        return false;
                    }
                }
                catch (Exception exception)
                    when (exception is not OutOfMemoryException)
                {
                    return false;
                }
            }
        }
        return true;
    }

    // The leading literal segments of the pattern, as a path.
    private static string LiteralLead(RoutePattern pattern)
    {
        var lead = new StringBuilder();
        foreach (RoutePatternPathSegment segment in pattern.PathSegments)
        {
            if (segment.Parts.Any(part => part is not RoutePatternLiteralPart))
            {
                break;
            }
            lead.Append('/')
                .Append(
                    string.Concat(
                        segment
                            .Parts.Cast<RoutePatternLiteralPart>()
                            .Select(p => p.Content)
                    )
                );
        }
        return lead.ToString();
    }

    private static bool IsCatchAll(RoutePattern pattern)
    {
        foreach (RoutePatternPathSegment segment in pattern.PathSegments)
        {
            if (
                segment.Parts.Any(part =>
                    part is RoutePatternParameterPart { IsCatchAll: true }
                )
            )
            {
                return true;
            }
            if (
                segment.Parts.Any(part => part is not RoutePatternParameterPart)
            )
            {
                return false;
            }
        }
        return false;
    }

    private static string Trim(string path) =>
        path.Length > 1 ? path.TrimEnd('/') : path;

    // Allocates only for a path that holds "//" or "%".
    private static string Collapse(string path)
    {
        if (path.Contains('%', StringComparison.Ordinal))
        {
            path = path.Replace("%2F", "/", StringComparison.OrdinalIgnoreCase);
        }
        if (!path.Contains("//", StringComparison.Ordinal))
        {
            return path;
        }
        var collapsed = new StringBuilder(path.Length);
        foreach (char c in path)
        {
            if (c != '/' || collapsed.Length == 0 || collapsed[^1] != '/')
            {
                collapsed.Append(c);
            }
        }
        return collapsed.ToString();
    }
}
