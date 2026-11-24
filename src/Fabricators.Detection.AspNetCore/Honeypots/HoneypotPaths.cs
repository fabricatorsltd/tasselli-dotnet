using System.Collections.Immutable;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.AspNetCore.Routing.Template;

namespace Fabricators.Detection.AspNetCore.Honeypots;

// The configured paths: exact (trailing slash ignored) or a prefix ending in
// "*", compared case-insensitively.
internal sealed class HoneypotPaths
{
    private readonly Dictionary<string, string> _exact = new(
        StringComparer.OrdinalIgnoreCase
    );
    private readonly List<string> _prefixes = [];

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
                _prefixes.Add(path[..^1]);
            }
            else
            {
                _exact[Trim(path)] = path;
            }
        }
    }

    public bool IsEmpty => _exact.Count == 0 && _prefixes.Count == 0;

    // The configured entry the request path matches, or null.
    public string? Match(PathString path)
    {
        string value = path.Value ?? string.Empty;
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
    // catch-all endpoints (a catch-all first segment) are ignored: an unknown
    // path reaches them like any other.
    public void EnsureNoMappedEndpoint(IEnumerable<EndpointDataSource> sources)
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
                string? entry = Conflict(route.RoutePattern);
                if (entry is not null)
                {
                    throw new InvalidOperationException(
                        $"The honeypot path '{entry}' matches the mapped endpoint '{route.RoutePattern.RawText}'. Remove the endpoint or the honeypot path."
                    );
                }
            }
        }
    }

    private string? Conflict(RoutePattern pattern)
    {
        var matcher = new TemplateMatcher(
            TemplateParser.Parse(pattern.RawText ?? string.Empty),
            []
        );
        foreach ((string path, string entry) in _exact)
        {
            if (matcher.TryMatch(new PathString(path), []))
            {
                return entry;
            }
        }
        string raw = pattern.RawText ?? string.Empty;
        foreach (string prefix in _prefixes)
        {
            if (
                raw.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                || matcher.TryMatch(new PathString(prefix), [])
                || matcher.TryMatch(new PathString(prefix + "x"), [])
            )
            {
                return prefix + "*";
            }
        }
        return null;
    }

    private static bool IsCatchAll(RoutePattern pattern) =>
        pattern.PathSegments.Count > 0
        && pattern
            .PathSegments[0]
            .Parts.Any(part =>
                part is RoutePatternParameterPart { IsCatchAll: true }
            );

    private static string Trim(string path) =>
        path.Length > 1 ? path.TrimEnd('/') : path;
}
