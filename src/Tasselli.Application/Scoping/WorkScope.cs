using System.Security.Claims;

namespace Tasselli.Application.Scoping;

/// <summary>
/// The tenant, company and app the person is working in, from trusted
/// server-side context. Search and usage memory share it, so an item recorded
/// under one scope is never read under another.
/// </summary>
public sealed record WorkScope(string Tenant, string Company, string App)
{
    public override string ToString() => "[work scope]";
}

/// <summary>
/// The caller's tenant, company and app from trusted context, never from the
/// request.
/// </summary>
public interface IWorkScopeSource
{
    /// <summary>The caller's tenant, company and app; null refuses.</summary>
    ValueTask<WorkScope?> ResolveAsync(
        ClaimsPrincipal user,
        CancellationToken cancellationToken
    );
}

/// <summary>Grammar of work scope segments.</summary>
public static class WorkScopes
{
    /// <summary>The longest tenant, company or app segment; the CacheScope segment cap.</summary>
    public const int MaximumSegmentLength = 200;

    /// <summary>Tenant, company and app of 1 to 200 characters, not blank, without control characters.</summary>
    public static bool IsValid(WorkScope? scope) =>
        scope is not null
        && IsSegment(scope.Tenant)
        && IsSegment(scope.Company)
        && IsSegment(scope.App);

    /// <summary>1 to 200 characters, not blank, without control characters.</summary>
    public static bool IsSegment(string? value) =>
        value is { Length: > 0 and <= MaximumSegmentLength }
        && !string.IsNullOrWhiteSpace(value)
        && !value.Any(char.IsControl);
}
