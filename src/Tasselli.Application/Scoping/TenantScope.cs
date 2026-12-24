namespace Tasselli.Application.Scoping;

/// <summary>
/// The tenant of the running operation. It follows the async flow into
/// singleton services and child service scopes, and ends with the work it was
/// opened for: anything started inside and still running afterwards has no
/// tenant, not the last one. AddTasselliTenantScope registers it as a
/// singleton.
/// </summary>
public interface ITenantScope
{
    /// <summary>The tenant of the running operation; null outside one.</summary>
    string? Current { get; }

    /// <summary>
    /// Runs work inside a tenant. Trusted: the caller has authorized it, so in
    /// a request call HttpContext.RunInTasselliTenantAsync, which asks whether
    /// the person may use the tenant. Await it: the tenant ends with work and
    /// not with the request, so a call that a handler starts and does not await
    /// keeps its tenant after the answer. A tenant id has 1 to 128 characters,
    /// is not blank and has no control characters, and is compared exactly.
    /// Entering the same tenant again is allowed; entering another one from
    /// inside a tenant throws InvalidOperationException, and so does a call
    /// while the flow of the execution context is suppressed, because the work
    /// would lose the tenant.
    /// </summary>
    Task RunAsync(
        string tenantId,
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    );
}

// The scope of a host without a catalog of tenants: entering a tenant opens
// and checks nothing. Registered with TryAddSingleton by every package that
// needs a scope.
internal sealed class TenantScope : ITenantScope
{
    public string? Current => TenantFrame.Current?.TenantId;

    public Task RunAsync(
        string tenantId,
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    ) => TenantFrame.RunAsync(tenantId, work, cancellationToken);
}

// The rule every tenant id is held to: the limit of a session context id.
internal static class TenantIds
{
    internal const int MaximumLength = 128;

    internal static bool IsValid(string? tenantId) =>
        tenantId is { Length: > 0 and <= MaximumLength }
        && !string.IsNullOrWhiteSpace(tenantId)
        && !tenantId.Any(char.IsControl);
}
