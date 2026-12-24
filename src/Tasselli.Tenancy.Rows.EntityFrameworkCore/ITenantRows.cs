using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy.Rows;

/// <summary>The work that is meant for the rows of every tenant, such as a retention job. AddTasselliTenantRows registers it as a singleton.</summary>
public interface ITenantRows
{
    /// <summary>
    /// Lets work save rows of several tenants. Trusted: the caller has
    /// authorized it. Each query names the filter it ignores, with
    /// IgnoreQueryFilters([TenantRows.FilterName]), and one that does not
    /// throws InvalidOperationException. A row keeps its tenant and a new one
    /// names it. It cannot start inside a tenant and no tenant can be entered
    /// from inside it. The permission ends with work. It guards the saves of
    /// tracked rows, not ExecuteUpdate and ExecuteDelete, which reach every
    /// tenant wherever a query ignores the filter. Use a context created
    /// inside: one that served a tenant throws TenantRowException.
    /// </summary>
    Task RunAcrossTenantsAsync(
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    );
}

internal sealed class TenantRowsAcross : ITenantRows
{
    public Task RunAcrossTenantsAsync(
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    ) => TenantFrame.RunAcrossAsync(work, cancellationToken);
}
