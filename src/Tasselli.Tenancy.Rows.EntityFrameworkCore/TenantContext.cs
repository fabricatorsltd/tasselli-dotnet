using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy.Rows;

// What the rows remember of a context: whom it serves. The rows it tracks are
// returned without a check, so it never serves a second tenant. A pooled
// context starts again with each lease, which EF Core numbers in ContextId.
internal sealed class TenantContext
{
    private static readonly ConditionalWeakTable<
        DbContext,
        TenantContext
    > Contexts = [];

    private DbContextId _lease;
    private bool _serves;
    private bool _saves; // Its options check the saves, or refuse them.
    private string? _tenantId;

    /// <summary>Whether the running save turned the automatic change detection off.</summary>
    internal bool DetectionIsOff { get; set; }

    internal static TenantContext Of(DbContext context)
    {
        TenantContext known = Contexts.GetOrCreateValue(context);
        DbContextId lease = context.ContextId;
        if (known._lease != lease)
        {
            known._lease = lease;
            known._serves = false;
            known._saves = false;
            known._tenantId = null;
            known.DetectionIsOff = false;
        }
        return known;
    }

    /// <summary>The tenant of a query that the filter applies to.</summary>
    internal static string OfQuery(DbContext context)
    {
        TenantFrame frame = TenantFrame.Current
            ?? throw new TenantRequiredException();
        string tenantId = frame.TenantId
            ?? throw new InvalidOperationException(
                "A query in the work across tenants names the filter it ignores: IgnoreQueryFilters([TenantRows.FilterName])."
            );
        TenantContext known = Of(context);
        if (!known._saves)
        {
            TenantRowsRules.CheckSaves(context);
            known._saves = true;
        }
        known.Serve(tenantId);
        return tenantId;
    }

    /// <summary>The tenant of a save that writes rows of a tenant; null in the work across tenants.</summary>
    internal string? OfSave()
    {
        TenantFrame frame = TenantFrame.Current
            ?? throw new TenantRequiredException();
        Serve(frame.TenantId);
        return frame.TenantId;
    }

    private void Serve(string? tenantId)
    {
        if (!_serves)
        {
            _serves = true;
            _tenantId = tenantId;
        }
        else if (!string.Equals(_tenantId, tenantId, StringComparison.Ordinal))
        {
            throw new TenantRowException(
                "A context serves one tenant, or the work across tenants, and this one already served another. Create a new context inside each tenant."
            );
        }
    }
}
