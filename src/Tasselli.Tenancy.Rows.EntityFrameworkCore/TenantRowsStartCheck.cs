using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Tasselli.Tenancy.Rows;

// Stops the start while the model or the options of the context leave rows of
// a tenant unprotected. It builds the model and opens no connection.
internal sealed class TenantRowsStartCheck<TContext>(
    IServiceScopeFactory scopes
) : IHostedLifecycleService
    where TContext : DbContext
{
    public async Task StartingAsync(CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        TContext context = scope.ServiceProvider.GetRequiredService<TContext>();
        TenantRowsRules.CheckInterceptors(context);
        TenantRowsRules.CheckModel(context.Model);
    }

    public Task StartAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;
}

internal static class TenantRowsRules
{
    // The assemblies of the types that Tasselli maps to its own tables. Their
    // stores name the scope in each call and their background work runs with
    // no tenant, so a host does not declare them. A type of any other
    // assembly has to be declared.
    internal static readonly HashSet<string> Tables =
    [
        "Tasselli.Application",
        "Tasselli.Auditing.EntityFrameworkCore",
        "Tasselli.Authentication.EntityFrameworkCore",
        "Tasselli.Detection.EntityFrameworkCore",
        "Tasselli.Infrastructure",
        "Tasselli.Push.EntityFrameworkCore",
        "Tasselli.Recovery.EntityFrameworkCore",
        "Tasselli.Tenancy.Catalog.EntityFrameworkCore",
        "Tasselli.Tenancy.EntityFrameworkCore",
        "Tasselli.Webhooks.EntityFrameworkCore",
        "Tasselli.Workflows.EntityFrameworkCore",
    ];

    // By name: this package does not reference the audit trail.
    private const string AuditInterceptor =
        "Tasselli.Auditing.EntityFrameworkCore.TasselliAuditSaveChangesInterceptor";

    internal static void CheckInterceptors(DbContext context)
    {
        List<IInterceptor> saves = Saves(context);
        int stamp = saves.IndexOf(TenantRowStamp.Instance);
        int audit = saves.FindIndex(interceptor =>
            interceptor.GetType().FullName == AuditInterceptor
        );
        if (
            stamp < 0
            || audit >= 0 && audit < stamp
            || saves[^1] != TenantRowCheck.Instance
        )
        {
            throw new InvalidOperationException(
                "The check of tenant rows does not run around the other save interceptors of "
                    + context.GetType().Name
                    + ". Call AddTasselliTenantRows after every registration that adds one, and add none in OnConfiguring or in options built by hand."
            );
        }
    }

    // The filter alone would make a context look protected. Asked by the
    // first query, because design-time tools build the model without it.
    internal static void CheckSaves(DbContext context)
    {
        List<IInterceptor> saves = Saves(context);
        if (
            !saves.Contains(TenantRowCheck.Instance)
            && !saves.Contains(TenantRowRefusal.Instance)
        )
        {
            throw new InvalidOperationException(
                context.GetType().Name
                    + " filters the rows of a tenant and does not check its saves. Call AddTasselliTenantRows for it, or UseTasselliReadOnlyTenantRows on the options of a context that only reads."
            );
        }
    }

    internal static void CheckModel(IModel model)
    {
        List<IEntityType> types = [.. model.GetEntityTypes()];
        // The tables with the column that a save compares.
        var protectedTables = new HashSet<ITable>();
        var undeclared = new List<string>();
        foreach (IEntityType root in types)
        {
            if (TenantRows.Root(root) != root)
            {
                continue;
            }
            if (TenantRows.Column(root) is { } column)
            {
                IProperty tenant = Tenant(root, column);
                protectedTables.UnionWith(
                    tenant
                        .GetTableColumnMappings()
                        .Select(mapping => mapping.TableMapping.Table)
                );
            }
            else if (!TenantRows.IsShared(root) && !IsTasselli(root))
            {
                undeclared.Add(root.DisplayName());
            }
        }
        if (undeclared.Count > 0)
        {
            throw new InvalidOperationException(
                "Declare with IsTenantOwned or IsSharedByTenants: "
                    + string.Join(", ", undeclared)
                    + "."
            );
        }
        foreach (IEntityType type in types)
        {
            CheckTables(type, protectedTables);
        }
    }

    private static List<IInterceptor> Saves(DbContext context) =>
        [
            .. context
                .GetService<IDbContextOptions>()
                .FindExtension<CoreOptionsExtension>()
                ?.Interceptors?.Where(interceptor =>
                    interceptor is ISaveChangesInterceptor
                )
                ?? [],
        ];

    // Configuration after IsTenantOwned can take back what it set.
    private static IProperty Tenant(IEntityType root, string column) =>
        root.FindProperty(column) is { IsConcurrencyToken: true } tenant
        && tenant.GetBeforeSaveBehavior() == PropertySaveBehavior.Save
        && tenant.GetAfterSaveBehavior() == PropertySaveBehavior.Throw
        && TenantFilter.IsOwn(
            root.FindDeclaredQueryFilter(TenantRows.FilterName)?.Expression,
            column
        )
            ? tenant
            : throw new InvalidOperationException(
                root.DisplayName()
                    + " lost its tenant filter, or its tenant column is no longer a concurrency token that every insert writes and no save changes: something configures them after IsTenantOwned."
            );

    // The save check trusts the tenant a row names, because the database
    // compares it too. That needs the column in the statement of every table.
    private static void CheckTables(
        IEntityType type,
        HashSet<ITable> protectedTables
    )
    {
        bool owned = TenantRows.Column(TenantRows.Root(type)) is not null;
        if (
            owned
            && (
                type.GetInsertStoredProcedure()
                ?? type.GetUpdateStoredProcedure()
                ?? type.GetDeleteStoredProcedure()
            )
                is not null
        )
        {
            throw new InvalidOperationException(
                "A stored procedure saves "
                    + type.DisplayName()
                    + ", and nothing shows whether it compares the tenant."
            );
        }
        foreach (ITableMapping mapping in type.GetTableMappings())
        {
            if (owned != protectedTables.Contains(mapping.Table))
            {
                throw new InvalidOperationException(
                    owned
                        ? type.DisplayName()
                            + " belongs to a tenant, and its table "
                            + mapping.Table.Name
                            + " has no tenant column. Map that part as an entity with a tenant column of its own, not as an owned type in its own table, a split entity or table-per-type inheritance."
                        : type.DisplayName()
                            + " does not belong to a tenant, and its table "
                            + mapping.Table.Name
                            + " holds rows of tenants."
                );
            }
        }
    }

    private static bool IsTasselli(IEntityType root) =>
        root.ClrType.Assembly.GetName().Name is { } assembly
        && Tables.Contains(assembly);
}
