using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Tenancy.Rows;

/// <summary>
/// Declares, in OnModelCreating, which entities belong to a tenant and which
/// ones all tenants share. AddTasselliTenantRows adds the check of the saves
/// and refuses to start while an entity is neither. EF Core refuses to compile
/// a model with a query filter, and the code it writes for a precompiled query
/// of these entities does not build.
/// </summary>
public static class TenantRows
{
    /// <summary>
    /// The name of the query filter that IsTenantOwned adds, for
    /// IgnoreQueryFilters in the work across tenants. IgnoreQueryFilters acts
    /// on the whole query, also from a subquery, and without names it removes
    /// the tenant filter too: always name the filters. With this one ignored,
    /// ExecuteUpdate and ExecuteDelete reach the rows of every tenant.
    /// </summary>
    public const string FilterName = "tasselli.tenant";

    // Strings, because migration snapshots write annotations as C# literals.
    private const string OwnedAnnotation = "Tasselli:TenantOwned";
    private const string SharedAnnotation = "Tasselli:TenantShared";

    /// <summary>
    /// Every row belongs to the tenant named in a text column. Queries return
    /// the rows of the current tenant and throw TenantRequiredException
    /// without one. A compiled query keeps the tenant of the moment it is
    /// called, also when its rows are read later. The column accepts ids of 1
    /// to 128 lowercase ASCII letters, digits, '-', '_' and '.', because some
    /// databases compare text without regard to case or trailing spaces; with
    /// any other tenant a query or a save throws InvalidOperationException.
    /// The column becomes a concurrency token that no save changes after the
    /// insert; ExecuteUpdate still can. A row that claims the current tenant
    /// while the stored one belongs to another matches nothing, and the save
    /// fails with DbUpdateConcurrencyException, as if somebody had deleted it.
    /// Do not answer that conflict with Reload or GetDatabaseValues, which
    /// read the row of the other tenant without the filter. Declare the root
    /// of a hierarchy; its derived types and EF Core owned types follow it. An
    /// entity with a query filter of its own gives that filter a name.
    /// </summary>
    /// <param name="entity">The entity.</param>
    /// <param name="context">The context whose model is being built: this.</param>
    /// <param name="tenant">
    /// The property with the tenant id, or EF.Property for a shadow property
    /// or a join entity without a class. A row that the context did not load
    /// does not carry a shadow value: set it through Entry before Update.
    /// </param>
    public static EntityTypeBuilder<T> IsTenantOwned<T>(
        this EntityTypeBuilder<T> entity,
        DbContext context,
        Expression<Func<T, string>> tenant
    )
        where T : class => Own(entity, context, tenant, TenantFilter.Text);

    /// <summary>
    /// Every row belongs to the tenant named in a Guid column, which accepts
    /// tenant ids in the lowercase 36-character form. Everything else is as
    /// with a text column.
    /// </summary>
    /// <param name="entity">The entity.</param>
    /// <param name="context">The context whose model is being built: this.</param>
    /// <param name="tenant">
    /// The property with the tenant id, or EF.Property for a shadow property
    /// or a join entity without a class. A row that the context did not load
    /// does not carry a shadow value: set it through Entry before Update.
    /// </param>
    public static EntityTypeBuilder<T> IsTenantOwned<T>(
        this EntityTypeBuilder<T> entity,
        DbContext context,
        Expression<Func<T, Guid>> tenant
    )
        where T : class => Own(entity, context, tenant, TenantFilter.Id);

    /// <summary>The rows belong to no tenant, and every tenant reads and changes them.</summary>
    public static EntityTypeBuilder<T> IsSharedByTenants<T>(
        this EntityTypeBuilder<T> entity
    )
        where T : class
    {
        ArgumentNullException.ThrowIfNull(entity);
        Declare(entity.Metadata, SharedAnnotation, "true", OwnedAnnotation);
        return entity;
    }

    /// <summary>The entity that a type follows: the root of its hierarchy, and for an EF Core owned type that of its owner.</summary>
    internal static IEntityType Root(IEntityType type)
    {
        while (type.FindOwnership() is { } ownership)
        {
            type = ownership.PrincipalEntityType;
        }
        return type.GetRootType();
    }

    /// <summary>The property IsTenantOwned named on a root entity; null when it does not belong to a tenant.</summary>
    internal static string? Column(IReadOnlyEntityType root) =>
        root.FindAnnotation(OwnedAnnotation)?.Value as string;

    internal static bool IsShared(IReadOnlyEntityType root) =>
        root.FindAnnotation(SharedAnnotation) is not null;

    private static EntityTypeBuilder<T> Own<T, TColumn>(
        EntityTypeBuilder<T> entity,
        DbContext context,
        Expression<Func<T, TColumn>> tenant,
        Func<DbContext, TColumn> current
    )
        where T : class
    {
        ArgumentNullException.ThrowIfNull(entity);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(tenant);
        PropertyBuilder<TColumn> column = Property(entity, tenant)
            .IsConcurrencyToken()
            // A key that starts with, or is, the tenant would get a new Guid.
            .ValueGeneratedNever();
        column.Metadata.SetAfterSaveBehavior(PropertySaveBehavior.Throw);
        Declare(
            entity.Metadata,
            OwnedAnnotation,
            column.Metadata.Name,
            SharedAnnotation
        );
        ParameterExpression row = Expression.Parameter(typeof(T), "row");
        return entity.HasQueryFilter(
            FilterName,
            Expression.Lambda<Func<T, bool>>(
                Expression.Equal(
                    Expression.Call(
                        typeof(EF),
                        nameof(EF.Property),
                        [typeof(TColumn)],
                        row,
                        Expression.Constant(column.Metadata.Name)
                    ),
                    // EF Core puts the context of the running query in the
                    // place of every DbContext expression of a filter and
                    // calls the method on each execution, so the tenant is a
                    // parameter. A null instead of the context that builds the
                    // model keeps that one out of the model cache.
                    Expression.Call(
                        current.Method,
                        Expression.Constant(null, typeof(DbContext))
                    )
                ),
                row
            )
        );
    }

    private static PropertyBuilder<TColumn> Property<T, TColumn>(
        EntityTypeBuilder<T> entity,
        Expression<Func<T, TColumn>> tenant
    )
        where T : class =>
        tenant.Body
            is MethodCallExpression
            {
                Method: { Name: nameof(EF.Property) } method,
                Arguments: [_, ConstantExpression { Value: string name }],
            }
        && method.DeclaringType == typeof(EF)
            ? entity.Property<TColumn>(name)
            : entity.Property(tenant);

    private static void Declare(
        IMutableEntityType entity,
        string annotation,
        string value,
        string other
    )
    {
        if (entity.FindAnnotation(other) is not null)
        {
            throw new InvalidOperationException(
                entity.DisplayName()
                    + " is declared with both IsTenantOwned and IsSharedByTenants."
            );
        }
        entity.SetAnnotation(annotation, value);
    }
}
