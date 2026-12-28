using System.Collections;
using System.Linq.Expressions;
using System.Reflection;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Persistence;

namespace Tasselli.Infrastructure.Persistence;

public sealed class EfBatchUpserter<TDbContext, TEntity, TKey> : IBatchUpserter<TEntity, TKey>
    where TDbContext : DbContext
    where TEntity : class
    where TKey : notnull
{
    private const string TenantProperty = "TenantId";

    private static readonly MethodInfo ContainsMethod =
        new Func<IEnumerable<TKey>, TKey, bool>(Enumerable.Contains)
            .Method
            .GetGenericMethodDefinition()
            .MakeGenericMethod(typeof(TKey));

    private static readonly MethodInfo PartPredicateMethod =
        typeof(EfBatchUpserter<TDbContext, TEntity, TKey>)
            .GetMethod(nameof(PartPredicate), BindingFlags.NonPublic | BindingFlags.Static)!;

    // The warning about a missing owner is written once.
    private static int _ownerAsked;

    private readonly IDbContextFactory<TDbContext> _dbContextFactory;
    private readonly IEfUpsertMap<TDbContext, TEntity, TKey> _map;
    private readonly ILogger<EfBatchUpserter<TDbContext, TEntity, TKey>> _logger;
    private readonly Func<TEntity, TKey> _keySelector;

    public EfBatchUpserter(
        IDbContextFactory<TDbContext> dbContextFactory,
        IEfUpsertMap<TDbContext, TEntity, TKey> map,
        ILogger<EfBatchUpserter<TDbContext, TEntity, TKey>> logger)
    {
        _dbContextFactory = dbContextFactory;
        _map = map;
        _logger = logger;
        _keySelector = _map.KeySelectorExpr.Compile();
    }

    public async Task UpsertBatchAsync(
        IReadOnlyCollection<TEntity> incoming,
        Expression<Func<TEntity, bool>>? scope,
        CancellationToken cancellationToken)
    {
        if (incoming.Count == 0)
        {
            return;
        }

        // Scope remains a mandatory caller-intent guard even though incoming
        // business keys drive the preload. This prevents accidental full-table
        // operations while allowing a date-drifted row to be found and updated.
        // It never narrows the rows: what keeps tenants apart is the key, and
        // the owner that the map names.
        if (scope is null)
        {
            throw new InvalidOperationException(
                $"UpsertBatchAsync for {typeof(TEntity).Name} requires a non-null scope.");
        }

        // Compared by reference, no stored row would match and every incoming
        // row would be inserted.
        if (ComparedByReference(_map.KeySelectorExpr.Body) is { } keyType)
        {
            throw new InvalidOperationException(
                $"The upsert key {keyType.Name} of {typeof(TEntity).Name} is compared by reference: use a record, a tuple, an anonymous type or a class that overrides Equals and GetHashCode.");
        }

        await using TDbContext dbContext = await _dbContextFactory.CreateDbContextAsync(cancellationToken);
        DbSet<TEntity> set = _map.DbSet(dbContext);
        AskForOwner(dbContext.Model);

        Expression<Func<TEntity, bool>> keyPredicate = _map.KeySelectorExpr.Body is NewExpression { Arguments.Count: > 1 } parts
            ? BuildPartsPredicate(parts, incoming)
            : BuildKeyPredicate(incoming.Select(_keySelector).Distinct().ToList());
        List<TEntity> existing = await set.Where(keyPredicate).ToListAsync(cancellationToken);

        var existingMap = existing
            .GroupBy(_keySelector)
#pragma warning disable RS0030 // A GroupBy group is never empty.
            .ToDictionary(static group => group.Key, static group => group.First());
#pragma warning restore RS0030

        Dictionary<TKey, TEntity> incomingMap = new(incoming.Count);
        foreach (TEntity entity in incoming)
        {
            TKey key = _keySelector(entity);
            if (incomingMap.TryGetValue(key, out TEntity? repeated))
            {
                RequireSameOwner(repeated, entity);
            }
            incomingMap[key] = entity;
        }
        foreach (TEntity stored in existing)
        {
            if (incomingMap.TryGetValue(_keySelector(stored), out TEntity? entity))
            {
                RequireSameOwner(stored, entity);
            }
        }

        foreach ((TKey key, TEntity entity) in incomingMap)
        {
            if (existingMap.TryGetValue(key, out TEntity? tracked))
            {
                EntityEntry<TEntity> entry = dbContext.Entry(tracked);

                // Ordering is load-bearing: copy source values first, then let
                // the consumer veto ownership-sensitive columns via OnUpdate.
                CopyUpdatableScalarValues(entry, entity);
                _map.OnUpdate?.Invoke(entry, entity);
            }
            else
            {
                set.Add(entity);
            }
        }

        int changes = await dbContext.SaveChangesAsync(cancellationToken);
        if (_logger.IsEnabled(LogLevel.Debug))
        {
            _logger.LogDebug(
                "Upserted {IncomingCount} {EntityName} rows with {ChangeCount} persisted changes.",
                incomingMap.Count,
                typeof(TEntity).Name,
                changes);
        }
    }

    // A working host does not stop: the key can hold the tenant in a way that
    // its expression does not show. IsTenantOwned needs no owner: its filter
    // finds the rows of the current tenant only.
    private void AskForOwner(IModel model)
    {
        if (_map.Owner is not null
            || model.FindEntityType(typeof(TEntity)) is not { } type
            // By name: this package does not reference the one of the rows.
            || type.GetRootType().FindAnnotation("Tasselli:TenantOwned") is not null
            || type.FindProperty(TenantProperty) is null
            || MemberSearch.Finds(_map.KeySelectorExpr.Body, TenantProperty)
            || Interlocked.Exchange(ref _ownerAsked, 1) != 0)
        {
            return;
        }
        _logger.LogWarning(
            "The upsert key of {EntityName} does not name its TenantId, and the map has no Owner: a batch can change the row of another tenant that has the same key. Put the tenant in the key and set Owner.",
            typeof(TEntity).Name);
    }

    // The key found the row, so a key without the owner reaches the rows of all.
    // An owner can be an array, such as a binary key.
    private void RequireSameOwner(TEntity row, TEntity incoming)
    {
        if (_map.Owner is { } owner
            && !StructuralComparisons.StructuralEqualityComparer.Equals(owner(row), owner(incoming)))
        {
            throw new InvalidOperationException(
                $"The upsert key of {typeof(TEntity).Name} matches a row of another owner. Put the owner in the key.");
        }
    }

    // The key, or a part of a key whose type compares its parts one by one. A
    // type with an Equals of its own answers for its parts itself.
    private static Type? ComparedByReference(Expression key)
    {
        Type type = key.Type;
        MethodInfo? equals = type.GetMethod(nameof(Equals), [typeof(object)]);
        if (type.IsClass && type != typeof(object) && equals?.DeclaringType == typeof(object))
        {
            return type;
        }
        MethodInfo? typed = type.GetMethod(nameof(Equals), [type]);
        bool byParts = typeof(ITuple).IsAssignableFrom(type)
            || type.IsDefined(typeof(CompilerGeneratedAttribute), false)
            || typed?.IsDefined(typeof(CompilerGeneratedAttribute), false) == true
            || equals?.DeclaringType == typeof(ValueType);
        return byParts && key is NewExpression parts
            ? parts.Arguments.Select(ComparedByReference).FirstOrDefault(static part => part is not null)
            : null;
    }

    internal Expression<Func<TEntity, bool>> BuildKeyPredicate(List<TKey> keys)
    {
        ParameterExpression parameter = _map.KeySelectorExpr.Parameters[0];
        Expression keyBody = _map.KeySelectorExpr.Body;
        var box = new KeyBox { Keys = keys };
        MemberExpression keysAccess = Expression.Field(Expression.Constant(box), nameof(KeyBox.Keys));
        MethodCallExpression contains = Expression.Call(ContainsMethod, keysAccess, keyBody);
        return Expression.Lambda<Func<TEntity, bool>>(contains, parameter);
    }

    // A key of several columns cannot be compared as one value in a query, so
    // each column is matched on its own. The rows of other combinations that
    // this also reads stay unchanged: rows are paired by the whole key.
    private Expression<Func<TEntity, bool>> BuildPartsPredicate(
        NewExpression key,
        IReadOnlyCollection<TEntity> incoming)
    {
        ParameterExpression parameter = _map.KeySelectorExpr.Parameters[0];
        Expression body = key.Arguments
            .Select(part => (Expression)PartPredicateMethod
                .MakeGenericMethod(part.Type)
                .Invoke(null, [part, parameter, incoming])!)
            .Aggregate(Expression.AndAlso);
        return Expression.Lambda<Func<TEntity, bool>>(body, parameter);
    }

    private static MethodCallExpression PartPredicate<TPart>(
        Expression part,
        ParameterExpression parameter,
        IReadOnlyCollection<TEntity> incoming)
    {
        Func<TEntity, TPart> read = Expression.Lambda<Func<TEntity, TPart>>(part, parameter).Compile();
        var box = new PartBox<TPart> { Values = incoming.Select(read).Distinct().ToList() };
        return Expression.Call(
            typeof(Enumerable),
            nameof(Enumerable.Contains),
            [typeof(TPart)],
            Expression.Field(Expression.Constant(box), nameof(PartBox<>.Values)),
            part);
    }

    private static void CopyUpdatableScalarValues(
        EntityEntry<TEntity> targetEntry,
        TEntity sourceEntity)
    {
        foreach (PropertyEntry property in targetEntry.Properties)
        {
            IProperty metadata = property.Metadata;

            // An incoming row says nothing about a shadow column, such as a
            // discriminator or a foreign key without a property.
            if (metadata.IsKey()
                || metadata.ValueGenerated != ValueGenerated.Never
                || metadata.IsShadowProperty())
            {
                continue;
            }

            object? value = metadata.PropertyInfo is { } member
                ? member.GetValue(sourceEntity)
                : metadata.FieldInfo!.GetValue(sourceEntity);
            if (metadata.GetAfterSaveBehavior() == PropertySaveBehavior.Save)
            {
                property.CurrentValue = value;
                property.IsModified = true;
            }
            // Read-only after the insert, such as the tenant of a row: EF Core
            // refuses the mark alone. An empty value names none, and a different
            // one stays for EF Core to refuse.
            else if (value is not "" && !Equals(value, metadata.Sentinel))
            {
                property.CurrentValue = value;
            }
        }
    }

    private sealed class MemberSearch(string name) : ExpressionVisitor
    {
        private bool _found;

        public static bool Finds(Expression key, string name)
        {
            var search = new MemberSearch(name);
            search.Visit(key);
            return search._found;
        }

        protected override Expression VisitMember(MemberExpression node)
        {
            _found |= node.Member.Name == name;
            return base.VisitMember(node);
        }
    }

    private sealed class KeyBox
    {
        public List<TKey> Keys = null!;
    }

    private sealed class PartBox<TPart>
    {
        public List<TPart> Values = null!;
    }
}
