using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Tasselli.Infrastructure.Notifications;

namespace Tasselli.Infrastructure.Mailing;

// Shared pieces of the mail stores. Annotations keep this package free of a
// relational EF dependency.
internal static class MailStoreParts
{
    public static readonly ValueConverter<long, DateTimeOffset> Ticks = new(
        ticks => new DateTimeOffset(ticks, TimeSpan.Zero),
        value => value.UtcTicks
    );

    public static void Table<T>(
        EntityTypeBuilder<T> builder,
        string? schema,
        string table
    )
        where T : class
    {
        if (string.IsNullOrWhiteSpace(table) || table.Length > 128)
        {
            throw new ArgumentException("Invalid table name.", nameof(table));
        }
        builder.HasAnnotation("Relational:TableName", table);
        builder.HasAnnotation("Relational:Schema", schema);
    }

    public static bool Maps<T>(DbContext context, string property)
        where T : class =>
        context.Model.FindEntityType(typeof(T))?.FindProperty(property)
            is not null;

    public static void RequireMapped<T>(DbContext context, string property)
        where T : class
    {
        if (!Maps<T>(context, property))
        {
            throw new ArgumentException(
                "The filter uses a column the host does not map: " + property
            );
        }
    }

    public static string? Bound<T>(
        DbContext context,
        string property,
        string? value
    )
        where T : class
    {
        IProperty? mapped = context
            .Model.FindEntityType(typeof(T))
            ?.FindProperty(property);
        return
            value is not null
            && mapped?.GetMaxLength() is { } length
            && value.Length > length
            ? value[..length]
            : value;
    }

    // Deletes rows older than the instant in batches without a collection
    // parameter: each pass finds the batch's last tick and deletes up to it.
    public static async Task<int> DeleteBeforeAsync<T, TTicks>(
        IQueryable<T> rows,
        Expression<Func<T, TTicks>> ticks,
        TTicks before,
        int batchSize,
        CancellationToken cancellationToken
    )
        where T : class
    {
        int total = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            IQueryable<T> older = rows.Where(Compare(ticks, before, false));
            TTicks[] edge = await older
                .OrderBy(ticks)
                .Skip(batchSize - 1)
                .Select(ticks)
                .Take(1)
                .ToArrayAsync(cancellationToken);
            int deleted =
                edge.Length == 0
                    ? await older.ExecuteDeleteAsync(cancellationToken)
                    : await older
                        .Where(Compare(ticks, edge[0], true))
                        .ExecuteDeleteAsync(cancellationToken);
            total += deleted;
            if (edge.Length == 0 || deleted == 0)
            {
                return total;
            }
        }
    }

    // Equality disjunction instead of a collection parameter, so every provider
    // translates it to plain parameters without JSON or array functions.
    public static Expression<Func<T, bool>> In<T, TValue>(
        Expression<Func<T, TValue>> property,
        IEnumerable<TValue> values
    )
    {
        Expression body = EfNotificationInbox
            .Padded(values.ToList())
            .Select(value =>
                (Expression)
                    Expression.Equal(
                        property.Body,
                        new Captured<TValue>(value).Expression()
                    )
            )
            .Aggregate(Expression.OrElse);
        return Expression.Lambda<Func<T, bool>>(body, property.Parameters);
    }

    private static Expression<Func<T, bool>> Compare<T, TTicks>(
        Expression<Func<T, TTicks>> ticks,
        TTicks value,
        bool inclusive
    )
    {
        Expression parameter = new Captured<TTicks>(value).Expression();
        return Expression.Lambda<Func<T, bool>>(
            inclusive
                ? Expression.LessThanOrEqual(ticks.Body, parameter)
                : Expression.LessThan(ticks.Body, parameter),
            ticks.Parameters
        );
    }

    private sealed class Captured<TValue>(TValue value)
    {
        public TValue Value { get; } = value;

        // A captured member, not a constant, so EF sends it as a parameter.
        public MemberExpression Expression() =>
            System.Linq.Expressions.Expression.Property(
                System.Linq.Expressions.Expression.Constant(this),
                nameof(Value)
            );
    }
}
