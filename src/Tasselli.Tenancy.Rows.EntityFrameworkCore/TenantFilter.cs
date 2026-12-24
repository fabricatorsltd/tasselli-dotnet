using System.Buffers;
using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Tasselli.Tenancy.Rows;

// What a tenant column is compared with. EF Core calls Text and Id with the
// context of a query each time the query runs, before anything is sent.
internal static class TenantFilter
{
    private const int MaximumLength = 128;

    private static readonly SearchValues<char> TextCharacters =
        SearchValues.Create("abcdefghijklmnopqrstuvwxyz0123456789-_.");

    internal static string Text(DbContext context) =>
        ToText(TenantContext.OfQuery(context));

    internal static Guid Id(DbContext context) =>
        ToId(TenantContext.OfQuery(context));

    /// <summary>The value of a tenant in a column of the given type.</summary>
    internal static object Value(IReadOnlyProperty column, string tenantId) =>
        column.ClrType == typeof(Guid) ? ToId(tenantId) : ToText(tenantId);

    /// <summary>Whether a row names no tenant yet.</summary>
    internal static bool IsEmpty(object? value) =>
        value is null or "" || value is Guid id && id == Guid.Empty;

    /// <summary>Whether a value of a row is one that a tenant can have.</summary>
    internal static bool IsAccepted(object? value) =>
        value is string text ? IsText(text) : !IsEmpty(value);

    /// <summary>Whether a filter of the final model is still the one of IsTenantOwned.</summary>
    internal static bool IsOwn(LambdaExpression? filter, string column) =>
        filter?.Body
            is BinaryExpression
            {
                NodeType: ExpressionType.Equal,
                Left: MethodCallExpression
                {
                    Arguments: [_, ConstantExpression { Value: string name }],
                },
                Right: MethodCallExpression { Method: var current },
            }
        && name == column
        && current.DeclaringType == typeof(TenantFilter);

    private static string ToText(string tenantId) =>
        IsText(tenantId)
            ? tenantId
            : throw new InvalidOperationException(
                "A text tenant column accepts ids of 1 to 128 lowercase ASCII letters, digits, '-', '_' and '.'; the current tenant has another id."
            );

    // Compared with its own text, because parsing also accepts uppercase
    // digits and spaces around the value.
    private static Guid ToId(string tenantId)
    {
        Span<char> text = stackalloc char[36];
        return
            Guid.TryParseExact(tenantId, "D", out Guid id)
            && id.TryFormat(text, out _, "D")
            && text.SequenceEqual(tenantId)
            ? id
            : throw new InvalidOperationException(
                "A Guid tenant column accepts ids in the lowercase 36-character form; the current tenant has another id."
            );
    }

    private static bool IsText(string text) =>
        text.Length is > 0 and <= MaximumLength
        && !text.AsSpan().ContainsAnyExcept(TextCharacters);
}
