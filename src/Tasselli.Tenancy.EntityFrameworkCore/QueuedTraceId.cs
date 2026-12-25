using System.Buffers;
using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Tasselli.Tenancy;

// The trace id of the request on a queued row, shared by the mail outbox, the
// notifications and the webhook messages. It is a shadow column with an index
// that exists only when the host makes the model call of its table. The mark
// tells it from a column of the same name that the host added.
internal static class QueuedTraceId
{
    public const string Column = "TraceId";
    public const int Length = 32;
    private const string Mark = "Tasselli:QueuedTraceId";

    private static readonly SearchValues<char> Hex = SearchValues.Create(
        "0123456789abcdef"
    );

    // The W3C trace id of the current activity, or null without one.
    public static string? Current() =>
        Activity.Current is { IdFormat: ActivityIdFormat.W3C } activity
        && activity.TraceId != default
            ? activity.TraceId.ToHexString()
            : null;

    public static ModelBuilder Map<T>(
        ModelBuilder modelBuilder,
        string call,
        string mappedBy
    )
        where T : class
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        IMutableEntityType entity = modelBuilder.Model.FindEntityType(typeof(T))
            ?? throw new InvalidOperationException(
                $"Call {mappedBy} before {call}."
            );
        if (entity.GetProperties().Any(Taken))
        {
            throw new InvalidOperationException(
                $"The table of {call} already has a {Column} column."
            );
        }
        modelBuilder.Entity<T>(builder =>
        {
            builder
                .Property<string?>(Column)
                .IsRequired(false)
                .HasMaxLength(Length)
                .IsUnicode(false)
                .HasAnnotation(Mark, true);
            builder.HasIndex(Column);
        });
        return modelBuilder;
    }

    public static bool IsMapped<T>(DbContext context)
        where T : class =>
        context
            .Model.FindEntityType(typeof(T))
            ?.FindProperty(Column)
            ?.FindAnnotation(Mark)
            is not null;

    public static void Require<T>(DbContext context, string call)
        where T : class
    {
        if (!IsMapped<T>(context))
        {
            throw new InvalidOperationException(
                $"The database does not map the trace id; call {call} in its context."
            );
        }
    }

    // Stores the id on a tracked row; anything but a W3C trace id is null.
    public static void Set<T>(DbContext context, T row, string? traceId)
        where T : class =>
        context.Entry(row).Property<string?>(Column).CurrentValue =
            traceId is { Length: Length }
            && !traceId.AsSpan().ContainsAnyExcept(Hex)
            && traceId.AsSpan().ContainsAnyExcept('0')
                ? traceId
                : null;

    private static bool Taken(IMutableProperty property) =>
        string.Equals(property.Name, Column, StringComparison.OrdinalIgnoreCase)
        || string.Equals(
            property.GetColumnName(),
            Column,
            StringComparison.OrdinalIgnoreCase
        );
}
