using System.Linq.Expressions;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Tasselli.Infrastructure.Notifications;

// The withdrawal key of a publication: a shadow column with an index that
// exists only when the host makes its model call. It holds a hash, so that two
// keys that differ only in case stay apart on every database and the index
// stays narrow. A withdrawn notification expired years before its creation: what
// leaves out what expired leaves it out, whatever the clock of the node says,
// and the purge still takes them in batches.
internal static class NotificationWithdrawal
{
    public const string Column = "WithdrawalKey";
    public const int Length = 64;
    private const long Before = 3650 * TimeSpan.TicksPerDay;
    private const string Mark = "Tasselli:WithdrawalKey";

    public static readonly Expression<Func<NotificationRecord, bool>> Live =
        row => row.ExpiresUtcTicks > row.CreatedUtcTicks;

    public static bool IsWithdrawn(NotificationRecord row) =>
        row.ExpiresUtcTicks <= row.CreatedUtcTicks;

    // Withdrawn on this context, and the host has not saved yet.
    public static bool IsUnsaved(EntityEntry<NotificationRecord> entry) =>
        entry.State == EntityState.Modified && IsWithdrawn(entry.Entity);

    public static ModelBuilder Map(ModelBuilder modelBuilder, string call)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        IMutableEntityType entity = modelBuilder.Model.FindEntityType(
            typeof(NotificationRecord)
        )
            ?? throw new InvalidOperationException(
                $"Call {nameof(NotificationModel.ApplyTasselliNotifications)} before {call}."
            );
        if (entity.GetProperties().Any(Taken))
        {
            throw new InvalidOperationException(
                $"The table of {call} already has a {Column} column."
            );
        }
        modelBuilder.Entity<NotificationRecord>(builder =>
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

    public static bool IsMapped(DbContext context) =>
        context
            .Model.FindEntityType(typeof(NotificationRecord))
            ?.FindProperty(Column)
            ?.FindAnnotation(Mark)
            is not null;

    public static void Require(DbContext context)
    {
        if (!IsMapped(context))
        {
            throw new InvalidOperationException(
                "The database does not map the withdrawal key; call ApplyTasselliNotificationWithdrawal in its context and generate the migration."
            );
        }
    }

    // No part can hold a line break, so the three never run together.
    public static string Hash(string scope, string publisherApp, string key) =>
        Convert.ToHexStringLower(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(scope + "\n" + publisherApp + "\n" + key)
            )
        );

    public static void Set(
        DbContext context,
        NotificationRecord row,
        string hash
    ) => context.Entry(row).Property<string?>(Column).CurrentValue = hash;

    // Takes back what was added with the key and not saved yet.
    public static int Discard(DbContext context, string hash)
    {
        EntityEntry<NotificationRecord>[] added =
        [
            .. context
                .ChangeTracker.Entries<NotificationRecord>()
                .Where(entry =>
                    entry.State == EntityState.Added
                    && entry.Property<string?>(Column).CurrentValue == hash
                ),
        ];
        foreach (EntityEntry<NotificationRecord> entry in added)
        {
            Guid id = entry.Entity.Id;
            Detach<NotificationTextRecord>(context, row =>
                row.NotificationId == id
            );
            Detach<NotificationMentionRecord>(context, row =>
                row.NotificationId == id
            );
            Detach<NotificationDeliveryRecord>(context, row =>
                row.NotificationId == id
            );
            entry.State = EntityState.Detached;
        }
        return added.Length;
    }

    // The source key goes too: it is free again for a new publication.
    public static void End(DbContext context, NotificationRecord row)
    {
        EntityEntry<NotificationRecord> entry = context.Entry(row);
        entry.Property(item => item.ExpiresUtcTicks).CurrentValue =
            row.CreatedUtcTicks - Before;
        entry.Property(item => item.SourceKey).CurrentValue =
            "withdrawn-" + Guid.NewGuid().ToString("N");
    }

    private static void Detach<T>(DbContext context, Func<T, bool> of)
        where T : class
    {
        foreach (
            EntityEntry<T> entry in context
                .ChangeTracker.Entries<T>()
                .Where(entry => of(entry.Entity))
                .ToArray()
        )
        {
            entry.State = EntityState.Detached;
        }
    }

    private static bool Taken(IMutableProperty property) =>
        string.Equals(property.Name, Column, StringComparison.OrdinalIgnoreCase)
        || string.Equals(
            property.GetColumnName(),
            Column,
            StringComparison.OrdinalIgnoreCase
        );
}
