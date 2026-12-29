using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Infrastructure.Calendars;

// The calendar that Tasselli created for one connection, or the reservation of
// the one it is creating.
internal sealed class CalendarPublicationRecord
{
    // That of the consent of the connection.
    public string KeyHash { get; set; } = "";
    public string ConnectionId { get; set; } = "";

    // A concurrency token: random, so that a completion that comes late never
    // finds its version again, also after an erasure and a new reservation.
    public Guid Version { get; set; }

    // Of the consent it was reserved with.
    public string ProviderId { get; set; } = "";
    public string AccountHash { get; set; } = "";

    // The person of the last consent of this account, for the erasure.
    public string SubjectKey { get; set; } = "";

    // Null while it is a reservation.
    public string? CalendarId { get; set; }

    // Of the reservation, then of the calendar.
    public long CreatedUtcTicks { get; set; }

    public override string ToString() => "[calendar publication record]";
}

internal sealed class CalendarPublicationConfiguration(string? schema = null)
    : IEntityTypeConfiguration<CalendarPublicationRecord>
{
    public const string Table = "calendar_publications";

    public void Configure(EntityTypeBuilder<CalendarPublicationRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        MailStoreParts.Table(builder, schema, Table);
        builder.HasKey(row => row.KeyHash);
        builder
            .Property(row => row.KeyHash)
            .ValueGeneratedNever()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.ConnectionId)
            .IsRequired()
            .HasMaxLength(ConsentGrants.MaximumConnectionIdLength);
        builder.Property(row => row.Version).IsConcurrencyToken();
        builder
            .Property(row => row.ProviderId)
            .IsRequired()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.AccountHash)
            .IsRequired()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.SubjectKey)
            .IsRequired()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.CalendarId)
            .HasMaxLength(CalendarPublication.MaximumCalendarIdLength);
        builder.HasIndex(row => row.SubjectKey);
    }
}
