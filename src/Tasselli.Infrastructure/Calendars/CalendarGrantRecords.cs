using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Calendars;
using Tasselli.Infrastructure.Consents;

namespace Tasselli.Infrastructure.Calendars;

/// <summary>Maps the tables of calendars connected by consent.</summary>
public static class CalendarGrantModelBuilderExtensions
{
    /// <summary>
    /// Maps calendar_grants, calendar_revocations and calendar_publications
    /// for AddTasselliCalendarGrants. No filter, check constraint, SQL default or
    /// foreign key; generate the migration with EF tooling. With a database
    /// for each tenant, map them in the context of every database that holds
    /// calendar connections.
    /// </summary>
    /// <param name="builder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliCalendarGrants(
        this ModelBuilder builder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder
            .ApplyConfiguration(new CalendarGrantConfiguration(schema))
            .ApplyConfiguration(new CalendarRevocationConfiguration(schema))
            .ApplyConfiguration(new CalendarPublicationConfiguration(schema));
    }
}

internal sealed class CalendarGrantRecord : ConsentGrantRecord
{
    public CalendarCapability Capabilities { get; set; }

    public override string ToString() => "[calendar grant record]";
}

internal sealed class CalendarRevocationRecord : ConsentRevocationRecord
{
    public override string ToString() => "[calendar revocation record]";
}

internal sealed class CalendarGrantConfiguration(string? schema = null)
    : IEntityTypeConfiguration<CalendarGrantRecord>
{
    public const string Table = "calendar_grants";

    public void Configure(EntityTypeBuilder<CalendarGrantRecord> builder) =>
        ConsentColumns.Grant(builder, schema, Table);
}

internal sealed class CalendarRevocationConfiguration(string? schema = null)
    : IEntityTypeConfiguration<CalendarRevocationRecord>
{
    public const string Table = "calendar_revocations";

    public void Configure(
        EntityTypeBuilder<CalendarRevocationRecord> builder
    ) => ConsentColumns.Revocation(builder, schema, Table);
}
