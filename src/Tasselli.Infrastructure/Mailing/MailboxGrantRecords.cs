using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Consents;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>Maps the tables of mailboxes connected by consent.</summary>
public static class MailboxGrantModelBuilderExtensions
{
    /// <summary>
    /// Maps mailbox_grants and mailbox_revocations for
    /// AddTasselliMailboxGrants. No filter, check constraint, SQL default or
    /// foreign key; generate the migration with EF tooling. With a database
    /// for each tenant, map them in the context of every database that holds
    /// mailboxes.
    /// </summary>
    /// <param name="builder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliMailboxGrants(
        this ModelBuilder builder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder
            .ApplyConfiguration(new MailboxGrantConfiguration(schema))
            .ApplyConfiguration(new MailboxRevocationConfiguration(schema));
    }
}

internal sealed class MailboxGrantRecord : ConsentGrantRecord
{
    public MailCapability Capabilities { get; set; }
    public bool LargeMessages { get; set; }

    public override string ToString() => "[mailbox grant record]";
}

internal sealed class MailboxRevocationRecord : ConsentRevocationRecord
{
    public override string ToString() => "[mailbox revocation record]";
}

internal sealed class MailboxGrantConfiguration(string? schema = null)
    : IEntityTypeConfiguration<MailboxGrantRecord>
{
    public const string Table = "mailbox_grants";

    public void Configure(EntityTypeBuilder<MailboxGrantRecord> builder) =>
        ConsentColumns.Grant(builder, schema, Table);
}

internal sealed class MailboxRevocationConfiguration(string? schema = null)
    : IEntityTypeConfiguration<MailboxRevocationRecord>
{
    public const string Table = "mailbox_revocations";

    public void Configure(EntityTypeBuilder<MailboxRevocationRecord> builder) =>
        ConsentColumns.Revocation(builder, schema, Table);
}
