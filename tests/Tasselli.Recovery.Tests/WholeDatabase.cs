using System.Reflection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Recovery.EntityFrameworkCore;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Every table that the given assemblies map, so a new one is there without a
// change here, and the people of the product.
internal abstract class MappedDb(
    DbContextOptions options,
    params Assembly[] packages
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        MethodInfo apply = typeof(ModelBuilder).GetMethod(
            nameof(ModelBuilder.ApplyConfiguration)
        )!;
        foreach (Type type in packages.SelectMany(item => item.GetTypes()))
        {
            Type? mapping = type.GetInterfaces()
                .FirstOrDefault(item =>
                    item.IsGenericType
                    && item.GetGenericTypeDefinition()
                        == typeof(IEntityTypeConfiguration<>)
                );
            if (mapping is null)
            {
                continue;
            }
            ConstructorInfo create = type.GetConstructors().Single();
            apply
                .MakeGenericMethod(mapping.GenericTypeArguments[0])
                .Invoke(
                    modelBuilder,
                    [
                        create.Invoke([
                            .. create
                                .GetParameters()
                                .Select(parameter =>
                                    parameter.HasDefaultValue
                                        ? parameter.DefaultValue
                                        : null
                                ),
                        ]),
                    ]
                );
        }
        if (!Database.IsSqlite())
        {
            return;
        }
        // SQLite has no type for these and compares only numbers.
        foreach (
            IMutableProperty property in modelBuilder
                .Model.GetEntityTypes()
                .SelectMany(type => type.GetProperties())
                .Where(property =>
                    (
                        Nullable.GetUnderlyingType(property.ClrType)
                        ?? property.ClrType
                    ) == typeof(DateTimeOffset)
                )
        )
        {
            property.SetValueConverter(new DateTimeOffsetToBinaryConverter());
        }
    }
}

internal sealed class PersonRecord
{
    public Guid Id { get; set; }

    // Whether the product still finds the person: it forgets one first, and
    // the erasure comes after.
    public bool Known { get; set; } = true;
}

internal static class WholePackages
{
    public static readonly Assembly Identity =
        typeof(AuthenticationAccountRecord).Assembly;

    public static readonly Assembly[] Work =
    [
        typeof(MailOutboxRecord).Assembly,
        typeof(WebhookDeliveryRecord).Assembly,
        typeof(SecurityAlertDeliveryRecord).Assembly,
        typeof(AuditEntryRecord).Assembly,
        typeof(RecoveryStateRecord).Assembly,
    ];
}

// Everything in one context.
internal sealed class WholeDb(DbContextOptions<WholeDb> options)
    : MappedDb(options, [WholePackages.Identity, .. WholePackages.Work])
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.Entity<PersonRecord>().ToTable("people");
    }
}

// The same tables in two contexts of one database.
internal sealed class IdentityDb(DbContextOptions<IdentityDb> options)
    : MappedDb(options, WholePackages.Identity)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.Entity<PersonRecord>().ToTable("people");
    }
}

internal sealed class WorkDb(DbContextOptions<WorkDb> options)
    : MappedDb(options, WholePackages.Work);
