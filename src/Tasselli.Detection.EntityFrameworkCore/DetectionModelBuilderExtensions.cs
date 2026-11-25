using Microsoft.EntityFrameworkCore;

namespace Tasselli.Detection.EntityFrameworkCore;

/// <summary>
/// Maps the detection tables. No filter, check constraint, SQL default or
/// foreign key to product tables; generate the migration with EF tooling.
/// </summary>
public static class DetectionModelBuilderExtensions
{
    /// <summary>
    /// Maps security_signals, security_alert_markers and
    /// security_alert_deliveries under one schema, for the context passed to
    /// AddTasselliSecurityAlerts.
    /// </summary>
    public static ModelBuilder AddTasselliSecurityAlertTables(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder
            .ApplyConfiguration(new SecuritySignalConfiguration(schema))
            .ApplyConfiguration(new SecurityAlertMarkerConfiguration(schema))
            .ApplyConfiguration(new SecurityAlertDeliveryConfiguration(schema));
    }

    /// <summary>Maps security_decoy_registry, for the context passed to AddTasselliSecurityAlerts.</summary>
    public static ModelBuilder AddTasselliDecoyRegistryTable(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder.ApplyConfiguration(
            new DecoyRegistryShardConfiguration(schema)
        );
    }
}
