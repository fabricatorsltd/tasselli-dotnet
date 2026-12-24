using System.Diagnostics.Metrics;

namespace Tasselli.Tenancy.Catalog;

// Every instrument of the "Tasselli.Tenancy" meter. No tag: neither a tenant
// nor an index reaches a metrics backend.
internal static class TenantTelemetry
{
    public static readonly Meter Meter = new("Tasselli.Tenancy");

    public static readonly Counter<long> IdentityMismatches =
        Meter.CreateCounter<long>(
            "tasselli.tenancy.identity_mismatch",
            description: "Checks that found a tenant database without the identity the catalog names."
        );
}
