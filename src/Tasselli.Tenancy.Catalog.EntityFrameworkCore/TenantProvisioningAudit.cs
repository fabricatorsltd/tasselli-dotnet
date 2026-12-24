using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Tenancy.Catalog;

// Adds the audit entry of a catalog change to the context that saves the
// change, when the host registered an audit trail. An entry names the tenant,
// the index and the role, never a connection.
internal sealed class TenantProvisioningAudit(IServiceProvider services)
{
    public const string EntityType = "tasselli.tenant-database";
    public const string Created = "tenancy.tenant-created";
    public const string Activated = "tenancy.tenant-activated";
    public const string Suspended = "tenancy.tenant-suspended";
    public const string Resumed = "tenancy.tenant-resumed";
    public const string Retired = "tenancy.tenant-retired";
    public const string Replaced = "tenancy.connection-replaced";
    public const string Resealed = "tenancy.connections-resealed";

    private static readonly AuditActor System = new(
        "tasselli.tenancy",
        AuditActorKind.System
    );

    public async Task AppendAsync(
        DbContext context,
        TenantDatabaseRecord row,
        string code,
        ImmutableArray<AuditFieldChange> changes,
        CancellationToken cancellationToken
    )
    {
        if (services.GetService<IAuditTrail>() is not { } trail)
        {
            return;
        }
        if (context.Model.FindEntityType(typeof(AuditEntryRecord)) is null)
        {
            throw new TenantMappingException(
                "The audit trail is registered: call ApplyTasselliAuditTables in OnModelCreating of "
                    + context.GetType().Name
                    + "."
            );
        }
        var draft = new AuditEntryDraft(
            code == Created ? AuditAction.Created : AuditAction.Modified,
            EntityType,
            row.TenantId
        )
        {
            Changes = [Change("index", null, row.Index), .. changes],
            Reason = new AuditReason(code),
        };
        // The person or the job the host names, or Tasselli itself: a
        // provisioning process often has no user.
        IAuditScope scope = services.GetRequiredService<IAuditScope>();
        bool named =
            scope.Current?.Actor is not null
            || await services
                .GetRequiredService<IAuditActorSource>()
                .GetCurrentAsync(cancellationToken)
                is not null;
        using IDisposable? acting = named ? null : scope.RunAs(System);
        await trail.AppendAsync(context, draft, cancellationToken);
    }

    public static AuditFieldChange State(
        TenantState? before,
        TenantState after
    ) => Change("state", Name(before), Name(after));

    public static AuditFieldChange Role(TenantDatabaseAccess access) =>
        Change("role", null, Name(access));

    public static AuditFieldChange Change(
        string name,
        object? before,
        object? after
    ) =>
        new(
            name,
            before is null ? null : JsonSerializer.SerializeToElement(before),
            after is null ? null : JsonSerializer.SerializeToElement(after),
            AuditFieldCapture.Plain
        );

    private static string? Name(Enum? value) =>
        value is null
            ? null
            : JsonNamingPolicy.CamelCase.ConvertName(value.ToString());
}
