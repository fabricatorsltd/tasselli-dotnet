using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Workflows.EntityFrameworkCore;

// The audit entry of a workflow that is seeded, published or removed, added to the context of the change. The actor is
// the one the host gives. A version of 0 stands for none.
internal static class WorkflowChangeAudit
{
    public const string EntityType = "tasselli.workflow";

    public static async Task AppendAsync(
        IAuditTrail? trail,
        DbContext context,
        string reason,
        AuditAction action,
        WorkflowRecord workflow,
        int before,
        int after,
        string? definition,
        CancellationToken cancellationToken
    )
    {
        if (trail is null)
        {
            return;
        }
        bool was = action != AuditAction.Created;
        bool stays = action != AuditAction.Deleted;
        AuditFieldChange Same(string name, string value) =>
            Change(name, was ? value : null, stays ? value : null);
        ImmutableArray<AuditFieldChange> changes =
        [
            Same("scope", workflow.Scope),
            Same("kind", workflow.Kind),
        ];
        if (workflow.Variant.Length > 0)
        {
            changes = changes.Add(Same("variant", workflow.Variant));
        }
        changes = changes.Add(
            Change(
                "version",
                before > 0 ? before : null,
                after > 0 ? after : null
            )
        );
        if (definition is not null)
        {
            // Of the stored text, to find a version that something else changed.
            changes = changes.Add(
                Change(
                    "definition-sha256",
                    null,
                    Convert.ToHexStringLower(
                        SHA256.HashData(Encoding.UTF8.GetBytes(definition))
                    )
                )
            );
        }
        await trail
            .AppendAsync(
                context,
                new AuditEntryDraft(
                    action,
                    EntityType,
                    workflow.Id.ToString("D")
                )
                {
                    Changes = changes,
                    Reason = new AuditReason(reason),
                    // For a host that divides its entries, for example by the company in the scope.
                    PartitionValues = new Dictionary<string, object?>
                    {
                        [nameof(workflow.Scope)] = workflow.Scope,
                        [nameof(workflow.Kind)] = workflow.Kind,
                        [nameof(workflow.Variant)] = workflow.Variant,
                    },
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    private static AuditFieldChange Change(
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
}
