using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Workflows.EntityFrameworkCore;

// The entry of a move, a start or a placement, when the host has the audit trail. It names the entity as the captured
// entries do, so it is part of its history and goes to its partition. The actor comes from the audit.
internal static class WorkflowAudit
{
    public const string Transition = "workflow.transition";
    public const string Version = "workflow.version";

    public static async Task AppendAsync(
        WorkflowRun run,
        CancellationToken cancellationToken
    )
    {
        // Without a key there is nothing to name: an audited record has the captured entry, another entity none.
        if (
            run.Services.GetService<IAuditTrail>() is not { } trail
            || run.Move.EntityKey.Length == 0
        )
        {
            return;
        }
        AuditedRecordSettings? settings = AuditModel
            .For(
                run.Db.Model,
                run.Services.GetRequiredService<
                    IOptions<AuditTrailOptions>
                >().Value
            )
            .Settings(run.Entry.Metadata);
        string state = run.Kind.State.Name;
        // A transition tells the states, so a rule on the state covers it too.
        AuditFieldCapture capture = settings?.Capture(state)
            ?? AuditFieldCapture.Plain;
        await trail
            .AppendAsync(
                run.Db,
                new AuditEntryDraft(
                    run.Move.From is null
                        ? AuditAction.Created
                        : AuditAction.Modified,
                    settings?.EntityType ?? run.Kind.Key,
                    TasselliAuditSaveChangesInterceptor.Key(run.Entry)
                )
                {
                    Changes =
                    [
                        Change(
                            settings?.Declaration(state)?.Key ?? state,
                            run.Move.From,
                            run.Move.To,
                            capture
                        ),
                        Change(Transition, null, run.Move.Transition, capture),
                        Change(
                            Version,
                            null,
                            run.Move.Version,
                            AuditFieldCapture.Plain
                        ),
                    ],
                    Authority = run.Move.Authority,
                    PartitionValues =
                        TasselliAuditSaveChangesInterceptor.Values(
                            run.Entry,
                            original: false
                        ),
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    private static AuditFieldChange Change(
        string name,
        object? before,
        object? after,
        AuditFieldCapture capture
    ) =>
        new(
            name,
            before is null ? null : JsonSerializer.SerializeToElement(before),
            after is null ? null : JsonSerializer.SerializeToElement(after),
            capture
        );
}
