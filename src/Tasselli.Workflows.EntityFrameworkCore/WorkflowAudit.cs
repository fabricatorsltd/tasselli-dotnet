using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata;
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
    public const string Override = "workflow.override";
    public const string OverrideAuthority = "workflow.override-authority";
    public const string Reason = "workflow.reason";

    // Whether an entry can hold a reason: a state that is not plain makes it a protected value.
    public static bool KeepsReasons(
        WorkflowKind kind,
        IModel model,
        AuditTrailOptions options,
        bool protector
    )
    {
        var audited = AuditModel.For(model, options);
        return protector
            || model
                .FindEntityType(kind.EntityType)!
                .GetDerivedTypesInclusive()
                .All(type =>
                    audited.Settings(type)?.Capture(kind.State.Name)
                        is null
                            or AuditFieldCapture.Plain
                );
    }

    public static async Task AppendAsync(
        WorkflowRun run,
        CancellationToken cancellationToken
    )
    {
        WorkflowOverride? pass = run.Decision.Override;
        // Without a key there is nothing to name: an audited record has the captured entry, another entity none.
        if (
            run.Services.GetService<IAuditTrail>() is not { } trail
            || run.Move.EntityKey.Length == 0
        )
        {
            if (pass is not null)
            {
                throw NotKept();
            }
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
        ImmutableArray<AuditFieldChange> changes =
        [
            Change(
                settings?.Declaration(state)?.Key ?? state,
                run.Move.From,
                run.Move.To,
                capture
            ),
            Change(Transition, null, run.Move.Transition, capture),
            Change(Version, null, run.Move.Version, AuditFieldCapture.Plain),
        ];
        if (pass is not null)
        {
            changes = changes.AddRange(Passed(pass, capture));
        }
        var draft = new AuditEntryDraft(
            run.Move.From is null ? AuditAction.Created : AuditAction.Modified,
            settings?.EntityType ?? run.Kind.Key,
            TasselliAuditSaveChangesInterceptor.Key(run.Entry)
        )
        {
            Changes = changes,
            Authority = run.Move.Authority,
            PartitionValues = TasselliAuditSaveChangesInterceptor.Values(
                run.Entry,
                original: false
            ),
        };
        bool kept = false;
        void Tracked(object? sender, EntityTrackedEventArgs tracked) =>
            kept |=
                tracked.Entry
                    is { State: EntityState.Added, Entity: AuditEntryRecord };
        run.Db.ChangeTracker.Tracked += Tracked;
        try
        {
            await trail
                .AppendAsync(run.Db, draft, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            run.Db.ChangeTracker.Tracked -= Tracked;
        }
        // The trail adds nothing, and says nothing, where the host switched the capture off.
        if (pass is not null && !kept)
        {
            throw NotKept();
        }
    }

    // The paths name the transition, so they follow the state as it does. The reason can tell the state too, and is
    // never lost: where the state is excluded, it is encrypted. What admitted the move is plain in every entry.
    private static AuditFieldChange[] Passed(
        WorkflowOverride pass,
        AuditFieldCapture capture
    ) =>
        [
            Change(
                Override,
                null,
                pass.Unmet.Select(condition => condition.Path),
                capture
            ),
            Change(
                OverrideAuthority,
                null,
                pass.Authority,
                AuditFieldCapture.Plain
            ),
            Change(
                Reason,
                null,
                pass.Reason,
                capture == AuditFieldCapture.Plain
                    ? AuditFieldCapture.Plain
                    : AuditFieldCapture.Protected
            ),
        ];

    private static WorkflowException NotKept() =>
        new(
            WorkflowErrors.Broken,
            "The audit trail does not record this entity, so the reason cannot be kept."
        );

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
