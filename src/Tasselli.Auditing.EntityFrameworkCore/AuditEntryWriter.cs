using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Auditing.EntityFrameworkCore;

public enum AuditDisconnectedUpdates
{
    /// <summary>One database read per disconnected entity; needs a concurrency token.</summary>
    Reload = 0,

    /// <summary>Audit.DisconnectedUpdate.</summary>
    Refuse = 1,
}

public sealed class AuditTrailOptions
{
    public AuditDisconnectedUpdates DisconnectedUpdates { get; set; } =
        AuditDisconnectedUpdates.Reload;

    /// <summary>Null: on when an IAuditPartitionResolver other than the default is registered.</summary>
    public bool? RequireContextMatch { get; set; }

    public bool IsValid() => Enum.IsDefined(DisconnectedUpdates);
}

/// <summary>Registered by default: one partition named "default".</summary>
public sealed class DefaultAuditPartitionResolver : IAuditPartitionResolver
{
    public ValueTask<string> ResolveAsync(
        AuditPartitionRequest request,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(AuditChains.DefaultPartition);
}

/// <summary>
/// Registered by default: only IAuditScope.RunAs supplies an actor, so a save
/// without one fails with Audit.ActorMissing until the host registers its own
/// source.
/// </summary>
public sealed class ScopedAuditActorSource : IAuditActorSource
{
    public ValueTask<AuditActor?> GetCurrentAsync(
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<AuditActor?>(null);
}

/// <summary>Builds entry and pending rows; shared by the interceptor and IAuditTrail.</summary>
internal sealed class AuditEntryWriter(
    IAuditScope scope,
    IAuditActorSource actors,
    IAuditPartitionResolver partitions,
    IOptions<AuditTrailOptions> options,
    TimeProvider clock,
    IServiceProvider services
)
{
    public IAuditScope Scope => scope;

    public AuditTrailOptions Options => options.Value;

    public long Now() => clock.GetUtcNow().UtcTicks;

    public async ValueTask<AuditActor> ActorAsync(
        CancellationToken cancellationToken
    )
    {
        AuditActor actor = scope.Current?.Actor
            ?? await actors.GetCurrentAsync(cancellationToken)
            ?? throw new AuditException(AuditErrorCodes.ActorMissing);
        if (
            string.IsNullOrEmpty(actor.SubjectKey)
            || actor.SubjectKey.Length > 128
            || actor.OnBehalfOfKey?.Length > 128
            || actor.DisplayName?.Length > 256
            || !Enum.IsDefined(actor.Kind)
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        return actor;
    }

    public async ValueTask<string> PartitionAsync(
        AuditActor actor,
        AuditPartitionRequest request,
        CancellationToken cancellationToken
    )
    {
        string partition = AuditChains.RequirePartition(
            await partitions.ResolveAsync(request, cancellationToken)
        );
        bool check = options.Value.RequireContextMatch
            ?? partitions is not DefaultAuditPartitionResolver;
        if (!check || scope.Current?.CrossPartition == true)
        {
            return partition;
        }
        if (actor.ContextKey is null)
        {
            // Jobs act without a context; an interactive user must have
            // chosen one before writing into a partition.
            return actor.Kind == AuditActorKind.User
                ? throw new AuditException(AuditErrorCodes.InvalidPartition)
                : partition;
        }
        string? own = await partitions.ResolveActorPartitionAsync(
            actor,
            actor.ContextKey,
            cancellationToken
        );
        return own is not null && own != partition
            ? throw new AuditException(AuditErrorCodes.InvalidPartition)
            : partition;
    }

    /// <summary>The resolver's answer alone, for the old values of a modified record.</summary>
    public async ValueTask<string> ResolveAsync(
        AuditPartitionRequest request,
        CancellationToken cancellationToken
    ) => await partitions.ResolveAsync(request, cancellationToken);

    public (AuditEntryRecord Entry, AuditPendingRecord Pending) Create(
        Guid transactionId,
        long now,
        string partition,
        AuditActor actor,
        AuditAction action,
        string entityType,
        string entityKey,
        AuditReason? reason,
        string? authority,
        Guid? targetEntryId,
        IEnumerable<AuditPayloadField> fieldSequence
    )
    {
        ArgumentNullException.ThrowIfNull(fieldSequence);
        AuditPayloadField[] fields = [.. fieldSequence];
        AuditScopeState? current = scope.Current;
        string? correlation = current?.CorrelationId
            ?? Activity.Current?.TraceId.ToHexString();
        if (
            string.IsNullOrEmpty(entityType)
            || entityType.Length > 256
            || string.IsNullOrEmpty(entityKey)
            || entityKey.Length > 256
            || authority?.Length > 256
            || correlation?.Length > 64
            || reason is not null
                && (
                    string.IsNullOrWhiteSpace(reason.Code)
                    || reason.Code.Length > AuditReason.MaximumCodeLength
                    || reason.Text?.Length > AuditReason.MaximumTextLength
                )
            || action == AuditAction.Annotated && targetEntryId is null
            || !Enum.IsDefined(action)
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        string payload = AuditPayload.Write(
            fields,
            services.GetService<ISecretProtector>(),
            partition,
            entityType
        );
        var entry = new AuditEntryRecord
        {
            Id = Guid.CreateVersion7(),
            ChainId = AuditChains.ChainId(AuditStream.Records, partition),
            RecordedUtcTicks = now,
            Stream = AuditStream.Records,
            Action = action,
            EntityType = entityType,
            EntityKey = entityKey,
            PerformedByKey = actor.SubjectKey,
            ActorKind = actor.Kind,
            OnBehalfOfKey = actor.OnBehalfOfKey,
            SessionId = actor.SessionId,
            DisplayName = actor.DisplayName,
            ReasonCode = reason?.Code,
            ReasonText = reason?.Text,
            Authority = authority,
            CorrelationId = correlation,
            TransactionId = transactionId,
            TargetEntryId = targetEntryId,
            PayloadVersion = AuditPayload.VersionOf(fields),
            Payload = payload,
        };
        entry.ContentHash = entry.ToContent().ComputeHash();
        return (
            entry,
            new AuditPendingRecord
            {
                EntryId = entry.Id,
                ChainId = entry.ChainId,
                RecordedUtcTicks = now,
            }
        );
    }
}

/// <summary>Explicit entries for changes the interceptor cannot see.</summary>
public interface IAuditTrail
{
    /// <summary>Adds the entries to the given context; they commit with its next SaveChanges.</summary>
    ValueTask AppendAsync(
        DbContext context,
        AuditEntryDraft draft,
        CancellationToken cancellationToken
    );
}

internal sealed class EfAuditTrail(AuditEntryWriter writer) : IAuditTrail
{
    public async ValueTask AppendAsync(
        DbContext context,
        AuditEntryDraft draft,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(draft);
        if (draft.Changes.IsDefault)
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        AuditActor actor = await writer.ActorAsync(cancellationToken);
        string partition = await writer.PartitionAsync(
            actor,
            new AuditPartitionRequest(AuditStream.Records, actor.SubjectKey)
            {
                EntityType = draft.EntityType,
                Values = draft.PartitionValues,
                ActorContextKey = actor.ContextKey,
            },
            cancellationToken
        );
        AuditScopeState? scope = writer.Scope.Current;
        (AuditEntryRecord entry, AuditPendingRecord pending) = writer.Create(
            Guid.CreateVersion7(),
            writer.Now(),
            partition,
            actor,
            draft.Action,
            draft.EntityType,
            draft.EntityKey,
            draft.Reason ?? scope?.Reason,
            draft.Authority ?? scope?.Authority,
            draft.TargetEntryId,
            AuditPayload.FromChanges(draft.Changes)
        );
        context.Add(entry);
        context.Add(pending);
    }
}
