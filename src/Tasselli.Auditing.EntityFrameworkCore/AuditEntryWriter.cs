using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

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

    /// <summary>
    /// The partition of an entry under a scope partition: the resolver may
    /// only agree with it or answer the default partition. With before (the
    /// old values of a modified record) a change of the resolver's answer is
    /// Audit.PartitionChanged, checked before the scope rule, so moving a
    /// record out of the company is reported as a move.
    /// </summary>
    public async ValueTask<string> EffectivePartitionAsync(
        AuditPartitionRequest request,
        AuditPartitionRequest? before,
        CancellationToken cancellationToken
    )
    {
        string scoped = scope.Current?.Partition
            ?? throw new InvalidOperationException(
                "No partition scope is open."
            );
        string resolved = AuditChains.RequirePartition(
            await partitions.ResolveAsync(request, cancellationToken)
        );
        if (
            before is not null
            && AuditChains.RequirePartition(
                await partitions.ResolveAsync(before, cancellationToken)
            ) != resolved
        )
        {
            throw new AuditException(AuditErrorCodes.PartitionChanged);
        }
        return resolved != AuditChains.DefaultPartition && resolved != scoped
            ? throw new AuditException(AuditErrorCodes.InvalidPartition)
            : scoped;
    }

    /// <summary>
    /// The context match under a scope partition: a User actor with a
    /// selected context must belong to the partition; one without a context
    /// is admitted (the scope is the authorization); services and the system
    /// are not checked.
    /// </summary>
    public async ValueTask MatchContextAsync(
        AuditActor actor,
        string partition,
        CancellationToken cancellationToken
    )
    {
        if (
            options.Value.RequireContextMatch == false
            || scope.Current?.CrossPartition == true
            || actor.Kind != AuditActorKind.User
            || actor.ContextKey is null
        )
        {
            return;
        }
        string? own = await partitions.ResolveActorPartitionAsync(
            actor,
            actor.ContextKey,
            cancellationToken
        );
        if (own is not null && own != partition)
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
    }

    /// <summary>
    /// The database guard, before any row is added. In a multi-database host
    /// (a router other than the built-in single one, or any router with
    /// AuditPartitionOptions.PrefixedPartitionsOnly) the partition must
    /// follow the company grammar, name a database the router knows, and be
    /// the database the context is connected to. A single-database host (no
    /// router, or the built-in single one without the opt-in) refuses a
    /// prefixed partition outside the company grammar and a company
    /// partition of another index; an unprefixed partition passes.
    /// </summary>
    public async ValueTask GuardAsync(
        DbContext context,
        string partition,
        CancellationToken cancellationToken
    )
    {
        ITenantDatabaseRouter? router =
            services.GetService<ITenantDatabaseRouter>();
        if (
            !IsMultiDatabase(
                router,
                services.GetRequiredService<IOptions<AuditPartitionOptions>>()
            )
        )
        {
            // A company partition of another database in a host without a
            // router is a host that forgot to register it: refuse loudly. A
            // prefix outside the company grammar names a database no
            // retention or sealer can place.
            if (
                AuditPartitions.IsPrefixed(partition)
                && (
                    !AuditPartitions.TryParse(
                        partition,
                        out AuditCompanyPartition named
                    )
                    || named.Index != (router?.AccountDatabase.Index ?? 0)
                )
            )
            {
                throw new AuditException(AuditErrorCodes.InvalidPartition);
            }
            return;
        }
        if (
            !AuditPartitions.TryParse(
                partition,
                out AuditCompanyPartition company
            )
            || await router!.IndexOfAsync(context, cancellationToken)
                != company.Index
            || await router.ForIndexAsync(company.Index, cancellationToken)
                is null
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
    }

    /// <summary>
    /// The capture policy's answer; a skipped entry is counted. A partition
    /// whose switch the context has not committed yet is captured: the
    /// policy cannot see that switch, and capturing more never hides a change.
    /// </summary>
    public async ValueTask<bool> IsCapturedAsync(
        DbContext context,
        string partition,
        string entityType,
        bool sync,
        CancellationToken cancellationToken
    )
    {
        IAuditCapturePolicy? policy =
            services.GetService<IAuditCapturePolicy>();
        if (
            policy is null
            || services.GetService<AuditCaptureCache>() is { } cache
                && cache.HasPending(context, partition)
        )
        {
            return true;
        }
        bool enabled = policy is ChainAuditCapturePolicy chain
            ? await chain.IsEnabledAsync(
                context,
                partition,
                entityType,
                sync,
                cancellationToken
            )
            : await policy.IsEnabledAsync(
                partition,
                entityType,
                cancellationToken
            );
        if (!enabled)
        {
            AuditMetrics.CaptureSkipped.Add(1);
        }
        return enabled;
    }

    /// <summary>Draft authority, else scope authority, else the partition scope's.</summary>
    public string? Authority(string? own)
    {
        AuditScopeState? current = scope.Current;
        return own ?? current?.Authority ?? current?.PartitionAuthority;
    }

    // The one rule the writer, the capture policy and the export sources
    // follow: partitions name databases (prefixed only) under a router of
    // several, or under any router once the host opts in.
    public static bool IsMultiDatabase(
        ITenantDatabaseRouter? router,
        IOptions<AuditPartitionOptions> partitions
    ) =>
        router is not null
        && (
            partitions.Value.PrefixedPartitionsOnly
            || router is not ISingleTenantDatabaseRouter
        );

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
        if (
            draft.Changes.IsDefault
            || draft.EntityType == AuditCaptureSwitches.EntityType
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        AuditActor actor;
        string partition;
        if (writer.Scope.Current?.Partition is not null)
        {
            // Scope, guard and policy come first: a disabled entry resolves
            // no actor.
            partition = await writer.EffectivePartitionAsync(
                new AuditPartitionRequest(AuditStream.Records, null)
                {
                    EntityType = draft.EntityType,
                    Values = draft.PartitionValues,
                },
                null,
                cancellationToken
            );
            await writer.GuardAsync(context, partition, cancellationToken);
            if (
                !await writer.IsCapturedAsync(
                    context,
                    partition,
                    draft.EntityType,
                    false,
                    cancellationToken
                )
            )
            {
                return;
            }
            actor = await writer.ActorAsync(cancellationToken);
            await writer.MatchContextAsync(actor, partition, cancellationToken);
        }
        else
        {
            actor = await writer.ActorAsync(cancellationToken);
            partition = await writer.PartitionAsync(
                actor,
                new AuditPartitionRequest(AuditStream.Records, actor.SubjectKey)
                {
                    EntityType = draft.EntityType,
                    Values = draft.PartitionValues,
                    ActorContextKey = actor.ContextKey,
                },
                cancellationToken
            );
            await writer.GuardAsync(context, partition, cancellationToken);
            if (
                !await writer.IsCapturedAsync(
                    context,
                    partition,
                    draft.EntityType,
                    false,
                    cancellationToken
                )
            )
            {
                return;
            }
        }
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
            writer.Authority(draft.Authority),
            draft.TargetEntryId,
            AuditPayload.FromChanges(Ruled(context, draft))
        );
        context.Add(entry);
        context.Add(pending);
    }

    // The rules of an audited type of this context hold for the entries a
    // product writes about it by hand; a stricter capture of the draft stays.
    // A label could reveal the value it stands for, so it goes too.
    private IEnumerable<AuditFieldChange> Ruled(
        DbContext context,
        AuditEntryDraft draft
    )
    {
        var model = AuditModel.For(context.Model, writer.Options);
        return !model.HasAuditedTypes
            ? draft.Changes
            : draft.Changes.Select(change =>
                model.Capture(draft.EntityType, change.Name) is var capture
                && capture > change.Capture
                    ? change with
                    {
                        Capture = capture,
                        OldLabel = null,
                        NewLabel = null,
                    }
                    : change
            );
    }
}
