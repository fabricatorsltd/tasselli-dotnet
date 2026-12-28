using System.Runtime.CompilerServices;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.EntityFrameworkCore;

/// <summary>
/// Writes one audit entry and one pending row per changed audited record in
/// the same SaveChanges, so the change and its entry commit or roll back
/// together. Any refusal throws before anything is written.
/// </summary>
public sealed class TasselliAuditSaveChangesInterceptor : SaveChangesInterceptor
{
    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.General
    );

    private readonly ConditionalWeakTable<DbContext, SaveState> _states = [];
    private readonly AuditEntryWriter _writer;

    internal TasselliAuditSaveChangesInterceptor(AuditEntryWriter writer)
    {
        _writer = writer;
    }

    public override InterceptionResult<int> SavingChanges(
        DbContextEventData eventData,
        InterceptionResult<int> result
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        if (eventData.Context is { } context)
        {
            // The synchronous save blocks on actor and partition sources that
            // are not complete; the async save is the recommended path.
            CaptureAsync(context, true, CancellationToken.None)
                .GetAwaiter()
                .GetResult();
        }
        return result;
    }

    public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        if (eventData.Context is { } context)
        {
            await CaptureAsync(context, false, cancellationToken);
        }
        return result;
    }

    public override int SavedChanges(
        SaveChangesCompletedEventData eventData,
        int result
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        if (eventData.Context is { } context)
        {
            MarkSaved(context);
            CompleteAsync(context, true, CancellationToken.None)
                .GetAwaiter()
                .GetResult();
        }
        return result;
    }

    public override async ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        if (eventData.Context is { } context)
        {
            MarkSaved(context);
            await CompleteAsync(context, false, cancellationToken);
        }
        return result;
    }

    public override void SaveChangesFailed(DbContextErrorEventData eventData)
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Abandon(eventData.Context);
    }

    public override Task SaveChangesFailedAsync(
        DbContextErrorEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Abandon(eventData.Context);
        return Task.CompletedTask;
    }

    // EF reports a concurrency failure here instead of SaveChangesFailed.
    public override InterceptionResult ThrowingConcurrencyException(
        ConcurrencyExceptionEventData eventData,
        InterceptionResult result
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Abandon(eventData.Context);
        return result;
    }

    public override ValueTask<InterceptionResult> ThrowingConcurrencyExceptionAsync(
        ConcurrencyExceptionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Abandon(eventData.Context);
        return ValueTask.FromResult(result);
    }

    public override void SaveChangesCanceled(DbContextEventData eventData)
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Abandon(eventData.Context);
    }

    public override Task SaveChangesCanceledAsync(
        DbContextEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Abandon(eventData.Context);
        return Task.CompletedTask;
    }

    // The entry of a workflow move takes the same key and values.
    internal static string Key(EntityEntry entry)
    {
        string key = Array(
            entry
                .Metadata.FindPrimaryKey()!
                .Properties.Select(property =>
                    Provider(property, entry.Property(property).CurrentValue)
                )
        );
        return key.Length > 256
            ? throw new AuditException(AuditErrorCodes.InvalidValue)
            : key;
    }

    internal static Dictionary<string, object?> Values(
        EntityEntry entry,
        bool original
    ) =>
        entry.Properties.ToDictionary(
            property => property.Metadata.Name,
            property =>
                original ? property.OriginalValue : property.CurrentValue,
            StringComparer.Ordinal
        );

    private async Task CaptureAsync(
        DbContext context,
        bool sync,
        CancellationToken cancellationToken
    )
    {
        SaveState state = _states.GetOrCreateValue(context);
        RefuseOutstanding(context, state);
        Detach(context, state);
        state.Candidates.Clear();
        var model = AuditModel.For(context.Model, _writer.Options);
        if (!model.HasAuditedTypes)
        {
            return;
        }

        // EF detects changes only after this interceptor ran, so a
        // snapshot-tracked change would otherwise still read Unchanged. Roots
        // reads Entries, which detects them under the same flag; with
        // automatic detection off, the tracker state is exactly what EF
        // writes, and detecting here would save changes the product left out.
        List<Root> roots = Roots(context, model);
        if (roots.Count == 0)
        {
            return;
        }
        // Entities whose every value this save writes, or that were known
        // already: inserts, updates of known entities, and updates with every
        // property modified (Update). Attached entities this save does not
        // write, and partial updates of unknown ones, stay unknown: their
        // unwritten values are still the ones the caller attached.
        foreach (Root root in roots)
        {
            foreach (
                EntityEntry entry in root
                    .Owned.Select(item => item.Entry)
                    .Prepend(root.Entry)
            )
            {
                if (
                    entry.State == EntityState.Added
                    || entry.State == EntityState.Modified
                        && (
                            AuditLoadTracker.IsKnown(context, entry.Entity)
                            || Complete(entry)
                        )
                )
                {
                    state.Candidates.Add(entry.Entity);
                }
            }
        }
        var transaction = Guid.CreateVersion7();
        long now = _writer.Now();
        AuditActor? actor = null;
        var rows = new List<object>();
        var deferred = new List<Deferred>();
        // The guard, the context match and the capture policy answer once per
        // partition (and entity type) in this save; the next save asks again.
        var guarded = new HashSet<string>(StringComparer.Ordinal);
        var matched = new HashSet<string>(StringComparer.Ordinal);
        var captured = new Dictionary<(string, string), bool>();
        async ValueTask GuardOnceAsync(string partition)
        {
            if (guarded.Add(partition))
            {
                await _writer.GuardAsync(context, partition, cancellationToken);
            }
        }
        async ValueTask<bool> CapturedOnceAsync(
            string partition,
            string entityType
        )
        {
            if (captured.TryGetValue((partition, entityType), out bool known))
            {
                if (!known)
                {
                    AuditMetrics.CaptureSkipped.Add(1);
                }
                return known;
            }
            bool enabled = await _writer.IsCapturedAsync(
                context,
                partition,
                entityType,
                sync,
                cancellationToken
            );
            captured[(partition, entityType)] = enabled;
            return enabled;
        }
        foreach (Root root in roots)
        {
            EntityEntry entry = root.Entry;
            bool ownedChanged = root.Owned.Any(item =>
                item.Entry.State
                    is EntityState.Added
                        or EntityState.Modified
                        or EntityState.Deleted
            );
            AuditAction? action = entry.State switch
            {
                EntityState.Added => AuditAction.Created,
                EntityState.Deleted => AuditAction.Deleted,
                EntityState.Modified => AuditAction.Modified,
                EntityState.Unchanged when ownedChanged => AuditAction.Modified,
                _ => null,
            };
            if (action is null)
            {
                continue;
            }
            if (action is AuditAction.Modified or AuditAction.Deleted)
            {
                await ReloadDisconnectedAsync(root, sync, cancellationToken);
            }
            // A record that needs a reason needs it whether or not capture
            // is on for its company.
            AuditReason? reason = _writer.Scope.CurrentReason;
            if (
                reason is null
                && (
                    root.Settings.Reason == AuditReasonRequirement.Always
                    || root.Settings.Reason
                        == AuditReasonRequirement.OnModifyAndDelete
                        && action != AuditAction.Created
                )
            )
            {
                throw new AuditException(AuditErrorCodes.ReasonRequired);
            }
            bool original = action == AuditAction.Deleted;
            string partition;
            if (_writer.Scope.Current?.Partition is not null)
            {
                // Scope, database guard and policy first: a disabled entry
                // resolves no actor. The resolver sees values only.
                partition = await _writer.EffectivePartitionAsync(
                    ScopeRequest(root, Values(entry, original)),
                    action == AuditAction.Modified
                        ? ScopeRequest(root, Values(entry, true))
                        : null,
                    cancellationToken
                );
                await GuardOnceAsync(partition);
                if (
                    !await CapturedOnceAsync(
                        partition,
                        root.Settings.EntityType
                    )
                )
                {
                    continue;
                }
                actor ??= await _writer.ActorAsync(cancellationToken);
                if (matched.Add(partition))
                {
                    await _writer.MatchContextAsync(
                        actor,
                        partition,
                        cancellationToken
                    );
                }
            }
            else
            {
                actor ??= await _writer.ActorAsync(cancellationToken);
                partition = await _writer.PartitionAsync(
                    actor,
                    Request(root, actor, Values(entry, original)),
                    cancellationToken
                );
                if (action == AuditAction.Modified)
                {
                    string before = AuditChains.RequirePartition(
                        await _writer.ResolveAsync(
                            Request(root, actor, Values(entry, true)),
                            cancellationToken
                        )
                    );
                    if (before != partition)
                    {
                        throw new AuditException(
                            AuditErrorCodes.PartitionChanged
                        );
                    }
                }
                await GuardOnceAsync(partition);
                if (
                    !await CapturedOnceAsync(
                        partition,
                        root.Settings.EntityType
                    )
                )
                {
                    continue;
                }
            }
            string? authority = _writer.Authority(null);
            if (
                action == AuditAction.Created
                && entry
                    .Metadata.FindPrimaryKey()!
                    .Properties.Any(key => entry.Property(key).IsTemporary)
            )
            {
                // The key is known only after the insert: the entry is
                // written by a second SaveChanges in the same transaction.
                IDbContextTransaction current = context
                    .Database
                    .CurrentTransaction
                    ?? throw new AuditException(
                        AuditErrorCodes.TransactionRequired
                    );
                deferred.Add(
                    new Deferred(
                        root,
                        partition,
                        actor,
                        reason,
                        authority,
                        transaction,
                        now,
                        current.TransactionId
                    )
                );
                continue;
            }
            (AuditEntryRecord row, AuditPendingRecord pending) = _writer.Create(
                transaction,
                now,
                partition,
                actor,
                action.Value,
                root.Settings.EntityType,
                Key(entry),
                reason,
                authority,
                null,
                Fields(root, false)
            );
            rows.Add(row);
            rows.Add(pending);
        }
        foreach (object row in rows)
        {
            context.Add(row);
        }
        state.Added.AddRange(rows);
        state.Uncounted += rows.Count / 2;
        state.Deferred.AddRange(deferred);
        if (deferred.Count > 0)
        {
            context.ChangeTracker.StateChanged += state.OnStateChanged;
        }
    }

    private async Task CompleteAsync(
        DbContext context,
        bool sync,
        CancellationToken cancellationToken
    )
    {
        if (!_states.TryGetValue(context, out SaveState? state))
        {
            return;
        }
        // The rows stay listed: under SaveChanges(false) they are still
        // Added, and a retry after a failed commit must drop them first.
        AuditMetrics.Entries.Add(state.Uncounted);
        state.Uncounted = 0;
        if (state.Deferred.Count == 0)
        {
            return;
        }
        if (
            state.Deferred.Any(item =>
                item.Root.Entry.State == EntityState.Added
            )
        )
        {
            // The rows are in the transaction without their entries: its next
            // save is refused, whatever the tracker says of them.
            state.Inserted.UnionWith(
                state.Deferred.Select(item => item.Root.Entry.Entity)
            );
            throw new InvalidOperationException(
                "Audited records with store-generated keys need SaveChanges with acceptAllChangesOnSuccess; the entry save would insert them again."
            );
        }
        List<object> rows = DeferredRows(state);
        List<Deferred> pending = [.. state.Deferred];
        state.Deferred.Clear();
        foreach (object row in rows)
        {
            context.Add(row);
        }
        try
        {
            if (sync)
            {
#pragma warning disable CA1849 // The synchronous save must stay synchronous.
                context.SaveChanges();
#pragma warning restore CA1849
            }
            else
            {
                await context.SaveChangesAsync(cancellationToken);
            }
            AuditMetrics.Entries.Add(rows.Count / 2);
        }
        catch
        {
            // Not when the entries were written and a later interceptor failed.
            if (
                rows.Exists(row =>
                    context.Entry(row).State == EntityState.Added
                )
            )
            {
                state.Deferred.AddRange(pending);
                state.Inserted.UnionWith(
                    pending.Select(item => item.Root.Entry.Entity)
                );
            }
            foreach (object row in rows)
            {
                context.Entry(row).State = EntityState.Detached;
            }
            throw;
        }
    }

    // The entries of the records that a save inserted are written when it
    // completes. An interceptor that saves again before that is refused, and
    // the entries stay: a second save that fails could lose them, or leave
    // them to a later save after a rollback.
    private static void RefuseOutstanding(DbContext context, SaveState state)
    {
        // The others were never inserted, or their transaction is over.
        Guid? current = context.Database.CurrentTransaction?.TransactionId;
        if (
            state.Deferred.Exists(item =>
                item.DbTransactionId == current
                && state.Inserted.Contains(item.Root.Entry.Entity)
            )
        )
        {
            throw new InvalidOperationException(
                "This transaction has audited records with store-generated keys whose entries are not written yet. An interceptor that saves again in SavedChanges must run after the audit interceptor. If a save failed, roll back the whole transaction: a savepoint is not enough."
            );
        }
        context.ChangeTracker.StateChanged -= state.OnStateChanged;
        state.Deferred.Clear();
        state.Inserted.Clear();
    }

    private List<object> DeferredRows(SaveState state)
    {
        var rows = new List<object>();
        foreach (Deferred item in state.Deferred)
        {
            (AuditEntryRecord row, AuditPendingRecord pending) = _writer.Create(
                item.TransactionId,
                item.RecordedUtcTicks,
                item.Partition,
                item.Actor,
                AuditAction.Created,
                item.Root.Settings.EntityType,
                Key(item.Root.Entry),
                item.Reason,
                item.Authority,
                null,
                Fields(item.Root, true)
            );
            rows.Add(row);
            rows.Add(pending);
        }
        return rows;
    }

    // Failed or canceled saves drop the rows this save added, so a retry on
    // the same context writes exactly one entry per change.
    private void Abandon(DbContext? context)
    {
        if (
            context is not null
            && _states.TryGetValue(context, out SaveState? state)
        )
        {
            Detach(context, state);
            // The records that were inserted can still be in the transaction:
            // its next save is refused, or they would have no entry.
            state.Deferred.RemoveAll(item =>
                !state.Inserted.Contains(item.Root.Entry.Entity)
            );
            state.Uncounted = 0;
            state.Candidates.Clear();
        }
    }

    private static void Detach(DbContext context, SaveState state)
    {
        int dropped = 0;
        foreach (object row in state.Added)
        {
            EntityEntry entry = context.Entry(row);
            if (entry.State == EntityState.Added)
            {
                entry.State = EntityState.Detached;
                dropped++;
            }
        }
        state.Added.Clear();
        state.Uncounted = Math.Max(0, state.Uncounted - dropped / 2);
    }

    // An entity attached with Update or Attach has original values equal to
    // its current ones, so its old values would be wrong.
    private async Task ReloadDisconnectedAsync(
        Root root,
        bool sync,
        CancellationToken cancellationToken
    )
    {
        IEnumerable<EntityEntry> entries =
        [
            root.Entry,
            .. root.Owned.Select(item => item.Entry),
        ];
        foreach (EntityEntry entry in entries)
        {
            // Loaded by a tracking query or saved by this context: the
            // original values are the database's, unless Update marked
            // properties modified with unchanged values. A delete records
            // every old value and resolves its partition from them, so an
            // unknown deleted entity (a stub removed, or attached then
            // removed) is reloaded too.
            bool known = AuditLoadTracker.IsKnown(entry.Context, entry.Entity);
            bool deleted = entry.State == EntityState.Deleted;
            if (
                deleted
                    ? known
                    : entry.State != EntityState.Modified
                        || known && !Disconnected(entry)
            )
            {
                continue;
            }
            // A removed stub does not carry its owned values, and the
            // database read below covers the owner's own columns only: its
            // owned values would be missing, so it is refused.
            if (
                _writer.Options.DisconnectedUpdates
                    == AuditDisconnectedUpdates.Refuse
                || deleted && entry == root.Entry && MissingOwned(entry)
            )
            {
                throw new AuditException(AuditErrorCodes.DisconnectedUpdate);
            }
#pragma warning disable CA1849 // The synchronous save must stay synchronous.
            PropertyValues stored = (
                sync
                    ? entry.GetDatabaseValues()
                    : await entry.GetDatabaseValuesAsync(cancellationToken)
            ) ?? throw new AuditException(AuditErrorCodes.DisconnectedUpdate);
#pragma warning restore CA1849

            // Only the properties this save writes get database originals, so
            // an unmodified property of a stub stays unwritten instead of
            // becoming a change. The product's concurrency token keeps its
            // original value, so a row changed since the product (or this
            // read) saw it fails the save.
            foreach (IProperty property in entry.Metadata.GetProperties())
            {
                if (
                    !property.IsConcurrencyToken
                    && (deleted || entry.Property(property.Name).IsModified)
                )
                {
                    entry.OriginalValues[property] = stored[property];
                }
            }
            ReloadComplex(entry.ComplexProperties, stored, deleted);
        }
    }

    private static bool MissingOwned(EntityEntry entry) =>
        entry.Navigations.Any(navigation =>
            navigation.Metadata is INavigation owned
            && owned.ForeignKey.IsOwnership
            && !owned.IsOnDependent
            && (
                navigation.CurrentValue is null
                || navigation.CurrentValue
                    is System.Collections.IEnumerable items
                    && !items.Cast<object>().Any()
            )
        );

    // Complex type properties (and nested ones) take their originals from
    // the same database read.
    private static void ReloadComplex(
        IEnumerable<ComplexPropertyEntry> complexes,
        PropertyValues stored,
        bool deleted
    )
    {
        foreach (ComplexPropertyEntry complex in complexes)
        {
            foreach (PropertyEntry property in complex.Properties)
            {
                if (
                    !property.Metadata.IsConcurrencyToken
                    && (deleted || property.IsModified)
                )
                {
                    property.OriginalValue = stored[property.Metadata];
                }
            }
            ReloadComplex(complex.ComplexProperties, stored, deleted);
        }
    }

    // After a successful save the candidates' values are the database's,
    // once the transaction around the save commits (AuditLoadTracker).
    private void MarkSaved(DbContext context)
    {
        if (!_states.TryGetValue(context, out SaveState? state))
        {
            return;
        }
        AuditLoadTracker.RememberSaved(
            context,
            state.Candidates.Where(entity =>
                context.Entry(entity).State != EntityState.Detached
            )
        );
        state.Candidates.Clear();
    }

    private static bool Complete(EntityEntry entry) =>
        entry.Properties.All(property =>
            property.IsModified || property.Metadata.IsPrimaryKey()
        ) && entry.ComplexProperties.All(ComplexComplete);

    private static bool ComplexComplete(ComplexPropertyEntry entry) =>
        entry.Properties.All(property => property.IsModified)
        && entry.ComplexProperties.All(ComplexComplete);

    // Decided per property: a modified property whose original value equals
    // its current one was attached, not loaded, so its old value is unknown.
    // A concurrency token the product set on purpose does not hide that.
    private static bool Disconnected(EntityEntry entry) =>
        entry.Properties.Any(Unknown)
        || entry.ComplexProperties.Any(ComplexDisconnected);

    private static bool ComplexDisconnected(ComplexPropertyEntry entry) =>
        entry.Properties.Any(Unknown)
        || entry.ComplexProperties.Any(ComplexDisconnected);

    private static bool Unknown(PropertyEntry property) =>
        property.IsModified
        && !property.Metadata.IsConcurrencyToken
        && !property.Metadata.IsPrimaryKey()
        && property
            .Metadata.GetValueComparer()
            .Equals(property.OriginalValue, property.CurrentValue);

    private static bool Differs(PropertyEntry property) =>
        property.IsModified
        && !property
            .Metadata.GetValueComparer()
            .Equals(property.OriginalValue, property.CurrentValue);

    private static List<Root> Roots(DbContext context, AuditModel model)
    {
        List<EntityEntry> all = [.. context.ChangeTracker.Entries()];
        if (
            !all.Exists(entry =>
                entry.State
                    is EntityState.Added
                        or EntityState.Modified
                        or EntityState.Deleted
            )
        )
        {
            return [];
        }
        // Serves the owned entries only.
        var principals = new Dictionary<PrincipalKey, EntityEntry>();
        if (all.Exists(entry => entry.Metadata.IsOwned()))
        {
            foreach (EntityEntry entry in all)
            {
                foreach (IKey key in entry.Metadata.GetKeys())
                {
                    if (
                        key.GetReferencingForeignKeys()
                            .Any(foreign => foreign.IsOwnership)
                    )
                    {
                        principals.TryAdd(
                            new(key, Current(entry, key.Properties)),
                            entry
                        );
                    }
                }
            }
        }
        var roots = new Dictionary<object, Root>(
            ReferenceEqualityComparer.Instance
        );
        var order = new List<Root>();
        foreach (EntityEntry entry in all)
        {
            EntityEntry owner = entry;
            string prefix = "";
            while (owner.Metadata.IsOwned())
            {
                IForeignKey ownership = owner.Metadata.FindOwnership()!;
                string segment = ownership.PrincipalToDependent!.Name;
                if (!ownership.IsUnique)
                {
                    segment +=
                        "["
                        + string.Join(
                            ",",
                            owner
                                .Metadata.FindPrimaryKey()!
                                .Properties.Where(key =>
                                    !ownership.Properties.Contains(key)
                                )
                                .Select(key =>
                                    Provider(
                                            key,
                                            owner.Property(key).CurrentValue
                                        )
                                        .GetRawText()
                                )
                        )
                        + "]";
                }
                prefix = segment + "." + prefix;
                if (
                    !principals.TryGetValue(
                        new(
                            ownership.PrincipalKey,
                            Current(owner, ownership.Properties)
                        ),
                        out EntityEntry? next
                    )
                )
                {
                    break;
                }
                owner = next;
            }
            if (owner.Metadata.IsOwned())
            {
                // Without its owner the change would have no entry.
                if (
                    entry.State
                        is EntityState.Added
                            or EntityState.Modified
                            or EntityState.Deleted
                    && Audited(model, owner.Metadata)
                )
                {
                    throw new AuditException(
                        AuditErrorCodes.DisconnectedUpdate
                    );
                }
                continue;
            }
            if (model.Settings(owner.Metadata) is not { } settings)
            {
                continue;
            }
            if (!roots.TryGetValue(owner.Entity, out Root? root))
            {
                root = new Root(owner, settings);
                roots[owner.Entity] = root;
                order.Add(root);
            }
            if (!ReferenceEquals(owner.Entity, entry.Entity))
            {
                root.Owned.Add(new OwnedEntry(entry, prefix));
            }
        }
        return order;
    }

    // Whether an owned type belongs to a record that is audited.
    private static bool Audited(AuditModel model, IEntityType owned)
    {
        IEntityType owner = owned;
        while (owner.FindOwnership() is { } ownership)
        {
            owner = ownership.PrincipalEntityType;
        }
        return owner
            .GetDerivedTypesInclusive()
            .Any(type => model.Settings(type) is not null);
    }

    private static object?[] Current(
        EntityEntry entry,
        IReadOnlyList<IProperty> properties
    ) =>
        [
            .. properties.Select(property =>
                entry.Property(property).CurrentValue
            ),
        ];

    private static List<AuditPayloadField> Fields(Root root, bool created)
    {
        var fields = new List<AuditPayloadField>();
        AddFields(fields, root.Entry, "", root.Settings, created);
        foreach (OwnedEntry owned in root.Owned)
        {
            AddFields(
                fields,
                owned.Entry,
                owned.Prefix,
                root.Settings,
                created
            );
        }
        return fields;
    }

    private static void AddFields(
        List<AuditPayloadField> fields,
        EntityEntry entry,
        string prefix,
        AuditedRecordSettings settings,
        bool created
    )
    {
        EntityState state = created ? EntityState.Added : entry.State;
        if (
            state
            is not (
                EntityState.Added
                or EntityState.Modified
                or EntityState.Deleted
            )
        )
        {
            return;
        }
        bool owned = entry.Metadata.IsOwned();
        foreach (PropertyEntry property in entry.Properties)
        {
            if (owned && property.Metadata.IsPrimaryKey())
            {
                continue;
            }
            Field(fields, property, prefix, state, settings, created);
        }
        foreach (ComplexPropertyEntry complex in entry.ComplexProperties)
        {
            AddComplex(fields, complex, prefix, state, settings, created);
        }
    }

    private static void AddComplex(
        List<AuditPayloadField> fields,
        ComplexPropertyEntry complex,
        string prefix,
        EntityState state,
        AuditedRecordSettings settings,
        bool created
    )
    {
        string path = prefix + complex.Metadata.Name + ".";
        foreach (PropertyEntry property in complex.Properties)
        {
            Field(fields, property, path, state, settings, created);
        }
        foreach (ComplexPropertyEntry nested in complex.ComplexProperties)
        {
            AddComplex(fields, nested, path, state, settings, created);
        }
    }

    private static void Field(
        List<AuditPayloadField> fields,
        PropertyEntry property,
        string prefix,
        EntityState state,
        AuditedRecordSettings settings,
        bool created
    )
    {
        IProperty metadata = property.Metadata;
        string path = prefix + metadata.Name;
        AuditFieldCapture capture = settings.Capture(path);
        AuditFieldDeclaration? declared = settings.Declaration(path);
        string name = declared?.Key ?? path;
        bool excluded = capture == AuditFieldCapture.Excluded;
        switch (state)
        {
            case EntityState.Added
                when !created
                    && (
                        property.IsTemporary
                        || metadata.ValueGenerated
                            == ValueGenerated.OnAddOrUpdate
                    ):
                fields.Add(
                    Hinted(
                        new(name, capture, null, null)
                        {
                            StoreGenerated = true,
                        },
                        declared,
                        null,
                        null
                    )
                );
                break;
            case EntityState.Added:
                // An inserted record can have changed again since.
                object? value =
                    created && property.IsModified
                        ? property.OriginalValue
                        : property.CurrentValue;
                fields.Add(
                    Hinted(
                        new(
                            name,
                            capture,
                            null,
                            excluded ? null : Provider(metadata, value)
                        ),
                        declared,
                        null,
                        value
                    )
                );
                break;
            case EntityState.Deleted:
                fields.Add(
                    Hinted(
                        new(
                            name,
                            capture,
                            excluded
                                ? null
                                : Provider(metadata, property.OriginalValue),
                            null
                        ),
                        declared,
                        property.OriginalValue,
                        null
                    )
                );
                break;
            case EntityState.Modified
                when metadata.ValueGenerated.HasFlag(ValueGenerated.OnUpdate)
                    && !Differs(property):
                fields.Add(
                    Hinted(
                        new(name, capture, null, null)
                        {
                            StoreGenerated = true,
                        },
                        declared,
                        null,
                        null
                    )
                );
                break;
            case EntityState.Modified when Differs(property):
                fields.Add(
                    Hinted(
                        new(
                            name,
                            capture,
                            excluded
                                ? null
                                : Provider(metadata, property.OriginalValue),
                            excluded
                                ? null
                                : Provider(metadata, property.CurrentValue)
                        ),
                        declared,
                        property.OriginalValue,
                        property.CurrentValue
                    )
                );
                break;
            default:
                break;
        }
    }

    // Adds the declared hint. Enum labels come from the CLR values and only
    // for Plain fields: a label of a Protected or Excluded value could reveal
    // it. A label function that throws fails the save like any invalid value.
    private static AuditPayloadField Hinted(
        AuditPayloadField field,
        AuditFieldDeclaration? declared,
        object? oldValue,
        object? newValue
    )
    {
        if (declared?.Hint is not { } hint)
        {
            return field;
        }
        field = field with
        {
            Format = hint.Format,
            ReferenceType = hint.ReferenceType,
        };
        if (
            !hint.HasLabels
            || field.Capture != AuditFieldCapture.Plain
            || field.StoreGenerated
        )
        {
            return field;
        }
        try
        {
            return field with
            {
                OldLabel = Present(field.Old) ? hint.Label(oldValue) : null,
                NewLabel = Present(field.New) ? hint.Label(newValue) : null,
            };
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
    }

    private static bool Present(JsonElement? value) =>
        value is { ValueKind: not JsonValueKind.Null };

    // Values go through the property's converter, so the trail records what
    // the database stores, in invariant JSON.
    private static JsonElement Provider(
        IReadOnlyProperty property,
        object? value
    )
    {
        object? stored =
            value is not null
            && ((IProperty)property).GetTypeMapping().Converter is { } converter
                ? converter.ConvertToProvider(value)
                : value;
        if (stored is string text && !AuditCanonicalWriter.IsValid(text))
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        try
        {
            return JsonSerializer.SerializeToElement(
                stored,
                stored?.GetType() ?? typeof(object),
                Json
            );
        }
        catch (Exception error)
            when (error
                    is NotSupportedException
                        or ArgumentException
                        or InvalidOperationException
            )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
    }

    private static string Array(IEnumerable<JsonElement> values) =>
        "["
        + string.Join(",", values.Select(value => value.GetRawText()))
        + "]";

    private static AuditPartitionRequest Request(
        Root root,
        AuditActor actor,
        Dictionary<string, object?> values
    ) =>
        new(AuditStream.Records, actor.SubjectKey)
        {
            EntityType = root.Settings.EntityType,
            Values = values,
            ActorContextKey = actor.ContextKey,
        };

    private static AuditPartitionRequest ScopeRequest(
        Root root,
        Dictionary<string, object?> values
    ) =>
        new(AuditStream.Records, null)
        {
            EntityType = root.Settings.EntityType,
            Values = values,
        };

    // The key of an owner, with the values compared as EF Core does: as text,
    // two values of a type without a text of its own would be one.
    private sealed class PrincipalKey(IKey key, object?[] values)
        : IEquatable<PrincipalKey>
    {
        private readonly IKey _key = key;
        private readonly object?[] _values = values;

        public bool Equals(PrincipalKey? other) =>
            other is not null
            && _key == other._key
            && _key.Properties.Select(
                    (property, index) =>
                        property
                            .GetKeyValueComparer()
                            .Equals(_values[index], other._values[index])
                )
                .All(equal => equal);

        public override bool Equals(object? obj) => Equals(obj as PrincipalKey);

        public override int GetHashCode()
        {
            var hash = new HashCode();
            for (int index = 0; index < _values.Length; index++)
            {
                hash.Add(
                    _values[index] is { } value
                        ? _key.Properties[index]
                            .GetKeyValueComparer()
                            .GetHashCode(value)
                        : 0
                );
            }
            return hash.ToHashCode();
        }
    }

    private sealed class SaveState
    {
        public List<object> Candidates { get; } = [];
        public List<object> Added { get; } = [];

        // Entries that the metric does not have yet.
        public int Uncounted { get; set; }
        public List<Deferred> Deferred { get; } = [];

        // The entities that a save inserted since the last capture.
        public HashSet<object> Inserted { get; } =
            new(ReferenceEqualityComparer.Instance);

        public void OnStateChanged(
            object? sender,
            EntityStateChangedEventArgs change
        )
        {
            if (
                change.OldState == EntityState.Added
                && change.NewState == EntityState.Unchanged
            )
            {
                Inserted.Add(change.Entry.Entity);
            }
        }
    }

    private sealed class Root(EntityEntry entry, AuditedRecordSettings settings)
    {
        public EntityEntry Entry { get; } = entry;
        public AuditedRecordSettings Settings { get; } = settings;
        public List<OwnedEntry> Owned { get; } = [];
    }

    private sealed record OwnedEntry(EntityEntry Entry, string Prefix);

    private sealed record Deferred(
        Root Root,
        string Partition,
        AuditActor Actor,
        AuditReason? Reason,
        string? Authority,
        Guid TransactionId,
        long RecordedUtcTicks,
        Guid DbTransactionId
    );
}
