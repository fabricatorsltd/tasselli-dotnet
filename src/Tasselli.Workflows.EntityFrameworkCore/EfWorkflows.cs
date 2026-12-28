using System.Globalization;
using System.Linq.Expressions;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Workflows.EntityFrameworkCore;

internal sealed class EfWorkflows(
    IServiceProvider services,
    WorkflowModels models,
    WorkflowVersions versions,
    WorkflowScopes scopes,
    WorkflowSaveInterceptor interceptor,
    IWorkflowEffects effects,
    TimeProvider clock
) : IWorkflows
{
    public async Task<WorkflowView> ViewAsync<TEntity>(
        DbContext db,
        TEntity entity,
        PermissionActor actor,
        string? locale,
        CancellationToken cancellationToken
    )
        where TEntity : class
    {
        Opened opened = await OpenAsync(db, entity, actor, cancellationToken)
            .ConfigureAwait(false);
        string state = opened.RequireStored();
        WorkflowDefinition definition = opened.Version.Definition;
        Call call = await CallAsync(
                opened,
                [
                    .. definition.Transitions.Where(transition =>
                        transition.Who.Count > 0
                        && definition.Leads(transition, state)
                    ),
                ],
                cancellationToken
            )
            .ConfigureAwait(false);
        IReadOnlyList<WorkflowOffer> offers = await call
            .Rules.OffersAsync(state, locale, cancellationToken)
            .ConfigureAwait(false);
        return new WorkflowView(
            (definition.State(state) ?? Unknown(state)).ToState(locale),
            [
                .. offers.Select(offer => new WorkflowTransitionView(
                    offer.Transition.Key,
                    offer.Transition.Label.In(locale),
                    offer.To.ToState(locale),
                    offer.Allowed,
                    offer.Message
                )
                {
                    CanOverride = offer.CanOverride,
                }),
            ]
        );
    }

    public async Task<WorkflowMove> StartAsync<TEntity>(
        DbContext db,
        TEntity entity,
        PermissionActor actor,
        CancellationToken cancellationToken
    )
        where TEntity : class
    {
        Opened opened = await OpenAsync(db, entity, actor, cancellationToken)
            .ConfigureAwait(false);
        opened.RequireNoMove();
        if (opened.Entry.State != EntityState.Added)
        {
            throw new InvalidOperationException(
                "StartAsync is for a new entity: add it to the context first."
            );
        }
        Call call = await CallAsync(opened, [], cancellationToken, start: true)
            .ConfigureAwait(false);
        return await ApplyAsync(
                call,
                await call
                    .Rules.StartAsync(cancellationToken)
                    .ConfigureAwait(false),
                null,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    public Task<WorkflowMove> MoveAsync<TEntity>(
        DbContext db,
        TEntity entity,
        string transition,
        PermissionActor actor,
        string? locale,
        CancellationToken cancellationToken
    )
        where TEntity : class =>
        MoveAsync(
            db,
            entity,
            transition,
            actor,
            locale,
            reason: null,
            cancellationToken
        );

    public async Task<WorkflowMove> MoveAsync<TEntity>(
        DbContext db,
        TEntity entity,
        string transition,
        PermissionActor actor,
        string? locale,
        string? reason,
        CancellationToken cancellationToken
    )
        where TEntity : class
    {
        ArgumentNullException.ThrowIfNull(transition);
        Opened opened = await OpenAsync(db, entity, actor, cancellationToken)
            .ConfigureAwait(false);
        opened.RequireNoMove();
        string state = opened.RequireStored();
        Call call = await CallAsync(
                opened,
                opened.Version.Definition.Transition(transition) is { } found
                    ? [found]
                    : [],
                cancellationToken
            )
            .ConfigureAwait(false);
        return await ApplyAsync(
                call,
                await call
                    .Rules.MoveAsync(
                        state,
                        transition,
                        locale,
                        reason,
                        cancellationToken
                    )
                    .ConfigureAwait(false),
                state,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    public async Task<WorkflowMove?> TriggerAsync<TEntity>(
        DbContext db,
        TEntity entity,
        string trigger,
        PermissionActor actor,
        CancellationToken cancellationToken
    )
        where TEntity : class
    {
        ArgumentNullException.ThrowIfNull(trigger);
        Opened opened = await OpenAsync(db, entity, actor, cancellationToken)
            .ConfigureAwait(false);
        opened.RequireNoMove();
        string state = opened.RequireStored();
        WorkflowDefinition definition = opened.Version.Definition;
        Call call = await CallAsync(
                opened,
                [
                    .. definition.Transitions.Where(transition =>
                        transition.Trigger == trigger
                        && definition.Leads(transition, state)
                    ),
                ],
                cancellationToken
            )
            .ConfigureAwait(false);
        return
            await call
                .Rules.TriggerAsync(state, trigger, cancellationToken)
                .ConfigureAwait(false)
                is { } decision
            ? await ApplyAsync(call, decision, state, cancellationToken)
                .ConfigureAwait(false)
            : null;
    }

    public async Task<WorkflowMove> PlaceAsync<TEntity>(
        DbContext db,
        TEntity entity,
        string state,
        PermissionActor actor,
        CancellationToken cancellationToken
    )
        where TEntity : class
    {
        ArgumentNullException.ThrowIfNull(state);
        Opened opened = await OpenAsync(
                db,
                entity,
                actor,
                cancellationToken,
                place: true
            )
            .ConfigureAwait(false);
        opened.RequireNoMove();
        string? from =
            opened.Entry.State == EntityState.Added
                ? null
                : opened.RequireStored();
        WorkflowDefinition definition = opened.Version.Definition;
        if (definition.State(state) is not { Retired: false } to)
        {
            throw new WorkflowException(WorkflowErrors.OtherState);
        }
        Call call = await CallAsync(opened, [], cancellationToken)
            .ConfigureAwait(false);
        return await ApplyAsync(
                call,
                new WorkflowDecision(
                    null,
                    from is null
                        ? null
                        : definition.State(from) ?? Unknown(from),
                    to,
                    [],
                    "place"
                ),
                from,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    public async Task SaveAsync(
        DbContext db,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(db);
        RequireInterceptor(db);
        var tracking = WorkflowTracking.Of(db);
        tracking.RequireUsable();
        IReadOnlySet<object> moved = tracking.Moved();
        if (moved.Count > 0)
        {
            // Here too, because a refusal below blocks the context.
            WorkflowTracking.RequireWholeSave(db);
        }
        try
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (moved.Count > 0)
        {
            // An interceptor that refuses the save tells nobody.
            tracking.Block(db);
            if (
                exception is DbUpdateConcurrencyException conflict
                && conflict.Entries.Any(entry => moved.Contains(entry.Entity))
            )
            {
                throw new WorkflowException(WorkflowErrors.Changed);
            }
            throw;
        }
    }

    public async Task<IReadOnlyList<WorkflowState>> StatesAsync<TEntity>(
        DbContext db,
        string scope,
        string? variant,
        string? locale,
        CancellationToken cancellationToken
    )
        where TEntity : class
    {
        WorkflowKindModel kind = await OpenAsync<TEntity>(
                db,
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        WorkflowInForce version = await versions
            .ReadAsync(db, scope, kind.Kind.Key, variant, cancellationToken)
            .ConfigureAwait(false);
        return
        [
            .. version.Definition.States.Select(state => state.ToState(locale)),
        ];
    }

    public async Task<Expression<Func<TEntity, bool>>> WhereAsync<TEntity>(
        DbContext db,
        string scope,
        Func<WorkflowState, bool> states,
        CancellationToken cancellationToken
    )
        where TEntity : class
    {
        ArgumentNullException.ThrowIfNull(states);
        WorkflowKindModel kind = await OpenAsync<TEntity>(
                db,
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        return WorkflowFilter.Build<TEntity>(
            kind.Kind,
            await versions
                .ChooseAsync(
                    db,
                    scope,
                    kind.Kind.Key,
                    states,
                    cancellationToken
                )
                .ConfigureAwait(false)
        );
    }

    private async Task<WorkflowKindModel> OpenAsync<TEntity>(
        DbContext db,
        string scope,
        CancellationToken cancellationToken
    )
        where TEntity : class
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(scope);
        WorkflowKindModel kind = models
            .Of(db)
            .Find(db.Model.FindEntityType(typeof(TEntity)))
            ?? throw Undeclared(typeof(TEntity).Name);
        await versions
            .RequireStoreAsync(db, scope, cancellationToken)
            .ConfigureAwait(false);
        return kind;
    }

    private async Task<Opened> OpenAsync(
        DbContext db,
        object entity,
        PermissionActor actor,
        CancellationToken cancellationToken,
        bool place = false
    )
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(entity);
        ArgumentNullException.ThrowIfNull(actor);
        RequireInterceptor(db);
        var tracking = WorkflowTracking.Of(db);
        tracking.RequireUsable();
        EntityEntry entry = db.Entry(entity);
        WorkflowKindModel kind = models.Of(db).Find(entry.Metadata)
            ?? throw Undeclared(entry.Metadata.DisplayName());
        if (entry.State is EntityState.Detached or EntityState.Deleted)
        {
            throw new InvalidOperationException(
                "The context does not track the "
                    + entry.Metadata.DisplayName()
                    + ", or is deleting it. Read or add it with this context."
            );
        }
        string scope = kind.Kind.Scope(entity);
        await versions
            .RequireStoreAsync(db, scope, cancellationToken)
            .ConfigureAwait(false);
        // Rules are those of the variant that was loaded: a request can have changed the one in memory. A placement
        // follows a variant that the host changed.
        string? variant = null;
        if (kind.Variant is { } property)
        {
            PropertyEntry named = entry.Property(property);
            variant = (string?)(
                place || entry.State == EntityState.Added
                    ? named.CurrentValue
                    : named.OriginalValue
            );
        }
        return new Opened(
            db,
            entry,
            kind,
            tracking,
            actor,
            scope,
            variant,
            await versions
                .ReadAsync(db, scope, kind.Kind.Key, variant, cancellationToken)
                .ConfigureAwait(false)
        );
    }

    // The catalog and the values that these transitions need.
    private async Task<Call> CallAsync(
        Opened opened,
        IReadOnlyList<WorkflowTransition> transitions,
        CancellationToken cancellationToken,
        bool start = false
    )
    {
        WorkflowDefinition definition = opened.Version.Definition;
        var fields = transitions
            .SelectMany(transition =>
                transition
                    .WhoFields.Concat(transition.ConditionFields)
                    .Concat(transition.EffectFields)
            )
            .Concat(start ? definition.StartEffectFields : [])
            .ToHashSet(StringComparer.Ordinal);
        WorkflowCatalog catalog = await scopes
            .ForAsync(
                opened.Kind,
                opened.Scope,
                opened.Variant,
                fields,
                transitions
                    .SelectMany(transition => transition.Effects)
                    .Concat(start ? definition.StartEffects : []),
                cancellationToken
            )
            .ConfigureAwait(false);
        WorkflowKind kind = opened.Kind.Kind;
        var reader = new WorkflowEntityReader(
            opened.Db,
            opened.Entry,
            kind,
            catalog,
            scopes.CustomFields
        );
        var values = new WorkflowValues(reader.ReadAsync);
        var moment = new WorkflowMoment(
            clock.GetUtcNow(),
            kind.TimeZone?.Invoke(opened.Entry.Entity) is { } zone
                ? TimeZoneInfo.FindSystemTimeZoneById(zone)
                : TimeZoneInfo.Utc
        );
        string key = KeyOf(opened);
        return new Call(
            opened,
            catalog,
            reader,
            values,
            moment,
            key,
            new WorkflowRules(
                definition,
                catalog,
                values,
                new WorkflowAdmission(
                    new WorkflowActor(opened.Actor),
                    new PermissionResource(kind.Key, key, opened.Scope),
                    opened.Scope,
                    services.GetService<PermissionChecker>()
                        ?? new PermissionChecker(new PermissionCatalog([])),
                    scopes.Roles
                ),
                moment
            )
        );
    }

    // Everything was checked. From here on a failure leaves rows in the context that only a whole save may store.
    private async Task<WorkflowMove> ApplyAsync(
        Call call,
        WorkflowDecision decision,
        string? from,
        CancellationToken cancellationToken
    )
    {
        (Opened opened, WorkflowMoment moment) = (call.Opened, call.Moment);
        (DbContext db, EntityEntry entry, WorkflowKindModel kind) = (
            opened.Db,
            opened.Entry,
            opened.Kind
        );
        WorkflowTracking tracking = opened.Tracking;
        // The reads of the call ran code of the host.
        tracking.RequireUsable();
        var move = new WorkflowMove(
            Guid.CreateVersion7(moment.Now),
            kind.Kind.Key,
            call.EntityKey,
            opened.Scope,
            opened.Version.Number,
            decision.Transition?.Key,
            from,
            decision.To.Key,
            opened.Actor,
            moment.Now,
            decision.Authority
        )
        {
            OverrideReason = decision.Override?.Reason,
            Unmet = decision.Override?.Unmet ?? [],
        };
        var pending = new WorkflowPending(kind.State, from, move.To);
        var run = new WorkflowRun(
            services,
            db,
            entry,
            kind.Kind,
            move,
            decision,
            opened.Version.Definition,
            call.Catalog,
            call.Values,
            new WorkflowTextValues(
                call.Catalog,
                call.Values,
                moment.Zone,
                decision
            )
        );
        try
        {
            tracking.Begin(db, entry.Entity, pending);
            PropertyEntry state = entry.Property(kind.State);
            state.CurrentValue = move.To;
            if (from is not null)
            {
                // Also when the state stays the same, so that the save compares it.
                state.IsModified = true;
            }
            if (kind.Since is { } since)
            {
                entry.Property(since).CurrentValue = move.At;
            }
            tracking.Running = true;
            foreach (WorkflowEffect effect in decision.Effects)
            {
                if (effect is WorkflowActionCall action)
                {
                    await kind
                        .Kind.Actions[action.Key]
                        .Run(
                            services,
                            db,
                            entry.Entity,
                            move,
                            action.Parameters,
                            cancellationToken
                        )
                        .ConfigureAwait(false);
                    continue;
                }
                call.Reader.Refresh(
                    WorkflowEffect.ReadFields([effect]),
                    call.Values
                );
                await effects
                    .WriteAsync(run, effect, cancellationToken)
                    .ConfigureAwait(false);
            }
            await effects
                .MovedAsync(run, cancellationToken)
                .ConfigureAwait(false);
            if (!pending.IsWhole(entry))
            {
                throw new InvalidOperationException(
                    "An action of a workflow changed the state that the move had set, or detached the entity."
                );
            }
        }
        catch
        {
            tracking.Block(db);
            throw;
        }
        finally
        {
            tracking.Running = false;
        }
        return move;
    }

    private void RequireInterceptor(DbContext db)
    {
        if (
            db.GetService<IDbContextOptions>()
                .FindExtension<CoreOptionsExtension>()
                ?.Interceptors?.Contains(interceptor) != true
        )
        {
            throw new InvalidOperationException(
                db.GetType().Name
                    + " does not check its saves: call AddTasselliWorkflowStore for it, and build its options from the services."
            );
        }
    }

    // Empty while the database has not generated it.
    private static string KeyOf(Opened opened)
    {
        PropertyEntry[] key =
        [
            .. opened.Kind.Key.Properties.Select(property =>
                opened.Entry.Property(property)
            ),
        ];
        if (Array.Exists(key, property => property.IsTemporary))
        {
            return "";
        }
        string[] values = Array.ConvertAll(key, property =>
            Convert.ToString(
                property.CurrentValue,
                CultureInfo.InvariantCulture
            ) ?? ""
        );
        return values.Length == 1
            ? values[0]
            : JsonSerializer.Serialize(values);
    }

    // A state that the workflow lacks: its entity shows the key, and PlaceAsync repairs it.
    private static WorkflowStateNode Unknown(string state) =>
        new(state, state, WorkflowCategory.InProgress, [], [], true, "");

    private static InvalidOperationException Undeclared(string entity) =>
        new(
            entity
                + " has no workflow kind that this context maps: declare it with AddTasselliWorkflows."
        );

    private sealed record Opened(
        DbContext Db,
        EntityEntry Entry,
        WorkflowKindModel Kind,
        WorkflowTracking Tracking,
        PermissionActor Actor,
        string Scope,
        string? Variant,
        WorkflowInForce Version
    )
    {
        // The state that was loaded, whatever is in memory now.
        public string RequireStored() =>
            Entry.State == EntityState.Added
                ? throw new InvalidOperationException(
                    "The entity is not saved yet: it gets its first state from StartAsync."
                )
                : (string)Entry.Property(Kind.State).OriginalValue!;

        public void RequireNoMove()
        {
            if (Tracking.Holds(Entry.Entity))
            {
                throw new InvalidOperationException(
                    "The entity already moved: save before it moves again."
                );
            }
        }
    }

    private sealed record Call(
        Opened Opened,
        WorkflowCatalog Catalog,
        WorkflowEntityReader Reader,
        WorkflowValues Values,
        WorkflowMoment Moment,
        string EntityKey,
        WorkflowRules Rules
    );
}
