using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Options;
using Tasselli.Tenancy;

namespace Tasselli.Workflows.EntityFrameworkCore;

// The workflows of a scope, in contexts of its own. The drafts, the versions and what the editor offers are in
// EfWorkflowDrafts.cs.
internal sealed partial class EfWorkflowManagement(
    ITenantDatabaseRouter router,
    WorkflowModels models,
    WorkflowVersions versions,
    WorkflowScopes scopes,
    IOptions<WorkflowOptions> options,
    TimeProvider clock
) : IWorkflowManagement
{
    public async Task<bool> SeedAsync(
        string scope,
        string kind,
        string? variant,
        JsonElement definition,
        CancellationToken cancellationToken
    )
    {
        string name = variant ?? "";
        if (name.Length > 0 && !WorkflowKeys.IsKey(name))
        {
            throw new ArgumentException(
                "A variant with a workflow of its own has 1 to 64 letters, digits, '-' or '_'.",
                nameof(variant)
            );
        }
        string hash = WorkflowRecord.Hash(scope, kind, name);
        DbUpdateException failure;
        var id = Guid.NewGuid();
        await using (
            DbContext context = await OpenAsync(scope, cancellationToken)
                .ConfigureAwait(false)
        )
        {
            WorkflowKindModel mapped = Find(context, kind);
            if (name.Length > 0 && mapped.Variant is null)
            {
                throw new ArgumentException(
                    "The workflow kind '" + kind + "' has no variants.",
                    nameof(variant)
                );
            }
            if (
                await StoredAsync(context, hash, cancellationToken)
                    .ConfigureAwait(false)
                is not null
            )
            {
                return false;
            }
            string json = definition.GetRawText();
            await ValidateAsync(
                    context,
                    mapped,
                    scope,
                    name,
                    json,
                    cancellationToken
                )
                .ConfigureAwait(false);
            await RequireRoomAsync(context, scope, kind, cancellationToken)
                .ConfigureAwait(false);
            context.Add(
                new WorkflowRecord
                {
                    Id = id,
                    KeyHash = hash,
                    Scope = scope,
                    Kind = kind,
                    Variant = name,
                    Version = 1,
                }
            );
            context.Add(
                new WorkflowVersionRecord
                {
                    Id = Guid.NewGuid(),
                    WorkflowId = id,
                    Number = 1,
                    Definition = json,
                    PublishedUtcTicks = clock.GetUtcNow().UtcTicks,
                }
            );
            try
            {
                await context
                    .SaveChangesAsync(cancellationToken)
                    .ConfigureAwait(false);
                return true;
            }
            catch (DbUpdateException exception)
            {
                // The unique key lets one of two nodes win.
                failure = exception;
            }
        }
        await using DbContext reader = await OpenAsync(scope, cancellationToken)
            .ConfigureAwait(false);
        Guid? stored = await StoredAsync(reader, hash, cancellationToken)
            .ConfigureAwait(false);
        if (stored is null)
        {
            System
                .Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(
                    failure
                )
                .Throw();
        }
        // Ours when the answer of the commit was lost and a retry met its own row.
        return stored == id;
    }

    public async Task RemoveScopeAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        IExecutionStrategy strategy =
            context.Database.CreateExecutionStrategy();
        await strategy
            .ExecuteAsync(async () =>
            {
                await using IDbContextTransaction transaction = await context
                    .Database.BeginTransactionAsync(cancellationToken)
                    .ConfigureAwait(false);
                var rows = await context
                    .Set<WorkflowRecord>()
                    .AsNoTracking()
                    .Where(row => row.Scope == scope)
                    .Select(row => new { row.Id, row.Scope })
                    .ToListAsync(cancellationToken)
                    .ConfigureAwait(false);
                // The database may have compared without looking at the case.
                foreach (
                    Guid[] ids in rows.Where(row => row.Scope == scope)
                        .Select(row => row.Id)
                        .Chunk(Page)
                )
                {
                    await context
                        .Set<WorkflowRecord>()
                        .Where(row => ids.Contains(row.Id))
                        .ExecuteDeleteAsync(cancellationToken)
                        .ConfigureAwait(false);
                    await context
                        .Set<WorkflowVersionRecord>()
                        .Where(row => ids.Contains(row.WorkflowId))
                        .ExecuteDeleteAsync(cancellationToken)
                        .ConfigureAwait(false);
                }
                await transaction
                    .CommitAsync(cancellationToken)
                    .ConfigureAwait(false);
            })
            .ConfigureAwait(false);
    }

    private const int Page = 500;

    // The database of the scope. A scope without one is as unknown as a workflow that does not exist.
    private async Task<DbContext> OpenAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        if (!WorkflowVersions.IsScope(scope))
        {
            throw new WorkflowException(WorkflowErrors.NotFound);
        }
        TenantDatabase database = await router
            .ForScopeAsync(scope, cancellationToken)
            .ConfigureAwait(false)
            ?? throw new WorkflowException(WorkflowErrors.NotFound);
        return await router
            .OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    private WorkflowKindModel Find(DbContext context, string kind) =>
        models.Of(context).Kinds.FirstOrDefault(item => item.Kind.Key == kind)
        ?? throw new ArgumentException(
            "The workflow kind '"
                + kind
                + "' is not declared, or the database of the scope does not map it.",
            nameof(kind)
        );

    private static async Task<Guid?> StoredAsync(
        DbContext context,
        string hash,
        CancellationToken cancellationToken
    ) =>
        await context
            .Set<WorkflowRecord>()
            .AsNoTracking()
            .Where(row => row.KeyHash == hash)
            .Select(row => (Guid?)row.Id)
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

    // The first version of a variant keeps the states of the workflow without variant, because entities are in them.
    private async Task ValidateAsync(
        DbContext context,
        WorkflowKindModel kind,
        string scope,
        string variant,
        string json,
        CancellationToken cancellationToken
    )
    {
        IReadOnlyCollection<string> published = [];
        if (variant.Length > 0)
        {
            try
            {
                WorkflowInForce shared = await versions
                    .ReadAsync(
                        context,
                        scope,
                        kind.Kind.Key,
                        null,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                published =
                [
                    .. shared.Definition.States.Select(state => state.Key),
                ];
            }
            catch (WorkflowException exception)
                when (exception.Code == WorkflowErrors.NotConfigured)
            {
                // No entity has a state yet.
            }
        }
        WorkflowCatalog catalog = await scopes
            .WholeAsync(
                kind,
                scope,
                variant.Length == 0 ? null : variant,
                cancellationToken
            )
            .ConfigureAwait(false);
        WorkflowValidation validation = WorkflowValidator.Validate(
            json,
            catalog,
            published,
            catalog.ToInfo().Roles
        );
        if (validation.Definition is null)
        {
            throw new WorkflowException(validation.Problems);
        }
    }

    private async Task RequireRoomAsync(
        DbContext context,
        string scope,
        string kind,
        CancellationToken cancellationToken
    )
    {
        List<string> stored = await context
            .Set<WorkflowRecord>()
            .Where(row => row.Scope == scope && row.Kind == kind)
            .Select(row => row.Scope)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        // The database may have compared without looking at the case.
        if (
            stored.Count(item => item == scope)
            >= options.Value.MaximumWorkflows
        )
        {
            throw new WorkflowException(WorkflowErrors.LimitReached);
        }
    }
}
