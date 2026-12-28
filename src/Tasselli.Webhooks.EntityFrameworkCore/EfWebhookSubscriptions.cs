using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Auditing;
using Tasselli.Kernel.Webhooks;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// The management of one tenant's subscriptions. Every member takes the scope
// and reads and writes rows of that scope only, so an id of another scope is
// as unknown as a guessed one; it does no authorization. Every change runs in
// one transaction with its audit entry. The test message, the challenge, the
// log, redelivery and recovery are in EfWebhookDeliveries.cs.
internal sealed partial class EfWebhookSubscriptions(
    ITenantDatabaseRouter router,
    WebhookRuntime runtime,
    WebhookUrlChecker checker
) : IWebhookSubscriptions, IWebhookVerification
{
    private const int MaximumOverlapDays = 7;
    private const int CreateAttempts = 6;

    public Task<IReadOnlyList<WebhookTypeInfo>> TypesAsync(
        string scope,
        CancellationToken cancellationToken
    ) => TypesCoreAsync(scope, cancellationToken);

    public async Task<IReadOnlyList<WebhookSubscription>> ListAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            WebhookSubscriptionRecord[] rows = await context
                .Set<WebhookSubscriptionRecord>()
                .AsNoTracking()
                .Where(row => row.Scope == scope)
                .OrderBy(row => row.CreatedUtcTicks)
                .ThenBy(row => row.Id)
                .ToArrayAsync(cancellationToken);
            rows = [.. rows.Where(row => WebhookScopes.Same(row.Scope, scope))];
            WebhookSecretRecord[] secrets = await context
                .Set<WebhookSecretRecord>()
                .AsNoTracking()
                .Where(row => row.Scope == scope)
                .ToArrayAsync(cancellationToken);
            return
            [
                .. rows.Select(row =>
                    Map(
                        row,
                        secrets.Where(item => item.SubscriptionId == row.Id)
                    )
                ),
            ];
        }
    }

    public async Task<WebhookSubscription?> GetAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            return await ReadAsync(context, scope, id, cancellationToken);
        }
    }

    public async Task<(
        WebhookSubscription Subscription,
        WebhookSecretIssued Secret
    )> CreateAsync(
        string scope,
        WebhookSubscriptionRequest request,
        CancellationToken cancellationToken
    )
    {
        WebhookSubscriptionCreated created = await CreateCoreAsync(
            scope,
            request,
            Guid.NewGuid(),
            false,
            cancellationToken
        );
        return (created.Subscription, created.Secret!);
    }

    public async Task<WebhookSubscriptionCreated> CreateAsync(
        string scope,
        WebhookSubscriptionRequest request,
        string requestKey,
        CancellationToken cancellationToken
    )
    {
        if (!WebhookKeys.IsSourceKey(requestKey))
        {
            throw new WebhookException(WebhookErrors.Invalid);
        }
        return await CreateCoreAsync(
            scope,
            request,
            KeyedId(scope, requestKey),
            true,
            cancellationToken
        );
    }

    public async Task<WebhookSubscription> UpdateAsync(
        string scope,
        Guid id,
        WebhookSubscriptionRequest request,
        long version,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            WebhookSubscriptionRecord current = await FindAsync(
                context,
                scope,
                id,
                cancellationToken
            );
            if (current.Version != version)
            {
                throw new WebhookException(WebhookErrors.Conflict);
            }
            Checked checkedRequest = await CheckAsync(
                scope,
                current.Url,
                request,
                cancellationToken,
                id
            );
            bool urlChanged = !string.Equals(
                checkedRequest.Url,
                current.Url,
                StringComparison.Ordinal
            );
            // Off, a URL change keeps the state.
            bool unproven = urlChanged && runtime.Options.VerifyEndpoints;
            long now = Now();
            string? actor = await ActorAsync(cancellationToken);
            WebhookSubscription stored = await WebhookStrategy.RunAsync(
                context,
                async () =>
                {
                    context.ChangeTracker.Clear();
                    await using IDbContextTransaction transaction =
                        await context.Database.BeginTransactionAsync(
                            cancellationToken
                        );
                    StoredState? before = unproven
                        ? await LockStateAsync(
                            context,
                            scope,
                            id,
                            cancellationToken
                        )
                        : null;
                    long urlChangedAt = urlChanged
                        ? now
                        : current.UrlChangedUtcTicks;
                    int changed = await context
                        .Set<WebhookSubscriptionRecord>()
                        .Where(row =>
                            row.Id == id
                            && row.Scope == scope
                            && row.Version == version
                        )
                        .ExecuteUpdateAsync(
                            update =>
                                update
                                    .SetProperty(
                                        row => row.Url,
                                        checkedRequest.Url
                                    )
                                    .SetProperty(
                                        row => row.Types,
                                        checkedRequest.TypesText
                                    )
                                    .SetProperty(
                                        row => row.AllTypes,
                                        request.AllTypes
                                    )
                                    .SetProperty(
                                        row => row.Description,
                                        request.Description
                                    )
                                    .SetProperty(
                                        row => row.UrlChangedUtcTicks,
                                        urlChangedAt
                                    )
                                    // The proof was of the old URL. The state is
                                    // the one stored now: a confirmation or an
                                    // automatic disable raises no version.
                                    .SetProperty(
                                        row => row.VerifiedUtcTicks,
                                        row =>
                                            urlChanged
                                                ? null
                                                : row.VerifiedUtcTicks
                                    )
                                    .SetProperty(
                                        row => row.State,
                                        row =>
                                            unproven
                                            && row.State
                                                == WebhookSubscriptionState.Enabled
                                                ? WebhookSubscriptionState.Unverified
                                                : row.State
                                    )
                                    // A new URL gets a fresh chance: the pause and the
                                    // failure state were earned by the old endpoint.
                                    // A types-only change keeps them as stored now.
                                    .SetProperty(
                                        row => row.PausedUntilUtcTicks,
                                        row =>
                                            urlChanged
                                                ? null
                                                : row.PausedUntilUtcTicks
                                    )
                                    .SetProperty(
                                        row => row.FailingSinceUtcTicks,
                                        row =>
                                            urlChanged
                                                ? null
                                                : row.FailingSinceUtcTicks
                                    )
                                    .SetProperty(
                                        row => row.FailureCount,
                                        row => urlChanged ? 0 : row.FailureCount
                                    )
                                    .SetProperty(
                                        row => row.GoneStreak,
                                        row => urlChanged ? 0 : row.GoneStreak
                                    )
                                    .SetProperty(
                                        row => row.GoneSinceUtcTicks,
                                        row =>
                                            urlChanged
                                                ? null
                                                : row.GoneSinceUtcTicks
                                    )
                                    .SetProperty(
                                        row => row.GoneLastUtcTicks,
                                        row =>
                                            urlChanged
                                                ? null
                                                : row.GoneLastUtcTicks
                                    )
                                    .SetProperty(
                                        row => row.Warned,
                                        row => !urlChanged && row.Warned
                                    )
                                    .SetProperty(row => row.UpdatedBy, actor)
                                    .SetProperty(
                                        row => row.Version,
                                        version + 1
                                    ),
                            cancellationToken
                        );
                    if (changed != 1)
                    {
                        throw new WebhookException(WebhookErrors.Conflict);
                    }
                    if (urlChanged)
                    {
                        // What was addressed to the old URL ends here.
                        await context
                            .Set<WebhookDeliveryRecord>()
                            .Where(row =>
                                row.SubscriptionId == id
                                && row.Scope == scope
                                && (
                                    row.State == WebhookDeliveryState.Pending
                                    || row.State == WebhookDeliveryState.Leased
                                )
                            )
                            .ExecuteUpdateAsync(
                                update =>
                                    update
                                        .SetProperty(
                                            row => row.State,
                                            WebhookDeliveryState.Failed
                                        )
                                        .SetProperty(
                                            row => row.EndReason,
                                            (WebhookDeliveryEndReason?)
                                                WebhookDeliveryEndReason.UrlChanged
                                        )
                                        .SetProperty(
                                            row => row.CompletedUtcTicks,
                                            (long?)now
                                        )
                                        .SetProperty(
                                            row => row.LeaseToken,
                                            (Guid?)null
                                        )
                                        .SetProperty(
                                            row => row.LeaseExpiresUtcTicks,
                                            (long?)null
                                        ),
                                cancellationToken
                            );
                    }
                    ImmutableArray<AuditFieldChange> changes =
                    [
                        WebhookAudit.Change(
                            "url",
                            WebhookAudit.Origin(current.Url),
                            WebhookAudit.Origin(checkedRequest.Url)
                        ),
                        WebhookAudit.Change(
                            "types",
                            TypesOf(current),
                            checkedRequest.Types
                        ),
                        WebhookAudit.Change(
                            "allTypes",
                            current.AllTypes,
                            request.AllTypes
                        ),
                    ];
                    if (before is { } was)
                    {
                        changes = changes.Add(
                            StateChange(
                                was.State,
                                was.State == WebhookSubscriptionState.Enabled
                                    ? WebhookSubscriptionState.Unverified
                                    : was.State
                            )
                        );
                    }
                    await WebhookAudit.AppendAsync(
                        runtime.Ports,
                        context,
                        urlChanged
                            ? "webhooks.url-changed"
                            : "webhooks.subscription-updated",
                        id.ToString("D"),
                        AuditAction.Modified,
                        changes,
                        system: false,
                        cancellationToken
                    );
                    await context.SaveChangesAsync(cancellationToken);
                    // Before the commit, so that a failed read changes nothing.
                    WebhookSubscription read = await ReadAsync(
                        context,
                        scope,
                        id,
                        cancellationToken
                    ) ?? throw new WebhookException(WebhookErrors.NotFound);
                    await transaction.CommitAsync(cancellationToken);
                    return read;
                }
            );
            return stored;
        }
    }

    public async Task<WebhookSubscription> SetEnabledAsync(
        string scope,
        Guid id,
        bool enabled,
        long version,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            WebhookSubscriptionRecord current = await FindAsync(
                context,
                scope,
                id,
                cancellationToken
            );
            if (current.Version != version)
            {
                throw new WebhookException(WebhookErrors.Conflict);
            }
            string? actor = await ActorAsync(cancellationToken);
            bool verify = runtime.Options.VerifyEndpoints;
            WebhookSubscription stored = await WebhookStrategy.RunAsync(
                context,
                async () =>
                {
                    context.ChangeTracker.Clear();
                    await using IDbContextTransaction transaction =
                        await context.Database.BeginTransactionAsync(
                            cancellationToken
                        );
                    StoredState before = verify
                        ? await LockStateAsync(
                            context,
                            scope,
                            id,
                            cancellationToken
                        )
                        : new(
                            current.State,
                            current.VerifiedUtcTicks is not null
                        );
                    IQueryable<WebhookSubscriptionRecord> target = context
                        .Set<WebhookSubscriptionRecord>()
                        .Where(row =>
                            row.Id == id
                            && row.Scope == scope
                            && row.Version == version
                        );
                    int changed = enabled
                        ? await target.ExecuteUpdateAsync(
                            update =>
                                update
                                    // An enabled subscription keeps its state
                                    // without a proof: it was enabled before the
                                    // option was on.
                                    .SetProperty(
                                        row => row.State,
                                        row =>
                                            verify
                                            && row.State
                                                != WebhookSubscriptionState.Enabled
                                            && row.VerifiedUtcTicks == null
                                                ? WebhookSubscriptionState.Unverified
                                                : WebhookSubscriptionState.Enabled
                                    )
                                    .SetProperty(
                                        row => row.DisabledReason,
                                        (WebhookDisableReason?)null
                                    )
                                    .SetProperty(
                                        row => row.FailingSinceUtcTicks,
                                        (long?)null
                                    )
                                    .SetProperty(row => row.FailureCount, 0)
                                    .SetProperty(row => row.GoneStreak, 0)
                                    .SetProperty(
                                        row => row.GoneSinceUtcTicks,
                                        (long?)null
                                    )
                                    .SetProperty(
                                        row => row.GoneLastUtcTicks,
                                        (long?)null
                                    )
                                    .SetProperty(
                                        row => row.PausedUntilUtcTicks,
                                        (long?)null
                                    )
                                    .SetProperty(row => row.Warned, false)
                                    .SetProperty(row => row.NoticeSent, false)
                                    .SetProperty(row => row.UpdatedBy, actor)
                                    .SetProperty(
                                        row => row.Version,
                                        version + 1
                                    ),
                            cancellationToken
                        )
                        : await target.ExecuteUpdateAsync(
                            update =>
                                update
                                    .SetProperty(
                                        row => row.State,
                                        WebhookSubscriptionState.Disabled
                                    )
                                    .SetProperty(
                                        row => row.DisabledReason,
                                        (WebhookDisableReason?)
                                            WebhookDisableReason.Person
                                    )
                                    .SetProperty(row => row.UpdatedBy, actor)
                                    .SetProperty(
                                        row => row.Version,
                                        version + 1
                                    ),
                            cancellationToken
                        );
                    if (changed != 1)
                    {
                        throw new WebhookException(WebhookErrors.Conflict);
                    }
                    await WebhookAudit.AppendAsync(
                        runtime.Ports,
                        context,
                        enabled
                            ? "webhooks.subscription-enabled"
                            : "webhooks.subscription-disabled",
                        id.ToString("D"),
                        AuditAction.Modified,
                        [
                            StateChange(
                                before.State,
                                !enabled ? WebhookSubscriptionState.Disabled
                                    : verify
                                    && before.State
                                        != WebhookSubscriptionState.Enabled
                                    && !before.Verified
                                        ? WebhookSubscriptionState.Unverified
                                    : WebhookSubscriptionState.Enabled
                            ),
                        ],
                        system: false,
                        cancellationToken
                    );
                    await context.SaveChangesAsync(cancellationToken);
                    // Before the commit, so that a failed read changes nothing.
                    WebhookSubscription read = await ReadAsync(
                        context,
                        scope,
                        id,
                        cancellationToken
                    ) ?? throw new WebhookException(WebhookErrors.NotFound);
                    await transaction.CommitAsync(cancellationToken);
                    return read;
                }
            );
            if (!enabled)
            {
                WebhookTelemetry.Count(
                    WebhookTelemetry.Disabled,
                    "reason",
                    "person"
                );
            }
            return stored;
        }
    }

    public async Task DeleteAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            await FindAsync(context, scope, id, cancellationToken);
            await WebhookStrategy.RunAsync(context, async () =>
            {
                context.ChangeTracker.Clear();
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                await LockAsync(context, scope, id, cancellationToken);
                await context
                    .Set<WebhookAttemptRecord>()
                    .Where(attempt =>
                        attempt.Scope == scope
                        && context
                            .Set<WebhookDeliveryRecord>()
                            .Any(delivery =>
                                delivery.Id == attempt.DeliveryId
                                && delivery.SubscriptionId == id
                                && delivery.Scope == scope
                            )
                    )
                    .ExecuteDeleteAsync(cancellationToken);
                await context
                    .Set<WebhookDeliveryRecord>()
                    .Where(row =>
                        row.SubscriptionId == id && row.Scope == scope
                    )
                    .ExecuteDeleteAsync(cancellationToken);
                await context
                    .Set<WebhookSecretRecord>()
                    .Where(row =>
                        row.SubscriptionId == id && row.Scope == scope
                    )
                    .ExecuteDeleteAsync(cancellationToken);
                await context
                    .Set<WebhookSubscriptionRecord>()
                    .Where(row => row.Id == id && row.Scope == scope)
                    .ExecuteDeleteAsync(cancellationToken);
                await WebhookAudit.AppendAsync(
                    runtime.Ports,
                    context,
                    "webhooks.subscription-deleted",
                    id.ToString("D"),
                    AuditAction.Deleted,
                    [],
                    system: false,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
            });
        }
    }

    public Task<WebhookSecretIssued> RotateSecretAsync(
        string scope,
        Guid id,
        TimeSpan? overlap,
        CancellationToken cancellationToken
    ) =>
        AddSecretAsync(
            scope,
            id,
            StandardWebhookSigner.GenerateSecret(),
            overlap,
            "webhooks.secret-rotated",
            cancellationToken
        );

    public async Task<WebhookSecretIssued> ImportSecretAsync(
        string scope,
        Guid id,
        string secret,
        TimeSpan? overlap,
        CancellationToken cancellationToken
    )
    {
        if (!StandardWebhookSigner.TryParseSecret(secret, out byte[] key))
        {
            throw new WebhookException(WebhookErrors.Invalid);
        }
        CryptographicOperations.ZeroMemory(key);
        return await AddSecretAsync(
            scope,
            id,
            secret,
            overlap,
            "webhooks.secret-imported",
            cancellationToken
        );
    }

    public async Task ExpireSecretAsync(
        string scope,
        Guid id,
        Guid secretId,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            await FindAsync(context, scope, id, cancellationToken);
            long now = Now();
            await WebhookStrategy.RunAsync(context, async () =>
            {
                context.ChangeTracker.Clear();
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                await LockAsync(context, scope, id, cancellationToken);
                Guid[] live = await context
                    .Set<WebhookSecretRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        row.SubscriptionId == id
                        && row.Scope == scope
                        && (
                            row.ExpiresUtcTicks == null
                            || row.ExpiresUtcTicks > now
                        )
                    )
                    .Select(row => row.Id)
                    .ToArrayAsync(cancellationToken);
                bool exists = await context
                    .Set<WebhookSecretRecord>()
                    .AnyAsync(
                        row =>
                            row.Id == secretId
                            && row.SubscriptionId == id
                            && row.Scope == scope,
                        cancellationToken
                    );
                if (!exists)
                {
                    throw new WebhookException(WebhookErrors.NotFound);
                }
                if (live.Length == 1 && live[0] == secretId)
                {
                    throw new WebhookException(WebhookErrors.LastSecret);
                }
                int expired = await context
                    .Set<WebhookSecretRecord>()
                    .Where(row =>
                        row.Id == secretId
                        && row.SubscriptionId == id
                        && row.Scope == scope
                        && (
                            row.ExpiresUtcTicks == null
                            || row.ExpiresUtcTicks > now
                        )
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                row => row.ExpiresUtcTicks,
                                (long?)now
                            ),
                        cancellationToken
                    );
                // A secret that had already expired changes nothing and records
                // nothing.
                if (expired == 0)
                {
                    return;
                }
                await WebhookAudit.AppendAsync(
                    runtime.Ports,
                    context,
                    "webhooks.secret-expired",
                    id.ToString("D"),
                    AuditAction.Modified,
                    [
                        WebhookAudit.Change(
                            "secrets",
                            live.Length,
                            live.Length - 1
                        ),
                    ],
                    system: false,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
            });
        }
    }

    public async Task PurgeScopeAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            await WebhookStrategy.RunAsync(context, async () =>
            {
                context.ChangeTracker.Clear();
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                // The subscription rows first, the order every mark takes.
                await context
                    .Set<WebhookSubscriptionRecord>()
                    .Where(row => row.Scope == scope)
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                row => row.Version,
                                row => row.Version
                            ),
                        cancellationToken
                    );
                Guid[] ids =
                [
                    .. (
                        await context
                            .Set<WebhookSubscriptionRecord>()
                            .AsNoTracking()
                            .Where(row => row.Scope == scope)
                            .Select(row => new { row.Id, row.Scope })
                            .ToArrayAsync(cancellationToken)
                    )
                        .Where(row => WebhookScopes.Same(row.Scope, scope))
                        .Select(row => row.Id),
                ];
                foreach (Guid[] page in ids.Chunk(WebhookWorker.RetentionPage))
                {
                    await context
                        .Set<WebhookAttemptRecord>()
                        .Where(attempt =>
                            context
                                .Set<WebhookDeliveryRecord>()
                                .Any(delivery =>
                                    delivery.Id == attempt.DeliveryId
                                    && page.Contains(delivery.SubscriptionId)
                                )
                        )
                        .ExecuteDeleteAsync(cancellationToken);
                    await context
                        .Set<WebhookDeliveryRecord>()
                        .Where(row => page.Contains(row.SubscriptionId))
                        .ExecuteDeleteAsync(cancellationToken);
                    await context
                        .Set<WebhookSecretRecord>()
                        .Where(row => page.Contains(row.SubscriptionId))
                        .ExecuteDeleteAsync(cancellationToken);
                    await context
                        .Set<WebhookSubscriptionRecord>()
                        .Where(row => page.Contains(row.Id))
                        .ExecuteDeleteAsync(cancellationToken);
                }
                await PurgeMessagesAsync(context, scope, cancellationToken);
                if (WebhookScopeGroupRecord.IsMapped(context))
                {
                    IQueryable<WebhookScopeGroupRecord> group = context
                        .Set<WebhookScopeGroupRecord>()
                        .Where(row => row.Scope == scope);
                    // The scope is the key, so there is one row at most.
                    if (
                        await group
                            .Select(row => row.Scope)
                            .FirstOrDefaultAsync(cancellationToken)
                            is { } stored
                        && WebhookScopes.Same(stored, scope)
                    )
                    {
                        await group.ExecuteDeleteAsync(cancellationToken);
                    }
                }
                await WebhookAudit.AppendAsync(
                    runtime.Ports,
                    context,
                    "webhooks.scope-purged",
                    scope,
                    AuditAction.Deleted,
                    [],
                    system: false,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
            });
        }
    }

    // The messages of exactly this scope with all that hangs from them, by
    // their ids: the database can match those of a similar scope too, and they
    // stay.
    private static async Task PurgeMessagesAsync(
        DbContext context,
        string scope,
        CancellationToken cancellationToken
    )
    {
        long ticks = long.MinValue;
        string last = "";
        while (true)
        {
            long from = ticks;
            string after = last;
            var page = await context
                .Set<WebhookMessageRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.Scope == scope
                    && (
                        row.CreatedUtcTicks > from
                        || row.CreatedUtcTicks == from
                            && row.Id.CompareTo(after) > 0
                    )
                )
                .OrderBy(row => row.CreatedUtcTicks)
                .ThenBy(row => row.Id)
                .Take(WebhookWorker.RetentionPage)
                .Select(row => new
                {
                    row.Id,
                    row.Scope,
                    row.CreatedUtcTicks,
                })
                .ToArrayAsync(cancellationToken);
            string[] ids =
            [
                .. page.Where(row => WebhookScopes.Same(row.Scope, scope))
                    .Select(row => row.Id),
            ];
            if (ids.Length > 0)
            {
                await WebhookWorker.DeleteMessagesAsync(
                    context,
                    ids,
                    cancellationToken
                );
            }
            if (page.Length < WebhookWorker.RetentionPage)
            {
                return;
            }
            ticks = page[^1].CreatedUtcTicks;
            last = page[^1].Id;
        }
    }

    // ---- Shared ------------------------------------------------------

    private long Now() => runtime.Clock.GetUtcNow().UtcTicks;

    // The scope's database, opened as the application principal. A scope that
    // is not a tenant scope, or that the router does not know, is not found.
    private async Task<(DbContext Context, TenantDatabase Database)> OpenAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        if (!WebhookKeys.IsScope(scope))
        {
            throw new WebhookException(WebhookErrors.NotFound);
        }
        TenantDatabase database = await router.ForScopeAsync(
            scope,
            cancellationToken
        ) ?? throw new WebhookException(WebhookErrors.NotFound);
        DbContext context = await router.OpenAsync(
            database,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        // A failed save abandons its transaction or is retried whole, so no
        // save needs a savepoint.
        context.Database.AutoSavepointsEnabled = false;
        return (context, database);
    }

    // Every change of a subscription starts here. The rows below one have its
    // scope, so what follows by its id needs no other exact comparison.
    private static async Task<WebhookSubscriptionRecord> FindAsync(
        DbContext context,
        string scope,
        Guid id,
        CancellationToken cancellationToken
    ) =>
        await context
            .Set<WebhookSubscriptionRecord>()
            .AsNoTracking()
            .FirstOrDefaultAsync(
                row => row.Id == id && row.Scope == scope,
                cancellationToken
            )
            is { } found
        && WebhookScopes.Same(found.Scope, scope)
            ? found
            : throw new WebhookException(WebhookErrors.NotFound);

    // A store failure of the create's transaction, also the serialization
    // failure a provider's execution strategy wraps after SaveChanges.
    private static bool LostCreate(Exception error) =>
        WebhookWorker.IsStoreFailure(error)
        || error
            is InvalidOperationException { InnerException: DbUpdateException };

    // A scope has no line break, so two pairs never give one text.
    private static Guid KeyedId(string scope, string requestKey)
    {
        byte[] hash = SHA256.HashData(
            Encoding.UTF8.GetBytes(
                "webhook subscription\n" + scope + "\n" + requestKey
            )
        );
        // Version 8, the one for ids of an application's own making.
        hash[6] = (byte)(hash[6] & 0x0F | 0x80);
        hash[8] = (byte)(hash[8] & 0x3F | 0x80);
        return new Guid(hash.AsSpan(0, 16), bigEndian: true);
    }

    // With a request key the id comes from the key, so the primary key keeps
    // one subscription for each key and no column is needed.
    private async Task<WebhookSubscriptionCreated> CreateCoreAsync(
        string scope,
        WebhookSubscriptionRequest request,
        Guid id,
        bool keyed,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        (DbContext context, TenantDatabase database) = await OpenAsync(
            scope,
            cancellationToken
        );
        await using (context)
        {
            // Before the checks: a repeat needs no DNS and no room.
            if (
                keyed
                && await RepeatedAsync(
                    context,
                    scope,
                    id,
                    request,
                    null,
                    cancellationToken
                )
                    is { } earlier
            )
            {
                return earlier;
            }
            Checked checkedRequest = await CheckAsync(
                scope,
                null,
                request,
                cancellationToken
            );
            long now = Now();
            string? actor = await ActorAsync(cancellationToken);
            WebhookSecretIssued? issued = null;
            WebhookSubscriptionCreated? created = null;
            for (int attempt = 1; ; attempt++)
            {
                // The count and the insert run in one serializable
                // transaction, so concurrent creates of a scope never pass
                // the limit together: the provider fails all but one of them,
                // which count again. A failed attempt rolls back on dispose.
                // A retrying execution strategy runs one attempt again, from
                // a cleared tracker; the attempts keep their count and their
                // Conflict.
                bool stored = await WebhookStrategy.RunAsync(context, () =>
                    WebhookStrategy.SerializableAsync(
                        context,
                        async transaction =>
                        {
                            context.ChangeTracker.Clear();
                            try
                            {
                                created = keyed
                                    ? await RepeatedAsync(
                                        context,
                                        scope,
                                        id,
                                        request,
                                        issued,
                                        cancellationToken
                                    )
                                    : null;
                                if (created is not null)
                                {
                                    return true;
                                }
                                issued = await InsertAsync(
                                    context,
                                    database,
                                    scope,
                                    id,
                                    actor,
                                    now,
                                    request,
                                    checkedRequest,
                                    cancellationToken
                                );
                                // Read before the commit: SQL Server can pick
                                // this read as the victim of a deadlock too, and
                                // here the attempt runs again.
                                WebhookSubscription subscription =
                                    await ReadAsync(
                                        context,
                                        scope,
                                        id,
                                        cancellationToken
                                    )
                                    ?? throw new WebhookException(
                                        WebhookErrors.NotFound
                                    );
                                await transaction.CommitAsync(
                                    cancellationToken
                                );
                                created = new(subscription, issued);
                                return true;
                            }
                            catch (Exception error) when (LostCreate(error))
                            {
                                context.ChangeTracker.Clear();
                                if (attempt >= CreateAttempts)
                                {
                                    throw new WebhookException(
                                        WebhookErrors.Conflict
                                    );
                                }
                                return false;
                            }
                        },
                        cancellationToken
                    )
                );
                if (stored)
                {
                    break;
                }
                // Random, or the ones that lost together would meet again.
                await Task.Delay(
                    RandomNumberGenerator.GetInt32(1, 20 << attempt),
                    cancellationToken
                );
            }
            return created!;
        }
    }

    // The subscription of a request key, or null when there is none. The
    // secret only when this call issued it: a commit whose acknowledgement was
    // lost runs again and finds its own row.
    private async Task<WebhookSubscriptionCreated?> RepeatedAsync(
        DbContext context,
        string scope,
        Guid id,
        WebhookSubscriptionRequest request,
        WebhookSecretIssued? issued,
        CancellationToken cancellationToken
    )
    {
        if (
            await ReadAsync(context, scope, id, cancellationToken)
            is not { } found
        )
        {
            return null;
        }
        bool same =
            request.Url is { IsAbsoluteUri: true } url
            && !request.Types.IsDefault
            && url.AbsoluteUri == found.Url.AbsoluteUri
            && request.AllTypes == found.AllTypes
            && request.Description == found.Description
            && found.Types.ToHashSet().SetEquals(request.Types);
        return same
            ? new WebhookSubscriptionCreated(
                found,
                found.Secrets.Any(secret => secret.Id == issued?.SecretId)
                    ? issued
                    : null
            )
            : throw new WebhookException(WebhookErrors.Conflict);
    }

    // The limit check, the subscription, its first secret and the audit
    // entry, in the caller's transaction.
    private async Task<WebhookSecretIssued> InsertAsync(
        DbContext context,
        TenantDatabase database,
        string scope,
        Guid id,
        string? actor,
        long now,
        WebhookSubscriptionRequest request,
        Checked checkedRequest,
        CancellationToken cancellationToken
    )
    {
        string[] stored = await context
            .Set<WebhookSubscriptionRecord>()
            .Where(row => row.Scope == scope)
            .Select(row => row.Scope)
            .ToArrayAsync(cancellationToken);
        int count = stored.Count(row => WebhookScopes.Same(row, scope));
        if (count >= runtime.Options.MaximumSubscriptionsPerScope)
        {
            throw new WebhookException(WebhookErrors.LimitReached);
        }
        var record = new WebhookSubscriptionRecord
        {
            Id = id,
            Scope = scope,
            Url = checkedRequest.Url,
            Types = checkedRequest.TypesText,
            AllTypes = request.AllTypes,
            Description = request.Description,
            State = runtime.Options.VerifyEndpoints
                ? WebhookSubscriptionState.Unverified
                : WebhookSubscriptionState.Enabled,
            CreatedUtcTicks = now,
            UrlChangedUtcTicks = now,
            CreatedBy = actor,
            UpdatedBy = actor,
            Version = 1,
        };
        context.Set<WebhookSubscriptionRecord>().Add(record);
        WebhookSecretIssued issued = AddSecret(
            context,
            database,
            record,
            StandardWebhookSigner.GenerateSecret(),
            now
        );
        await WebhookAudit.AppendAsync(
            runtime.Ports,
            context,
            "webhooks.subscription-created",
            id.ToString("D"),
            AuditAction.Created,
            [
                WebhookAudit.Change(
                    "url",
                    null,
                    WebhookAudit.Origin(record.Url)
                ),
                WebhookAudit.Change("types", null, TypesOf(record)),
                WebhookAudit.Change("allTypes", null, record.AllTypes),
            ],
            system: false,
            cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
        return issued;
    }

    // A no-op update of the subscription row locks it until the commit, so
    // the secret rules are checked by one writer at a time, and the
    // subscription row is taken before its deliveries, the order every mark
    // takes. NotFound when the subscription is gone.
    private static async Task LockAsync(
        DbContext context,
        string scope,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        int locked = await context
            .Set<WebhookSubscriptionRecord>()
            .Where(row => row.Id == id && row.Scope == scope)
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(row => row.Version, row => row.Version),
                cancellationToken
            );
        if (locked != 1)
        {
            throw new WebhookException(WebhookErrors.NotFound);
        }
    }

    // The state and the proof as they stay until the commit: under the lock no
    // confirmation and no automatic disable changes them.
    private static async Task<StoredState> LockStateAsync(
        DbContext context,
        string scope,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        await LockAsync(context, scope, id, cancellationToken);
        return await context
            .Set<WebhookSubscriptionRecord>()
            .AsNoTracking()
            .Where(row => row.Id == id && row.Scope == scope)
            .Select(row => new StoredState(
                row.State,
                row.VerifiedUtcTicks != null
            ))
            .SingleAsync(cancellationToken);
    }

    private static AuditFieldChange StateChange(
        WebhookSubscriptionState before,
        WebhookSubscriptionState after
    ) =>
        WebhookAudit.Change(
            "state",
            WebhookTelemetry.Name(before),
            WebhookTelemetry.Name(after)
        );

    private async Task<WebhookSubscription?> ReadAsync(
        DbContext context,
        string scope,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        WebhookSubscriptionRecord? row = await context
            .Set<WebhookSubscriptionRecord>()
            .AsNoTracking()
            .FirstOrDefaultAsync(
                item => item.Id == id && item.Scope == scope,
                cancellationToken
            );
        if (row is null || !WebhookScopes.Same(row.Scope, scope))
        {
            return null;
        }
        WebhookSecretRecord[] secrets = await context
            .Set<WebhookSecretRecord>()
            .AsNoTracking()
            .Where(item => item.SubscriptionId == id && item.Scope == scope)
            .ToArrayAsync(cancellationToken);
        return Map(row, secrets);
    }

    private WebhookSubscription Map(
        WebhookSubscriptionRecord row,
        IEnumerable<WebhookSecretRecord> secrets
    )
    {
        long now = Now();
        return new WebhookSubscription(
            row.Id,
            row.Scope,
            new Uri(row.Url),
            TypesOf(row),
            row.AllTypes,
            row.Description,
            row.State,
            row.DisabledReason,
            new DateTimeOffset(row.CreatedUtcTicks, TimeSpan.Zero),
            new DateTimeOffset(row.UrlChangedUtcTicks, TimeSpan.Zero),
            Instant(row.FailingSinceUtcTicks),
            Instant(row.PausedUntilUtcTicks),
            [
                .. secrets
                    .Where(item =>
                        item.ExpiresUtcTicks is null
                        || item.ExpiresUtcTicks > now
                    )
                    .OrderBy(item => item.CreatedUtcTicks)
                    .ThenBy(item => item.Id)
                    .Select(item => new WebhookSecretInfo(
                        item.Id,
                        new DateTimeOffset(item.CreatedUtcTicks, TimeSpan.Zero),
                        Instant(item.ExpiresUtcTicks)
                    )),
            ],
            row.Version
        )
        {
            VerifiedAt = Instant(row.VerifiedUtcTicks),
        };
    }

    private static DateTimeOffset? Instant(long? ticks) =>
        ticks is { } value ? new DateTimeOffset(value, TimeSpan.Zero) : null;

    private static ImmutableArray<string> TypesOf(
        WebhookSubscriptionRecord row
    ) =>
        row.Types.Length == 0
            ? []
            : [.. row.Types.Split(' ', StringSplitOptions.RemoveEmptyEntries)];

    // The author's key for created_by and updated_by: the host's audit actor
    // source, when one is registered. It is the account key the subject
    // erasure uses.
    private async Task<string?> ActorAsync(CancellationToken cancellationToken)
    {
        if (runtime.Ports.Actors is not { } source)
        {
            return null;
        }
        try
        {
            AuditActor? actor = await source.GetCurrentAsync(cancellationToken);
            return
                actor?.SubjectKey
                    is { Length: > 0 and <= WebhookColumns.ActorLength } key
                ? key
                : null;
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            return null;
        }
    }

    private async Task<WebhookSecretIssued> AddSecretAsync(
        string scope,
        Guid id,
        string secret,
        TimeSpan? overlap,
        string code,
        CancellationToken cancellationToken
    )
    {
        TimeSpan keep = overlap ?? runtime.Options.SecretOverlap;
        if (
            keep < TimeSpan.Zero
            || keep > TimeSpan.FromDays(MaximumOverlapDays)
        )
        {
            throw new WebhookException(WebhookErrors.Invalid);
        }
        (DbContext context, TenantDatabase database) = await OpenAsync(
            scope,
            cancellationToken
        );
        await using (context)
        {
            WebhookSubscriptionRecord record = await FindAsync(
                context,
                scope,
                id,
                cancellationToken
            );
            long now = Now();
            return await WebhookStrategy.RunAsync(context, async () =>
            {
                context.ChangeTracker.Clear();
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                await LockAsync(context, scope, id, cancellationToken);
                int live = await context
                    .Set<WebhookSecretRecord>()
                    .CountAsync(
                        row =>
                            row.SubscriptionId == id
                            && row.Scope == scope
                            && (
                                row.ExpiresUtcTicks == null
                                || row.ExpiresUtcTicks > now
                            ),
                        cancellationToken
                    );
                if (live >= WebhookKeys.MaximumSecrets)
                {
                    throw new WebhookException(WebhookErrors.LimitReached);
                }
                long until = now + keep.Ticks;
                await context
                    .Set<WebhookSecretRecord>()
                    .Where(row =>
                        row.SubscriptionId == id
                        && row.Scope == scope
                        && row.ExpiresUtcTicks == null
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                row => row.ExpiresUtcTicks,
                                (long?)until
                            ),
                        cancellationToken
                    );
                WebhookSecretIssued issued = AddSecret(
                    context,
                    database,
                    record,
                    secret,
                    now
                );
                await WebhookAudit.AppendAsync(
                    runtime.Ports,
                    context,
                    code,
                    id.ToString("D"),
                    AuditAction.Modified,
                    [WebhookAudit.Change("secrets", live, live + 1)],
                    system: false,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                return issued;
            });
        }
    }

    // Adds the sealed secret row to the context; the value is returned once.
    private WebhookSecretIssued AddSecret(
        DbContext context,
        TenantDatabase database,
        WebhookSubscriptionRecord subscription,
        string secret,
        long now
    )
    {
        var secretId = Guid.NewGuid();
        context
            .Set<WebhookSecretRecord>()
            .Add(
                new()
                {
                    Id = secretId,
                    SubscriptionId = subscription.Id,
                    Scope = subscription.Scope,
                    Protected = runtime.Secrets.Protect(
                        WebhookProtection.Secret(
                            runtime.Options.ProtectionAuthority,
                            database.Index,
                            subscription.Id,
                            secretId
                        ),
                        secret
                    ),
                    CreatedUtcTicks = now,
                }
            );
        return new WebhookSecretIssued(secretId, secret);
    }

    private async Task<IReadOnlyList<WebhookTypeInfo>> TypesCoreAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        if (!WebhookKeys.IsScope(scope))
        {
            throw new WebhookException(WebhookErrors.NotFound);
        }
        var visible = new List<WebhookTypeInfo>();
        foreach (WebhookTypeInfo type in runtime.Registry.Declared)
        {
            if (
                runtime.Ports.TypeAccess is not { } access
                || await access.VisibleAsync(scope, type.Key, cancellationToken)
            )
            {
                visible.Add(type);
            }
        }
        return visible;
    }

    // The request's shape, its types and its URL. Every URL refusal is the
    // same InvalidUrl with no detail; a refusal of a changed or new URL is a
    // low severity signal.
    private async Task<Checked> CheckAsync(
        string scope,
        string? currentUrl,
        WebhookSubscriptionRequest request,
        CancellationToken cancellationToken,
        Guid? subscriptionId = null
    )
    {
        if (
            request.Url is null
            || request.Types.IsDefault
            || request.AllTypes && request.Types.Length > 0
            || request.Description is { } description
                && !WebhookKeys.IsDescription(description)
        )
        {
            throw new WebhookException(WebhookErrors.Invalid);
        }
        if (!request.AllTypes && request.Types.Length == 0)
        {
            throw new WebhookException(WebhookErrors.Invalid);
        }
        if (request.Types.Length > WebhookKeys.MaximumTypesPerSubscription)
        {
            throw new WebhookException(WebhookErrors.LimitReached);
        }
        ImmutableArray<string> types =
        [
            .. request
                .Types.Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal),
        ];
        foreach (string type in types)
        {
            if (
                !WebhookKeys.IsType(type)
                || WebhookKeys.IsReservedType(type)
                || runtime.Registry.Find(type) is null
                || runtime.Ports.TypeAccess is { } access
                    && !await access.VisibleAsync(
                        scope,
                        type,
                        cancellationToken
                    )
            )
            {
                throw new WebhookException(WebhookErrors.UnknownType);
            }
        }
        string url = request.Url.IsAbsoluteUri ? request.Url.AbsoluteUri : "";
        bool unchanged = string.Equals(
            url,
            currentUrl,
            StringComparison.Ordinal
        );
        if (
            url.Length is 0 or > WebhookColumns.UrlLength
            || !unchanged
                && !await checker.IsAcceptableAsync(
                    scope,
                    subscriptionId,
                    request.Url,
                    cancellationToken
                )
        )
        {
            runtime.Signals.UrlRefusedFor(scope, subscriptionId);
            throw new WebhookException(WebhookErrors.InvalidUrl);
        }
        return new Checked(url, string.Join(' ', types), types);
    }

    private sealed record StoredState(
        WebhookSubscriptionState State,
        bool Verified
    );

    private sealed record Checked(
        string Url,
        string TypesText,
        ImmutableArray<string> Types
    )
    {
        public override string ToString() => "[checked webhook request]";
    }
}
