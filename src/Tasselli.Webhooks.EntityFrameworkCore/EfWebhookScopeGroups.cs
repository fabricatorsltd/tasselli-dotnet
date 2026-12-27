using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Auditing;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// The group of a scope: one row, in the database of the scope, changed in one
// transaction with its audit entry.
internal sealed partial class EfWebhookSubscriptions : IWebhookScopeGroups
{
    async Task IWebhookScopeGroups.SetAsync(
        string scope,
        string? group,
        CancellationToken cancellationToken
    )
    {
        if (
            group is not null
            && !WebhookKeys.IsText(group, WebhookColumns.GroupLength)
        )
        {
            throw new WebhookException(WebhookErrors.Invalid);
        }
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            if (!WebhookScopeGroupRecord.IsMapped(context))
            {
                throw new InvalidOperationException(
                    "The database of the scope does not map webhook_scope_groups; call ApplyTasselliWebhookGroups in its context."
                );
            }
            for (int attempt = 1; ; attempt++)
            {
                try
                {
                    await WebhookStrategy.RunAsync(context, () =>
                        SetGroupAsync(context, scope, group, cancellationToken)
                    );
                    return;
                }
                catch (DbUpdateException) when (attempt < CreateAttempts)
                {
                    // Another call inserted the row first: the next run finds
                    // it.
                }
            }
        }
    }

    private async Task SetGroupAsync(
        DbContext context,
        string scope,
        string? group,
        CancellationToken cancellationToken
    )
    {
        context.ChangeTracker.Clear();
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        IQueryable<WebhookScopeGroupRecord> stored = context
            .Set<WebhookScopeGroupRecord>()
            .Where(row => row.Scope == scope);
        // Locks the row until the commit, so the audit entry has the group
        // that this change replaced.
        await stored.ExecuteUpdateAsync(
            update => update.SetProperty(row => row.Group, row => row.Group),
            cancellationToken
        );
        var found = await stored
            .Select(row => new { row.Scope, row.Group })
            .FirstOrDefaultAsync(cancellationToken);
        if (found is not null && !WebhookScopes.Same(found.Scope, scope))
        {
            // The row of a similar scope: this one has no group to take away,
            // and no place for one.
            if (group is null)
            {
                return;
            }
            throw new InvalidOperationException(
                "The database holds the group of a scope whose name differs only in letter case or trailing spaces, and compares the two as equal. Nothing was changed."
            );
        }
        string? before = found?.Group;
        if (string.Equals(before, group, StringComparison.Ordinal))
        {
            return;
        }
        if (group is null)
        {
            await stored.ExecuteDeleteAsync(cancellationToken);
        }
        else if (before is null)
        {
            context.Add(
                new WebhookScopeGroupRecord { Scope = scope, Group = group }
            );
        }
        else
        {
            await stored.ExecuteUpdateAsync(
                update => update.SetProperty(row => row.Group, group),
                cancellationToken
            );
        }
        await WebhookAudit.AppendAsync(
            runtime.Ports,
            context,
            "webhooks.scope-group-changed",
            scope,
            AuditAction.Modified,
            [WebhookAudit.Change("group", before, group)],
            system: false,
            cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }
}
