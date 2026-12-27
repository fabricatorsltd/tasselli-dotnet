using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Options;
using Tasselli.Application.Notifications;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

// Applies one-click unsubscribe tokens (NT 9.6). The token names a store
// index and a target row; the effect only turns mail off and is idempotent.
// A Type token issued before the preference row's last update, or a Digest
// token issued before the digest switch last changed, is ignored, so an old
// mail cannot undo a later choice. Every write is guarded on the provider,
// so a concurrent preference change is never overwritten. Nothing here logs
// the token.
internal sealed class EfNotificationUnsubscriber(
    ITenantDatabaseRouter router,
    NotificationTypeRegistry registry,
    IOptions<NotificationOptions> options,
    TimeProvider clock
) : INotificationUnsubscriber
{
    // A token issued later than this ahead of the clock is refused; nodes
    // may disagree on the time by a little.
    private static readonly TimeSpan FutureSkew = TimeSpan.FromMinutes(5);

    // The last second of year 9999, so the issue time converts to ticks.
    private const long MaximumSeconds = 253_402_300_799;

    public async Task<NotificationUnsubscribeOutcome> UnsubscribeAsync(
        string token,
        CancellationToken cancellationToken = default
    )
    {
        NotificationUnsubscribeOutcome outcome = await ApplyAsync(
            token,
            cancellationToken
        );
        NotificationTelemetry.Unsubscribes.Add(
            1,
            new KeyValuePair<string, object?>("outcome", outcome.ToString())
        );
        return outcome;
    }

    private async Task<NotificationUnsubscribeOutcome> ApplyAsync(
        string token,
        CancellationToken cancellationToken
    )
    {
        NotificationOptions settings = options.Value;
        long now = clock.GetUtcNow().UtcTicks;
        if (
            !NotificationUnsubscribeTokens.TryRead(
                token,
                settings.UnsubscribeKeys,
                out NotificationUnsubscribeTokens.Claims claims
            )
            || claims.IssuedSeconds > MaximumSeconds
        )
        {
            return NotificationUnsubscribeOutcome.Refused;
        }
        long issued = DateTimeOffset
            .FromUnixTimeSeconds(claims.IssuedSeconds)
            .UtcTicks;
        if (
            issued > now + FutureSkew.Ticks
            || issued + settings.UnsubscribeTokenLifetime.Ticks <= now
        )
        {
            return NotificationUnsubscribeOutcome.Refused;
        }
        TenantDatabase? database = await router.ForIndexAsync(
            claims.Index,
            cancellationToken
        );
        if (database is null)
        {
            return NotificationUnsubscribeOutcome.Refused;
        }
        await using DbContext context = await router.OpenAsync(
            database,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        Guid id = claims.Target;
        NotificationUnsubscribeTargetRecord? target = await context
            .Set<NotificationUnsubscribeTargetRecord>()
            .AsNoTracking()
            .FirstOrDefaultAsync(row => row.Id == id, cancellationToken);
        if (target is null || target.ExpiresUtcTicks <= now)
        {
            return NotificationUnsubscribeOutcome.Refused;
        }
        if (target.Kind == NotificationUnsubscribeKind.Digest)
        {
            return await DigestOffAsync(
                context,
                target,
                issued,
                now,
                cancellationToken
            );
        }
        return
            registry.Find(target.Type) is { Mandatory: false } type
            && type.Allows(InboxChannel.Mail)
            ? await TypeOffAsync(
                context,
                target,
                issued,
                now,
                cancellationToken
            )
            : NotificationUnsubscribeOutcome.Unchanged;
    }

    // Sets (subject, scope, type, Mail) to Off unless a later write chose
    // otherwise; inserts the row when the subject never chose.
    private static async Task<NotificationUnsubscribeOutcome> TypeOffAsync(
        DbContext context,
        NotificationUnsubscribeTargetRecord target,
        long issued,
        long now,
        CancellationToken cancellationToken
    )
    {
        string key = target.SubjectKey;
        string scope = target.Scope;
        string type = target.Type;
        IQueryable<NotificationPreferenceRecord> rows = context
            .Set<NotificationPreferenceRecord>()
            .Where(row =>
                row.SubjectKey == key
                && row.Scope == scope
                && row.Type == type
                && row.Channel == InboxChannel.Mail
            );
        for (int attempt = 0; ; attempt++)
        {
            await NotificationScopes.RequireOwnAsync(
                rows.Select(row => row.Scope),
                scope,
                cancellationToken
            );
            int changed = await rows.Where(row =>
                    row.UpdatedUtcTicks <= issued
                    && row.Setting != InboxSetting.Off
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.Setting, InboxSetting.Off)
                            .SetProperty(row => row.UpdatedUtcTicks, now),
                    cancellationToken
                );
            if (changed > 0)
            {
                return NotificationUnsubscribeOutcome.Applied;
            }
            var stored = await rows.AsNoTracking()
                .Select(row => new { row.Setting, row.UpdatedUtcTicks })
                .FirstOrDefaultAsync(cancellationToken);
            if (stored is not null)
            {
                return stored.Setting == InboxSetting.Off
                    ? NotificationUnsubscribeOutcome.Unchanged
                    : NotificationUnsubscribeOutcome.Superseded;
            }
            try
            {
                return await InsertHeldAsync(
                    context,
                    target.Id,
                    new NotificationPreferenceRecord
                    {
                        SubjectKey = key,
                        Scope = scope,
                        Type = type,
                        Channel = InboxChannel.Mail,
                        Setting = InboxSetting.Off,
                        UpdatedUtcTicks = now,
                    },
                    cancellationToken
                );
            }
            catch (DbUpdateException) when (attempt == 0)
            {
                // A concurrent write inserted the row; judge it instead.
                context.ChangeTracker.Clear();
            }
        }
    }

    // Turns the scope's digest switch off unless it changed after the token
    // was issued; the hour, the weekday and the per-type rows stay.
    private static async Task<NotificationUnsubscribeOutcome> DigestOffAsync(
        DbContext context,
        NotificationUnsubscribeTargetRecord target,
        long issued,
        long now,
        CancellationToken cancellationToken
    )
    {
        string key = target.SubjectKey;
        string scope = target.Scope;
        IQueryable<NotificationDigestSettingRecord> rows = context
            .Set<NotificationDigestSettingRecord>()
            .Where(row => row.SubjectKey == key && row.Scope == scope);
        for (int attempt = 0; ; attempt++)
        {
            await NotificationScopes.RequireOwnAsync(
                rows.Select(row => row.Scope),
                scope,
                cancellationToken
            );
            int changed = await rows.Where(row =>
                    row.Enabled
                    && (
                        row.EnabledChangedUtcTicks == null
                        || row.EnabledChangedUtcTicks <= issued
                    )
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.Enabled, false)
                            .SetProperty(row => row.EnabledChangedUtcTicks, now)
                            .SetProperty(row => row.UpdatedUtcTicks, now),
                    cancellationToken
                );
            if (changed > 0)
            {
                return NotificationUnsubscribeOutcome.Applied;
            }
            bool? enabled = await rows.AsNoTracking()
                .Select(row => (bool?)row.Enabled)
                .FirstOrDefaultAsync(cancellationToken);
            if (enabled is not null)
            {
                return enabled.Value
                    ? NotificationUnsubscribeOutcome.Superseded
                    : NotificationUnsubscribeOutcome.Unchanged;
            }
            try
            {
                return await InsertHeldAsync(
                    context,
                    target.Id,
                    new NotificationDigestSettingRecord
                    {
                        SubjectKey = key,
                        Scope = scope,
                        Enabled = false,
                        Hour = InboxDigestSettings.Default.Hour,
                        Weekday = InboxDigestSettings.Default.Weekday,
                        EnabledChangedUtcTicks = now,
                        UpdatedUtcTicks = now,
                    },
                    cancellationToken
                );
            }
            catch (DbUpdateException) when (attempt == 0)
            {
                context.ChangeTracker.Clear();
            }
        }
    }

    // Inserts the row in a transaction that first holds the target row with
    // a guarded update, and only while it exists. Subject erasure deletes the
    // targets before the preferences and digest settings, so a row inserted
    // here is either seen by those deletes or never written. Refused when
    // the target is gone (purged or erased).
    private static async Task<NotificationUnsubscribeOutcome> InsertHeldAsync(
        DbContext context,
        Guid target,
        object row,
        CancellationToken cancellationToken
    ) =>
        await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                context.ChangeTracker.Clear();
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                int held = await context
                    .Set<NotificationUnsubscribeTargetRecord>()
                    .Where(item => item.Id == target)
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                item => item.ExpiresUtcTicks,
                                item => item.ExpiresUtcTicks
                            ),
                        cancellationToken
                    );
                if (held == 0)
                {
                    await transaction.RollbackAsync(cancellationToken);
                    return NotificationUnsubscribeOutcome.Refused;
                }
                context.Add(row);
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                return NotificationUnsubscribeOutcome.Applied;
            });
}
