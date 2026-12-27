using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Mailing;

namespace Tasselli.Infrastructure.Notifications;

// The unsubscribe targets of the mail a pass sends (NT 4.1, 9.6). One row
// per (subject, scope, kind, type), reused by every mail to it, written
// before the mail is enqueued: one read per batch, an insert of the missing
// rows and one guarded update of the rows whose expiry falls less than
// TargetThreshold beyond the new token's expiry. An update moves the expiry
// TargetSlack beyond it, so a busy target is written about every 30 days,
// and the expiry is never lowered. The row outlives every token that names
// it, so a mail keeps working after the notification rows are purged.
internal sealed partial class NotificationDispatcher
{
    internal static readonly TimeSpan TargetThreshold = TimeSpan.FromDays(30);
    internal static readonly TimeSpan TargetSlack = TimeSpan.FromDays(60);

    // Returns the target id per subject key.
    internal async Task<Dictionary<string, Guid>> EnsureTargetsAsync(
        DbContext context,
        string scope,
        NotificationUnsubscribeKind kind,
        string type,
        IReadOnlyList<string> keys,
        CancellationToken cancellationToken
    )
    {
        var targets = new Dictionary<string, Guid>(StringComparer.Ordinal);
        if (keys.Count == 0)
        {
            return targets;
        }
        long now = Now();
        long tokenExpiry = now + _notifications.UnsubscribeTokenLifetime.Ticks;
        long threshold = tokenExpiry + TargetThreshold.Ticks;
        long expires = tokenExpiry + TargetSlack.Ticks;
        IQueryable<NotificationUnsubscribeTargetRecord> rows = context
            .Set<NotificationUnsubscribeTargetRecord>()
            .Where(row =>
                row.Scope == scope && row.Kind == kind && row.Type == type
            );
        var stale = new List<Guid>();
        foreach (
            TargetRow row in await ReadTargetsAsync(
                rows,
                scope,
                keys,
                cancellationToken
            )
        )
        {
            targets[row.SubjectKey] = row.Id;
            if (row.ExpiresUtcTicks < threshold)
            {
                stale.Add(row.Id);
            }
        }
        if (stale.Count > 0)
        {
            int extended = await rows.Where(
                    EfNotificationInbox.In<
                        NotificationUnsubscribeTargetRecord,
                        Guid
                    >(row => row.Id, stale)
                )
                .Where(row => row.ExpiresUtcTicks < threshold)
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(row => row.ExpiresUtcTicks, expires),
                    cancellationToken
                );
            if (extended < stale.Count)
            {
                // The retention purge may have deleted an expired row since
                // the read: a row not found again is inserted anew, so no
                // mail names a purged target. A row another pass extended
                // is still found.
                HashSet<Guid> kept =
                [
                    .. await rows.AsNoTracking()
                        .Where(
                            EfNotificationInbox.In<
                                NotificationUnsubscribeTargetRecord,
                                Guid
                            >(row => row.Id, stale)
                        )
                        .Select(row => row.Id)
                        .ToArrayAsync(cancellationToken),
                ];
                foreach (
                    string key in targets
                        .Where(pair =>
                            stale.Contains(pair.Value)
                            && !kept.Contains(pair.Value)
                        )
                        .Select(pair => pair.Key)
                        .ToArray()
                )
                {
                    targets.Remove(key);
                }
            }
        }
        string[] missing = [.. keys.Where(key => !targets.ContainsKey(key))];
        if (missing.Length == 0)
        {
            return targets;
        }
        context.ChangeTracker.Clear();
        NotificationUnsubscribeTargetRecord[] added =
        [
            .. missing.Select(key => New(key, scope, kind, type, expires)),
        ];
        context.Set<NotificationUnsubscribeTargetRecord>().AddRange(added);
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            foreach (NotificationUnsubscribeTargetRecord row in added)
            {
                targets[row.SubjectKey] = row.Id;
            }
            return targets;
        }
        catch (DbUpdateException)
        {
            // A concurrent pass inserted some of them: one by one, reading
            // the committed row on a conflict.
        }
        finally
        {
            context.ChangeTracker.Clear();
        }
        foreach (string key in missing)
        {
            if (
                (
                    await ReadTargetsAsync(
                        rows,
                        scope,
                        [key],
                        cancellationToken
                    )
                ).FirstOrDefault() is
                { } found
            )
            {
                targets[key] = found.Id;
                continue;
            }
            NotificationUnsubscribeTargetRecord row = New(
                key,
                scope,
                kind,
                type,
                expires
            );
            context.Set<NotificationUnsubscribeTargetRecord>().Add(row);
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                targets[key] = row.Id;
            }
            catch (DbUpdateException)
            {
                context.ChangeTracker.Clear();
                targets[key] = (
                    await ReadTargetsAsync(
                        rows,
                        scope,
                        [key],
                        cancellationToken
                    )
                )
                    .Single()
                    .Id;
            }
            finally
            {
                context.ChangeTracker.Clear();
            }
        }
        return targets;
    }

    // The one-click header of a mail to the target, with a token signed by
    // the first key; the start checks make sure there is a key and a URL.
    internal MailListUnsubscribe ListUnsubscribe(short index, Guid target)
    {
        if (
            _notifications.UnsubscribeKeys is not [{ } key, ..]
            || _options.UnsubscribeBase() is not { } prefix
        )
        {
            throw new InvalidOperationException(
                "Mail of a type that is not mandatory needs NotificationOptions.UnsubscribeKeys and an unsubscribe origin."
            );
        }
        string token = NotificationUnsubscribeTokens.Issue(
            key,
            index,
            target,
            _clock.GetUtcNow().ToUnixTimeSeconds()
        );
        return new MailListUnsubscribe(new Uri(prefix + token))
        {
            OneClick = true,
        };
    }

    private static NotificationUnsubscribeTargetRecord New(
        string key,
        string scope,
        NotificationUnsubscribeKind kind,
        string type,
        long expires
    ) =>
        new()
        {
            Id = Guid.NewGuid(),
            SubjectKey = key,
            Scope = scope,
            Kind = kind,
            Type = type,
            ExpiresUtcTicks = expires,
        };

    private static async Task<TargetRow[]> ReadTargetsAsync(
        IQueryable<NotificationUnsubscribeTargetRecord> rows,
        string scope,
        IReadOnlyList<string> keys,
        CancellationToken cancellationToken
    ) =>
        [
            .. (
                await rows.AsNoTracking()
                    .Where(
                        EfNotificationInbox.In<
                            NotificationUnsubscribeTargetRecord,
                            string
                        >(row => row.SubjectKey, keys)
                    )
                    .Select(row => new TargetRow(
                        row.Id,
                        row.SubjectKey,
                        row.ExpiresUtcTicks,
                        row.Scope
                    ))
                    .ToArrayAsync(cancellationToken)
            ).Where(row => NotificationScopes.Same(row.Scope, scope)),
        ];

    private sealed record TargetRow(
        Guid Id,
        string SubjectKey,
        long ExpiresUtcTicks,
        string Scope
    );
}
