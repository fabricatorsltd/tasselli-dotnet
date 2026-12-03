using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Localization;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Infrastructure.Notifications;

internal static class NotificationTelemetry
{
    public static readonly Meter Meter = new("Tasselli.Notifications");

    // A candidate text failed and resolution moved on; tagged with the type,
    // the locale and the reason, never a value.
    public static readonly Counter<long> TextFallbacks =
        Meter.CreateCounter<long>("tasselli.notifications.text_fallbacks");

    public static readonly Counter<long> StaleCatalogs =
        Meter.CreateCounter<long>("tasselli.notifications.stale_catalogs");

    public static readonly Counter<long> StartCheckWarnings =
        Meter.CreateCounter<long>(
            "tasselli.notifications.start_check_warnings"
        );

    public static readonly Counter<long> RealtimeSent =
        Meter.CreateCounter<long>("tasselli.notifications.realtime.sent");

    // Tagged with the error type only.
    public static readonly Counter<long> RealtimeFailed =
        Meter.CreateCounter<long>("tasselli.notifications.realtime.failed");

    public static readonly Counter<long> RealtimeDropped =
        Meter.CreateCounter<long>("tasselli.notifications.realtime.dropped");

    // Claimed while no IInboxRealtimeChannel is registered.
    public static readonly Counter<long> RealtimeUnsent =
        Meter.CreateCounter<long>("tasselli.notifications.realtime.unsent");

    public static readonly Counter<long> MailEnqueued =
        Meter.CreateCounter<long>("tasselli.notifications.mail.enqueued");

    // No address, or an address the outbox refuses.
    public static readonly Counter<long> MailSkipped =
        Meter.CreateCounter<long>("tasselli.notifications.mail.skipped");

    public static readonly Counter<long> LeasesLost = Meter.CreateCounter<long>(
        "tasselli.notifications.mail.leases_lost"
    );

    public static readonly Counter<long> FanOutErrors =
        Meter.CreateCounter<long>("tasselli.notifications.mail.errors");

    public static readonly Counter<long> FanOutFailed =
        Meter.CreateCounter<long>("tasselli.notifications.mail.failed");

    // A fan-out reached MaxGroupRecipients.
    public static readonly Counter<long> RecipientCaps =
        Meter.CreateCounter<long>("tasselli.notifications.mail.recipient_caps");

    public static readonly Counter<long> Purged = Meter.CreateCounter<long>(
        "tasselli.notifications.purged"
    );

    // A security notification that failed or ran out of its budget; tagged
    // with the type and the error type only.
    public static readonly Counter<long> SecurityFailures =
        Meter.CreateCounter<long>("tasselli.notifications.security.failed");

    public static readonly Counter<long> DigestsSent =
        Meter.CreateCounter<long>("tasselli.notifications.digest.sent");

    // Nothing left to send, or no address.
    public static readonly Counter<long> DigestsSkipped =
        Meter.CreateCounter<long>("tasselli.notifications.digest.skipped");

    // A digest send that threw; retried after its lease.
    public static readonly Counter<long> DigestErrors =
        Meter.CreateCounter<long>("tasselli.notifications.digest.errors");

    public static readonly Counter<long> DigestsFailed =
        Meter.CreateCounter<long>("tasselli.notifications.digest.failed");

    // An attach found its period claimed or finished and moved to the next
    // one; tagged "immediate" when it gave up and mailed at once.
    public static readonly Counter<long> DigestRollOvers =
        Meter.CreateCounter<long>("tasselli.notifications.digest.roll_overs");

    // One-click unsubscribe requests, tagged with the outcome only.
    public static readonly Counter<long> Unsubscribes =
        Meter.CreateCounter<long>("tasselli.notifications.unsubscribes");
}

internal static class NotificationSubjects
{
    // The account key of AuthenticationRules.SubjectKey; the eraser and the
    // notification hub derive the same key.
    public static string Key(AuthenticationSubject subject) =>
        InboxRealtimeGroups.SubjectKey(subject);

    public static bool IsSubject(AuthenticationSubject? subject) =>
        NotificationKeys.IsSubject(subject);
}

// Catalog snapshots per (authority, app, tenant, locale). A fresh entry is
// reused for CatalogCacheDuration; when the source throws or times out the
// last good snapshot is served at any age. Cancellation by the caller is not
// a source failure.
internal sealed class NotificationCatalogCache(
    ITranslationCatalogSource source,
    IOptions<NotificationOptions> options,
    TimeProvider clock,
    ILogger<NotificationCatalogCache> logger,
    SecurityNotificationSettings? security = null
)
{
    // How long a security text waits for the source before the packaged
    // text answers (at most a quarter of the security publish budget), and
    // how long a failed read of it is not tried again.
    private static readonly TimeSpan PackagedWait = TimeSpan.FromMilliseconds(
        250
    );
    private static readonly TimeSpan FailureBackoff = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<
        (string Authority, string App, string Tenant, string Locale),
        Entry
    > _entries = new();
    private readonly ConcurrentDictionary<
        (string Authority, string App, string Tenant, string Locale),
        Lazy<Task>
    > _reads = new();
    private readonly ConcurrentDictionary<
        (string Authority, string App, string Tenant, string Locale),
        DateTimeOffset
    > _failures = new();

    public async Task<CatalogRead> ReadAsync(
        string app,
        string? tenant,
        string locale,
        CancellationToken cancellationToken,
        bool waitForSource = false
    )
    {
        NotificationOptions settings = options.Value;
        (string, string, string, string) key = (
            settings.CatalogAuthority,
            app,
            tenant ?? "",
            locale
        );
        DateTimeOffset now = clock.GetUtcNow();
        if (
            _entries.TryGetValue(key, out Entry? cached)
            && now - cached.ReadAt < settings.CatalogCacheDuration
        )
        {
            return new(true, cached.Snapshot);
        }
        TranslationCatalogScope scope = new(
            settings.CatalogAuthority,
            app,
            tenant
        );
        if (
            SecurityNotificationCatalog.Compose(scope, locale, null) is
            { } packaged
        )
        {
            if (waitForSource)
            {
                // The start check validates the operator's override, so it
                // waits up to CatalogTimeout for the source.
                await RefreshAsync(key, scope, locale);
                return new(
                    true,
                    _entries.TryGetValue(key, out Entry? refreshed)
                        ? refreshed.Snapshot
                        : packaged
                );
            }
            return await PackagedAsync(
                key,
                scope,
                locale,
                packaged,
                now,
                cancellationToken
            );
        }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        timeout.CancelAfter(settings.CatalogTimeout);
        try
        {
            TranslationCatalogSnapshot? snapshot = await source.ReadAsync(
                scope,
                locale,
                timeout.Token
            );
            _entries[key] = new(snapshot, now);
            return new(true, snapshot);
        }
        catch (Exception error)
            when (!cancellationToken.IsCancellationRequested)
        {
            if (cached is not null)
            {
                NotificationTelemetry.StaleCatalogs.Add(1);
                return new(true, cached.Snapshot);
            }
            logger.LogWarning(
                "Notification catalog {App} for locale {Locale} is unavailable: {Error}.",
                app,
                locale,
                error.GetType().Name
            );
            return new(false, null);
        }
    }

    // The security texts (app "tasselli", null tenant) never spend the
    // publish budget on the source: one read per key runs off the caller,
    // only the publication that started it waits, at most PackagedWait, and
    // a failed read is not tried again for FailureBackoff. Meanwhile the
    // last good snapshot or the packaged texts answer.
    private async Task<CatalogRead> PackagedAsync(
        (string, string, string, string) key,
        TranslationCatalogScope scope,
        string locale,
        TranslationCatalogSnapshot packaged,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (
            !_failures.TryGetValue(key, out DateTimeOffset failedAt)
            || now - failedAt >= FailureBackoff
        )
        {
            var mine = new Lazy<Task>(() =>
                Task.Run(() => RefreshAsync(key, scope, locale))
            );
            Lazy<Task> running = _reads.GetOrAdd(key, mine);
            if (ReferenceEquals(running, mine))
            {
                Task read = mine.Value;
                _ = read.ContinueWith(
                    _ => _reads.TryRemove(new(key, mine)),
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default
                );
                TimeSpan wait = security is null
                    ? PackagedWait
                    : TimeSpan.FromTicks(
                        Math.Min(
                            PackagedWait.Ticks,
                            security.Options.PublishTimeout.Ticks / 4
                        )
                    );
                try
                {
                    await read.WaitAsync(wait, cancellationToken);
                }
                catch (TimeoutException) { }
                catch (OperationCanceledException)
                    when (cancellationToken.IsCancellationRequested)
                {
                    // The packaged texts answer; the publication decides
                    // what its own cancellation means.
                }
            }
        }
        return new(
            true,
            _entries.TryGetValue(key, out Entry? latest)
                ? latest.Snapshot
                : packaged
        );
    }

    // Never throws; a source that ignores its token is abandoned at
    // CatalogTimeout.
    private async Task RefreshAsync(
        (string, string, string, string) key,
        TranslationCatalogScope scope,
        string locale
    )
    {
        TimeSpan limit = options.Value.CatalogTimeout;
        using var timeout = new CancellationTokenSource(limit);
        try
        {
            TranslationCatalogSnapshot? read = await source
                .ReadAsync(scope, locale, timeout.Token)
                .WaitAsync(limit);
            _entries[key] = new(
                SecurityNotificationCatalog.Compose(scope, locale, read),
                clock.GetUtcNow()
            );
            _failures.TryRemove(key, out _);
        }
        catch (Exception error)
        {
            _failures[key] = clock.GetUtcNow();
            NotificationTelemetry.StaleCatalogs.Add(1);
            logger.LogWarning(
                "Notification catalog {App} for locale {Locale} is unavailable: {Error}; the packaged texts answer.",
                scope.AppId,
                locale,
                error.GetType().Name
            );
        }
    }

    private sealed record Entry(
        TranslationCatalogSnapshot? Snapshot,
        DateTimeOffset ReadAt
    );
}

// Available is false when the source failed with no earlier snapshot; a null
// snapshot from an available source means the catalog does not exist.
internal readonly record struct CatalogRead(
    bool Available,
    TranslationCatalogSnapshot? Snapshot
);
