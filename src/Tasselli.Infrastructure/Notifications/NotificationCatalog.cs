using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;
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
}

internal static class NotificationSubjects
{
    // The account key of AuthenticationRules.SubjectKey: lowercase hex SHA-256
    // of the authority, a 0x00 byte and the "D" text of the user id. The
    // eraser derives the same key.
    public static string Key(AuthenticationSubject subject)
    {
        if (!IsSubject(subject))
        {
            throw new ArgumentException("Invalid subject.", nameof(subject));
        }
        return Convert.ToHexStringLower(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(
                    subject.Authority + "\0" + subject.UserId.ToString("D")
                )
            )
        );
    }

    public static bool IsSubject(AuthenticationSubject? subject) =>
        subject is not null
        && subject.UserId != Guid.Empty
        && !string.IsNullOrWhiteSpace(subject.Authority)
        && subject.Authority.Length <= 128
        && !subject.Authority.Any(char.IsControl);
}

// Catalog snapshots per (authority, app, tenant, locale). A fresh entry is
// reused for CatalogCacheDuration; when the source throws or times out the
// last good snapshot is served at any age. Cancellation by the caller is not
// a source failure.
internal sealed class NotificationCatalogCache(
    ITranslationCatalogSource source,
    IOptions<NotificationOptions> options,
    TimeProvider clock,
    ILogger<NotificationCatalogCache> logger
)
{
    private readonly ConcurrentDictionary<
        (string Authority, string App, string Tenant, string Locale),
        Entry
    > _entries = new();

    public async Task<CatalogRead> ReadAsync(
        string app,
        string? tenant,
        string locale,
        CancellationToken cancellationToken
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
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        timeout.CancelAfter(settings.CatalogTimeout);
        try
        {
            TranslationCatalogSnapshot? snapshot = await source.ReadAsync(
                new(settings.CatalogAuthority, app, tenant),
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
