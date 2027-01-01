using Tasselli.Application.Mailing;

namespace Tasselli.Infrastructure.Notifications;

/// <summary>
/// Trusted host configuration of the notification dispatcher. The
/// dispatcher registration checks IsValid at start.
/// </summary>
public sealed class NotificationDispatcherOptions
{
    /// <summary>The path the kit's unsubscribe forwarders and MapTasselliNotificationUnsubscribe use by default.</summary>
    public const string DefaultUnsubscribePath = "/notifications/unsubscribe/";

    // MailListUnsubscribe.MaximumUrlLength less the 82 characters of a token.
    private const int MaximumUnsubscribeBaseLength = 430;

    /// <summary>Realtime deliveries claimed per pass; 1 to 500, default 50.</summary>
    public int BatchSize { get; set; } = 50;

    /// <summary>How long a claimed mail fan-out stays leased between renewals; 30 seconds to 1 hour, default 2 minutes.</summary>
    public TimeSpan Lease { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>A realtime notice older than this is dropped, not sent; 1 second to 1 day, default 5 minutes.</summary>
    public TimeSpan RealtimeBacklog { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>How long one realtime send may take; 100 ms to 30 seconds, default 2 seconds.</summary>
    public TimeSpan PublishTimeout { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>A push older than this is dropped, not sent; 1 minute to 1 day, default 1 hour. It also ends with the notification.</summary>
    public TimeSpan PushMaxAge { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How long one push may take, the question to IInboxPushDevices included, and how long the ports may take for one page of people when the pushes are written; 1 second to half of Lease, default 15 seconds.</summary>
    public TimeSpan PushTimeout { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>How long after a push it can still be taken off the device, when its notification is withdrawn or removed; 1 to 30 days, default 7 days. Zero takes none off. Meanwhile its row keeps the subject.</summary>
    public TimeSpan PushRemovalWindow { get; set; } = TimeSpan.FromDays(7);

    /// <summary>Databases passed at the same time; 1 to 256, default 4.</summary>
    public int Parallelism { get; set; } = 4;

    /// <summary>Interval of a database after a pass with work or a work hint, and the base of the idle doubling; default 1 second.</summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>Ceiling of the doubling interval of an idle database; default 30 seconds.</summary>
    public TimeSpan IdleInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>How often a database runs the retention purge; 1 minute to 1 day, default 5 minutes.</summary>
    public TimeSpan MaintenanceInterval { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Rows deleted per statement by the retention purge; 1 to 10 000, default 500.</summary>
    public int PurgeBatchSize { get; set; } = 500;

    /// <summary>
    /// The https origin that turns a relative notification link into the
    /// absolute link of a mail, such as "https://app.example.com"; null, the
    /// default, leaves relative links out of mail.
    /// </summary>
    public string? PublicOrigin { get; set; }

    /// <summary>The product name the mail templates show; at most 100 characters, default empty.</summary>
    public string ProductName { get; set; } = "";

    /// <summary>
    /// The template of app "tasselli" for the mail of mandatory types, which
    /// the host's template store must hold; it lets a mail outbox lane name
    /// that mail. Null, the default, uses tasselli.notification.
    /// </summary>
    public string? MandatoryTemplateKey { get; set; }

    /// <summary>
    /// The https origin of the one-click unsubscribe URL in mail, such as
    /// "https://app.example.com"; null, the default, uses PublicOrigin. The
    /// URL must reach MapTasselliNotificationUnsubscribe through the kit's
    /// forwarder or a proxy, never SvelteKit. Start fails without either
    /// origin when a type that is not mandatory allows mail.
    /// </summary>
    public string? PublicUnsubscribeOrigin { get; set; }

    /// <summary>
    /// The path of the unsubscribe URL before the token: it starts and ends
    /// with '/' and holds letters, digits, '-', '.', '_' and '~'; default
    /// "/notifications/unsubscribe/".
    /// </summary>
    public string UnsubscribePath { get; set; } = DefaultUnsubscribePath;

    public bool IsValid() =>
        BatchSize is >= 1 and <= 500
        && Lease >= TimeSpan.FromSeconds(30)
        && Lease <= TimeSpan.FromHours(1)
        && RealtimeBacklog >= TimeSpan.FromSeconds(1)
        && RealtimeBacklog <= TimeSpan.FromDays(1)
        && PublishTimeout >= TimeSpan.FromMilliseconds(100)
        && PublishTimeout <= TimeSpan.FromSeconds(30)
        && PushMaxAge >= TimeSpan.FromMinutes(1)
        && PushMaxAge <= TimeSpan.FromDays(1)
        && PushTimeout >= TimeSpan.FromSeconds(1)
        // A batch of pushes ends well within its lease.
        && PushTimeout <= Lease / 2
        && (
            PushRemovalWindow == TimeSpan.Zero
            || PushRemovalWindow >= TimeSpan.FromDays(1)
                && PushRemovalWindow <= TimeSpan.FromDays(30)
        )
        && Parallelism is >= 1 and <= 256
        && PollInterval >= TimeSpan.FromMilliseconds(10)
        && IdleInterval >= PollInterval
        && IdleInterval <= TimeSpan.FromDays(1)
        && MaintenanceInterval >= TimeSpan.FromMinutes(1)
        && MaintenanceInterval <= TimeSpan.FromDays(1)
        && PurgeBatchSize is >= 1 and <= 10_000
        && (PublicOrigin is null || IsOrigin(PublicOrigin))
        && (
            MandatoryTemplateKey is null
            || LocalizedMailTemplates.IsIdentifier(MandatoryTemplateKey)
        )
        && ProductName is { Length: <= 100 }
        && !ProductName.Any(char.IsControl)
        && (
            PublicUnsubscribeOrigin is null || IsOrigin(PublicUnsubscribeOrigin)
        )
        && IsUnsubscribePath(UnsubscribePath)
        && (
            UnsubscribeBase() is not { } unsubscribe
            || unsubscribe.Length <= MaximumUnsubscribeBaseLength
        );

    /// <summary>The unsubscribe URL before the token, or null without an origin.</summary>
    public string? UnsubscribeBase() =>
        (PublicUnsubscribeOrigin ?? PublicOrigin) is { } origin
            ? origin + UnsubscribePath
            : null;

    private static bool IsUnsubscribePath(string? value) =>
        value is { Length: > 1 and <= 128 }
        && value[0] == '/'
        && value[^1] == '/'
        && !value.Contains("//", StringComparison.Ordinal)
        && value.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '/' or '-' or '.' or '_' or '~'
        )
        && !value.Split('/').Any(segment => segment is "." or "..");

    // ASCII only (an IDN host in its xn-- form), so the origin goes into a
    // List-Unsubscribe header as it is.
    private static bool IsOrigin(string value) =>
        value.All(character => character is > ' ' and < '\x7F')
        && Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.UserInfo.Length == 0
        && string.Equals(
            uri.GetLeftPart(UriPartial.Authority),
            value,
            StringComparison.OrdinalIgnoreCase
        );
}
