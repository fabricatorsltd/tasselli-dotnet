using System.Collections.Frozen;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Localization;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Infrastructure.Notifications;

// Turns login hooks and security events into Tasselli's security
// notifications (NT 9.3). It listens through IPostLoginHook and
// ISecurityEventObserver only, so the authentication flows are unchanged.
// Each publication runs in a scope and on a token of its own, bounded by
// PublishTimeout: the request's token is ignored, and a store that ignores
// the budget's token is abandoned at the budget. A failure or timeout is
// counted and swallowed; the authentication_audit row stays the durable
// record. Source keys make a replayed hook or event a duplicate.
internal sealed class SecurityNotificationPublisher(
    IServiceScopeFactory scopes,
    NotificationTypeRegistry registry,
    SecurityNotificationSettings settings,
    ILogger<SecurityNotificationPublisher> logger
) : IPostLoginHook, ISecurityEventObserver
{
    // Publications running at once, including those abandoned at the budget
    // whose store has not returned; a notice beyond it is dropped and
    // counted, so a stuck database cannot pile up scopes and connections.
    internal const int MaximumPending = 64;
    private const string Timeout = "Timeout";
    private const string Saturated = "Saturated";

    private int _pending;

    public Task OnLoginAsync(
        PostLoginContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        // An impersonation start is reported by ImpersonationStarted.
        if (context.Actor is not null)
        {
            return Task.CompletedTask;
        }
        return PublishAsync(
            SecurityNotificationTypes.SignedIn,
            context.Session.Authentication.Subject,
            "session:" + context.Session.Id.ToString("N"),
            (int)context.Method,
            InboxTone.Info
        );
    }

    public Task OnEventAsync(
        SecurityEvent securityEvent,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(securityEvent);
        (string Type, InboxTone Tone)? target = securityEvent.Kind switch
        {
            SecurityEventKind.PasswordSet
            or SecurityEventKind.PasswordChanged => (
                SecurityNotificationTypes.PasswordChanged,
                InboxTone.Warning
            ),
            SecurityEventKind.PasswordReset => (
                SecurityNotificationTypes.PasswordReset,
                InboxTone.Warning
            ),
            SecurityEventKind.PasswordResetIssued => (
                SecurityNotificationTypes.PasswordResetIssued,
                InboxTone.Warning
            ),
            SecurityEventKind.FactorEnrolled => (
                SecurityNotificationTypes.FactorAdded,
                InboxTone.Warning
            ),
            SecurityEventKind.FactorRemoved => (
                SecurityNotificationTypes.FactorRemoved,
                InboxTone.Warning
            ),
            SecurityEventKind.RecoveryCodesRegenerated => (
                SecurityNotificationTypes.RecoveryCodesRegenerated,
                InboxTone.Warning
            ),
            SecurityEventKind.FactorsReset => (
                SecurityNotificationTypes.FactorsReset,
                InboxTone.Warning
            ),
            SecurityEventKind.LoginProviderUnlinked => (
                SecurityNotificationTypes.LoginProviderUnlinked,
                InboxTone.Warning
            ),
            SecurityEventKind.ImpersonationStarted => (
                SecurityNotificationTypes.ImpersonationStarted,
                InboxTone.Info
            ),
            SecurityEventKind.ImpersonationEnded => (
                SecurityNotificationTypes.ImpersonationEnded,
                InboxTone.Info
            ),
            // PasswordImportedReplace, SessionAssuranceRaised and later kinds
            // publish nothing.
            _ => null,
        };
        // The impersonation types exist only when the product enabled them.
        if (target is not { } chosen || registry.Find(chosen.Type) is null)
        {
            return Task.CompletedTask;
        }
        AuthenticationSubject subject = securityEvent.Subject;
        string source =
            securityEvent.Kind.ToString()
            + ":"
            + (
                NotificationSubjects.IsSubject(subject)
                    ? NotificationSubjects.Key(subject)
                    : ""
            )
            + ":"
            + securityEvent.OccurredAt.UtcTicks.ToString(
                CultureInfo.InvariantCulture
            );
        // One store cascade can end several impersonations of one target at
        // the same instant; the staff subject keeps their notices apart.
        if (
            securityEvent.Kind
                is SecurityEventKind.ImpersonationStarted
                    or SecurityEventKind.ImpersonationEnded
            && Actor(securityEvent) is { } actor
        )
        {
            source += ":" + actor;
        }
        return PublishAsync(
            chosen.Type,
            subject,
            source,
            securityEvent.Kind
                is SecurityEventKind.FactorEnrolled
                    or SecurityEventKind.FactorRemoved
                ? (int)securityEvent.Method
                : null,
            chosen.Tone
        );
    }

    private async Task PublishAsync(
        string type,
        AuthenticationSubject subject,
        string source,
        int? method,
        InboxTone tone
    )
    {
        string? error;
        try
        {
            var publication = new InboxPublication(
                NotificationKeys.AccountScope,
                SecurityNotificationTypes.AppId,
                type,
                InboxAudience.ForSubject(subject),
                source
            )
            {
                Tone = tone,
                Params = method is { } value
                    ? JsonSerializer.SerializeToElement(
                        new Dictionary<string, int> { ["method"] = value }
                    )
                    : default,
            };
            // Off the calling thread, so a store that blocks synchronously
            // cannot hold the request past the budget either.
            error = !TryEnter()
                ? Saturated
                : await Task.Run(() => PublishInScopeAsync(publication))
                    .WaitAsync(settings.Options.PublishTimeout);
        }
        catch (TimeoutException)
        {
            error = Timeout;
        }
        catch (ArgumentException failure)
        {
            error = failure.GetType().Name;
        }
        if (error is null)
        {
            return;
        }
        NotificationTelemetry.SecurityFailures.Add(
            1,
            new("type", type),
            new("error", error)
        );
        logger.LogWarning(
            "The security notification {Type} was not published: {ErrorType}.",
            type,
            error
        );
    }

    // Owns its scope and its token and never throws, so a publication
    // abandoned at the budget still ends, disposes its scope and leaves no
    // unobserved exception. Answers null or the error type.
    private async Task<string?> PublishInScopeAsync(
        InboxPublication publication
    )
    {
        using var budget = new CancellationTokenSource(
            settings.Options.PublishTimeout
        );
        try
        {
            await using AsyncServiceScope scope = scopes.CreateAsyncScope();
            await scope
                .ServiceProvider.GetRequiredService<ITasselliInboxPublisher>()
                .PublishTasselliAndSaveAsync(publication, budget.Token);
            return null;
        }
        catch (Exception) when (budget.IsCancellationRequested)
        {
            return Timeout;
        }
        catch (Exception error)
        {
            return error.GetType().Name;
        }
        finally
        {
            Interlocked.Decrement(ref _pending);
        }
    }

    private bool TryEnter()
    {
        if (Interlocked.Increment(ref _pending) <= MaximumPending)
        {
            return true;
        }
        Interlocked.Decrement(ref _pending);
        return false;
    }

    private static string? Actor(SecurityEvent securityEvent) =>
        securityEvent.Actor is { } actor
        && NotificationSubjects.IsSubject(actor)
            ? NotificationSubjects.Key(actor)
        : securityEvent.ActorKey is { Length: > 0 } key
            ? Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(key))
            )
        : null;
}

// The options AddTasselliSecurityNotifications read at its call.
internal sealed record SecurityNotificationSettings(
    SecurityNotificationOptions Options
);

// The packaged catalog of the security types (app "tasselli", en and it).
// It sits under the operator's base catalog of that app: operator keys win,
// and with no base catalog or an unavailable source the packaged messages
// answer alone. Tenant catalogs never apply to the security types.
internal static class SecurityNotificationCatalog
{
    public const string Revision = "tasselli-security-1";

    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    private static readonly Lazy<
        FrozenDictionary<string, FrozenDictionary<string, string>>
    > Packaged = new(Load);

    public static TranslationCatalogSnapshot? Compose(
        TranslationCatalogScope scope,
        string locale,
        TranslationCatalogSnapshot? operatorCatalog
    )
    {
        if (
            scope.AppId != SecurityNotificationTypes.AppId
            || scope.TenantId is not null
            || !Packaged.Value.TryGetValue(
                locale,
                out FrozenDictionary<string, string>? messages
            )
        )
        {
            return operatorCatalog;
        }
        var merged = new Dictionary<string, string>(
            messages,
            StringComparer.Ordinal
        );
        if (operatorCatalog is not null)
        {
            foreach ((string key, string value) in operatorCatalog.Messages)
            {
                merged[key] = value;
            }
        }
        return new(
            scope,
            locale,
            operatorCatalog?.Revision ?? Revision,
            merged
        );
    }

    private static FrozenDictionary<
        string,
        FrozenDictionary<string, string>
    > Load()
    {
        const string prefix =
            "Tasselli.Infrastructure.Notifications.SecurityCatalog.";
        System.Reflection.Assembly assembly =
            typeof(SecurityNotificationCatalog).Assembly;
        var catalogs = new Dictionary<string, FrozenDictionary<string, string>>(
            StringComparer.Ordinal
        );
        foreach (
            string name in assembly
                .GetManifestResourceNames()
                .Where(name =>
                    name.StartsWith(prefix, StringComparison.Ordinal)
                )
        )
        {
            using Stream stream = assembly.GetManifestResourceStream(name)
                ?? throw new InvalidDataException(
                    $"Packaged catalog '{name}' cannot be read."
                );
            PackagedCatalog catalog =
                JsonSerializer.Deserialize<PackagedCatalog>(stream, Json)
                ?? throw new InvalidDataException(
                    $"Packaged catalog '{name}' is empty."
                );
            catalogs.Add(
                catalog.Locale,
                catalog.Messages.ToFrozenDictionary(StringComparer.Ordinal)
            );
        }
        return catalogs.ToFrozenDictionary(StringComparer.Ordinal);
    }

    private sealed record PackagedCatalog(
        string Locale,
        Dictionary<string, string> Messages
    );
}
