using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Detection;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// The optional ports of the store: the audit trail, the security signals, the
// observer, the type access and the delivery gate. Each is null when the host
// did not register it.
internal sealed class WebhookPorts(IServiceProvider services)
{
    public IAuditTrail? Audit { get; } = Find<IAuditTrail>(services);

    public IAuditScope? AuditScope { get; } = Find<IAuditScope>(services);

    public IAuditActorSource? Actors { get; } =
        Find<IAuditActorSource>(services);

    public ISecuritySignalWriter? Signals { get; } =
        Find<ISecuritySignalWriter>(services);

    public IWebhookSubscriptionObserver? Observer { get; } =
        Find<IWebhookSubscriptionObserver>(services);

    public IWebhookTypeAccess? TypeAccess { get; } =
        Find<IWebhookTypeAccess>(services);

    public IWebhookDeliveryGate? Gate { get; } =
        Find<IWebhookDeliveryGate>(services);

    private static T? Find<T>(IServiceProvider services)
        where T : class => (T?)services.GetService(typeof(T));
}

// Detection signals of webhooks, each limited to one per key and hour on this
// node. The detail names the subscription, when there is one, so an operator
// can find it, and never a URL.
internal sealed class WebhookSignals(WebhookPorts ports, TimeProvider clock)
{
    internal const string AddressRefused = "tasselli.webhook.address-refused";
    internal const string UrlRefused = "tasselli.webhook.url-refused";

    private static readonly long Hour = TimeSpan.FromHours(1).Ticks;
    private static readonly long Minute = TimeSpan.FromMinutes(1).Ticks;

    private readonly ConcurrentDictionary<string, long> _last = new(
        StringComparer.Ordinal
    );
    private long _pruned;

    public void AddressRefusedFor(Guid subscriptionId) =>
        Write(
            AddressRefused + ":" + subscriptionId.ToString("N"),
            AddressRefused,
            SecuritySeverity.Medium,
            "A delivery of subscription "
                + subscriptionId.ToString("D")
                + " resolved to a non-public address."
        );

    public void UrlRefusedFor(string scope, Guid? subscriptionId) =>
        Write(
            UrlRefused + ":" + scope,
            UrlRefused,
            SecuritySeverity.Low,
            subscriptionId is { } id
                ? "A new URL of subscription "
                    + id.ToString("D")
                    + " was refused."
                : "A subscription URL was refused."
        );

    private void Write(
        string key,
        string rule,
        SecuritySeverity severity,
        string detail
    )
    {
        if (ports.Signals is not { } writer)
        {
            return;
        }
        DateTimeOffset now = clock.GetUtcNow();
        long ticks = now.UtcTicks;
        // At most once a minute, so many keys younger than an hour are not
        // walked again by every signal. An old key counts as absent below.
        if (ticks - Volatile.Read(ref _pruned) >= Minute && _last.Count > 4096)
        {
            Volatile.Write(ref _pruned, ticks);
            foreach (
                KeyValuePair<string, long> old in _last.Where(item =>
                    item.Value < ticks - Hour
                )
            )
            {
                _last.TryRemove(old.Key, out _);
            }
        }
        bool send = false;
        _last.AddOrUpdate(
            key,
            _ =>
            {
                send = true;
                return ticks;
            },
            (_, last) =>
            {
                if (ticks - last < Hour)
                {
                    return last;
                }
                send = true;
                return ticks;
            }
        );
        if (send)
        {
            writer.TryWrite(
                new SecuritySignal(Guid.NewGuid(), rule, severity, now)
                {
                    Detail = detail,
                }
            );
        }
    }
}

// Runs a unit of work inside a retrying execution strategy, which refuses a
// transaction it does not run, so a transient failure runs the unit again.
// The default strategy retries nothing, and the unit runs as it is.
internal static class WebhookStrategy
{
    public static Task RunAsync(DbContext context, Func<Task> unit)
    {
        IExecutionStrategy strategy =
            context.Database.CreateExecutionStrategy();
        return strategy.RetriesOnFailure ? strategy.ExecuteAsync(unit) : unit();
    }

    public static Task<T> RunAsync<T>(DbContext context, Func<Task<T>> unit)
    {
        IExecutionStrategy strategy =
            context.Database.CreateExecutionStrategy();
        return strategy.RetriesOnFailure ? strategy.ExecuteAsync(unit) : unit();
    }

    // One attempt in a serializable transaction. SQL Server keeps that level on
    // the pooled connection, and the next reads of the host would run with it:
    // the last transaction on the connection sets it back.
    public static async Task<T> SerializableAsync<T>(
        DbContext context,
        Func<IDbContextTransaction, Task<T>> attempt,
        CancellationToken cancellationToken
    )
    {
        // Kept open, so that the last transaction runs on the same connection.
        bool relational = context.Database.IsRelational();
        if (relational)
        {
            await context.Database.OpenConnectionAsync(cancellationToken);
        }
        try
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync(
                    IsolationLevel.Serializable,
                    cancellationToken
                );
            return await attempt(transaction);
        }
        finally
        {
            await ReadCommittedAsync(context);
            if (relational)
            {
                await context.Database.CloseConnectionAsync();
            }
        }
    }

    private static async Task ReadCommittedAsync(DbContext context)
    {
        if (
            context.Database.ProviderName?.EndsWith(
                ".SqlServer",
                StringComparison.Ordinal
            ) != true
        )
        {
            return;
        }
        try
        {
            // Not with the token of the caller: a cancelled call leaves the
            // level too.
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync(
                    IsolationLevel.ReadCommitted,
                    CancellationToken.None
                );
        }
        catch (Exception error)
            when (error is DbException or InvalidOperationException)
        {
            // A broken connection never goes back to the pool, and the
            // outcome of the attempt counts more.
        }
    }
}

// Appends the audit entry of a webhook change to the caller's context, in
// its transaction. Field changes record the URL origin, never its path or
// query, which can carry a token, and never a secret.
internal static class WebhookAudit
{
    public const string EntityType = "tasselli.webhook-subscription";

    public static readonly AuditActor System = new(
        "tasselli.webhooks",
        AuditActorKind.System
    );

    public static string Origin(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? uri)
            ? uri.GetLeftPart(UriPartial.Authority)
            : "";

    public static AuditFieldChange Change(
        string name,
        object? before,
        object? after
    ) =>
        new(
            name,
            before is null ? null : JsonSerializer.SerializeToElement(before),
            after is null ? null : JsonSerializer.SerializeToElement(after),
            AuditFieldCapture.Plain
        );

    // Adds the entry when an audit trail is registered. A system actor runs
    // under IAuditScope.RunAs; a request actor comes from the host's source.
    public static async Task AppendAsync(
        WebhookPorts ports,
        DbContext context,
        string code,
        string entityKey,
        AuditAction action,
        ImmutableArray<AuditFieldChange> changes,
        bool system,
        CancellationToken cancellationToken
    )
    {
        if (ports.Audit is not { } trail)
        {
            return;
        }
        var draft = new AuditEntryDraft(action, EntityType, entityKey)
        {
            Changes = changes,
            Reason = new AuditReason(code),
        };
        if (system && ports.AuditScope is { } scope)
        {
            using (scope.RunAs(System))
            {
                await trail.AppendAsync(context, draft, cancellationToken);
            }
            return;
        }
        await trail.AppendAsync(context, draft, cancellationToken);
    }
}

// Some databases compare text without letter case or trailing spaces, so a
// scope that was read is compared again: the row of another scope is as if it
// were missing, and a change of a whole scope that meets one is refused.
internal static class WebhookScopes
{
    public static bool Same(string stored, string scope) =>
        string.Equals(stored, scope, StringComparison.Ordinal);
}
