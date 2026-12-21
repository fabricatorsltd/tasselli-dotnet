using System.Diagnostics.Metrics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Kernel.Common.Pagination;

namespace Tasselli.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>
    : IAccessContextStore
    where TContext : DbContext
{
    private const string AccessContextErased =
        "Authentication.AccessContextErased";
    private const int ProtectedContextLimit = 8192;

    // The Authentication packages have no logging dependency; operators read
    // these through the "Tasselli.Authentication" meter.
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> ObserverFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.access_context.observer_failures",
            description: "Access context observers that threw or were cancelled; the write still succeeded."
        );

    private readonly IAccessContextAccessor? _accessContext;
    private readonly AccessContextOptions _accessOptions = new();
    private readonly IAccessContextObserver[] _accessObservers = [];
    private readonly TimeProvider _clock = TimeProvider.System;

    // Events per context instance and lease: an execution-strategy retry uses
    // a new context, so a failed attempt's events are never reported. A pool
    // hands the same instance out again under another lease.
    private readonly ConditionalWeakTable<
        DbContext,
        PendingAccess
    > _pendingAccess = [];

    private bool? _accessContextMapped;

    /// <summary>
    /// Also writes an authentication_access_context row next to each
    /// authentication_audit row when AddTasselliAccessContext captured
    /// client data and TContext maps AuthenticationAccessContextConfiguration,
    /// and reports each committed event to the access context observers.
    /// Kept with no optional parameters so calls with three to six arguments
    /// bind to the full constructor without ambiguity.
    /// </summary>
    public EfStrongAuthenticationStore(
        IDbContextFactory<TContext> factory,
        IAuthenticationStateProtector protector,
        IAccessContextAccessor? accessContext,
        IOptions<AccessContextOptions>? accessContextOptions,
        IEnumerable<IAccessContextObserver>? accessObservers,
        TimeProvider? clock
    )
        : this(
            factory,
            protector,
            accessContext,
            accessContextOptions,
            accessObservers,
            clock,
            null,
            null
        ) { }

    /// <summary>
    /// Also writes an authentication_access_context row next to each
    /// authentication_audit row when AddTasselliAccessContext captured
    /// client data and TContext maps AuthenticationAccessContextConfiguration,
    /// and reports each committed event to the access context observers.
    /// When TContext maps the access chain tables (with or without the access
    /// context), every event also gets its
    /// chain and pending rows in the same SaveChanges, in the partition
    /// partitionResolver returns ("default" without one).
    /// passwordWriteParticipants run inside every password write (see
    /// IPasswordWriteParticipant).
    /// </summary>
    public EfStrongAuthenticationStore(
        IDbContextFactory<TContext> factory,
        IAuthenticationStateProtector protector,
        IAccessContextAccessor? accessContext = null,
        IOptions<AccessContextOptions>? accessContextOptions = null,
        IEnumerable<IAccessContextObserver>? accessObservers = null,
        TimeProvider? clock = null,
        IAuditPartitionResolver? partitionResolver = null,
        IOptions<AccessChainOptions>? accessChainOptions = null,
        IEnumerable<
            IPasswordWriteParticipant<TContext>
        >? passwordWriteParticipants = null
    )
        : this(factory, protector)
    {
        _passwordParticipants = [.. passwordWriteParticipants ?? []];
        _partitions = partitionResolver;
        AccessChainOptions chain = accessChainOptions?.Value ?? new();
        _chainOptions = chain.IsValid()
            ? chain
            : throw new OptionsValidationException(
                nameof(AccessChainOptions),
                typeof(AccessChainOptions),
                ["Invalid access chain configuration."]
            );
        _accessContext = accessContext;
        if (accessContext is not null)
        {
            AccessContextOptions options = accessContextOptions?.Value ?? new();
            _accessOptions = options.IsValid()
                ? options
                : throw new OptionsValidationException(
                    nameof(AccessContextOptions),
                    typeof(AccessContextOptions),
                    ["Invalid access context configuration."]
                );
            _accessObservers = [.. accessObservers ?? []];
        }
        _clock = clock ?? TimeProvider.System;
    }

    public async Task<CursorPage<AccessHistoryItem>> ListAsync(
        AuthenticationSubject subject,
        AccessHistoryQuery query,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(query);
        CursorRequest page = query.Page
            ?? throw new ArgumentException(
                "A cursor request is required.",
                nameof(query)
            );
        if (page.Limit > AccessHistoryQuery.MaximumLimit)
        {
            throw new ArgumentOutOfRangeException(nameof(query));
        }
        string key = AuthenticationRules.SubjectKey(subject);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<AuthenticationAuditRecord> rows = context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .Where(row => row.AccountKey == key);
        if (page.After is { } after)
        {
            (long ticks, Guid id) = ParseCursor(after);
            rows = rows.Where(row =>
                row.OccurredUtcTicks < ticks
                || row.OccurredUtcTicks == ticks && row.Id.CompareTo(id) < 0
            );
        }
        List<AuthenticationAuditRecord> window = await rows.OrderByDescending(
                row => row.OccurredUtcTicks
            )
            .ThenByDescending(row => row.Id)
            .Take(page.WindowSize)
            .ToListAsync(cancellationToken);
        Dictionary<Guid, AuthenticationAccessContextRecord> contexts = [];
        if (window.Count > 0 && AccessContextMapped(context))
        {
            Guid[] ids = [.. window.Select(row => row.Id)];
            long now = _clock.GetUtcNow().UtcTicks;
            contexts = await context
                .Set<AuthenticationAccessContextRecord>()
                .AsNoTracking()
                .Where(row =>
                    ids.Contains(row.AuditId)
                    && row.AccountKey == key
                    && row.ExpiresUtcTicks > now
                )
                .ToDictionaryAsync(row => row.AuditId, cancellationToken);
        }
        AccessHistoryItem[] items =
        [
            .. window.Select(row =>
            {
                AuthenticationAccessContextRecord? found =
                    contexts.GetValueOrDefault(row.Id);
                return new AccessHistoryItem(
                    row.Id,
                    row.EventCode,
                    new DateTimeOffset(row.OccurredUtcTicks, TimeSpan.Zero)
                )
                {
                    ActorKey = row.ActorKey,
                    SessionId = found?.SessionId,
                    Client = found is null
                        ? null
                        : DecodeAccessContext(found, row.AccountKey),
                };
            }),
        ];
        return CursorPage<AccessHistoryItem>.FromWindow(page, items, item =>
            item.OccurredAt.UtcTicks.ToString(CultureInfo.InvariantCulture)
            + "."
            + item.EventId.ToString("N")
        );
    }

    public async Task<int> PruneAccessContextAsync(
        DateTimeOffset now,
        int batchSize,
        CancellationToken cancellationToken
    )
    {
        if (batchSize is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(nameof(batchSize));
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        RequireAccessContextMapped(context);
        Guid[] expired = await context
            .Set<AuthenticationAccessContextRecord>()
            .Where(row => row.ExpiresUtcTicks <= now.UtcTicks)
            .OrderBy(row => row.ExpiresUtcTicks)
            .Select(row => row.AuditId)
            .Take(batchSize)
            .ToArrayAsync(cancellationToken);
        if (expired.Length == 0)
        {
            return 0;
        }
        return await context
            .Set<AuthenticationAccessContextRecord>()
            .Where(row => expired.Contains(row.AuditId))
            .ExecuteDeleteAsync(cancellationToken);
    }

    public Task<int> EraseAccessContextAsync(
        AuthenticationSubject subject,
        string? actorKey,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.SubjectKey(subject);
        if (actorKey is not null)
        {
            AuthenticationRules.ActorKey(actorKey);
        }
        return SessionTransactionAsync(
            async context =>
            {
                RequireAccessContextMapped(context);
                int deleted = await context
                    .Set<AuthenticationAccessContextRecord>()
                    .Where(row => row.AccountKey == key)
                    .ExecuteDeleteAsync(cancellationToken);
                // No client data on this row: it would store the requester's
                // address under the subject the erasure is for.
                await AddAuditAsync(
                    context,
                    Audit(
                        subject.Authority,
                        key,
                        AccessContextErased,
                        now,
                        actorKey
                    ),
                    withClient: false,
                    cancellationToken: cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return deleted;
            },
            cancellationToken
        );
    }

    public async Task RecordLoginFailureAsync(
        string authority,
        AuthenticationSubject? subject,
        string eventCode,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        AuthenticationRules.Text(authority, 128);
        AuthenticationRules.Text(eventCode, 100);
        string? key = subject is null
            ? null
            : AuthenticationRules.SubjectKey(subject);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await AddAuditAsync(
            context,
            Audit(authority, key, eventCode, now),
            cancellationToken: cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
        await NotifyAccessAsync(context, cancellationToken);
    }

    public async Task RecordSubjectEventAsync(
        string authority,
        AuthenticationSubject subject,
        string eventCode,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        AuthenticationRules.Text(authority, 128);
        AuthenticationRules.Text(eventCode, 100);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await AddAuditAsync(
            context,
            Audit(
                authority,
                AuthenticationRules.SubjectKey(subject),
                eventCode,
                now
            ),
            cancellationToken: cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
        await NotifyAccessAsync(context, cancellationToken);
    }

    // Every authentication_audit row goes through here, so its client data
    // and its chain rows are written in the same SaveChanges and its
    // observers run only after the commit (NotifyAccessAsync).
    private async Task AddAuditAsync(
        TContext context,
        AuthenticationAuditRecord audit,
        Guid? sessionId = null,
        bool withClient = true,
        AccessInspectionDetails? inspection = null,
        string? partition = null,
        AccessActionDetails? action = null,
        string? selectedContext = null,
        AccessPolicyDetails? access = null,
        CancellationToken cancellationToken = default
    )
    {
        context.Add(audit);
        // Client data belongs to the person at the device. When someone else
        // acted on the account (impersonation, a staff revoke or reset, an
        // inspection under impersonation) it is that actor's: the row is
        // keyed and protected under the actor, so the actor's retention and
        // erasure cover it and the account's history never shows it.
        string? owner = audit.ActorKey ?? audit.AccountKey;
        SessionLoginInformation? client =
            withClient
            && _accessContext is not null
            && owner is null or { Length: <= 64 }
                ? _accessContext.Current
                : null;
        AuthenticationAccessContextRecord? row = null;
        if (client is not null && AccessContextMapped(context))
        {
            row = AccessContextRow(audit, owner, sessionId, client);
            if (row is not null)
            {
                context.Add(row);
            }
        }
        if (AccessChainMapped(context))
        {
            await AddChainAsync(
                context,
                audit,
                sessionId,
                row?.Commitment,
                inspection,
                partition,
                action,
                access,
                selectedContext,
                cancellationToken
            );
        }
        if (_accessObservers.Length > 0)
        {
            PendingAccess pending = _pendingAccess.GetOrCreateValue(context);
            if (pending.Lease != context.ContextId)
            {
                pending.Events.Clear();
                pending.Lease = context.ContextId;
            }
            pending.Events.Add(
                new(
                    audit.Id,
                    audit.EventCode,
                    new DateTimeOffset(audit.OccurredUtcTicks, TimeSpan.Zero)
                )
                {
                    AccountKey = audit.AccountKey,
                    SessionId = sessionId,
                    ActorKey = audit.ActorKey,
                    Client = client,
                }
            );
        }
    }

    // Call only after the context's writes committed.
    private async Task NotifyAccessAsync(
        TContext context,
        CancellationToken cancellationToken
    )
    {
        if (!_pendingAccess.TryGetValue(context, out PendingAccess? pending))
        {
            return;
        }
        _pendingAccess.Remove(context);
        if (pending.Lease != context.ContextId)
        {
            return;
        }
        foreach (AccessContextEvent accessEvent in pending.Events)
        {
            foreach (IAccessContextObserver observer in _accessObservers)
            {
                try
                {
                    await observer.OnAccessAsync(
                        accessEvent,
                        cancellationToken
                    );
                }
                catch (Exception)
                {
                    ObserverFailures.Add(1);
                }
            }
        }
    }

    private AuthenticationAccessContextRecord? AccessContextRow(
        AuthenticationAuditRecord audit,
        string? owner,
        Guid? sessionId,
        SessionLoginInformation client
    )
    {
        byte[] salt = RandomNumberGenerator.GetBytes(
            AccessContextCommitment.SaltLength
        );
        string payload = protector.Protect(
            AccessContextPurpose(owner),
            JsonSerializer.Serialize(
                new StoredAccessContext(
                    audit.Id,
                    Convert.ToBase64String(salt),
                    client
                )
            )
        );
        // The field limits keep a payload far below the column; a context
        // that does not fit is dropped rather than failing the login.
        return payload.Length > ProtectedContextLimit
            ? null
            : new()
            {
                AuditId = audit.Id,
                AccountKey = owner,
                SessionId = sessionId,
                OccurredUtcTicks = audit.OccurredUtcTicks,
                ProtectedContext = payload,
                Commitment = AccessContextCommitment.Compute(salt, client),
                ExpiresUtcTicks = checked(
                    audit.OccurredUtcTicks + _accessOptions.Retention.Ticks
                ),
            };
    }

    private SessionLoginInformation DecodeAccessContext(
        AuthenticationAccessContextRecord row,
        string? accountKey
    )
    {
        StoredAccessContext stored = Unprotect<StoredAccessContext>(
            AccessContextPurpose(accountKey),
            row.ProtectedContext
        );
        if (
            stored.AuditId != row.AuditId
            || row.AccountKey != accountKey
            || AccessContextCommitment.Compute(
                Convert.FromBase64String(stored.Salt),
                stored.Client
            ) != row.Commitment
        )
        {
            throw InvalidState();
        }
        return stored.Client;
    }

    private bool AccessContextMapped(TContext context) =>
        _accessContextMapped ??=
            context.Model.FindEntityType(
                typeof(AuthenticationAccessContextRecord)
            )
                is not null;

    private void RequireAccessContextMapped(TContext context)
    {
        if (!AccessContextMapped(context))
        {
            throw new InvalidOperationException(
                "Apply AuthenticationAccessContextConfiguration to the context."
            );
        }
    }

    private static string AccessContextPurpose(string? accountKey) =>
        "access-context:" + (accountKey ?? "anonymous");

    private static (long Ticks, Guid Id) ParseCursor(string cursor)
    {
        int dot = cursor.IndexOf('.', StringComparison.Ordinal);
        return
            dot > 0
            && long.TryParse(
                cursor.AsSpan(0, dot),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out long ticks
            )
            && Guid.TryParseExact(cursor.AsSpan(dot + 1), "N", out Guid id)
            ? (ticks, id)
            : throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
    }

    private sealed class PendingAccess
    {
        public DbContextId Lease { get; set; }

        public List<AccessContextEvent> Events { get; } = [];
    }
}

public static class AccessContextStoreRegistration
{
    /// <summary>
    /// IAccessContextStore and IAccessHistory on the strong authentication
    /// tables. Requires AddTasselliAccessContext and
    /// AuthenticationAccessContextConfiguration applied to TContext.
    /// </summary>
    public static IServiceCollection AddTasselliAccessContextStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<
            IAccessContextStore,
            EfStrongAuthenticationStore<TContext>
        >();
        services.TryAddScoped<IAccessHistory>(provider =>
            provider.GetRequiredService<IAccessContextStore>()
        );
        services
            .AddOptions<AccessContextOptions>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IAccessContextAccessor)),
                "Call AddTasselliAccessContext with AddTasselliAccessContextStore."
            )
            .ValidateOnStart();
        return services;
    }
}
