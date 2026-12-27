using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Presence;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Infrastructure.Presence;

/// <summary>One client on one resource; the table holds no tenant, company, app or resource id in clear.</summary>
public sealed class PresenceEntryRecord
{
    /// <summary>The lowercase hex SHA-256 of the canonical resource, PresenceKeys.ResourceKey.</summary>
    public string ResourceKey { get; set; } = string.Empty;

    public Guid SessionId { get; set; }

    public string ClientId { get; set; } = string.Empty;

    public string SubjectAuthority { get; set; } = string.Empty;

    public Guid SubjectUserId { get; set; }

    /// <summary>0 Viewing, 1 Editing.</summary>
    public PresenceState State { get; set; }

    /// <summary>The presence group the authorizer gave at the last write.</summary>
    public string PresenceGroup { get; set; } = string.Empty;

    public long JoinedUtcTicks { get; set; }

    public long SeenUtcTicks { get; set; }

    public long ExpiresUtcTicks { get; set; }
}

/// <summary>
/// Maps presence_entries: the primary key (ResourceKey, SessionId, ClientId)
/// and unfiltered indexes on the expiry, the session and the subject. The
/// host applies it and generates its own migration.
/// </summary>
public sealed class PresenceEntryConfiguration(string? schema = null)
    : IEntityTypeConfiguration<PresenceEntryRecord>
{
    public void Configure(EntityTypeBuilder<PresenceEntryRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("presence_entries", schema);
        builder.HasKey(row => new
        {
            row.ResourceKey,
            row.SessionId,
            row.ClientId,
        });
        builder
            .Property(row => row.ResourceKey)
            .HasMaxLength(PresenceKeys.ResourceKeyLength)
            .IsUnicode(false);
        builder
            .Property(row => row.ClientId)
            .HasMaxLength(PresenceKeys.MaximumClientIdLength)
            .IsUnicode(false);
        builder.Property(row => row.SubjectAuthority).HasMaxLength(128);
        builder
            .Property(row => row.PresenceGroup)
            .HasMaxLength(PresenceKeys.MaximumGroupLength)
            .IsUnicode(false);
        builder.HasIndex(row => row.ExpiresUtcTicks);
        builder.HasIndex(row => row.SessionId);
        builder.HasIndex(row => new
        {
            row.SubjectUserId,
            row.SubjectAuthority,
        });
    }
}

/// <summary>
/// The presence store over EF Core. It opens a context per operation from
/// IDbContextFactory, so it never joins the caller's transaction; each
/// statement runs on its own, and a concurrent insert of the same client is
/// resolved by reading the row again.
/// </summary>
public sealed class EfPresenceStore<TContext>(
    IDbContextFactory<TContext> factory
) : IPresenceStore
    where TContext : DbContext
{
    private const int JoinAttempts = 3;

    public async Task<PresenceUpdateResult> UpdateAsync(
        string resourceKey,
        Guid sessionId,
        string clientId,
        string group,
        PresenceState state,
        DateTimeOffset now,
        DateTimeOffset expiresAt,
        DateTimeOffset seenAtOrBefore,
        CancellationToken cancellationToken = default
    )
    {
        long at = now.UtcTicks;
        long expires = expiresAt.UtcTicks;
        long seen = seenAtOrBefore.UtcTicks;
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            IQueryable<PresenceEntryRecord> entry = context
                .Set<PresenceEntryRecord>()
                .Where(row =>
                    row.ResourceKey == resourceKey
                    && row.SessionId == sessionId
                    && row.ClientId == clientId
                    && row.PresenceGroup == group
                    && row.ExpiresUtcTicks > at
                    && row.SeenUtcTicks <= seen
                );
            int refreshed = await entry
                .Where(row => row.State == state)
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.SeenUtcTicks, at)
                            .SetProperty(row => row.ExpiresUtcTicks, expires),
                    cancellationToken
                )
                .ConfigureAwait(false);
            if (refreshed > 0)
            {
                return PresenceUpdateResult.Refreshed;
            }
            int changed = await entry
                .Where(row => row.State != state)
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.State, state)
                            .SetProperty(row => row.SeenUtcTicks, at)
                            .SetProperty(row => row.ExpiresUtcTicks, expires),
                    cancellationToken
                )
                .ConfigureAwait(false);
            return changed > 0
                ? PresenceUpdateResult.Changed
                : PresenceUpdateResult.None;
        }
    }

    public async Task<IReadOnlyList<PresenceEntry>> ReadSubjectAsync(
        string resourceKey,
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        long at = now.UtcTicks;
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            List<PresenceEntryRecord> rows = await context
                .Set<PresenceEntryRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.ResourceKey == resourceKey
                    && row.SubjectUserId == subject.UserId
                    && row.SubjectAuthority == subject.Authority
                    && row.ExpiresUtcTicks > at
                )
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            return [.. rows.Select(Entry)];
        }
    }

    public async Task<int> RegroupAsync(
        string resourceKey,
        AuthenticationSubject subject,
        string group,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        long at = now.UtcTicks;
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            return await context
                .Set<PresenceEntryRecord>()
                .Where(row =>
                    row.ResourceKey == resourceKey
                    && row.SubjectUserId == subject.UserId
                    && row.SubjectAuthority == subject.Authority
                    && row.ExpiresUtcTicks > at
                    && row.PresenceGroup != group
                )
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(row => row.PresenceGroup, group),
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
    }

    public async Task<PresenceJoinResult> JoinAsync(
        string resourceKey,
        PresenceEntry entry,
        int maximumEntries,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(entry);
        long at = now.UtcTicks;
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            DbSet<PresenceEntryRecord> rows =
                context.Set<PresenceEntryRecord>();
            // One read of the session's rows: whether the client is live
            // (a concurrent beat may have joined already, which coalesces
            // before the cap, as in the memory store), how many are live
            // and whether an expired row of this client is in the way.
            string clientId = entry.ClientId;
            var held = await rows.AsNoTracking()
                .Where(row => row.SessionId == entry.SessionId)
                .Select(row => new
                {
                    row.ResourceKey,
                    row.ClientId,
                    Live = row.ExpiresUtcTicks > at,
                })
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            bool Mine(string key, string client) =>
                key == resourceKey && client == clientId;
            if (
                held.Any(row => row.Live && Mine(row.ResourceKey, row.ClientId))
            )
            {
                return PresenceJoinResult.Coalesced;
            }
            // Checked before the insert, not under a lock: concurrent joins
            // of one session can pass the cap by the number of racing beats.
            if (held.Count(row => row.Live) >= maximumEntries)
            {
                return PresenceJoinResult.LimitReached;
            }
            bool expiredInTheWay = held.Any(row =>
                !row.Live && Mine(row.ResourceKey, row.ClientId)
            );
            for (int attempt = 1; ; attempt++)
            {
                if (expiredInTheWay || attempt > 1)
                {
                    await Row(
                            rows,
                            resourceKey,
                            entry.SessionId,
                            entry.ClientId
                        )
                        .Where(row => row.ExpiresUtcTicks <= at)
                        .ExecuteDeleteAsync(cancellationToken)
                        .ConfigureAwait(false);
                }
                PresenceEntryRecord record = Record(resourceKey, entry);
                rows.Add(record);
                try
                {
                    await context
                        .SaveChangesAsync(cancellationToken)
                        .ConfigureAwait(false);
                    return PresenceJoinResult.Joined;
                }
                catch (DbUpdateException)
                    when (!cancellationToken.IsCancellationRequested)
                {
                    // Possibly a duplicate: a live row means a concurrent beat
                    // of the same client won, and this one coalesces.
                    context.ChangeTracker.Clear();
                    bool won = await Row(
                            rows,
                            resourceKey,
                            entry.SessionId,
                            entry.ClientId
                        )
                        .AnyAsync(
                            row => row.ExpiresUtcTicks > at,
                            cancellationToken
                        )
                        .ConfigureAwait(false);
                    if (won)
                    {
                        return PresenceJoinResult.Coalesced;
                    }
                    if (attempt == JoinAttempts)
                    {
                        throw;
                    }
                }
            }
        }
    }

    public async Task<string?> RemoveAsync(
        string resourceKey,
        Guid sessionId,
        string clientId,
        CancellationToken cancellationToken = default
    )
    {
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            IQueryable<PresenceEntryRecord> entry = Row(
                context.Set<PresenceEntryRecord>(),
                resourceKey,
                sessionId,
                clientId
            );
            for (int attempt = 1; attempt <= JoinAttempts; attempt++)
            {
                string? group = await entry
                    .Select(row => row.PresenceGroup)
                    .FirstOrDefaultAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (group is null)
                {
                    return null;
                }
                // Conditional on the group read, so the notice names the
                // group the removed row had.
                int removed = await entry
                    .Where(row => row.PresenceGroup == group)
                    .ExecuteDeleteAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (removed > 0)
                {
                    return group;
                }
            }
            return null;
        }
    }

    public async Task<IReadOnlyList<PresenceEntry>> ReadAsync(
        string resourceKey,
        IReadOnlySet<string> visibleGroups,
        AuthenticationSubject? self,
        DateTimeOffset now,
        int limit,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(visibleGroups);
        long at = now.UtcTicks;
        List<string> groups = [.. visibleGroups];
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            IQueryable<PresenceEntryRecord> live = context
                .Set<PresenceEntryRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.ResourceKey == resourceKey && row.ExpiresUtcTicks > at
                );
            if (self is null)
            {
                live = live.Where(row => groups.Contains(row.PresenceGroup));
            }
            else
            {
                string authority = self.Authority;
                Guid user = self.UserId;
                live = live.Where(row =>
                    groups.Contains(row.PresenceGroup)
                    || row.SubjectUserId == user
                        && row.SubjectAuthority == authority
                );
            }
            // The first entries of each person, Editing first, so one with many
            // tabs or sessions takes no more of the limit than anyone else.
            IQueryable<PresenceEntryRecord> first = live.Select(row => new
                {
                    row.SubjectAuthority,
                    row.SubjectUserId,
                })
                .Distinct()
                .SelectMany(person =>
                    live.Where(row =>
                            row.SubjectAuthority == person.SubjectAuthority
                            && row.SubjectUserId == person.SubjectUserId
                        )
                        .OrderByDescending(row => row.State)
                        .ThenBy(row => row.SessionId)
                        .ThenBy(row => row.ClientId)
                        .Take(PresenceKeys.EntriesPerSubject)
                );
            List<PresenceEntryRecord> rows = await first
                .OrderBy(row => row.SubjectAuthority)
                .ThenBy(row => row.SubjectUserId)
                .ThenBy(row => row.SessionId)
                .ThenBy(row => row.ClientId)
                .Take(limit)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            return [.. rows.Select(Entry)];
        }
    }

    public async Task<IReadOnlyList<PresenceGroupKey>> RemoveSessionAsync(
        AuthenticationSubject subject,
        Guid? sessionId,
        Guid? keepSessionId,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        string authority = subject.Authority;
        Guid user = subject.UserId;
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            IQueryable<PresenceEntryRecord> ended = context
                .Set<PresenceEntryRecord>()
                .Where(row =>
                    row.SubjectUserId == user
                    && row.SubjectAuthority == authority
                );
            if (sessionId is { } session)
            {
                ended = ended.Where(row => row.SessionId == session);
            }
            else if (keepSessionId is { } keep)
            {
                ended = ended.Where(row => row.SessionId != keep);
            }
            return await RemovePairsAsync(ended, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    public async Task<IReadOnlyList<PresenceGroupKey>> SweepAsync(
        DateTimeOffset now,
        int maximumPairs,
        CancellationToken cancellationToken = default
    )
    {
        long at = now.UtcTicks;
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            return await RemovePairsAsync(
                    context
                        .Set<PresenceEntryRecord>()
                        .Where(row => row.ExpiresUtcTicks <= at),
                    cancellationToken,
                    maximumPairs
                )
                .ConfigureAwait(false);
        }
    }

    private static IQueryable<PresenceEntryRecord> Row(
        IQueryable<PresenceEntryRecord> rows,
        string resourceKey,
        Guid sessionId,
        string clientId
    ) =>
        rows.Where(row =>
            row.ResourceKey == resourceKey
            && row.SessionId == sessionId
            && row.ClientId == clientId
        );

    // Deletes per (resource key, group) pair, so each notice goes to the
    // group whose rows went; a pair another instance emptied first deletes
    // nothing and is not reported.
    private static async Task<IReadOnlyList<PresenceGroupKey>> RemovePairsAsync(
        IQueryable<PresenceEntryRecord> matching,
        CancellationToken cancellationToken,
        int maximumPairs = int.MaxValue
    )
    {
        var pairs = await matching
            .Select(row => new { row.ResourceKey, row.PresenceGroup })
            .Distinct()
            .OrderBy(pair => pair.ResourceKey)
            .ThenBy(pair => pair.PresenceGroup)
            .Take(maximumPairs)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        List<PresenceGroupKey> removed = [];
        foreach (var pair in pairs)
        {
            int deleted = await matching
                .Where(row =>
                    row.ResourceKey == pair.ResourceKey
                    && row.PresenceGroup == pair.PresenceGroup
                )
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
            if (deleted > 0)
            {
                removed.Add(
                    new PresenceGroupKey(pair.ResourceKey, pair.PresenceGroup)
                );
            }
        }
        return removed;
    }

    private static PresenceEntryRecord Record(
        string resourceKey,
        PresenceEntry entry
    ) =>
        new()
        {
            ResourceKey = resourceKey,
            SessionId = entry.SessionId,
            ClientId = entry.ClientId,
            SubjectAuthority = entry.Subject.Authority,
            SubjectUserId = entry.Subject.UserId,
            State = entry.State,
            PresenceGroup = entry.Group,
            JoinedUtcTicks = entry.JoinedAt.UtcTicks,
            SeenUtcTicks = entry.SeenAt.UtcTicks,
            ExpiresUtcTicks = entry.ExpiresAt.UtcTicks,
        };

    private static PresenceEntry Entry(PresenceEntryRecord row) =>
        new(
            new AuthenticationSubject(row.SubjectAuthority, row.SubjectUserId),
            row.SessionId,
            row.ClientId,
            row.State,
            row.PresenceGroup,
            new DateTimeOffset(row.JoinedUtcTicks, TimeSpan.Zero),
            new DateTimeOffset(row.SeenUtcTicks, TimeSpan.Zero),
            new DateTimeOffset(row.ExpiresUtcTicks, TimeSpan.Zero)
        );
}

public static class PresenceStoreRegistration
{
    /// <summary>
    /// Registers the EF presence store over IDbContextFactory of TContext.
    /// The start fails unless the factory is registered (AddDbContextFactory)
    /// and PresenceEntryConfiguration is applied to the context. Entries live
    /// in the database of the registered context.
    /// </summary>
    public static IServiceCollection AddTasselliPresenceStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<PresenceOptions>()
            .Validate<IServiceProvider>(
                (_, provider) => Mapped<TContext>(provider),
                "AddTasselliPresenceStore needs AddDbContextFactory for the context and PresenceEntryConfiguration applied to it."
            )
            .ValidateOnStart();
        services.TryAddScoped<IPresenceStore>(
            provider => new EfPresenceStore<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>()
            )
        );
        return services;
    }

    private static bool Mapped<TContext>(IServiceProvider provider)
        where TContext : DbContext
    {
        IDbContextFactory<TContext>? factory = provider.GetService<
            IDbContextFactory<TContext>
        >();
        if (factory is null)
        {
            return false;
        }
        using TContext context = factory.CreateDbContext();
        return context.Model.FindEntityType(typeof(PresenceEntryRecord))
            is not null;
    }
}
