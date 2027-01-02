using System.Collections.Immutable;
using System.Globalization;
using System.Linq.Expressions;
using System.Security.Claims;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Query;
using Tasselli.Application.Notifications;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

// The inbox reads of NT 9.1. The reader is resolved before any database
// opens; the scope's store and the account store are read with the same
// keyset and merged, and the cursor carries one position per store index.
// Visibility is one LINQ predicate whose group part is a balanced OR of
// captured parameters: at most 256 groups, 512 group parameters plus a few
// fixed ones. Type exclusions from the registry are SQL constants, so the
// parameter count does not grow with the registered types.
internal sealed class EfNotificationInbox(
    IInboxAccess access,
    ITenantDatabaseRouter router,
    NotificationTypeRegistry registry,
    NotificationTextResolver texts,
    TimeProvider clock,
    NotificationDispatcher? dispatcher = null
) : INotificationInbox
{
    internal const int MaximumLimit = 50;
    internal const int UnreadCap = 999;

    public async Task<InboxPage> ListAsync(
        ClaimsPrincipal principal,
        string scope,
        string? after,
        int limit,
        CancellationToken cancellationToken = default
    )
    {
        if (limit is < 1 or > MaximumLimit)
        {
            throw new NotificationException(NotificationErrors.InvalidSetting);
        }
        Dictionary<short, Position> cursor = Cursor.Parse(after);
        await using Reading reading = await OpenAsync(
            principal,
            scope,
            cancellationToken
        );
        var heads = new List<(Store Store, List<Head> Rows, bool More)>();
        foreach (Store store in reading.Stores)
        {
            IQueryable<NotificationRecord> rows = Visible(reading, store);
            if (cursor.TryGetValue(store.Database.Index, out Position position))
            {
                long ticks = position.Ticks;
                Guid id = position.Id;
                rows = rows.Where(row =>
                    row.CreatedUtcTicks < ticks
                    || row.CreatedUtcTicks == ticks && row.Id < id
                );
            }
            List<Head> page = await OwnAsync(
                rows.OrderByDescending(row => row.CreatedUtcTicks)
                    .ThenByDescending(row => row.Id)
                    .Select(HeadOf(Read(reading, store))),
                head =>
                    reading.Reaches(
                        store.Scopes,
                        head.Scope,
                        head.AudienceKind,
                        head.AudienceKey,
                        head.CreatedUtcTicks
                    ),
                limit + 1,
                cancellationToken
            );
            heads.Add((store, page, page.Count > limit));
        }
        // Merge newest first; a tie on the instant takes the scope store
        // first, since ids order differently on each provider.
        var taken = new List<(Store Store, Head Row)>();
        int[] next = new int[heads.Count];
        while (taken.Count < limit)
        {
            int best = -1;
            for (int index = 0; index < heads.Count; index++)
            {
                if (
                    next[index] < Math.Min(heads[index].Rows.Count, limit)
                    && (
                        best < 0
                        || heads[index].Rows[next[index]].CreatedUtcTicks
                            > heads[best].Rows[next[best]].CreatedUtcTicks
                    )
                )
                {
                    best = index;
                }
            }
            if (best < 0)
            {
                break;
            }
            taken.Add((heads[best].Store, heads[best].Rows[next[best]]));
            next[best]++;
        }
        bool more = heads
            .Select((head, index) => head.More || next[index] < head.Rows.Count)
            .Any(value => value);
        foreach ((Store store, Head row) in taken)
        {
            cursor[store.Database.Index] = new(row.CreatedUtcTicks, row.Id);
        }
        var items = new List<InboxItem>(taken.Count);
        foreach (Store store in reading.Stores)
        {
            Head[] rows =
            [
                .. taken
                    .Where(item => item.Store == store)
                    .Select(item => item.Row),
            ];
            if (rows.Length == 0)
            {
                continue;
            }
            Guid[] ids = [.. rows.Select(row => row.Id)];
            ILookup<Guid, NotificationTextRecord> stored = (
                await store
                    .Context.Set<NotificationTextRecord>()
                    .AsNoTracking()
                    .Where(
                        In<NotificationTextRecord, Guid>(
                            text => text.NotificationId,
                            ids
                        )
                    )
                    .ToArrayAsync(cancellationToken)
            ).ToLookup(text => text.NotificationId);
            foreach (Head row in rows)
            {
                NotificationTextRecord? text = Pick(
                    stored[row.Id],
                    reading.Reader.Locale
                );
                if (text is null)
                {
                    continue;
                }
                items.Add(
                    new(
                        row.Id,
                        row.Type,
                        row.Tone,
                        text.Title,
                        text.Text,
                        row.Link,
                        text.Locale,
                        new DateTimeOffset(row.CreatedUtcTicks, TimeSpan.Zero),
                        row.Read
                    )
                );
            }
        }
        items.Sort(
            (left, right) =>
                taken.FindIndex(item => item.Row.Id == left.Id)
                - taken.FindIndex(item => item.Row.Id == right.Id)
        );
        InboxUnread unread = await CountAsync(reading, cancellationToken);
        return new(
            [.. items],
            unread.Unread,
            unread.Capped,
            more && taken.Count > 0 ? Cursor.Format(cursor) : null
        );
    }

    public async Task<InboxUnread> UnreadAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken = default
    )
    {
        await using Reading reading = await OpenAsync(
            principal,
            scope,
            cancellationToken
        );
        return await CountAsync(reading, cancellationToken);
    }

    public async Task MarkReadAsync(
        ClaimsPrincipal principal,
        string scope,
        Guid id,
        CancellationToken cancellationToken = default
    )
    {
        await using Reading reading = await OpenAsync(
            principal,
            scope,
            cancellationToken
        );
        foreach (Store store in reading.Stores)
        {
            string key = reading.Key;
            IQueryable<NotificationReadRecord> reads = store
                .Context.Set<NotificationReadRecord>()
                .Where(read => read.SubjectKey == key);
            // Null when the notification is not visible; else its own read row.
            var found = await Visible(reading, store)
                .Where(row => row.Id == id)
                .Select(row => new
                {
                    row.Scope,
                    row.AudienceKind,
                    row.AudienceKey,
                    row.CreatedUtcTicks,
                    Stored = reads.Any(read => read.NotificationId == row.Id),
                })
                .FirstOrDefaultAsync(cancellationToken);
            if (
                found is null
                || !reading.Reaches(
                    store.Scopes,
                    found.Scope,
                    found.AudienceKind,
                    found.AudienceKey,
                    found.CreatedUtcTicks
                )
            )
            {
                continue;
            }
            bool stored = found.Stored;
            if (!stored)
            {
                store
                    .Context.Set<NotificationReadRecord>()
                    .Add(
                        new()
                        {
                            SubjectKey = key,
                            NotificationId = id,
                            ReadUtcTicks = reading.Now,
                        }
                    );
                try
                {
                    await store.Context.SaveChangesAsync(cancellationToken);
                }
                catch (DbUpdateException)
                {
                    // A concurrent mark of the same row; it is read either way.
                    store.Context.ChangeTracker.Clear();
                }
            }
            return;
        }
        throw new NotificationException(NotificationErrors.NotFound);
    }

    public async Task RemoveAsync(
        ClaimsPrincipal principal,
        string scope,
        Guid id,
        CancellationToken cancellationToken = default
    )
    {
        await using Reading reading = await OpenAsync(
            principal,
            scope,
            cancellationToken
        );
        foreach (Store store in reading.Stores)
        {
            // Removed ones too, so that a repeated call finds its own.
            IQueryable<NotificationRecord> own = Visible(
                    reading,
                    store,
                    removed: true
                )
                .Where(row => row.Id == id);
            Head? found = await own.Select(HeadOf(Read(reading, store)))
                .FirstOrDefaultAsync(cancellationToken);
            if (
                found is null
                || !reading.Reaches(
                    store.Scopes,
                    found.Scope,
                    found.AudienceKind,
                    found.AudienceKey,
                    found.CreatedUtcTicks
                )
            )
            {
                continue;
            }
            if (
                !found.Read
                && await own.AnyAsync(row => row.Mandatory, cancellationToken)
            )
            {
                throw new NotificationException(NotificationErrors.Mandatory);
            }
            await RemoveAsync(
                store.Context,
                reading.Key,
                id,
                cancellationToken
            );
            // After the removal is stored: a push claimed later sees it, and
            // one claimed before is found here. Also for a repeated call. A
            // caller that hangs up now does not stop it.
            if (NotificationModel.MapsPush(store.Context))
            {
                int pushes = await NotificationPushRemoval.RequestAsync(
                    store.Context,
                    reading.Key,
                    id,
                    clock.GetUtcNow().UtcTicks,
                    CancellationToken.None
                );
                if (pushes > 0)
                {
                    dispatcher?.PushRemovals?.Hint(store.Database.Index);
                }
            }
            return;
        }
        throw new NotificationException(NotificationErrors.NotFound);
    }

    public async Task ReadAllAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken = default
    )
    {
        await using Reading reading = await OpenAsync(
            principal,
            scope,
            cancellationToken
        );
        foreach (Store store in reading.Stores)
        {
            foreach (string marked in store.Scopes)
            {
                string only = marked;
                var newest = (
                    await OwnAsync(
                        Visible(reading, store)
                            .Where(row => row.Scope == only)
                            .OrderByDescending(row => row.CreatedUtcTicks)
                            .ThenByDescending(row => row.Id)
                            .Select(row => new
                            {
                                row.Scope,
                                row.AudienceKind,
                                row.AudienceKey,
                                row.CreatedUtcTicks,
                                row.Id,
                            }),
                        row =>
                            reading.Reaches(
                                [marked],
                                row.Scope,
                                row.AudienceKind,
                                row.AudienceKey,
                                row.CreatedUtcTicks
                            ),
                        1,
                        cancellationToken
                    )
                ).FirstOrDefault();
                if (newest is not null)
                {
                    await RaiseMarkAsync(
                        store.Context,
                        reading.Key,
                        marked,
                        newest.CreatedUtcTicks,
                        newest.Id,
                        cancellationToken
                    );
                }
            }
        }
    }

    public async Task<InboxPreferences> PreferencesAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken = default
    )
    {
        await using Reading reading = await OpenAsync(
            principal,
            scope,
            cancellationToken
        );
        NotificationType[] types = await VisibleTypesAsync(
            reading,
            cancellationToken
        );
        DbContext context = reading.Stores[0].Context;
        string key = reading.Key;
        string product = reading.Scope;
        Dictionary<(string, InboxChannel), InboxSetting> stored =
            NotificationScopes
                .AllOwn(
                    await context
                        .Set<NotificationPreferenceRecord>()
                        .AsNoTracking()
                        .Where(row =>
                            row.SubjectKey == key && row.Scope == product
                        )
                        .ToArrayAsync(cancellationToken),
                    row => row.Scope,
                    product
                )
                .ToDictionary(
                    row => (row.Type, row.Channel),
                    row => row.Setting
                );
        if (types.Any(type => NotificationKeys.IsReservedType(type.Key)))
        {
            (DbContext account, string accountScope) = PreferenceStore(
                reading,
                NotificationKeys.ReservedTypePrefix
            );
            foreach (
                NotificationPreferenceRecord row in await account
                    .Set<NotificationPreferenceRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        row.SubjectKey == key && row.Scope == accountScope
                    )
                    .ToArrayAsync(cancellationToken)
            )
            {
                stored[(row.Type, row.Channel)] = row.Setting;
            }
        }
        NotificationDigestSettingRecord? digest = await context
            .Set<NotificationDigestSettingRecord>()
            .AsNoTracking()
            .FirstOrDefaultAsync(
                row => row.SubjectKey == key && row.Scope == product,
                cancellationToken
            );
        if (digest is not null)
        {
            NotificationScopes.RequireOwn(digest.Scope, product);
        }
        return new(
            digest is null
                ? InboxDigestSettings.Default
                : new(digest.Enabled, digest.Hour, digest.Weekday),
            [
                .. types.Select(type => new InboxTypePreference(
                    type.Key,
                    type.Category,
                    type.Mandatory,
                    Effective(type, InboxChannel.InApp, stored),
                    Effective(type, InboxChannel.Mail, stored)
                )
                {
                    Push = type.Allows(InboxChannel.Push)
                        ? Effective(type, InboxChannel.Push, stored)
                        : null,
                }),
            ]
        );
    }

    public async Task SetPreferenceAsync(
        ClaimsPrincipal principal,
        string scope,
        string type,
        InboxChannel channel,
        InboxSetting setting,
        CancellationToken cancellationToken = default
    )
    {
        await using Reading reading = await OpenAsync(
            principal,
            scope,
            cancellationToken
        );
        NotificationType found = (
            await VisibleTypesAsync(reading, cancellationToken)
        ).FirstOrDefault(item => item.Key == type)
            ?? throw new NotificationException(NotificationErrors.NotFound);
        if (
            !Enum.IsDefined(channel)
            || !found.Allows(channel)
            || !NotificationKeys.IsSetting(channel, setting)
        )
        {
            throw new NotificationException(NotificationErrors.InvalidSetting);
        }
        if (found.Mandatory)
        {
            throw new NotificationException(NotificationErrors.Mandatory);
        }
        (DbContext context, string product) = PreferenceStore(reading, type);
        string key = reading.Key;
        NotificationPreferenceRecord? row = await context
            .Set<NotificationPreferenceRecord>()
            .FirstOrDefaultAsync(
                item =>
                    item.SubjectKey == key
                    && item.Scope == product
                    && item.Type == type
                    && item.Channel == channel,
                cancellationToken
            );
        if (row is null)
        {
            context
                .Set<NotificationPreferenceRecord>()
                .Add(
                    new()
                    {
                        SubjectKey = key,
                        Scope = product,
                        Type = type,
                        Channel = channel,
                        Setting = setting,
                        UpdatedUtcTicks = reading.Now,
                    }
                );
        }
        else
        {
            NotificationScopes.RequireOwn(row.Scope, product);
            row.Setting = setting;
            row.UpdatedUtcTicks = reading.Now;
        }
        await context.SaveChangesAsync(cancellationToken);
    }

    public async Task SetDigestAsync(
        ClaimsPrincipal principal,
        string scope,
        InboxDigestSettings settings,
        CancellationToken cancellationToken = default
    )
    {
        if (settings is null || !settings.IsValid())
        {
            throw new NotificationException(NotificationErrors.InvalidSetting);
        }
        await using Reading reading = await OpenAsync(
            principal,
            scope,
            cancellationToken
        );
        DbContext context = reading.Stores[0].Context;
        string key = reading.Key;
        string product = reading.Scope;
        NotificationDigestSettingRecord? row = await context
            .Set<NotificationDigestSettingRecord>()
            .FirstOrDefaultAsync(
                item => item.SubjectKey == key && item.Scope == product,
                cancellationToken
            );
        if (row is null)
        {
            row = new()
            {
                SubjectKey = key,
                Scope = product,
                Enabled = InboxDigestSettings.Default.Enabled,
            };
            context.Set<NotificationDigestSettingRecord>().Add(row);
        }
        NotificationScopes.RequireOwn(row.Scope, product);
        if (row.Enabled != settings.Enabled)
        {
            row.EnabledChangedUtcTicks = reading.Now;
        }
        row.Enabled = settings.Enabled;
        row.Hour = settings.Hour;
        row.Weekday = settings.Weekday;
        row.UpdatedUtcTicks = reading.Now;
        await context.SaveChangesAsync(cancellationToken);
    }

    // The list grown to the next power of two by repeating its last item, so
    // equal-meaning queries share a few shapes instead of one per count. A
    // list past MaximumPadded is left alone, so padding never pushes a long
    // list over a provider's parameter limit.
    internal const int MaximumPadded = 256;

    internal static IReadOnlyList<TItem> Padded<TItem>(
        IReadOnlyList<TItem> items
    )
    {
        if (items.Count > MaximumPadded)
        {
            return items;
        }
        int size = 1;
        while (size < items.Count)
        {
            size <<= 1;
        }
        if (size == items.Count || items.Count == 0)
        {
            return items;
        }
        var padded = new List<TItem>(size);
        padded.AddRange(items);
        while (padded.Count < size)
        {
            padded.Add(items[^1]);
        }
        return padded;
    }

    // Equality disjunction as a balanced tree of captured parameters, so no
    // provider needs a collection parameter and the expression stays shallow.
    internal static Expression<Func<T, bool>> In<T, TValue>(
        Expression<Func<T, TValue>> property,
        IReadOnlyList<TValue> values
    ) =>
        Expression.Lambda<Func<T, bool>>(
            Balanced(
                [
                    .. Padded(values)
                        .Select(value =>
                            (Expression)
                                Expression.Equal(
                                    property.Body,
                                    Captured.Of(value)
                                )
                        ),
                ],
                false
            ),
            property.Parameters
        );

    // Equality disjunction of SQL constants, for registered type keys: their
    // grammar admits no quote, and the parameter count stays fixed.
    internal static Expression<Func<T, bool>> Constants<T>(
        Expression<Func<T, string>> property,
        IReadOnlyList<string> values
    ) =>
        Expression.Lambda<Func<T, bool>>(
            Balanced(
                [
                    .. values.Select(value =>
                        (Expression)
                            Expression.Equal(
                                property.Body,
                                Expression.Constant(value)
                            )
                    ),
                ],
                false
            ),
            property.Parameters
        );

    private static Expression Balanced(Expression[] parts, bool empty) =>
        parts.Length switch
        {
            0 => Expression.Constant(empty),
            1 => parts[0],
            _ => Expression.OrElse(
                Balanced(parts[..(parts.Length / 2)], empty),
                Balanced(parts[(parts.Length / 2)..], empty)
            ),
        };

    private static InboxSetting Effective(
        NotificationType type,
        InboxChannel channel,
        Dictionary<(string, InboxChannel), InboxSetting> stored
    ) =>
        !type.Allows(channel) ? InboxSetting.Off
        : type.Mandatory ? type.Default(channel)
        : stored.TryGetValue((type.Key, channel), out InboxSetting setting)
            ? setting
        : type.Default(channel);

    // The read row of the subject becomes the mark of the removal, so that the
    // digest, the push and the erasure treat it as they treat a read one.
    private static async Task RemoveAsync(
        DbContext context,
        string key,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        for (int attempt = 0; ; attempt++)
        {
            int changed = await context
                .Set<NotificationReadRecord>()
                .Where(row => row.SubjectKey == key && row.NotificationId == id)
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.ReadUtcTicks,
                            NotificationReadRecord.Removed
                        ),
                    cancellationToken
                );
            if (changed > 0)
            {
                return;
            }
            context
                .Set<NotificationReadRecord>()
                .Add(
                    new()
                    {
                        SubjectKey = key,
                        NotificationId = id,
                        ReadUtcTicks = NotificationReadRecord.Removed,
                    }
                );
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                return;
            }
            catch (DbUpdateException) when (attempt == 0)
            {
                // A concurrent read inserted the row; change that one.
                context.ChangeTracker.Clear();
            }
        }
    }

    private static async Task RaiseMarkAsync(
        DbContext context,
        string key,
        string scope,
        long ticks,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        for (int attempt = 0; ; attempt++)
        {
            NotificationReadMarkRecord? mark = await context
                .Set<NotificationReadMarkRecord>()
                .FirstOrDefaultAsync(
                    row => row.SubjectKey == key && row.Scope == scope,
                    cancellationToken
                );
            if (mark is not null)
            {
                NotificationScopes.RequireOwn(mark.Scope, scope);
            }
            if (mark is null)
            {
                context
                    .Set<NotificationReadMarkRecord>()
                    .Add(
                        new()
                        {
                            SubjectKey = key,
                            Scope = scope,
                            ReadBeforeUtcTicks = ticks,
                            ReadBeforeId = id,
                        }
                    );
            }
            else if (mark.ReadBeforeUtcTicks < ticks)
            {
                mark.ReadBeforeUtcTicks = ticks;
                mark.ReadBeforeId = id;
            }
            else if (mark.ReadBeforeUtcTicks == ticks)
            {
                // Ids compare on the provider, never in process.
                long at = ticks;
                Guid newer = id;
                await context
                    .Set<NotificationReadMarkRecord>()
                    .Where(row =>
                        row.SubjectKey == key
                        && row.Scope == scope
                        && row.ReadBeforeUtcTicks == at
                        && row.ReadBeforeId < newer
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(row => row.ReadBeforeId, newer),
                        cancellationToken
                    );
                return;
            }
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                return;
            }
            catch (DbUpdateException) when (attempt == 0)
            {
                // A concurrent read-all inserted the mark; raise it instead.
                context.ChangeTracker.Clear();
            }
        }
    }

    private async Task<Reading> OpenAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(principal);
        if (
            !NotificationKeys.IsScope(scope)
            || NotificationKeys.IsReservedScope(scope)
        )
        {
            throw new NotificationException(NotificationErrors.NotFound);
        }
        InboxReader reader = await access.ResolveReaderAsync(
            principal,
            scope,
            cancellationToken
        ) ?? throw new NotificationException(NotificationErrors.NotFound);
        if (
            !NotificationSubjects.IsSubject(reader.Subject)
            || reader.Groups.IsDefault
            || reader.Groups.Length > NotificationKeys.MaximumGroupsPerReader
            || reader.Groups.Any(group =>
                group is null || !NotificationKeys.IsKey(group.Key)
            )
        )
        {
            throw new InvalidOperationException(
                "IInboxAccess answered a reader without a valid subject, or with more than 256 groups or an invalid group key."
            );
        }
        TenantDatabase database = await router.ForScopeAsync(
            scope,
            cancellationToken
        ) ?? throw new NotificationException(NotificationErrors.NotFound);
        TenantDatabase account = router.AccountDatabase;
        var reading = new Reading(
            reader,
            NotificationSubjects.Key(reader.Subject),
            scope,
            clock.GetUtcNow().UtcTicks,
            Hidden()
        );
        try
        {
            if (database.Index == account.Index)
            {
                reading.Stores.Add(
                    new(
                        database,
                        await router.OpenAsync(
                            database,
                            TenantDatabaseAccess.Application,
                            cancellationToken
                        ),
                        [scope, NotificationKeys.AccountScope]
                    )
                );
            }
            else
            {
                foreach (
                    (TenantDatabase store, string name) in new[]
                    {
                        (database, scope),
                        (account, NotificationKeys.AccountScope),
                    }
                )
                {
                    reading.Stores.Add(
                        new(
                            store,
                            await router.OpenAsync(
                                store,
                                TenantDatabaseAccess.Application,
                                cancellationToken
                            ),
                            [name]
                        )
                    );
                }
            }
        }
        catch
        {
            await reading.DisposeAsync();
            throw;
        }
        return reading;
    }

    // Registered types the inbox never shows (no in-app channel) and those
    // shown only after the reader turned them on.
    private (string[] Hidden, string[] OptIn) Hidden() =>
        (
            [
                .. registry
                    .Types.Where(type => !type.Allows(InboxChannel.InApp))
                    .Select(type => type.Key),
            ],
            [
                .. registry
                    .Types.Where(type =>
                        type.Allows(InboxChannel.InApp)
                        && type.Default(InboxChannel.InApp) == InboxSetting.Off
                    )
                    .Select(type => type.Key),
            ]
        );

    private static IQueryable<NotificationRecord> Visible(
        Reading reading,
        Store store,
        bool removed = false
    ) =>
        Visible(
            store.Context,
            store.Scopes,
            reading.Key,
            reading.Reader.Groups,
            reading.Now,
            reading.Types.Hidden,
            reading.Types.OptIn,
            removed
        );

    // Visible rows of one store: its scopes, not expired, the reader's
    // audience, not authored by the reader, not removed by the reader unless
    // asked for, and on in-app for the reader.
    internal static IQueryable<NotificationRecord> Visible(
        DbContext context,
        string[] scopes,
        string key,
        ImmutableArray<InboxGroup> groups,
        long now,
        string[] hidden,
        string[] optInTypes,
        bool removed = false
    )
    {
        IQueryable<NotificationRecord> rows = context
            .Set<NotificationRecord>()
            .AsNoTracking()
            .Where(In<NotificationRecord, string>(row => row.Scope, scopes))
            .Where(row => row.ExpiresUtcTicks > now)
            .Where(Audience(key, groups))
            // A group row in the account scope is never visible, even if one
            // was written outside the writer.
            .Where(row =>
                row.Scope != NotificationKeys.AccountScope
                || row.AudienceKind == InboxAudienceKind.Subject
            )
            .Where(row => row.ActorKey == null || row.ActorKey != key);
        if (!removed)
        {
            IQueryable<NotificationReadRecord> reads =
                context.Set<NotificationReadRecord>();
            rows = rows.Where(row =>
                !reads.Any(read =>
                    read.SubjectKey == key
                    && read.NotificationId == row.Id
                    && read.ReadUtcTicks == NotificationReadRecord.Removed
                )
            );
        }
        if (hidden.Length > 0)
        {
            rows = rows.Where(
                Not(Constants<NotificationRecord>(row => row.Type, hidden))
            );
        }
        IQueryable<NotificationPreferenceRecord> preferences = context
            .Set<NotificationPreferenceRecord>()
            .Where(preference =>
                preference.SubjectKey == key
                && preference.Channel == InboxChannel.InApp
            );
        if (optInTypes.Length == 0)
        {
            return rows.Where(row =>
                row.Mandatory
                || !preferences.Any(preference =>
                    preference.Scope == row.Scope
                    && preference.Type == row.Type
                    && preference.Setting == InboxSetting.Off
                )
            );
        }
        Expression<Func<NotificationRecord, bool>> optIn =
            Constants<NotificationRecord>(row => row.Type, optInTypes);
        Expression<Func<NotificationRecord, bool>> opened = row =>
            preferences.Any(preference =>
                preference.Scope == row.Scope
                && preference.Type == row.Type
                && preference.Setting == InboxSetting.On
            );
        Expression<Func<NotificationRecord, bool>> regular = row =>
            row.Mandatory
            || !preferences.Any(preference =>
                preference.Scope == row.Scope
                && preference.Type == row.Type
                && preference.Setting == InboxSetting.Off
            );
        ParameterExpression parameter = optIn.Parameters[0];
        return rows.Where(
            Expression.Lambda<Func<NotificationRecord, bool>>(
                Expression.OrElse(
                    Expression.AndAlso(
                        optIn.Body,
                        ReplacingExpressionVisitor.Replace(
                            opened.Parameters[0],
                            parameter,
                            opened.Body
                        )
                    ),
                    Expression.AndAlso(
                        Expression.Not(optIn.Body),
                        ReplacingExpressionVisitor.Replace(
                            regular.Parameters[0],
                            parameter,
                            regular.Body
                        )
                    )
                ),
                parameter
            )
        );
    }

    // The first rows that Reaches accepts. Only when others were among the rows
    // read does it read again, twice as many each time.
    private static async Task<List<T>> OwnAsync<T>(
        IQueryable<T> rows,
        Func<T, bool> reached,
        int count,
        CancellationToken cancellationToken
    )
    {
        for (int take = count; ; take = checked(take * 2))
        {
            int limit = take;
            List<T> read = await rows.Take(limit)
                .ToListAsync(cancellationToken);
            List<T> own = [.. read.Where(reached).Take(count)];
            if (own.Count == count || read.Count < take)
            {
                return own;
            }
        }
    }

    // What a list page needs of a row, with its read flag from the same query.
    private sealed record Head(
        Guid Id,
        string Type,
        InboxTone Tone,
        string? Link,
        long CreatedUtcTicks,
        bool Read,
        string Scope,
        InboxAudienceKind AudienceKind,
        string AudienceKey
    );

    private static Expression<Func<NotificationRecord, Head>> HeadOf(
        Expression<Func<NotificationRecord, bool>> read
    )
    {
        ParameterExpression row = read.Parameters[0];
        return Expression.Lambda<Func<NotificationRecord, Head>>(
            Expression.New(
                typeof(Head).GetConstructors()[0],
                Expression.Property(row, nameof(NotificationRecord.Id)),
                Expression.Property(row, nameof(NotificationRecord.Type)),
                Expression.Property(row, nameof(NotificationRecord.Tone)),
                Expression.Property(row, nameof(NotificationRecord.Link)),
                Expression.Property(
                    row,
                    nameof(NotificationRecord.CreatedUtcTicks)
                ),
                read.Body,
                Expression.Property(row, nameof(NotificationRecord.Scope)),
                Expression.Property(
                    row,
                    nameof(NotificationRecord.AudienceKind)
                ),
                Expression.Property(row, nameof(NotificationRecord.AudienceKey))
            ),
            row
        );
    }

    private static Expression<Func<NotificationRecord, bool>> Read(
        Reading reading,
        Store store
    )
    {
        string key = reading.Key;
        IQueryable<NotificationReadRecord> reads = store
            .Context.Set<NotificationReadRecord>()
            .Where(read => read.SubjectKey == key);
        IQueryable<NotificationReadMarkRecord> marks = store
            .Context.Set<NotificationReadMarkRecord>()
            .Where(mark => mark.SubjectKey == key);
        return row =>
            reads.Any(read => read.NotificationId == row.Id)
            || marks.Any(mark =>
                mark.Scope == row.Scope
                && (
                    row.CreatedUtcTicks < mark.ReadBeforeUtcTicks
                    || row.CreatedUtcTicks == mark.ReadBeforeUtcTicks
                        && row.Id <= mark.ReadBeforeId
                )
            );
    }

    // (Subject, reader key), or (Group, key) created at or after JoinedAt.
    private static Expression<Func<NotificationRecord, bool>> Audience(
        string key,
        ImmutableArray<InboxGroup> groups
    )
    {
        ParameterExpression row = Expression.Parameter(
            typeof(NotificationRecord),
            "row"
        );
        Expression kind = Expression.Property(
            row,
            nameof(NotificationRecord.AudienceKind)
        );
        Expression audience = Expression.Property(
            row,
            nameof(NotificationRecord.AudienceKey)
        );
        Expression created = Expression.Property(
            row,
            nameof(NotificationRecord.CreatedUtcTicks)
        );
        var parts = new List<Expression>
        {
            Expression.AndAlso(
                Expression.Equal(
                    kind,
                    Expression.Constant(InboxAudienceKind.Subject)
                ),
                Expression.Equal(audience, Captured.Of(key))
            ),
        };
        if (groups.Length > 0)
        {
            Expression group = Balanced(
                [
                    .. Padded(groups)
                        .Select(item =>
                            (Expression)
                                Expression.AndAlso(
                                    Expression.Equal(
                                        audience,
                                        Captured.Of(item.Key)
                                    ),
                                    Expression.GreaterThanOrEqual(
                                        created,
                                        Captured.Of(item.JoinedAt.UtcTicks)
                                    )
                                )
                        ),
                ],
                false
            );
            parts.Add(
                Expression.AndAlso(
                    Expression.Equal(
                        kind,
                        Expression.Constant(InboxAudienceKind.Group)
                    ),
                    group
                )
            );
        }
        return Expression.Lambda<Func<NotificationRecord, bool>>(
            Balanced([.. parts], false),
            row
        );
    }

    private static Expression<Func<T, bool>> Not<T>(
        Expression<Func<T, bool>> predicate
    ) =>
        Expression.Lambda<Func<T, bool>>(
            Expression.Not(predicate.Body),
            predicate.Parameters
        );

    private async Task<NotificationType[]> VisibleTypesAsync(
        Reading reading,
        CancellationToken cancellationToken
    )
    {
        NotificationType[] product =
        [
            .. registry
                .Types.Where(type => !NotificationKeys.IsReservedType(type.Key))
                .OrderBy(type => type.Key, StringComparer.Ordinal),
        ];
        IReadOnlySet<string> visible = await access.VisibleTypesAsync(
            reading.Reader.Subject,
            reading.Scope,
            [.. product.Select(type => type.Key)],
            cancellationToken
        );
        // Tasselli's types the reader may mute (the opt-in impersonation
        // notices) are listed in every scope, as their notices are shown.
        return
        [
            .. product.Where(type => visible.Contains(type.Key)),
            .. registry
                .Types.Where(type =>
                    NotificationKeys.IsReservedType(type.Key)
                    && !type.Mandatory
                    && type.Allows(InboxChannel.InApp)
                )
                .OrderBy(type => type.Key, StringComparer.Ordinal),
        ];
    }

    // Preferences of Tasselli's types live in the account store under the
    // account scope, where the inbox filter of their notices reads them.
    private static (DbContext Context, string Scope) PreferenceStore(
        Reading reading,
        string type
    ) =>
        NotificationKeys.IsReservedType(type)
            ? (
                reading
                    .Stores.First(store =>
                        store.Scopes.Contains(NotificationKeys.AccountScope)
                    )
                    .Context,
                NotificationKeys.AccountScope
            )
            : (reading.Stores[0].Context, reading.Scope);

    private async Task<InboxUnread> CountAsync(
        Reading reading,
        CancellationToken cancellationToken
    )
    {
        int total = 0;
        foreach (Store store in reading.Stores)
        {
            total += (
                await OwnAsync(
                    Visible(reading, store)
                        .Where(Not(Read(reading, store)))
                        .Select(row => new
                        {
                            row.Scope,
                            row.AudienceKind,
                            row.AudienceKey,
                            row.CreatedUtcTicks,
                        }),
                    row =>
                        reading.Reaches(
                            store.Scopes,
                            row.Scope,
                            row.AudienceKind,
                            row.AudienceKey,
                            row.CreatedUtcTicks
                        ),
                    UnreadCap + 1,
                    cancellationToken
                )
            ).Count;
        }
        return new(Math.Min(total, UnreadCap), total > UnreadCap);
    }

    // The first stored locale of the reader's chain, else the default.
    private NotificationTextRecord? Pick(
        IEnumerable<NotificationTextRecord> stored,
        string? locale
    )
    {
        NotificationTextRecord[] all = [.. stored];
        foreach (string candidate in texts.Locales.Chain(locale))
        {
            NotificationTextRecord? found = all.FirstOrDefault(text =>
                string.Equals(
                    text.Locale,
                    candidate,
                    StringComparison.OrdinalIgnoreCase
                )
            );
            if (found is not null)
            {
                return found;
            }
        }
        return all.OrderBy(text => text.Locale, StringComparer.Ordinal)
            .FirstOrDefault();
    }

    internal readonly record struct Position(long Ticks, Guid Id);

    // "index:ticks:id" per store, joined with ';' and base64url encoded.
    internal static class Cursor
    {
        public static Dictionary<short, Position> Parse(string? value)
        {
            var result = new Dictionary<short, Position>();
            if (value is null)
            {
                return result;
            }
            try
            {
                if (value.Length > 512)
                {
                    throw new FormatException();
                }
                string text = Encoding.UTF8.GetString(
                    Convert.FromBase64String(
                        value.Replace('-', '+').Replace('_', '/')
                            + new string('=', (4 - value.Length % 4) % 4)
                    )
                );
                foreach (string part in text.Split(';'))
                {
                    string[] fields = part.Split(':');
                    if (
                        fields.Length != 3
                        || !short.TryParse(
                            fields[0],
                            NumberStyles.None,
                            CultureInfo.InvariantCulture,
                            out short index
                        )
                        || !long.TryParse(
                            fields[1],
                            NumberStyles.None,
                            CultureInfo.InvariantCulture,
                            out long ticks
                        )
                        || !Guid.TryParseExact(fields[2], "N", out Guid id)
                        || !result.TryAdd(index, new(ticks, id))
                    )
                    {
                        throw new FormatException();
                    }
                }
                return result;
            }
            catch (FormatException)
            {
                throw new NotificationException(
                    NotificationErrors.InvalidSetting
                );
            }
        }

        public static string Format(Dictionary<short, Position> positions) =>
            Convert
                .ToBase64String(
                    Encoding.UTF8.GetBytes(
                        string.Join(
                            ';',
                            positions
                                .OrderBy(item => item.Key)
                                .Select(item =>
                                    item.Key.ToString(
                                        CultureInfo.InvariantCulture
                                    )
                                    + ":"
                                    + item.Value.Ticks.ToString(
                                        CultureInfo.InvariantCulture
                                    )
                                    + ":"
                                    + item.Value.Id.ToString("N")
                                )
                        )
                    )
                )
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_');
    }

    private sealed class Captured<TValue>(TValue value)
    {
        public TValue Value { get; } = value;
    }

    private static class Captured
    {
        // A captured member, not a constant, so EF sends it as a parameter.
        public static MemberExpression Of<TValue>(TValue value) =>
            Expression.Property(
                Expression.Constant(new Captured<TValue>(value)),
                nameof(Captured<TValue>.Value)
            );
    }

    private sealed record Store(
        TenantDatabase Database,
        DbContext Context,
        string[] Scopes
    );

    private sealed class Reading(
        InboxReader reader,
        string key,
        string scope,
        long now,
        (string[] Hidden, string[] OptIn) types
    ) : IAsyncDisposable
    {
        // When the reader joined each group, by its exact key.
        private readonly Dictionary<string, long> _joined = reader
            .Groups.GroupBy(group => group.Key, StringComparer.Ordinal)
            .ToDictionary(
                group => group.Key,
                group => group.Min(item => item.JoinedAt.UtcTicks),
                StringComparer.Ordinal
            );

        public InboxReader Reader { get; } = reader;
        public string Key { get; } = key;
        public string Scope { get; } = scope;
        public long Now { get; } = now;
        public (string[] Hidden, string[] OptIn) Types { get; } = types;
        public List<Store> Stores { get; } = [];

        // The audience of a row again, exactly: a database can compare two
        // scopes, or two groups of one scope, as equal that differ only in case
        // or in spaces at the end.
        public bool Reaches(
            string[] scopes,
            string scope,
            InboxAudienceKind kind,
            string audience,
            long createdUtcTicks
        ) =>
            scopes.Contains(scope, StringComparer.Ordinal)
            && (
                kind != InboxAudienceKind.Group
                || _joined.TryGetValue(audience, out long joined)
                    && createdUtcTicks >= joined
            );

        public async ValueTask DisposeAsync()
        {
            foreach (Store store in Stores)
            {
                await store.Context.DisposeAsync();
            }
        }
    }
}
