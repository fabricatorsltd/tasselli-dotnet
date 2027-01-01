using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Kernel.Common;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

/// <summary>
/// A publication whose texts were resolved by PrepareAsync, outside any
/// transaction. It stays valid for one minute; PublishAsync resolves the
/// texts again after that.
/// </summary>
public sealed class PreparedInboxPublication
{
    internal PreparedInboxPublication(
        InboxPublication publication,
        IReadOnlyList<NotificationText> texts,
        DateTimeOffset preparedAt,
        string? snapshotAddress = null
    )
    {
        Publication = publication;
        Texts = texts;
        PreparedAt = preparedAt;
        SnapshotAddress = snapshotAddress;
    }

    public InboxPublication Publication { get; }

    internal IReadOnlyList<NotificationText> Texts { get; }

    internal DateTimeOffset PreparedAt { get; }

    // Security types: the directory address read with the texts.
    internal string? SnapshotAddress { get; }

    public override string ToString() => "[prepared inbox publication]";
}

/// <summary>
/// Adds notifications to the caller's context inside the caller's
/// transaction; nothing is saved until the caller saves. Shape errors throw
/// ArgumentException before anything is read; a context that is not the
/// scope's database throws Notifications.WrongStore; a source key already
/// published returns Duplicate before any catalog read; a publication over
/// NotificationOptions.PublishBudget throws ActionLimit.Exceeded. Translation
/// content problems fall back and never throw, except a failure of the
/// default locale's base pattern. Types under "tasselli." and scopes under
/// "tasselli:" are refused.
/// </summary>
public interface INotificationWriter
{
    /// <summary>Validates the shape and resolves the texts; call it before opening the transaction.</summary>
    Task<PreparedInboxPublication> PrepareAsync(
        InboxPublication publication,
        CancellationToken cancellationToken = default
    );

    /// <summary>Adds the notification, its texts, mentions and delivery rows to the context.</summary>
    Task<InboxPublishResult> PublishAsync(
        InboxPublication publication,
        DbContext context,
        CancellationToken cancellationToken = default
    );

    /// <summary>Adds a prepared publication; texts older than one minute are resolved again.</summary>
    Task<InboxPublishResult> PublishAsync(
        PreparedInboxPublication prepared,
        DbContext context,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Withdraws every notification that the app published in the scope with
    /// this InboxPublication.WithdrawalKey, those added to the context and not
    /// saved yet included. Like a publication it takes effect when the caller
    /// saves and commits. They then leave every inbox, and what was not sent
    /// yet is not sent. A key that has nothing, or nothing left, changes
    /// nothing.
    /// </summary>
    /// <param name="scope">The product scope of the publications.</param>
    /// <param name="publisherApp">The app that published them.</param>
    /// <param name="withdrawalKey">The key they were published with.</param>
    /// <param name="context">The context of the caller, on the database of the scope.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <returns>How many it withdraws.</returns>
    Task<int> WithdrawAsync(
        string scope,
        string publisherApp,
        string withdrawalKey,
        DbContext context,
        CancellationToken cancellationToken = default
    ) => throw new NotSupportedException();
}

internal sealed class EfNotificationWriter(
    NotificationTypeRegistry registry,
    NotificationTextResolver texts,
    ITenantDatabaseRouter router,
    IOptions<NotificationOptions> options,
    TimeProvider clock,
    IServiceProvider services
) : INotificationWriter
{
    internal const string BudgetName = "notifications.publish";
    private static readonly TimeSpan PreparedLifetime = TimeSpan.FromMinutes(1);

    public async Task<PreparedInboxPublication> PrepareAsync(
        InboxPublication publication,
        CancellationToken cancellationToken = default
    ) => await PrepareCoreAsync(publication, false, cancellationToken);

    public Task<InboxPublishResult> PublishAsync(
        InboxPublication publication,
        DbContext context,
        CancellationToken cancellationToken = default
    ) => PublishCoreAsync(publication, null, context, false, cancellationToken);

    public Task<InboxPublishResult> PublishAsync(
        PreparedInboxPublication prepared,
        DbContext context,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(prepared);
        return PublishCoreAsync(
            prepared.Publication,
            prepared,
            context,
            false,
            cancellationToken
        );
    }

    public async Task<int> WithdrawAsync(
        string scope,
        string publisherApp,
        string withdrawalKey,
        DbContext context,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        if (
            !NotificationKeys.IsScope(scope)
            || NotificationKeys.IsReservedScope(scope)
            || !NotificationKeys.IsPublisherApp(publisherApp)
            || !NotificationKeys.IsKey(withdrawalKey)
        )
        {
            throw Invalid("Invalid scope, publisher app or withdrawal key.");
        }
        await GuardAsync(scope, context, cancellationToken);
        NotificationWithdrawal.Require(context);
        string hash = NotificationWithdrawal.Hash(
            scope,
            publisherApp,
            withdrawalKey
        );
        int withdrawn = NotificationWithdrawal.Discard(context, hash);
        long now = clock.GetUtcNow().UtcTicks;
        NotificationRecord[] stored = await context
            .Set<NotificationRecord>()
            .AsTracking()
            .Where(row =>
                EF.Property<string?>(row, NotificationWithdrawal.Column) == hash
                && row.ExpiresUtcTicks > now
            )
            .Where(NotificationWithdrawal.Live)
            .ToArrayAsync(cancellationToken);
        foreach (NotificationRecord row in stored)
        {
            if (NotificationWithdrawal.IsUnsaved(context.Entry(row)))
            {
                continue;
            }
            if (NotificationWithdrawal.IsWithdrawn(row))
            {
                // Saved on this context and rolled back: the database has it
                // as it was, and the tracked row does not.
                await context.Entry(row).ReloadAsync(cancellationToken);
                if (
                    context.Entry(row).State == EntityState.Detached
                    || NotificationWithdrawal.IsWithdrawn(row)
                )
                {
                    // Gone, or withdrawn by another one meanwhile.
                    continue;
                }
            }
            NotificationWithdrawal.End(context, row);
            // Later than the creation, also on a node whose clock is behind:
            // the dispatcher tells it from the notice of the publication.
            long due = Math.Max(now, row.CreatedUtcTicks + 1);
            context.Add(
                Delivery(row.Id, NotificationDeliveryChannel.Realtime, due)
            );
            // Takes back the mail that waits in the outbox, also of a type that
            // allows mail no more.
            context.Add(
                Delivery(row.Id, NotificationDeliveryChannel.Mail, due)
            );
            withdrawn++;
        }
        return withdrawn;
    }

    internal async Task<PreparedInboxPublication> PrepareCoreAsync(
        InboxPublication publication,
        bool trusted,
        CancellationToken cancellationToken
    )
    {
        NotificationType type = Validate(publication, trusted);
        (IReadOnlyList<NotificationText> resolved, string? address) =
            await ResolveTextsAsync(publication, type, cancellationToken);
        return new(publication, resolved, clock.GetUtcNow(), address);
    }

    internal async Task<InboxPublishResult> PublishCoreAsync(
        InboxPublication publication,
        PreparedInboxPublication? prepared,
        DbContext context,
        bool trusted,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        NotificationType type = Validate(publication, trusted);
        await GuardAsync(publication.Scope, context, cancellationToken);
        if (publication.WithdrawalKey is not null)
        {
            NotificationWithdrawal.Require(context);
        }
        Guid? stored = await FindAsync(
            context,
            publication.Scope,
            publication.PublisherApp,
            publication.SourceKey,
            cancellationToken
        );
        if (stored is { } duplicate)
        {
            return new(duplicate, true);
        }
        DateTimeOffset now = clock.GetUtcNow();
        (IReadOnlyList<NotificationText> resolved, string? address) =
            prepared is not null
            && now - prepared.PreparedAt <= PreparedLifetime
                ? (prepared.Texts, prepared.SnapshotAddress)
                : await ResolveTextsAsync(publication, type, cancellationToken);
        // Texts first, so a failing default pattern spends no budget; Tasselli's
        // own notices never spend the product's budget.
        if (!trusted)
        {
            await SpendBudgetAsync(
                publication.PublisherApp,
                now,
                cancellationToken
            );
        }
        return new(
            Add(context, publication, type, resolved, address, now),
            false
        );
    }

    // One publication with texts of its own to many audiences, for a workflow
    // move; the place of the audience goes after the source key. The key is new
    // for each move, so no duplicate is looked for. The context already holds
    // changes, which no limiter accepts: the move bounds the audiences instead
    // of spending the budget.
    internal async Task PublishAllAsync(
        InboxPublication publication,
        IReadOnlyList<InboxAudience> audiences,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        InboxPublication[] all =
        [
            .. audiences.Select(
                (audience, index) =>
                    publication with
                    {
                        Audience = audience,
                        SourceKey =
                            publication.SourceKey
                            + ":"
                            + index.ToString(CultureInfo.InvariantCulture),
                    }
            ),
        ];
        NotificationType[] types = Array.ConvertAll(all, item =>
            Validate(item, false)
        );
        await GuardAsync(publication.Scope, context, cancellationToken);
        DateTimeOffset now = clock.GetUtcNow();
        // Validate refused texts for a type with a catalog.
        IReadOnlyList<NotificationText> carried = texts.Carried(
            publication.Texts
        );
        for (int index = 0; index < all.Length; index++)
        {
            Add(context, all[index], types[index], carried, null, now);
        }
    }

    // The stored or added notification with this source key.
    internal static async Task<Guid?> FindAsync(
        DbContext context,
        string scope,
        string publisherApp,
        string sourceKey,
        CancellationToken cancellationToken
    )
    {
        NotificationRecord? added = context
            .ChangeTracker.Entries<NotificationRecord>()
            // A saved one counts only while the database has it: its
            // transaction can have rolled back.
            .Where(entry => entry.State == EntityState.Added)
            .Select(entry => entry.Entity)
            .FirstOrDefault(row =>
                row.Scope == scope
                && row.PublisherApp == publisherApp
                && row.SourceKey == sourceKey
            );
        if (added is not null)
        {
            return added.Id;
        }
        var found = await context
            .Set<NotificationRecord>()
            .AsNoTracking()
            .Where(row =>
                row.Scope == scope
                && row.PublisherApp == publisherApp
                && row.SourceKey == sourceKey
            )
            .Select(row => new { row.Id, row.Scope })
            .FirstOrDefaultAsync(cancellationToken);
        return
            found is not null
            && NotificationScopes.Same(found.Scope, scope)
            // Withdrawn on this context and not saved yet: its key is free.
            && !context
                .ChangeTracker.Entries<NotificationRecord>()
                .Any(entry =>
                    entry.Entity.Id == found.Id
                    && NotificationWithdrawal.IsUnsaved(entry)
                )
            ? found.Id
            : null;
    }

    internal static bool IsLink(string link, IEnumerable<string> origins)
    {
        if (
            link.Length is 0 or > NotificationKeys.MaximumLinkLength
            || link.Any(character =>
                char.GetUnicodeCategory(character)
                    is UnicodeCategory.Control
                        or UnicodeCategory.Format
                        or UnicodeCategory.Surrogate
            )
            || link.Contains('\\')
        )
        {
            return false;
        }
        if (link[0] == '/')
        {
            return link.Length == 1 || link[1] != '/';
        }
        return Uri.TryCreate(link, UriKind.Absolute, out Uri? uri)
            && uri.Scheme == Uri.UriSchemeHttps
            && uri.UserInfo.Length == 0
            && origins.Any(origin =>
                string.Equals(
                    uri.GetLeftPart(UriPartial.Authority),
                    origin,
                    StringComparison.OrdinalIgnoreCase
                )
            );
    }

    private NotificationType Validate(
        InboxPublication publication,
        bool trusted
    )
    {
        ArgumentNullException.ThrowIfNull(publication);
        NotificationOptions settings = options.Value;
        bool reserved =
            NotificationKeys.IsReservedType(publication.Type)
            || NotificationKeys.IsReservedScope(publication.Scope);
        if (
            trusted
                ? !NotificationKeys.IsReservedType(publication.Type)
                    || publication.Scope != NotificationKeys.AccountScope
                : reserved
        )
        {
            throw Invalid(
                "Types under \"tasselli.\" and scopes under \"tasselli:\" are published only by Tasselli."
            );
        }
        if (
            !NotificationKeys.IsScope(publication.Scope)
            || !NotificationKeys.IsPublisherApp(publication.PublisherApp)
            || !NotificationKeys.IsKey(publication.SourceKey)
            || publication.Audience is null
            || !Enum.IsDefined(publication.Tone)
        )
        {
            throw Invalid(
                "Invalid scope, publisher app, source key, audience or tone."
            );
        }
        NotificationType type = registry.Find(publication.Type)
            ?? throw Invalid("The notification type is not registered.");
        if (!registry.IsGranted(publication.PublisherApp, publication.Type))
        {
            throw Invalid(
                "The publisher app is not granted the notification type."
            );
        }
        if (
            publication.Audience.Kind == InboxAudienceKind.Group
            && NotificationKeys.IsReservedScope(publication.Scope)
        )
        {
            throw Invalid("A group audience is refused in the account scope.");
        }
        if (
            publication.Audience.Kind == InboxAudienceKind.Subject
            && !NotificationSubjects.IsSubject(publication.Audience.Subject)
        )
        {
            throw Invalid("Invalid audience subject.");
        }
        if (!NotificationKeys.AreParameters(publication.Params))
        {
            throw Invalid(
                "Params is an object of at most 20 string or safe integer values in 2048 bytes."
            );
        }
        if (texts.Refuse(type, publication.Texts) is { } refused)
        {
            throw Invalid(refused);
        }
        if (
            publication.Link is not null
            && !IsLink(publication.Link, settings.AllowedLinkOrigins)
        )
        {
            throw Invalid(
                "The link is neither a relative path nor an https URL on an allowed origin."
            );
        }
        if (
            publication.Actor is not null
            && !NotificationSubjects.IsSubject(publication.Actor)
        )
        {
            throw Invalid("Invalid actor.");
        }
        if (
            publication.Mentions.IsDefault
            || publication.Mentions.Length > NotificationKeys.MaximumMentions
            || !publication.Mentions.All(NotificationSubjects.IsSubject)
        )
        {
            throw Invalid("At most 8 valid mentions.");
        }
        if (
            publication.WithdrawalKey is { } key
            && !NotificationKeys.IsKey(key)
        )
        {
            throw Invalid("Invalid withdrawal key.");
        }
        if (
            publication.Lifetime is { } lifetime
            && !NotificationOptions.IsLifetime(lifetime)
        )
        {
            throw Invalid("The lifetime is 1 to 365 days.");
        }
        return type;
    }

    private async Task GuardAsync(
        string scope,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        short? index = await router.IndexOfAsync(context, cancellationToken);
        TenantDatabase? database =
            scope == NotificationKeys.AccountScope
                ? router.AccountDatabase
                : await router.ForScopeAsync(scope, cancellationToken);
        if (index is null || database is null || database.Index != index)
        {
            throw new NotificationException(NotificationErrors.WrongStore);
        }
    }

    // The product chose the budget, so going over it stops the write.
    private async Task SpendBudgetAsync(
        string publisherApp,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (options.Value.PublishBudget is not { } budget)
        {
            return;
        }
        IActionLimiter limiter = services.GetRequiredService<IActionLimiter>();
        Result acquired = await limiter.TryAcquireAsync(
            [
                new ActionLimitKey(
                    BudgetName,
                    publisherApp,
                    budget.Window,
                    budget.Max
                ),
            ],
            now,
            cancellationToken
        );
        if (acquired.IsFailure)
        {
            throw new NotificationException(
                ActionLimits.ErrorCode,
                acquired.Error is RetryAfterError retry
                    ? retry.RetryAfterSeconds
                    : 1
            );
        }
    }

    // The texts, and for a security type the subject's directory address,
    // which its mail is sent to even if the address changes before sending.
    private async Task<(
        IReadOnlyList<NotificationText> Texts,
        string? Address
    )> ResolveTextsAsync(
        InboxPublication publication,
        NotificationType type,
        CancellationToken cancellationToken
    )
    {
        if (type.PublisherTexts)
        {
            return (texts.Carried(publication.Texts), null);
        }
        // Tasselli's types read the base catalogs only, so a tenant cannot
        // rewrite a security notice.
        string? tenant =
            NotificationKeys.IsReservedType(type.Key) ? null
            : services.GetService<IInboxCatalogScope>() is { } catalogScope
                ? await catalogScope.CatalogTenantAsync(
                    publication.Scope,
                    cancellationToken
                )
            : null;
        if (tenant is not null && string.IsNullOrWhiteSpace(tenant))
        {
            throw new InvalidOperationException(
                "IInboxCatalogScope answered an empty catalog tenant; answer null for base catalogs only."
            );
        }
        IEnumerable<string?> locales = [];
        string? address = null;
        if (publication.Audience.Subject is { } subject)
        {
            if (
                services.GetService<IInboxRecipientDirectory>() is { } directory
            )
            {
                IReadOnlyList<InboxRecipient> found =
                    await directory.ResolveAsync(
                        publication.Scope,
                        [subject],
                        cancellationToken
                    );
                locales = found.Select(recipient => recipient.Locale);
                address = NotificationKeys.IsReservedType(type.Key)
                    ? found
                        .FirstOrDefault(recipient =>
                            recipient.Subject == subject
                        )
                        ?.Address
                    : null;
            }
        }
        else if (services.GetService<IInboxAccess>() is { } access)
        {
            locales = await access.GroupLocalesAsync(
                publication.Scope,
                publication.Audience.Group!,
                cancellationToken
            );
        }
        return (
            await texts.ResolveAsync(
                type,
                tenant,
                publication.Params,
                locales,
                cancellationToken
            ),
            // Longer than the column: the fan-out reads the directory instead.
            address is { Length: > 0 and <= NotificationModel.AddressLength }
                ? address
                : null
        );
    }

    private Guid Add(
        DbContext context,
        InboxPublication publication,
        NotificationType type,
        IReadOnlyList<NotificationText> resolved,
        string? snapshotAddress,
        DateTimeOffset now
    )
    {
        long ticks = now.UtcTicks;
        var id = Guid.CreateVersion7(now);
        TimeSpan lifetime = publication.Lifetime
            ?? options.Value.DefaultLifetime;
        var record = new NotificationRecord
        {
            Id = id,
            Scope = publication.Scope,
            PublisherApp = publication.PublisherApp,
            Type = publication.Type,
            Tone = publication.Tone,
            AudienceKind = publication.Audience.Kind,
            AudienceKey = publication.Audience.Subject is { } subject
                ? NotificationSubjects.Key(subject)
                : publication.Audience.Group!,
            ActorKey = publication.Actor is { } actor
                ? NotificationSubjects.Key(actor)
                : null,
            SourceKey = publication.SourceKey,
            Params =
                publication.Params.ValueKind == JsonValueKind.Undefined
                    ? null
                    : publication.Params.GetRawText(),
            Link = publication.Link,
            Mandatory = type.Mandatory,
            CreatedUtcTicks = ticks,
            ExpiresUtcTicks = ticks + lifetime.Ticks,
        };
        context.Set<NotificationRecord>().Add(record);
        if (QueuedTraceId.IsMapped<NotificationRecord>(context))
        {
            QueuedTraceId.Set(context, record, QueuedTraceId.Current());
        }
        if (publication.WithdrawalKey is { } key)
        {
            NotificationWithdrawal.Set(
                context,
                record,
                NotificationWithdrawal.Hash(
                    publication.Scope,
                    publication.PublisherApp,
                    key
                )
            );
        }
        foreach (NotificationText text in resolved)
        {
            context
                .Set<NotificationTextRecord>()
                .Add(
                    new()
                    {
                        NotificationId = id,
                        Locale = text.Locale,
                        Title = text.Title,
                        Text = text.Text,
                        CatalogRevision = text.Revision,
                    }
                );
        }
        foreach (
            string mention in publication
                .Mentions.Select(NotificationSubjects.Key)
                .Distinct(StringComparer.Ordinal)
        )
        {
            context
                .Set<NotificationMentionRecord>()
                .Add(new() { NotificationId = id, SubjectKey = mention });
        }
        foreach (
            (
                InboxChannel channel,
                NotificationDeliveryChannel delivery
            ) in new[]
            {
                (InboxChannel.InApp, NotificationDeliveryChannel.Realtime),
                (InboxChannel.Mail, NotificationDeliveryChannel.Mail),
                (InboxChannel.Push, NotificationDeliveryChannel.Push),
            }
        )
        {
            if (type.Allows(channel))
            {
                context
                    .Set<NotificationDeliveryRecord>()
                    .Add(
                        new()
                        {
                            Id = Guid.CreateVersion7(now),
                            NotificationId = id,
                            Channel = delivery,
                            State = NotificationDeliveryState.Pending,
                            DueUtcTicks = ticks,
                            // The fan-out needs the subject itself; the
                            // notification row holds only its key.
                            Cursor =
                                delivery != NotificationDeliveryChannel.Realtime
                                && publication.Audience.Subject is { } target
                                    ? FanOutCursor.ForSubject(target)
                                    : null,
                            SnapshotAddress =
                                delivery == NotificationDeliveryChannel.Mail
                                    ? snapshotAddress
                                    : null,
                        }
                    );
            }
        }
        return id;
    }

    private static NotificationDeliveryRecord Delivery(
        Guid notification,
        NotificationDeliveryChannel channel,
        long due
    ) =>
        new()
        {
            Id = Guid.CreateVersion7(),
            NotificationId = notification,
            Channel = channel,
            State = NotificationDeliveryState.Pending,
            DueUtcTicks = due,
        };

    // A shape error is a programming error of the publisher.
    private static ArgumentException Invalid(string message) => new(message);
}
