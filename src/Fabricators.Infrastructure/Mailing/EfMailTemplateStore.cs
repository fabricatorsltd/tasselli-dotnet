using System.Linq.Expressions;
using Fabricators.Application.Mailing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Infrastructure.Mailing;

public sealed class MailTemplateRecord
{
    public string AppId { get; set; } = "";
    public string Key { get; set; } = "";
    public string Locale { get; set; } = "";
    public string SubjectSource { get; set; } = "";
    public string? TextSource { get; set; }
    public string? HtmlSource { get; set; }
    public int HtmlKind { get; set; }
    public string? LayoutKey { get; set; }
    public string Revision { get; set; } = "";
    public long UpdatedUtcTicks { get; set; }
}

public sealed class MailTemplateConfiguration(string? schema = null)
    : IEntityTypeConfiguration<MailTemplateRecord>
{
    public void Configure(EntityTypeBuilder<MailTemplateRecord> builder)
    {
        // Annotations keep this package free of a relational EF dependency.
        builder.HasAnnotation("Relational:TableName", "mail_templates");
        builder.HasAnnotation("Relational:Schema", schema);
        builder.HasKey(row => new
        {
            row.AppId,
            row.Key,
            row.Locale,
        });
        builder.Property(row => row.AppId).HasMaxLength(128);
        builder.Property(row => row.Key).HasMaxLength(128);
        builder
            .Property(row => row.Locale)
            .HasMaxLength(MailTemplateLocales.MaximumLocaleLength);
        builder
            .Property(row => row.SubjectSource)
            .IsRequired()
            .HasMaxLength(MailTemplateContent.MaximumSubjectSourceLength);
        builder
            .Property(row => row.TextSource)
            .HasMaxLength(MailTemplateContent.MaximumBodySourceLength);
        builder
            .Property(row => row.HtmlSource)
            .HasMaxLength(MailTemplateContent.MaximumBodySourceLength);
        builder.Property(row => row.Revision).IsRequired().HasMaxLength(64);
        builder.Property(row => row.LayoutKey).HasMaxLength(128);
    }
}

public sealed class EfMailTemplateStore<TContext>(
    IDbContextFactory<TContext> factory
) : IMailTemplateStore
    where TContext : DbContext
{
    private const int SyncKeysPerRead = 64;

    public async Task<IReadOnlyList<MailTemplate>> ReadAsync(
        string appId,
        string key,
        IReadOnlyList<string> locales,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(locales);
        if (locales.Count is 0 or > 16)
        {
            throw new ArgumentException(
                "Read between 1 and 16 locales.",
                nameof(locales)
            );
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        MailTemplateRecord[] rows = await context
            .Set<MailTemplateRecord>()
            .AsNoTracking()
            .Where(row => row.AppId == appId && row.Key == key)
            .Where(ValueIn(nameof(MailTemplateRecord.Locale), locales))
            .ToArrayAsync(cancellationToken);
        return [.. rows.Select(Map)];
    }

    public async Task<MailTemplate?> SaveAsync(
        string appId,
        string key,
        string locale,
        MailTemplateContent content,
        string? expectedRevision,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(content);
        if (
            !LocalizedMailTemplates.IsIdentifier(appId)
            || !LocalizedMailTemplates.IsIdentifier(key)
            || !MailTemplateLocales.IsLocale(locale)
        )
        {
            throw new ArgumentException("Invalid mail template identity.");
        }
        string revision = content.ComputeRevision();
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        DbSet<MailTemplateRecord> set = context.Set<MailTemplateRecord>();
        if (expectedRevision is not null)
        {
            int changed = await set.Where(row =>
                    row.AppId == appId
                    && row.Key == key
                    && row.Locale == locale
                    && row.Revision == expectedRevision
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.SubjectSource,
                                content.SubjectSource
                            )
                            .SetProperty(
                                row => row.TextSource,
                                content.TextSource
                            )
                            .SetProperty(
                                row => row.HtmlSource,
                                content.HtmlSource
                            )
                            .SetProperty(
                                row => row.HtmlKind,
                                (int)content.HtmlKind
                            )
                            .SetProperty(
                                row => row.LayoutKey,
                                content.LayoutKey
                            )
                            .SetProperty(row => row.Revision, revision)
                            .SetProperty(row => row.UpdatedUtcTicks, ticks),
                    cancellationToken
                );
            return changed == 1
                ? new(appId, key, locale, content, revision, Utc(ticks))
                : null;
        }
        MailTemplateRecord? existing = await set.SingleOrDefaultAsync(
            row => row.AppId == appId && row.Key == key && row.Locale == locale,
            cancellationToken
        );
        MailTemplateRecord target = existing
            ?? new()
            {
                AppId = appId,
                Key = key,
                Locale = locale,
            };
        target.SubjectSource = content.SubjectSource;
        target.TextSource = content.TextSource;
        target.HtmlSource = content.HtmlSource;
        target.HtmlKind = (int)content.HtmlKind;
        target.LayoutKey = content.LayoutKey;
        target.Revision = revision;
        target.UpdatedUtcTicks = ticks;
        if (existing is null)
        {
            set.Add(target);
        }
        try
        {
            await context.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            // Provider-neutral conflict check: a concurrent insert now exists, or
            // a concurrent delete removed the row being replaced.
            await using TContext check = await factory.CreateDbContextAsync(
                cancellationToken
            );
            bool present = await check
                .Set<MailTemplateRecord>()
                .AnyAsync(
                    row =>
                        row.AppId == appId
                        && row.Key == key
                        && row.Locale == locale,
                    cancellationToken
                );
            if (present == existing is null)
            {
                return null;
            }
            throw;
        }
        return new(appId, key, locale, content, revision, Utc(ticks));
    }

    public async Task<bool> DeleteAsync(
        string appId,
        string key,
        string locale,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
                .Set<MailTemplateRecord>()
                .Where(row =>
                    row.AppId == appId && row.Key == key && row.Locale == locale
                )
                .ExecuteDeleteAsync(cancellationToken) == 1;
    }

    /// <summary>
    /// Syncs packaged templates by (app, key, locale): adds missing rows and,
    /// with ReplaceChanged, replaces rows whose revision differs, including rows
    /// edited through SaveAsync. A row whose revision changes between the read
    /// and its replacement is skipped and counted as conflicted. Rows absent
    /// from the package are kept. Running it again with the same package
    /// changes nothing.
    /// </summary>
    public async Task<MailTemplateSyncResult> SyncAsync(
        PackagedMailTemplates templates,
        MailTemplateSyncMode mode,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(templates);
        if (!Enum.IsDefined(mode))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }
        long ticks = now.UtcTicks;
        for (int attempt = 0; ; attempt++)
        {
            await using TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            );
            DbSet<MailTemplateRecord> set = context.Set<MailTemplateRecord>();
            var existing =
                new Dictionary<
                    (string AppId, string Key, string Locale),
                    string
                >();
            // One read per app and chunk of packaged keys, so the read count and
            // the returned rows stay bounded by the package, not by the table.
            foreach (
                IGrouping<string, string> app in templates
                    .Templates.Select(template =>
                        (template.AppId, template.Key)
                    )
                    .Distinct()
                    .GroupBy(pair => pair.AppId, pair => pair.Key)
            )
            {
                string appId = app.Key;
                foreach (string[] keys in app.Chunk(SyncKeysPerRead))
                {
                    foreach (
                        var row in await set.AsNoTracking()
                            .Where(row => row.AppId == appId)
                            .Where(
                                ValueIn(nameof(MailTemplateRecord.Key), keys)
                            )
                            .Select(row => new
                            {
                                row.AppId,
                                row.Key,
                                row.Locale,
                                row.Revision,
                            })
                            .ToArrayAsync(cancellationToken)
                    )
                    {
                        existing[(row.AppId, row.Key, row.Locale)] =
                            row.Revision;
                    }
                }
            }
            int added = 0;
            foreach (MailTemplate template in templates.Templates)
            {
                if (
                    existing.ContainsKey(
                        (template.AppId, template.Key, template.Locale)
                    )
                )
                {
                    continue;
                }
                MailTemplateContent content = template.Content;
                set.Add(
                    new()
                    {
                        AppId = template.AppId,
                        Key = template.Key,
                        Locale = template.Locale,
                        SubjectSource = content.SubjectSource,
                        TextSource = content.TextSource,
                        HtmlSource = content.HtmlSource,
                        HtmlKind = (int)content.HtmlKind,
                        LayoutKey = content.LayoutKey,
                        Revision = template.Revision,
                        UpdatedUtcTicks = ticks,
                    }
                );
                added++;
            }
            try
            {
                await context.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException) when (attempt == 0)
            {
                // A concurrent sync or save inserted a row; read again.
                continue;
            }
            int updated = 0;
            int conflicted = 0;
            if (mode == MailTemplateSyncMode.ReplaceChanged)
            {
                foreach (MailTemplate template in templates.Templates)
                {
                    if (
                        !existing.TryGetValue(
                            (template.AppId, template.Key, template.Locale),
                            out string? read
                        )
                        || read == template.Revision
                    )
                    {
                        continue;
                    }
                    if (
                        await ReplaceAsync(
                            set,
                            template,
                            read,
                            ticks,
                            cancellationToken
                        )
                    )
                    {
                        updated++;
                    }
                    else if (
                        !await set.AnyAsync(
                            row =>
                                row.AppId == template.AppId
                                && row.Key == template.Key
                                && row.Locale == template.Locale
                                && row.Revision == template.Revision,
                            cancellationToken
                        )
                    )
                    {
                        // Edited or deleted after the read: keep that write.
                        conflicted++;
                    }
                }
            }
            return new(
                added,
                updated,
                templates.Templates.Count - added - updated - conflicted,
                conflicted
            );
        }
    }

    // Replaces the row only while it still has the revision that sync read.
    private static async Task<bool> ReplaceAsync(
        DbSet<MailTemplateRecord> set,
        MailTemplate template,
        string expectedRevision,
        long ticks,
        CancellationToken cancellationToken
    )
    {
        MailTemplateContent content = template.Content;
        return await set.Where(row =>
                    row.AppId == template.AppId
                    && row.Key == template.Key
                    && row.Locale == template.Locale
                    && row.Revision == expectedRevision
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.SubjectSource,
                                content.SubjectSource
                            )
                            .SetProperty(
                                row => row.TextSource,
                                content.TextSource
                            )
                            .SetProperty(
                                row => row.HtmlSource,
                                content.HtmlSource
                            )
                            .SetProperty(
                                row => row.HtmlKind,
                                (int)content.HtmlKind
                            )
                            .SetProperty(
                                row => row.LayoutKey,
                                content.LayoutKey
                            )
                            .SetProperty(row => row.Revision, template.Revision)
                            .SetProperty(row => row.UpdatedUtcTicks, ticks),
                    cancellationToken
                ) == 1;
    }

    // Equality disjunction instead of a collection parameter, so every provider
    // translates it to plain parameters without JSON or array functions.
    private static Expression<Func<MailTemplateRecord, bool>> ValueIn(
        string property,
        IReadOnlyList<string> values
    )
    {
        ParameterExpression row = Expression.Parameter(
            typeof(MailTemplateRecord),
            "row"
        );
        MemberExpression column = Expression.Property(row, property);
        Expression body = values
            .Select(value =>
                (Expression)
                    Expression.Equal(
                        column,
                        new LocaleValue(value).Expression()
                    )
            )
            .Aggregate(Expression.OrElse);
        return Expression.Lambda<Func<MailTemplateRecord, bool>>(body, row);
    }

    private static MailTemplate Map(MailTemplateRecord row) =>
        new(
            row.AppId,
            row.Key,
            row.Locale,
            new MailTemplateContent(
                row.SubjectSource,
                row.TextSource,
                row.HtmlSource
            )
            {
                HtmlKind = (TemplateOutputKind)row.HtmlKind,
                LayoutKey = row.LayoutKey,
            },
            row.Revision,
            Utc(row.UpdatedUtcTicks)
        );

    private static DateTimeOffset Utc(long ticks) => new(ticks, TimeSpan.Zero);
}

/// <summary>Rows that SyncAsync added, replaced, left as stored, or skipped after a concurrent write.</summary>
public sealed record MailTemplateSyncResult(
    int Added,
    int Updated,
    int Unchanged,
    int Conflicted
);

public enum MailTemplateSyncMode
{
    /// <summary>Adds missing rows and keeps every stored row, including edited ones.</summary>
    InsertMissing,

    /// <summary>Also replaces stored rows whose revision differs from the package.</summary>
    ReplaceChanged,
}

internal sealed class LocaleValue(string value)
{
    public string Value { get; } = value;

    // A captured member, not a constant, so EF sends each value as a parameter.
    public MemberExpression Expression() =>
        System.Linq.Expressions.Expression.Property(
            System.Linq.Expressions.Expression.Constant(this),
            nameof(Value)
        );
}

public static class MailTemplateStoreRegistration
{
    public static IServiceCollection AddFoundationMailTemplateStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<
            IMailTemplateStore,
            EfMailTemplateStore<TContext>
        >();
        return services;
    }
}
