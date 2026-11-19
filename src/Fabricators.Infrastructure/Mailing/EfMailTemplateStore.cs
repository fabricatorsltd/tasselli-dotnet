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
    public string TextSource { get; set; } = "";
    public string? HtmlSource { get; set; }
    public int HtmlKind { get; set; }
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
            .IsRequired()
            .HasMaxLength(MailTemplateContent.MaximumBodySourceLength);
        builder
            .Property(row => row.HtmlSource)
            .HasMaxLength(MailTemplateContent.MaximumBodySourceLength);
        builder.Property(row => row.Revision).IsRequired().HasMaxLength(64);
    }
}

public sealed class EfMailTemplateStore<TContext>(
    IDbContextFactory<TContext> factory
) : IMailTemplateStore
    where TContext : DbContext
{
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
            .Where(LocaleIn(locales))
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

    // Equality disjunction instead of a collection parameter, so every provider
    // translates it to plain parameters without JSON or array functions.
    private static Expression<Func<MailTemplateRecord, bool>> LocaleIn(
        IReadOnlyList<string> locales
    )
    {
        ParameterExpression row = Expression.Parameter(
            typeof(MailTemplateRecord),
            "row"
        );
        MemberExpression column = Expression.Property(
            row,
            nameof(MailTemplateRecord.Locale)
        );
        Expression body = locales
            .Select(locale =>
                (Expression)
                    Expression.Equal(
                        column,
                        new LocaleValue(locale).Expression()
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
            },
            row.Revision,
            Utc(row.UpdatedUtcTicks)
        );

    private static DateTimeOffset Utc(long ticks) => new(ticks, TimeSpan.Zero);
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
