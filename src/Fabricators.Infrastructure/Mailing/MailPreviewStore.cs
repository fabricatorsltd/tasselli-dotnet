using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Fabricators.Application.Mailing;
using Fabricators.Application.Security.Secrets;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Infrastructure.Mailing;

/// <summary>One encrypted redacted preview of an accepted outbox item.</summary>
public sealed class MailPreviewRecord
{
    public Guid ItemId { get; set; }
    public string TemplateKey { get; set; } = "";
    public string Locale { get; set; } = "";
    public string? LayoutKey { get; set; }
    public string? LayoutRevision { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long ExpiresUtcTicks { get; set; }
    public byte[] Ciphertext { get; set; } = [];

    public override string ToString() => "[mail preview record]";
}

/// <summary>Maps the previews; customize runs last.</summary>
public sealed class MailPreviewConfiguration(
    string? schema = null,
    string table = "mail_previews",
    Action<EntityTypeBuilder<MailPreviewRecord>>? customize = null
) : IEntityTypeConfiguration<MailPreviewRecord>
{
    public void Configure(EntityTypeBuilder<MailPreviewRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.ItemId);
        builder.Property(row => row.ItemId).ValueGeneratedNever();
        builder.Property(row => row.TemplateKey).IsRequired().HasMaxLength(128);
        builder
            .Property(row => row.Locale)
            .IsRequired()
            .HasMaxLength(MailTemplateLocales.MaximumLocaleLength);
        builder.Property(row => row.LayoutKey).HasMaxLength(128);
        builder.Property(row => row.LayoutRevision).HasMaxLength(64);
        builder.Property(row => row.Ciphertext).IsRequired();
        builder.HasIndex(row => row.ExpiresUtcTicks);
        customize?.Invoke(builder);
    }
}

/// <summary>Reads previews written by the dispatcher; never reads rows written by other code.</summary>
public sealed class EfMailPreviewStore<TContext>(
    IDbContextFactory<TContext> factory,
    IOptions<MailOutboxOptions> options,
    IBinarySecretProtector protector,
    TimeProvider clock
) : IMailPreviewReader
    where TContext : DbContext
{
    public async Task<LocalizedMail?> ReadAsync(
        Guid itemId,
        CancellationToken cancellationToken = default
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        byte[]? ciphertext = await context
            .Set<MailPreviewRecord>()
            .AsNoTracking()
            .Where(row => row.ItemId == itemId && row.ExpiresUtcTicks > now)
            .Select(row => row.Ciphertext)
            .FirstOrDefaultAsync(cancellationToken);
        if (ciphertext is null)
        {
            return null;
        }
        MailOutboxOptions settings = options.Value;
        try
        {
            return MailOutboxEnvelope
                .ReadRendered(
                    itemId,
                    protector.Unprotect(
                        MailOutboxEnvelope.PreviewScope(settings),
                        ciphertext,
                        settings.MaximumPayloadBytes
                    )
                )
                .Mail;
        }
        catch (Exception error)
            when (error is CryptographicException or ArgumentException)
        {
            return null;
        }
    }
}

// Best effort, bounded and stopped with the host: a failure, a timeout or a
// detected leak only skips the preview.
internal static partial class MailPreviewCapture
{
    private static readonly TimeSpan CaptureTimeout = TimeSpan.FromSeconds(30);

    public static async Task CaptureAsync<TContext>(
        IDbContextFactory<TContext> factory,
        IServiceProvider services,
        MailPreviewOptions previews,
        IBinarySecretProtector protector,
        MailOutboxOptions settings,
        MailOutboxEntry entry,
        System.Text.Json.JsonElement model,
        MailOutboxRendering sent,
        long now,
        ILogger logger,
        CancellationToken stoppingToken
    )
        where TContext : DbContext
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            stoppingToken
        );
        timeout.CancelAfter(CaptureTimeout);
        CancellationToken cancellationToken = timeout.Token;
        try
        {
            if (previews.ExcludedTemplateKeys.Contains(entry.TemplateKey))
            {
                return;
            }
            await using TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            );
            if (context.Model.FindEntityType(typeof(MailPreviewRecord)) is null)
            {
                return;
            }
            string nonce = Convert.ToHexStringLower(
                RandomNumberGenerator.GetBytes(8)
            );
            string link = "fdnmasklink" + nonce;
            string text = "fdnmasktext" + nonce;
            MailRedaction redaction = new MailModelRedactor(previews).Mask(
                model,
                link,
                text
            );
            MailOutboxRendering masked = await services
                .GetRequiredService<IMailOutboxRenderer>()
                .RenderAsync(
                    entry,
                    redaction.Masked,
                    sent.Mail.Locale,
                    [],
                    cancellationToken
                );
            LocalizedMail mail = masked.Mail;
            string linkText = MailPreviewOptions.Placeholder(
                previews.MaskedLinkText,
                mail.Locale,
                MailPreviewOptions.DefaultMaskedLinkText
            );
            string maskedText = MailPreviewOptions.Placeholder(
                previews.MaskedText,
                mail.Locale,
                MailPreviewOptions.DefaultMaskedText
            );
            string Plain(string value) =>
                value
                    .Replace(link, linkText, StringComparison.Ordinal)
                    .Replace(text, maskedText, StringComparison.Ordinal);
            string? html = mail.HtmlBody is null
                ? null
                : Attribute()
                    .Replace(mail.HtmlBody, match =>
                        match.Value.Contains(link, StringComparison.Ordinal)
                        || match.Value.Contains(text, StringComparison.Ordinal)
                            ? match.Groups["name"].Value
                                + "=\""
                                + previews.MaskedLinkValue
                                + "\""
                            : match.Value
                    )
                    .Replace(
                        link,
                        System.Net.WebUtility.HtmlEncode(linkText),
                        StringComparison.Ordinal
                    )
                    .Replace(
                        text,
                        System.Net.WebUtility.HtmlEncode(maskedText),
                        StringComparison.Ordinal
                    );
            LocalizedMail preview = mail with
            {
                Subject = Plain(mail.Subject),
                TextBody = Plain(mail.TextBody),
                HtmlBody = html,
            };
            if (
                MailModelRedactor.Leaks(redaction, preview.Subject)
                || MailModelRedactor.Leaks(redaction, preview.TextBody)
                || MailModelRedactor.Leaks(redaction, preview.HtmlBody)
            )
            {
                logger.LogWarning(
                    "Mail preview for item {ItemId} was refused: a masked value appears in it.",
                    entry.Id
                );
                return;
            }
            byte[] ciphertext = protector.Protect(
                MailOutboxEnvelope.PreviewScope(settings),
                MailOutboxEnvelope.Rendered(entry.Id, new(preview, [])),
                settings.MaximumPayloadBytes
            );
            context
                .Set<MailPreviewRecord>()
                .Add(
                    new()
                    {
                        ItemId = entry.Id,
                        TemplateKey = entry.TemplateKey,
                        Locale = preview.Locale,
                        LayoutKey = preview.LayoutKey,
                        LayoutRevision = preview.LayoutRevision,
                        CreatedUtcTicks = now,
                        ExpiresUtcTicks =
                            now
                            + TimeSpan.FromDays(previews.RetentionDays).Ticks,
                        Ciphertext = ciphertext,
                    }
                );
            await context.SaveChangesAsync(cancellationToken);
        }
        catch (Exception error)
        {
            logger.LogWarning(
                "Mail preview for item {ItemId} was skipped after {ErrorType}.",
                entry.Id,
                error.GetType().Name
            );
        }
    }

    [GeneratedRegex(
        "(?<name>\\b(?:href|src))\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s>]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        1000
    )]
    private static partial Regex Attribute();
}
