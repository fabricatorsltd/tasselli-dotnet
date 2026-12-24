using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Mailing;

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
    TimeProvider clock,
    [FromKeyedServices(MailOutboxRegistration.ProtectorKey)]
        IBinarySecretProtector? outboxProtector = null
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
                    (outboxProtector ?? protector).Unprotect(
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

    public static async Task CaptureAsync(
        Func<CancellationToken, ValueTask<DbContext>> open,
        MailRenderings renderings,
        MailPreviewOptions previews,
        IBinarySecretProtector protector,
        MailOutboxOptions settings,
        MailOutboxEntry entry,
        System.Text.Json.JsonElement model,
        IReadOnlyCollection<string> addresses,
        MailOutboxRendering sent,
        long now,
        ILogger logger,
        CancellationToken stoppingToken
    )
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            stoppingToken
        );
        timeout.CancelAfter(CaptureTimeout);
        CancellationToken cancellationToken = timeout.Token;
        try
        {
            if (
                stoppingToken.IsCancellationRequested
                || previews.ExcludedTemplateKeys.Contains(entry.TemplateKey)
                || renderings.Wait(entry, preview: true) is not null
            )
            {
                return;
            }
            await using DbContext context = await open(cancellationToken);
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
            MailOutboxRendering masked = await renderings.RunAsync(
                entry,
                true,
                (provider, token) =>
                    provider
                        .GetRequiredService<IMailOutboxRenderer>()
                        .RenderAsync(
                            entry,
                            redaction.Masked,
                            sent.Mail.Locale,
                            [],
                            token
                        ),
                // Its own limit ends it, and then the text is held.
                stoppingToken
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
            // Personal values and the item's addresses are replaced wherever
            // they still appear, also when the template shows them through a
            // property whose name matches no part; they never refuse a
            // preview, since names often occur in template text too.
            string[] personal = previews.MaskPersonalData
                ? [.. Personal(redaction, addresses, previews)]
                : [];
            string Plain(string value) =>
                Unpersonal(
                    value
                        .Replace(link, linkText, StringComparison.Ordinal)
                        .Replace(text, maskedText, StringComparison.Ordinal),
                    personal,
                    maskedText,
                    html: false
                );
            string? html = mail.HtmlBody is null
                ? null
                : Unpersonal(
                    Attribute()
                        .Replace(mail.HtmlBody, match =>
                            match.Value.Contains(link, StringComparison.Ordinal)
                            || match.Value.Contains(
                                text,
                                StringComparison.Ordinal
                            )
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
                        ),
                    personal,
                    maskedText,
                    html: true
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
        catch (MailTextHeldException)
        {
            // Logged once, when the text was held.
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

    private static IEnumerable<string> Personal(
        MailRedaction redaction,
        IReadOnlyCollection<string> addresses,
        MailPreviewOptions previews
    )
    {
        var values = new HashSet<string>(
            redaction.Personal,
            StringComparer.OrdinalIgnoreCase
        );
        foreach (string entry in addresses)
        {
            // The address the transport may read where System.Net.Mail
            // disagrees (a trailing dot, an unbalanced bracket, inner spaces).
            string candidate = MailAddressMatch.Candidate(entry);
            if (candidate.Contains('@', StringComparison.Ordinal))
            {
                values.Add(candidate);
            }
            if (
                System.Net.Mail.MailAddress.TryCreate(
                    entry,
                    out System.Net.Mail.MailAddress? parsed
                )
            )
            {
                values.Add(parsed.Address);
                if (parsed.DisplayName.Length >= previews.MinimumSecretLength)
                {
                    values.Add(parsed.DisplayName);
                }
            }
            else if (entry.Trim().Length >= previews.MinimumSecretLength)
            {
                values.Add(entry.Trim());
            }
        }
        return values
            .OrderByDescending(value => value.Length)
            .ThenBy(value => value, StringComparer.Ordinal);
    }

    private static string Unpersonal(
        string value,
        string[] personal,
        string maskedText,
        bool html
    )
    {
        string encoded = System.Net.WebUtility.HtmlEncode(maskedText);
        foreach (string item in personal)
        {
            value = value.Replace(
                item,
                html ? encoded : maskedText,
                StringComparison.OrdinalIgnoreCase
            );
            if (html)
            {
                value = value.Replace(
                    System.Net.WebUtility.HtmlEncode(item),
                    encoded,
                    StringComparison.OrdinalIgnoreCase
                );
            }
        }
        return value;
    }

    [GeneratedRegex(
        "(?<name>\\b(?:href|src))\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s>]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        1000
    )]
    private static partial Regex Attribute();
}
