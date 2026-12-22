namespace Tasselli.Application.Mailing;

/// <summary>
/// A value of the host that selects its own texts. Tasselli does not read it:
/// it passes it to IMailTemplateVariants and hashes it into the cache key. Two
/// renders with the same value may get the same texts, so it holds whatever
/// tells them apart, the tenant database included.
/// </summary>
public sealed record MailTemplateVariant
{
    private const int MaximumLength = 128;

    public string Value { get; }

    public MailTemplateVariant(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (
            value.Length is 0 or > MaximumLength
            || value.AsSpan().ContainsAnyExceptInRange(' ', '~')
        )
        {
            throw new ArgumentException(
                "A mail template variant is 1 to 128 printable ASCII characters.",
                nameof(value)
            );
        }
        Value = value;
    }

    public override string ToString() => "[mail template variant]";
}

/// <summary>The host's own texts for a variant.</summary>
public interface IMailTemplateVariants
{
    /// <summary>The texts this value has among the given locales; empty when it has none.</summary>
    Task<IReadOnlyList<MailTemplate>> ReadAsync(
        string appId,
        string key,
        IReadOnlyList<string> locales,
        MailTemplateVariant variant,
        CancellationToken cancellationToken
    );
}

/// <summary>Settings of the variant texts.</summary>
public sealed class MailTemplateVariantOptions
{
    /// <summary>
    /// Keeps the answers of IMailTemplateVariants in the registered
    /// ICacheService; default true, without effect when none is registered.
    /// </summary>
    public bool Cache { get; set; } = true;

    /// <summary>How long an answer is kept; 1 second to 7 days, default 1 hour.</summary>
    public TimeSpan CacheDuration { get; set; } = TimeSpan.FromHours(1);

    internal bool IsValid() =>
        CacheDuration >= TimeSpan.FromSeconds(1)
        && CacheDuration <= TimeSpan.FromDays(7);
}

internal static class MailTemplateVariantAnswer
{
    public const int MaximumRevisionLength = 64;

    public static bool IsValid(
        IReadOnlyList<MailTemplate>? rows,
        string appId,
        string key,
        IReadOnlyList<string> locales
    )
    {
        if (rows is null)
        {
            return false;
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (MailTemplate row in rows)
        {
            if (
                row is null
                || row.AppId != appId
                || row.Key != key
                || !locales.Contains(row.Locale, StringComparer.Ordinal)
                || !seen.Add(row.Locale)
                || row.Revision
                    is not { Length: > 0 and <= MaximumRevisionLength }
                || row.Content is null
            )
            {
                return false;
            }
            try
            {
                row.Content.Validate();
            }
            catch (ArgumentException)
            {
                return false;
            }
        }
        return true;
    }

    public static InvalidOperationException Invalid() =>
        new("IMailTemplateVariants returned an invalid answer.");
}
