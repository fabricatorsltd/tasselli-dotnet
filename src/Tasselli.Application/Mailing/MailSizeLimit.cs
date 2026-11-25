namespace Fabricators.Application.Mailing;

public enum MailSizeLimitKind
{
    HostMime,
    ConnectionMime,
    ProviderMime,
    ProviderRequest,
}

/// <summary>A trusted byte budget, independent of template rendering.</summary>
public sealed record MailSizeLimit(
    long MaximumBytes,
    MailSizeLimitKind Kind = MailSizeLimitKind.HostMime
)
{
    public const long DefaultMaximumMimeBytes = 10 * 1024 * 1024;

    public MailSizeLimit Restrict(long? maximumBytes, MailSizeLimitKind kind)
    {
        if (
            MaximumBytes <= 0
            || maximumBytes <= 0
            || !Enum.IsDefined(Kind)
            || !Enum.IsDefined(kind)
        )
        {
            throw new ArgumentOutOfRangeException(nameof(maximumBytes));
        }
        return maximumBytes is { } value && value < MaximumBytes
            ? new(value, kind)
            : this;
    }
}

/// <summary>Safe metadata; the observed count may stop at the first excess.</summary>
public sealed record MailSizeViolation(
    MailSizeLimitKind Kind,
    long MaximumBytes,
    long ObservedMinimumBytes
);
