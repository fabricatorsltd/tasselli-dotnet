namespace Tasselli.Application.Notifications;

/// <summary>
/// Trusted host configuration of notification publishing. The notification
/// registration checks IsValid at start.
/// </summary>
public sealed class NotificationOptions
{
    /// <summary>Lifetime of a publication without its own; 1 to 365 days.</summary>
    public TimeSpan DefaultLifetime { get; set; } = TimeSpan.FromDays(90);

    /// <summary>
    /// Origins an absolute https link may point to, such as
    /// "https://app.example.com"; empty, the default, allows only relative
    /// links.
    /// </summary>
    public IList<string> AllowedLinkOrigins { get; set; } = [];

    public bool IsValid() =>
        IsLifetime(DefaultLifetime)
        && AllowedLinkOrigins is not null
        && AllowedLinkOrigins.All(IsOrigin);

    /// <summary>True for 1 to 365 days, the range of a publication's lifetime.</summary>
    public static bool IsLifetime(TimeSpan value) =>
        value >= TimeSpan.FromDays(1) && value <= TimeSpan.FromDays(365);

    // An origin compares with GetLeftPart(UriPartial.Authority), so it has no
    // path, query, fragment, trailing slash or user info.
    private static bool IsOrigin(string? value) =>
        value is not null
        && Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.UserInfo.Length == 0
        && string.Equals(
            uri.GetLeftPart(UriPartial.Authority),
            value,
            StringComparison.OrdinalIgnoreCase
        );
}
