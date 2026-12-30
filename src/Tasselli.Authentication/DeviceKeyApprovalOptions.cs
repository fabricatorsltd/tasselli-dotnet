using Tasselli.Application.Security.Passwords;

namespace Tasselli.Authentication;

/// <summary>Browser requests approved from the native app with its device key, registered with AddTasselliDeviceKeyApprovals.</summary>
public sealed class DeviceKeyApprovalOptions
{
    internal const string BeginKey = "device-key-approval.begin.subject";

    /// <summary>The https page the host serves and associates with its app, without user info, query or fragment. The QR code is this link with the approval id in the fragment.</summary>
    public string Link { get; set; } = "";

    /// <summary>The origin the app shows and the signed message names: one of the session HTTP BrowserOrigins, or null for the first.</summary>
    public string? Origin { get; set; }

    /// <summary>How long an approval can be opened, approved and redeemed, 1 to 5 minutes; at sign-in never longer than the continuation.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>Wrong numbers that refuse an approval, 1 to 5.</summary>
    public int MaximumNumberAttempts { get; set; } = 3;

    /// <summary>The polling interval the browser is told, 1 to 10 seconds.</summary>
    public int RetryAfterSeconds { get; set; } = 2;

    /// <summary>Approvals begun per subject (key device-key-approval.begin.subject); each admitted begin counts.</summary>
    public AttemptLimit BeginLimit { get; set; } =
        new(TimeSpan.FromHours(1), 20);

    /// <summary>How long the begin of an approval waits for the IApproximateLocationResolver of the host, 100 milliseconds to 3 seconds; then it goes on without a location. Not used without a resolver.</summary>
    public TimeSpan LocationTimeout { get; set; } = TimeSpan.FromSeconds(1);

    public bool IsValid() =>
        ValidLink(Link)
        && (Origin is null || DeviceKeyApprovalMessage.ValidOrigin(Origin))
        && Lifetime >= TimeSpan.FromMinutes(1)
        && Lifetime <= TimeSpan.FromMinutes(5)
        && MaximumNumberAttempts is >= 1 and <= 5
        && RetryAfterSeconds is >= 1 and <= 10
        && PasswordCredentialOptions.ValidLimit(BeginLimit)
        && LocationTimeout >= TimeSpan.FromMilliseconds(100)
        && LocationTimeout <= TimeSpan.FromSeconds(3);

    // The string of the QR code and of the "Open in the app" link.
    internal string LinkTo(string approvalId) => Link + "#" + approvalId;

    // Read as text too: Uri trims, and drops an empty query, fragment or
    // user info.
    private static bool ValidLink(string? value) =>
        value is not null
        && value.StartsWith("https://", StringComparison.Ordinal)
        && value.All(item =>
            item is > ' ' and <= '~' and not ('?' or '#' or '\\')
        )
        && Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
        && uri.Host.Length > 0
        && !value["https://".Length..]
            .Split('/')[0]
            .Contains('@', StringComparison.Ordinal);
}

// Registered by AddTasselliDeviceKeyApprovals;
// StrongAuthenticationMethods.DeviceKeyApproval without it fails start.
internal sealed class DeviceKeyApprovalsRegistered
{
    // The approvals this process has counted as expired.
    internal DeviceKeySignalState Expired { get; } = new();
}
