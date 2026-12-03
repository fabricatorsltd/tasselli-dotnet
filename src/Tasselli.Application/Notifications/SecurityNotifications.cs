namespace Tasselli.Application.Notifications;

/// <summary>
/// The keys of Tasselli's security notifications, published to the subject
/// in the account scope by AddTasselliSecurityNotifications.
/// </summary>
public static class SecurityNotificationTypes
{
    /// <summary>The publisher app and the catalog app of the security notifications.</summary>
    public const string AppId = "tasselli";

    public const string SignedIn = "tasselli.security.signed-in";
    public const string PasswordChanged = "tasselli.security.password-changed";
    public const string PasswordReset = "tasselli.security.password-reset";
    public const string PasswordResetIssued =
        "tasselli.security.password-reset-issued";
    public const string FactorAdded = "tasselli.security.factor-added";
    public const string FactorRemoved = "tasselli.security.factor-removed";
    public const string RecoveryCodesRegenerated =
        "tasselli.security.recovery-codes-regenerated";
    public const string FactorsReset = "tasselli.security.factors-reset";
    public const string LoginProviderUnlinked =
        "tasselli.security.login-provider-unlinked";
    public const string ImpersonationStarted =
        "tasselli.security.impersonation-started";
    public const string ImpersonationEnded =
        "tasselli.security.impersonation-ended";

    /// <summary>The catalog key of a type's title pattern.</summary>
    public static string TitleKey(string type) => type + ".title";

    /// <summary>The catalog key of a type's text pattern.</summary>
    public static string TextKey(string type) => type + ".text";
}

/// <summary>
/// The channels of the security notifications, read once when
/// AddTasselliSecurityNotifications runs. Every type except the impersonation
/// notices is mandatory: the person cannot mute the channels chosen here.
/// </summary>
public sealed class SecurityNotificationOptions
{
    /// <summary>Mail for every type except signed-in and the impersonation notices; default true.</summary>
    public bool Mail { get; set; } = true;

    /// <summary>Mail for signed-in as well (in-app only by default); needs Mail.</summary>
    public bool SignedInMail { get; set; }

    /// <summary>
    /// Notifies the target when a staff impersonation starts and ends, in-app
    /// only; off by default. The person can mute these two types.
    /// </summary>
    public bool ImpersonationNotices { get; set; }

    /// <summary>
    /// How long one publication may take, on its own token: the request's
    /// token is ignored, so a client disconnect does not drop the notice and
    /// a slow store cannot hold the request longer. 100 ms to 30 seconds,
    /// default 2 seconds.
    /// </summary>
    public TimeSpan PublishTimeout { get; set; } = TimeSpan.FromSeconds(2);

    public bool IsValid() =>
        PublishTimeout >= TimeSpan.FromMilliseconds(100)
        && PublishTimeout <= TimeSpan.FromSeconds(30)
        && (Mail || !SignedInMail);
}
