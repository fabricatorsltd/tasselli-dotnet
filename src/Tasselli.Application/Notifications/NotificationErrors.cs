namespace Tasselli.Application.Notifications;

/// <summary>Error codes of the notification packages.</summary>
public static class NotificationErrors
{
    /// <summary>The publishing context is not the database the scope routes to.</summary>
    public const string WrongStore = "Notifications.WrongStore";

    /// <summary>No reader, no database or no visible notification for the request.</summary>
    public const string NotFound = "Notifications.NotFound";

    /// <summary>A preference write on a mandatory type, or the removal of a mandatory notification that was not read.</summary>
    public const string Mandatory = "Notifications.Mandatory";

    /// <summary>A setting the channel does not accept, or a digest value out of range.</summary>
    public const string InvalidSetting = "Notifications.InvalidSetting";

    /// <summary>The hub refused the scope; the client stops.</summary>
    public const string Denied = "Notifications.Denied";

    /// <summary>A product port failed or timed out; the client retries.</summary>
    public const string Unavailable = "Notifications.Unavailable";
}
