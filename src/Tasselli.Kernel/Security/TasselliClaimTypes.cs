namespace Tasselli.Kernel.Security;

/// <summary>
/// Stable claim names. The side that issues a token and the side that validates
/// it sit in different packages, so a name left to convention drifts between
/// products and between the two ends of one product. These are the agreement.
/// </summary>
public static class TasselliClaimTypes
{
    public const string ConsumerId = "tasselli:consumer_id";
    public const string ConsumerName = "tasselli:consumer_name";
    public const string KeyId = "tasselli:key_id";
    public const string Scope = "tasselli:scope";

    /// <summary>Carries <see cref="UserIdentity.UserId"/>.</summary>
    public const string UserId = "tasselli:user_id";

    /// <summary>One claim per entry in <see cref="UserIdentity.Roles"/>, as scopes are for a machine consumer.</summary>
    public const string Role = "tasselli:role";

    /// <summary>
    /// Carries <see cref="UserIdentity.SessionVersion"/>. A token whose value
    /// trails the stored counter is rejected before its TTL runs out, which is
    /// the only reason revocation works inside the access-token window.
    /// </summary>
    public const string SessionVersion = "tasselli:session_version";
}
