namespace Fabricators.Kernel.Security;

/// <summary>
/// Stable claim names. The side that issues a token and the side that validates
/// it sit in different packages, so a name left to convention drifts between
/// products and between the two ends of one product. These are the agreement.
/// </summary>
public static class FabricatorsClaimTypes
{
    public const string ConsumerId = "fabricators:consumer_id";
    public const string ConsumerName = "fabricators:consumer_name";
    public const string KeyId = "fabricators:key_id";
    public const string Scope = "fabricators:scope";

    /// <summary>Carries <see cref="UserIdentity.UserId"/>.</summary>
    public const string UserId = "fabricators:user_id";

    /// <summary>One claim per entry in <see cref="UserIdentity.Roles"/>, as scopes are for a machine consumer.</summary>
    public const string Role = "fabricators:role";

    /// <summary>
    /// Carries <see cref="UserIdentity.SessionVersion"/>. A token whose value
    /// trails the stored counter is rejected before its TTL runs out, which is
    /// the only reason revocation works inside the access-token window.
    /// </summary>
    public const string SessionVersion = "fabricators:session_version";
}
