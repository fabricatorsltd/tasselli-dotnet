namespace Tasselli.Authentication.AspNetCore;

// Set by Tasselli on its own account change routes: in FreshFactor mode the
// step-up header there is redeemed as an account change proof, which raises
// no actor, and every other proof is refused unspent.
internal sealed class AccountChangeRouteMetadata
{
    internal static AccountChangeRouteMetadata Instance { get; } = new();
}
