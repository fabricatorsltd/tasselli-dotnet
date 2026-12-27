using Microsoft.AspNetCore.Authentication;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

public sealed partial class OidcLoginBridge
{
    internal const string AccountChoiceProperty =
        "tasselli.oidc.account-choice";

    // The value of prompt that asks for the account chooser.
    internal const string AccountChoicePrompt = "select_account";

    internal static bool IsAccountChoice(AuthenticationProperties properties) =>
        properties.Items.TryGetValue(AccountChoiceProperty, out string? value)
        && value == "1";

    // A reauthentication is bound to the linked account, so it never asks. A
    // link asks where it can; only a host that insists gets an error.
    internal static bool ChoosesAccount(
        OidcBeginOptions options,
        OidcLoginContext context,
        bool supported
    )
    {
        if (context.Purpose == OidcLoginPurpose.Reauthenticate)
        {
            return false;
        }
        if (options.ChooseAccount == true && !supported)
        {
            throw new InvalidOperationException(
                "ChooseAccount needs a provider with SupportsAccountChoice."
            );
        }
        return supported
            && (
                options.ChooseAccount
                ?? context.Purpose == OidcLoginPurpose.Link
            );
    }
}
