using System.Globalization;
using System.Text;

namespace Tasselli.Authentication;

// What an approval is for; stored in its state and named by its message.
internal enum DeviceKeyApprovalPurpose
{
    SignIn,
    StepUp,
    Action,
    AccountChange,
}

// The signed message of an approval (RFC 0011): twelve ASCII lines, each
// ending in LF, in a fixed order, under a first line of its own so it is
// never read as a DeviceKeyMessage.
internal static class DeviceKeyApprovalMessage
{
    internal const string Version = "tasselli-device-key-approval/1";

    // The line 8 value: the browser's binding, hashed under a purpose prefix
    // so it is useful for nothing else.
    internal static string RequesterHash(string binding) =>
        AuthenticationRules.Hash("device-key-requester:" + binding);

    // An https origin in plain ASCII, so it fits its line as written.
    internal static bool ValidOrigin(string? value) =>
        value is not null
        && value.StartsWith("https://", StringComparison.Ordinal)
        && value.All(item => item is > ' ' and <= '~')
        && Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
        && uri.UserInfo.Length == 0
        && value == uri.GetLeftPart(UriPartial.Authority);

    internal static bool ValidNumber(string? value) =>
        value is { Length: 2 } && value.All(char.IsAsciiDigit);

    // binding is the approver's, hashed here as in a DeviceKeyMessage;
    // requesterHash is RequesterHash of the browser's. action and
    // confirmation are set exactly for Action. Throws ArgumentException for a
    // value that cannot be a line.
    internal static byte[] Write(
        DeviceKeyApprovalPurpose purpose,
        string clientId,
        string keyId,
        string binding,
        string approvalId,
        DateTimeOffset expiresAt,
        string requesterHash,
        string origin,
        string number,
        string? action,
        string? confirmation
    )
    {
        Require(DeviceKeyMessage.ValidClient(clientId), nameof(clientId));
        Require(DeviceKeyMessage.Token(keyId, 43), nameof(keyId));
        Require(!string.IsNullOrEmpty(binding), nameof(binding));
        Require(DeviceKeyMessage.Token(approvalId, 43), nameof(approvalId));
        Require(
            requesterHash.Length == 64
                && requesterHash.All(char.IsAsciiHexDigitLower),
            nameof(requesterHash)
        );
        Require(ValidOrigin(origin), nameof(origin));
        Require(ValidNumber(number), nameof(number));
        bool bound = purpose == DeviceKeyApprovalPurpose.Action;
        Require(
            action is null
                ? !bound
                : bound && DeviceKeyMessage.ValidAction(action),
            nameof(action)
        );
        Require(
            confirmation is null
                ? !bound
                : bound && DeviceKeyMessage.Token(confirmation, 22),
            nameof(confirmation)
        );
        string text =
            Version
            + "\npurpose:"
            + Name(purpose)
            + "\nclient:"
            + clientId
            + "\nkey:"
            + keyId
            + "\nbinding:"
            + DeviceKeyMessage.BindingHash(binding)
            + "\napproval:"
            + approvalId
            + "\nexpires:"
            + expiresAt.UtcDateTime.ToString(
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture
            )
            + "\nrequester:"
            + requesterHash
            + "\norigin:"
            + origin
            + "\nnumber:"
            + number
            + "\naction:"
            + (action ?? "-")
            + "\nconfirmation:"
            + (confirmation ?? "-")
            + "\n";
        return Encoding.ASCII.GetBytes(text);
    }

    internal static string Name(DeviceKeyApprovalPurpose purpose) =>
        purpose switch
        {
            DeviceKeyApprovalPurpose.SignIn => "sign-in",
            DeviceKeyApprovalPurpose.StepUp => "step-up",
            DeviceKeyApprovalPurpose.Action => "action",
            DeviceKeyApprovalPurpose.AccountChange => "account-change",
            _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
        };

    private static void Require(bool valid, string name)
    {
        if (!valid)
        {
            throw new ArgumentException(
                "The value does not fit its line of the message.",
                name
            );
        }
    }
}
