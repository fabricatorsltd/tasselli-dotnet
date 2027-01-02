using System.Buffers.Text;
using System.Security.Cryptography;

namespace Tasselli.Push;

/// <summary>Who takes the push to the phone.</summary>
public enum PushPlatform
{
    /// <summary>Apple Push Notification service.</summary>
    Apple,

    /// <summary>Firebase Cloud Messaging.</summary>
    Google,

    /// <summary>The push service of a browser.</summary>
    Web,
}

/// <summary>What the push is for. On Google every push is a data message: Background has normal priority, the others high.</summary>
public enum PushKind
{
    /// <summary>A notification.</summary>
    Alert,

    /// <summary>A call push on Apple. The app needs AllowCallPush. The web has none.</summary>
    Call,

    /// <summary>Wakes the app and shows nothing: no alert, sound or badge in the payload. It can arrive late or never, and Apple does not keep it for a phone that is off. The web has none.</summary>
    Background,
}

/// <summary>The APNs environment that a device token belongs to.</summary>
public enum ApplePushEnvironment
{
    /// <summary>Apps from the App Store and TestFlight.</summary>
    Production,

    /// <summary>Apps installed by Xcode.</summary>
    Development,
}

/// <summary>What the value of a target is.</summary>
public enum PushTargetKind
{
    /// <summary>A device token of APNs.</summary>
    AppleDeviceToken,

    /// <summary>A registration token of Firebase.</summary>
    FirebaseToken,

    /// <summary>A Firebase installation id.</summary>
    FirebaseInstallationId,

    /// <summary>A push subscription of a browser.</summary>
    WebSubscription,
}

/// <summary>The phone or browser to push to. Its values are secrets: ToString does not have them.</summary>
public sealed class PushTarget
{
    // The values go into an address or a message, so only visible characters.
    private const int MaximumLength = 4096;

    // The guarded client takes no longer address.
    private const int MaximumEndpoint = 2048;

    /// <summary>The token, the installation id or the endpoint of the browser.</summary>
    public string Value { get; }

    /// <summary>What the value is.</summary>
    public PushTargetKind Kind { get; }

    /// <summary>Set for Apple only.</summary>
    public ApplePushEnvironment? Environment { get; }

    /// <summary>Set for the web only: the public key of the browser, in base64url.</summary>
    public string? P256dh { get; }

    /// <summary>Set for the web only: the secret of the subscription, in base64url.</summary>
    public string? Auth { get; }

    /// <summary>Who takes a push to this target.</summary>
    public PushPlatform Platform =>
        Kind switch
        {
            PushTargetKind.AppleDeviceToken => PushPlatform.Apple,
            PushTargetKind.WebSubscription => PushPlatform.Web,
            _ => PushPlatform.Google,
        };

    private PushTarget(
        string value,
        PushTargetKind kind,
        ApplePushEnvironment? environment,
        string? p256dh = null,
        string? auth = null
    )
    {
        Value = value;
        Kind = kind;
        Environment = environment;
        P256dh = p256dh;
        Auth = auth;
    }

    /// <summary>A device token of APNs, in hexadecimal.</summary>
    /// <param name="deviceToken">The token as the app sends it.</param>
    /// <param name="environment">The environment of the app that gave it.</param>
    /// <returns>The target.</returns>
    public static PushTarget ForApple(
        string deviceToken,
        ApplePushEnvironment environment
    )
    {
        ArgumentNullException.ThrowIfNull(deviceToken);
        if (
            deviceToken.Length is 0 or > MaximumLength
            || !deviceToken.All(char.IsAsciiHexDigit)
        )
        {
            throw new ArgumentException(
                "An Apple device token is hexadecimal.",
                nameof(deviceToken)
            );
        }
        if (!Enum.IsDefined(environment))
        {
            throw new ArgumentOutOfRangeException(nameof(environment));
        }
        return new(deviceToken, PushTargetKind.AppleDeviceToken, environment);
    }

    /// <summary>A registration token of Firebase, sent as message.token.</summary>
    /// <param name="registrationToken">The token as the app sends it.</param>
    /// <returns>The target.</returns>
    public static PushTarget ForFirebaseToken(string registrationToken) =>
        new(
            Visible(registrationToken),
            PushTargetKind.FirebaseToken,
            environment: null
        );

    /// <summary>A Firebase installation id, sent as message.fid.</summary>
    /// <param name="installationId">The id as the app sends it.</param>
    /// <returns>The target.</returns>
    public static PushTarget ForFirebaseInstallation(string installationId) =>
        new(
            Visible(installationId),
            PushTargetKind.FirebaseInstallationId,
            environment: null
        );

    /// <summary>A push subscription of a browser, with the values of its toJSON().</summary>
    /// <param name="endpoint">The address of the push service, https.</param>
    /// <param name="p256dh">The public key of the browser, 65 bytes in base64url.</param>
    /// <param name="auth">The secret of the subscription, 16 bytes in base64url.</param>
    /// <returns>The target.</returns>
    public static PushTarget ForWeb(string endpoint, string p256dh, string auth)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(p256dh);
        ArgumentNullException.ThrowIfNull(auth);
        if (!IsEndpoint(endpoint))
        {
            throw new ArgumentException(
                "A web endpoint is an https address without a user or a fragment, 2048 characters at most.",
                nameof(endpoint)
            );
        }
        byte[] point = PushKeys.Decode(p256dh, 65) ?? [];
        using ECDiffieHellman key = PushKeys.BrowserKey(point)
            ?? throw new ArgumentException(
                "The p256dh key is a point of P-256, 65 bytes in base64url.",
                nameof(p256dh)
            );
        byte[] secret = PushKeys.Decode(auth, 16)
            ?? throw new ArgumentException(
                "The auth secret is 16 bytes in base64url.",
                nameof(auth)
            );
        return new(
            endpoint,
            PushTargetKind.WebSubscription,
            environment: null,
            Base64Url.EncodeToString(point),
            Base64Url.EncodeToString(secret)
        );
    }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[push target]";

    private static bool IsEndpoint(string value) =>
        value.Length <= MaximumEndpoint
        && value.All(letter => letter is > ' ' and <= '~')
        && Uri.TryCreate(value, UriKind.Absolute, out Uri? address)
        && address.Scheme == Uri.UriSchemeHttps
        && address.Host.Length > 0
        && address.UserInfo.Length == 0
        && address.Fragment.Length == 0;

    private static string Visible(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return
            value.Length is > 0 and <= MaximumLength
            && value.All(letter => letter is > ' ' and <= '~')
            ? value
            : throw new ArgumentException(
                "A target is visible ASCII.",
                nameof(value)
            );
    }
}

/// <summary>One push to one phone or browser.</summary>
public sealed class PushRequest
{
    /// <summary>The name of the app in PushOptions.Apps.</summary>
    public required string App { get; init; }

    /// <summary>Who takes the push.</summary>
    public required PushPlatform Platform { get; init; }

    /// <summary>What the push is for; default Alert.</summary>
    public PushKind Kind { get; init; } = PushKind.Alert;

    /// <summary>A JSON object. Apple gets it as the payload; Google gets it as the data of the message, so its values are strings; the web gets it encrypted, 3993 bytes at most.</summary>
    public required string Payload { get; init; }

    /// <summary>No attempt starts at or after this instant, and the phone is not given the push after it.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }

    /// <summary>A later push with the same id replaces this one: 1 to 64 visible ASCII characters.</summary>
    public string? CollapseId { get; init; }

    /// <summary>The time for the whole send, access token and retries included; default 10 seconds, at most 5 minutes.</summary>
    public TimeSpan Budget { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Called before every attempt: returns the current target, or null to stop.</summary>
    public required Func<
        CancellationToken,
        ValueTask<PushTarget?>
    > Target { get; init; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[push request]";
}

/// <summary>How a send ended.</summary>
public enum PushOutcome
{
    /// <summary>The push service took it. It is not delivered yet.</summary>
    Sent,

    /// <summary>The app is no longer there: remove the target.</summary>
    Gone,

    /// <summary>The target is called invalid, or its address may not be called. A wrong environment looks the same, so the host decides.</summary>
    Rejected,

    /// <summary>The push service asks to slow down.</summary>
    Limited,

    /// <summary>ExpiresAt passed before an attempt could start.</summary>
    Expired,

    /// <summary>The target callback returned null.</summary>
    Stopped,

    /// <summary>The network, the provider or the configuration; Reason says which.</summary>
    Failed,
}

/// <summary>The outcome of a send.</summary>
/// <param name="Outcome">How it ended.</param>
/// <param name="Reason">A short word, safe to log: the one of the provider, or one of this package.</param>
/// <param name="RetryAfter">With Limited, how long the provider asks to wait.</param>
public sealed record PushResult(
    PushOutcome Outcome,
    string? Reason = null,
    TimeSpan? RetryAfter = null
);

/// <summary>Sends pushes.</summary>
public interface IPushSender
{
    /// <summary>
    /// Sends one push. What the push service or the network do ends in the result;
    /// only a request that cannot be right, the cancellation of the caller and an
    /// exception of the target callback throw.
    /// </summary>
    /// <param name="request">The push.</param>
    /// <param name="cancellationToken">Stops the send.</param>
    /// <returns>The outcome.</returns>
    Task<PushResult> SendAsync(
        PushRequest request,
        CancellationToken cancellationToken = default
    );
}
