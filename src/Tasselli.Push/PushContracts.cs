namespace Tasselli.Push;

/// <summary>Who takes the push to the phone.</summary>
public enum PushPlatform
{
    /// <summary>Apple Push Notification service.</summary>
    Apple,

    /// <summary>Firebase Cloud Messaging.</summary>
    Google,
}

/// <summary>What the push is for. On Google every push is a data message, whatever the kind.</summary>
public enum PushKind
{
    /// <summary>A notification.</summary>
    Alert,

    /// <summary>A call push (VoIP) on Apple. The app needs AllowCallPush.</summary>
    Call,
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
}

/// <summary>The phone to push to. The value is a secret: ToString does not have it.</summary>
public sealed class PushTarget
{
    // The values go into an address or a message, so only visible characters.
    private const int MaximumLength = 4096;

    /// <summary>The token or installation id.</summary>
    public string Value { get; }

    /// <summary>What the value is.</summary>
    public PushTargetKind Kind { get; }

    /// <summary>Set for Apple only.</summary>
    public ApplePushEnvironment? Environment { get; }

    private PushTarget(
        string value,
        PushTargetKind kind,
        ApplePushEnvironment? environment
    )
    {
        Value = value;
        Kind = kind;
        Environment = environment;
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

    /// <summary>Redacted.</summary>
    public override string ToString() => "[push target]";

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

/// <summary>One push to one phone.</summary>
public sealed class PushRequest
{
    /// <summary>The name of the app in PushOptions.Apps.</summary>
    public required string App { get; init; }

    /// <summary>Who takes the push.</summary>
    public required PushPlatform Platform { get; init; }

    /// <summary>What the push is for; default Alert.</summary>
    public PushKind Kind { get; init; } = PushKind.Alert;

    /// <summary>A JSON object. Apple gets it as the payload; Google gets it as the data of the message, so its values are strings.</summary>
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
    /// <summary>Apple or Google took it. It is not delivered yet.</summary>
    Sent,

    /// <summary>The app is no longer there: remove the target.</summary>
    Gone,

    /// <summary>The target is called invalid. A wrong environment looks the same, so the host decides.</summary>
    Rejected,

    /// <summary>Apple or Google asks to slow down.</summary>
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
    /// Sends one push. What Apple, Google or the network do ends in the result;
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
