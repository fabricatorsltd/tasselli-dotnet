namespace Tasselli.Push;

/// <summary>The apps that can be sent pushes, each under a name of the host.</summary>
public sealed class PushOptions
{
    /// <summary>The apps by name, which PushRequest.App chooses.</summary>
    public IDictionary<string, PushAppOptions> Apps { get; } =
        new Dictionary<string, PushAppOptions>(StringComparer.Ordinal);

    // Tests trust the certificate of their own servers here.
    internal Action<SocketsHttpHandler>? ConfigureHandler { get; set; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[push options]";
}

/// <summary>One app: its Apple part, its Google part, or both.</summary>
public sealed class PushAppOptions
{
    /// <summary>Set to send to the iPhone app.</summary>
    public ApplePushOptions? Apple { get; set; }

    /// <summary>Set to send to the Android app, or to an app that Firebase reaches.</summary>
    public GooglePushOptions? Google { get; set; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[push app options]";
}

/// <summary>How to reach APNs for one app.</summary>
public sealed class ApplePushOptions
{
    /// <summary>The team id of the Apple developer account, 10 characters.</summary>
    public string TeamId { get; set; } = "";

    /// <summary>The bundle id of the app.</summary>
    public string BundleId { get; set; } = "";

    /// <summary>The key for apps from the App Store and TestFlight.</summary>
    public ApplePushKey? Production { get; set; }

    /// <summary>The key for apps installed by Xcode.</summary>
    public ApplePushKey? Development { get; set; }

    /// <summary>Allows call pushes (VoIP), which the app must report as a call when they arrive. Default false.</summary>
    public bool AllowCallPush { get; set; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[Apple push options]";
}

/// <summary>A key of APNs, as the developer account gives it.</summary>
public sealed class ApplePushKey
{
    /// <summary>The key id, 10 characters.</summary>
    public string KeyId { get; set; } = "";

    /// <summary>The text of the .p8 file.</summary>
    public string PrivateKeyPem { get; set; } = "";

    /// <summary>Replaces the address of Apple. It must be https, without a path.</summary>
    public Uri? Address { get; set; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[Apple push key]";
}

/// <summary>How to reach Firebase Cloud Messaging for one app.</summary>
public sealed class GooglePushOptions
{
    /// <summary>The text of the JSON key of a service account. Its token_uri is not read.</summary>
    public string ServiceAccountJson { get; set; } = "";

    /// <summary>Replaces the addresses of Google, for the access token and for the message. It must be https, without a path.</summary>
    public Uri? Address { get; set; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[Google push options]";
}
