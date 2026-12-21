using System.Buffers.Text;
using System.Collections.Frozen;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

public sealed class NativePasskeyOptions
{
    private const string AndroidOriginPrefix = "android:apk-key-hash:";

    public string RelyingPartyId { get; set; } = "";
    public string[] Origins { get; set; } = [];

    /// <summary>Android app origins a browser session also accepts, for an app that shows the site in a WebView: "android:apk-key-hash:" and the unpadded base64url SHA-256 of its signing certificate. Matched exactly; empty (default) accepts only <see cref="Origins" />. At most 10.</summary>
    public string[] BrowserAndroidOrigins { get; set; } = [];

    /// <summary>The relying-party name authenticators show at registration; null (default) keeps the RP ID. At most 64 UTF-8 bytes once trimmed, without control, format, private-use or unassigned characters.</summary>
    public string? RelyingPartyName { get; set; }

    public bool IsValid() =>
        !string.IsNullOrWhiteSpace(RelyingPartyId)
        && (
            RelyingPartyName is null
            || AccountDisplayText.Clean(RelyingPartyName) is not null
        )
        && RelyingPartyId.Length <= 253
        && !RelyingPartyId.Any(char.IsControl)
        && Uri.CheckHostName(RelyingPartyId) != UriHostNameType.Unknown
        && Origins.Length is > 0 and <= 10
        && Origins.All(origin =>
            Uri.TryCreate(origin, UriKind.Absolute, out Uri? uri)
            && uri.Scheme == "https"
            && uri.UserInfo.Length == 0
            && uri.AbsolutePath == "/"
            && uri.Query.Length == 0
            && uri.Fragment.Length == 0
            && (
                uri.IdnHost.Equals(
                    RelyingPartyId,
                    StringComparison.OrdinalIgnoreCase
                )
                || uri.IdnHost.EndsWith(
                    "." + RelyingPartyId,
                    StringComparison.OrdinalIgnoreCase
                )
            )
        )
        && BrowserAndroidOrigins is { Length: <= 10 }
        && BrowserAndroidOrigins.All(IsAndroidOrigin);

    // One spelling only: the last base64url character of a 32-byte hash holds
    // unused bits, and a value with them set would never match.
    private static bool IsAndroidOrigin(string origin)
    {
        if (
            origin is null
            || !origin.StartsWith(AndroidOriginPrefix, StringComparison.Ordinal)
        )
        {
            return false;
        }
        string hash = origin[AndroidOriginPrefix.Length..];
        return hash.Length == 43
            && Base64Url.IsValid(hash)
            && Base64Url.EncodeToString(Base64Url.DecodeFromChars(hash))
                == hash;
    }
}

public static class NativePasskeyRegistration
{
    public static IServiceCollection AddNativePasskeys(
        this IServiceCollection services,
        Action<NativePasskeyOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<NativePasskeyOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Configure an explicit WebAuthn RP ID, HTTPS origins, well-formed Android origins and a valid relying-party name."
            )
            .ValidateOnStart();
        services.AddHttpContextAccessor();
        services.TryAddScoped<IPasskeyVerifier, NativePasskeyVerifier>();
        return services;
    }

    public static IServiceCollection AddProtectedAuthenticationState(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddDataProtection();
        services.TryAddSingleton<
            IAuthenticationStateProtector,
            DataProtectionAuthenticationStateProtector
        >();
        return services;
    }
}

public sealed class DataProtectionAuthenticationStateProtector
    : IAuthenticationStateProtector
{
    // The purposes of the session transport, the only ones kept: the others
    // hold a session id or a row key and have no bound.
    private static readonly string[] FixedPurposes =
    [
        "http-session:client",
        "http-session:csrf",
        "http-session:oidc-outcome",
        "http-session:reauthentication",
    ];

    private readonly IDataProtector _root;
    private readonly FrozenDictionary<string, IDataProtector> _fixed;

    public DataProtectionAuthenticationStateProtector(
        IDataProtectionProvider provider
    )
    {
        // Frozen pre-rename format label: never change it.
        _root = provider.CreateProtector(
            "fabricators.strong-authentication.v1"
        );
        _fixed = FixedPurposes.ToFrozenDictionary(
            purpose => purpose,
            _root.CreateProtector,
            StringComparer.Ordinal
        );
    }

    public string Protect(string purpose, string plaintext) =>
        Protector(purpose).Protect(plaintext);

    public string Unprotect(string purpose, string protectedValue) =>
        Protector(purpose).Unprotect(protectedValue);

    private IDataProtector Protector(string purpose) =>
        _fixed.TryGetValue(purpose, out IDataProtector? protector)
            ? protector
            : _root.CreateProtector(purpose);
}
