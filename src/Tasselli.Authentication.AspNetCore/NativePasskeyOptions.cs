using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Authentication.AspNetCore;

public sealed class NativePasskeyOptions
{
    public string RelyingPartyId { get; set; } = "";
    public string[] Origins { get; set; } = [];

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
        );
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
                "Configure an explicit WebAuthn RP ID, HTTPS origins and a valid relying-party name."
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

public sealed class DataProtectionAuthenticationStateProtector(
    IDataProtectionProvider provider
) : IAuthenticationStateProtector
{
    public string Protect(string purpose, string plaintext) =>
        Protector(purpose).Protect(plaintext);

    public string Unprotect(string purpose, string protectedValue) =>
        Protector(purpose).Unprotect(protectedValue);

    private IDataProtector Protector(string purpose) =>
        provider.CreateProtector(
            // Frozen pre-rename format label: never change it.
            "fabricators.strong-authentication.v1",
            purpose
        );
}
