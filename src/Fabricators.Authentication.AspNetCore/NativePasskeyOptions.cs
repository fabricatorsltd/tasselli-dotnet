using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Authentication.AspNetCore;

public sealed class NativePasskeyOptions
{
    public string RelyingPartyId { get; set; } = "";
    public string[] Origins { get; set; } = [];

    public bool IsValid() =>
        !string.IsNullOrWhiteSpace(RelyingPartyId)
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
                "Configure an explicit WebAuthn RP ID and HTTPS origins."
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
            "fabricators.strong-authentication.v1",
            purpose
        );
}
