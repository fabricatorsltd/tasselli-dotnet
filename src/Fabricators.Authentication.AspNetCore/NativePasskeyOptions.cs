using System.Buffers;
using System.Globalization;
using System.Text;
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
            || PasskeyEntityText.Clean(RelyingPartyName) is not null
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
            "fabricators.strong-authentication.v1",
            purpose
        );
}

internal static class PasskeyEntityText
{
    // WebAuthn authenticators must store at least 64 bytes of a name and may
    // truncate beyond it, so a longer value is rejected rather than cut.
    private const int MaximumBytes = 64;

    public static string? Clean(string? value)
    {
        string? trimmed = value?.Trim();
        if (string.IsNullOrEmpty(trimmed) || !TryNormalize(ref trimmed))
        {
            return null;
        }
        int bytes = 0;
        for (int index = 0; index < trimmed.Length; )
        {
            if (
                Rune.DecodeFromUtf16(
                    trimmed.AsSpan(index),
                    out Rune rune,
                    out int consumed
                ) != OperationStatus.Done
                || Rune.GetUnicodeCategory(rune)
                    is UnicodeCategory.Control
                        or UnicodeCategory.Format
                        or UnicodeCategory.PrivateUse
                        or UnicodeCategory.Surrogate
                        or UnicodeCategory.OtherNotAssigned
                        or UnicodeCategory.LineSeparator
                        or UnicodeCategory.ParagraphSeparator
            )
            {
                return null;
            }
            bytes += rune.Utf8SequenceLength;
            if (bytes > MaximumBytes)
            {
                return null;
            }
            index += consumed;
        }
        return trimmed;
    }

    // Normalize throws on a lone surrogate, which is rejected anyway.
    private static bool TryNormalize(ref string value)
    {
        try
        {
            value = value.Normalize(NormalizationForm.FormC);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
