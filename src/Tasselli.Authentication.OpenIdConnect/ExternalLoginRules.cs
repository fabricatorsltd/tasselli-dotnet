using System.Buffers;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Http;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

internal static class ExternalLoginRules
{
    internal const string SharedCallback = "/auth/external/callback";

    // How far the clock of another node may be ahead of this one.
    internal static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(30);

    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    // Not below the shared one: a registration that accepts every path below
    // that address does not include these.
    private const string OwnCallbacks = "/auth/external/return/";

    private static readonly SearchValues<char> LowerHex = SearchValues.Create(
        "0123456789abcdef"
    );

    // Replaces nothing: two keys never give the same bytes.
    private static readonly UTF8Encoding Utf8 = new(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true
    );

    // The fingerprint keys durable intents and secrets: a member added since
    // 0.36.0 enters it only when it is set, so a provider that does not use it
    // keeps the fingerprint it had.
    private static readonly JsonSerializerOptions Fingerprinted = new()
    {
        TypeInfoResolver = new DefaultJsonTypeInfoResolver
        {
            Modifiers = { SkipUnsetMembers },
        },
    };

    private static readonly string[] Added =
    [
        nameof(ExternalProviderDefinition.RevocationEndpoint),
        nameof(ExternalProviderDefinition.UseOwnCallback),
        nameof(ExternalProviderDefinition.SupportsAccountChoice),
        nameof(ExternalProviderDriver.TokenRetention),
        nameof(ExternalProviderDriver.RevocationEndpoints),
        nameof(ExternalProviderDriver.RevocationOrigins),
        nameof(ExternalProviderDriver.RevocationAuthentication),
        nameof(ExternalProviderDriver.AllowUnrevocableRetention),
    ];

    internal static bool Text(string? value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl);

    internal static bool LocalPath(string? value) =>
        Text(value, 512)
        && value![0] == '/'
        && !value.StartsWith("//", StringComparison.Ordinal)
        && !value.Any(c => c is '\\' or '%' or '?' or '#');

    internal static bool Https(Uri? uri) =>
        uri is { IsAbsoluteUri: true }
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.UserInfo.Length == 0
        && uri.Fragment.Length == 0
        && uri.OriginalString.Length <= 2048;

    internal static bool Allowed(Uri? uri, ImmutableArray<Uri> origins) =>
        Https(uri)
        && origins.Any(origin =>
            origin.GetLeftPart(UriPartial.Authority)
            == uri!.GetLeftPart(UriPartial.Authority)
        );

    internal static bool Endpoint(Uri? uri, ImmutableArray<Uri> endpoints) =>
        Https(uri)
        && endpoints.Any(endpoint => endpoint.AbsoluteUri == uri!.AbsoluteUri);

    // Whether iss, the issuer an authorization response names (RFC 9207), is the
    // provider's. An OIDC Issuer equals the discovered one, so it is compared
    // exactly. Nothing checks the Issuer of an OAuth definition against the
    // provider, and account links are keyed by it: an https iss on the origin
    // of the pinned authorization endpoint counts too.
    internal static bool Issued(
        string iss,
        ExternalProviderDefinition definition,
        ExternalProviderDriver driver
    ) =>
        iss == definition.Issuer.OriginalString
        || driver.Protocol == ExternalLoginProtocol.OAuth2
            && Uri.TryCreate(iss, UriKind.Absolute, out Uri? issuer)
            && Allowed(issuer, [definition.AuthorizationEndpoint!]);

    // This form is registered with third parties: it can never change.
    internal static string OwnCallback(ExternalProviderKey key)
    {
        ValidateKey(key);
        try
        {
            return OwnCallbacks
                + Convert.ToHexStringLower(
                    SHA256.HashData(
                        Utf8.GetBytes(key.TenantId + "\0" + key.ProviderId)
                    )
                );
        }
        catch (EncoderFallbackException)
        {
            throw Rejected();
        }
    }

    internal static string Callback(ExternalProviderDefinition definition) =>
        definition.UseOwnCallback
            ? OwnCallback(definition.Key)
            : SharedCallback;

    // Whether a path has the form of an own callback, of any provider or none.
    internal static bool IsOwnCallback(PathString path) =>
        path.Value is { } value
        && value.Length == OwnCallbacks.Length + 64
        && value.StartsWith(OwnCallbacks, StringComparison.Ordinal)
        && !value.AsSpan(OwnCallbacks.Length).ContainsAnyExcept(LowerHex);

    // Whether a response arrived on the address its provider uses. PathString
    // ignores the case, as the shared address always did.
    internal static bool ArrivedAt(
        PathString path,
        ExternalProviderDefinition definition
    ) =>
        definition.UseOwnCallback
            ? path.Value == OwnCallback(definition.Key)
            : path == SharedCallback;

    internal static string Hash(string value) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(value))
        );

    internal static string Secret() =>
        Convert
            .ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    internal static bool IsSecret(string? value) =>
        value is { Length: 43 }
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    internal static InvalidOperationException Rejected() =>
        new("Authentication.ExternalRejected");

    internal static ExternalProviderBinding Bind(
        ExternalProviderDefinition value,
        ExternalProviderDriver driver
    ) =>
        new(
            value.Key,
            value.DriverId,
            value.ClientNamespace,
            value.Revision,
            Hash(
                JsonSerializer.Serialize(value, Fingerprinted)
                    + "\n"
                    + JsonSerializer.Serialize(driver, Fingerprinted)
            )
        );

    internal static void ValidateKey(ExternalProviderKey key)
    {
        if (
            key is null
            || key.TenantId is null
            || key.TenantId.Length > 128
            || key.TenantId.Any(char.IsControl)
            || !Text(key.ProviderId, 64)
        )
        {
            throw Rejected();
        }
    }

    internal static void Validate(
        ExternalProviderDefinition value,
        ExternalProviderDriver driver
    )
    {
        ValidateKey(value.Key);
        if (
            !value.Enabled
            || !value.UsePkce && !driver.AllowPkceDisabled
            || value.SupportsReauthentication
                && !driver.SupportsReauthentication
            || value.DriverId != driver.Id
            || !Text(value.ClientNamespace, 128)
            || !Text(value.Revision, 128)
            || !Text(value.ClientId, 256)
            || !Https(value.Issuer)
            || value.Issuer.Query.Length != 0
            || value.Scopes.IsDefault
            || value.Scopes.Length > 64
            || value.Scopes.Any(s =>
                string.IsNullOrEmpty(s)
                || s.Length > 256
                || !s.All(c =>
                    c is '!' or >= '#' and <= '[' or >= ']' and <= '~'
                )
            )
            || value.Scopes.Distinct(StringComparer.Ordinal).Count()
                != value.Scopes.Length
            || value.Scopes.Sum(s => s.Length + 1) > 8192
            || value.ValidAlgorithms.IsDefaultOrEmpty
            || value.ValidAlgorithms.Length > 8
            || value.ValidAlgorithms.Any(a =>
                a
                    is not (
                        "RS256"
                        or "RS384"
                        or "RS512"
                        or "ES256"
                        or "ES384"
                        or "ES512"
                        or "PS256"
                        or "PS384"
                        or "PS512"
                    )
            )
        )
        {
            throw Rejected();
        }

        if (driver.Protocol == ExternalLoginProtocol.OpenIdConnect)
        {
            if (
                !Allowed(value.MetadataAddress, driver.MetadataOrigins)
                || !value.Scopes.Contains("openid", StringComparer.Ordinal)
                || value.AuthorizationEndpoint is not null
                || value.TokenEndpoint is not null
                || value.UserInfoEndpoint is not null
                || value.RevocationEndpoint is not null
            )
            {
                throw Rejected();
            }
        }
        else if (
            !Endpoint(
                value.AuthorizationEndpoint,
                driver.AuthorizationEndpoints
            )
            || !Endpoint(value.TokenEndpoint, driver.TokenEndpoints)
            || !Endpoint(value.UserInfoEndpoint, driver.UserInfoEndpoints)
            || value.RevocationEndpoint is not null
                && !Endpoint(
                    value.RevocationEndpoint,
                    driver.RevocationEndpoints
                )
            || value.MetadataAddress is not null
            || value.SupportsReauthentication
            || value.UseFormPost
        )
        {
            throw Rejected();
        }
    }

    private static void SkipUnsetMembers(JsonTypeInfo type)
    {
        if (
            type.Type != typeof(ExternalProviderDefinition)
            && type.Type != typeof(ExternalProviderDriver)
        )
        {
            return;
        }
        foreach (JsonPropertyInfo property in type.Properties)
        {
            if (Added.Contains(property.Name))
            {
                property.ShouldSerialize = (_, value) =>
                    value switch
                    {
                        null => false,
                        ProviderTokenRetention retention => retention
                            != ProviderTokenRetention.None,
                        ImmutableArray<Uri> list => !list.IsDefaultOrEmpty,
                        ExternalClientAuthentication authentication =>
                            authentication
                                != ExternalClientAuthentication.ClientSecretPost,
                        bool flag => flag,
                        _ => true,
                    };
            }
        }
    }
}
