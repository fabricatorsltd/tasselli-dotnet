using System.Collections.Immutable;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

public enum ExternalClientAuthentication
{
    ClientSecretPost,
    ClientSecretBasic,

    /// <summary>No client authentication, only for ExternalProviderDriver.RevocationAuthentication; the token endpoint always authenticates.</summary>
    None,
}

/// <summary>Trusted startup policy. Runtime data cannot register drivers, code, or outbound origins.</summary>
public sealed record ExternalProviderDriver(
    string Id,
    ExternalLoginProtocol Protocol
)
{
    public ImmutableArray<string> DefaultScopes { get; init; } =
        Protocol == ExternalLoginProtocol.OpenIdConnect
            ? ["openid", "email"]
            : [];
    public ExternalClientAuthentication ClientAuthentication { get; init; }

    /// <summary>
    /// Lets a definition of this driver turn PKCE off, for an OpenID Connect provider that
    /// refuses it; the nonce of the ID token then ties the code to the browser. OAuth 2 has
    /// no nonce: AddTasselliExternalProviders refuses it there.
    /// </summary>
    public bool AllowPkceDisabled { get; init; }

    public bool SupportsReauthentication { get; init; }

    /// <summary>Exact OAuth endpoints trusted to establish the signing-in user's identity.</summary>
    public ImmutableArray<Uri> AuthorizationEndpoints { get; init; } = [];
    public ImmutableArray<Uri> TokenEndpoints { get; init; } = [];
    public ImmutableArray<Uri> UserInfoEndpoints { get; init; } = [];
    public ImmutableArray<Uri> AuthorizationOrigins { get; init; } = [];
    public ImmutableArray<Uri> MetadataOrigins { get; init; } = [];
    public ImmutableArray<Uri> KeyOrigins { get; init; } = [];
    public ImmutableArray<Uri> TokenOrigins { get; init; } = [];
    public ImmutableArray<Uri> UserInfoOrigins { get; init; } = [];

    /// <summary>
    /// Which provider tokens the registered IProviderTokenSinks
    /// receive after a completed login or link of a provider of this driver.
    /// None (default) discards them. Any other value needs at least one
    /// IProviderTokenSink.
    /// </summary>
    public ProviderTokenRetention TokenRetention { get; init; }

    /// <summary>The exact revocation endpoints the built-in RFC 7009 strategy may call; the discovered or defined revocation endpoint must equal one of them.</summary>
    public ImmutableArray<Uri> RevocationEndpoints { get; init; } = [];

    /// <summary>The HTTPS origins of revocation requests. A driver that lists only origins needs a keyed IProviderTokenRevocationAdapter.</summary>
    public ImmutableArray<Uri> RevocationOrigins { get; init; } = [];

    /// <summary>How the RFC 7009 strategy authenticates; ClientSecretPost by default, None sends the token alone.</summary>
    public ExternalClientAuthentication RevocationAuthentication { get; init; }

    /// <summary>Starts a driver with token retention and no way to revoke, with a warning, instead of failing.</summary>
    public bool AllowUnrevocableRetention { get; init; }

    /// <summary>Explicit host opt-in for internal identity providers; TLS certificate validation remains required.</summary>
    public bool AllowPrivateNetwork { get; init; }
}
