using System.Collections.Immutable;
using Fabricators.Application.Security.OpenIdConnect;

namespace Fabricators.Authentication.OpenIdConnect;

public enum ExternalClientAuthentication
{
    ClientSecretPost,
    ClientSecretBasic,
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

    /// <summary>Explicit host opt-in for internal identity providers; TLS certificate validation remains required.</summary>
    public bool AllowPrivateNetwork { get; init; }
}
