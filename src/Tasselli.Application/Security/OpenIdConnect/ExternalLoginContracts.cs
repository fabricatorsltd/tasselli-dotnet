using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace Tasselli.Application.Security.OpenIdConnect;

public enum ExternalLoginProtocol
{
    OpenIdConnect,
    OAuth2,
}

/// <summary>Server-owned scope; an empty tenant identifies host-wide configuration.</summary>
public sealed record ExternalProviderKey(string TenantId, string ProviderId);

/// <summary>Immutable configuration identity, also used by the product's external-account key.</summary>
public sealed record ExternalProviderBinding(
    ExternalProviderKey Key,
    string DriverId,
    string ClientNamespace,
    string Revision,
    string Fingerprint
);

/// <summary>
/// The stable account namespace of a runtime provider: protocol, trusted driver,
/// tenant, provider and client namespace. It has no revision or fingerprint, so
/// configuration and secret rotation keep existing links; recreating the client
/// namespace starts a new one. Accounts are keyed by this namespace, the issuer
/// and the stable subject, never by email.
/// </summary>
public sealed record ExternalAccountNamespace(
    ExternalLoginProtocol Protocol,
    string DriverId,
    string TenantId,
    string ProviderId,
    string ClientNamespace
)
{
    private const string LinkPrefix = "external.";

    /// <summary>
    /// The namespace as one OidcExternalIdentity.ProviderId: "external." and the
    /// unpadded base64url SHA-256 of the five parts, 52 characters. A fixed
    /// provider id cannot contain '.', so the two never collide.
    /// </summary>
    [JsonIgnore]
    public string LinkProviderId
    {
        get
        {
            // Frozen: a stored account key. The protocol is a fixed label and
            // each part is a 4-byte big-endian length and its UTF-8 bytes.
            string protocol = Protocol switch
            {
                ExternalLoginProtocol.OpenIdConnect => "oidc",
                ExternalLoginProtocol.OAuth2 => "oauth2",
                _ => throw new InvalidOperationException(
                    "Invalid external login protocol."
                ),
            };
            using var canonical = new MemoryStream();
            Span<byte> length = stackalloc byte[4];
            foreach (
                string part in new[]
                {
                    protocol,
                    DriverId,
                    TenantId,
                    ProviderId,
                    ClientNamespace,
                }
            )
            {
                byte[] bytes = Encoding.UTF8.GetBytes(
                    part
                        ?? throw new InvalidOperationException(
                            "Invalid external account namespace."
                        )
                );
                BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
                canonical.Write(length);
                canonical.Write(bytes);
            }
            return LinkPrefix
                + Convert
                    .ToBase64String(SHA256.HashData(canonical.ToArray()))
                    .TrimEnd('=')
                    .Replace('+', '-')
                    .Replace('/', '_');
        }
    }

    /// <summary>The namespace of a bound runtime provider.</summary>
    public static ExternalAccountNamespace Of(
        ExternalLoginProtocol protocol,
        ExternalProviderBinding provider
    )
    {
        ArgumentNullException.ThrowIfNull(provider);
        return new(
            protocol,
            provider.DriverId,
            provider.Key.TenantId,
            provider.Key.ProviderId,
            provider.ClientNamespace
        );
    }

    public override string ToString() => "[external account namespace]";
}

/// <summary>
/// Whether a runtime provider namespace may still complete a login: rechecked
/// when Tasselli issues the session and when a registration handle is looked at
/// or redeemed, so a provider disabled after its callback cannot finish.
/// AddTasselliExternalProviders registers one over IExternalProviderSource.
/// </summary>
public interface IExternalAccountAdmission
{
    Task<bool> IsActiveAsync(
        ExternalAccountNamespace account,
        CancellationToken cancellationToken
    );
}

public sealed record ExternalLoginIntent(
    string Id,
    ExternalProviderBinding Provider,
    string BrowserBindingHash,
    OidcLoginContext Context,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[external login intent]";
}

/// <summary>Validated provider identity. OAuth API data is not a signed OIDC claim or MFA proof.</summary>
public sealed record ExternalLoginIdentity(
    ExternalLoginProtocol Protocol,
    string Issuer,
    string Subject,
    string? Email = null,
    bool EmailVerified = false,
    string? DisplayName = null,
    Uri? PictureUrl = null,
    DateTimeOffset? ProviderAuthenticatedAt = null
)
{
    /// <summary>Optional signed xms_edov claim, null when absent; meaningful only for a Microsoft issuer, never account authority.</summary>
    public bool? EmailDomainOwnerVerified { get; init; }

    /// <summary>Optional signed is_private_email claim, null when absent; meaningful only for an Apple issuer, never account authority.</summary>
    public bool? IsPrivateEmail { get; init; }

    public override string ToString() => "[external login identity]";
}

public sealed record ValidatedExternalLogin(
    ExternalLoginIntent Intent,
    ExternalLoginIdentity Identity,
    DateTimeOffset VerifiedAt
)
{
    public override string ToString() => "[validated external login]";
}

/// <summary>Durable, bounded and shared across instances. No in-memory production fallback.</summary>
public interface IExternalLoginIntentStore
{
    Task CreateAsync(
        ExternalLoginIntent intent,
        CancellationToken cancellationToken
    );

    /// <summary>Atomically match provider, browser binding, UTC lifetime and unused state before consumption.</summary>
    Task<ExternalLoginIntent?> TryConsumeAsync(
        string intentId,
        ExternalProviderBinding provider,
        string browserBindingHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );
}

public interface IExternalLoginCompletion
{
    /// <summary>
    /// Recheck current tenant/user/link/action admission. The context is supplied
    /// by trusted product code after CSRF and, for linking, fresh authentication.
    /// Reauthentication must also check the current session and existing link.
    /// </summary>
    Task AuthorizeAsync(
        ExternalProviderBinding provider,
        OidcLoginContext context,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Atomically recheck provider enablement/revision and current admission with
    /// local completion/audit. Key accounts by protocol/driver/tenant/provider/client namespace,
    /// issuer and stable subject, never matching email. Issue the existing local
    /// session/MFA handoff; provider tokens and amr/acr are not local assurance.
    /// Failure requires a new intent. Persistence and the administrative UI belong
    /// to the consumer, including serialization against disable/rotation races.
    /// </summary>
    Task CompleteAsync(
        ValidatedExternalLogin login,
        CancellationToken cancellationToken
    );
}
