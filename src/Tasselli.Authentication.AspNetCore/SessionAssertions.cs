using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>A P-256 signing key for session assertions, loaded from the host's secret store.</summary>
public sealed record SessionAssertionKey(string KeyId, string PrivateKeyPem)
{
    public override string ToString() => "[session assertion key]";
}

public sealed class SessionAssertionOptions
{
    /// <summary>0 to 4 P-256 keys; the first signs; all are published. KeyId 1..64 of [A-Za-z0-9._-], distinct. With none, only the introspection route answers.</summary>
    public ImmutableArray<SessionAssertionKey> Keys { get; set; } = [];

    /// <summary>Also publishes GET /auth/identity/jwks.</summary>
    public bool PublishKeys { get; set; } = true;
}

/// <summary>
/// The session assertion never authorizes an API call: every API request is
/// still authenticated by the opaque access token and the session row, and
/// authorized by the product inside the API. A BFF may use the assertion for
/// routing, rendering and early rejection only.
/// </summary>
public static class SessionAssertions
{
    /// <summary>
    /// The assertion never authorizes an API call; the BFF uses it for
    /// routing, rendering and early rejection only. Opt-in: issues an ES256
    /// session assertion wherever a session grant is written (browser cookie
    /// {CookiePrefix}context, native "context" member) and lets
    /// MapTasselliSessionContext map context selection, the JWKS and the
    /// introspection route. Requires AddTasselliSessionHttp; uses an
    /// ISessionClaimsSource when registered. Invalid keys fail start.
    /// </summary>
    public static IServiceCollection AddTasselliSessionAssertions(
        this IServiceCollection services,
        Action<SessionAssertionOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.TryAddSingleton(TimeProvider.System);
        services
            .AddOptions<SessionAssertionOptions>()
            .Configure(configure)
            .Validate(
                SessionAssertionSigner.IsValid,
                "Session assertion keys must be 0 to 4 distinct P-256 private keys with valid key ids."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(SessionHttpTransport)),
                "Call AddTasselliSessionHttp with AddTasselliSessionAssertions."
            )
            .ValidateOnStart();
        services.TryAddSingleton<SessionAssertionSigner>();
        services.TryAddScoped<SessionAssertionIssuer>();
        return services;
    }
}

public static partial class IdentityEndpoints
{
    /// <summary>
    /// Maps the session assertion routes under prefix: POST /session-context
    /// (session, CSRF, any restriction refused; body {contextId}, null
    /// clears; ISessionClaimsSource.CanSelectContextAsync false or no source:
    /// 403 AccessDenied), GET /jwks (anonymous, only with PublishKeys) and GET
    /// /session (introspection, any restriction). Same group conventions as
    /// MapTasselliIdentity. Requires AddTasselliIdentity and
    /// AddTasselliSessionAssertions.
    /// </summary>
    public static RouteGroupBuilder MapTasselliSessionContext(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/identity"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        if (
            endpoints.ServiceProvider.GetService<IdentityRegistration>() is null
        )
        {
            throw new InvalidOperationException(
                "Call AddTasselliIdentity before MapTasselliSessionContext."
            );
        }
        SessionAssertionSigner signer =
            endpoints.ServiceProvider.GetService<SessionAssertionSigner>()
            ?? throw new InvalidOperationException(
                "Call AddTasselliSessionAssertions before MapTasselliSessionContext."
            );
        RouteServices.Require(
            endpoints,
            nameof(MapTasselliSessionContext),
            typeof(InteractiveSessionService),
            typeof(SessionHttpTransport),
            typeof(SessionAssertionIssuer)
        );
        RouteGroupBuilder group = endpoints
            .MapGroup(prefix)
            .RequireCors(InteractiveSessionDefaults.IdentityCors)
            .WithTasselliDenials();
        group
            .MapPost(
                "/session-context",
                (
                    HttpContext http,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport,
                    SessionAssertionIssuer issuer
                ) => HandleAsync(http, async () =>
                    {
                        SessionHttpIdentityFeature feature = Feature(http);
                        // An evaluation point: without the gate the route
                        // answers 503 before it reads anything.
                        _ = http.RequireAccessGate();
                        ContextInput input =
                            await SessionEndpoints.ReadAsync<ContextInput>(
                                http
                            );
                        SessionState current = feature.Identity.Session;
                        if (input.ContextId is { } requested)
                        {
                            AuthenticationRules.Text(requested, 128);
                            if (
                                issuer.Claims is not { } claims
                                || !await claims.CanSelectContextAsync(
                                    current.Authentication.Subject,
                                    current.ApplicationId,
                                    requested,
                                    current.Actor?.Subject,
                                    http.RequestAborted
                                )
                            )
                            {
                                throw AuthenticationPolicyEvaluator.Denied();
                            }
                            // The TenantEntry point, once membership is known
                            // and before the selection is stored.
                            await StepUpAccess.RequireEntryAsync(
                                http,
                                feature,
                                requested
                            );
                        }
                        SessionState selected =
                            await sessions.SelectContextAsync(
                                transport.AccessToken(http, feature.Client),
                                feature.Client,
                                input.ContextId,
                                http.RequestAborted
                            );
                        string? assertion = await issuer.IssueAsync(
                            selected,
                            issuer.ExpiresAt(current),
                            http.RequestAborted
                        );
                        if (current.Profile == SessionProfile.Browser)
                        {
                            transport.WriteContext(
                                http,
                                assertion,
                                issuer.ExpiresAt(current),
                                current.Persistent
                            );
                            return Ok(new { contextId = selected.ContextId });
                        }
                        return Ok(
                            new
                            {
                                contextId = selected.ContextId,
                                context = assertion,
                            }
                        );
                    })
            )
            .RequireAuthorization(SessionScheme);
        group
            .MapGet(
                "/session",
                (HttpContext http, SessionAssertionIssuer issuer) =>
                    HandleAsync(http, async () =>
                    {
                        SessionState session = Feature(http).Identity.Session;
                        return Ok(
                            await issuer.IntrospectAsync(
                                session,
                                issuer.ExpiresAt(session),
                                http.RequestAborted
                            )
                        );
                    })
            )
            .RequireAuthorization(SessionScheme)
            .AllowRestrictedSession();
        if (signer.PublishKeys)
        {
            group
                .MapGet("/jwks", (HttpContext http) =>
                {
                    http.Response.Headers.CacheControl = "public, max-age=300";
                    return Results.Text(
                        signer.Jwks,
                        "application/json",
                        Encoding.UTF8
                    );
                })
                .AllowAnonymous();
        }
        return group;
    }

    private sealed record ContextInput(string? ContextId);
}

// Kernel-free ES256 (D-14): ECDsa over SHA-256 with the IEEE P1363 r||s
// signature that JWS uses.
internal sealed class SessionAssertionSigner : IDisposable
{
    private const string P256 = "1.2.840.10045.3.1.7";

    private readonly (string KeyId, ECDsa Key)[] _keys;

    public bool CanSign => _keys.Length > 0;

    public bool PublishKeys { get; }

    /// <summary>The public keys only; never a d member.</summary>
    public string Jwks { get; }

    public SessionAssertionSigner(IOptions<SessionAssertionOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!IsValid(options.Value))
        {
            throw new OptionsValidationException(
                nameof(SessionAssertionOptions),
                typeof(SessionAssertionOptions),
                ["Invalid session assertion keys."]
            );
        }
        _keys =
        [
            .. options.Value.Keys.Select(key =>
                (key.KeyId, Load(key.PrivateKeyPem)!)
            ),
        ];
        PublishKeys = options.Value.PublishKeys;
        Jwks = JsonSerializer.Serialize(
            new
            {
                keys = _keys.Select(item =>
                {
                    ECParameters parameters = item.Key.ExportParameters(false);
                    return new
                    {
                        kty = "EC",
                        crv = "P-256",
                        x = WebEncoders.Base64UrlEncode(parameters.Q.X!),
                        y = WebEncoders.Base64UrlEncode(parameters.Q.Y!),
                        kid = item.KeyId,
                        alg = "ES256",
                        use = "sig",
                    };
                }),
            }
        );
    }

    public static bool IsValid(SessionAssertionOptions options)
    {
        if (
            options is null
            || options.Keys.IsDefault
            || options.Keys.Length > 4
            || options.Keys.Any(key =>
                key is null
                || key.KeyId is not { Length: >= 1 and <= 64 }
                || key.KeyId.Any(value =>
                    !char.IsAsciiLetterOrDigit(value)
                    && value is not ('.' or '_' or '-')
                )
            )
            || options.Keys.Select(key => key.KeyId).Distinct().Count()
                != options.Keys.Length
        )
        {
            return false;
        }
        foreach (SessionAssertionKey key in options.Keys)
        {
            using ECDsa? loaded = Load(key.PrivateKeyPem);
            if (loaded is null)
            {
                return false;
            }
        }
        return true;
    }

    public string Sign(ReadOnlySpan<byte> payload)
    {
        (string keyId, ECDsa key) = _keys[0];
        string header = WebEncoders.Base64UrlEncode(
            JsonSerializer.SerializeToUtf8Bytes(
                new
                {
                    alg = "ES256",
                    typ = "tasselli-session+jwt",
                    kid = keyId,
                }
            )
        );
        string input = header + "." + WebEncoders.Base64UrlEncode(payload);
        byte[] signature = key.SignData(
            Encoding.ASCII.GetBytes(input),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation
        );
        return input + "." + WebEncoders.Base64UrlEncode(signature);
    }

    public void Dispose()
    {
        foreach ((_, ECDsa key) in _keys)
        {
            key.Dispose();
        }
    }

    // A named P-256 private key, checked by curve OID, not by key size.
    private static ECDsa? Load(string pem)
    {
        if (string.IsNullOrWhiteSpace(pem) || pem.Length > 8192)
        {
            return null;
        }
        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(pem);
            ECParameters parameters = key.ExportParameters(true);
            if (
                parameters.Curve.IsNamed
                && (
                    parameters.Curve.Oid.Value == P256
                    || parameters.Curve.Oid.FriendlyName
                        is "nistP256"
                            or "ECDSA_P256"
                            or "secp256r1"
                )
                && parameters.D is { Length: 32 }
            )
            {
                return key;
            }
        }
        catch (Exception error)
            when (error is ArgumentException or CryptographicException) { }
        key.Dispose();
        return null;
    }
}

/// <summary>Builds the assertion payload for one grant or session; scoped.</summary>
internal sealed class SessionAssertionIssuer(
    SessionAssertionSigner signer,
    IOptions<StrongAuthenticationOptions> strong,
    IOptions<InteractiveSessionOptions> sessions,
    InteractiveSessionService service,
    TimeProvider clock,
    IEnumerable<ISessionClaimsSource> claims
)
{
    // Cookie name plus value must stay under the 4,096-byte browser limit;
    // a larger cookie is dropped silently.
    internal const int MaximumLength = 3800;

    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Skipped =
        Telemetry.CreateCounter<long>(
            "tasselli.session_assertions.skipped",
            description: "Session assertions not issued (oversize or claims source failure); the grant was still written."
        );

    public ISessionClaimsSource? Claims { get; } = claims.LastOrDefault();

    public bool PublishKeys => signer.PublishKeys;

    public string Jwks => signer.Jwks;

    /// <summary>
    /// The grant's session with a context selection the product no longer
    /// allows cleared from the row (refresh re-check). A port failure keeps
    /// the selection and reports it as unconfirmed.
    /// </summary>
    public async Task<(SessionState Session, bool Confirmed)> CurrentAsync(
        SessionGrant grant,
        CancellationToken cancellationToken
    )
    {
        SessionState session = grant.Session;
        if (session.ContextId is not { } contextId)
        {
            return (session, true);
        }
        bool allowed;
        try
        {
            allowed =
                Claims is not null
                && await Claims.CanSelectContextAsync(
                    session.Authentication.Subject,
                    session.ApplicationId,
                    contextId,
                    session.Actor?.Subject,
                    cancellationToken
                );
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return (session, false);
        }
        if (allowed)
        {
            return (session, true);
        }
        await service.ClearContextAsync(
            session,
            new(session.Profile, session.ClientId, grant.Binding),
            cancellationToken
        );
        return (session with { ContextId = null }, true);
    }

    /// <summary>The compact JWS, or null when there is no key, the claims source failed or the encoded value exceeds 3,800 bytes.</summary>
    public async Task<string?> IssueAsync(
        SessionState session,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken
    )
    {
        if (!signer.CanSign)
        {
            return null;
        }
        string assertion;
        // Cookies may already be written: a bad claim must not fail the
        // response, only skip the assertion.
        try
        {
            assertion = signer.Sign(
                Payload(
                    session,
                    expiresAt,
                    await ProductAsync(session, cancellationToken)
                )
            );
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            Skipped.Add(
                1,
                new KeyValuePair<string, object?>("reason", "claims")
            );
            return null;
        }
        if (assertion.Length > MaximumLength)
        {
            Skipped.Add(1, new KeyValuePair<string, object?>("reason", "size"));
            return null;
        }
        return assertion;
    }

    /// <summary>The assertion payload as JSON plus expiresAt, for the introspection route.</summary>
    public async Task<JsonElement> IntrospectAsync(
        SessionState session,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken
    )
    {
        JsonElement? product;
        try
        {
            product = await ProductAsync(session, cancellationToken);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            // The fallback still answers, without product claims.
            Skipped.Add(
                1,
                new KeyValuePair<string, object?>("reason", "claims")
            );
            product = null;
        }
        byte[] payload = Payload(
            session,
            expiresAt,
            product,
            introspection: true
        );
        using var document = JsonDocument.Parse(payload);
        return document.RootElement.Clone();
    }

    /// <summary>The access token expiry; when unknown, now plus AccessLifetime, never past the session's absolute expiry.</summary>
    public DateTimeOffset ExpiresAt(SessionState session)
    {
        if (session.TokenExpiresAt is { } token)
        {
            return token;
        }
        DateTimeOffset access =
            clock.GetUtcNow() + sessions.Value.AccessLifetime;
        return access < session.AbsoluteExpiresAt
            ? access
            : session.AbsoluteExpiresAt;
    }

    // Cloned, so a product document disposed later cannot break the write;
    // an undefined element is a product bug and counts as a failure.
    private async Task<JsonElement?> ProductAsync(
        SessionState session,
        CancellationToken cancellationToken
    )
    {
        if (Claims is null)
        {
            return null;
        }
        JsonElement? product = (
            await Claims.GetAsync(
                new(
                    session.Authentication.Subject,
                    session.ApplicationId,
                    session.Id
                )
                {
                    ContextId = session.ContextId,
                    Actor = session.Actor?.Subject,
                },
                cancellationToken
            )
        )?.Product;
        return product is not { } value ? null
            : value.ValueKind == JsonValueKind.Undefined
                ? throw new InvalidOperationException(
                    "Session claims must be a JSON value."
                )
            : value.Clone();
    }

    private byte[] Payload(
        SessionState session,
        DateTimeOffset expiresAt,
        JsonElement? product,
        bool introspection = false
    )
    {
        SessionAuthentication login = session.Authentication;
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteString("iss", strong.Value.Issuer);
            json.WriteString("aud", sessions.Value.ApplicationId);
            json.WriteString(
                "sub",
                AuthenticationRules.UserId(login.Subject.UserId)
            );
            // Not "ath": RFC 9449 uses it for the DPoP access-token hash.
            json.WriteString("auth", login.Subject.Authority);
            json.WriteString("sid", session.Id.ToString("D"));
            json.WriteNumber("iat", clock.GetUtcNow().ToUnixTimeSeconds());
            json.WriteNumber("exp", expiresAt.ToUnixTimeSeconds());
            json.WriteString("asr", Name(login.Assurance));
            json.WriteNumber("aat", login.AuthenticatedAt.ToUnixTimeSeconds());
            if (session.Restriction is { } restriction)
            {
                json.WriteString("rst", Name(restriction.Kind));
            }
            if (session.ContextId is { } context)
            {
                json.WriteString("ctx", context);
            }
            if (session.Actor is { } actor)
            {
                json.WriteStartObject("act");
                json.WriteString(
                    "sub",
                    AuthenticationRules.UserId(actor.Subject.UserId)
                );
                json.WriteEndObject();
            }
            if (product is { } claims)
            {
                json.WritePropertyName("prd");
                claims.WriteTo(json);
            }
            if (introspection)
            {
                json.WriteString("expiresAt", expiresAt);
            }
            json.WriteEndObject();
        }
        return buffer.ToArray();
    }

    private static string Name<TEnum>(TEnum value)
        where TEnum : struct, Enum =>
        JsonNamingPolicy.CamelCase.ConvertName(value.ToString());
}
