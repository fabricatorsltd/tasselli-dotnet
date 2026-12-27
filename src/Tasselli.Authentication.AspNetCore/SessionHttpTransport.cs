using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

public enum NativePlatform
{
    Ios,
    Android,
}

public sealed record NativeSessionClient(
    string Id,
    NativePlatform Platform,
    string ApplicationId,
    string[] CertificateFingerprints,
    string[] WebViewOrigins
);

public sealed record SessionClientInformation(
    string? DeviceName = null,
    string? ClientVersion = null,
    ClientReportedLocation? Location = null
)
{
    public override string ToString() => "[client login information]";
}

public sealed class SessionHttpOptions
{
    public string[] BrowserOrigins { get; set; } = [];
    public NativeSessionClient[] NativeClients { get; set; } = [];
    public string CookiePrefix { get; set; } = "__Host-tasselli-";
    public TimeSpan ContextLifetime { get; set; } = TimeSpan.FromDays(30);
    public TimeSpan CsrfLifetime { get; set; } = TimeSpan.FromMinutes(30);
    public bool CaptureUserAgent { get; set; }
    public bool CaptureIpAddress { get; set; }
    public bool CaptureDeviceInformation { get; set; }
    public bool CaptureClientLocation { get; set; }
    public Func<HttpContext, string?>? ClientIpResolver { get; set; }

    public bool IsValid() =>
        BrowserOrigins is { Length: > 0 and <= 10 }
        && BrowserOrigins.All(IsHttpsOrigin)
        && NativeClients is { Length: <= 20 }
        && NativeClients.All(client =>
            client is not null
            && !string.IsNullOrWhiteSpace(client.Id)
            && client.Id.Length <= 128
            && Enum.IsDefined(client.Platform)
            && ValidApplication(client)
            && client.WebViewOrigins is { Length: <= 10 }
            && client.WebViewOrigins.All(IsWebViewOrigin)
        )
        && NativeClients
            .Select(client => client.Id)
            .Distinct(StringComparer.Ordinal)
            .Count() == NativeClients.Length
        && CookiePrefix is { Length: >= 8 and <= 80 }
        && CookiePrefix.StartsWith("__Host-", StringComparison.Ordinal)
        && CookiePrefix.All(value =>
            char.IsAsciiLetterOrDigit(value) || value is '-' or '_'
        )
        && ContextLifetime >= TimeSpan.FromMinutes(1)
        && ContextLifetime <= TimeSpan.FromDays(90)
        && CsrfLifetime >= TimeSpan.FromMinutes(1)
        && CsrfLifetime <= TimeSpan.FromHours(1);

    public static bool IsHttpsOrigin(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
        && uri.Scheme == "https"
        && uri.UserInfo.Length == 0
        && uri.AbsolutePath == "/"
        && uri.Query.Length == 0
        && uri.Fragment.Length == 0
        && value == uri.GetLeftPart(UriPartial.Authority);

    private static bool ValidApplication(NativeSessionClient client) =>
        !string.IsNullOrWhiteSpace(client.ApplicationId)
        && client.ApplicationId.Length <= 200
        && client.ApplicationId.All(value =>
            char.IsAsciiLetterOrDigit(value) || value is '.' or '-' or '_'
        )
        && client.ApplicationId.Contains('.', StringComparison.Ordinal)
        && client.CertificateFingerprints is not null
        && (
            client.Platform == NativePlatform.Ios
                ? client.CertificateFingerprints.Length == 0
                : client.CertificateFingerprints is { Length: > 0 and <= 5 }
                    && client.CertificateFingerprints.All(value =>
                        value.Length == 95
                        && value.Split(':') is { Length: 32 } parts
                        && parts.All(part =>
                            part.Length == 2 && part.All(Uri.IsHexDigit)
                        )
                    )
        );

    private static bool IsWebViewOrigin(string value) =>
        IsHttpsOrigin(value)
        || Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
            && uri.Host == "localhost"
            && uri.UserInfo.Length == 0
            && uri.Scheme is "capacitor" or "ionic" or "http"
            && uri.AbsolutePath is "" or "/"
            && uri.Query.Length == 0
            && uri.Fragment.Length == 0
            && value.TrimEnd('/') == value;
}

/// <summary>Signed client binding and synchronizer CSRF tokens; no client identity is inferred from headers.</summary>
public sealed class SessionHttpTransport(
    IAuthenticationStateProtector protector,
    IOptions<SessionHttpOptions> settings,
    IOptions<InteractiveSessionOptions> sessionSettings,
    TimeProvider clock
)
{
    public const string BindingHeader = "X-Session-Binding";
    public const string CsrfHeader = "X-Session-CSRF";

    /// <summary>RFC 0002: the header that presents the remembered factor secret on a primary login on any profile; a native client keeps the secret next to its refresh token and the Kit BFF keeps it in a cookie of its own and never gives it to the browser script.</summary>
    public const string RememberedFactorHeader = "X-Tasselli-Remembered-Factor";

    // The no-store of a session, a string of its own: the recorder of
    // Idempotency-Key tells it from one that the endpoint sets.
    internal static readonly string NoStore = new("no-store".AsSpan());

    private readonly SessionHttpOptions _options = settings.Value.IsValid()
        ? settings.Value
        : throw new InvalidOperationException(
            "Invalid session HTTP configuration."
        );

    public string AccessCookie => _options.CookiePrefix + "access";
    public string RefreshCookie => _options.CookiePrefix + "refresh";
    public string BindingCookie => _options.CookiePrefix + "client";

    /// <summary>The Tasselli OIDC login outcome between the provider callback and the finish route.</summary>
    public string ContinuationCookie => _options.CookiePrefix + "continuation";

    /// <summary>The remembered factor secret of the browser profile, set only with RememberedFactor. HttpOnly, Secure and SameSite=Strict, host-only through the prefix, with a Max-Age equal to what is left of the grant; it outlives a sign-out on purpose.</summary>
    public string RememberedFactorCookie => _options.CookiePrefix + "rf";

    /// <summary>The session assertion; written only with AddTasselliSessionAssertions.</summary>
    public string ContextCookie => _options.CookiePrefix + "context";

    public IReadOnlyList<NativeSessionClient> NativeClients =>
        _options.NativeClients;

    // The provider reauthentication handoff, set on the callback like the
    // login outcome and read once by POST /reauthentication/external/complete.
    internal string ReauthenticationCookie =>
        _options.CookiePrefix + "reauthentication";

    public SessionClient BeginBrowser(HttpContext context)
    {
        RequireHttps(context);
        RequireBrowserOrigin(context, mutation: false);
        string? current = Cookie(context, BindingCookie);
        if (current is not null)
        {
            try
            {
                return ReadClient(context, SessionProfile.Browser);
            }
            catch (StrongAuthenticationException) { }
        }
        var client = new SessionClient(
            SessionProfile.Browser,
            "browser",
            AuthenticationRules.Token()
        );
        context.Response.Cookies.Append(
            BindingCookie,
            SealClient(client, clock.GetUtcNow() + _options.ContextLifetime),
            CookieOptions(clock.GetUtcNow() + _options.ContextLifetime)
        );
        return client;
    }

    public string BeginNative(HttpContext context, string clientId)
    {
        RequireHttps(context);
        RequireNoCookies(context);
        NativeSessionClient client = Native(clientId);
        RequireNativeOrigin(context, client);
        return SealClient(
            new(SessionProfile.Native, client.Id, AuthenticationRules.Token()),
            clock.GetUtcNow() + _options.ContextLifetime
        );
    }

    public SessionClient ReadCurrent(HttpContext context) =>
        ReadClient(
            context,
            context.Request.Headers.ContainsKey(BindingHeader)
                ? SessionProfile.Native
                : SessionProfile.Browser
        );

    public SessionClient ReadClient(HttpContext context, SessionProfile profile)
    {
        RequireHttps(context);
        string? token;
        if (profile == SessionProfile.Native)
        {
            RequireNoCookies(context);
            token = Header(context, BindingHeader);
        }
        else
        {
            if (
                context.Request.Headers.ContainsKey(BindingHeader)
                || context.Request.Headers.ContainsKey("Authorization")
            )
            {
                throw Denied();
            }
            token = Cookie(context, BindingCookie);
        }
        ClientEnvelope envelope = Unseal<ClientEnvelope>("client", token);
        if (
            envelope.Profile != profile
            || envelope.Application != sessionSettings.Value.ApplicationId
            || envelope.Authority != sessionSettings.Value.Authority
            || envelope.CreatedAt > clock.GetUtcNow()
            || envelope.ExpiresAt <= clock.GetUtcNow()
        )
        {
            throw Denied();
        }
        if (profile == SessionProfile.Native)
        {
            RequireNativeOrigin(context, Native(envelope.ClientId));
        }
        else
        {
            RequireBrowserOrigin(context, mutation: false);
        }
        return new(profile, envelope.ClientId, envelope.Binding);
    }

    public string CreateCsrf(SessionClient client) =>
        Seal(
            "csrf",
            new CsrfEnvelope(
                AuthenticationRules.Hash(client.Binding),
                clock.GetUtcNow(),
                clock.GetUtcNow() + _options.CsrfLifetime
            )
        );

    public void ValidateBrowserWrite(HttpContext context, SessionClient client)
    {
        RequireBrowserOrigin(context, mutation: true);
        CsrfEnvelope csrf = Unseal<CsrfEnvelope>(
            "csrf",
            Header(context, CsrfHeader)
        );
        if (
            client.Profile != SessionProfile.Browser
            || csrf.BindingHash != AuthenticationRules.Hash(client.Binding)
            || csrf.CreatedAt > clock.GetUtcNow()
            || csrf.ExpiresAt <= clock.GetUtcNow()
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.CsrfRejected"
            );
        }
    }

    public string WriteGrant(HttpContext context, SessionGrant grant)
    {
        var client = new SessionClient(
            grant.Session.Profile,
            grant.Session.ClientId,
            grant.Binding
        );
        string binding = SealClient(client, grant.Session.AbsoluteExpiresAt);
        if (client.Profile == SessionProfile.Browser)
        {
            // A transient session gets browser-session cookies, on login and
            // on every refresh; the sealed values keep their own expiry.
            bool persistent = grant.Session.Persistent;
            context.Response.Cookies.Append(
                AccessCookie,
                grant.AccessToken,
                CookieOptions(persistent ? grant.AccessExpiresAt : null)
            );
            context.Response.Cookies.Append(
                RefreshCookie,
                grant.RefreshToken,
                CookieOptions(persistent ? grant.RefreshExpiresAt : null)
            );
            context.Response.Cookies.Append(
                BindingCookie,
                binding,
                CookieOptions(
                    persistent ? grant.Session.AbsoluteExpiresAt : null
                )
            );
        }
        return binding;
    }

    public void ClearBrowser(HttpContext context)
    {
        foreach (
            string name in new[] { AccessCookie, RefreshCookie, BindingCookie }
        )
        {
            context.Response.Cookies.Delete(
                name,
                CookieOptions(clock.GetUtcNow())
            );
        }
    }

    public string AccessToken(HttpContext context, SessionClient client)
    {
        if (client.Profile == SessionProfile.Browser)
        {
            return Cookie(context, AccessCookie) ?? throw Denied();
        }
        string header = Header(context, "Authorization") ?? throw Denied();
        if (
            !header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            || header.Length != 50
        )
        {
            throw Denied();
        }
        return header[7..];
    }

    public string BrowserRefreshToken(HttpContext context) =>
        Cookie(context, RefreshCookie) ?? throw Denied();

    public SessionLoginInformation? ReadLoginInformation(
        HttpContext context,
        SessionClientInformation? information
    )
    {
        if (
            information is not null
            && (
                !_options.CaptureDeviceInformation
                    && (
                        information.DeviceName is not null
                        || information.ClientVersion is not null
                    )
                || !_options.CaptureClientLocation
                    && information.Location is not null
            )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidLoginInformation"
            );
        }
        string? ip = _options.CaptureIpAddress
            ? _options.ClientIpResolver is { } resolver
                ? resolver(context)
                : context.Connection.RemoteIpAddress?.ToString()
            : null;
        var value = new SessionLoginInformation(
            _options.CaptureUserAgent ? Header(context, "User-Agent") : null,
            ip,
            information?.DeviceName,
            information?.ClientVersion,
            information?.Location
        );
        SessionRules.ValidateLoginInformation(value, clock.GetUtcNow());
        return value == new SessionLoginInformation() ? null : value;
    }

    public bool IsPasskeyOriginAllowed(
        HttpContext context,
        string origin,
        IReadOnlyCollection<string> webOrigins
    )
    {
        SessionClient client = ReadCurrent(context);
        if (client.Profile == SessionProfile.Browser)
        {
            return webOrigins.Contains(origin, StringComparer.Ordinal);
        }
        NativeSessionClient native = Native(client.ClientId);
        return native.Platform == NativePlatform.Ios
            ? webOrigins.Contains(origin, StringComparer.Ordinal)
            : native.CertificateFingerprints.Any(fingerprint =>
                origin
                == "android:apk-key-hash:"
                    + Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlEncode(
                        Convert.FromHexString(
                            fingerprint.Replace(
                                ":",
                                "",
                                StringComparison.Ordinal
                            )
                        )
                    )
            );
    }

    internal bool IsBrowserSession(HttpContext context) =>
        ReadCurrent(context).Profile == SessionProfile.Browser;

    /// <summary>The remembered factor secret a primary login request presents: the cookie of the browser profile or the X-Tasselli-Remembered-Factor header of any profile. A header and a cookie that differ, a value that is not a secret and a repeated header or cookie all present nothing, and never an error, so a client that sends garbage logs in as one that sends none.</summary>
    internal string? ReadRememberedFactor(HttpContext context)
    {
        bool header = context.Request.Headers.TryGetValue(
            RememberedFactorHeader,
            out Microsoft.Extensions.Primitives.StringValues values
        );
        string? fromHeader = header && values.Count == 1 ? values[0] : null;
        string? fromCookie = null;
        bool cookie = false;
        if (
            context.Request.Cookies.TryGetValue(
                RememberedFactorCookie,
                out string? value
            )
        )
        {
            cookie = true;
            fromCookie =
                context
                    .Request.Headers.Cookie.ToString()
                    .Split(';')
                    .Count(item =>
                        item.TrimStart()
                            .StartsWith(
                                RememberedFactorCookie + "=",
                                StringComparison.Ordinal
                            )
                    ) == 1
                    ? value
                    : null;
        }
        if (header && (values.Count != 1 || fromHeader is null))
        {
            return null;
        }
        if (cookie && fromCookie is null)
        {
            return null;
        }
        if (fromHeader is not null && fromCookie is not null)
        {
            return string.Equals(
                fromHeader,
                fromCookie,
                StringComparison.Ordinal
            )
                ? RememberedFactorAccess.Shaped(fromHeader)
                : null;
        }
        return RememberedFactorAccess.Shaped(fromHeader ?? fromCookie);
    }

    internal bool HasRememberedFactorCookie(HttpContext context) =>
        context.Request.Cookies.ContainsKey(RememberedFactorCookie);

    // The secret of a grant a login issued, for the browser profile. Strict:
    // it never rides a cross-site navigation, so the grant is read on the
    // same-site request of each login.
    internal void WriteRememberedFactor(
        HttpContext context,
        string secret,
        DateTimeOffset expiresAt
    )
    {
        TimeSpan left = expiresAt - clock.GetUtcNow();
        if (left <= TimeSpan.Zero)
        {
            return;
        }
        CookieOptions options = RememberedCookieOptions();
        options.MaxAge = left;
        context.Response.Cookies.Append(
            RememberedFactorCookie,
            secret,
            options
        );
    }

    internal void ClearRememberedFactor(HttpContext context)
    {
        CookieOptions options = RememberedCookieOptions();
        options.Expires = clock.GetUtcNow();
        context.Response.Cookies.Delete(RememberedFactorCookie, options);
    }

    // The assertion cookie follows the session's cookie mode; null deletes
    // it, so a BFF never keeps an older ctx or prd.
    internal void WriteContext(
        HttpContext context,
        string? assertion,
        DateTimeOffset expiresAt,
        bool persistent
    )
    {
        if (assertion is null)
        {
            context.Response.Cookies.Delete(
                ContextCookie,
                CookieOptions(clock.GetUtcNow())
            );
            return;
        }
        context.Response.Cookies.Append(
            ContextCookie,
            assertion,
            CookieOptions(persistent ? expiresAt : null)
        );
    }

    // Set on the OIDC callback response, which may answer a cross-site form
    // POST: setting a Lax cookie there is allowed, only sending one is not.
    internal void WriteOidcOutcome(HttpContext context, OidcOutcome outcome) =>
        context.Response.Cookies.Append(
            ContinuationCookie,
            Seal("oidc-outcome", outcome),
            CookieOptions(outcome.ExpiresAt)
        );

    // Null when the cookie is missing, unreadable or expired.
    internal OidcOutcome? ReadOidcOutcome(HttpContext context)
    {
        try
        {
            OidcOutcome outcome = Unseal<OidcOutcome>(
                "oidc-outcome",
                Cookie(context, ContinuationCookie)
            );
            DateTimeOffset now = clock.GetUtcNow();
            return outcome.CreatedAt <= now && outcome.ExpiresAt > now
                ? outcome
                : null;
        }
        catch (StrongAuthenticationException)
        {
            return null;
        }
    }

    internal void ClearOidcOutcome(HttpContext context) =>
        context.Response.Cookies.Delete(
            ContinuationCookie,
            CookieOptions(clock.GetUtcNow())
        );

    internal void WriteReauthentication(
        HttpContext context,
        ReauthenticationHandoff handoff
    ) =>
        context.Response.Cookies.Append(
            ReauthenticationCookie,
            Seal("reauthentication", handoff),
            CookieOptions(handoff.ExpiresAt)
        );

    // Null when the cookie is missing, unreadable or expired.
    internal ReauthenticationHandoff? ReadReauthentication(HttpContext context)
    {
        try
        {
            ReauthenticationHandoff handoff = Unseal<ReauthenticationHandoff>(
                "reauthentication",
                Cookie(context, ReauthenticationCookie)
            );
            DateTimeOffset now = clock.GetUtcNow();
            return handoff.CreatedAt <= now && handoff.ExpiresAt > now
                ? handoff
                : null;
        }
        catch (StrongAuthenticationException)
        {
            return null;
        }
    }

    internal void ClearReauthentication(HttpContext context) =>
        context.Response.Cookies.Delete(
            ReauthenticationCookie,
            CookieOptions(clock.GetUtcNow())
        );

    private string SealClient(SessionClient client, DateTimeOffset expiresAt) =>
        Seal(
            "client",
            new ClientEnvelope(
                sessionSettings.Value.Authority,
                sessionSettings.Value.ApplicationId,
                client.Profile,
                client.ClientId,
                client.Binding,
                clock.GetUtcNow(),
                expiresAt
            )
        );

    private string Seal<T>(string purpose, T value) =>
        protector.Protect(
            "http-session:" + purpose,
            JsonSerializer.Serialize(value)
        );

    private T Unseal<T>(string purpose, string? value)
    {
        if (value is null || value.Length > 8192)
        {
            throw Denied();
        }
        try
        {
            return JsonSerializer.Deserialize<T>(
                protector.Unprotect("http-session:" + purpose, value)
            ) ?? throw Denied();
        }
        catch (Exception error)
            when (error
                    is CryptographicException
                        or JsonException
                        or FormatException
            )
        {
            throw Denied();
        }
    }

    private NativeSessionClient Native(string id) =>
        _options.NativeClients.SingleOrDefault(client => client.Id == id)
        ?? throw Denied();

    private void RequireBrowserOrigin(HttpContext context, bool mutation)
    {
        string? origin = Header(context, "Origin");
        if (
            origin is not null
                && !_options.BrowserOrigins.Contains(
                    origin,
                    StringComparer.Ordinal
                )
            || mutation && origin is null
            || context.Request.Headers["Sec-Fetch-Site"] == "cross-site"
        )
        {
            throw Denied();
        }
    }

    private static void RequireNativeOrigin(
        HttpContext context,
        NativeSessionClient client
    )
    {
        string? origin = Header(context, "Origin");
        if (
            origin is not null
            && !client.WebViewOrigins.Contains(origin, StringComparer.Ordinal)
        )
        {
            throw Denied();
        }
    }

    private static string? Header(HttpContext context, string name)
    {
        if (
            !context.Request.Headers.TryGetValue(
                name,
                out Microsoft.Extensions.Primitives.StringValues value
            )
        )
        {
            return null;
        }
        if (value.Count != 1 || value[0] is not { Length: > 0 and <= 8192 })
        {
            throw Denied();
        }
        return value[0];
    }

    private static string? Cookie(HttpContext context, string name)
    {
        // Read from the header by the exact name: Request.Cookies compares
        // names without their case.
        string? found = null;
        foreach (string? header in context.Request.Headers.Cookie)
        {
            foreach (string item in (header ?? "").Split(';'))
            {
                string pair = item.Trim(' ', '\t');
                int end = pair.IndexOf('=', StringComparison.Ordinal);
                if (
                    end < 0
                    || !pair.AsSpan(0, end)
                        .TrimEnd(" \t")
                        .Equals(name, StringComparison.Ordinal)
                )
                {
                    continue;
                }
                if (found is not null)
                {
                    throw Denied();
                }
                found = pair[(end + 1)..].TrimStart(' ', '\t');
            }
        }
        return found is null ? null : Uri.UnescapeDataString(found);
    }

    private static void RequireNoCookies(HttpContext context)
    {
        if (context.Request.Headers.ContainsKey("Cookie"))
        {
            throw Denied();
        }
    }

    private static void RequireHttps(HttpContext context)
    {
        if (!context.Request.IsHttps)
        {
            throw Denied();
        }
        context.Response.Headers.CacheControl = NoStore;
        context.Response.Headers.Pragma = "no-cache";
    }

    private static CookieOptions CookieOptions(DateTimeOffset? expires) =>
        new()
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            Expires = expires,
            IsEssential = true,
        };

    private static CookieOptions RememberedCookieOptions() =>
        new()
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Path = "/",
            IsEssential = true,
        };

    private static StrongAuthenticationException Denied() =>
        new("Authentication.ClientRejected");

    /// <summary>Status is continuation (Continuation set) or notLinked; a blocked subject gets a continuation and is told at the finish.</summary>
    internal sealed record OidcOutcome(
        string BindingHash,
        string Status,
        string? Continuation,
        DateTimeOffset CreatedAt,
        DateTimeOffset ExpiresAt
    )
    {
        // NotLinked only: Continuation holds the registration handle.
        public DateTimeOffset? RegistrationExpiresAt { get; init; }

        public override string ToString() => "[OIDC login outcome]";
    }

    /// <summary>A provider reauthentication validated at the callback: the one-time intent that makes it single use, the session it was begun in and the account versions captured at begin.</summary>
    internal sealed record ReauthenticationHandoff(
        Guid IntentId,
        string Secret,
        string ProviderId,
        string Authority,
        Guid UserId,
        Guid SessionId,
        string BindingHash,
        DateTimeOffset AuthenticatedAt,
        long SecurityVersion,
        long SessionVersion,
        long CredentialVersion,
        DateTimeOffset CreatedAt,
        DateTimeOffset ExpiresAt
    )
    {
        // Since 0.33.2; a handoff sealed by 0.33.1 reads as a fresh login.
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public bool RecentProviderSession { get; init; }

        public override string ToString() => "[reauthentication handoff]";
    }

    private sealed record ClientEnvelope(
        string Authority,
        string Application,
        SessionProfile Profile,
        string ClientId,
        string Binding,
        DateTimeOffset CreatedAt,
        DateTimeOffset ExpiresAt
    );

    private sealed record CsrfEnvelope(
        string BindingHash,
        DateTimeOffset CreatedAt,
        DateTimeOffset ExpiresAt
    );
}
