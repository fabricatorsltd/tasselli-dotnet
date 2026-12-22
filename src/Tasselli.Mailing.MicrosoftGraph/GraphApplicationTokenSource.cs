using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;

namespace Tasselli.Mailing.MicrosoftGraph;

public enum GraphClientAssertionAlgorithm
{
    Ps256,
    Rs256,
}

/// <summary>Entra ID client credentials for an app-only Microsoft Graph token.</summary>
public sealed class GraphApplicationTokenOptions
{
    public Uri Authority { get; set; } =
        new("https://login.microsoftonline.com/");
    public bool AllowUnencryptedLoopback { get; set; }

    /// <summary>Directory GUID or verified domain; common, organizations and consumers are rejected.</summary>
    public string TenantId { get; set; } = "";
    public string ClientId { get; set; } = "";

    /// <summary>Preferred credential; needs an RSA private key of at least 2048 bits.</summary>
    public X509Certificate2? ClientCertificate { get; set; }
    public GraphClientAssertionAlgorithm AssertionAlgorithm { get; set; } =
        GraphClientAssertionAlgorithm.Ps256;

    /// <summary>Alternative to ClientCertificate; exactly one credential must be set.</summary>
    public string? ClientSecret { get; set; }
    public int TimeoutMilliseconds { get; set; } = 10000;

    /// <summary>Refresh this long before expiry; at most half of the token lifetime is used.</summary>
    public TimeSpan RefreshBeforeExpiry { get; set; } = TimeSpan.FromMinutes(5);

    internal Uri TokenEndpoint =>
        new(Authority, Uri.EscapeDataString(TenantId) + "/oauth2/v2.0/token");

    public bool IsValid() =>
        IsAuthority(Authority, AllowUnencryptedLoopback)
        && IsTenant(TenantId)
        && Guid.TryParseExact(ClientId, "D", out _)
        && TimeoutMilliseconds is >= 1000 and <= 60000
        && RefreshBeforeExpiry >= TimeSpan.FromMinutes(1)
        && RefreshBeforeExpiry <= TimeSpan.FromMinutes(30)
        && Enum.IsDefined(AssertionAlgorithm)
        && (
            ClientCertificate is null
                ? ClientSecret is { Length: > 0 and <= 1024 }
                    && !ClientSecret.Any(char.IsControl)
                : ClientSecret is null
                    && IsSigningCertificate(
                        ClientCertificate,
                        AssertionAlgorithm
                    )
        );

    public override string ToString() => "[Graph application token options]";

    internal static bool IsAuthority(
        Uri? authority,
        bool allowUnencryptedLoopback
    ) =>
        authority is { IsAbsoluteUri: true }
        && authority.UserInfo.Length == 0
        && authority.Query.Length == 0
        && authority.Fragment.Length == 0
        && authority.AbsolutePath == "/"
        && (
            authority.Scheme == "https"
                && authority.Host == "login.microsoftonline.com"
                && authority.IsDefaultPort
            || allowUnencryptedLoopback
                && authority.Scheme == "http"
                && IPAddress.TryParse(authority.Host, out IPAddress? address)
                && IPAddress.IsLoopback(address)
        );

    private static bool IsTenant(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }
        if (Guid.TryParseExact(value, "D", out _))
        {
            return true;
        }
        string[] labels = value.Split('.');
        return value.Length <= 253
            && labels.Length >= 2
            && labels.All(label =>
                label.Length is > 0 and <= 63
                && label[0] != '-'
                && label[^1] != '-'
                && label.All(character =>
                    char.IsAsciiLetterOrDigit(character) || character == '-'
                )
            )
            && labels[^1].Length >= 2
            && labels[^1].All(char.IsAsciiLetter);
    }

    private static bool IsSigningCertificate(
        X509Certificate2 certificate,
        GraphClientAssertionAlgorithm algorithm
    )
    {
        try
        {
            using RSA? key = certificate.GetRSAPrivateKey();
            // Prove the key can sign now so an unusable key fails at startup.
            return key is { KeySize: >= 2048 }
                && key.SignData(
                    "Tasselli Graph assertion probe"u8,
                    HashAlgorithmName.SHA256,
                    algorithm == GraphClientAssertionAlgorithm.Rs256
                        ? RSASignaturePadding.Pkcs1
                        : RSASignaturePadding.Pss
                ).Length > 0;
        }
        catch (Exception error)
            when (error is CryptographicException or NotSupportedException)
        {
            return false;
        }
    }
}

/// <summary>Runtime-only app-only Graph bearer. Never serialize, persist or log its revealed value.</summary>
public sealed class GraphApplicationToken(
    DateTimeOffset expiresAt,
    string value
)
{
    private readonly string _value = value;

    public DateTimeOffset ExpiresAt { get; } = expiresAt;

    public string Reveal() => _value;

    public override string ToString() => "[Graph application token]";
}

/// <summary>Caches one client-credentials token and refreshes it single-flight before expiry.</summary>
public sealed class GraphApplicationTokenSource : IDisposable
{
    private readonly GraphApplicationTokenOptions _options;
    private readonly TimeProvider _clock;
    private readonly HttpClient _http;
    private readonly MailTokenCache<GraphApplicationToken> _cache;
    private bool _disposed;

    public GraphApplicationTokenSource(
        GraphApplicationTokenOptions options,
        TimeProvider clock
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        _options = new()
        {
            Authority = options.Authority,
            AllowUnencryptedLoopback = options.AllowUnencryptedLoopback,
            TenantId = options.TenantId,
            ClientId = options.ClientId,
            ClientCertificate = options.ClientCertificate,
            AssertionAlgorithm = options.AssertionAlgorithm,
            ClientSecret = options.ClientSecret,
            TimeoutMilliseconds = options.TimeoutMilliseconds,
            RefreshBeforeExpiry = options.RefreshBeforeExpiry,
        };
        if (!_options.IsValid())
        {
            throw new OptionsValidationException(
                nameof(GraphApplicationTokenOptions),
                typeof(GraphApplicationTokenOptions),
                ["Invalid Microsoft Graph application token configuration."]
            );
        }
        _clock = clock;
        _http = new HttpClient(GraphSendMail.Handler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromMilliseconds(_options.TimeoutMilliseconds),
        };
        _cache = new(
            RequestAsync,
            token => token.ExpiresAt,
            clock,
            _options.RefreshBeforeExpiry
        );
    }

    /// <summary>Waiters share one bounded request and its outcome; cancellation only stops the caller's wait.</summary>
    public Task<GraphApplicationToken> GetAsync(
        CancellationToken cancellationToken = default
    ) => _cache.GetAsync(cancellationToken);

    public void Dispose()
    {
        _disposed = true;
        _http.Dispose();
    }

    public override string ToString() => "[Graph application token source]";

    /// <summary>Drops the cached token only when it is still the given instance.</summary>
    internal void Invalidate(GraphApplicationToken token) =>
        _cache.Invalidate(token);

    private async Task<GraphApplicationToken> RequestAsync(DateTimeOffset now)
    {
        using var deadline = new CancellationTokenSource(
            _options.TimeoutMilliseconds
        );
        return await GraphTokenRequest.SendAsync(
            _http,
            _options,
            _clock,
            now,
            () => _disposed,
            deadline.Token
        );
    }
}
