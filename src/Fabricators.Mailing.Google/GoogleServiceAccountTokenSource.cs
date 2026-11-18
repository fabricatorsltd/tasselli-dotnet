using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Fabricators.Application.Mailing;
using Microsoft.Extensions.Options;

namespace Fabricators.Mailing.Google;

/// <summary>A Google service account with domain-wide delegation; the host supplies the key material.</summary>
public sealed class GoogleServiceAccountOptions
{
    public Uri TokenEndpoint { get; set; } =
        new("https://oauth2.googleapis.com/token");
    public bool AllowUnencryptedLoopback { get; set; }

    /// <summary>The service account's client_email.</summary>
    public string ClientEmail { get; set; } = "";

    /// <summary>The unencrypted RSA private key PEM from private_key, at least 2048 bits.</summary>
    public string PrivateKeyPem { get; set; } = "";

    /// <summary>Optional private_key_id, sent as the assertion kid.</summary>
    public string? PrivateKeyId { get; set; }
    public int TimeoutMilliseconds { get; set; } = 10000;

    /// <summary>Refresh this long before expiry; at most half of the token lifetime is used.</summary>
    public TimeSpan RefreshBeforeExpiry { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Copies client_email, private_key and private_key_id from JSON key text the host has read.</summary>
    public void UseServiceAccountKey(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        string email;
        string key;
        string? keyId = null;
        try
        {
            if (json.Length > 64 * 1024)
            {
                throw new JsonException();
            }
            using var document = JsonDocument.Parse(
                json,
                new JsonDocumentOptions { MaxDepth = 4 }
            );
            JsonElement root = document.RootElement;
            if (
                root.ValueKind != JsonValueKind.Object
                || !Text(root, "type", out string? type)
                || type != "service_account"
                || !Text(root, "client_email", out string? clientEmail)
                || !Text(root, "private_key", out string? privateKey)
            )
            {
                throw new JsonException();
            }
            if (root.TryGetProperty("private_key_id", out _))
            {
                if (!Text(root, "private_key_id", out keyId))
                {
                    throw new JsonException();
                }
            }
            email = clientEmail!;
            key = privateKey!;
        }
        catch (JsonException)
        {
            throw new ArgumentException("Invalid service account key.");
        }
        ClientEmail = email;
        PrivateKeyPem = key;
        PrivateKeyId = keyId;
    }

    public bool IsValid() =>
        TokenEndpoint is { IsAbsoluteUri: true }
        && TokenEndpoint.UserInfo.Length == 0
        && TokenEndpoint.Query.Length == 0
        && TokenEndpoint.Fragment.Length == 0
        && TokenEndpoint.AbsolutePath == "/token"
        && (
            TokenEndpoint.Scheme == "https"
                && TokenEndpoint.Host == "oauth2.googleapis.com"
                && TokenEndpoint.IsDefaultPort
            || AllowUnencryptedLoopback
                && TokenEndpoint.Scheme == "http"
                && IPAddress.TryParse(
                    TokenEndpoint.Host,
                    out IPAddress? address
                )
                && IPAddress.IsLoopback(address)
        )
        && GmailSend.IsMailbox(ClientEmail)
        && (
            PrivateKeyId is null
            || PrivateKeyId.Length is > 0 and <= 128
                && PrivateKeyId.All(char.IsAsciiLetterOrDigit)
        )
        && TimeoutMilliseconds is >= 1000 and <= 60000
        && RefreshBeforeExpiry >= TimeSpan.FromMinutes(1)
        && RefreshBeforeExpiry <= TimeSpan.FromMinutes(30)
        && IsSigningKey(PrivateKeyPem);

    public override string ToString() => "[Google service account options]";

    internal static RSA? ImportKey(string? pem)
    {
        if (pem is not { Length: > 0 and <= 16 * 1024 })
        {
            return null;
        }
        var key = RSA.Create();
        try
        {
            key.ImportFromPem(pem);
            // Prove the key can sign now so a public or unusable key fails at startup.
            if (
                key.KeySize >= 2048
                && key.SignData(
                    "Fabricators Google assertion probe"u8,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1
                ).Length > 0
            )
            {
                return key;
            }
        }
        catch (Exception error)
            when (error
                    is ArgumentException
                        or CryptographicException
                        or NotSupportedException
            )
        {
            // Rejected below without exposing key material.
        }
        key.Dispose();
        return null;
    }

    private static bool IsSigningKey(string? pem)
    {
        using RSA? key = ImportKey(pem);
        return key is not null;
    }

    private static bool Text(JsonElement root, string name, out string? value)
    {
        value =
            root.TryGetProperty(name, out JsonElement element)
            && element.ValueKind == JsonValueKind.String
                ? element.GetString()
                : null;
        return value is { Length: > 0 };
    }
}

/// <summary>Runtime-only delegated Gmail bearer. Never serialize, persist or log its revealed value.</summary>
public sealed class GoogleServiceAccountToken(
    DateTimeOffset expiresAt,
    string value
)
{
    private readonly string _value = value;

    public DateTimeOffset ExpiresAt { get; } = expiresAt;

    public string Reveal() => _value;

    public override string ToString() => "[Google service account token]";
}

/// <summary>Caches one gmail.send token for one delegated user and refreshes it single-flight before expiry.</summary>
public sealed class GoogleServiceAccountTokenSource : IDisposable
{
    private const string Scope = "https://www.googleapis.com/auth/gmail.send";
    private readonly GoogleServiceAccountOptions _options;
    private readonly RSA _key;
    private readonly TimeProvider _clock;
    private readonly HttpClient _http;
    private readonly MailTokenCache<GoogleServiceAccountToken> _cache;
    private bool _disposed;

    public string DelegatedUser { get; }

    /// <summary>The delegated user is the assertion sub and the only mailbox the token can send as.</summary>
    public GoogleServiceAccountTokenSource(
        GoogleServiceAccountOptions options,
        string delegatedUser,
        TimeProvider clock
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        _options = new()
        {
            TokenEndpoint = options.TokenEndpoint,
            AllowUnencryptedLoopback = options.AllowUnencryptedLoopback,
            ClientEmail = options.ClientEmail,
            PrivateKeyPem = options.PrivateKeyPem,
            PrivateKeyId = options.PrivateKeyId,
            TimeoutMilliseconds = options.TimeoutMilliseconds,
            RefreshBeforeExpiry = options.RefreshBeforeExpiry,
        };
        if (!_options.IsValid() || !GmailSend.IsMailbox(delegatedUser))
        {
            throw new OptionsValidationException(
                nameof(GoogleServiceAccountOptions),
                typeof(GoogleServiceAccountOptions),
                ["Invalid Google service account configuration."]
            );
        }
        _key = GoogleServiceAccountOptions.ImportKey(_options.PrivateKeyPem)
            ?? throw new OptionsValidationException(
                nameof(GoogleServiceAccountOptions),
                typeof(GoogleServiceAccountOptions),
                ["Invalid Google service account configuration."]
            );
        DelegatedUser = delegatedUser;
        _clock = clock;
        _http = new HttpClient(GmailSend.Handler, disposeHandler: false)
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
    public Task<GoogleServiceAccountToken> GetAsync(
        CancellationToken cancellationToken = default
    ) => _cache.GetAsync(cancellationToken);

    public void Dispose()
    {
        _disposed = true;
        _http.Dispose();
        _key.Dispose();
    }

    public override string ToString() =>
        "[Google service account token source]";

    /// <summary>Drops the cached token only when it is still the given instance.</summary>
    internal void Invalidate(GoogleServiceAccountToken token) =>
        _cache.Invalidate(token);

    private async Task<GoogleServiceAccountToken> RequestAsync(
        DateTimeOffset now
    )
    {
        if (_disposed)
        {
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
        }
        string assertion;
        try
        {
            assertion = Assertion(now);
        }
        catch (Exception error)
            when (error is CryptographicException or ObjectDisposedException)
        {
            // A source disposed during refresh fails like one disposed before it.
            throw new MailSubmissionException(
                _disposed || error is ObjectDisposedException
                    ? MailFailure.Unavailable
                    : MailFailure.InvalidConfiguration
            )
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
        }
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            _options.TokenEndpoint
        )
        {
            Content = new FormUrlEncodedContent([
                new(
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:jwt-bearer"
                ),
                new("assertion", assertion),
            ]),
        };
        using var deadline = new CancellationTokenSource(
            _options.TimeoutMilliseconds
        );
        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                deadline.Token
            );
        }
        catch (Exception error)
            when (error
                    is HttpRequestException
                        or OperationCanceledException
                        or ObjectDisposedException
            )
        {
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = new(
                    _disposed || error is ObjectDisposedException
                        ? MailTransportCause.Configuration
                    : error is OperationCanceledException
                        ? MailTransportCause.Timeout
                    : error
                        is HttpRequestException
                        {
                            HttpRequestError: HttpRequestError.SecureConnectionError,
                        }
                        ? MailTransportCause.Tls
                    : MailTransportCause.Socket
                ),
            };
        }
        using (response)
        {
            int status = (int)response.StatusCode;
            if (response.StatusCode != HttpStatusCode.OK)
            {
                string? code = status is >= 400 and < 500
                    ? await GmailSend.ReadErrorCodeAsync(
                        response,
                        deadline.Token
                    )
                    : null;
                MailFailure failure = status switch
                {
                    429 => MailFailure.Throttled,
                    >= 500 or 408 => MailFailure.Unavailable,
                    _ when code == "invalid_client" =>
                        MailFailure.AuthenticationRequired,
                    _ => MailFailure.InvalidConfiguration,
                };
                throw new MailSubmissionException(
                    failure,
                    GmailSend.RetryAfter(response, _clock),
                    status
                )
                {
                    ProviderErrorCode = code,
                };
            }
            using JsonDocument? body = await GmailSend.ReadJsonAsync(
                response,
                deadline.Token
            );
            return Token(body?.RootElement, now)
                ?? throw new MailSubmissionException(
                    MailFailure.Unavailable,
                    statusCode: status
                )
                {
                    Diagnostics = new(
                        deadline.IsCancellationRequested
                            ? MailTransportCause.Timeout
                            : MailTransportCause.Protocol
                    ),
                };
        }
    }

    private static GoogleServiceAccountToken? Token(
        JsonElement? body,
        DateTimeOffset now
    )
    {
        if (
            body is not { ValueKind: JsonValueKind.Object } root
            || !root.TryGetProperty("access_token", out JsonElement access)
            || access.ValueKind != JsonValueKind.String
            || access.GetString() is not { Length: > 0 and <= 16384 } value
            || value.Any(character =>
                char.IsWhiteSpace(character) || char.IsControl(character)
            )
            || !root.TryGetProperty("token_type", out JsonElement type)
            || type.ValueKind != JsonValueKind.String
            || !string.Equals(
                type.GetString(),
                "Bearer",
                StringComparison.OrdinalIgnoreCase
            )
            || !root.TryGetProperty("expires_in", out JsonElement expires)
            || Seconds(expires) is not { } seconds
            || seconds is < 60 or > 86400
        )
        {
            return null;
        }
        return new GoogleServiceAccountToken(
            now + TimeSpan.FromSeconds(seconds),
            value
        );
    }

    private static long? Seconds(JsonElement value) =>
        value.ValueKind switch
        {
            JsonValueKind.Number when value.TryGetInt64(out long number) =>
                number,
            JsonValueKind.String
                when long.TryParse(
                    value.GetString(),
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out long number
                ) => number,
            _ => null,
        };

    private string Assertion(DateTimeOffset now)
    {
        long issued = now.ToUnixTimeSeconds();
        using var header = new MemoryStream();
        using (var writer = new Utf8JsonWriter(header))
        {
            writer.WriteStartObject();
            writer.WriteString("alg", "RS256");
            writer.WriteString("typ", "JWT");
            if (_options.PrivateKeyId is { } keyId)
            {
                writer.WriteString("kid", keyId);
            }
            writer.WriteEndObject();
        }
        using var payload = new MemoryStream();
        using (var writer = new Utf8JsonWriter(payload))
        {
            writer.WriteStartObject();
            writer.WriteString("iss", _options.ClientEmail);
            writer.WriteString("sub", DelegatedUser);
            writer.WriteString("scope", Scope);
            writer.WriteString("aud", _options.TokenEndpoint.AbsoluteUri);
            writer.WriteNumber("iat", issued);
            writer.WriteNumber("exp", issued + 3600);
            writer.WriteEndObject();
        }
        string signed =
            Base64Url.EncodeToString(header.ToArray())
            + "."
            + Base64Url.EncodeToString(payload.ToArray());
        byte[] signature = _key.SignData(
            Encoding.ASCII.GetBytes(signed),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        return signed + "." + Base64Url.EncodeToString(signature);
    }
}
