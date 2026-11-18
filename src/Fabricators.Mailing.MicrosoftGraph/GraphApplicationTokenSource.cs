using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Fabricators.Application.Mailing;
using Microsoft.Extensions.Options;

namespace Fabricators.Mailing.MicrosoftGraph;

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
        Authority is { IsAbsoluteUri: true }
        && Authority.UserInfo.Length == 0
        && Authority.Query.Length == 0
        && Authority.Fragment.Length == 0
        && Authority.AbsolutePath == "/"
        && (
            Authority.Scheme == "https"
                && Authority.Host == "login.microsoftonline.com"
                && Authority.IsDefaultPort
            || AllowUnencryptedLoopback
                && Authority.Scheme == "http"
                && IPAddress.TryParse(Authority.Host, out IPAddress? address)
                && IPAddress.IsLoopback(address)
        )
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
                    "Fabricators Graph assertion probe"u8,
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
    private const string Scope = "https://graph.microsoft.com/.default";
    private const int MaximumResponseBytes = 64 * 1024;
    private readonly GraphApplicationTokenOptions _options;
    private readonly Uri _endpoint;
    private readonly TimeProvider _clock;
    private readonly HttpClient _http;
    private readonly Lock _sync = new();
    private static readonly TimeSpan UsableMargin = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan MaximumBlock = TimeSpan.FromMinutes(10);
    private Cached? _current;
    private Task<GraphApplicationToken>? _pending;
    private Blocked? _blocked;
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
        _endpoint = _options.TokenEndpoint;
        _clock = clock;
        _http = new HttpClient(GraphSendMail.Handler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromMilliseconds(_options.TimeoutMilliseconds),
        };
    }

    /// <summary>Waiters share one bounded request and its outcome; cancellation only stops the caller's wait.</summary>
    public Task<GraphApplicationToken> GetAsync(
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        Task<GraphApplicationToken> pending;
        lock (_sync)
        {
            DateTimeOffset now = _clock.GetUtcNow();
            Cached? current = _current;
            if (current is not null && now < current.RefreshAt)
            {
                return Task.FromResult(current.Token);
            }
            bool blocked = _blocked is { } block && now < block.Until;
            if (!blocked)
            {
                Start();
            }
            if (Usable(current, now) is { } early)
            {
                return Task.FromResult(early);
            }
            if (blocked)
            {
                return Task.FromException<GraphApplicationToken>(
                    _blocked!.Exception(now)
                );
            }
            pending = _pending!;
        }
        return pending.WaitAsync(cancellationToken);
    }

    public void Dispose()
    {
        _disposed = true;
        _http.Dispose();
    }

    public override string ToString() => "[Graph application token source]";

    /// <summary>Drops the cached token only when it is still the given instance.</summary>
    internal void Invalidate(GraphApplicationToken token)
    {
        lock (_sync)
        {
            if (ReferenceEquals(_current?.Token, token))
            {
                _current = null;
            }
        }
    }

    private static GraphApplicationToken? Usable(
        Cached? current,
        DateTimeOffset now
    ) =>
        current is not null && now < current.Token.ExpiresAt - UsableMargin
            ? current.Token
            : null;

    private void Start()
    {
        if (_pending is not null)
        {
            return;
        }
        _pending = RefreshAsync();
        // Observe failures that every waiter abandoned or never awaited.
        _pending.ContinueWith(
            task => _ = task.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted
                | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default
        );
    }

    private async Task<GraphApplicationToken> RefreshAsync()
    {
        // Leave the caller's lock before any work so _pending is published first.
        await Task.CompletedTask.ConfigureAwait(
            ConfigureAwaitOptions.ForceYielding
        );
        DateTimeOffset now = _clock.GetUtcNow();
        try
        {
            (GraphApplicationToken token, TimeSpan lifetime) =
                await RequestAsync(now);
            TimeSpan skew =
                _options.RefreshBeforeExpiry < lifetime / 2
                    ? _options.RefreshBeforeExpiry
                    : lifetime / 2;
            lock (_sync)
            {
                _current = new Cached(token, token.ExpiresAt - skew);
                _blocked = null;
            }
            return token;
        }
        catch (MailSubmissionException error)
        {
            lock (_sync)
            {
                if (
                    error.Failure
                        is MailFailure.Throttled
                            or MailFailure.Unavailable
                    && error.RetryAfter is { } after
                    && after > TimeSpan.Zero
                )
                {
                    _blocked = new Blocked(
                        now + (after < MaximumBlock ? after : MaximumBlock),
                        error
                    );
                }
                if (Usable(_current, _clock.GetUtcNow()) is { } fallback)
                {
                    return fallback;
                }
            }
            throw;
        }
        finally
        {
            lock (_sync)
            {
                _pending = null;
            }
        }
    }

    private async Task<(GraphApplicationToken, TimeSpan)> RequestAsync(
        DateTimeOffset now
    )
    {
        var form = new List<KeyValuePair<string, string>>
        {
            new("client_id", _options.ClientId),
            new("scope", Scope),
            new("grant_type", "client_credentials"),
        };
        if (_options.ClientCertificate is { } certificate)
        {
            form.Add(
                new(
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                )
            );
            string assertion;
            try
            {
                assertion = Assertion(certificate, now);
            }
            catch (Exception error)
                when (error is CryptographicException or ObjectDisposedException
                )
            {
                throw new MailSubmissionException(
                    MailFailure.InvalidConfiguration
                )
                {
                    Diagnostics = new(MailTransportCause.Configuration),
                };
            }
            form.Add(new("client_assertion", assertion));
        }
        else
        {
            form.Add(new("client_secret", _options.ClientSecret!));
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint)
        {
            Content = new FormUrlEncodedContent(form),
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
                    ? await GraphSendMail.ReadErrorCodeAsync(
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
                    GraphSendMail.RetryAfter(response, _clock),
                    status
                )
                {
                    ProviderErrorCode = code,
                };
            }
            return await ReadTokenAsync(response, now, deadline.Token)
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

    private static async Task<(
        GraphApplicationToken,
        TimeSpan
    )?> ReadTokenAsync(
        HttpResponseMessage response,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await using Stream body = await response.Content.ReadAsStreamAsync(
                cancellationToken
            );
            byte[] buffer = new byte[MaximumResponseBytes + 1];
            int length = 0;
            int read;
            while (
                length < buffer.Length
                && (
                    read = await body.ReadAsync(
                        buffer.AsMemory(length),
                        cancellationToken
                    )
                ) > 0
            )
            {
                length += read;
            }
            if (length > MaximumResponseBytes)
            {
                return null;
            }
            using var document = JsonDocument.Parse(
                buffer.AsMemory(0, length),
                new JsonDocumentOptions { MaxDepth = 8 }
            );
            JsonElement root = document.RootElement;
            if (
                root.ValueKind != JsonValueKind.Object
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
            var lifetime = TimeSpan.FromSeconds(seconds);
            return (new GraphApplicationToken(now + lifetime, value), lifetime);
        }
        catch (Exception error)
            when (error
                    is JsonException
                        or HttpRequestException
                        or IOException
                        or OperationCanceledException
            )
        {
            return null;
        }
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

    private string Assertion(X509Certificate2 certificate, DateTimeOffset now)
    {
        long issued = now.ToUnixTimeSeconds();
        using var header = new MemoryStream();
        using (var writer = new Utf8JsonWriter(header))
        {
            writer.WriteStartObject();
            writer.WriteString(
                "alg",
                _options.AssertionAlgorithm
                == GraphClientAssertionAlgorithm.Rs256
                    ? "RS256"
                    : "PS256"
            );
            writer.WriteString("typ", "JWT");
            writer.WriteString(
                "x5t#S256",
                Base64Url.EncodeToString(SHA256.HashData(certificate.RawData))
            );
            writer.WriteEndObject();
        }
        using var payload = new MemoryStream();
        using (var writer = new Utf8JsonWriter(payload))
        {
            writer.WriteStartObject();
            writer.WriteString("aud", _endpoint.AbsoluteUri);
            writer.WriteString("iss", _options.ClientId);
            writer.WriteString("sub", _options.ClientId);
            writer.WriteString("jti", Guid.NewGuid().ToString("N"));
            writer.WriteNumber("nbf", issued);
            writer.WriteNumber("iat", issued);
            writer.WriteNumber("exp", issued + 300);
            writer.WriteEndObject();
        }
        string signed =
            Base64Url.EncodeToString(header.ToArray())
            + "."
            + Base64Url.EncodeToString(payload.ToArray());
        using RSA key = certificate.GetRSAPrivateKey()
            ?? throw new CryptographicException();
        byte[] signature = key.SignData(
            Encoding.ASCII.GetBytes(signed),
            HashAlgorithmName.SHA256,
            _options.AssertionAlgorithm == GraphClientAssertionAlgorithm.Rs256
                ? RSASignaturePadding.Pkcs1
                : RSASignaturePadding.Pss
        );
        return signed + "." + Base64Url.EncodeToString(signature);
    }

    private sealed record Cached(
        GraphApplicationToken Token,
        DateTimeOffset RefreshAt
    );

    private sealed record Blocked(
        DateTimeOffset Until,
        MailSubmissionException Source
    )
    {
        public MailSubmissionException Exception(DateTimeOffset now) =>
            new(Source.Failure, Until - now, Source.StatusCode)
            {
                Diagnostics = Source.Diagnostics,
                ProviderErrorCode = Source.ProviderErrorCode,
            };
    }
}
