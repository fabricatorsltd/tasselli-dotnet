using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>One client-credentials request to Entra ID; callers own validation, caching and the deadline.</summary>
internal static class GraphTokenRequest
{
    private const string Scope = "https://graph.microsoft.com/.default";
    private const int MaximumResponseBytes = 64 * 1024;

    public static async Task<GraphApplicationToken> SendAsync(
        HttpClient http,
        GraphApplicationTokenOptions options,
        TimeProvider clock,
        DateTimeOffset now,
        Func<bool> disposed,
        CancellationToken deadline
    )
    {
        var form = new List<KeyValuePair<string, string>>
        {
            new("client_id", options.ClientId),
            new("scope", Scope),
            new("grant_type", "client_credentials"),
        };
        if (options.ClientCertificate is { } certificate)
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
                assertion = Assertion(options, certificate, now);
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
            form.Add(new("client_secret", options.ClientSecret!));
        }
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            options.TokenEndpoint
        )
        {
            Content = new FormUrlEncodedContent(form),
        };
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                deadline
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
                    disposed() || error is ObjectDisposedException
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
                    ? await GraphSendMail.ReadErrorCodeAsync(response, deadline)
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
                    GraphSendMail.RetryAfter(response, clock),
                    status
                )
                {
                    ProviderErrorCode = code,
                };
            }
            return await ReadTokenAsync(response, now, deadline)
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

    private static async Task<GraphApplicationToken?> ReadTokenAsync(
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
            return new GraphApplicationToken(
                now + TimeSpan.FromSeconds(seconds),
                value
            );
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

    private static string Assertion(
        GraphApplicationTokenOptions options,
        X509Certificate2 certificate,
        DateTimeOffset now
    )
    {
        long issued = now.ToUnixTimeSeconds();
        using var header = new MemoryStream();
        using (var writer = new Utf8JsonWriter(header))
        {
            writer.WriteStartObject();
            writer.WriteString(
                "alg",
                options.AssertionAlgorithm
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
            writer.WriteString("aud", options.TokenEndpoint.AbsoluteUri);
            writer.WriteString("iss", options.ClientId);
            writer.WriteString("sub", options.ClientId);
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
            options.AssertionAlgorithm == GraphClientAssertionAlgorithm.Rs256
                ? RSASignaturePadding.Pkcs1
                : RSASignaturePadding.Pss
        );
        return signed + "." + Base64Url.EncodeToString(signature);
    }
}
