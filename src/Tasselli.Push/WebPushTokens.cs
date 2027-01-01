using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace Tasselli.Push;

// The VAPID credentials of one app (RFC 8292), one for each push service.
internal sealed class WebPushTokens(
    ECDsa key,
    string subject,
    TimeProvider clock
) : IDisposable
{
    // Browsers name the services, so anyone can add one.
    public const int MaximumOrigins = 64;

    // A service refuses a token that lasts more than 24 hours.
    private static readonly TimeSpan Life = TimeSpan.FromHours(2);
    private static readonly TimeSpan Reuse = TimeSpan.FromHours(1);

    private readonly Lock _gate = new();
    private readonly Dictionary<
        string,
        (string Credentials, DateTimeOffset IssuedAt)
    > _issued = new(StringComparer.Ordinal);
    private readonly string _publicKey = Base64Url.EncodeToString(
        PushKeys.Point(key.ExportParameters(false))
    );

    // For the tests of the bound.
    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _issued.Count;
            }
        }
    }

    public string Credentials(Uri endpoint)
    {
        // Without the default port, as the origin of a browser.
        string origin = endpoint.GetComponents(
            UriComponents.SchemeAndServer,
            UriFormat.UriEscaped
        );
        lock (_gate)
        {
            DateTimeOffset now = clock.GetUtcNow();
            if (
                _issued.TryGetValue(
                    origin,
                    out (string Credentials, DateTimeOffset IssuedAt) known
                )
                && now - known.IssuedAt < Reuse
            )
            {
                return known.Credentials;
            }
            _issued.Remove(origin);
            if (_issued.Count >= MaximumOrigins)
            {
                _issued.Remove(_issued.MinBy(pair => pair.Value.IssuedAt).Key);
            }
            string token = PushHttp.Jwt(
                new JsonObject { ["typ"] = "JWT", ["alg"] = "ES256" },
                new JsonObject
                {
                    ["aud"] = origin,
                    ["exp"] = (now + Life).ToUnixTimeSeconds(),
                    ["sub"] = subject,
                },
                // A JWT wants r and s one after the other, not DER.
                content =>
                    key.SignData(
                        content,
                        HashAlgorithmName.SHA256,
                        DSASignatureFormat.IeeeP1363FixedFieldConcatenation
                    )
            );
            string credentials = $"t={token}, k={_publicKey}";
            _issued[origin] = (credentials, now);
            return credentials;
        }
    }

    public void Dispose() => key.Dispose();

    public override string ToString() => "[web push tokens]";
}
