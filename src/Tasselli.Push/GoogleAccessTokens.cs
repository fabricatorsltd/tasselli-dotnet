using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Tasselli.Push;

// The access token of one service account. One renewal is shared by every send
// that waits, and the old token serves while the next one is on its way.
internal sealed class GoogleAccessTokens(
    GoogleAccountKey account,
    Uri? address,
    HttpClient http,
    TimeProvider clock
)
{
    private const string Scope =
        "https://www.googleapis.com/auth/firebase.messaging";

    // Always this one: a key file must not choose where the signature goes.
    private static readonly Uri Endpoint = new(
        "https://oauth2.googleapis.com/token"
    );

    // The exchange belongs to no caller, so it has a limit of its own.
    private static readonly TimeSpan ExchangeTimeout = TimeSpan.FromSeconds(4);

    private static readonly TimeSpan RenewBefore = TimeSpan.FromMinutes(5);

    private readonly Lock _gate = new();
    private readonly Uri _endpoint = address is null
        ? Endpoint
        : new(address, Endpoint.AbsolutePath);
    private string? _token;
    private DateTimeOffset _renewAt;
    private DateTimeOffset _expiresAt;
    private Task<(string? Token, PushReply? Failure)>? _renewal;

    public Task<(string? Token, PushReply? Failure)> GetAsync(
        CancellationToken budget
    )
    {
        lock (_gate)
        {
            DateTimeOffset now = clock.GetUtcNow();
            if (_token is null || now >= _renewAt)
            {
                _renewal ??= Task.Run(RenewAsync, CancellationToken.None);
            }
            return _token is not null && now < _expiresAt
                ? Task.FromResult<(string?, PushReply?)>((_token, null))
                : _renewal!.WaitAsync(budget);
        }
    }

    // Only the refused one: another send may have renewed it already.
    public void Forget(string refused)
    {
        lock (_gate)
        {
            if (_token == refused)
            {
                _token = null;
            }
        }
    }

    public override string ToString() => "[Google access tokens]";

    private static (string?, PushReply?) Failed(
        HttpAnswer answer,
        string reason
    ) =>
        (
            null,
            answer.Status == HttpStatusCode.TooManyRequests
                ? new(new(PushOutcome.Limited, reason, answer.RetryAfter))
                {
                    Status = (int?)answer.Status,
                }
                : new(new(PushOutcome.Failed, reason))
                {
                    Status = (int?)answer.Status,
                    IsTemporary = answer.IsTemporary,
                    IsConfiguration = !answer.IsTemporary,
                }
        );

    private async Task<(string? Token, PushReply? Failure)> RenewAsync()
    {
        try
        {
            DateTimeOffset now = clock.GetUtcNow();
            using var request = new HttpRequestMessage(
                HttpMethod.Post,
                _endpoint
            )
            {
                Content = new FormUrlEncodedContent([
                    new(
                        "grant_type",
                        "urn:ietf:params:oauth:grant-type:jwt-bearer"
                    ),
                    new("assertion", Assertion(now)),
                ]),
            };
            HttpAnswer answer = await PushHttp
                .SendAsync(
                    http,
                    request,
                    ExchangeTimeout,
                    clock,
                    readSuccess: true,
                    CancellationToken.None
                )
                .ConfigureAwait(false);
            if (answer.Status != HttpStatusCode.OK)
            {
                return Failed(
                    answer,
                    answer.Failure
                        ?? PushHttp.Word(PushKeys.Text(answer.Body, "error"))
                );
            }
            if (
                PushKeys.Text(answer.Body, "access_token")
                    is not { Length: > 0 } token
                || !token.All(letter => letter is > ' ' and <= '~')
                || !answer.Body.TryGetProperty(
                    "expires_in",
                    out JsonElement expires
                )
                || expires.ValueKind != JsonValueKind.Number
                || !expires.TryGetInt32(out int seconds)
                || seconds is < 1 or > 86400
            )
            {
                return Failed(answer, "no_access_token");
            }
            var life = TimeSpan.FromSeconds(seconds);
            lock (_gate)
            {
                _token = token;
                _expiresAt = now + life;
                _renewAt =
                    _expiresAt
                    - (life / 2 < RenewBefore ? life / 2 : RenewBefore);
            }
            return (token, null);
        }
        // Nobody may be waiting, and a fault would then go unseen.
        catch (Exception error)
            when (error
                    is CryptographicException
                        or ObjectDisposedException
                        or InvalidOperationException
            )
        {
            return (
                null,
                new(new(PushOutcome.Failed, "access_token"))
                {
                    IsConfiguration = true,
                }
            );
        }
        finally
        {
            lock (_gate)
            {
                _renewal = null;
            }
        }
    }

    private string Assertion(DateTimeOffset now)
    {
        var header = new JsonObject { ["alg"] = "RS256", ["typ"] = "JWT" };
        if (account.KeyId is { } keyId)
        {
            header["kid"] = keyId;
        }
        return PushHttp.Jwt(
            header,
            new JsonObject
            {
                ["iss"] = account.ClientEmail,
                ["scope"] = Scope,
                ["aud"] = Endpoint.AbsoluteUri,
                ["iat"] = now.ToUnixTimeSeconds(),
                ["exp"] = now.AddHours(1).ToUnixTimeSeconds(),
            },
            content =>
                account.Key.SignData(
                    content,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1
                )
        );
    }
}
