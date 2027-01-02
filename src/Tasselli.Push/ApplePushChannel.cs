using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Tasselli.Push;

internal sealed class ApplePushChannel(
    ApplePushOptions app,
    ApplePushAccount? production,
    ApplePushAccount? development,
    TimeProvider clock
) : IPushChannel
{
    private static readonly Uri ProductionAddress = new(
        "https://api.push.apple.com"
    );
    private static readonly Uri DevelopmentAddress = new(
        "https://api.sandbox.push.apple.com"
    );

    private readonly string _bundleId = app.BundleId;
    private readonly bool _allowCallPush = app.AllowCallPush;
    private readonly Uri _production = app.Production?.Address
        ?? ProductionAddress;
    private readonly Uri _development = app.Development?.Address
        ?? DevelopmentAddress;

    // The accounts are shared between apps and belong to the sender.
    public void Dispose() { }

    public async Task<PushReply?> AttemptAsync(
        PushMessage message,
        string? refusedToken,
        CancellationToken budget
    )
    {
        PushRequest push = message.Request;
        if (push.Kind == PushKind.Call && !_allowCallPush)
        {
            throw new InvalidOperationException(
                "The app does not allow call pushes: see AllowCallPush."
            );
        }
        (PushTarget? target, PushReply? stop) = await message
            .CheckAsync(budget)
            .ConfigureAwait(false);
        if (target is null)
        {
            return stop;
        }
        bool isProduction =
            target.Environment == ApplePushEnvironment.Production;
        if ((isProduction ? production : development) is not { } account)
        {
            return new(new(PushOutcome.Failed, "environment_not_configured"))
            {
                IsConfiguration = true,
            };
        }
        string token = account.Token();
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri(
                isProduction ? _production : _development,
                $"/3/device/{target.Value}"
            )
        )
        {
            // Here and not as the default of the client, which SendAsync ignores.
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new StringContent(
                push.Payload,
                Encoding.UTF8,
                "application/json"
            ),
        };
        bool isCall = push.Kind == PushKind.Call;
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "bearer",
            token
        );
        request.Headers.Add(
            "apns-topic",
            isCall ? $"{_bundleId}.voip" : _bundleId
        );
        // Apple refuses a background push with another priority than 5.
        bool isBackground = push.Kind == PushKind.Background;
        request.Headers.Add(
            "apns-push-type",
            isCall ? "voip"
                : isBackground ? "background"
                : "alert"
        );
        request.Headers.Add("apns-priority", isBackground ? "5" : "10");
        request.Headers.Add(
            "apns-expiration",
            // Apple keeps one push per app for a phone that is off: one that shows
            // nothing is not kept, so that it never takes the place of an alert.
            isBackground
                ? "0"
                : push
                    .ExpiresAt.ToUnixTimeSeconds()
                    .ToString(CultureInfo.InvariantCulture)
        );
        if (push.CollapseId is { } collapse)
        {
            request.Headers.Add("apns-collapse-id", collapse);
        }
        HttpAnswer answer = await PushHttp
            .SendAsync(
                account.Http,
                request,
                message.AttemptTimeout,
                clock,
                BodyUse.Refusal,
                budget
            )
            .ConfigureAwait(false);
        return Read(answer, account, token);
    }

    private static PushReply Read(
        HttpAnswer answer,
        ApplePushAccount account,
        string token
    )
    {
        if (answer.Status == HttpStatusCode.OK)
        {
            return new(new(PushOutcome.Sent));
        }
        string reason = answer.Failure
            ?? PushHttp.Word(PushKeys.Text(answer.Body, "reason"));
        PushOutcome outcome = answer.Status switch
        {
            HttpStatusCode.Gone => PushOutcome.Gone,
            HttpStatusCode.BadRequest when reason == "BadDeviceToken" =>
                PushOutcome.Rejected,
            HttpStatusCode.TooManyRequests => PushOutcome.Limited,
            _ => PushOutcome.Failed,
        };
        // It is about our token, not about the phone.
        if (reason == "TooManyProviderTokenUpdates")
        {
            outcome = PushOutcome.Failed;
        }
        bool expired =
            answer.Status == HttpStatusCode.Forbidden
            && reason == "ExpiredProviderToken";
        return new(
            new(
                outcome,
                reason,
                outcome == PushOutcome.Limited ? answer.RetryAfter : null
            )
        )
        {
            Status = (int?)answer.Status,
            IsTemporary = answer.IsTemporary,
            RefusedToken = expired && account.Expire(token) ? token : null,
            IsConfiguration =
                outcome == PushOutcome.Failed && !answer.IsTemporary,
        };
    }
}

// The provider token of one key, and the connections that carry it: Apple takes
// the tokens of one team only on a connection.
internal sealed class ApplePushAccount(
    string teamId,
    string keyId,
    ECDsa key,
    HttpClient http,
    TimeProvider clock
) : IDisposable
{
    // Apple refuses a token older than an hour, and a new one more often than
    // every 20 minutes.
    private static readonly TimeSpan Life = TimeSpan.FromMinutes(40);
    private static readonly TimeSpan Rest = TimeSpan.FromMinutes(20);

    private readonly Lock _gate = new();
    private string? _token;
    private DateTimeOffset _issuedAt;

    public HttpClient Http { get; } = http;

    public string Token()
    {
        lock (_gate)
        {
            DateTimeOffset now = clock.GetUtcNow();
            if (_token is null || now - _issuedAt >= Life)
            {
                _token = PushHttp.Jwt(
                    new JsonObject { ["alg"] = "ES256", ["kid"] = keyId },
                    new JsonObject
                    {
                        ["iss"] = teamId,
                        ["iat"] = now.ToUnixTimeSeconds(),
                    },
                    // A JWT wants r and s one after the other, not DER.
                    content =>
                        key.SignData(
                            content,
                            HashAlgorithmName.SHA256,
                            DSASignatureFormat.IeeeP1363FixedFieldConcatenation
                        )
                );
                _issuedAt = now;
            }
            return _token;
        }
    }

    // True when the next token is another one than the refused one.
    public bool Expire(string refused)
    {
        lock (_gate)
        {
            if (_token == refused && clock.GetUtcNow() - _issuedAt >= Rest)
            {
                _token = null;
            }
            return _token != refused;
        }
    }

    public void Dispose()
    {
        Http.Dispose();
        key.Dispose();
    }

    public override string ToString() => "[Apple push account]";
}
