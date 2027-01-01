using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Tasselli.Push;

internal sealed partial class PushSender : IPushSender, IDisposable
{
    private static readonly TimeSpan LongestBudget = TimeSpan.FromMinutes(5);

    private readonly TimeProvider _clock;
    private readonly ILogger<PushSender> _log;
    private readonly Dictionary<
        (string App, PushPlatform Platform),
        IPushChannel
    > _channels = [];

    // By team and key: one .p8 often serves several apps and both environments,
    // and Apple limits how often its token changes.
    private readonly Dictionary<
        (string TeamId, string KeyId, string Pem),
        ApplePushAccount
    > _apple = [];

    public PushSender(
        IOptions<PushOptions> options,
        TimeProvider clock,
        ILogger<PushSender> log
    )
    {
        _clock = clock;
        _log = log;
        PushOptions value = options.Value;
        foreach ((string name, PushAppOptions app) in value.Apps)
        {
            if (app.Apple is { } apple)
            {
                _channels[(name, PushPlatform.Apple)] = new ApplePushChannel(
                    apple,
                    Account(apple.TeamId, apple.Production, value),
                    Account(apple.TeamId, apple.Development, value),
                    clock
                );
            }
            if (app.Google is { } google)
            {
                _channels[(name, PushPlatform.Google)] = new GooglePushChannel(
                    PushKeys.Google(google.ServiceAccountJson)!,
                    google.Address,
                    PushHttp.Client(value.ConfigureHandler),
                    clock
                );
            }
            if (app.Web is { } web)
            {
                _channels[(name, PushPlatform.Web)] = new WebPushChannel(
                    web,
                    PushHttp.GuardedClient(value),
                    clock
                );
            }
        }
    }

    public async Task<PushResult> SendAsync(
        PushRequest request,
        CancellationToken cancellationToken = default
    )
    {
        Check(request);
        cancellationToken.ThrowIfCancellationRequested();
        PushReply reply = await RunAsync(request, cancellationToken)
            .ConfigureAwait(false);
        PushResult result = reply.Result;
        PushMeter.Count(request.Platform, result.Outcome);
        if (
            result.Outcome
            is PushOutcome.Failed
                or PushOutcome.Limited
                or PushOutcome.Rejected
        )
        {
            LogNotSent(
                _log,
                reply.IsConfiguration ? LogLevel.Error : LogLevel.Warning,
                request.App,
                request.Platform,
                result.Outcome,
                reply.Status,
                result.Reason
            );
        }
        return result;
    }

    public void Dispose()
    {
        foreach (IPushChannel channel in _channels.Values)
        {
            channel.Dispose();
        }
        foreach (ApplePushAccount account in _apple.Values)
        {
            account.Dispose();
        }
    }

    [LoggerMessage(
        Message = "Push of app {App} to {Platform} not sent: {Outcome}, status {Status}, reason {Reason}"
    )]
    private static partial void LogNotSent(
        ILogger logger,
        LogLevel level,
        string app,
        PushPlatform platform,
        PushOutcome outcome,
        int? status,
        string? reason
    );

    // What no answer of a provider could make right. No message quotes a value.
    private static void Check(PushRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.App, nameof(request));
        ArgumentNullException.ThrowIfNull(request.Payload, nameof(request));
        ArgumentNullException.ThrowIfNull(request.Target, nameof(request));
        if (!Enum.IsDefined(request.Platform) || !Enum.IsDefined(request.Kind))
        {
            throw new ArgumentOutOfRangeException(
                nameof(request),
                "The platform or the kind is not known."
            );
        }
        if (request.Budget <= TimeSpan.Zero || request.Budget > LongestBudget)
        {
            throw new ArgumentOutOfRangeException(
                nameof(request),
                "The budget is above zero and at most 5 minutes."
            );
        }
        if (
            request.CollapseId is { } collapse
            && (
                collapse.Length is 0 or > 64
                || !collapse.All(letter => letter is > ' ' and <= '~')
            )
        )
        {
            throw new ArgumentException(
                "A collapse id is 1 to 64 visible ASCII characters.",
                nameof(request)
            );
        }
        if (!IsPayload(request.Payload, request.Platform))
        {
            throw new ArgumentException(
                "The payload is a JSON object, with string values only for Google.",
                nameof(request)
            );
        }
        if (
            request.Platform == PushPlatform.Web
            && Encoding.UTF8.GetByteCount(request.Payload)
                > WebPushEncryption.LongestPlaintext
        )
        {
            throw new ArgumentException(
                "A payload for the web has 3993 bytes at most.",
                nameof(request)
            );
        }
    }

    private static bool IsPayload(string payload, PushPlatform platform)
    {
        try
        {
            using var document = JsonDocument.Parse(payload);
            JsonElement root = document.RootElement;
            return root.ValueKind == JsonValueKind.Object
                && (
                    platform != PushPlatform.Google
                    || root.EnumerateObject()
                        .All(property =>
                            property.Value.ValueKind == JsonValueKind.String
                        )
                );
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // One retry for the network or a 5xx, and one with a new token of ours.
    private static async Task<PushReply> AttemptsAsync(
        IPushChannel channel,
        PushMessage message,
        CancellationToken budget
    )
    {
        bool retried = false;
        bool renewed = false;
        string? refused = null;
        PushReply? last = null;
        while (true)
        {
            // Before the token: a late push does not ask for one.
            if (message.IsExpired)
            {
                return new(new(PushOutcome.Expired));
            }
            budget.ThrowIfCancellationRequested();
            PushReply? reply = await channel
                .AttemptAsync(message, refused, budget)
                .ConfigureAwait(false);
            if (reply is null)
            {
                return last!;
            }
            last = reply;
            if (reply.IsTemporary && !retried)
            {
                retried = true;
                continue;
            }
            if (reply.RefusedToken is { } token && !renewed)
            {
                renewed = true;
                refused = token;
                continue;
            }
            return reply;
        }
    }

    private async Task<PushReply> RunAsync(
        PushRequest request,
        CancellationToken cancellationToken
    )
    {
        var message = new PushMessage(request, _clock);
        if (
            !_channels.TryGetValue(
                (request.App, request.Platform),
                out IPushChannel? channel
            )
        )
        {
            return new(new(PushOutcome.Failed, "app_not_configured"))
            {
                IsConfiguration = true,
            };
        }
        using var limit = new CancellationTokenSource(request.Budget, _clock);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(
            limit.Token,
            cancellationToken
        );
        try
        {
            return await AttemptsAsync(channel, message, budget.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
            when (limit.IsCancellationRequested
                && !cancellationToken.IsCancellationRequested
            )
        {
            return new(new(PushOutcome.Failed, "timeout"));
        }
    }

    [SuppressMessage(
        "Reliability",
        "CA2000",
        Justification = "The sender disposes the accounts, which own both."
    )]
    private ApplePushAccount? Account(
        string teamId,
        ApplePushKey? key,
        PushOptions options
    )
    {
        if (key is null)
        {
            return null;
        }
        (string, string, string) id = (teamId, key.KeyId, key.PrivateKeyPem);
        if (!_apple.TryGetValue(id, out ApplePushAccount? account))
        {
            account = new(
                teamId,
                key.KeyId,
                PushKeys.Apple(key.PrivateKeyPem)!,
                PushHttp.Client(options.ConfigureHandler),
                _clock
            );
            _apple.Add(id, account);
        }
        return account;
    }
}
