using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Tasselli.Push.EntityFrameworkCore;

internal sealed partial class PushHandleSender<TContext>(
    IServiceScopeFactory scopes,
    IPushSender sender,
    IPushLimiter limiter,
    PushPhoneSeal seal,
    TimeProvider clock,
    ILogger<PushHandleSender<TContext>> log
) : IPushHandleSender
    where TContext : DbContext
{
    private const int LongestGroup = 128;

    public async Task<PushHandleResult> SendAsync(
        PushHandleRequest request,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Handle, nameof(request));
        ArgumentNullException.ThrowIfNull(request.Content, nameof(request));
        if (request.Group is { Length: 0 or > LongestGroup })
        {
            throw new ArgumentException(
                "A group is 1 to 128 characters.",
                nameof(request)
            );
        }
        byte[] hash = PushPhoneSeal.Hash(request.Handle);
        if (await ReadAsync(hash, cancellationToken) is not { } first)
        {
            return new(PushHandleOutcome.UnknownHandle);
        }
        if (first.Phone.DeadSinceUtcTicks is not null)
        {
            return new(PushHandleOutcome.Asleep);
        }
        PushPhoneRecord phone = first.Phone;
        PushContent content = request.Content(
            new(phone.Id, phone.App, phone.Platform, first.Tag)
        ) ?? throw new InvalidOperationException("There is no content.");
        if (
            await limiter.TryTakeAsync(
                new(Convert.ToHexString(hash), phone.Id, request.Group),
                cancellationToken
            ) is
            { } wait
        )
        {
            return new(PushHandleOutcome.Limited, "limit", wait);
        }
        var last = new Attempt();
        PushResult sent = await sender.SendAsync(
            new()
            {
                App = phone.App,
                Platform = phone.Platform,
                Kind = content.Kind,
                Payload = content.Payload,
                CollapseId = content.CollapseId,
                ExpiresAt = request.ExpiresAt,
                Budget = request.Budget,
                Target = async token =>
                {
                    Found? found = await ReadAsync(hash, token);
                    (PushTarget? target, last.Stopped) = Open(
                        found,
                        phone.Platform
                    );
                    if (target is not null)
                    {
                        last.Tried = found!.Phone.SealedTarget;
                    }
                    return target;
                },
            },
            cancellationToken
        );
        if (last.Stopped is { } stopped)
        {
            return stopped;
        }
        if (sent.Outcome == PushOutcome.Gone && last.Tried is { } tried)
        {
            await MarkDeadAsync(phone.Id, tried);
        }
        return new(Outcome(sent.Outcome), sent.Reason, sent.RetryAfter);
    }

    private static PushHandleOutcome Outcome(PushOutcome outcome) =>
        outcome switch
        {
            PushOutcome.Sent => PushHandleOutcome.Sent,
            PushOutcome.Gone => PushHandleOutcome.Gone,
            PushOutcome.Rejected => PushHandleOutcome.Rejected,
            PushOutcome.Limited => PushHandleOutcome.Limited,
            PushOutcome.Expired => PushHandleOutcome.Expired,
            PushOutcome.Stopped => PushHandleOutcome.Stopped,
            _ => PushHandleOutcome.Failed,
        };

    [LoggerMessage(
        LogLevel.Error,
        "A push target of app {App} does not open: {Reason}"
    )]
    private static partial void LogClosed(
        ILogger logger,
        string app,
        string reason
    );

    // Only while it is the target just tried: the app may have sent a new one meanwhile.
    private async Task MarkDeadAsync(string phoneId, byte[] tried)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        long now = clock.GetUtcNow().UtcTicks;
        await scope
            .ServiceProvider.GetRequiredService<TContext>()
            .Set<PushPhoneRecord>()
            .Where(row => row.Id == phoneId && row.SealedTarget == tried)
            .ExecuteUpdateAsync(
                set => set.SetProperty(row => row.DeadSinceUtcTicks, now),
                CancellationToken.None
            );
    }

    private (PushTarget? Target, PushHandleResult? Stopped) Open(
        Found? found,
        PushPlatform platform
    )
    {
        if (found is null)
        {
            return (null, new(PushHandleOutcome.UnknownHandle));
        }
        PushPhoneRecord phone = found.Phone;
        if (phone.DeadSinceUtcTicks is not null)
        {
            return (null, new(PushHandleOutcome.Asleep));
        }
        if (phone.Platform != platform)
        {
            return (null, new(PushHandleOutcome.Stopped, "platform_changed"));
        }
        (PushTarget? target, string? failure) = seal.Open(
            phone.Id,
            phone.SealedTarget,
            phone.TargetKind,
            phone.Environment
        );
        if (target is null)
        {
            LogClosed(log, phone.App, failure!);
            return (null, new(PushHandleOutcome.Failed, failure));
        }
        return (target, null);
    }

    // A context of its own each time: never the one of the caller, and closed
    // before anything goes over the network.
    private async Task<Found?> ReadAsync(
        byte[] hash,
        CancellationToken cancellationToken
    )
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        TContext context = scope.ServiceProvider.GetRequiredService<TContext>();
        return await (
            from handle in context.Set<PushHandleRecord>().AsNoTracking()
            join phone in context.Set<PushPhoneRecord>().AsNoTracking()
                on handle.PhoneId equals phone.Id
            where handle.Hash == hash
            select new Found(handle.Tag, phone)
        ).SingleOrDefaultAsync(cancellationToken);
    }

    // Why the callback stopped the send, and the target of the last attempt.
    private sealed class Attempt
    {
        public PushHandleResult? Stopped { get; set; }

        public byte[]? Tried { get; set; }
    }

    private sealed record Found(string Tag, PushPhoneRecord Phone)
    {
        public override string ToString() => "[push phone]";
    }
}
