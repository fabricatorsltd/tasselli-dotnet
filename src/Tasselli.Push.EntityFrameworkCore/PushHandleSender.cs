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
    private static readonly TimeSpan LongestBudget = TimeSpan.FromMinutes(5);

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
        if (request.Budget <= TimeSpan.Zero || request.Budget > LongestBudget)
        {
            throw new ArgumentOutOfRangeException(
                nameof(request),
                "The budget is above zero and at most 5 minutes."
            );
        }
        // The database and the limiter spend the same budget as the send.
        long started = clock.GetTimestamp();
        using var limit = new CancellationTokenSource(request.Budget, clock);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(
            limit.Token,
            cancellationToken
        );
        try
        {
            return await SendAsync(
                request,
                () => request.Budget - clock.GetElapsedTime(started),
                budget.Token,
                limit.Token,
                cancellationToken
            );
        }
        catch (OperationCanceledException)
            when (limit.IsCancellationRequested
                && !cancellationToken.IsCancellationRequested
            )
        {
            return TimedOut();
        }
    }

    private static PushHandleResult TimedOut() =>
        new(PushHandleOutcome.Failed, "timeout");

    private async Task<PushHandleResult> SendAsync(
        PushHandleRequest request,
        Func<TimeSpan> left,
        CancellationToken budget,
        CancellationToken limit,
        CancellationToken cancellationToken
    )
    {
        byte[] hash = PushPhoneSeal.Hash(request.Handle);
        if (await ReadAsync(hash, budget) is not { } first)
        {
            return new(PushHandleOutcome.UnknownHandle);
        }
        if (first.Phone.DeadSinceUtcTicks is not null)
        {
            return new(PushHandleOutcome.Asleep);
        }
        // A late push counts against no limit.
        if (clock.GetUtcNow() >= request.ExpiresAt)
        {
            return new(PushHandleOutcome.Expired);
        }
        PushPhoneRecord phone = first.Phone;
        PushContent? content = request.Content(
            new(phone.Id, phone.App, phone.Platform, first.Tag)
        );
        if (content is null)
        {
            return new(PushHandleOutcome.Stopped, "no_content");
        }
        if (
            !request.IsUncounted
            && await limiter.TryTakeAsync(
                new(Convert.ToHexString(hash), phone.Id, request.Group),
                budget
            )
                is { } wait
        )
        {
            return new(PushHandleOutcome.Limited, "limit", wait);
        }
        TimeSpan rest = left();
        if (rest <= TimeSpan.Zero)
        {
            return TimedOut();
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
                Budget = rest,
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
            await MarkDeadAsync(phone, tried, limit);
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

    [LoggerMessage(
        LogLevel.Warning,
        "A phone of app {App} that is gone was not marked: {Error}"
    )]
    private static partial void LogNotMarked(
        ILogger logger,
        string app,
        string error
    );

    // Only while it is the target just tried: the app may have sent a new one
    // meanwhile. After a failure the next push finds the phone gone again.
    private async Task MarkDeadAsync(
        PushPhoneRecord phone,
        byte[] tried,
        CancellationToken limit
    )
    {
        try
        {
            await using AsyncServiceScope scope = scopes.CreateAsyncScope();
            long now = clock.GetUtcNow().UtcTicks;
            await scope
                .ServiceProvider.GetRequiredService<TContext>()
                .Set<PushPhoneRecord>()
                .Where(row => row.Id == phone.Id && row.SealedTarget == tried)
                .ExecuteUpdateAsync(
                    set => set.SetProperty(row => row.DeadSinceUtcTicks, now),
                    limit
                );
        }
        catch (Exception error)
        {
            LogNotMarked(log, phone.App, error.GetType().Name);
        }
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
        try
        {
            await using AsyncServiceScope scope = scopes.CreateAsyncScope();
            TContext context =
                scope.ServiceProvider.GetRequiredService<TContext>();
            return await (
                from handle in context.Set<PushHandleRecord>().AsNoTracking()
                join phone in context.Set<PushPhoneRecord>().AsNoTracking()
                    on handle.PhoneId equals phone.Id
                where handle.Hash == hash
                select new Found(handle.Tag, phone)
            ).SingleOrDefaultAsync(cancellationToken);
        }
        // A provider may report a command it cancelled as an error of its own.
        catch (Exception) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(cancellationToken);
        }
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
