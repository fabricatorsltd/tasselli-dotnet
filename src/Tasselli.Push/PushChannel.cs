namespace Tasselli.Push;

// A push that was checked, with what every attempt needs.
internal sealed class PushMessage(PushRequest request, TimeProvider clock)
{
    public PushRequest Request { get; } = request;

    public TimeSpan AttemptTimeout { get; } =
        PushHttp.AttemptTimeout(request.Budget);

    public bool IsExpired => clock.GetUtcNow() >= Request.ExpiresAt;

    // The last look before an attempt: the callback, then the clock.
    public async Task<(PushTarget? Target, PushReply? Stop)> CheckAsync(
        CancellationToken budget
    )
    {
        if (IsExpired)
        {
            return (null, new(new(PushOutcome.Expired)));
        }
        PushTarget? target = await Request.Target(budget).ConfigureAwait(false);
        if (target is null)
        {
            return (null, new(new(PushOutcome.Stopped)));
        }
        if (
            target.Kind == PushTargetKind.AppleDeviceToken
            != (Request.Platform == PushPlatform.Apple)
        )
        {
            throw new InvalidOperationException(
                "The target is not one of the platform of the push."
            );
        }
        if (IsExpired)
        {
            return (null, new(new(PushOutcome.Expired)));
        }
        budget.ThrowIfCancellationRequested();
        return (target, null);
    }
}

// What one attempt ended in, and whether another one can do better.
internal sealed record PushReply(PushResult Result)
{
    public int? Status { get; init; }

    // A network error, a timeout or a 5xx.
    public bool IsTemporary { get; init; }

    // Our own token that was refused, when a new one can be had.
    public string? RefusedToken { get; init; }

    // Apple or Google refuse what the host configured.
    public bool IsConfiguration { get; init; }

    public override string ToString() => $"[push reply {Result.Outcome}]";
}

// The push service of one app.
internal interface IPushChannel : IDisposable
{
    // Null when the access token is still the refused one, so there is nothing
    // new to try.
    Task<PushReply?> AttemptAsync(
        PushMessage message,
        string? refusedToken,
        CancellationToken budget
    );
}
