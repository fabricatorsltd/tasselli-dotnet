using System.Runtime.CompilerServices;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery;

// The run as its steps see it. It holds the row and its lease: whatever it
// writes goes through the token, so a run that lost it changes nothing more.
internal sealed class RecoveryRun(
    IRecoveryStateStore store,
    TimeProvider clock,
    IRecoveryHistory? history,
    RecoveryOptions options,
    RecoveryRequest request,
    RecoveryState row
) : RecoveryContext
{
    public static readonly TimeSpan LeaseTime = TimeSpan.FromMinutes(10);

    public override Guid RunId { get; } = row.RunId!.Value;

    public override RecoveryRequest Request { get; } =
        request with
        {
            StoppedAt = row.StoppedAt,
        };

    public override DateTimeOffset HoldUntil { get; } =
        row.StoppedAt!.Value + options.MaxClockSkew;

    public override bool WithoutHistory => history is null;

    // Stays true: a step can catch the exception and go on.
    public bool Lost { get; private set; }

    public RecoveryState Row { get; private set; } = row;

    public override async IAsyncEnumerable<RecoveryEvent> HistoryAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        if (history is null || Request.Purpose == RecoveryPurpose.Copy)
        {
            yield break;
        }
        await foreach (
            RecoveryEvent item in history.ReadAsync(
                Request.RestorePoint - options.MaxClockSkew,
                cancellationToken
            )
        )
        {
            yield return item;
        }
    }

    public override async Task ContinueAsync(
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Request.Apply)
        {
            await WriteAsync(Row, cancellationToken);
        }
    }

    // Takes the row as the plan saw it. False when another process changed it
    // since.
    public async Task<bool> ClaimAsync(
        RecoveryState? seen,
        CancellationToken cancellationToken
    )
    {
        // Written before any step: an attempt can die after its work and before
        // the mark of the step, and the next one still says what it left.
        RecoveryState next =
            WithoutHistory && Request.Purpose != RecoveryPurpose.Copy
                ? Row.NoteNoHistory()
                : Row;
        RecoveryState taken = next with
        {
            LeaseToken = Guid.NewGuid(),
            LeaseExpires = clock.GetUtcNow() + LeaseTime,
        };
        bool claimed = seen is null
            ? await store.AddAsync(taken, cancellationToken)
            : await store.ReplaceAsync(seen, taken, cancellationToken);
        if (claimed)
        {
            Row = taken;
        }
        return claimed;
    }

    // Only the names that are missing. The others can be the work of a process
    // that had a history when this one has none.
    public Task RecordAsync(
        IEnumerable<string> names,
        RecoveryStepState state,
        CancellationToken cancellationToken
    ) =>
        WriteAsync(
            Row.Mark(
                names.Except(Row.Marks().Keys),
                new RecoveryStepMark(
                    state,
                    WithoutHistory: WithoutHistory
                    && Request.Purpose != RecoveryPurpose.Copy
                        ? RunId
                        : null
                )
            ),
            cancellationToken
        );

    // The number never goes down in its own environment: the process that adds
    // a missing step can still have an older one. A copy takes the number of
    // the host it is for.
    public Task CompleteAsync(CancellationToken cancellationToken) =>
        EndAsync(
            Row.DropNote() with
            {
                Generation =
                    Row.Environment == options.Environment
                        ? Math.Max(Row.Generation, options.Generation!.Value)
                        : options.Generation!.Value,
                Environment = options.Environment,
                RunId = null,
            },
            cancellationToken
        );

    // Lets the next run begin at once. When it fails, the lease ends by itself.
    public async Task ReleaseAsync()
    {
        if (Lost || !Request.Apply)
        {
            return;
        }
        try
        {
            await EndAsync(Row, CancellationToken.None);
        }
        catch (Exception)
        {
            // The caller reports why the run stopped.
        }
    }

    private Task EndAsync(
        RecoveryState next,
        CancellationToken cancellationToken
    ) =>
        StoreAsync(
            next with
            {
                LeaseToken = null,
                LeaseExpires = null,
            },
            cancellationToken
        );

    private Task WriteAsync(
        RecoveryState next,
        CancellationToken cancellationToken
    ) =>
        StoreAsync(
            next with
            {
                LeaseExpires = clock.GetUtcNow() + LeaseTime,
            },
            cancellationToken
        );

    private async Task StoreAsync(
        RecoveryState next,
        CancellationToken cancellationToken
    )
    {
        if (
            Lost
            || !await store.WriteAsync(
                Row.LeaseToken!.Value,
                next,
                cancellationToken
            )
        )
        {
            Lost = true;
            throw new RecoveryLeaseLostException();
        }
        Row = next;
    }
}

internal static class RecoveryWait
{
    private static readonly TimeSpan Pause = TimeSpan.FromMinutes(1);

    // Waits for an instant and keeps the lease of the run meanwhile.
    public static async Task UntilAsync(
        RecoveryContext context,
        TimeProvider clock,
        DateTimeOffset until,
        CancellationToken cancellationToken
    )
    {
        while (until - clock.GetUtcNow() is var left && left > TimeSpan.Zero)
        {
            await context.ContinueAsync(cancellationToken);
            // A timer counts whole milliseconds.
            await Task.Delay(
                left < Pause ? left + TimeSpan.FromMilliseconds(1) : Pause,
                clock,
                cancellationToken
            );
        }
    }
}
