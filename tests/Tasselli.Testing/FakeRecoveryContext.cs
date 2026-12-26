using System.Runtime.CompilerServices;
using Tasselli.Application.Recovery;

namespace Tasselli.Integrations.Tests;

// The run a recovery step belongs to, without a runner: it carries what the
// test gives it, counts the calls of ContinueAsync and can lose the lease at
// one of them and at every later one, as a run that another one took over.
// The history is empty without one and in a copy, whatever the test gave.
internal sealed class FakeRecoveryContext : RecoveryContext
{
    public static readonly DateTimeOffset RestorePoint = new(
        2026,
        11,
        18,
        11,
        0,
        0,
        TimeSpan.Zero
    );

    private readonly RecoveryRequest _request = new(RestorePoint, "ops:restore")
    {
        StoppedAt = RestorePoint.AddMinutes(30),
        Apply = true,
    };
    private readonly DateTimeOffset? _holdUntil;
    private readonly bool _withoutHistory;

    public override Guid RunId => Run;

    public override RecoveryRequest Request => _request;

    // Five minutes after StoppedAt, unless the test sets it.
    public override DateTimeOffset HoldUntil =>
        _holdUntil ?? _request.StoppedAt!.Value.AddMinutes(5);

    public override bool WithoutHistory => _withoutHistory;

    // A second context with the same Run is the same run, resumed.
    public Guid Run { get; init; } = Guid.NewGuid();

    public RecoveryRequest With
    {
        init => _request = value;
    }

    public bool Apply
    {
        init => _request = _request with { Apply = value };
    }

    public RecoveryPurpose Purpose
    {
        init => _request = _request with { Purpose = value };
    }

    public DateTimeOffset Hold
    {
        init => _holdUntil = value;
    }

    public bool NoHistory
    {
        init => _withoutHistory = value;
    }

    public IReadOnlyList<RecoveryEvent> History { get; init; } = [];

    // The call of ContinueAsync that finds the lease gone, from 1.
    public int? LoseLeaseAt { get; init; }

    public int Continued { get; private set; }

    public override async IAsyncEnumerable<RecoveryEvent> HistoryAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        if (_withoutHistory || _request.Purpose == RecoveryPurpose.Copy)
        {
            yield break;
        }
        foreach (RecoveryEvent item in History)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await Task.Yield();
            yield return item;
        }
    }

    public override Task ContinueAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Continued++;
        return Continued >= LoseLeaseAt
            ? Task.FromException(new RecoveryLeaseLostException())
            : Task.CompletedTask;
    }
}
