using System.Collections.Immutable;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.Access;

/// <summary>Loads the runtime source blocks of an IAccessPolicyStore into an AccessPolicySnapshot and refreshes them every 30 seconds. Run StartAsync from a hosted service at startup; Dispose stops the timer. A failed read, or a list the snapshot refuses, is passed to onError and counted as a store error, and the previous list stays; the snapshot answers Unavailable once its last good list is 5 minutes old.</summary>
public sealed class AccessBlockRefresher : IDisposable
{
    private readonly Func<
        CancellationToken,
        Task<ImmutableArray<SourceBlock>>
    > _list;
    private readonly AccessPolicySnapshot _snapshot;
    private readonly TimeProvider _time;
    private readonly Action<Exception>? _onError;
    private readonly Action<IReadOnlyList<string>>? _onOverlap;
    private readonly SemaphoreSlim _running = new(1, 1);
    private ITimer? _timer;
    private CancellationTokenSource? _stopped = new();

    /// <summary>How often the list is read.</summary>
    public static TimeSpan Interval { get; } = TimeSpan.FromSeconds(30);

    /// <summary>The refresher of a snapshot over a store; onError receives the exception of a failed refresh and must not throw.</summary>
    public AccessBlockRefresher(
        IAccessPolicyStore store,
        AccessPolicySnapshot snapshot,
        TimeProvider? time = null,
        Action<Exception>? onError = null
    )
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(snapshot);
        _list = store.ListBlocksAsync;
        _snapshot = snapshot;
        _time = time ?? TimeProvider.System;
        _onError = onError;
    }

    // The refresher of the access hosted service: list reads the blocks
    // (from a scope of its own) and onOverlap receives the ids of the
    // blocks a refused list holds inside a host zone, a BFF peer or the
    // infrastructure networks.
    internal AccessBlockRefresher(
        Func<CancellationToken, Task<ImmutableArray<SourceBlock>>> list,
        AccessPolicySnapshot snapshot,
        TimeProvider time,
        Action<Exception>? onError,
        Action<IReadOnlyList<string>>? onOverlap
    )
    {
        ArgumentNullException.ThrowIfNull(list);
        ArgumentNullException.ThrowIfNull(snapshot);
        _list = list;
        _snapshot = snapshot;
        _time = time;
        _onError = onError;
        _onOverlap = onOverlap;
    }

    /// <summary>Does the first load, which never throws for a failed read, and starts the 30 second timer. A second call only loads again.</summary>
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await RefreshAsync(cancellationToken);
        if (_timer is null && _stopped is not null)
        {
            _timer = _time.CreateTimer(
                _ => _ = TickAsync(),
                null,
                Interval,
                Interval
            );
        }
    }

    /// <summary>Reads the blocks once and installs them; false when the read or the install failed and the previous list stays. The instant the read began stamps the list, so a slow read never replaces a newer one.</summary>
    public async Task<bool> RefreshAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset startedAt = _time.GetUtcNow();
        ImmutableArray<SourceBlock> blocks = default;
        try
        {
            blocks = await _list(cancellationToken);
            _snapshot.ReplaceRuntimeBlocks(blocks, startedAt);
            return true;
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            AccessTelemetry.ZoneStoreError();
            _onError?.Invoke(error);
            if (
                _onOverlap is not null
                && error is StrongAuthenticationException
                && AccessPolicyValidator.OverlappingBlockIds(
                    blocks,
                    _snapshot.HostZones,
                    _snapshot.Options
                )
                    is { Count: > 0 } overlapping
            )
            {
                _onOverlap(overlapping);
            }
            return false;
        }
    }

    public void Dispose()
    {
        CancellationTokenSource? stopped = Interlocked.Exchange(
            ref _stopped,
            null
        );
        _timer?.Dispose();
        stopped?.Cancel();
        stopped?.Dispose();
        _running.Dispose();
    }

    // One refresh at a time: a tick that finds the previous one still
    // running is skipped.
    private async Task TickAsync()
    {
        CancellationTokenSource? stopped = _stopped;
        if (stopped is null)
        {
            return;
        }
        try
        {
            if (!await _running.WaitAsync(0))
            {
                return;
            }
            try
            {
                await RefreshAsync(stopped.Token);
            }
            finally
            {
                _running.Release();
            }
        }
        catch (ObjectDisposedException) { }
    }
}
