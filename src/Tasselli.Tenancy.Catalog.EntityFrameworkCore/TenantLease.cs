using Microsoft.EntityFrameworkCore;

namespace Tasselli.Tenancy.Catalog;

// Why an operation on a tenant was refused or stopped. The reason is part of
// the documented results; the message names no tenant and no connection.
internal sealed class TenantProvisioningException(
    string reason,
    string? message = null
)
    : InvalidOperationException(
        message ?? "The operation on the tenant stopped: " + reason + "."
    )
{
    public const string Busy = "Busy";
    public const string LeaseLost = "LeaseLost";
    public const string Retired = "Retired";
    public const string OtherOrigin = "OtherOrigin";
    public const string IndexInUse = "IndexInUse";
    public const string NoIndexLeft = "NoIndexLeft";
    public const string OtherConnections = "OtherConnections";
    public const string ConnectionMissing = "ConnectionMissing";
    public const string NotEmpty = "NotEmpty";
    public const string IdentityMissing = "IdentityMissing";
    public const string NotReady = "NotReady";
    public const string NotSuspended = "NotSuspended";
    public const string ResealIncomplete = "ResealIncomplete";

    public string Reason { get; } = reason;
}

// How long a run holds a tenant. Its work ends Margin before the lease does,
// so another run that takes the tenant does not meet it. A renewal that is slow
// or fails has the rest of the time to succeed.
internal sealed record TenantLeaseTimes(
    TimeSpan Length,
    TimeSpan Renewal,
    TimeSpan Margin
)
{
    public static readonly TenantLeaseTimes Default = new(
        TimeSpan.FromMinutes(2),
        TimeSpan.FromSeconds(20),
        TimeSpan.FromSeconds(30)
    );

    /// <summary>How long one read or write of the catalog may take.</summary>
    public TimeSpan CatalogLimit { get; init; } = TimeSpan.FromSeconds(20);

    /// <summary>How long work that was cancelled has to end; Margin covers it.</summary>
    public TimeSpan Grace { get; init; } = TimeSpan.FromSeconds(5);
}

// One run that holds a tenant (RFC 0017, Create and migrate). Every write of the
// catalog goes through it: it needs the lease and changes the row that it read,
// by Version. A run that lost its lease changes nothing more.
internal sealed class TenantLease<TAccount> : IAsyncDisposable
    where TAccount : DbContext
{
    private readonly TenantCatalogStore<TAccount> _store;
    private readonly CancellationToken _caller;
    private readonly CancellationTokenSource _end;
    private readonly CancellationTokenSource _held;

    // A renewal and a step never write at the same time: one of them would
    // find a Version that it did not read.
    private readonly SemaphoreSlim _writing = new(1, 1);
    private readonly Task _renewing;
    private volatile TenantDatabaseRecord _row;
    private volatile bool _leftBehind;

    /// <summary>The row as this run wrote it last.</summary>
    public TenantDatabaseRecord Row => _row;

    /// <summary>Ends with the caller, with a lost lease and before the lease does.</summary>
    public CancellationToken Token { get; }

    public TenantLease(
        TenantCatalogStore<TAccount> store,
        TenantDatabaseRecord row,
        CancellationToken caller
    )
    {
        _store = store;
        _row = row;
        _caller = caller;
        _end = new(Remaining(row), store.Time);
        _held = CancellationTokenSource.CreateLinkedTokenSource(
            caller,
            _end.Token
        );
        Token = _held.Token;
        _renewing = RenewAsync();
    }

    /// <summary>
    /// Runs code of the host or a query on the tenant database. Work that goes
    /// on after its cancellation is left behind, and the lease then ends by
    /// itself: nobody else starts on the tenant at once.
    /// </summary>
    public async Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> work)
    {
        ThrowIfEnded();
        CancellationToken token = Token;
        // On a thread of its own: it can block.
        Task<T> running = Task.Run(() => work(token), CancellationToken.None);
        try
        {
            return await running.WaitAsync(token);
        }
        catch (Exception) when (token.IsCancellationRequested)
        {
            await Task.WhenAny(running, Task.Delay(_store.Times.Grace));
            if (!running.IsCompleted)
            {
                _leftBehind = true;
            }
            _ = CatalogCalls.ObserveAsync(running);
            ThrowIfEnded();
            throw;
        }
    }

    /// <summary>The same for work without a result.</summary>
    public Task RunAsync(Func<CancellationToken, Task> work) =>
        RunAsync(async token =>
        {
            await work(token);
            return true;
        });

    /// <summary>Renews the lease, and in the same transaction changes the row and what belongs to it.</summary>
    public async Task WriteAsync(
        Func<TAccount, TenantDatabaseRecord, CancellationToken, Task>? change =
            null
    )
    {
        try
        {
            await WriteAsync(change, release: false, Token);
        }
        catch (OperationCanceledException) when (Token.IsCancellationRequested)
        {
            ThrowIfEnded();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _end.CancelAsync();
        await _renewing;
        if (!_leftBehind)
        {
            try
            {
                await WriteAsync(null, release: true, CancellationToken.None);
            }
            catch (Exception)
            {
                // The lease ends by itself.
            }
        }
        _held.Dispose();
        _end.Dispose();
        _writing.Dispose();
    }

    private async Task WriteAsync(
        Func<TAccount, TenantDatabaseRecord, CancellationToken, Task>? change,
        bool release,
        CancellationToken cancellationToken
    )
    {
        await _writing.WaitAsync(cancellationToken);
        try
        {
            _row = await _store.WriteAsync(
                _row,
                change,
                release,
                cancellationToken
            );
            if (!release)
            {
                _end.CancelAfter(Remaining(_row));
            }
        }
        finally
        {
            _writing.Release();
        }
    }

    private async Task RenewAsync()
    {
        using var timer = new PeriodicTimer(_store.Times.Renewal, _store.Time);
        try
        {
            while (await timer.WaitForNextTickAsync(Token))
            {
                try
                {
                    await WriteAsync(null, release: false, Token);
                }
                catch (TenantProvisioningException)
                {
                    await _end.CancelAsync();
                }
                catch (Exception)
                {
                    // The next tick tries again, until the lease is about to
                    // end and Token ends the work.
                }
            }
        }
        catch (OperationCanceledException)
        {
            // The run has ended or no longer holds the tenant.
        }
    }

    private void ThrowIfEnded()
    {
        _caller.ThrowIfCancellationRequested();
        if (Token.IsCancellationRequested)
        {
            throw new TenantProvisioningException(
                TenantProvisioningException.LeaseLost
            );
        }
    }

    private TimeSpan Remaining(TenantDatabaseRecord row)
    {
        var left = TimeSpan.FromTicks(
            row.LeaseExpiresUtcTicks!.Value - _store.Time.GetUtcNow().UtcTicks
        );
        left -= _store.Times.Margin;
        return left > TimeSpan.Zero ? left : TimeSpan.Zero;
    }
}

internal static class CatalogCalls
{
    /// <summary>Runs one call to the catalog for a limited time: some drivers block, or go on after a cancellation.</summary>
    public static async Task<T> RunAsync<T>(
        Func<CancellationToken, Task<T>> call,
        TimeSpan longest,
        CancellationToken cancellationToken
    )
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limit.CancelAfter(longest);
        CancellationToken token = limit.Token;
        Task<T> running = Task.Run(() => call(token), CancellationToken.None);
        try
        {
            return await running.WaitAsync(token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
#pragma warning disable CA2025 // The call was cancelled: a token whose source is disposed after that stays cancelled.
            _ = ObserveAsync(running);
#pragma warning restore CA2025
            cancellationToken.ThrowIfCancellationRequested();
            throw new TimeoutException();
        }
    }

    /// <summary>Its message reaches no log of the host as an unobserved exception.</summary>
    public static async Task ObserveAsync(Task task) =>
        await task.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
}
