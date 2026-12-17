using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication;

// What the provider grant pruner needs from the store, which
// AddTasselliProviderGrantStore registers and the AspNetCore hosted service
// drives. Internal: only the packages that ship with this assembly use it.
internal interface IProviderGrantHostedStore
{
    // One pass: unbound Login rows past their lifetime join the revocation
    // queue, then up to batchSize due rows are revoked through revocation.
    // Returns the rows it handled.
    Task<int> PassAsync(
        IProviderTokenRevocation revocation,
        int batchSize,
        CancellationToken cancellationToken
    );
}

// Registered by AddTasselliIdentity with the pruner's hosted service, so the
// start check of AddTasselliProviderGrantStore can tell that the pruner runs:
// the hosted service type is internal to the AspNetCore package.
internal sealed class ProviderGrantPrunerRegistration;

// Set when a revocation is queued so the pruner does not wait for its
// interval; one flag per node.
internal sealed class ProviderGrantWake
{
    private int _woken;

    internal void Signal() => Volatile.Write(ref _woken, 1);

    internal bool TryTake() => Interlocked.Exchange(ref _woken, 0) == 1;
}

// The work of the provider grant pruner (RFC 0009): a pass every five
// minutes, or at the next tick after a revocation was queued, and again at
// the next tick while a pass found more than a batch due. Each pass creates
// its own scope, so a scoped secret source, runtime provider source or
// revocation adapter resolves as it does in a request. A failed pass is
// reported to onError and tried again at the next interval; nothing here
// throws.
internal sealed class ProviderGrantHostedWork
{
    internal static readonly TimeSpan TickInterval = TimeSpan.FromSeconds(5);
    internal static readonly TimeSpan PassInterval = TimeSpan.FromMinutes(5);
    internal const int Batch = 100;

    private readonly IProviderGrantHostedStore _store;
    private readonly IServiceScopeFactory _scopes;
    private readonly ProviderGrantWake _wake;
    private readonly TimeProvider _time;
    private readonly Action<string, Exception>? _onError;
    private int _running;
    private DateTimeOffset _next = DateTimeOffset.MinValue;

    internal ProviderGrantHostedWork(
        IProviderGrantHostedStore store,
        IServiceScopeFactory scopes,
        ProviderGrantWake wake,
        TimeProvider time,
        Action<string, Exception>? onError = null
    )
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(scopes);
        ArgumentNullException.ThrowIfNull(wake);
        ArgumentNullException.ThrowIfNull(time);
        _store = store;
        _scopes = scopes;
        _wake = wake;
        _time = time;
        _onError = onError;
    }

    // One tick; a tick that finds the previous pass still running is skipped.
    internal async Task TickAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _running, 1) == 1)
        {
            return;
        }
        try
        {
            DateTimeOffset now = _time.GetUtcNow();
            bool woken = _wake.TryTake();
            if (!woken && now < _next)
            {
                return;
            }
            _next = now + PassInterval;
            int handled;
            try
            {
                await using AsyncServiceScope scope =
                    _scopes.CreateAsyncScope();
                IProviderTokenRevocation? revocation =
                    scope.ServiceProvider.GetService<IProviderTokenRevocation>();
                if (revocation is null)
                {
                    return;
                }
                handled = await _store.PassAsync(
                    revocation,
                    Batch,
                    cancellationToken
                );
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                Failed("pass", error);
                return;
            }
            if (handled >= Batch)
            {
                _next = now;
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            Volatile.Write(ref _running, 0);
        }
    }

    private void Failed(string operation, Exception error)
    {
        try
        {
            _onError?.Invoke(operation, error);
        }
#pragma warning disable CA1031 // The reporter never stops the hosted work.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }
}
