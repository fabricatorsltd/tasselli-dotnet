using Microsoft.Extensions.Logging;
using Tasselli.Application.Services;

namespace Tasselli.Infrastructure.Mailing;

// The cache calls of one phase of a read, within one time budget. A cache
// that fails or does not answer costs that time and a read, not the mail;
// after the first failure it is not asked again. The wait ends even when
// the cache ignores its token.
internal sealed class MailTemplateCacheCalls : IDisposable
{
    private static readonly TimeSpan Budget = TimeSpan.FromMilliseconds(250);

    private readonly ICacheService _cache;
    private readonly ILogger? _logger;
    private readonly string _source;
    private readonly CancellationToken _caller;
    private readonly CancellationTokenSource _budget;

    public bool Failed { get; private set; }

    public MailTemplateCacheCalls(
        ICacheService cache,
        ILogger? logger,
        string source,
        CancellationToken caller
    )
    {
        _cache = cache;
        _logger = logger;
        _source = source;
        _caller = caller;
        _budget = CancellationTokenSource.CreateLinkedTokenSource(caller);
        _budget.CancelAfter(Budget);
    }

    public async Task<T?> RunAsync<T>(
        Func<ICacheService, CancellationToken, Task<T?>> call
    )
    {
        if (Failed)
        {
            return default;
        }
        try
        {
            return await call(_cache, _budget.Token).WaitAsync(_budget.Token);
        }
        catch (Exception error) when (!_caller.IsCancellationRequested)
        {
            Failed = true;
            _logger?.LogWarning(
                "The mail template cache failed with {ErrorType}; {Source} was read.",
                error.GetType().Name,
                _source
            );
            return default;
        }
    }

    public void Dispose() => _budget.Dispose();
}
