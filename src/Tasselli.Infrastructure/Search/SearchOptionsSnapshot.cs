using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Search;

namespace Tasselli.Infrastructure.Search;

// The published options. IOptionsMonitor alone cannot keep a last valid
// value: after a reload every read of CurrentValue validates again and throws
// while the configuration is invalid, and a listener never hears of an
// invalid reload. The snapshot builds each value itself, inside a try,
// checks it with SearchOptionsValidator and publishes only a valid one.
internal sealed class SearchOptionsSnapshot(
    IOptionsFactory<SearchOptions> factory,
    IEnumerable<IOptionsChangeTokenSource<SearchOptions>> sources,
    SearchCatalog catalog,
    ILogger<SearchOptionsSnapshot> logger
) : ISearchOptionsSnapshot, IDisposable
{
    private readonly List<IDisposable> _subscriptions = [];
    private SearchOptions? _published;
    private SearchOptions? _start;

    public SearchOptions Current =>
        Volatile.Read(ref _published)
        ?? throw new InvalidOperationException(
            "Search has not started: the host has not run its start checks."
        );

    // The validated value of the start. The bulkheads and breakers are sized
    // from it and keep their size for the life of the process.
    public SearchOptions Start =>
        _start
        ?? throw new InvalidOperationException(
            "Search has not started: the host has not run its start checks."
        );

    public bool Started => _start is not null;

    // Called by SearchStartCheck with a value it validated.
    public void Begin(SearchOptions validated)
    {
        _start = validated;
        Publish(validated);
        foreach (
            IOptionsChangeTokenSource<SearchOptions> source in sources.Where(
                source =>
                    source.Name is null || source.Name == Options.DefaultName
            )
        )
        {
            _subscriptions.Add(
                ChangeToken.OnChange(source.GetChangeToken, Reload)
            );
        }
    }

    public void Dispose()
    {
        foreach (IDisposable subscription in _subscriptions)
        {
            subscription.Dispose();
        }
    }

    internal void Reload()
    {
        try
        {
            SearchOptions created = factory.Create(Options.DefaultName);
            IReadOnlyList<string> invalid = SearchOptionsValidator.Invalid(
                created
            );
            if (invalid.Count > 0)
            {
                Reject(string.Join(", ", invalid));
                return;
            }
            Publish(created);
        }
        catch (Exception error)
        {
            Reject(error.GetType().Name);
        }
    }

    private void Reject(string members)
    {
        SearchTelemetry.OptionsRejected.Add(1);
        SearchTelemetry.OptionsRejectedWarning(logger, members);
    }

    private void Publish(SearchOptions value)
    {
        HashSet<string> providers =
        [
            .. catalog.Providers.Select(entry => entry.Descriptor.Id),
        ];
        List<(string Member, string Key)> dropped = [];
        SearchOptions copy = SearchOptionsValidator.Copy(
            value,
            providers.Contains,
            dropped
        );
        foreach ((string member, string key) in dropped)
        {
            SearchTelemetry.OptionsKeyDropped(logger, key, member);
        }
        if (_start is { } start && !ReferenceEquals(start, value))
        {
            List<string> restart = [];
            if (copy.MaximumConcurrentCalls != start.MaximumConcurrentCalls)
            {
                restart.Add(nameof(SearchOptions.MaximumConcurrentCalls));
            }
            if (copy.MaximumAbandonedCalls != start.MaximumAbandonedCalls)
            {
                restart.Add(nameof(SearchOptions.MaximumAbandonedCalls));
            }
            if (copy.BreakDuration != start.BreakDuration)
            {
                restart.Add(nameof(SearchOptions.BreakDuration));
            }
            if (restart.Count > 0)
            {
                SearchTelemetry.OptionsNeedRestart(
                    logger,
                    string.Join(", ", restart)
                );
            }
        }
        Volatile.Write(ref _published, copy);
    }
}
