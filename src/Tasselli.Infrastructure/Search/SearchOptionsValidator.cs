using Tasselli.Application.Search;

namespace Tasselli.Infrastructure.Search;

// Checks values and ranges only. The provider ids used as keys of Weights and
// ProviderTimeouts are checked by SearchStartCheck, and a later reload drops
// the keys that name no provider.
internal static class SearchOptionsValidator
{
    private static readonly TimeSpan MinimumTimeout = TimeSpan.FromMilliseconds(
        100
    );
    private static readonly TimeSpan MaximumProviderTimeout =
        TimeSpan.FromSeconds(15);

    // The names of the members that are out of range.
    public static IReadOnlyList<string> Invalid(SearchOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        List<string> invalid = [];
        Check(
            invalid,
            nameof(SearchOptions.MinimumQueryLength),
            options.MinimumQueryLength is >= 1 and <= 10
        );
        Check(
            invalid,
            nameof(SearchOptions.MaximumQueryLength),
            options.MaximumQueryLength is >= 16 and <= 500
        );
        Check(
            invalid,
            nameof(SearchOptions.Deadline),
            Within(
                options.Deadline,
                TimeSpan.FromMilliseconds(200),
                TimeSpan.FromSeconds(15)
            )
        );
        Check(
            invalid,
            nameof(SearchOptions.ProviderTimeout),
            Within(
                options.ProviderTimeout,
                MinimumTimeout,
                MaximumProviderTimeout
            )
        );
        Check(
            invalid,
            nameof(SearchOptions.AuthorizationTimeout),
            Within(
                options.AuthorizationTimeout,
                MinimumTimeout,
                TimeSpan.FromSeconds(10)
            )
        );
        Check(
            invalid,
            nameof(SearchOptions.MaximumResultsPerProvider),
            options.MaximumResultsPerProvider is >= 1 and <= 100
        );
        Check(
            invalid,
            nameof(SearchOptions.MaximumResults),
            options.MaximumResults is >= 1 and <= 200
        );
        Check(
            invalid,
            nameof(SearchOptions.MaximumFilters),
            options.MaximumFilters is >= 0 and <= 32
        );
        Check(
            invalid,
            nameof(SearchOptions.MaximumFiltersPerInterpreter),
            options.MaximumFiltersPerInterpreter >= 1
                && options.MaximumFiltersPerInterpreter
                    <= Math.Max(1, options.MaximumFilters)
        );
        Check(
            invalid,
            nameof(SearchOptions.InterpreterBudget),
            Within(
                options.InterpreterBudget,
                TimeSpan.FromMilliseconds(1),
                TimeSpan.FromMilliseconds(500)
            )
        );
        Check(
            invalid,
            nameof(SearchOptions.MaximumConcurrentCalls),
            options.MaximumConcurrentCalls is >= 1 and <= 256
        );
        Check(
            invalid,
            nameof(SearchOptions.MaximumAbandonedCalls),
            options.MaximumAbandonedCalls >= 1
                && options.MaximumAbandonedCalls
                    <= options.MaximumConcurrentCalls
        );
        Check(
            invalid,
            nameof(SearchOptions.BreakDuration),
            Within(
                options.BreakDuration,
                TimeSpan.FromSeconds(5),
                TimeSpan.FromMinutes(5)
            )
        );
        Check(
            invalid,
            nameof(SearchOptions.Weights),
            options.Weights.Values.All(weight =>
                double.IsFinite(weight) && weight is > 0 and <= 10
            )
        );
        Check(
            invalid,
            nameof(SearchOptions.ProviderTimeouts),
            options.ProviderTimeouts.Values.All(timeout =>
                Within(timeout, MinimumTimeout, MaximumProviderTimeout)
            )
        );
        return invalid;
    }

    internal static bool IsProviderTimeout(TimeSpan value) =>
        Within(value, MinimumTimeout, MaximumProviderTimeout);

    // A copy for the published snapshot. Keys of Weights and ProviderTimeouts
    // that name no provider are left out and reported.
    public static SearchOptions Copy(
        SearchOptions options,
        Func<string, bool> isProvider,
        ICollection<(string Member, string Key)> dropped
    )
    {
        SearchOptions copy = new()
        {
            MinimumQueryLength = options.MinimumQueryLength,
            MaximumQueryLength = options.MaximumQueryLength,
            Deadline = options.Deadline,
            ProviderTimeout = options.ProviderTimeout,
            AuthorizationTimeout = options.AuthorizationTimeout,
            MaximumResultsPerProvider = options.MaximumResultsPerProvider,
            MaximumResults = options.MaximumResults,
            MaximumFilters = options.MaximumFilters,
            MaximumFiltersPerInterpreter = options.MaximumFiltersPerInterpreter,
            InterpreterBudget = options.InterpreterBudget,
            MaximumConcurrentCalls = options.MaximumConcurrentCalls,
            MaximumAbandonedCalls = options.MaximumAbandonedCalls,
            BreakDuration = options.BreakDuration,
        };
        foreach (KeyValuePair<string, double> pair in options.Weights)
        {
            if (isProvider(pair.Key))
            {
                copy.Weights[pair.Key] = pair.Value;
            }
            else
            {
                dropped.Add((nameof(SearchOptions.Weights), pair.Key));
            }
        }
        foreach (
            KeyValuePair<string, TimeSpan> pair in options.ProviderTimeouts
        )
        {
            if (isProvider(pair.Key))
            {
                copy.ProviderTimeouts[pair.Key] = pair.Value;
            }
            else
            {
                dropped.Add((nameof(SearchOptions.ProviderTimeouts), pair.Key));
            }
        }
        return copy;
    }

    private static void Check(List<string> invalid, string member, bool valid)
    {
        if (!valid)
        {
            invalid.Add(member);
        }
    }

    private static bool Within(
        TimeSpan value,
        TimeSpan minimum,
        TimeSpan maximum
    ) => value >= minimum && value <= maximum;
}
