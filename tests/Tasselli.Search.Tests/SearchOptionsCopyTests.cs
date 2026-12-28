using Tasselli.Application.Search;
using Tasselli.Infrastructure.Search;
using Tasselli.Integrations.Tests;

namespace Tasselli.Search.Tests;

// The published snapshot is copied by hand: it has every option.
public sealed class SearchOptionsCopyTests
{
    [Fact]
    public void TheSnapshotHasEveryOption()
    {
        var options = new SearchOptions
        {
            MinimumQueryLength = 3,
            MaximumQueryLength = 201,
            Deadline = TimeSpan.FromSeconds(3),
            ProviderTimeout = TimeSpan.FromSeconds(1.5),
            AuthorizationTimeout = TimeSpan.FromSeconds(1.25),
            MaximumResultsPerProvider = 21,
            MaximumResults = 51,
            MaximumFilters = 9,
            MaximumFiltersPerInterpreter = 5,
            InterpreterBudget = TimeSpan.FromSeconds(1.75),
            MaximumConcurrentCalls = 17,
            MaximumAbandonedCalls = 5,
            BreakDuration = TimeSpan.FromSeconds(31),
        };
        options.Weights["orders"] = 2;
        options.ProviderTimeouts["orders"] = TimeSpan.FromSeconds(1);

        SearchOptions copy = SearchOptionsValidator.Copy(
            options,
            _ => true,
            []
        );

        OptionCopies.AssertComplete(options, copy);
        Assert.Equal(options.Weights, copy.Weights);
        Assert.Equal(options.ProviderTimeouts, copy.ProviderTimeouts);
    }
}
