#pragma warning disable CA2000 // The using declaration owns the harness; the analyzer cannot follow the fluent chain that builds it.
using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Search;
using static Tasselli.Search.Tests.SearchHarness;

namespace Tasselli.Search.Tests;

public sealed class SearchInterpreterTests
{
    [Fact]
    public async Task OverlappingFiltersAreAllKeptAndEveryInterpreterSeesTheSameText()
    {
        Pattern number = new("number", 0, @"\b\d{3}\b", (m, _) =>
            new SearchIdentifierFilter("number", m.Value)
        );
        Pattern amount = new("amount", 1, @"\b\d{3}\b", (m, _) =>
            new SearchAmountFilter(
                decimal.Parse(m.Value, CultureInfo.InvariantCulture),
                null
            )
        );
        await using SearchHarness h = await Harness(null, number, amount)
            .StartAsync();

        SearchQuery query = await QueryAsync(h, "pay 142 now");

        Assert.Equal(2, query.Filters.Length);
        Assert.Equal("number", query.Filters[0].Interpreter);
        Assert.Equal("amount", query.Filters[1].Interpreter);
        Assert.Equal(new SearchSpan(4, 3), query.Filters[0].Span);
        Assert.Equal(
            ["pay 142 now", "pay 142 now"],
            [number.Seen, amount.Seen]
        );
        // The union of the spans leaves "pay now".
        Assert.Equal("pay now", query.Residual);
        Assert.Equal("pay 142 now", query.Text);
    }

    [Fact]
    public async Task InterpretersRunInAscendingOrderWithTiesByIdOrdinal()
    {
        List<string> order = [];
        Fn make(string id, int rank) => new(id, rank, text =>
            {
                order.Add(id);
                return [];
            });
        await using SearchHarness h = await Harness(
                null,
                make("bb", 1),
                make("c", 0),
                make("aa", 1),
                make("ab", 1)
            )
            .StartAsync();

        await h.SearchAsync("example");

        Assert.Equal(["c", "aa", "ab", "bb"], order);
    }

    [Fact]
    public async Task ThePerInterpreterAndTotalCapsKeepTheFirstFiltersInInterpreterOrder()
    {
        Fn many(string id, int rank, int count) =>
            new(id, rank, text =>
                Enumerable
                    .Range(0, count)
                    .Select(n =>
                        (SearchFilter)
                            new SearchIdentifierFilter(
                                id,
                                n.ToString(CultureInfo.InvariantCulture)
                            )
                    )
            );
        await using SearchHarness h = await Harness(
                o =>
                {
                    o.MaximumFilters = 5;
                    o.MaximumFiltersPerInterpreter = 3;
                },
                many("a", 0, 10),
                many("b", 1, 10)
            )
            .StartAsync();

        SearchQuery query = await QueryAsync(h, "example");

        Assert.Equal(
            ["a", "a", "a", "b", "b"],
            query.Filters.Select(f => f.Interpreter)
        );
    }

    [Fact]
    public async Task AFilterWithASpanOutsideTheTextIsDropped()
    {
        Fn spans = new("spans", 0, text =>
            [
                new SearchIdentifierFilter("k", "in") { Span = new(0, 4) },
                new SearchIdentifierFilter("k", "past") { Span = new(5, 20) },
                new SearchIdentifierFilter("k", "negative")
                {
                    Span = new(-1, 2),
                },
                new SearchIdentifierFilter("k", "length") { Span = new(2, -1) },
            ]
        );
        await using SearchHarness h = await Harness(null, spans).StartAsync();

        SearchQuery query = await QueryAsync(h, "abcdefgh");

        SearchFilter only = Assert.Single(query.Filters);
        Assert.Equal("efgh", query.Residual);
        Assert.Equal("spans", only.Interpreter);
    }

    [Fact]
    public async Task AThrowingInterpreterIsSkippedCountedAndItsMessageNeverLogged()
    {
        using MeterSink meters = new();
        Fn broken = new("broken", 0, text =>
            throw new InvalidOperationException("tax-canary-msg")
        );
        Fn good = new("good", 1, text =>
            [new SearchIdentifierFilter("k", "v")]
        );
        await using SearchHarness h = await Harness(null, broken, good)
            .StartAsync();

        SearchQuery query = await QueryAsync(h, "example");

        Assert.Equal("good", Assert.Single(query.Filters).Interpreter);
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.search.interpreter.failures",
                ("tasselli.search.interpreter", "broken")
            )
        );
        Assert.DoesNotContain(
            "tax-canary-msg",
            h.Logs.All,
            StringComparison.Ordinal
        );
        Assert.Contains("broken", h.Logs.All, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AFilterOfAnInterpreterThatThrowsLaterIsDiscarded()
    {
        Fn half = new("half", 0, text => Half());
        static IEnumerable<SearchFilter> Half()
        {
            yield return new SearchIdentifierFilter("k", "v");
            throw new InvalidOperationException("x");
        }
        await using SearchHarness h = await Harness(null, half).StartAsync();

        Assert.Empty((await QueryAsync(h, "example")).Filters);
    }

    [Fact]
    public async Task ASlowInterpreterIsLoggedByIdAndStillUsed()
    {
        using MeterSink meters = new();
        Fn slow = new("slow", 0, text =>
        {
            Thread.Sleep(40);
            return [new SearchIdentifierFilter("k", "v")];
        });
        await using SearchHarness h = await Harness(
                o => o.InterpreterBudget = TimeSpan.FromMilliseconds(1),
                slow
            )
            .StartAsync();

        // The clock of the harness only moves by hand, but timestamps are
        // real: the budget is measured with them.
        SearchQuery query = await QueryAsync(h, "example");

        Assert.Single(query.Filters);
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.search.interpreter.slow",
                ("tasselli.search.interpreter", "slow")
            )
        );
        Assert.Contains("slow", h.Logs.All, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheRequestCultureReachesTheInterpreters()
    {
        Amounts amounts = new();
        await using SearchHarness h = await Harness(null, amounts).StartAsync();
        CultureInfo before = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new("it-IT");
            SearchQuery italian = await QueryAsync(h, "paid 1.234,56 today");
            CultureInfo.CurrentCulture = new("en-US");
            SearchQuery english = await QueryAsync(h, "paid 1,234.56 today");

            Assert.Equal(
                1234.56m,
                Assert
                    .IsType<SearchAmountFilter>(Assert.Single(italian.Filters))
                    .Value
            );
            Assert.Equal(
                1234.56m,
                Assert
                    .IsType<SearchAmountFilter>(Assert.Single(english.Filters))
                    .Value
            );
            Assert.Equal("paid today", english.Residual);
        }
        finally
        {
            CultureInfo.CurrentCulture = before;
        }
    }

    [Fact]
    public async Task ZeroFiltersLeaveTheTextAsTheResidual()
    {
        await using SearchHarness h = await Harness().StartAsync();

        SearchQuery query = await QueryAsync(h, "  some   text ");

        Assert.Empty(query.Filters);
        Assert.Equal("some text", query.Residual);
    }

    private static async Task<SearchQuery> QueryAsync(
        SearchHarness h,
        string text
    )
    {
        await h.SearchAsync(text);
        return h.Scripts.Of<TagA>().Queries.Last();
    }

    private static SearchHarness Harness(
        Action<SearchOptions>? configure = null,
        params ISearchInterpreter[] interpreters
    ) => new SearchHarness(configure, services =>
        {
            foreach (ISearchInterpreter interpreter in interpreters)
            {
                services.AddSingleton(interpreter);
            }
        }).Provider<TagA>(Descriptor("orders", "orders.read", "order"));

    private sealed class Pattern(
        string id,
        int order,
        string regex,
        Func<Match, string, SearchFilter> build
    ) : ISearchInterpreter
    {
        private readonly Regex _regex = new(
            regex,
            RegexOptions.NonBacktracking | RegexOptions.CultureInvariant
        );

        public string Seen { get; private set; } = "";

        public string Id => id;

        public int Order => order;

        public IEnumerable<SearchFilter> Interpret(
            string text,
            CultureInfo culture
        )
        {
            Seen = text;
            return _regex
                .Matches(text)
                .Select(match =>
                    build(match, text) with
                    {
                        Span = new(match.Index, match.Length),
                    }
                );
        }
    }

    private sealed class Fn(
        string id,
        int order,
        Func<string, IEnumerable<SearchFilter>> run
    ) : ISearchInterpreter
    {
        public string Id => id;

        public int Order => order;

        public IEnumerable<SearchFilter> Interpret(
            string text,
            CultureInfo culture
        ) => run(text);
    }

    // The sample amount interpreter of the tests: reads "1.234,56" in Italian
    // and "1,234.56" in English from the request culture.
    private sealed class Amounts : ISearchInterpreter
    {
        private static readonly Regex Number = new(
            @"\d[\d.,]*\d",
            RegexOptions.NonBacktracking | RegexOptions.CultureInvariant
        );

        public string Id => "amount";

        public int Order => 0;

        public IEnumerable<SearchFilter> Interpret(
            string text,
            CultureInfo culture
        )
        {
            foreach (Match match in Number.Matches(text))
            {
                if (
                    decimal.TryParse(
                        match.Value,
                        NumberStyles.Number,
                        culture,
                        out decimal value
                    )
                )
                {
                    yield return new SearchAmountFilter(value, null)
                    {
                        Span = new(match.Index, match.Length),
                    };
                }
            }
        }
    }
}
