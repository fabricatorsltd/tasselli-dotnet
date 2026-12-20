using Tasselli.Application.Scoping;
using Tasselli.Application.Search;
using Tasselli.Infrastructure.Search;

namespace Tasselli.Search.Tests;

public sealed class SearchHelpersTests
{
    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("100%", "100\\%")]
    [InlineData("a_b", "a\\_b")]
    [InlineData("[abc]", "\\[abc]")]
    [InlineData("a\\b", "a\\\\b")]
    [InlineData("%_[\\", "\\%\\_\\[\\\\")]
    public void EscapeProtectsEveryLikeCharacter(
        string value,
        string expected
    ) => Assert.Equal(expected, SearchPatterns.Escape(value));

    [Fact]
    public void ContainsAndStartsWithWrapTheEscapedText()
    {
        Assert.Equal("%a\\%b%", SearchPatterns.Contains("a%b"));
        Assert.Equal("a\\_b%", SearchPatterns.StartsWith("a_b"));
        Assert.Equal("\\", SearchPatterns.EscapeCharacter);
    }

    [Theory]
    [InlineData("Café  Renée", "cafe renee")]
    [InlineData("  MIXED\tCase \n", "mixed case")]
    [InlineData("", "")]
    public void FoldRemovesMarksFoldsCaseAndCollapsesWhitespace(
        string value,
        string expected
    ) => Assert.Equal(expected, SearchText.Fold(value));

    [Fact]
    public void FoldRemovesACombiningMarkOfADecomposedLetter() =>
        Assert.Equal("cafe", SearchText.Fold("cafe" + (char)0x0301));

    [Fact]
    public void TheHitGrammarFollowsTheRfc()
    {
        Assert.True(SearchKeys.IsCatalogId("orders.v2-a"));
        Assert.False(SearchKeys.IsCatalogId("2orders"));
        Assert.False(SearchKeys.IsCatalogId("Orders"));
        Assert.False(SearchKeys.IsCatalogId(new string('a', 65)));
        Assert.True(SearchKeys.IsHitType("3d-model"));
        Assert.False(SearchKeys.IsHitType("-x"));
        Assert.True(SearchKeys.IsHitId("A.b_c:1-2"));
        Assert.False(SearchKeys.IsHitId("a b"));
        Assert.False(SearchKeys.IsHitId(new string('1', 129)));
        Assert.True(SearchKeys.IsText("Order 8812"));
        Assert.False(SearchKeys.IsText(""));
        Assert.False(SearchKeys.IsText(new string('x', 201)));
        Assert.False(SearchKeys.IsText("a\u0007b"));
        Assert.False(SearchKeys.IsText("evil" + (char)0x202E + "txt"));
        Assert.False(SearchKeys.IsText("evil" + (char)0x2066 + "txt"));
        // The bidirectional marks reorder a label too.
        Assert.False(SearchKeys.IsText("evil\u200Etxt"));
        Assert.False(SearchKeys.IsText("evil\u200Ftxt"));
        Assert.False(SearchKeys.IsText("evil\u061Ctxt"));
        // A zero-width joiner or non-joiner stays: names and emoji use them.
        Assert.True(SearchKeys.IsText("a\u200Cb\u200Dc"));
        Assert.True(SearchKeys.IsGroup("orders"));
        Assert.False(SearchKeys.IsGroup("Orders"));
    }

    [Theory]
    [InlineData("/orders/1", true)]
    [InlineData("/", true)]
    [InlineData("//evil.example", false)]
    [InlineData("/\\evil.example", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("https://evil.example/", false)]
    [InlineData("orders/1", false)]
    [InlineData("", false)]
    [InlineData("/a\nb", false)]
    public void ALinkIsARelativePath(string link, bool valid) =>
        Assert.Equal(valid, SearchKeys.IsLink(link));

    [Theory]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(1.0000001, false)]
    [InlineData(-0.1, false)]
    [InlineData(double.NaN, false)]
    [InlineData(double.PositiveInfinity, false)]
    public void AScoreIsFiniteFromZeroToOne(double score, bool valid) =>
        Assert.Equal(valid, SearchKeys.IsScore(score));

    [Fact]
    public void TheQueryIsTrimmedAndWhitespaceCollapsedAndControlCharactersRefused()
    {
        Assert.Equal("a b c", SearchKeys.NormalizeQuery("  a \t b\n\nc  "));
        Assert.Equal("", SearchKeys.NormalizeQuery("   "));
        Assert.Null(SearchKeys.NormalizeQuery("a\u0007b"));
        Assert.Null(SearchKeys.NormalizeQuery(null));
    }

    [Fact]
    public void TheRecordsAreRedacted()
    {
        const string canary = "canary-tax-code";
        WorkScope scope = new(canary, canary, canary);
        Assert.Equal("[work scope]", scope.ToString());
        Assert.DoesNotContain(
            canary,
            new SearchHit("t", canary, canary, 1)
            {
                Subtitle = canary,
            }.ToString(),
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            canary,
            new SearchResult(
                "t",
                canary,
                canary,
                canary,
                "/",
                1,
                "g"
            ).ToString(),
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            canary,
            new SearchIdentifierFilter("kind", canary).ToString(),
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            canary,
            new SearchAmountFilter(1, canary).ToString(),
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            canary,
            new SearchAnswer(
                [new SearchResult("t", canary, canary, null, "/", 1, "g")],
                [canary],
                false
            ).ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void TheDefaultOptionsAreValidAndEachBoundIsChecked()
    {
        Assert.Empty(SearchOptionsValidator.Invalid(new SearchOptions()));
        foreach (
            (string member, Action<SearchOptions> change) in ((
                string,
                Action<SearchOptions>
            )[])
                [
                    ("MinimumQueryLength", o => o.MinimumQueryLength = 0),
                    ("MinimumQueryLength", o => o.MinimumQueryLength = 11),
                    ("MaximumQueryLength", o => o.MaximumQueryLength = 15),
                    ("MaximumQueryLength", o => o.MaximumQueryLength = 501),
                    ("Deadline", o =>
                        o.Deadline = TimeSpan.FromMilliseconds(199)
                    ),
                    ("Deadline", o => o.Deadline = TimeSpan.FromSeconds(16)),
                    ("ProviderTimeout", o =>
                        o.ProviderTimeout = TimeSpan.FromMilliseconds(99)
                    ),
                    ("ProviderTimeout", o =>
                        o.ProviderTimeout = TimeSpan.FromSeconds(16)
                    ),
                    ("AuthorizationTimeout", o =>
                        o.AuthorizationTimeout = TimeSpan.FromMilliseconds(99)
                    ),
                    ("AuthorizationTimeout", o =>
                        o.AuthorizationTimeout = TimeSpan.FromSeconds(11)
                    ),
                    ("MaximumResultsPerProvider", o =>
                        o.MaximumResultsPerProvider = 0
                    ),
                    ("MaximumResultsPerProvider", o =>
                        o.MaximumResultsPerProvider = 101
                    ),
                    ("MaximumResults", o => o.MaximumResults = 0),
                    ("MaximumResults", o => o.MaximumResults = 201),
                    ("MaximumFilters", o => o.MaximumFilters = -1),
                    ("MaximumFilters", o => o.MaximumFilters = 33),
                    ("MaximumFiltersPerInterpreter", o =>
                        o.MaximumFiltersPerInterpreter = 0
                    ),
                    ("MaximumFiltersPerInterpreter", o =>
                        o.MaximumFiltersPerInterpreter = 9
                    ),
                    ("InterpreterBudget", o =>
                        o.InterpreterBudget = TimeSpan.Zero
                    ),
                    ("InterpreterBudget", o =>
                        o.InterpreterBudget = TimeSpan.FromMilliseconds(501)
                    ),
                    ("MaximumConcurrentCalls", o =>
                        o.MaximumConcurrentCalls = 0
                    ),
                    ("MaximumConcurrentCalls", o =>
                        o.MaximumConcurrentCalls = 257
                    ),
                    ("MaximumAbandonedCalls", o => o.MaximumAbandonedCalls = 0),
                    ("MaximumAbandonedCalls", o =>
                        o.MaximumAbandonedCalls = 17
                    ),
                    ("BreakDuration", o =>
                        o.BreakDuration = TimeSpan.FromSeconds(4)
                    ),
                    ("BreakDuration", o =>
                        o.BreakDuration = TimeSpan.FromMinutes(6)
                    ),
                    ("Weights", o => o.Weights["a"] = 0),
                    ("Weights", o => o.Weights["a"] = 10.5),
                    ("Weights", o => o.Weights["a"] = double.NaN),
                    ("ProviderTimeouts", o =>
                        o.ProviderTimeouts["a"] = TimeSpan.FromMilliseconds(99)
                    ),
                    ("ProviderTimeouts", o =>
                        o.ProviderTimeouts["a"] = TimeSpan.FromSeconds(16)
                    ),
                ]
        )
        {
            SearchOptions options = new();
            change(options);
            Assert.Contains(member, SearchOptionsValidator.Invalid(options));
        }
    }
}
