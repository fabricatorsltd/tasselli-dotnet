#pragma warning disable CA2000 // The using declaration owns the harness; the analyzer cannot follow the fluent chain that builds it.
using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Search;
using Tasselli.Integrations.Tests;
using static Tasselli.Search.Tests.SearchHarness;

namespace Tasselli.Search.Tests;

[CollectionDefinition("Search meters", DisableParallelization = true)]
public sealed class SearchMeters;

[Collection("Search meters")]
public sealed class SearchTelemetryTests
{
    [Fact]
    public async Task ACanaryQueryTaxCodeAndTitleNeverAppearInASpanTagLogOrMetric()
    {
        using FlowSpans spans = new();
        using MeterSink meters = new();
        const string query = "canary-query-3f9";
        const string taxCode = "CNRXYZ80A01H501U";
        const string title = "canary-title-4c1";
        await using SearchHarness h = await new SearchHarness(
            services: services =>
                services.AddSingleton<ISearchInterpreter>(new Tax(taxCode))
        )
            .Standard()
            .StartAsync();
        h.Scripts.Of<TagA>().Run = Returns(
            new SearchHit("order", "9", title, 0.9) { Link = "/o/9" }
        );
        h.Scripts.Of<TagB>().Run = (_, _) =>
            throw new InvalidOperationException(query + taxCode + title);

        SearchAnswer answer = await h.SearchAsync(query + " " + taxCode);

        Assert.Equal(["customers"], answer.Incomplete.AsEnumerable());
        spans.AssertClean(query, taxCode, title, "9");
        spans.AssertSpans("tasselli.search", 1);
        spans.AssertSpans("tasselli.search.provider", 3);
        Activity search = Assert.Single(spans.Named("tasselli.search"));
        Assert.Equal("3", spans.Tag(search, "tasselli.search.providers"));
        Assert.Equal("1", spans.Tag(search, "tasselli.search.filters"));
        Assert.Equal("1", spans.Tag(search, "tasselli.search.result_count"));
        Assert.Equal("1", spans.Tag(search, "tasselli.search.incomplete"));
        foreach (string canary in new[] { query, taxCode, title })
        {
            Assert.DoesNotContain(canary, h.Logs.All, StringComparison.Ordinal);
            Assert.DoesNotContain(
                canary,
                meters.Everything,
                StringComparison.Ordinal
            );
        }
        Assert.Contains(spans.Named("tasselli.search.provider"), span =>
            spans.Tag(span, "tasselli.search.provider") == "customers"
            && spans.Tag(span, "tasselli.search.provider.outcome") == "failed"
        );
    }

    [Fact]
    public async Task TheRequestOutcomesAreCountedAndTheProviderIdsStayInTheCatalog()
    {
        using MeterSink meters = new();
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();

        await h.SearchAsync("example");
        await Assert.ThrowsAsync<SearchException>(() => h.SearchAsync("a"));

        Assert.Equal(
            1,
            meters.Count(
                "tasselli.search.requests",
                ("tasselli.search.outcome", "success")
            )
        );
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.search.requests",
                ("tasselli.search.outcome", "refused"),
                ("error.type", SearchErrors.InvalidInput)
            )
        );
        HashSet<string> catalog = ["orders", "customers", "invoices"];
        Assert.All(
            meters
                .Measurements.Where(item =>
                    item.Instrument.StartsWith(
                        "tasselli.search.provider",
                        StringComparison.Ordinal
                    )
                )
                .Select(item => item.Tags["tasselli.search.provider"] ?? ""),
            id => Assert.Contains(id, catalog)
        );
    }

    [Fact]
    public async Task ARefusalOverHttpIsCountedOnceWhetherTheServiceOrTheRouteRaisesIt()
    {
        using MeterSink meters = new();
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        using HttpClient unscoped = host.Client(
            ApiHost.Caller(),
            scope: "none"
        );

        // Too short: the service refuses it.
        using HttpResponseMessage shortQuery = await PostAsync(
            anna,
            """{"query":"a"}"""
        );
        // A null scope: the route refuses it before the service runs.
        using HttpResponseMessage noScope = await PostAsync(
            unscoped,
            """{"query":"abcd"}"""
        );
        // Malformed JSON: the route refuses it.
        using HttpResponseMessage broken = await PostAsync(
            anna,
            """{"query":"""
        );

        Assert.Equal(HttpStatusCode.BadRequest, shortQuery.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, noScope.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, broken.StatusCode);
        Assert.Equal(
            2,
            meters.Count(
                "tasselli.search.requests",
                ("tasselli.search.outcome", "refused"),
                ("error.type", SearchErrors.InvalidInput)
            )
        );
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.search.requests",
                ("tasselli.search.outcome", "refused"),
                ("error.type", SearchErrors.Forbidden)
            )
        );
        Assert.Equal(
            3,
            meters.Count(
                "tasselli.search.requests",
                ("tasselli.search.outcome", "refused")
            )
        );
    }

    private static async Task<HttpResponseMessage> PostAsync(
        HttpClient client,
        string body
    )
    {
        using StringContent content = new(
            body,
            System.Text.Encoding.UTF8,
            "application/json"
        );
        return await client.PostAsync(ApiHost.SearchPath, content);
    }

    private sealed class Tax(string code) : ISearchInterpreter
    {
        public string Id => "tax";

        public int Order => 0;

        public IEnumerable<SearchFilter> Interpret(
            string text,
            System.Globalization.CultureInfo culture
        )
        {
            int index = text.IndexOf(code, StringComparison.Ordinal);
            if (index >= 0)
            {
                yield return new SearchIdentifierFilter("tax-code", code)
                {
                    Span = new(index, code.Length),
                };
            }
        }
    }
}
