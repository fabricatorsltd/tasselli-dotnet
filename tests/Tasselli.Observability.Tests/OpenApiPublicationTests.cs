using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.OpenApi;

namespace Tasselli.Integrations.Tests;

public sealed partial class OpenApiPublicationTests
{
    // A comment, an odd indent and 3.1 types: a parser would change them.
    private const string Yaml = """
        # kept as it is
        openapi: 3.1.0
        info:   { title: Orders, version: "1" }
        paths: {}
        components: { schemas: { Id: { type: [string, 'null'] } } }
        """;

    private const string Json =
        """{ "openapi":"3.1.0",  "info":{"title":"Events","version":"2"},"paths":{} }""";

    [Fact]
    public async Task WrittenDocumentsAreServedByteForByteWithoutAGenerator()
    {
        // No AddTasselliOpenApi: nothing generates a document here.
        await using WebApplication app = await StartAsync(
            Environments.Development,
            Written
        );
        using HttpClient client = app.GetTestClient();

        using HttpResponseMessage yaml = await client.GetAsync(
            "/openapi/orders.yaml"
        );
        using HttpResponseMessage json = await client.GetAsync(
            "/openapi/events.json"
        );

        Assert.Equal(
            Encoding.UTF8.GetBytes(Yaml),
            await yaml.Content.ReadAsByteArrayAsync()
        );
        Assert.Equal(
            "application/yaml",
            yaml.Content.Headers.ContentType?.ToString()
        );
        Assert.Equal(
            Encoding.UTF8.GetBytes(Json),
            await json.Content.ReadAsByteArrayAsync()
        );
        Assert.Equal(
            "application/json",
            json.Content.Headers.ContentType?.ToString()
        );
        Assert.Equal(
            "nosniff",
            Assert.Single(yaml.Headers.GetValues("X-Content-Type-Options"))
        );
        using var again = new HttpRequestMessage(
            HttpMethod.Get,
            "/openapi/orders.yaml"
        );
        again.Headers.IfNoneMatch.Add(
            Assert.IsType<EntityTagHeaderValue>(yaml.Headers.ETag)
        );
        using var head = new HttpRequestMessage(
            HttpMethod.Head,
            "/openapi/orders.yaml"
        );
        using HttpResponseMessage headers = await client.SendAsync(head);
        Assert.Equal(HttpStatusCode.OK, headers.StatusCode);
        using HttpResponseMessage unchanged = await client.SendAsync(again);
        Assert.Equal(HttpStatusCode.NotModified, unchanged.StatusCode);
    }

    [Fact]
    public async Task WrittenDocumentsReplaceTheGeneratedOne()
    {
        await using WebApplication app = await StartAsync(
            Environments.Development,
            Written,
            services => services.AddTasselliOpenApi("generated")
        );
        using HttpClient client = app.GetTestClient();

        Assert.Equal(
            HttpStatusCode.NotFound,
            (await client.GetAsync("/openapi/v1.json")).StatusCode
        );
        string page = await client.GetStringAsync("/scalar/");
        Assert.Contains(
            """
            "sources":[{"title":"Orders API","url":"openapi/orders.yaml"},{"title":"events","url":"openapi/events.json"}]
            """,
            page
        );
    }

    [Theory]
    [InlineData("/scalar/orders", "openapi/orders.yaml")]
    [InlineData("/scalar/ORDERS", "openapi/orders.yaml")]
    [InlineData("/scalar/events", "openapi/events.json")]
    public async Task ThePageOfOneDocumentReadsItsAddress(
        string path,
        string document
    )
    {
        await using WebApplication app = await StartAsync(
            Environments.Development,
            Written
        );
        using HttpClient client = app.GetTestClient();

        string page = await client.GetStringAsync(path);

        Assert.Contains($"\"url\":\"{document}\"", page);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnUnpublishedNameHasNoPage(bool generated)
    {
        await using WebApplication app = await StartAsync(
            Environments.Development,
            generated ? _ => { } : Written,
            services => services.AddTasselliOpenApi("generated")
        );
        using HttpClient client = app.GetTestClient();

        foreach (
            (string path, HttpStatusCode status) in new[]
            {
                ("/scalar/other", HttpStatusCode.NotFound),
                ("/scalar/v1%2Fother", HttpStatusCode.NotFound),
                (
                    generated ? "/scalar/v1" : "/scalar/orders",
                    HttpStatusCode.OK
                ),
                ("/scalar/", HttpStatusCode.OK),
                ("/scalar/scalar.js", HttpStatusCode.OK),
            }
        )
        {
            using HttpResponseMessage answer = await client.GetAsync(path);
            Assert.Equal(status, answer.StatusCode);
        }
    }

    [Fact]
    public async Task ProductionPublishesWrittenDocumentsOnlyWhenTold()
    {
        await using WebApplication app = await StartAsync(
            Environments.Production,
            Written
        );
        using HttpClient client = app.GetTestClient();

        Assert.Equal(
            HttpStatusCode.NotFound,
            (await client.GetAsync("/openapi/orders.yaml")).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await client.GetAsync("/scalar/")).StatusCode
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnOpenPublicationAnswersEverybodyUnderAFallbackPolicy(
        bool written
    )
    {
        await using WebApplication app = await StartAsync(
            Environments.Production,
            options =>
            {
                if (written)
                {
                    Written(options);
                }
                options.AllowAnonymous = true;
            },
            services =>
            {
                services.AddTasselliOpenApi("generated");
                services.AddAuthentication();
                services
                    .AddAuthorizationBuilder()
                    .SetFallbackPolicy(
                        new AuthorizationPolicyBuilder()
                            .RequireAssertion(_ => false)
                            .Build()
                    );
            }
        );
        using HttpClient client = app.GetTestClient();
        string document = written ? "/openapi/orders.yaml" : "/openapi/v1.json";

        Assert.Equal(
            HttpStatusCode.OK,
            (await client.GetAsync(document)).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.OK,
            (await client.GetAsync("/scalar/")).StatusCode
        );
        Endpoint[] endpoints =
        [
            .. ((IEndpointRouteBuilder)app).DataSources.SelectMany(source =>
                source.Endpoints
            ),
        ];
        Assert.NotEmpty(endpoints);
        Assert.All(endpoints, endpoint =>
        {
            Assert.NotNull(endpoint.Metadata.GetMetadata<IAllowAnonymous>());
            Assert.Null(endpoint.Metadata.GetMetadata<IAuthorizeData>());
        });
    }

    [Fact]
    public async Task APolicyCoversEveryWrittenDocumentAndThePage()
    {
        await using WebApplication app = await StartAsync(
            Environments.Development,
            options =>
            {
                Written(options);
                options.AuthorizationPolicy = "docs";
            },
            services =>
                services
                    .AddAuthorizationBuilder()
                    .AddPolicy("docs", policy =>
                        policy.RequireAssertion(_ => true)
                    )
        );

        string[] protectedRoutes =
        [
            .. ((IEndpointRouteBuilder)app)
                .DataSources.SelectMany(source => source.Endpoints)
                .OfType<RouteEndpoint>()
                .Where(endpoint =>
                    endpoint.Metadata.GetMetadata<IAuthorizeData>()?.Policy
                    == "docs"
                )
                .Select(endpoint => endpoint.RoutePattern.RawText!),
        ];

        Assert.Contains("/openapi/orders.yaml", protectedRoutes);
        Assert.Contains("/openapi/events.json", protectedRoutes);
        Assert.Contains(protectedRoutes, route =>
            route.StartsWith("/scalar/{documentName", StringComparison.Ordinal)
        );
    }

    [Theory]
    [InlineData("/scalar/")]
    [InlineData("/scalar/orders")]
    public async Task AnIsolatedPageRunsOnlyScriptsWithItsNonce(string path)
    {
        await using WebApplication app = await StartAsync(
            Environments.Development,
            options =>
            {
                Written(options);
                options.IsolatedPage = true;
            }
        );
        using HttpClient client = app.GetTestClient();

        (string first, string page) = await IsolatedAsync(client, path);
        (string second, _) = await IsolatedAsync(client, path);

        Assert.NotEqual(first, second);
        MatchCollection scripts = Script().Matches(page);
        Assert.Equal(3, scripts.Count);
        Assert.All(scripts, script =>
            Assert.Contains($"nonce=\"{first}\"", script.Value)
        );
        Assert.Contains("\"withDefaultFonts\":false", page);
        Assert.Contains("\"telemetry\":false", page);
        Assert.Contains("\"agent\":{\"disabled\":true}", page);
        Assert.Contains("\"mcp\":{\"disabled\":true}", page);
        Assert.Contains("\"showDeveloperTools\":\"never\"", page);
        Assert.Contains("\"hideClientButton\":true", page);
        Assert.DoesNotContain("\"hideTestRequestButton\":true", page);
    }

    [Fact]
    public async Task TestRequestsCanBeHiddenOnTheirOwn()
    {
        await using WebApplication app = await StartAsync(
            Environments.Development,
            options =>
            {
                Written(options);
                options.TestRequests = false;
            }
        );
        using HttpClient client = app.GetTestClient();

        using HttpResponseMessage response = await client.GetAsync("/scalar/");

        string page = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"hideTestRequestButton\":true", page);
        Assert.Contains("\"hideClientButton\":true", page);
        Assert.False(response.Headers.Contains("Content-Security-Policy"));
    }

    [Fact]
    public async Task AHostThatSetsNothingKeepsThePageItHad()
    {
        await using WebApplication app = await StartAsync(
            Environments.Development,
            _ => { },
            services => services.AddTasselliOpenApi("generated")
        );
        using HttpClient client = app.GetTestClient();

        using HttpResponseMessage response = await client.GetAsync(
            "/scalar/v1"
        );

        Assert.Contains(
            """
            {"favicon":"favicon.svg","_integration":"dotnet","sources":[{"title":"v1","url":"openapi/v1.json"}]}
            """,
            await response.Content.ReadAsStringAsync()
        );
        Assert.False(response.Headers.Contains("Content-Security-Policy"));
        Assert.Null(response.Headers.CacheControl);
        RouteEndpoint[] endpoints =
        [
            .. ((IEndpointRouteBuilder)app)
                .DataSources.SelectMany(source => source.Endpoints)
                .OfType<RouteEndpoint>()
                .Where(endpoint => endpoint.RoutePattern.Parameters.Count == 1),
        ];
        Assert.Equal(2, endpoints.Length);
        Assert.All(endpoints, endpoint =>
        {
            Assert.Null(endpoint.Metadata.GetMetadata<IAllowAnonymous>());
            Assert.Null(endpoint.Metadata.GetMetadata<IAuthorizeData>());
        });
    }

    [Theory]
    [InlineData("")]
    [InlineData("a b")]
    [InlineData("a/b")]
    [InlineData("{a}")]
    [InlineData("..")]
    [InlineData("v1\n")]
    public void ADocumentNameIsPlainText(string name) =>
        Assert.Throws<ArgumentException>(() =>
            WrittenOpenApiDocument.FromJson(name, "{}"u8)
        );

    [Fact]
    public void ADocumentNeedsContent() =>
        Assert.Throws<ArgumentException>(() =>
            WrittenOpenApiDocument.FromYaml("v1", [])
        );

    [Fact]
    public async Task ContradictoryOptionsAreRejectedBeforeMapping()
    {
        await using WebApplication app = Build(Environments.Production, null);

        Rejected(options =>
        {
            options.AllowAnonymous = true;
            options.AuthorizationPolicy = "docs";
        });
        Rejected(options =>
        {
            options.Documents.Add(
                WrittenOpenApiDocument.FromJson("orders", "{}"u8)
            );
            options.Documents.Add(
                WrittenOpenApiDocument.FromYaml("Orders", "a: 1"u8)
            );
        });
        Rejected(options =>
        {
            Written(options);
            options.DocumentRoutePattern = "/openapi/{documentName:alpha}.json";
        });
        Assert.Empty(((IEndpointRouteBuilder)app).DataSources);

        void Rejected(Action<OpenApiEndpointOptions> configure) =>
            Assert.Throws<ArgumentException>(() =>
                app.MapTasselliOpenApi(configure)
            );
    }

    private static void Written(OpenApiEndpointOptions options)
    {
        options.Documents.Add(
            WrittenOpenApiDocument.FromYaml(
                "orders",
                Encoding.UTF8.GetBytes(Yaml),
                "Orders API"
            )
        );
        options.Documents.Add(
            WrittenOpenApiDocument.FromJson(
                "events",
                Encoding.UTF8.GetBytes(Json)
            )
        );
    }

    private static async Task<(string Nonce, string Page)> IsolatedAsync(
        HttpClient client,
        string path
    )
    {
        using HttpResponseMessage response = await client.GetAsync(path);
        string policy = Assert.Single(
            response.Headers.GetValues("Content-Security-Policy")
        );
        Match nonce = Nonce().Match(policy);
        Assert.True(nonce.Success, policy);
        Assert.StartsWith("default-src 'none';", policy);
        Assert.Contains("connect-src 'self';", policy);
        Assert.True(response.Headers.CacheControl?.NoStore);
        return (
            nonce.Groups[1].Value,
            await response.Content.ReadAsStringAsync()
        );
    }

    private static WebApplication Build(
        string environment,
        Action<IServiceCollection>? services
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions { EnvironmentName = environment }
        );
        builder.WebHost.UseTestServer();
        services?.Invoke(builder.Services);
        return builder.Build();
    }

    private static async Task<WebApplication> StartAsync(
        string environment,
        Action<OpenApiEndpointOptions> configure,
        Action<IServiceCollection>? services = null
    )
    {
        WebApplication app = Build(environment, services);
        app.MapTasselliOpenApi(configure);
        await app.StartAsync();
        return app;
    }

    [GeneratedRegex("<script[^>]*>")]
    private static partial Regex Script();

    [GeneratedRegex("script-src 'nonce-([^']+)';")]
    private static partial Regex Nonce();
}
