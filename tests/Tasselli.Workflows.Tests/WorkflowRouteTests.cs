using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Workflows.AspNetCore;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.WorkflowManagementScenarios;

namespace Tasselli.Workflows.Tests;

public sealed class WorkflowRouteTests
{
    private const string Query = "?scope=" + Scope;

    private static readonly string[] WrongCreations =
    [
        "{}",
        """{"kind":"ticket"}""",
        """{"kind":1,"variant":"bug"}""",
        """{"kind":"\ud800","variant":"bug"}""",
        """{"kind":"ticket","variant":"\ud800"}""",
        """{"kind":"ticket","variant":"nobody-offers"}""",
        """{"kind":"order","variant":"bug"}""",
    ];

    [Fact]
    public async Task NoRouteIsAnonymous()
    {
        await using WorkflowHttpFixture fixture =
            await WorkflowHttpFixture.CreateAsync();
        Guid id = await OnlyAsync(fixture.Store);

        Assert.Equal(9, fixture.Endpoints.Count);
        Assert.All(fixture.Endpoints, endpoint =>
        {
            Assert.Equal(
                "drawers",
                endpoint.Metadata.GetMetadata<IAuthorizeData>()?.Policy
            );
            Assert.Equal(
                "workflows",
                endpoint
                    .Metadata.GetMetadata<EnableRateLimitingAttribute>()
                    ?.PolicyName
            );
            Assert.Null(endpoint.Metadata.GetMetadata<IAllowAnonymous>());
        });
        foreach ((HttpMethod method, string path, string? body) in Routes(id))
        {
            using HttpResponseMessage response = await fixture.SendAsync(
                method,
                path + Join(path) + "scope=" + Scope,
                body,
                user: null
            );
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }
        Assert.Empty(fixture.Access.Asked);
    }

    [Fact]
    public async Task ARefusalIsTheAnswerOfAWorkflowThatDoesNotExist()
    {
        await using WorkflowHttpFixture fixture =
            await WorkflowHttpFixture.CreateAsync();
        Guid id = await OnlyAsync(fixture.Store);
        await SaveAsync(fixture.Store, id, 0, Drawing("new", "closed"));
        string unknown = await fixture.TextAsync(
            HttpMethod.Get,
            "/w/workflows/" + Guid.NewGuid() + Query,
            HttpStatusCode.NotFound
        );
        Assert.Contains(
            "Workflows.NotFound",
            unknown,
            StringComparison.Ordinal
        );

        // Also with a body that cannot be read.
        fixture.Access.Allow = (_, _) => false;
        fixture.Variants.Asked.Clear();
        foreach ((HttpMethod method, string path, string? body) in Routes(id))
        {
            foreach (string? sent in new[] { body, body is null ? null : "{" })
            {
                Assert.Equal(
                    unknown,
                    await fixture.TextAsync(
                        method,
                        path + Join(path) + "scope=" + Scope,
                        HttpStatusCode.NotFound,
                        sent
                    )
                );
            }
        }
        // Someone who manages no kind here is refused before the database is opened.
        fixture.Store.Commands.Clear();
        foreach ((HttpMethod method, string path, string? body) in Routes(id))
        {
            await fixture.TextAsync(
                method,
                path + Join(path) + "scope=" + Scope,
                HttpStatusCode.NotFound,
                body
            );
        }
        Assert.Empty(fixture.Store.Commands);
        // Nothing was asked of the host for someone who may not see it.
        Assert.Empty(fixture.Variants.Asked);

        fixture.Access.Allow = (_, _) => true;
        foreach (
            string query in new[]
            {
                "",
                "?scope=",
                "?scope=" + Other,
                "?scope=tasselli:account",
                "?scope=a%20b",
                Query + "&scope=" + Scope,
            }
        )
        {
            foreach (
                (HttpMethod method, string path, string? body) in Routes(id)
                    .Where(route =>
                        query != "?scope=" + Other
                        || route.Path.Contains(id.ToString())
                    )
            )
            {
                Assert.Equal(
                    unknown,
                    await fixture.TextAsync(
                        method,
                        path
                            + (
                                path.Contains('?')
                                    ? query.Replace('?', '&')
                                    : query
                            ),
                        HttpStatusCode.NotFound,
                        body
                    )
                );
            }
        }
        Assert.Equal(
            unknown,
            await fixture.TextAsync(
                HttpMethod.Get,
                "/w/workflows/not-an-id" + Query,
                HttpStatusCode.NotFound
            )
        );
        WorkflowDetail detail = await GetAsync(fixture.Store, id);
        Assert.Equal(
            (1, true),
            (detail.Summary.Revision, detail.Summary.HasDraft)
        );
    }

    [Fact]
    public async Task AccessIsAskedForEachKind()
    {
        await using WorkflowHttpFixture fixture =
            await WorkflowHttpFixture.CreateAsync();
        Assert.True(
            await fixture.Store.SeedAsync(Drawing("new"), kind: "order")
        );
        IReadOnlyList<WorkflowSummary> all = await ListAsync(
            fixture.Store,
            Scope
        );
        Assert.Equal(["ticket", "order"], all.Select(item => item.Kind));
        fixture.Access.Allow = (scope, kind) =>
            scope == Scope && kind == "order";
        fixture.Variants.Asked.Clear();

        JsonElement kinds = await fixture.ValueAsync(
            HttpMethod.Get,
            "/w/kinds" + Query
        );
        JsonElement list = await fixture.ValueAsync(
            HttpMethod.Get,
            "/w/workflows" + Query
        );

        Assert.Equal(
            "order",
            Assert
                .Single(kinds.GetProperty("kinds").EnumerateArray())
                .GetProperty("key")
                .GetString()
        );
        Assert.Equal(
            all[1].Id,
            Assert
                .Single(list.GetProperty("workflows").EnumerateArray())
                .GetProperty("id")
                .GetGuid()
        );
        await fixture.TextAsync(
            HttpMethod.Get,
            "/w/workflows/" + all[0].Id + Query,
            HttpStatusCode.NotFound
        );
        await fixture.TextAsync(
            HttpMethod.Post,
            "/w/workflows" + Query,
            HttpStatusCode.NotFound,
            """{"kind":"ticket","variant":"bug"}"""
        );
        Assert.Empty(fixture.Variants.Asked);
    }

    // The whole way of an editor, with the shapes it relies on. No answer holds anything of an entity.
    [Fact]
    public async Task AnEditorDrawsAndPublishes()
    {
        await using WorkflowHttpFixture fixture =
            await WorkflowHttpFixture.CreateAsync();
        const string secret = "Unmistakable subject";
        await fixture.Store.TicketAsync("new", ticket =>
        {
            ticket.Subject = secret;
            ticket.Resolution = secret;
            ticket.RequesterEmail = secret;
        });

        JsonElement kinds = await fixture.ValueAsync(
            HttpMethod.Get,
            "/w/kinds" + Query + "&variant=bug"
        );
        JsonElement ticket = kinds.GetProperty("kinds")[0];
        Assert.Equal(
            """{"key":"priority","label":{"und":"priority"},"type":"choice","options":[{"key":"Low","label":{"und":"Low"}},{"key":"High","label":{"und":"High"}}],"operators":["empty","not-empty","one-of","none-of"],"texts":true}""",
            Field(ticket, "priority").GetRawText()
        );
        Assert.Equal(
            """[{"key":"bug","label":{"und":"Bug"}},{"key":"task","label":{"und":"Task"}}]""",
            ticket.GetProperty("variants").GetRawText()
        );
        Assert.Equal(
            """{"key":"refund","description":"Refund the order","permission":"orders.refund","parameters":[]}""",
            ticket.GetProperty("actions")[1].GetRawText()
        );
        Assert.True(ticket.GetProperty("overrides").GetBoolean());
        Assert.Equal(
            262144,
            kinds.GetProperty("limits").GetProperty("bytes").GetInt32()
        );

        JsonElement created = await fixture.ValueAsync(
            HttpMethod.Post,
            "/w/workflows" + Query,
            """{"kind":"ticket","variant":"bug"}"""
        );
        string id = created
            .GetProperty("workflow")
            .GetProperty("id")
            .GetString()!;
        Assert.Equal(
            $$"""{"id":"{{id}}","kind":"ticket","variant":"bug","version":null,"revision":1,"hasDraft":true}""",
            created.GetProperty("workflow").GetRawText()
        );
        Assert.Equal(
            JsonValueKind.Null,
            created.GetProperty("current").ValueKind
        );
        Assert.Equal(
            Drawing("new", "closed"),
            created.GetProperty("draft").GetProperty("definition").GetRawText()
        );

        string at = "/w/workflows/" + id;
        JsonElement saved = await fixture.ValueAsync(
            HttpMethod.Put,
            at + "/draft" + Query,
            Draft(1, Drawing("new"))
        );
        JsonElement problem = saved
            .GetProperty("draft")
            .GetProperty("problems")[0];
        Assert.Equal(
            ("Workflows.Problem.RemovedState", "$.states"),
            (
                problem.GetProperty("code").GetString(),
                problem.GetProperty("path").GetString()
            )
        );
        string refused = await fixture.TextAsync(
            HttpMethod.Post,
            at + "/publish" + Query,
            HttpStatusCode.UnprocessableEntity,
            """{"revision":2}"""
        );
        JsonElement error = Json(refused).GetProperty("error");
        Assert.Equal(
            "Workflows.Invalid",
            error.GetProperty("code").GetString()
        );
        Assert.Equal(
            ("Workflows.Problem.RemovedState", "$.states"),
            (
                error.GetProperty("errors")[0].GetProperty("code").GetString(),
                error.GetProperty("errors")[0].GetProperty("field").GetString()
            )
        );

        await fixture.ValueAsync(
            HttpMethod.Put,
            at + "/draft" + Query,
            Draft(2, Drawing("new", "closed", "extra"))
        );
        foreach (
            (HttpMethod method, string path, string? body) in new[]
            {
                (HttpMethod.Put, "/draft" + Query, Draft(2, "{}")),
                (HttpMethod.Post, "/publish" + Query, """{"revision":2}"""),
                (HttpMethod.Delete, "/draft" + Query + "&revision=2", null),
            }
        )
        {
            Assert.Contains(
                "Workflows.DraftChanged",
                await fixture.TextAsync(
                    method,
                    at + path,
                    HttpStatusCode.Conflict,
                    body
                ),
                StringComparison.Ordinal
            );
        }
        JsonElement version = await fixture.ValueAsync(
            HttpMethod.Post,
            at + "/publish" + Query,
            """{"revision":3}"""
        );
        Assert.Equal(1, version.GetProperty("number").GetInt32());
        JsonElement versions = await fixture.ValueAsync(
            HttpMethod.Get,
            at + "/versions" + Query
        );
        Assert.Equal(
            version.GetRawText(),
            Assert
                .Single(versions.GetProperty("versions").EnumerateArray())
                .GetRawText()
        );
        JsonElement first = await fixture.ValueAsync(
            HttpMethod.Get,
            at + "/versions/1" + Query
        );
        Assert.Equal(
            Drawing("new", "closed", "extra"),
            first.GetProperty("definition").GetRawText()
        );
        foreach (string number in new[] { "2", "0", "-1", "x", "99999999999" })
        {
            await fixture.TextAsync(
                HttpMethod.Get,
                at + "/versions/" + number + Query,
                HttpStatusCode.NotFound
            );
        }
        await fixture.ValueAsync(
            HttpMethod.Put,
            at + "/draft" + Query,
            Draft(4, "{}")
        );
        await fixture.TextAsync(
            HttpMethod.Delete,
            at + "/draft" + Query + "&revision=5",
            HttpStatusCode.NoContent
        );
        JsonElement detail = await fixture.ValueAsync(
            HttpMethod.Get,
            at + Query
        );
        Assert.Equal(JsonValueKind.Null, detail.GetProperty("draft").ValueKind);
        Assert.Equal(
            version.GetRawText(),
            detail.GetProperty("workflow").GetProperty("version").GetRawText()
        );

        Assert.DoesNotContain(
            secret,
            string.Concat(fixture.Answers),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ABodyThatCannotBeReadIsRefused()
    {
        await using WorkflowHttpFixture fixture =
            await WorkflowHttpFixture.CreateAsync();
        Guid id = await OnlyAsync(fixture.Store);
        string at = "/w/workflows/" + id;
        string deep = new('[', 100);
        (HttpMethod Method, string Path, byte[] Body)[] calls =
        [
            .. new[]
            {
                "",
                "{",
                "null",
                "[]",
                "{}",
                """{"revision":0}""",
                """{"revision":"0","definition":{}}""",
                """{"revision":0.5,"definition":{}}""",
                """{"revision":-1,"definition":{}}""",
                """{"revision":2147483647,"definition":{}}""",
                """{"revision":99999999999,"definition":{}}""",
                """{"revision":0,"revision":0,"definition":{}}""",
                """{"revision":0,"definition":{"states":[],"states":[]}}""",
                """{"revision":0,"definition":{},"\ud800":1}""",
                """{"revision":0,"definition":""" + deep + "}",
                """{"revision":0,"definition":{}} {}""",
            }.Select(body =>
                (
                    HttpMethod.Put,
                    at + "/draft" + Query,
                    Encoding.UTF8.GetBytes(body)
                )
            ),
            .. new[]
            {
                "{}",
                "[1]",
                """{"revision":null}""",
                """{"revision":0,"x":""" + '"' + new string('a', 8192) + "\"}",
            }.Select(body =>
                (
                    HttpMethod.Post,
                    at + "/publish" + Query,
                    Encoding.UTF8.GetBytes(body)
                )
            ),
            .. WrongCreations.Select(body =>
                (
                    HttpMethod.Post,
                    "/w/workflows" + Query,
                    Encoding.UTF8.GetBytes(body)
                )
            ),
        ];
        foreach ((HttpMethod method, string path, byte[] body) in calls)
        {
            string text = await fixture.TextAsync(
                method,
                path,
                HttpStatusCode.BadRequest,
                body
            );
            Assert.Contains(
                "Workflows.InvalidRequest",
                text,
                StringComparison.Ordinal
            );
        }
        await fixture.TextAsync(
            HttpMethod.Put,
            at + "/draft" + Query,
            HttpStatusCode.BadRequest,
            Encoding.UTF8.GetBytes(Draft(0, "{}")),
            "text/plain"
        );
        foreach (
            string query in new[]
            {
                "",
                "&revision=",
                "&revision=x",
                "&revision=0&revision=0",
            }
        )
        {
            await fixture.TextAsync(
                HttpMethod.Delete,
                at + "/draft" + Query + query,
                HttpStatusCode.BadRequest
            );
        }
        await fixture.TextAsync(
            HttpMethod.Get,
            "/w/kinds" + Query + "&variant=a%20b",
            HttpStatusCode.BadRequest
        );
        Assert.Null((await GetAsync(fixture.Store, id)).Draft);
    }

    // Each of these fits in a request, and could never be read again after it was saved.
    [Fact]
    public async Task AHostileDefinitionIsAProblemOfItsOwn()
    {
        await using WorkflowHttpFixture fixture =
            await WorkflowHttpFixture.CreateAsync();
        Guid id = await OnlyAsync(fixture.Store);
        string path = "/w/workflows/" + id + "/draft" + Query;
        static byte[] Bytes(string definition) =>
            Encoding.UTF8.GetBytes(Draft(0, definition));
        string nested =
            string.Concat(Enumerable.Repeat("{\"x\":", 50))
            + "1"
            + new string('}', 50);
        static string Sized(int bytes) =>
            "{\"x\":\"" + new string('a', bytes - 8) + "\"}";
        byte[] invalid = Bytes("{\"x\":\"@\"}");
        invalid[Array.IndexOf(invalid, (byte)'@')] = 0xFF;

        foreach (
            (byte[] body, string code) in new[]
            {
                (Bytes("5"), WorkflowProblems.Malformed),
                (Bytes("{\"x\":\"\\ud800\"}"), WorkflowProblems.Malformed),
                (Bytes(nested), WorkflowProblems.Malformed),
                (invalid, WorkflowProblems.Malformed),
                (
                    Bytes(Sized(WorkflowLimits.MaximumBytes + 1)),
                    WorkflowProblems.TooLarge
                ),
                (
                    Bytes(Sized(2 * WorkflowLimits.MaximumBytes)),
                    WorkflowProblems.TooLarge
                ),
            }
        )
        {
            JsonElement error = Json(
                    await fixture.TextAsync(
                        HttpMethod.Put,
                        path,
                        HttpStatusCode.UnprocessableEntity,
                        body
                    )
                )
                .GetProperty("error")
                .GetProperty("errors")[0];
            Assert.Equal(
                (code, "$"),
                (
                    error.GetProperty("code").GetString(),
                    error.GetProperty("field").GetString()
                )
            );
        }
        Assert.Null((await GetAsync(fixture.Store, id)).Draft);

        await fixture.TextAsync(
            HttpMethod.Put,
            path,
            HttpStatusCode.OK,
            Bytes(Sized(WorkflowLimits.MaximumBytes))
        );
        await fixture.TextAsync(
            HttpMethod.Get,
            "/w/workflows/" + id + Query,
            HttpStatusCode.OK
        );
    }

    // A stand-in for the confirmation filter of RFC 0001, which sets the ticket while the handler runs.
    [Fact]
    public async Task APublicationSpendsItsTicketAfterTheChecksOfTheRoute()
    {
        var spent = new List<string>();
        var targets = new List<WorkflowPublishTarget?>();
        var inputs = new List<WorkflowPublishInput>();
        await using WorkflowHttpFixture fixture =
            await WorkflowHttpFixture.CreateAsync(routes =>
                routes.Publish.AddEndpointFilter(
                    async (context, next) =>
                    {
                        HttpContext http = context.HttpContext;
                        WorkflowPublishInput input =
                            context.GetArgument<WorkflowPublishInput>(0);
                        inputs.Add(input);
                        targets.Add(
                            await input.ResolveAsync(
                                http.User,
                                http.RequestAborted
                            )
                        );
                        http.Features.Set<ITasselliActionTicketFeature>(
                            new Ticket(() => spent.Add("ticket"))
                        );
                        return await next(context);
                    }
                )
            );
        Guid id = await OnlyAsync(fixture.Store);
        await SaveAsync(
            fixture.Store,
            id,
            0,
            Drawing("new", "closed", "extra")
        );
        string path = "/w/workflows/" + id + "/publish";
        fixture.Access.Allow = (scope, _) => scope == Scope;

        foreach (
            (string query, string body, HttpStatusCode status) in new[]
            {
                (Query, """{"revision":0}""", HttpStatusCode.Conflict),
                (Query, "{", HttpStatusCode.BadRequest),
                (
                    "?scope=" + Other,
                    """{"revision":1}""",
                    HttpStatusCode.NotFound
                ),
            }
        )
        {
            await fixture.TextAsync(
                HttpMethod.Post,
                path + query,
                status,
                body
            );
        }
        Assert.Empty(spent);
        Assert.Equal(new WorkflowPublishTarget("1", "ticket"), targets[0]);
        Assert.Null(inputs[1].Revision);
        Assert.Null(targets[2]);

        await fixture.ValueAsync(
            HttpMethod.Post,
            path + Query,
            """{"revision":1}"""
        );
        Assert.Single(spent);
        Assert.Equal(
            (Scope, id, 1),
            (inputs[3].Scope, inputs[3].WorkflowId, inputs[3].Revision)
        );
        Guid variant = (await CreateAsync(fixture.Store, "bug")).Summary.Id;
        await fixture.ValueAsync(
            HttpMethod.Post,
            "/w/workflows/" + variant + "/publish" + Query,
            """{"revision":1}"""
        );
        Assert.Equal(
            new WorkflowPublishTarget("1", "ticket / bug"),
            targets[4]
        );
    }

    [Fact]
    public async Task ItIsMappedWithItsServicesOnly()
    {
        await using WebApplication empty = WebApplication
            .CreateBuilder()
            .Build();
        Assert.Throws<InvalidOperationException>(() =>
            empty.MapTasselliWorkflows("/w", "drawers", "workflows")
        );
        foreach (
            string[] names in new[]
            {
                new[] { "", "p", "r" },
                ["/w", " ", "r"],
                ["/w", "p", ""],
            }
        )
        {
            Assert.Throws<ArgumentException>(() =>
                empty.MapTasselliWorkflows(names[0], names[1], names[2])
            );
        }
        // Without IWorkflowAccess nobody would decide who may draw.
        InvalidOperationException missing =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                WorkflowHttpFixture.CreateAsync(access: false)
            );
        Assert.Contains(
            "IWorkflowAccess",
            missing.Message,
            StringComparison.Ordinal
        );
    }

    private static (HttpMethod Method, string Path, string? Body)[] Routes(
        Guid id
    ) =>
        [
            (HttpMethod.Get, "/w/kinds", null),
            (HttpMethod.Get, "/w/workflows", null),
            (
                HttpMethod.Post,
                "/w/workflows",
                """{"kind":"ticket","variant":"bug"}"""
            ),
            (HttpMethod.Get, $"/w/workflows/{id}", null),
            (HttpMethod.Put, $"/w/workflows/{id}/draft", Draft(1, "{}")),
            (HttpMethod.Delete, $"/w/workflows/{id}/draft?revision=1", null),
            (
                HttpMethod.Post,
                $"/w/workflows/{id}/publish",
                """{"revision":1}"""
            ),
            (HttpMethod.Get, $"/w/workflows/{id}/versions", null),
            (HttpMethod.Get, $"/w/workflows/{id}/versions/1", null),
        ];

    private static string Join(string path) => path.Contains('?') ? "&" : "?";

    private static string Draft(int revision, string definition) =>
        "{\"revision\":" + revision + ",\"definition\":" + definition + "}";

    private static JsonElement Field(JsonElement kind, string key) =>
        kind.GetProperty("fields")
            .EnumerateArray()
            .Single(field => field.GetProperty("key").GetString() == key);

    private sealed class Ticket(Action spend) : ITasselliActionTicketFeature
    {
        public Task ConsumeAsync(CancellationToken cancellationToken = default)
        {
            spend();
            return Task.CompletedTask;
        }
    }
}

// The routes over the real store of a helpdesk.
internal sealed class WorkflowHttpFixture : IAsyncDisposable
{
    private WebApplication _app = null!;
    private AsyncServiceScope _scope;
    private HttpClient _client = null!;

    public HelpdeskHost<MainDb> Store { get; private init; } = null!;

    public TestAccess Access { get; } = new();

    public TestVariants Variants { get; private init; } = null!;

    public List<string> Answers { get; } = [];

    public IReadOnlyList<Endpoint> Endpoints =>
        _app.Services.GetRequiredService<EndpointDataSource>().Endpoints;

    public static async Task<WorkflowHttpFixture> CreateAsync(
        Action<WorkflowRoutes>? routes = null,
        bool access = true
    )
    {
        var variants = new TestVariants();
        var fixture = new WorkflowHttpFixture
        {
            Variants = variants,
            Store = await StartAsync(server: false, after: services =>
                services.AddSingleton<IWorkflowVariants>(variants)
            ),
        };
        try
        {
            await fixture.StartAppAsync(routes, access);
            return fixture;
        }
        catch
        {
            await fixture.DisposeAsync();
            throw;
        }
    }

    public async Task<string> TextAsync(
        HttpMethod method,
        string path,
        HttpStatusCode status,
        string? body = null
    ) =>
        await TextAsync(
            method,
            path,
            status,
            body is null ? null : Encoding.UTF8.GetBytes(body)
        );

    // Every answer says that nobody keeps it.
    public async Task<string> TextAsync(
        HttpMethod method,
        string path,
        HttpStatusCode status,
        byte[]? body,
        string type = "application/json"
    )
    {
        using HttpResponseMessage response = await SendAsync(
            method,
            path,
            body,
            type,
            "anna"
        );
        string text = await response.Content.ReadAsStringAsync();
        Assert.True(
            response.StatusCode == status,
            method
                + " "
                + path
                + " "
                + (
                    body is null
                        ? ""
                        : Encoding.UTF8.GetString(body)[
                            ..Math.Min(body.Length, 100)
                        ]
                )
                + " "
                + response.StatusCode
        );
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Answers.Add(text);
        // The trace id is another one each time.
        int trace = text.IndexOf("\"traceId\"", StringComparison.Ordinal);
        return trace < 0 ? text : text[..trace].TrimEnd(',') + "}";
    }

    public async Task<JsonElement> ValueAsync(
        HttpMethod method,
        string path,
        string? body = null
    ) =>
        JsonDocument
            .Parse(await TextAsync(method, path, HttpStatusCode.OK, body))
            .RootElement.GetProperty("value");

    public Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string path,
        string? body,
        string? user
    ) =>
        SendAsync(
            method,
            path,
            body is null ? null : Encoding.UTF8.GetBytes(body),
            "application/json",
            user
        );

    public async ValueTask DisposeAsync()
    {
        _client?.Dispose();
        if (_app is not null)
        {
            await _app.DisposeAsync();
            await _scope.DisposeAsync();
        }
        await Store.DisposeAsync();
    }

    private async Task StartAppAsync(
        Action<WorkflowRoutes>? routes,
        bool access
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        IServiceCollection services = builder.Services;
        _scope = Store.Services.CreateAsyncScope();
        services.AddScoped(_ =>
            _scope.ServiceProvider.GetRequiredService<IWorkflowManagement>()
        );
        if (access)
        {
            services.AddSingleton<IWorkflowAccess>(Access);
        }
        services
            .AddAuthentication("test")
            .AddScheme<AuthenticationSchemeOptions, TestAuthentication>(
                "test",
                null
            );
        services
            .AddAuthorizationBuilder()
            .AddPolicy("drawers", policy => policy.RequireAuthenticatedUser());
        services.AddRateLimiter(options =>
            options.AddFixedWindowLimiter("workflows", limiter =>
            {
                limiter.PermitLimit = 1000;
                limiter.Window = TimeSpan.FromMinutes(1);
            })
        );
        _app = builder.Build();
        _app.UseAuthentication();
        _app.UseAuthorization();
        _app.UseRateLimiter();
        WorkflowRoutes mapped = _app.MapTasselliWorkflows(
            "/w",
            "drawers",
            "workflows"
        );
        routes?.Invoke(mapped);
        await _app.StartAsync();
        _client = _app.GetTestClient();
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string path,
        byte[]? body,
        string type,
        string? user
    )
    {
        using var request = new HttpRequestMessage(method, path);
        if (user is not null)
        {
            request.Headers.Add("X-Test-User", user);
        }
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = new(type);
        }
        return await _client.SendAsync(request);
    }

    private sealed class TestAuthentication(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder
    )
        : AuthenticationHandler<AuthenticationSchemeOptions>(
            options,
            logger,
            encoder
        )
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
            Task.FromResult(
                Request.Headers.TryGetValue(
                    "X-Test-User",
                    out Microsoft.Extensions.Primitives.StringValues user
                )
                    ? AuthenticateResult.Success(
                        new AuthenticationTicket(
                            new ClaimsPrincipal(
                                new ClaimsIdentity(
                                    [new(ClaimTypes.Name, user.ToString())],
                                    "test"
                                )
                            ),
                            "test"
                        )
                    )
                    : AuthenticateResult.NoResult()
            );
    }
}

internal sealed class TestAccess : IWorkflowAccess
{
    public Func<string, string, bool> Allow { get; set; } = (_, _) => true;

    public List<(string? User, string Scope, string Kind)> Asked { get; } = [];

    public ValueTask<bool> CanManageAsync(
        ClaimsPrincipal caller,
        string scope,
        string kind,
        CancellationToken cancellationToken
    )
    {
        Asked.Add((caller.Identity?.Name, scope, kind));
        return ValueTask.FromResult(Allow(scope, kind));
    }
}
