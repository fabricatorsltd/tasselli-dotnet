using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Webhooks.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The routes of Changes against a stand-in for RFC 0001: a filter that sets
// the ticket feature as the confirmation filter does. The flow with the real
// confirmation runs in Tasselli.Authentication.Tests.
public sealed class WebhookTicketTests
{
    private const string Url = "http://hooks.example.com:8080/in?token=abc";

    [Fact]
    public async Task EachChangeRouteSpendsTheTicketOnceBeforeItsEffect()
    {
        var tickets = new Tickets();
        await using WebhookHttpFixture fixture = await CreateAsync(tickets);
        string id = await CreateAsync(fixture, tickets);
        Assert.Equal(["create"], tickets.Spent);

        await SendAsync(
            fixture,
            HttpMethod.Patch,
            $"/webhooks/subscriptions/{id}?scope=tenant",
            "{\"url\":\""
                + Url
                + "\",\"types\":[\"invoice.paid\"],\"version\":1}",
            HttpStatusCode.OK
        );
        await SendAsync(
            fixture,
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/secrets?scope=tenant",
            "{}",
            HttpStatusCode.Created
        );
        await SendAsync(
            fixture,
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/recover-across-url-change?scope=tenant",
            "{\"since\":\"2026-01-01T00:00:00Z\"}",
            HttpStatusCode.OK
        );
        // The plain recovery is not a change and finds no ticket to spend.
        await SendAsync(
            fixture,
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/recover?scope=tenant",
            "{\"since\":\"2026-01-01T00:00:00Z\"}",
            HttpStatusCode.OK
        );
        Assert.Equal(
            ["create", "update", "rotate-secret", "recover-across-url-change"],
            tickets.Spent
        );
    }

    [Fact]
    public async Task ARefusedSpendLeavesNoEffect()
    {
        var tickets = new Tickets();
        await using WebhookHttpFixture fixture = await CreateAsync(tickets);
        string id = await CreateAsync(fixture, tickets);
        tickets.Refuse = true;

        await SendAsync(
            fixture,
            HttpMethod.Post,
            "/webhooks/subscriptions?scope=tenant",
            "{\"url\":\"" + Url + "\",\"allTypes\":true}",
            HttpStatusCode.Conflict
        );
        await SendAsync(
            fixture,
            HttpMethod.Patch,
            $"/webhooks/subscriptions/{id}?scope=tenant",
            "{\"url\":\"https://hooks.example.com/other\",\"allTypes\":true,\"version\":1}",
            HttpStatusCode.Conflict
        );
        await SendAsync(
            fixture,
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/secrets?scope=tenant",
            "{}",
            HttpStatusCode.Conflict
        );

        using HttpResponseMessage list = await fixture.SendAsync(
            HttpMethod.Get,
            "/webhooks/subscriptions?scope=tenant"
        );
        using var document = JsonDocument.Parse(
            await list.Content.ReadAsStringAsync()
        );
        JsonElement subscription = Assert.Single(
            document
                .RootElement.GetProperty("value")
                .GetProperty("subscriptions")
                .EnumerateArray()
        );
        Assert.Equal(Url, subscription.GetProperty("url").GetString());
        Assert.Equal(1, subscription.GetProperty("version").GetInt64());
        Assert.Single(subscription.GetProperty("secrets").EnumerateArray());
    }

    [Fact]
    public async Task ARequestTheRouteRefusesSpendsNoTicket()
    {
        var tickets = new Tickets();
        await using WebhookHttpFixture fixture = await CreateAsync(tickets);
        string id = await CreateAsync(fixture, tickets);
        fixture.Access.Allow = scope => scope == "tenant";

        (
            HttpMethod Method,
            string Path,
            string Body,
            HttpStatusCode Status
        )[] calls =
        [
            (
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "{broken",
                HttpStatusCode.BadRequest
            ),
            (
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=other",
                "{\"url\":\"" + Url + "\",\"allTypes\":true}",
                HttpStatusCode.NotFound
            ),
            (
                HttpMethod.Patch,
                $"/webhooks/subscriptions/{id}?scope=tenant",
                "{\"url\":\"" + Url + "\",\"allTypes\":true}",
                HttpStatusCode.BadRequest
            ),
            (
                HttpMethod.Patch,
                "/webhooks/subscriptions/not-a-guid?scope=tenant",
                "{\"url\":\"" + Url + "\",\"allTypes\":true,\"version\":1}",
                HttpStatusCode.NotFound
            ),
            (
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/secrets?scope=other",
                "{}",
                HttpStatusCode.NotFound
            ),
            (
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/recover-across-url-change?scope=tenant",
                "{\"since\":\"yesterday\"}",
                HttpStatusCode.BadRequest
            ),
        ];
        foreach (
            (
                HttpMethod method,
                string path,
                string body,
                HttpStatusCode status
            ) in calls
        )
        {
            await SendAsync(fixture, method, path, body, status);
        }
        Assert.Equal(["create"], tickets.Spent);
    }

    [Fact]
    public async Task TheInputNamesTheRequestAndResolvesItsTargetAsTheRoutesCheckIt()
    {
        var tickets = new Tickets();
        await using WebhookHttpFixture fixture = await CreateAsync(tickets);
        string id = await CreateAsync(fixture, tickets);
        WebhookWriteInput created = Assert.Single(tickets.Inputs);
        Assert.Equal("tenant", created.Scope);
        Assert.Null(created.SubscriptionId);
        Assert.Equal(
            "{\"url\":\"" + Url + "\",\"allTypes\":true}",
            created.Body
        );
        Assert.Equal(new WebhookWriteTarget("0", "tenant"), tickets.Targets[0]);

        await SendAsync(
            fixture,
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/secrets?scope=tenant",
            "{}",
            HttpStatusCode.Created
        );
        Assert.Equal(Guid.Parse(id), tickets.Inputs[1].SubscriptionId);
        Assert.Equal("{}", tickets.Inputs[1].Body);
        Assert.Equal(
            new WebhookWriteTarget("1", "hooks.example.com"),
            tickets.Targets[1]
        );

        // Refused, unknown, malformed or repeated: no target, as the routes
        // answer 404.
        fixture.Access.Allow = scope => scope == "tenant";
        string[] refused =
        [
            $"/webhooks/subscriptions/{id}/secrets?scope=other",
            $"/webhooks/subscriptions/{Guid.NewGuid()}/secrets?scope=tenant",
            "/webhooks/subscriptions/not-a-guid/secrets?scope=tenant",
            $"/webhooks/subscriptions/{id}/secrets?scope=tenant&scope=tenant",
            "/webhooks/subscriptions?scope=other",
        ];
        foreach (string path in refused)
        {
            await SendAsync(
                fixture,
                HttpMethod.Post,
                path,
                path.EndsWith("other", StringComparison.Ordinal)
                && !path.Contains("secrets", StringComparison.Ordinal)
                    ? "{\"url\":\"" + Url + "\",\"allTypes\":true}"
                    : "{}",
                HttpStatusCode.NotFound
            );
        }
        Assert.Equal(7, tickets.Targets.Count);
        Assert.All(tickets.Targets.Skip(2), target => Assert.Null(target));
        Assert.Null(tickets.Inputs[5].Scope);
        // Only the unknown id passes the route's own checks: the service
        // refuses it after the spend. The real Resolve answers 404 first.
        Assert.Equal(
            ["create", "rotate-secret", "rotate-secret"],
            tickets.Spent
        );

        // A body that is not a JSON object is named as none.
        await SendAsync(
            fixture,
            HttpMethod.Post,
            "/webhooks/subscriptions?scope=tenant",
            "[1]",
            HttpStatusCode.BadRequest
        );
        Assert.Null(tickets.Inputs[^1].Body);
    }

    private static Task<WebhookHttpFixture> CreateAsync(Tickets tickets) =>
        WebhookHttpFixture.CreateAsync(routes =>
        {
            tickets.Declare(routes.Create, "create");
            tickets.Declare(routes.Update, "update");
            tickets.Declare(routes.RotateSecret, "rotate-secret");
            tickets.Declare(
                routes.RecoverAcrossUrlChange,
                "recover-across-url-change"
            );
        });

    private static async Task<string> CreateAsync(
        WebhookHttpFixture fixture,
        Tickets tickets
    )
    {
        JsonElement created = await fixture.CreateAsync();
        Assert.Single(tickets.Spent);
        return created
            .GetProperty("subscription")
            .GetProperty("id")
            .GetString()!;
    }

    private static async Task SendAsync(
        WebhookHttpFixture fixture,
        HttpMethod method,
        string path,
        string body,
        HttpStatusCode status
    )
    {
        using HttpResponseMessage response = await fixture.SendAsync(
            method,
            path,
            body
        );
        Assert.True(
            response.StatusCode == status,
            method + " " + path + " " + response.StatusCode
        );
    }

    // Plays the confirmation filter: the feature while the handler runs, and
    // a refusal answered as a conflict.
    private sealed class Tickets
    {
        public List<string> Spent { get; } = [];
        public List<WebhookWriteInput> Inputs { get; } = [];
        public List<WebhookWriteTarget?> Targets { get; } = [];
        public bool Refuse { get; set; }

        public void Declare(RouteHandlerBuilder route, string action) =>
            route.AddEndpointFilter(
                async (context, next) =>
                {
                    HttpContext http = context.HttpContext;
                    WebhookWriteInput input =
                        context.GetArgument<WebhookWriteInput>(0);
                    Inputs.Add(input);
                    Targets.Add(
                        await input.ResolveAsync(http.User, http.RequestAborted)
                    );
                    http.Features.Set<ITasselliActionTicketFeature>(
                        new Ticket(this, action)
                    );
                    try
                    {
                        return await next(context);
                    }
                    catch (RefusedException)
                    {
                        return Results.Conflict();
                    }
                    finally
                    {
                        http.Features.Set<ITasselliActionTicketFeature>(null);
                    }
                }
            );

        private sealed class Ticket(Tickets owner, string action)
            : ITasselliActionTicketFeature
        {
            public Task ConsumeAsync(
                CancellationToken cancellationToken = default
            )
            {
                if (owner.Refuse)
                {
                    throw new RefusedException();
                }
                owner.Spent.Add(action);
                return Task.CompletedTask;
            }
        }
    }

    private sealed class RefusedException : Exception;
}
