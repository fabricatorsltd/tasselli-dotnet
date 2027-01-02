using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Scoping;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Idempotency;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Answer = Tasselli.Integrations.Tests.IdempotencyHost.Answer;

namespace Tasselli.Integrations.Tests;

public sealed class IdempotencyHttpTests
{
    private const string OtherKey = "fedcba9876543210";
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    [Fact]
    public Task ARepeatGetsTheRecordedResponse() => ReplayAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerARepeatGetsTheRecordedResponse() => ReplayAsync(true);

    [Fact]
    public async Task WithoutAKeyTheEndpointIsUnchangedUnlessItRequiresOne()
    {
        await using Product product = await Product.StartAsync();

        Answer first = await product.Host.SendAsync("/orders", key: null);
        Answer second = await product.Host.SendAsync("/orders", key: null);
        Assert.Equal("{\"id\":1,\"amount\":1}", first.Body);
        Assert.Equal("{\"id\":2,\"amount\":1}", second.Body);
        Assert.Empty(await product.Fixture.RowsAsync());

        Answer required = await product.Host.SendAsync("/required", key: null);
        Assert.Equal(HttpStatusCode.BadRequest, required.Status);
        Assert.Equal(IdempotencyErrors.KeyRequired, required.Code);
        Assert.Equal(2, product.Runs);
    }

    [Theory]
    [InlineData("0123456789abcde")]
    [InlineData("0123456789abcdef 1")]
    [InlineData("0123456789abcdef,0123456789abcdef")]
    public async Task AnInvalidKeyIsRefused(string key)
    {
        await using Product product = await Product.StartAsync();
        Answer answer = await product.Host.SendAsync(
            "/orders",
            key: null,
            headers: ("Idempotency-Key", key)
        );
        Assert.Equal(HttpStatusCode.BadRequest, answer.Status);
        Assert.Equal(IdempotencyErrors.InvalidKey, answer.Code);
        answer = await product.Host.SendAsync(
            "/orders",
            key: new string('a', 129)
        );
        Assert.Equal(IdempotencyErrors.InvalidKey, answer.Code);
        Assert.Equal(0, product.Runs);
    }

    // Everything that makes it another request.
    [Fact]
    public async Task ARepeatThatDiffersIsRefusedAndNotRun()
    {
        await using Product product = await Product.StartAsync();
        await product.Host.SendAsync("/orders/1");
        Answer[] answers =
        [
            await product.Host.SendAsync("/orders/1", body: "{\"amount\":2}"),
            await product.Host.SendAsync("/orders/1", body: "{\"amount\": 1}"),
            await product.Host.SendAsync("/orders/2"),
            await product.Host.SendAsync("/orders/1?draft=true"),
            await product.Host.SendAsync("/orders/1", method: HttpMethod.Put),
            await product.Host.SendAsync(
                "/orders/1",
                contentType: "application/json; charset=utf-8"
            ),
            await product.Host.SendAsync(
                "/orders/1",
                headers: ("If-Match", "\"7\"")
            ),
        ];
        Assert.All(answers, answer =>
        {
            Assert.Equal(HttpStatusCode.UnprocessableEntity, answer.Status);
            Assert.Equal(IdempotencyErrors.KeyReused, answer.Code);
            Assert.Equal("no-store", answer.Headers["Cache-Control"]);
        });
        Assert.Equal(1, product.Runs);
        Assert.True((await product.Host.SendAsync("/orders/1")).Replayed);
    }

    // Nobody gets the response of somebody else.
    [Fact]
    public async Task ACallerAPartitionAndAnOperationHaveKeysOfTheirOwn()
    {
        await using Product product = await Product.StartAsync(options =>
        {
            options.Caller = http =>
                http.User.FindFirst("sub")?.Value is { } name
                    ? "issuer|" + name
                    : null;
            options.Partition = http => http.Request.Headers["X-Tenant"];
        });
        (string Name, string Value)[][] callers =
        [
            [("X-Caller", "acme")],
            [("X-Caller", "Acme")],
            [("X-Caller", "acme"), ("X-Tenant", "a")],
            [("X-Caller", "acme"), ("X-Tenant", "b")],
            [("X-Other-Caller", "acme")],
            [("X-Other-Caller", "issuer|acme")],
        ];
        for (int index = 0; index < callers.Length; index++)
        {
            Answer answer = await product.Host.SendAsync(
                "/orders",
                caller: null,
                headers: callers[index]
            );
            Assert.False(answer.Replayed);
            Assert.Equal(index + 1, product.Runs);
        }
        Answer other = await product.Host.SendAsync("/required");
        Assert.False(other.Replayed);
        Assert.Equal(callers.Length + 1, product.Runs);
        for (int index = 0; index < callers.Length; index++)
        {
            Answer answer = await product.Host.SendAsync(
                "/orders",
                caller: null,
                headers: callers[index]
            );
            Assert.True(answer.Replayed);
            Assert.StartsWith(
                "{\"id\":" + (index + 1) + ",",
                answer.Body,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task ARequestWithoutAKnownCallerDoesNotRun()
    {
        await using Product product = await Product.StartAsync();
        Answer anonymous = await product.Host.SendAsync("/open", caller: null);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.Status);
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                product.Host.SendAsync(
                    "/orders",
                    caller: null,
                    headers: ("X-Other-Caller", "somebody")
                )
            );
        Assert.Contains(
            "TasselliIdempotencyOptions.Caller",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.Equal(0, product.Runs);
        Assert.Empty(await product.Fixture.RowsAsync());
    }

    // The authorization of the endpoint, and a filter before the key, decide
    // again on a repeat.
    [Fact]
    public async Task ACallerThatLostItsRightDoesNotGetTheRecordedResponse()
    {
        await using Product product = await Product.StartAsync();
        Assert.Equal(
            HttpStatusCode.Created,
            (await product.Host.SendAsync("/guarded")).Status
        );
        product.Refuses = true;
        Answer answer = await product.Host.SendAsync("/guarded");
        Assert.Equal(HttpStatusCode.Forbidden, answer.Status);
        Assert.False(answer.Replayed);
        product.Refuses = false;
        Assert.True((await product.Host.SendAsync("/guarded")).Replayed);
        Assert.Equal(1, product.Runs);
    }

    [Fact]
    public async Task ARepeatWhileTheFirstRunsIsAConflict()
    {
        await using Product product = await Product.StartAsync();
        var started = new TaskCompletionSource();
        var go = new TaskCompletionSource();
        product.Work = async _ =>
        {
            started.TrySetResult();
            await go.Task.WaitAsync(Guard, CancellationToken.None);
        };
        Task<Answer> first = product.Host.SendAsync("/orders");
        await started.Task.WaitAsync(Guard);

        Answer repeat = await product.Host.SendAsync("/orders");
        Answer other = await product.Host.SendAsync("/orders", body: "{}");

        Assert.Equal(HttpStatusCode.Conflict, repeat.Status);
        Assert.Equal(IdempotencyErrors.InProgress, repeat.Code);
        Assert.Equal("5", repeat.Headers["Retry-After"]);
        Assert.Equal(IdempotencyErrors.KeyReused, other.Code);
        go.SetResult();
        Answer done = await first;
        repeat = await product.Host.SendAsync("/orders");
        Assert.True(repeat.Replayed);
        Assert.Equal(done.Body, repeat.Body);
        Assert.Equal(1, product.Runs);
    }

    [Theory]
    [InlineData(400)]
    [InlineData(409)]
    [InlineData(500)]
    [InlineData(503)]
    public async Task OnlyASuccessIsRecorded(int status)
    {
        await using Product product = await Product.StartAsync();
        product.Status = status;
        Answer first = await product.Host.SendAsync("/status");
        Assert.Equal(status, (int)first.Status);
        Assert.Equal("status " + status, first.Body);
        Assert.Empty(await product.Fixture.RowsAsync());
        product.Status = 200;
        Answer second = await product.Host.SendAsync("/status");
        Assert.Equal(HttpStatusCode.OK, second.Status);
        Assert.False(second.Replayed);
        Assert.Equal(2, product.Runs);
    }

    // A success that is not the last word runs again, in time or cut by the
    // end of its lease.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AForgottenKeyRunsAgain(bool late)
    {
        await using Product product = await Product.StartAsync();
        product.Work = _ =>
        {
            if (late)
            {
                product.Host.Timers.Advance(TimeSpan.FromMinutes(5));
            }
            return Task.CompletedTask;
        };
        product.Forgets = true;
        Answer first = await product.Host.SendAsync("/waits");
        if (late)
        {
            Assert.Equal(IdempotencyErrors.InProgress, first.Code);
            Assert.Equal("5", first.Headers["Retry-After"]);
        }
        else
        {
            Assert.Equal(HttpStatusCode.Accepted, first.Status);
        }
        Assert.Empty(await product.Fixture.RowsAsync());

        product.Work = null;
        product.Forgets = false;
        Answer second = await product.Host.SendAsync("/waits");
        Assert.Equal(HttpStatusCode.Accepted, second.Status);
        Assert.False(second.Replayed);
        Assert.True((await product.Host.SendAsync("/waits")).Replayed);
        Assert.Equal(2, product.Runs);
    }

    // The status alone does not tell a refusal of the key from one of the
    // endpoint.
    [Fact]
    public async Task ARefusalNamesItsCodeInTheLog()
    {
        using var log = new Refusals();
        await using Product product = await Product.StartAsync(
            options => options.MaximumBodyBytes = 1024,
            more: services => services.AddSingleton<ILoggerProvider>(log)
        );
        await product.Host.SendAsync("/orders");
        await product.Host.SendAsync("/orders", body: "{\"amount\":2}");
        await product.Host.SendAsync("/orders", key: "short");
        await product.Host.SendAsync("/required", key: null);
        await product.Host.SendAsync("/orders", body: new string(' ', 1025));
        await product.Host.SendAsync("/open", caller: null);
        await product.Host.SendAsync("/secret");
        await product.Host.SendAsync("/secret");
        Assert.Equal(
            [
                "orders.create Idempotency.KeyReused",
                "orders.create Idempotency.InvalidKey",
                "orders.required Idempotency.KeyRequired",
                "orders.create Idempotency.BodyTooLarge",
                "orders.open Authentication.Unauthorized",
                "secret Idempotency.ResponseNotRecorded",
            ],
            log.Entries
        );
    }

    // Post, redirect, get: the write is done.
    [Theory]
    [InlineData(302)]
    [InlineData(303)]
    public async Task ARedirectIsRecorded(int status)
    {
        await using Product product = await Product.StartAsync();
        product.Status = status;
        Answer first = await product.Host.SendAsync("/redirect");
        Assert.Equal(status, (int)first.Status);
        Answer repeat = await product.Host.SendAsync("/redirect");
        Assert.True(repeat.Replayed);
        Assert.Equal(status, (int)repeat.Status);
        Assert.Equal("/orders/1", repeat.Headers["Location"]);
        Assert.Equal(1, product.Runs);
    }

    // The handler ignores its token and outlives the lease; whoever writes the
    // response does not, and cuts it without an error.
    [Theory]
    [InlineData("/late/json")]
    [InlineData("/late/stream")]
    [InlineData("/late/push")]
    [InlineData("/late/sequence")]
    public async Task AResponseThatTheLeaseCutIsNotTheOutcome(string path)
    {
        await using Product product = await Product.StartAsync();
        product.Work = _ =>
        {
            product.Host.Timers.Advance(TimeSpan.FromMinutes(5));
            return Task.CompletedTask;
        };
        if (path is "/late/stream" or "/late/push")
        {
            var ended = new TaskCompletionSource(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            product.Host.Around = async (http, next) =>
            {
                try
                {
                    await next(http);
                }
                finally
                {
                    ended.TrySetResult();
                }
            };
            // One breaks the connection, the other throws. The client can see
            // the break before the server has written the outcome.
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                product.Host.SendAsync(path)
            );
            await ended.Task.WaitAsync(Guard);
            product.Host.Around = null;
        }
        else
        {
            Answer first = await product.Host.SendAsync(path);
            Assert.Equal(HttpStatusCode.Conflict, first.Status);
            Assert.Equal(IdempotencyErrors.ResponseNotRecorded, first.Code);
        }
        Assert.Null(
            Assert.Single(await product.Fixture.RowsAsync()).ProtectedResponse
        );
        Answer repeat = await product.Host.SendAsync(path);
        Assert.Equal(IdempotencyErrors.ResponseNotRecorded, repeat.Code);
        Assert.Equal(1, product.Runs);
    }

    // Part of the response is with the client: the write before it is done.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AResponseThatBreaksAfterItLeftIsDone(bool throws)
    {
        await using Product product = await Product.StartAsync();
        product.Work = _ =>
        {
            if (throws)
            {
                throw new IOException("broken");
            }
            product.Host.Timers.Advance(TimeSpan.FromMinutes(5));
            return Task.CompletedTask;
        };
        // The client sees that the response broke, not a short success.
        await Assert.ThrowsAnyAsync<Exception>(() =>
            product.Host.SendAsync("/half")
        );
        Answer repeat = await product.Host.SendAsync("/half");
        Assert.Equal(HttpStatusCode.Conflict, repeat.Status);
        Assert.Equal(IdempotencyErrors.ResponseNotRecorded, repeat.Code);
        Assert.Equal(1, product.Runs);
    }

    [Fact]
    public async Task AnEncodedResponseKeepsItsEncoding()
    {
        await using Product product = await Product.StartAsync();
        Answer first = await product.Host.SendAsync("/encoded");
        Assert.Equal("gzip", first.Headers["Content-Encoding"]);
        Answer repeat = await product.Host.SendAsync("/encoded");
        Assert.True(repeat.Replayed);
        Assert.Equal("gzip", repeat.Headers["Content-Encoding"]);
        Assert.Equal(first.Body, repeat.Body);
    }

    [Fact]
    public async Task AnExceptionReleasesTheKey()
    {
        await using Product product = await Product.StartAsync();
        product.Work = _ => throw new IOException("broken");
        await Assert.ThrowsAsync<IOException>(() =>
            product.Host.SendAsync("/orders")
        );
        Assert.Empty(await product.Fixture.RowsAsync());
        product.Work = null;
        Assert.Equal(
            HttpStatusCode.Created,
            (await product.Host.SendAsync("/orders")).Status
        );
    }

    // The operation is done, so it does not run again; the response is not
    // stored in any form.
    [Theory]
    [InlineData("/cookie")]
    [InlineData("/no-store")]
    [InlineData("/secret")]
    [InlineData("/large")]
    public async Task AResponseThatIsNotRecordedStillRunsOnce(string path)
    {
        await using Product product = await Product.StartAsync();
        Answer first = await product.Host.SendAsync(path);
        Assert.Equal(HttpStatusCode.OK, first.Status);
        Assert.Equal(
            path == "/large" ? new string('x', Product.Large) : "secret",
            first.Body
        );
        Assert.Null(
            Assert.Single(await product.Fixture.RowsAsync()).ProtectedResponse
        );

        Answer repeat = await product.Host.SendAsync(path);
        Assert.Equal(HttpStatusCode.Conflict, repeat.Status);
        Assert.Equal(IdempotencyErrors.ResponseNotRecorded, repeat.Code);
        Assert.False(repeat.Headers.ContainsKey("Set-Cookie"));
        Assert.Equal(1, product.Runs);
    }

    // What a middleware of the host wrote before is not of the response.
    [Fact]
    public async Task HeadersFromBeforeTheEndpointDoNotStopTheRecord()
    {
        await using Product product = await Product.StartAsync();
        product.Host.Around = (http, next) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            http.Response.Headers.SetCookie = "seen=1";
            http.Response.Headers["X-Trace"] = Guid.NewGuid().ToString();
            return next(http);
        };
        Answer first = await product.Host.SendAsync("/orders");
        Answer repeat = await product.Host.SendAsync("/orders");
        Assert.True(repeat.Replayed);
        Assert.NotEqual(first.Headers["X-Trace"], repeat.Headers["X-Trace"]);
    }

    [Theory]
    [InlineData("/writer")]
    [InlineData("/stream")]
    [InlineData("/text")]
    [InlineData("/mapped")]
    public async Task EveryWayToWriteAResponseIsRecorded(string path)
    {
        await using Product product = await Product.StartAsync();
        Answer first = await product.Host.SendAsync(path);
        Answer repeat = await product.Host.SendAsync(path);
        Assert.Contains("written", first.Body, StringComparison.Ordinal);
        Assert.Equal(first.Body, repeat.Body);
        Assert.Equal(
            first.Headers.GetValueOrDefault("Content-Type"),
            repeat.Headers.GetValueOrDefault("Content-Type")
        );
        Assert.True(repeat.Replayed);
        Assert.Equal(1, product.Runs);
    }

    [Fact]
    public async Task AnEmptyResponseIsRecordedToo()
    {
        await using Product product = await Product.StartAsync();
        Assert.Equal(
            HttpStatusCode.NoContent,
            (await product.Host.SendAsync("/empty")).Status
        );
        Answer repeat = await product.Host.SendAsync("/empty");
        Assert.Equal(HttpStatusCode.NoContent, repeat.Status);
        Assert.True(repeat.Replayed);
        Assert.Equal("", repeat.Body);
    }

    [Fact]
    public async Task ABodyOverTheLimitIsRefusedBeforeTheEndpoint()
    {
        await using Product product = await Product.StartAsync(options =>
            options.MaximumBodyBytes = 1024
        );
        Answer fits = await product.Host.SendAsync(
            "/text",
            body: new string('x', 1024)
        );
        Assert.Equal(HttpStatusCode.OK, fits.Status);
        Answer answer = await product.Host.SendAsync(
            "/text",
            key: OtherKey,
            body: new string('x', 1025)
        );
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, answer.Status);
        Assert.Equal(IdempotencyErrors.BodyTooLarge, answer.Code);
        // Without a declared length.
        using var chunked = new HttpRequestMessage(HttpMethod.Post, "/text")
        {
            Content = new StreamContent(new Unsized(1025)),
        };
        chunked.Headers.Add("Idempotency-Key", OtherKey);
        chunked.Headers.Add("X-Caller", "acme");
        using HttpResponseMessage response =
            await product.Host.Client.SendAsync(chunked);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal(1, product.Runs);
        // Without a key the limit is the one of the server.
        Assert.Equal(
            HttpStatusCode.OK,
            (
                await product.Host.SendAsync(
                    "/text",
                    key: null,
                    body: new string('x', 1025)
                )
            ).Status
        );
    }

    [Fact]
    public async Task AStoreThatDoesNotAnswerRunsNothing()
    {
        await using Product product = await Product.StartAsync();
        product.Host.Store.ClaimFails = true;
        Answer answer = await product.Host.SendAsync("/orders");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, answer.Status);
        Assert.Equal(IdempotencyErrors.Unavailable, answer.Code);
        Assert.Equal("5", answer.Headers["Retry-After"]);
        Assert.Equal(0, product.Runs);
    }

    // The guarantee ends here: done, answered and not recorded.
    [Fact]
    public async Task ARecordThatIsNotCompletedRunsAgainAfterTheLease()
    {
        await using Product product = await Product.StartAsync();
        product.Host.Store.CompleteFails = true;
        Answer first = await product.Host.SendAsync("/orders");
        Assert.Equal(HttpStatusCode.Created, first.Status);
        product.Host.Store.CompleteFails = false;
        Assert.Equal(
            IdempotencyErrors.InProgress,
            (await product.Host.SendAsync("/orders")).Code
        );
        product.Fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        Answer again = await product.Host.SendAsync("/orders");
        Assert.Equal(HttpStatusCode.Created, again.Status);
        Assert.False(again.Replayed);
        Assert.Equal(2, product.Runs);
        // What the handler saves with its change to notice it.
        Assert.Equal(2, product.Ids.Count);
        Assert.Single(product.Ids.Distinct());
        Assert.Equal(64, product.Ids[0].Length);
    }

    [Fact]
    public async Task AClientThatGoesAwayDoesNotStopTheOperation()
    {
        await using Product product = await Product.StartAsync();
        var started = new TaskCompletionSource();
        var gone = new TaskCompletionSource();
        var ended = new TaskCompletionSource();
        product.Host.Around = async (http, next) =>
        {
            http.RequestAborted.Register(() => gone.TrySetResult());
            await next(http);
            ended.TrySetResult();
        };
        product.Work = async cancellationToken =>
        {
            started.TrySetResult();
            await gone.Task.WaitAsync(Guard, CancellationToken.None);
            cancellationToken.ThrowIfCancellationRequested();
        };
        using var client = new CancellationTokenSource();
        Task<Answer> first = product.Host.SendAsync(
            "/orders",
            cancellationToken: client.Token
        );
        await started.Task.WaitAsync(Guard);
        await client.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        await ended.Task.WaitAsync(Guard);

        product.Host.Around = null;
        Answer repeat = await product.Host.SendAsync("/orders");
        Assert.True(repeat.Replayed);
        Assert.Equal("{\"id\":1,\"amount\":1}", repeat.Body);
        Assert.Equal(1, product.Runs);
    }

    [Fact]
    public async Task TheOperationIsAskedToEndWithItsLease()
    {
        await using Product product = await Product.StartAsync();
        var started = new TaskCompletionSource();
        product.Work = cancellationToken =>
        {
            started.TrySetResult();
            return Task.Delay(Timeout.Infinite, cancellationToken);
        };
        Task<Answer> first = product.Host.SendAsync("/orders");
        await started.Task.WaitAsync(Guard);
        product.Host.Timers.Advance(TimeSpan.FromMinutes(5));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            first.WaitAsync(Guard)
        );
        // It may have saved its change before it stopped.
        Assert.Equal(
            IdempotencyErrors.InProgress,
            (await product.Host.SendAsync("/orders").WaitAsync(Guard)).Code
        );
        product.Work = null;
        product.Fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(
            HttpStatusCode.Created,
            (await product.Host.SendAsync("/orders")).Status
        );
    }

    // The same for a handler that answers its own cancellation.
    [Fact]
    public async Task AnErrorAfterTheTokenEndedKeepsTheKeyForTheLease()
    {
        await using Product product = await Product.StartAsync();
        product.Status = 503;
        product.Work = _ =>
        {
            product.Host.Timers.Advance(TimeSpan.FromMinutes(5));
            return Task.CompletedTask;
        };
        Assert.Equal(
            HttpStatusCode.ServiceUnavailable,
            (await product.Host.SendAsync("/late/status")).Status
        );
        Assert.Equal(
            IdempotencyErrors.InProgress,
            (await product.Host.SendAsync("/late/status")).Code
        );
        Assert.Equal(1, product.Runs);
    }

    [Fact]
    public async Task TheTenantOfTheOperationChoosesTheDatabase()
    {
        await using Product product = await Product.StartAsync(databases: 3);
        // The tenant around the endpoint, as RequireTasselliTenant opens it.
        product.Host.Around = (http, next) =>
            http.Request.Headers["X-Tenant"].ToString() is { Length: > 0 } id
                ? http
                    .RequestServices.GetRequiredService<ITenantScope>()
                    .RunAsync(id, _ => next(http), default)
                : next(http);
        foreach (string tenant in new[] { "", "t1", "t2" })
        {
            Answer answer = await product.Host.SendAsync(
                "/orders",
                headers: ("X-Tenant", tenant)
            );
            Assert.False(answer.Replayed);
            Assert.True(
                (
                    await product.Host.SendAsync(
                        "/orders",
                        headers: ("X-Tenant", tenant)
                    )
                ).Replayed
            );
        }
        Assert.Equal(3, product.Runs);
        Assert.Null(Assert.Single(await product.Fixture.RowsAsync(0)).TenantId);
        Assert.Equal(
            "t1",
            Assert.Single(await product.Fixture.RowsAsync(1)).TenantId
        );
        Assert.Equal(
            "t2",
            Assert.Single(await product.Fixture.RowsAsync(2)).TenantId
        );
    }

    [Fact]
    public async Task TheRowNamesNeitherTheKeyNorTheCaller()
    {
        await using Product product = await Product.StartAsync();
        await product.Host.SendAsync("/orders", caller: "consumer-of-acme");
        IdempotencyRecord row = Assert.Single(
            await product.Fixture.RowsAsync()
        );
        Assert.Equal("orders.create", row.Operation);
        Assert.Null(row.SubjectKey);
        string stored = Encoding.UTF8.GetString(row.ProtectedResponse!);
        foreach (
            string text in new[]
            {
                row.KeyHash,
                row.Fingerprint,
                row.Operation,
                stored,
            }
        )
        {
            Assert.DoesNotContain(
                IdempotencyHost.Key,
                text,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain("acme", text, StringComparison.Ordinal);
            Assert.DoesNotContain("amount", text, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("get", "map only POST, PUT, PATCH or DELETE")]
    [InlineData("any", "map only POST, PUT, PATCH or DELETE")]
    [InlineData("twice", "More than one")]
    [InlineData("delegate", "let it return an IResult")]
    public async Task AnEndpointThatCannotHaveAKeyDoesNotBuild(
        string kind,
        string message
    )
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                IdempotencyHost.StartAsync(fixture, app =>
                {
                    IEndpointConventionBuilder route = kind switch
                    {
                        "get" => app.MapGet("/bad", () => "x"),
                        "any" => app.Map("/bad", () => "x"),
                        "delegate" => app.MapPost("/bad", http =>
                            http.Response.WriteAsync("x")
                        ),
                        _ => app.MapPost("/bad", () => "x"),
                    };
                    route.AcceptTasselliIdempotencyKey("bad");
                    if (kind == "twice")
                    {
                        route.AcceptTasselliIdempotencyKey("worse");
                    }
                })
            );
        Assert.Contains(message, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AnOperationNameHasAGrammarAndTheOptionsHaveBounds()
    {
        WebApplication app = WebApplication.CreateBuilder().Build();
        Assert.Throws<ArgumentException>(() =>
            app.MapPost("/x", () => "x").AcceptTasselliIdempotencyKey("Orders")
        );
        Action<TasselliIdempotencyOptions>[] wrong =
        [
            options => options.Window = TimeSpan.FromSeconds(59),
            options => options.Window = TimeSpan.FromDays(31),
            options => options.Lease = TimeSpan.FromSeconds(29),
            options => options.Lease = TimeSpan.FromHours(2),
            options => options.MaximumBodyBytes = 1023,
            options => options.MaximumResponseBytes = -1,
            options => options.MaximumResponseBytes = 1024 * 1024 + 1,
            options => options.ResponseHeaders.Add("set-cookie"),
            options => options.ResponseHeaders.Add("bad name"),
        ];
        foreach (Action<TasselliIdempotencyOptions> configure in wrong)
        {
            using ServiceProvider provider = new ServiceCollection()
                .AddTasselliIdempotency(configure)
                .BuildServiceProvider();
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<IOptions<TasselliIdempotencyOptions>>()
                    .Value
            );
        }
    }

    private static async Task ReplayAsync(bool server)
    {
        await using Product product = await Product.StartAsync(
            options => options.ResponseHeaders.Add("X-Order"),
            server
        );
        Answer first = await product.Host.SendAsync("/orders");
        Assert.Equal(HttpStatusCode.Created, first.Status);
        Assert.False(first.Replayed);

        Answer repeat = await product.Host.SendAsync("/orders");
        Assert.True(repeat.Replayed);
        Assert.Equal(HttpStatusCode.Created, repeat.Status);
        Assert.Equal("{\"id\":1,\"amount\":1}", repeat.Body);
        Assert.Equal(first.Body, repeat.Body);
        foreach (
            string name in new[]
            {
                "Location",
                "ETag",
                "Content-Type",
                "X-Order",
            }
        )
        {
            Assert.Equal(first.Headers[name], repeat.Headers[name]);
        }
        Assert.True(first.Headers.ContainsKey("X-Trace"));
        Assert.False(repeat.Headers.ContainsKey("X-Trace"));
        Assert.Equal(1, product.Runs);

        // Another key is another order, and the window ends.
        Assert.False(
            (await product.Host.SendAsync("/orders", key: OtherKey)).Replayed
        );
        product.Fixture.Clock.Advance(TimeSpan.FromHours(24));
        Assert.False((await product.Host.SendAsync("/orders")).Replayed);
        Assert.Equal(3, product.Runs);
    }

    private sealed record Order(int Amount);

    // The refusals of the idempotency logger: operation and code.
    private sealed class Refusals : ILoggerProvider, ILogger
    {
        public List<string> Entries { get; } = [];

        public ILogger CreateLogger(string categoryName) =>
            categoryName == "Tasselli.Idempotency" ? this : NullLogger.Instance;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            var values = (IReadOnlyList<KeyValuePair<string, object?>>)state!;
            Entries.Add(
                string.Join(
                    ' ',
                    values
                        .Where(item => item.Key != "{OriginalFormat}")
                        .Select(item => item.Value)
                )
            );
        }

        public void Dispose() { }
    }

    // Orders, and responses of every kind.
    private sealed class Product : IAsyncDisposable
    {
        public const int Large = 200_000;

        private int _runs;

        public required IdempotencyFixture Fixture { get; init; }
        public IdempotencyHost Host { get; private set; } = null!;
        public int Runs => Volatile.Read(ref _runs);
        public Func<CancellationToken, Task>? Work { get; set; }
        public int Status { get; set; } = 200;
        public bool Refuses { get; set; }
        public bool Forgets { get; set; }
        public List<string> Ids { get; } = [];

        public static async Task<Product> StartAsync(
            Action<TasselliIdempotencyOptions>? configure = null,
            bool server = false,
            int databases = 1,
            Action<IServiceCollection>? more = null
        )
        {
            var product = new Product
            {
                Fixture = await IdempotencyFixture.CreateAsync(
                    server,
                    databases
                ),
            };
            product.Host = await IdempotencyHost.StartAsync(
                product.Fixture,
                product.Map,
                configure,
                more
            );
            return product;
        }

        public async ValueTask DisposeAsync()
        {
            await Host.DisposeAsync();
            await Fixture.DisposeAsync();
        }

        private int Run() => Interlocked.Increment(ref _runs);

        private async Task<Created<object>> CreateAsync(
            Order order,
            HttpContext http,
            CancellationToken cancellationToken
        )
        {
            int id = Run();
            if (http.Features.Get<IIdempotencyFeature>() is { } feature)
            {
                Ids.Add(feature.Id);
            }
            if (Work is { } work)
            {
                await work(cancellationToken);
            }
            http.Response.Headers.ETag = "\"" + id + "\"";
            http.Response.Headers["X-Order"] = "order " + id;
            http.Response.Headers["X-Trace"] = "trace " + id;
            return TypedResults.Created(
                "/orders/" + id,
                (object)new { id, amount = order.Amount }
            );
        }

        private void Map(WebApplication app)
        {
            app.MapPost("/orders", CreateAsync)
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("orders.create");
            app.MapMethods(
                    "/orders/{number:int}",
                    ["POST", "PUT"],
                    (
                        int number,
                        Order order,
                        HttpContext http,
                        CancellationToken cancellationToken
                    ) =>
                    {
                        http.Response.Headers["X-Number"] = number.ToString(
                            CultureInfo.InvariantCulture
                        );
                        return CreateAsync(order, http, cancellationToken);
                    }
                )
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("orders.change");
            app.MapPost("/required", CreateAsync)
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("orders.required", policy =>
                    policy.Required = true
                );
            app.MapPost("/open", CreateAsync)
                .AcceptTasselliIdempotencyKey("orders.open");
            app.MapPost("/guarded", CreateAsync)
                .RequireAuthorization()
                .AddEndpointFilter(
                    async (context, next) =>
                        Refuses ? Results.StatusCode(403) : await next(context)
                )
                .AcceptTasselliIdempotencyKey("orders.guarded");
            Simple(app, "/status", http =>
            {
                http.Response.StatusCode = Status;
                return http.Response.WriteAsync("status " + Status);
            });
            Simple(app, "/cookie", http =>
            {
                http.Response.Cookies.Append("session", "secret");
                return http.Response.WriteAsync("secret");
            });
            Simple(app, "/no-store", http =>
            {
                http.Response.Headers.CacheControl = "private, no-store";
                return http.Response.WriteAsync("secret");
            });
            Simple(
                app,
                "/secret",
                http => http.Response.WriteAsync("secret"),
                policy => policy.RecordResponse = false
            );
            Simple(app, "/large", async http =>
            {
                for (int sent = 0; sent < Large; sent += 1000)
                {
                    await http.Response.WriteAsync(new string('x', 1000));
                }
            });
            Simple(app, "/half", async http =>
            {
                await http.Response.WriteAsync(new string('x', Large));
                await http.Response.Body.FlushAsync();
                await (Work?.Invoke(http.RequestAborted) ?? Task.CompletedTask);
            });
            Simple(app, "/encoded", async http =>
            {
                http.Response.Headers.ContentEncoding = "gzip";
                await using var zip = new GZipStream(
                    http.Response.Body,
                    CompressionLevel.Fastest,
                    leaveOpen: true
                );
                await zip.WriteAsync("written"u8.ToArray());
            });
            app.MapPost("/redirect", (HttpContext http) =>
                {
                    http.Response.Headers.Location = "/orders/" + Run();
                    return Results.StatusCode(Status);
                })
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("redirect");
            app.MapPost("/waits", async (HttpContext http) =>
                {
                    int id = Run();
                    await (
                        Work?.Invoke(http.RequestAborted) ?? Task.CompletedTask
                    );
                    if (Forgets)
                    {
                        http.Features.Get<IIdempotencyFeature>()!.Forget();
                    }
                    return Results.Accepted(value: new { id });
                })
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("waits");
            app.MapPost("/late/{kind}", async (string kind, HttpContext http) =>
                {
                    Run();
                    await (
                        Work?.Invoke(http.RequestAborted) ?? Task.CompletedTask
                    );
                    string text = new('x', 40_000);
                    return kind switch
                    {
                        "json" => Results.Ok(new { text }),
                        "sequence" => Results.Ok(Sequence(text)),
                        "status" => Results.StatusCode(Status),
                        "push" => Results.Stream(body =>
                            new MemoryStream(
                                Encoding.UTF8.GetBytes(text)
                            ).CopyToAsync(body, http.RequestAborted)
                        ),
                        _ => Results.Stream(
                            new MemoryStream(Encoding.UTF8.GetBytes(text))
                        ),
                    };
                })
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("late");
            Simple(app, "/writer", http =>
            {
                "written"u8.CopyTo(http.Response.BodyWriter.GetSpan(7));
                http.Response.BodyWriter.Advance(7);
                return Task.CompletedTask;
            });
            Simple(app, "/stream", async http =>
            {
                await http.Response.StartAsync();
                await http.Response.Body.WriteAsync("written"u8.ToArray());
                await http.Response.Body.FlushAsync();
                await http.Response.CompleteAsync();
            });
            Simple(app, "/empty", http =>
            {
                http.Response.StatusCode = 204;
                return Task.CompletedTask;
            });
            app.MapPost("/text", () =>
                {
                    Run();
                    return "written";
                })
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("text");
            // The group turns what the handler returns into the response, as
            // many hosts do.
            app.MapGroup("")
                .AddEndpointFilter(
                    async (context, next) =>
                    {
                        object? value = await next(context);
                        return value is Result<string> result
                            ? result.ToApiResult()
                            : value;
                    }
                )
                .MapPost("/mapped", () =>
                {
                    Run();
                    return Result.Success("written");
                })
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey("mapped");
        }

        private static async IAsyncEnumerable<string> Sequence(string text)
        {
            for (int index = 0; index < 4; index++)
            {
                await Task.Yield();
                yield return text[..10_000];
            }
        }

        private void Simple(
            WebApplication app,
            string path,
            Func<HttpContext, Task> write,
            Action<TasselliIdempotencyPolicy>? policy = null
        ) =>
            app.MapPost(path, async (HttpContext http) =>
                {
                    Run();
                    await write(http);
                    return Results.Empty;
                })
                .RequireAuthorization()
                .AcceptTasselliIdempotencyKey(path[1..], policy);
    }

    // A body whose length nobody declares.
    private sealed class Unsized(int length) : MemoryStream(new byte[length])
    {
        public override bool CanSeek => false;
    }
}
