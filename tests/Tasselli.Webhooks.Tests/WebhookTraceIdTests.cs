using System.Data.Common;
using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The trace id of the request on webhook_messages and IWebhookTraceReader of
// RFC 0026: a column that exists only with ApplyTasselliWebhookTraceId.
public sealed class WebhookTraceIdTests
{
    private const string Column = "TraceId";

    [Theory]
    [InlineData("sqlite")]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public void TheCallAddsOneNullableColumnAndItsIndex(string provider)
    {
        using var before = new PlainModel(
            WebhookStoreShapeTests.Options<PlainModel>(provider)
        );
        using var after = new TracedModel(
            WebhookStoreShapeTests.Options<TracedModel>(provider)
        );
        IRelationalModel plain = before
            .GetService<IDesignTimeModel>()
            .Model.GetRelationalModel();

        IReadOnlyList<MigrationOperation> operations = after
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                plain,
                after.GetService<IDesignTimeModel>().Model.GetRelationalModel()
            );

        Assert.Equal(2, operations.Count);
        AddColumnOperation column = Assert.IsType<AddColumnOperation>(
            operations[0]
        );
        Assert.Equal(("webhook_messages", Column), (column.Table, column.Name));
        Assert.True(column.IsNullable);
        Assert.Equal(32, column.MaxLength);
        Assert.Null(column.DefaultValue);
        Assert.Null(column.DefaultValueSql);
        CreateIndexOperation index = Assert.IsType<CreateIndexOperation>(
            operations[1]
        );
        Assert.Equal("webhook_messages", index.Table);
        Assert.Equal([Column], index.Columns);
        Assert.False(index.IsUnique);
        Assert.Null(index.Filter);
        Assert.DoesNotContain(
            plain.Tables.SelectMany(table => table.Columns),
            item => item.Name == Column
        );
    }

    [Fact]
    public void TheCallIsRefusedBeforeTheTableTwiceAndOverAHostColumn()
    {
        var early = new ModelBuilder();
        Assert.Contains(
            "ApplyTasselliWebhooks",
            Assert
                .Throws<InvalidOperationException>(() =>
                    early.ApplyTasselliWebhookTraceId()
                )
                .Message,
            StringComparison.Ordinal
        );
        early.ApplyTasselliWebhooks().ApplyTasselliWebhookTraceId();
        Assert.Throws<InvalidOperationException>(() =>
            early.ApplyTasselliWebhookTraceId()
        );
        var taken = new ModelBuilder();
        taken
            .ApplyTasselliWebhooks()
            .Entity<WebhookMessageRecord>()
            .Property<string?>(Column);
        Assert.Throws<InvalidOperationException>(() =>
            taken.ApplyTasselliWebhookTraceId()
        );
    }

    [Fact]
    public Task WithoutTheCallNothingIsStoredOrRead() => UnmappedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerWithoutTheCallNothingIsStoredOrRead() =>
        UnmappedAsync(true);

    [Fact]
    public async Task AHostColumnOfTheSameNameStaysItsOwn()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                context: (options, index) => new HostContext(options, index)
            );
        Guid subscription = await fixture.SubscribeAsync();
        using Activity request = Request();

        await fixture.PublishAsync();
        await Management(fixture)
            .SendTestAsync("tenant", subscription, default);

        Assert.Equal(
            new string?[] { null, null },
            await fixture.ReadAsync(context =>
                context
                    .Set<WebhookMessageRecord>()
                    .Select(row => EF.Property<string?>(row, Column))
                    .ToArrayAsync()
            )
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            FindAsync(fixture, "tenant", Id(request))
        );
    }

    // The id goes with the message of the subject; another one keeps it.
    [Fact]
    public async Task AnErasureTakesTheIdWithTheMessageOfTheSubject()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(context: Traced);
        using Activity request = Request();
        await fixture.PublishAsync(subjects: ["account-key"]);
        string kept = (await fixture.PublishAsync()).MessageId;

        await fixture
            .Services.GetServices<ISubjectErasureStore>()
            .Single(item => item.Name == "tasselli.webhooks")
            .EraseAsync(
                new(
                    Guid.NewGuid(),
                    "test",
                    "user",
                    "account-key",
                    fixture.Clock.GetUtcNow()
                ),
                default
            );

        Assert.Equal(
            kept,
            Assert
                .Single(await FindAsync(fixture, "tenant", Id(request)))
                .MessageId
        );
    }

    [Fact]
    public Task ARequestFindsItsWebhooks() => FindsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerARequestFindsItsWebhooks() => FindsAsync(true);

    // A retry and a redelivery run under an activity of their own and change
    // neither the id nor what the receiver gets.
    [Fact]
    public async Task ADeliveryNeitherUsesNorSendsTheId()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(context: Traced);
        await fixture.SubscribeAsync();
        string id;
        using (Activity request = Request())
        {
            id = Id(request);
            await fixture.PublishAsync();
        }
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        using Activity worker = Request();
        await fixture.PassAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(200);
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        await fixture.PassAsync();
        WebhookTraceMatch match = Assert.Single(
            await FindAsync(fixture, "tenant", id)
        );
        await Management(fixture)
            .RedeliverAsync("tenant", match.DeliveryId!.Value, default);
        await fixture.PassAsync();

        Assert.Equal(3, fixture.Receiver.Requests.Count);
        Assert.All(fixture.Receiver.Requests, received =>
        {
            Assert.DoesNotContain(received.Headers, header =>
                header.Key.Equals(
                    "traceparent",
                    StringComparison.OrdinalIgnoreCase
                )
                || header.Value.Contains(id, StringComparison.OrdinalIgnoreCase)
            );
            Assert.DoesNotContain(
                id,
                received.Text,
                StringComparison.OrdinalIgnoreCase
            );
        });
        Assert.Equal(
            match,
            Assert.Single(await FindAsync(fixture, "tenant", id))
        );
        Assert.Empty(await FindAsync(fixture, "tenant", Id(worker)));
    }

    [Fact]
    public Task ATestMessageAndAChallengeKeepTheIdOfTheirRequest() =>
        TestsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerATestMessageAndAChallengeKeepTheIdOfTheirRequest() =>
        TestsAsync(true);

    [Fact]
    public async Task TheAnswerEndsAtAHundredItems()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(context: Traced);
        using Activity request = Request();
        for (int number = 0; number < 101; number++)
        {
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            await fixture.PublishAsync(sourceKey: "s-" + number);
        }

        IReadOnlyList<WebhookTraceMatch> found = await FindAsync(
            fixture,
            "tenant",
            Id(request)
        );

        Assert.Equal(100, found.Count);
        Assert.Equal(fixture.Clock.GetUtcNow(), found[0].PublishedAt);
        Assert.Equal(found.OrderByDescending(item => item.PublishedAt), found);
    }

    private static async Task UnmappedAsync(bool server)
    {
        var commands = new Commands();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                interceptors: [commands]
            );
        Guid subscription = await fixture.SubscribeAsync();
        using Activity request = Request();

        await fixture.PublishAsync();
        await Management(fixture)
            .SendTestAsync("tenant", subscription, default);
        await fixture.PassAsync();

        Assert.Equal(2, fixture.Receiver.Requests.Count);
        Assert.NotEmpty(commands.Texts);
        Assert.DoesNotContain(commands.Texts, text =>
            text.Contains(Column, StringComparison.OrdinalIgnoreCase)
            || text.Contains(Id(request), StringComparison.Ordinal)
        );
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                FindAsync(fixture, "tenant", Id(request))
            );
        Assert.Contains(
            "ApplyTasselliWebhookTraceId",
            error.Message,
            StringComparison.Ordinal
        );
    }

    private static async Task TestsAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                configure: options => options.VerifyEndpoints = true,
                context: Traced
            );
        Guid tested = await fixture.SubscribeAsync();
        Guid unverified = await fixture.SubscribeAsync(
            state: WebhookSubscriptionState.Unverified
        );
        using Activity request = Request();
        Guid test = await Management(fixture)
            .SendTestAsync("tenant", tested, default);
        Guid challenge = await fixture
            .Services.GetRequiredService<IWebhookVerification>()
            .SendChallengeAsync("tenant", unverified, default);

        IReadOnlyList<WebhookTraceMatch> found = await FindAsync(
            fixture,
            "tenant",
            Id(request)
        );

        Assert.Equal(
            new[]
            {
                (WebhookKeys.PingType, (Guid?)tested, (Guid?)test),
                (WebhookKeys.ChallengeType, unverified, challenge),
            }.OrderBy(item => item.Item1, StringComparer.Ordinal),
            found
                .Select(item =>
                    (item.Type, item.SubscriptionId, item.DeliveryId)
                )
                .OrderBy(item => item.Type, StringComparer.Ordinal)
        );
    }

    private static async Task FindsAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                databases: 2,
                context: Traced
            );
        Guid all = await fixture.SubscribeAsync();
        Guid paid = await fixture.SubscribeAsync(
            types: [WebhookStoreFixture.Type],
            allTypes: false
        );
        await fixture.SubscribeAsync("neighbour");
        // Without a trace, as rows from before the call.
        Assert.Null(Activity.Current);
        await fixture.PublishAsync();
        string id;
        string first;
        string second;
        string other;
        using (Activity request = Request())
        {
            id = Id(request);
            Assert.False(request.Recorded);
            first = (await fixture.PublishAsync(sourceKey: "once")).MessageId;
            fixture.Clock.Advance(TimeSpan.FromMinutes(1));
            second = (
                await fixture.PublishAsync(type: WebhookStoreFixture.OtherType)
            ).MessageId;
            await fixture.PublishAsync("neighbour");
            other = (await fixture.PublishAsync("b/tenant")).MessageId;
        }
        using (Activity again = Request())
        {
            // A duplicate leaves the first message as it is.
            Assert.True(
                (await fixture.PublishAsync(sourceKey: "once")).Duplicate
            );
            Assert.Empty(await FindAsync(fixture, "tenant", Id(again)));
        }

        // Not fanned out yet.
        IReadOnlyList<WebhookTraceMatch> waiting = await FindAsync(
            fixture,
            "tenant",
            id
        );
        Assert.Equal([second, first], waiting.Select(item => item.MessageId));
        Assert.All(waiting, item =>
        {
            Assert.Null(item.SubscriptionId);
            Assert.Null(item.DeliveryId);
        });

        using Activity worker = Request();
        await fixture.PassAsync();
        IReadOnlyList<WebhookTraceMatch> found = await FindAsync(
            fixture,
            "tenant",
            id
        );

        Assert.Equal(
            [second, first, first],
            found.Select(item => item.MessageId)
        );
        Assert.Equal(WebhookStoreFixture.OtherType, found[0].Type);
        Assert.Equal(all, found[0].SubscriptionId);
        Assert.Equal(WebhookStoreFixture.Start, found[1].PublishedAt);
        Assert.Equal(
            new[] { all, paid }.Order(),
            found.Skip(1).Select(item => item.SubscriptionId!.Value).Order()
        );
        WebhookDeliveryRecord[] deliveries = await fixture.DeliveriesAsync();
        Assert.All(found, item =>
            Assert.Equal(
                (item.MessageId, item.SubscriptionId!.Value),
                deliveries
                    .Where(row => row.Id == item.DeliveryId)
                    .Select(row => (row.MessageId, row.SubscriptionId))
                    .Single()
            )
        );
        // No subscription of the scope wants it.
        await fixture.Worker(1).FanOutAsync(default);
        WebhookTraceMatch unwanted = Assert.Single(
            await FindAsync(fixture, "b/tenant", id)
        );
        Assert.Equal(other, unwanted.MessageId);
        Assert.Null(unwanted.DeliveryId);
        Assert.Single(await FindAsync(fixture, "neighbour", id));
        await Assert.ThrowsAsync<WebhookException>(() =>
            FindAsync(fixture, "missing/tenant", id)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            FindAsync(fixture, "tenant", "")
        );
    }

    private static WebhookStoreFixture.WebhookContext Traced(
        DbContextOptions<WebhookStoreFixture.WebhookContext> options,
        short index
    ) => new TracedContext(options, index);

    private static Task<IReadOnlyList<WebhookTraceMatch>> FindAsync(
        WebhookStoreFixture fixture,
        string scope,
        string traceId
    ) =>
        fixture
            .Services.GetRequiredService<IWebhookTraceReader>()
            .FindAsync(scope, traceId, default);

    private static IWebhookSubscriptions Management(
        WebhookStoreFixture fixture
    ) => fixture.Services.GetRequiredService<IWebhookSubscriptions>();

    private static Activity Request()
    {
        var activity = new Activity("request");
        activity.SetIdFormat(ActivityIdFormat.W3C);
        activity.Start();
        return activity;
    }

    private static string Id(Activity activity) =>
        activity.TraceId.ToHexString();

    private sealed class PlainModel(DbContextOptions<PlainModel> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliWebhooks();
    }

    private sealed class TracedModel(DbContextOptions<TracedModel> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliWebhooks().ApplyTasselliWebhookTraceId();
    }

    private sealed class TracedContext(
        DbContextOptions<WebhookStoreFixture.WebhookContext> options,
        short? index
    ) : WebhookStoreFixture.WebhookContext(options, index)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliWebhookTraceId();
        }
    }

    // A host that added a column of that name itself.
    private sealed class HostContext(
        DbContextOptions<WebhookStoreFixture.WebhookContext> options,
        short? index
    ) : WebhookStoreFixture.WebhookContext(options, index)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder
                .Entity<WebhookMessageRecord>()
                .Property<string?>(Column);
        }
    }

    // Every statement with its parameters.
    private sealed class Commands : DbCommandInterceptor
    {
        public List<string> Texts { get; } = [];

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Record(command);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Record(command);
            return ValueTask.FromResult(result);
        }

        private void Record(DbCommand command)
        {
            lock (Texts)
            {
                Texts.Add(command.CommandText);
                Texts.AddRange(
                    command
                        .Parameters.Cast<DbParameter>()
                        .Select(parameter => parameter.Value?.ToString() ?? "")
                );
            }
        }
    }
}
