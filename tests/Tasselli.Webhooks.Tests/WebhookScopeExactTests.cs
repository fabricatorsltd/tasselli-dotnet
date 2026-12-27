using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// A scope is compared exactly, also where the database compares two names as
// equal: SQL Server, and here SQLite with the collation that ignores the case.
public sealed class WebhookScopeExactTests
{
    private const string Own = "acme";
    private const string Other = "ACME";

    private static readonly DateTimeOffset Early =
        WebhookStoreFixture.Start.AddDays(-1);

    [Fact]
    public Task TheRowsOfAnotherScopeAreNotFound() => ReadAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheRowsOfAnotherScopeAreNotFound() =>
        ReadAsync(server: true);

    [Fact]
    public Task RecoveryAddsTheMessagesOfItsScopeOnly() =>
        RecoverAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerRecoveryAddsTheMessagesOfItsScopeOnly() =>
        RecoverAsync(server: true);

    [Fact]
    public Task APurgeRemovesExactlyItsScope() => WholeAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAPurgeRemovesExactlyItsScope() =>
        WholeAsync(server: true);

    [Fact]
    public Task APurgeOfManyMessagesLeavesThoseOfAnotherScope() =>
        PagesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAPurgeOfManyMessagesLeavesThoseOfAnotherScope() =>
        PagesAsync(server: true);

    // More than two pages, with one creation time for many messages.
    private static async Task PagesAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            for (
                int index = 0;
                index < 2 * WebhookWorker.RetentionPage + 10;
                index++
            )
            {
                WebhookMessageRecord.Add(
                    context,
                    new()
                    {
                        Id = "m" + index,
                        Scope = index % 3 == 0 ? Other : Own,
                        Type = WebhookStoreFixture.Type,
                        SourceKey = "k" + index,
                        CreatedUtcTicks =
                            WebhookStoreFixture.Start.UtcTicks + index / 700,
                        State = WebhookMessageState.FannedOut,
                        Sealed = [],
                    }
                );
            }
            await context.SaveChangesAsync();
        }

        await Service<IWebhookSubscriptions>(fixture)
            .PurgeScopeAsync(Own, default);

        string[] left = await fixture.ReadAsync(context =>
            context
                .Set<WebhookMessageRecord>()
                .Select(row => row.Scope)
                .ToArrayAsync()
        );
        Assert.Equal(670, left.Length);
        Assert.All(left, scope => Assert.Equal(Other, scope));
    }

    private static async Task ReadAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        Guid id = await fixture.SubscribeAsync(Own);
        using var request = new Activity("request");
        request.SetIdFormat(ActivityIdFormat.W3C).Start();
        await fixture.PublishAsync(Own, sourceKey: "one");
        await fixture.PassAsync();
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        IWebhookSubscriptions webhooks = Service<IWebhookSubscriptions>(
            fixture
        );
        string trace = request.TraceId.ToHexString();

        Assert.Empty(await webhooks.ListAsync(Other, default));
        Assert.Null(await webhooks.GetAsync(Other, id, default));
        Assert.Null(
            await webhooks.GetDeliveryAsync(Other, delivery.Id, default)
        );
        Assert.Empty(
            await Service<IWebhookTraceReader>(fixture)
                .FindAsync(Other, trace, default)
        );
        Assert.Equal(
            new WebhookSecretReseal(0, 0),
            await Service<IWebhookSecretResealer>(fixture)
                .ResealAsync(Other, default)
        );
        foreach (
            Func<Task> call in (Func<Task>[])
                [
                    () => webhooks.DeleteAsync(Other, id, default),
                    () =>
                        webhooks.SetEnabledAsync(Other, id, false, 1, default),
                    () => webhooks.RotateSecretAsync(Other, id, null, default),
                    () =>
                        webhooks.ListDeliveriesAsync(
                            Other,
                            id,
                            new WebhookDeliveryFilter(),
                            null,
                            default
                        ),
                    () => webhooks.RedeliverAsync(Other, delivery.Id, default),
                    () => webhooks.SendTestAsync(Other, id, default),
                ]
        )
        {
            Assert.Equal(
                WebhookErrors.NotFound,
                (await Assert.ThrowsAsync<WebhookException>(call)).Code
            );
        }

        Assert.Single(await webhooks.ListAsync(Own, default));
        Assert.NotNull(
            await webhooks.GetDeliveryAsync(Own, delivery.Id, default)
        );
        Assert.Single(
            await Service<IWebhookTraceReader>(fixture)
                .FindAsync(Own, trace, default)
        );
    }

    private static async Task RecoverAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        for (int index = 0; index < 3; index++)
        {
            await fixture.PublishAsync(Own);
        }
        string kept = (await fixture.PublishAsync(Other)).MessageId;
        await fixture.Worker().FanOutAsync(default);
        Guid id = await fixture.SubscribeAsync(Other, createdAt: Early);

        WebhookRecovery done = await Service<IWebhookSubscriptions>(fixture)
            .RecoverAsync(Other, id, Early, false, default);

        Assert.Equal(1, done.Inserted);
        Assert.Equal(
            kept,
            Assert.Single(await fixture.DeliveriesAsync()).MessageId
        );
    }

    private static async Task WholeAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        await fixture.SubscribeAsync(Own);
        await fixture.PublishAsync(Own, sourceKey: "one");
        IWebhookScopeGroups groups = Service<IWebhookScopeGroups>(fixture);
        await groups.SetAsync(Own, "first", default);
        await fixture.SubscribeAsync(Other);
        await fixture.PublishAsync(Other, sourceKey: "two");
        await fixture.PassAsync();

        if (!server || TestServer.UsesSqlServer)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                groups.SetAsync(Other, "second", default)
            );
            // The same source key is not a repeat of the other's message.
            await Assert.ThrowsAsync<DbUpdateException>(() =>
                fixture.PublishAsync(Other, sourceKey: "one")
            );
        }

        await groups.SetAsync(Other, null, default);
        await Service<IWebhookSubscriptions>(fixture)
            .PurgeScopeAsync(Other, default);

        Assert.Equal(
            [Own, Own, Own],
            await fixture.ReadAsync(async context =>
                (string[])
                    [
                        .. await context
                            .Set<WebhookSubscriptionRecord>()
                            .Select(row => row.Scope)
                            .ToArrayAsync(),
                        .. await context
                            .Set<WebhookMessageRecord>()
                            .Select(row => row.Scope)
                            .ToArrayAsync(),
                        .. await context
                            .Set<WebhookDeliveryRecord>()
                            .Select(row => row.Scope)
                            .ToArrayAsync(),
                    ]
            )
        );
        Assert.Equal(
            "first",
            await fixture.ReadAsync(context =>
                context
                    .Set<WebhookScopeGroupRecord>()
                    .Where(row => row.Scope == Own)
                    .Select(row => row.Group)
                    .SingleAsync()
            )
        );
        Assert.True(
            (await fixture.PublishAsync(Own, sourceKey: "one")).Duplicate
        );
        await Service<IWebhookSubscriptions>(fixture)
            .PurgeScopeAsync(Own, default);
        Assert.Empty(
            await fixture.ReadAsync(context =>
                context.Set<WebhookMessageRecord>().ToArrayAsync()
            )
        );
    }

    private static T Service<T>(WebhookStoreFixture fixture)
        where T : notnull => fixture.Services.GetRequiredService<T>();

    private static Task<WebhookStoreFixture> CreateAsync(bool server) =>
        WebhookStoreFixture.CreateAsync(server, context: (options, index) =>
            server
                ? new TracedContext(options, index)
                : new CaselessContext(options, index)
        );

    private class TracedContext(
        DbContextOptions<WebhookStoreFixture.WebhookContext> options,
        short? index
    ) : WebhookStoreFixture.WebhookContext(options, index)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliWebhookTraceId();
            modelBuilder.ApplyTasselliWebhookGroups();
        }
    }

    private sealed class CaselessContext(
        DbContextOptions<WebhookStoreFixture.WebhookContext> options,
        short? index
    ) : TracedContext(options, index)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            foreach (
                IMutableEntityType entity in modelBuilder.Model.GetEntityTypes()
            )
            {
                entity.FindProperty("Scope")?.SetCollation("NOCASE");
            }
        }
    }
}
