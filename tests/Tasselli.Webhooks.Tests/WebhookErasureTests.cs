using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Security.Erasure;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookErasureTests
{
    private const string Subject = "account-key-1";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheSubjectsMessagesAreDeletedInEveryDatabase(bool catalog) =>
        EraseAsync(false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheSubjectsMessagesAreDeletedInEveryDatabase() =>
        EraseAsync(true, false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheSubjectsMessagesAreDeletedInEveryDatabaseOfTheCatalog() =>
        EraseAsync(true, true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailingDatabaseIsReportedAndTheNextOneStillRuns(
        bool catalog
    )
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                databases: 2,
                catalog: catalog
            );
        await fixture.SubscribeAsync("b/t", database: 1);
        await fixture.PublishAsync("b/t", subjects: [Subject]);
        var router = new FakeTenantRouter(fixture.Router);
        router.Broken.Add(0);
        var store = new EfWebhookErasure(
            router,
            NullLogger<EfWebhookErasure>.Instance
        );
        ImmutableArray<SubjectErasureStoreReport> reports =
            await store.EraseAsync(Scope(fixture), default);
        Assert.Equal(SubjectErasureOutcome.Failed, reports[0].Outcome);
        Assert.Equal(
            SubjectErasureErrors.ParticipantFailed,
            reports[0].ErrorCode
        );
        Assert.Equal(SubjectErasureOutcome.Done, reports[1].Outcome);
        Assert.Equal(1, reports[1].Deleted);
        Assert.Equal(
            0,
            await fixture.ReadAsync(
                context => context.Set<WebhookMessageRecord>().CountAsync(),
                1
            )
        );
    }

    [Fact]
    public async Task ARowLeftOutOfTheListIsReportedAsADatabaseThatFailed()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(databases: 2);
        using var listed = new ListedTenants(
            fixture.Clock,
            index => fixture.Open(index),
            new("a", 1),
            new("b", -1)
        );
        var store = new EfWebhookErasure(
            listed.Router,
            NullLogger<EfWebhookErasure>.Instance
        );

        ImmutableArray<SubjectErasureStoreReport> reports =
            await store.EraseAsync(Scope(fixture), default);

        Assert.Equal(
            [
                ("webhooks:0", SubjectErasureOutcome.Done),
                ("webhooks:1", SubjectErasureOutcome.Done),
                ("webhooks:-1", SubjectErasureOutcome.Failed),
            ],
            reports.Select(report => (report.Store, report.Outcome))
        );
    }

    private static SubjectErasureScope Scope(
        WebhookStoreFixture fixture,
        bool probe = false
    ) =>
        new(Guid.NewGuid(), "test", "user", Subject, fixture.Clock.GetUtcNow())
        {
            Probe = probe,
        };

    private static async Task EraseAsync(bool server, bool catalog)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                databases: 2,
                catalog: catalog
            );
        foreach (
            (string scope, short database) in new[]
            {
                ("tenant", (short)0),
                ("b/tenant", (short)1),
            }
        )
        {
            await fixture.SubscribeAsync(scope, database: database);
            await fixture.PublishAsync(scope, subjects: [Subject, "other-key"]);
            await fixture.PublishAsync(scope, subjects: ["other-key"]);
            await fixture.PublishAsync(scope);
            await fixture.Worker(database).FanOutAsync(default);
            // PerSubscriptionInFlight is 2: two passes send the three.
            await fixture.Worker(database).DispatchOnceAsync(default);
            await fixture.Worker(database).DispatchOnceAsync(default);
        }
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSubscriptionRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.CreatedBy, Subject)
                        .SetProperty(row => row.UpdatedBy, "someone-else")
                );
        }
        ISubjectErasureStore store = fixture
            .Services.GetServices<ISubjectErasureStore>()
            .Single(item => item.Name == "tasselli.webhooks");
        Assert.Equal(SubjectErasureStage.Notifications, store.Stage);
        // A probe finds and reports nothing, and writes nothing.
        ImmutableArray<SubjectErasureStoreReport> probe =
            await store.EraseAsync(Scope(fixture, probe: true), default);
        Assert.All(probe, report =>
            Assert.Equal(0, report.Deleted + report.Redacted)
        );
        Assert.Equal(
            3,
            await fixture.ReadAsync(context =>
                context.Set<WebhookMessageRecord>().CountAsync()
            )
        );
        ImmutableArray<SubjectErasureStoreReport> reports =
            await store.EraseAsync(Scope(fixture), default);
        Assert.Equal(
            ["webhooks:0", "webhooks:1"],
            reports.Select(report => report.Store)
        );
        Assert.All(reports, report =>
            Assert.Equal(SubjectErasureOutcome.Done, report.Outcome)
        );
        Assert.All(reports, report => Assert.Equal(1, report.Deleted));
        Assert.Equal(1, reports[0].Redacted);
        foreach (short database in new short[] { 0, 1 })
        {
            Assert.Equal(
                2,
                await fixture.ReadAsync(
                    context => context.Set<WebhookMessageRecord>().CountAsync(),
                    database
                )
            );
            Assert.Equal(
                1,
                await fixture.ReadAsync(
                    context =>
                        context
                            .Set<WebhookMessageSubjectRecord>()
                            .CountAsync(row => row.SubjectKey == "other-key"),
                    database
                )
            );
            Assert.Equal(
                0,
                await fixture.ReadAsync(
                    context =>
                        context
                            .Set<WebhookMessageSubjectRecord>()
                            .CountAsync(row => row.SubjectKey == Subject),
                    database
                )
            );
            // The deliveries and attempts of the erased message went too.
            Assert.Equal(
                2,
                await fixture.ReadAsync(
                    context =>
                        context.Set<WebhookDeliveryRecord>().CountAsync(),
                    database
                )
            );
            Assert.Equal(
                2,
                await fixture.ReadAsync(
                    context => context.Set<WebhookAttemptRecord>().CountAsync(),
                    database
                )
            );
        }
        WebhookSubscriptionRecord author = await fixture.ReadAsync(context =>
            context
                .Set<WebhookSubscriptionRecord>()
                .AsNoTracking()
                .SingleAsync()
        );
        Assert.Equal("[erased]", author.CreatedBy);
        Assert.Equal("someone-else", author.UpdatedBy);
        // A rerun changes nothing.
        ImmutableArray<SubjectErasureStoreReport> again =
            await store.EraseAsync(Scope(fixture), default);
        Assert.All(again, report =>
            Assert.Equal(0, report.Deleted + report.Redacted)
        );
    }
}
