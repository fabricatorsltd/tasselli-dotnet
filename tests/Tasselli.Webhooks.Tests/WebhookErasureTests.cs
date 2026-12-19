using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Security.Erasure;
using Tasselli.Tenancy;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookErasureTests
{
    private const string Subject = "account-key-1";

    [Fact]
    public Task TheSubjectsMessagesAreDeletedInEveryDatabase() =>
        EraseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheSubjectsMessagesAreDeletedInEveryDatabase() =>
        EraseAsync(true);

    [Fact]
    public async Task AFailingDatabaseIsReportedAndTheNextOneStillRuns()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(databases: 2);
        await fixture.SubscribeAsync("b/t", database: 1);
        await fixture.PublishAsync("b/t", subjects: [Subject]);
        var store = new EfWebhookErasure(
            new FailingRouter(fixture.Router, 0),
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

    private static SubjectErasureScope Scope(
        WebhookStoreFixture fixture,
        bool probe = false
    ) =>
        new(Guid.NewGuid(), "test", "user", Subject, fixture.Clock.GetUtcNow())
        {
            Probe = probe,
        };

    private static async Task EraseAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server, databases: 2);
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

    private sealed class FailingRouter(
        ITenantDatabaseRouter inner,
        short failing
    ) : ITenantDatabaseRouter
    {
        public TenantDatabase AccountDatabase => inner.AccountDatabase;

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => inner.ForScopeAsync(scope, cancellationToken);

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) => inner.ForIndexAsync(index, cancellationToken);

        public IAsyncEnumerable<TenantDatabase> AllAsync(
            CancellationToken cancellationToken
        ) => inner.AllAsync(cancellationToken);

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => inner.IndexOfAsync(context, cancellationToken);

        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        ) =>
            database.Index == failing
                ? throw new InvalidOperationException("database down")
                : inner.OpenAsync(database, access, cancellationToken);
    }
}
