using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Erasure;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The work on a tenant database runs in the frame of its router: a pass, a
// send that outlives its pass, a sample and an erasure.
public sealed class WebhookTenantFrameTests
{
    private const string Subject = "account-key-1";
    private const string Scope = "b/tenant";
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASendKeepsItsFrameAfterThePassThatStartedItEnds(
        bool catalog
    )
    {
        FakeTenantRouter? router = null;
        var asked = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var held = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        short? frame = null;
        var gate = new ScriptedGate
        {
            Ask = async (_, _) =>
            {
                asked.SetResult();
                await held.Task;
                frame = router!.Current;
                return WebhookGateDecision.Send;
            },
        };
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
            catalog
        );
        router = fixture.Router;
        await fixture.SubscribeAsync(Scope, database: 1);
        await fixture.PublishAsync(Scope);

        // The passes end while the gate of the send still waits.
        await PassAsync(fixture);
        await asked.Task.WaitAsync(Guard);
        router.Openings.Clear();
        held.SetResult();
        await DeliveredAsync(fixture, 1);

        Assert.Equal((short?)1, frame);
        // The mark of the send opened the database after its pass.
        Assert.NotEmpty(router.Openings);
        Assert.All(router.Openings, opening =>
            Assert.Equal((1, (short?)1), (opening.Index, opening.Frame))
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASuspendedDatabaseWaitsAndIsSentAfterwards(bool catalog)
    {
        var gate = new ScriptedGate();
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
            catalog
        );
        FakeTenantRouter router = fixture.Router;
        foreach (string scope in new[] { "tenant", Scope })
        {
            await fixture.SubscribeAsync(
                scope,
                database: (short)(scope == Scope ? 1 : 0)
            );
            await fixture.PublishAsync(scope);
        }
        await fixture.SuspendAsync(1);
        router.Openings.Clear();

        await PassAsync(fixture);
        await DeliveredAsync(fixture, 0);
        Assert.Equal(["tenant"], gate.Checks.Select(check => check.Scope));
        Assert.DoesNotContain((short)1, router.Opened);

        await fixture.ResumeAsync(1);
        fixture.Services.GetRequiredService<WebhookDispatcher>().Passes.Hint(1);
        await PassAsync(fixture);
        await DeliveredAsync(fixture, 1);
        Assert.Equal(
            ["tenant", Scope],
            gate.Checks.Select(check => check.Scope)
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheQueueIsSampledInTheFrameOfItsDatabase(bool catalog)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                databases: 2,
                extra: services => services.AddTasselliWebhookQueueMetrics(),
                catalog: catalog
            );
        FakeTenantRouter router = fixture.Router;
        router.Openings.Clear();

        await Task.WhenAll(
                await fixture
                    .Services.GetRequiredService<WebhookQueueSampler>()
                    .Passes.StartDueAsync(default)
            )
            .WaitAsync(Guard);

        Assert.Equal<short>([0, 1], router.Opened.Distinct().Order());
        Assert.All(router.Openings, opening =>
            Assert.Equal(
                opening.Index == 0 ? null : opening.Index,
                opening.Frame
            )
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ErasureRunsInTheFrameOfEachDatabaseASuspendedOneIncluded(
        bool catalog
    )
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                databases: 3,
                catalog: catalog
            );
        await fixture.SubscribeAsync("c/tenant", database: 2);
        await fixture.PublishAsync("c/tenant", subjects: [Subject]);
        FakeTenantRouter router = fixture.Router;
        await fixture.BreakAsync(1);
        await fixture.SuspendAsync(2);
        router.Openings.Clear();

        ImmutableArray<SubjectErasureStoreReport> reports =
            await new EfWebhookErasure(
                router,
                NullLogger<EfWebhookErasure>.Instance
            ).EraseAsync(
                new(
                    Guid.NewGuid(),
                    "test",
                    "user",
                    Subject,
                    fixture.Clock.GetUtcNow()
                ),
                default
            );

        Assert.Equal(
            [
                (SubjectErasureOutcome.Done, 0),
                (SubjectErasureOutcome.Failed, 0),
                (SubjectErasureOutcome.Done, 1),
            ],
            reports.Select(report => (report.Outcome, report.Deleted))
        );
        Assert.Equal(
            SubjectErasureErrors.ParticipantFailed,
            reports[1].ErrorCode
        );
        Assert.Equal<short>([0, 2], router.Opened.Distinct().Order());
        Assert.All(router.Openings, opening =>
            Assert.Equal(
                opening.Index == 0 ? null : opening.Index,
                opening.Frame
            )
        );
        Assert.Equal(
            0,
            await fixture.ReadAsync(
                context => context.Set<WebhookMessageRecord>().CountAsync(),
                2
            )
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ATenantThatCannotBeUsedStopsNoOther(bool catalog)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                databases: 3,
                catalog: catalog
            );
        string[] scopes = ["tenant", Scope, "c/tenant"];
        for (short database = 0; database < 3; database++)
        {
            await fixture.SubscribeAsync(scopes[database], database: database);
            await fixture.PublishAsync(scopes[database]);
        }
        await fixture.BreakAsync(1);

        await PassAsync(fixture);

        await DeliveredAsync(fixture, 0);
        await DeliveredAsync(fixture, 2);
        Assert.Empty(await fixture.DeliveriesAsync(1));
    }

    [Fact]
    public Task ACatalogOutageKeepsTheListAndFailsAnErasure() =>
        OutageAsync(false);

    [PostgresFact]
    [Trait("Category", "Postgres")]
    public Task ServerACatalogOutageKeepsTheListAndFailsAnErasure() =>
        OutageAsync(true);

    private static async Task OutageAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                databases: 2,
                catalog: true
            );
        CatalogTenants<WebhookStoreFixture.WebhookContext> catalog =
            fixture.Catalog!;
        await fixture.SubscribeAsync(Scope, database: 1);
        await PassAsync(fixture);

        catalog.Unreachable = true;
        // The passes read the list again, which fails.
        fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        await fixture.PublishAsync(Scope, subjects: [Subject]);
        fixture.Services.GetRequiredService<WebhookDispatcher>().Passes.Hint(1);
        await PassAsync(fixture);
        await DeliveredAsync(fixture, 1);
        Assert.True(catalog.Refused > 0);

        var erasure = new EfWebhookErasure(
            fixture.Router,
            NullLogger<EfWebhookErasure>.Instance
        );
        var request = new SubjectErasureScope(
            Guid.NewGuid(),
            "test",
            "user",
            Subject,
            fixture.Clock.GetUtcNow()
        );
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            erasure.EraseAsync(request, default)
        );

        catalog.Unreachable = false;
        ImmutableArray<SubjectErasureStoreReport> reports =
            await erasure.EraseAsync(request, default);
        Assert.Equal(
            [(SubjectErasureOutcome.Done, 0), (SubjectErasureOutcome.Done, 1)],
            reports.Select(report => (report.Outcome, report.Deleted))
        );
    }

    private static Task<WebhookStoreFixture> CreateAsync(
        ScriptedGate gate,
        bool catalog
    ) =>
        WebhookStoreFixture.CreateAsync(
            databases: 2,
            extra: services =>
                services.AddSingleton<IWebhookDeliveryGate>(gate),
            catalog: catalog
        );

    // Passes every due database until none is.
    private static async Task PassAsync(WebhookStoreFixture fixture)
    {
        TenantDatabasePasses passes = fixture
            .Services.GetRequiredService<WebhookDispatcher>()
            .Passes;
        IReadOnlyList<Task> started;
        do
        {
            started = await passes.StartDueAsync(default);
            await Task.WhenAll(started).WaitAsync(Guard);
        } while (started.Count > 0);
    }

    private static async Task DeliveredAsync(
        WebhookStoreFixture fixture,
        short database
    )
    {
        using var guard = new CancellationTokenSource(Guard);
        while (
            Assert.Single(await fixture.DeliveriesAsync(database)).State
            != WebhookDeliveryState.Delivered
        )
        {
            await Task.Delay(20, guard.Token);
        }
    }
}
