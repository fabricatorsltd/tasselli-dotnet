using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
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

    [Fact]
    public async Task ASendKeepsItsFrameAfterThePassThatStartedItEnds()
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
        await using WebhookStoreFixture fixture = await CreateAsync(gate);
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

    [Fact]
    public async Task ASuspendedDatabaseWaitsAndIsSentAfterwards()
    {
        var gate = new ScriptedGate();
        await using WebhookStoreFixture fixture = await CreateAsync(gate);
        FakeTenantRouter router = fixture.Router;
        foreach (string scope in new[] { "tenant", Scope })
        {
            await fixture.SubscribeAsync(
                scope,
                database: (short)(scope == Scope ? 1 : 0)
            );
            await fixture.PublishAsync(scope);
        }
        router.Suspended.Add(1);
        router.Openings.Clear();

        await PassAsync(fixture);
        await DeliveredAsync(fixture, 0);
        Assert.Equal(["tenant"], gate.Checks.Select(check => check.Scope));
        Assert.DoesNotContain((short)1, router.Opened);

        router.Suspended.Clear();
        fixture.Services.GetRequiredService<WebhookDispatcher>().Passes.Hint(1);
        await PassAsync(fixture);
        await DeliveredAsync(fixture, 1);
        Assert.Equal(
            ["tenant", Scope],
            gate.Checks.Select(check => check.Scope)
        );
    }

    [Fact]
    public async Task TheQueueIsSampledInTheFrameOfItsDatabase()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                databases: 2,
                extra: services => services.AddTasselliWebhookQueueMetrics()
            );
        FakeTenantRouter router = fixture.Router;
        router.Suspended.Add(1);
        router.Openings.Clear();

        await Task.WhenAll(
                await fixture
                    .Services.GetRequiredService<WebhookQueueSampler>()
                    .Passes.StartDueAsync(default)
            )
            .WaitAsync(Guard);

        // The sampler sends nothing, so a suspended database is still read.
        Assert.Equal<short>([0, 1], router.Opened.Distinct().Order());
        Assert.All(router.Openings, opening =>
            Assert.Equal(
                opening.Index == 0 ? null : opening.Index,
                opening.Frame
            )
        );
    }

    [Fact]
    public async Task ErasureRunsInTheFrameOfEachDatabaseASuspendedOneIncluded()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(databases: 3);
        await fixture.SubscribeAsync(Scope, database: 1);
        await fixture.PublishAsync(Scope, subjects: [Subject]);
        FakeTenantRouter router = fixture.Router;
        router.Suspended.Add(1);
        router.Unavailable.Add(0);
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
                (SubjectErasureOutcome.Failed, 0),
                (SubjectErasureOutcome.Done, 1),
                (SubjectErasureOutcome.Done, 0),
            ],
            reports.Select(report => (report.Outcome, report.Deleted))
        );
        Assert.Equal(
            SubjectErasureErrors.ParticipantFailed,
            reports[0].ErrorCode
        );
        Assert.Equal<short>([1, 2], router.Opened.Distinct().Order());
        Assert.All(router.Openings, opening =>
            Assert.Equal((short?)opening.Index, opening.Frame)
        );
        Assert.Equal(
            0,
            await fixture.ReadAsync(
                context => context.Set<WebhookMessageRecord>().CountAsync(),
                1
            )
        );
    }

    private static Task<WebhookStoreFixture> CreateAsync(ScriptedGate gate) =>
        WebhookStoreFixture.CreateAsync(databases: 2, extra: services =>
            services.AddSingleton<IWebhookDeliveryGate>(gate)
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
