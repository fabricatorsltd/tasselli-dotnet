using System.Collections.Immutable;
using System.Data.Common;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;
using Tasselli.Kernel.Net;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// A process with WebhookStoreOptions.Dispatch off, alone and next to one that
// dispatches over the same database.
public sealed class WebhookDispatchOffTests
{
    private const string Subject = "account-1";

    [Fact]
    public void DispatchIsOnByDefault() =>
        Assert.True(new WebhookStoreOptions().Dispatch);

    [Fact]
    public async Task WhatOneProcessPublishesAndManagesAnotherOneDelivers()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        using IHost management = fixture.BuildHost(
            store: Off,
            extra: WithoutSender
        );
        IWebhookSubscriptions subscriptions =
            management.Services.GetRequiredService<IWebhookSubscriptions>();
        await management.StartAsync();
        (WebhookSubscription subscription, _) = await subscriptions.CreateAsync(
            "tenant",
            new WebhookSubscriptionRequest(
                new Uri(WebhookStoreFixture.DefaultUrl),
                [WebhookStoreFixture.Type]
            ),
            default
        );
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await PublishAsync(management, "one");
        await subscriptions.SendTestAsync("tenant", subscription.Id, default);
        await PassTimeAsync(fixture);

        Assert.Empty(fixture.Receiver.Requests);
        Assert.Equal(
            WebhookMessageState.Pending,
            await MessageStateAsync(fixture, WebhookStoreFixture.Type)
        );
        // The test message's own delivery, still unclaimed.
        Assert.Equal(
            WebhookDeliveryState.Pending,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );

        using IHost delivery = fixture.BuildHost(store: Fast);
        await delivery.StartAsync();
        await DeliveredAsync(fixture, requests: 2);

        WebhookDeliveryRecord sent = (await fixture.DeliveriesAsync()).Single(
            row => !row.Ping
        );
        await subscriptions.RedeliverAsync("tenant", sent.Id, default);
        await DeliveredAsync(fixture, requests: 3);

        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == sent.Id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.State,
                        WebhookDeliveryState.Failed
                    )
                );
        }
        WebhookRecovery recovery = await subscriptions.RecoverAsync(
            "tenant",
            subscription.Id,
            WebhookStoreFixture.Start,
            false,
            default
        );
        Assert.Equal(1, recovery.Reset);
        await DeliveredAsync(fixture, requests: 4);

        await delivery.StopAsync();
        await management.StopAsync();
    }

    [Fact]
    public async Task ErasureRunsWithoutADispatcher()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        using IHost management = fixture.BuildHost(
            store: Off,
            extra: WithoutSender
        );
        await management.StartAsync();
        await PublishAsync(management, "one", Subject);
        ISubjectErasureStore erasure = Assert.Single(
            management.Services.GetServices<ISubjectErasureStore>()
        );

        ImmutableArray<SubjectErasureStoreReport> reports =
            await erasure.EraseAsync(
                new(
                    Guid.NewGuid(),
                    "test",
                    "user",
                    Subject,
                    fixture.Clock.GetUtcNow()
                ),
                default
            );

        Assert.Equal(1, Assert.Single(reports).Deleted);
        await management.StopAsync();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OnlyAProcessThatDispatchesPollsTheDatabase(bool dispatch)
    {
        var commands = new CommandCounter();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(interceptors: [commands]);
        using IHost host = fixture.BuildHost(store: options =>
        {
            Fast(options);
            options.Dispatch = dispatch;
        });
        int before = commands.Count;
        await host.StartAsync();
        await PassTimeAsync(fixture);
        // A loaded machine can start the first pass late.
        DateTime end = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (dispatch && commands.Count == before && DateTime.UtcNow < end)
        {
            await Task.Delay(20);
        }
        await host.StopAsync();

        Assert.Equal(dispatch, commands.Count > before);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASaveHintsOnlyAProcessThatDispatches(bool dispatch)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        var router = new RouterCounter(fixture.Router);
        using IHost host = fixture.BuildHost(
            store: options => options.Dispatch = dispatch,
            extra: services =>
                services.AddSingleton<ITenantDatabaseRouter>(router)
        );
        IWebhookWriter writer =
            host.Services.GetRequiredService<IWebhookWriter>();
        await using WebhookStoreFixture.WebhookContext context = Hinted(
            fixture,
            host
        );

        int before = router.Hints;
        await writer.PublishAsync(Event("saved"), context);
        // The writer itself asks the router once for each publish.
        int publish = router.Hints - before;
        await context.SaveChangesAsync();
        await using (
            IDbContextTransaction committed =
                await context.Database.BeginTransactionAsync()
        )
        {
            await writer.PublishAsync(Event("committed"), context);
            await context.SaveChangesAsync();
            await committed.CommitAsync();
        }
        await using (
            IDbContextTransaction rolledBack =
                await context.Database.BeginTransactionAsync()
        )
        {
            await writer.PublishAsync(Event("rolled-back"), context);
            await context.SaveChangesAsync();
            await rolledBack.RollbackAsync();
        }
        context.ChangeTracker.Clear();
        await writer.PublishAsync(Event("sync"), context);
        SaveSync(context);

        Assert.Equal(
            3,
            await fixture.ReadAsync(read =>
                read.Set<WebhookMessageRecord>().CountAsync()
            )
        );
        // One hint for each of the three commits.
        Assert.Equal(4 * publish + (dispatch ? 3 : 0), router.Hints - before);
    }

    [Fact]
    public async Task ADispatchingProcessStillFailsStartWithoutItsClient()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        using IHost host = fixture.BuildHost(extra: WithoutSender);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.StartAsync()
        );
    }

    [Fact]
    public async Task StartStillChecksWhatManagementNeeds()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        foreach (
            Type missing in new[]
            {
                typeof(ISecretProtector),
                typeof(IBinarySecretProtector),
                typeof(ITenantDatabaseRouter),
            }
        )
        {
            using IHost host = fixture.BuildHost(store: Off, extra: services =>
                services.RemoveAll(missing)
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        }
        using IHost options = fixture.BuildHost(
            configure: webhooks => webhooks.MaximumDataBytes = 0,
            store: Off
        );
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            options.StartAsync()
        );
        using IHost store = fixture.BuildHost(store: webhooks =>
        {
            Off(webhooks);
            webhooks.BatchSize = 0;
        });
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            store.StartAsync()
        );
    }

    [Fact]
    public async Task ASecondRegistrationKeepsDispatchOffAndOneHostedService()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        using IHost host = fixture.BuildHost(store: Off, extra: services =>
            services.AddTasselliWebhookStore<WebhookStoreFixture.WebhookContext>()
        );

        Assert.Single(
            host.Services.GetServices<IHostedService>()
                .OfType<WebhookDispatcher>()
        );
        Assert.False(
            host.Services.GetRequiredService<WebhookRuntime>().Dispatch
        );
    }

    [Fact]
    public async Task DispatchIsReadOnceWhenTheServicesAreFirstResolved()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        var router = new RouterCounter(fixture.Router);
        using IHost host = fixture.BuildHost(store: Fast, extra: services =>
        {
            WithoutSender(services);
            services.AddSingleton<ITenantDatabaseRouter>(router);
            // Bound after AddTasselliWebhookStore.
            services.PostConfigure<WebhookStoreOptions>(Off);
        });
        WebhookRuntime runtime =
            host.Services.GetRequiredService<WebhookRuntime>();
        host
            .Services.GetRequiredService<IOptions<WebhookStoreOptions>>()
            .Value.Dispatch = true;

        await host.StartAsync();
        await PassTimeAsync(fixture);
        await host.StopAsync();

        Assert.False(runtime.Dispatch);
        Assert.Equal(0, router.Opened);
    }

    private static void Off(WebhookStoreOptions options) =>
        options.Dispatch = false;

    private static void Fast(WebhookStoreOptions options)
    {
        options.PollInterval = TimeSpan.FromMilliseconds(10);
        options.IdleInterval = TimeSpan.FromMilliseconds(50);
    }

    private static void WithoutSender(IServiceCollection services) =>
        services.AddSingleton<IWebhookHttpClientSource>(new NoClient());

    private static WebhookEvent Event(string key, string? subject = null) =>
        new(
            "tenant",
            WebhookStoreFixture.Type,
            JsonSerializer.SerializeToElement(new { invoiceId = 42 }),
            key
        )
        {
            SubjectKeys = subject is null ? [] : [subject],
        };

    private static void SaveSync(DbContext context) => context.SaveChanges();

    private static Task<WebhookPublishResult> PublishAsync(
        IHost host,
        string key,
        string? subject = null
    ) =>
        host
            .Services.GetRequiredService<IWebhookPublisher>()
            .PublishAndSaveAsync(Event(key, subject));

    // Several poll intervals on the test clock, with real time for the loop.
    private static async Task PassTimeAsync(WebhookStoreFixture fixture)
    {
        for (int step = 0; step < 15; step++)
        {
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(100));
            await Task.Delay(20);
        }
    }

    private static async Task DeliveredAsync(
        WebhookStoreFixture fixture,
        int requests
    )
    {
        DateTime end = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (
            fixture.Receiver.Requests.Count < requests
            || (await fixture.DeliveriesAsync()).Any(row =>
                row.State != WebhookDeliveryState.Delivered
            )
        )
        {
            Assert.True(DateTime.UtcNow < end, "The delivery did not arrive.");
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(100));
            await Task.Delay(20);
        }
        Assert.Equal(requests, fixture.Receiver.Requests.Count);
    }

    private static Task<WebhookMessageState> MessageStateAsync(
        WebhookStoreFixture fixture,
        string type
    ) =>
        fixture.ReadAsync(context =>
            context
                .Set<WebhookMessageRecord>()
                .Where(row => row.Type == type)
                .Select(row => row.State)
                .SingleAsync()
        );

    // A context of the host, with the work hint the registration adds.
    private static WebhookStoreFixture.WebhookContext Hinted(
        WebhookStoreFixture fixture,
        IHost host
    )
    {
        using WebhookStoreFixture.WebhookContext plain = fixture.Open();
        return new(
            new DbContextOptionsBuilder<WebhookStoreFixture.WebhookContext>()
                .UseSqlite(plain.Database.GetConnectionString())
                .AddInterceptors(
                    host.Services.GetRequiredService<WebhookWorkHintForwarder>()
                )
                .Options,
            0
        );
    }

    private sealed class NoClient : IWebhookHttpClientSource
    {
        public HttpClient Create(GuardedHttpOptions options) =>
            throw new InvalidOperationException("No client in this process.");
    }

    private sealed class CommandCounter : DbCommandInterceptor
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _count);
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
            Interlocked.Increment(ref _count);
            return ValueTask.FromResult(result);
        }
    }

    // Counts what a hint asks the router, and the contexts it opens.
    private sealed class RouterCounter(ITenantDatabaseRouter inner)
        : ITenantDatabaseRouter
    {
        public int Hints { get; private set; }

        public int Opened { get; private set; }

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
        )
        {
            Hints++;
            return inner.IndexOfAsync(context, cancellationToken);
        }

        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        )
        {
            Opened++;
            return inner.OpenAsync(database, access, cancellationToken);
        }
    }
}
