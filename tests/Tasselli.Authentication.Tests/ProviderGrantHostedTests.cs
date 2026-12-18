using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The pruner work and its hosted service, and the registration of the grant
// store: what runs when, and what a host without the store sees.
public sealed class ProviderGrantHostedTests
{
    [Fact]
    public async Task TheFirstTickPassesThenTheIntervalOrAWakeDecides()
    {
        var clock = new ManualClock();
        var store = new CountingStore();
        var wake = new ProviderGrantWake();
        ProviderGrantHostedWork work = Work(store, wake, clock);

        await work.TickAsync(default);
        Assert.Equal(1, store.Passes);
        clock.Now += TimeSpan.FromSeconds(5);
        await work.TickAsync(default);
        Assert.Equal(1, store.Passes);

        // A queued revocation does not wait for the interval.
        wake.Signal();
        await work.TickAsync(default);
        Assert.Equal(2, store.Passes);
        await work.TickAsync(default);
        Assert.Equal(2, store.Passes);

        clock.Now += TimeSpan.FromMinutes(5);
        await work.TickAsync(default);
        Assert.Equal(3, store.Passes);
        Assert.All(store.Batches, batch => Assert.Equal(100, batch));
    }

    [Fact]
    public async Task APassThatFoundAFullBatchRunsAgainAtTheNextTick()
    {
        var clock = new ManualClock();
        var store = new CountingStore { Handled = 100 };
        ProviderGrantHostedWork work = Work(store, new(), clock);

        await work.TickAsync(default);
        await work.TickAsync(default);
        Assert.Equal(2, store.Passes);

        store.Handled = 3;
        await work.TickAsync(default);
        await work.TickAsync(default);
        Assert.Equal(3, store.Passes);
    }

    [Fact]
    public async Task EveryPassHasItsOwnScopeAndTheScopedRevocationIsDisposedWithIt()
    {
        var store = new CountingStore();
        await using ServiceProvider provider = new ServiceCollection()
            .AddScoped<IProviderTokenRevocation, ScopedRevocation>()
            .BuildServiceProvider();
        var clock = new ManualClock();
        var wake = new ProviderGrantWake();
        var work = new ProviderGrantHostedWork(
            store,
            provider.GetRequiredService<IServiceScopeFactory>(),
            wake,
            clock
        );

        await work.TickAsync(default);
        wake.Signal();
        await work.TickAsync(default);

        Assert.Equal(2, store.Revocations.Count);
        Assert.NotSame(store.Revocations[0], store.Revocations[1]);
        Assert.All(store.Revocations, revocation =>
            Assert.True(((ScopedRevocation)revocation).Disposed)
        );
    }

    [Fact]
    public async Task AFailingPassIsReportedAndTriedAgainAtTheNextInterval()
    {
        var clock = new ManualClock();
        var store = new CountingStore { Failure = new IOException("down") };
        var reports = new List<(string, string)>();
        ProviderGrantHostedWork work = Work(
            store,
            new(),
            clock,
            (operation, error) => reports.Add((operation, error.Message))
        );

        await work.TickAsync(default);
        await work.TickAsync(default);
        Assert.Equal(1, store.Passes);
        Assert.Equal(("pass", "down"), Assert.Single(reports));

        store.Failure = null;
        clock.Now += TimeSpan.FromMinutes(5);
        await work.TickAsync(default);
        Assert.Equal(2, store.Passes);

        // A reporter that throws never stops the work.
        store.Failure = new IOException("down");
        clock.Now += TimeSpan.FromMinutes(5);
        ProviderGrantHostedWork loud = Work(store, new(), clock, (_, _) =>
            throw new InvalidOperationException("reporter")
        );
        await loud.TickAsync(default);
    }

    [Fact]
    public async Task ACancelledPassEndsQuietlyAndAHostWithoutRevocationDoesNothing()
    {
        var clock = new ManualClock();
        var store = new CountingStore
        {
            Failure = new OperationCanceledException(),
        };
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        var reports = new List<string>();
        ProviderGrantHostedWork work = Work(
            store,
            new(),
            clock,
            (operation, _) => reports.Add(operation)
        );
        await work.TickAsync(cancelled.Token);
        Assert.Empty(reports);

        await using ServiceProvider bare =
            new ServiceCollection().BuildServiceProvider();
        var untouched = new CountingStore();
        var none = new ProviderGrantHostedWork(
            untouched,
            bare.GetRequiredService<IServiceScopeFactory>(),
            new(),
            clock
        );
        await none.TickAsync(default);
        Assert.Equal(0, untouched.Passes);
    }

    [Fact]
    public async Task OnlyOnePassRunsAtATime()
    {
        var clock = new ManualClock();
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var store = new CountingStore
        {
            Hold = async () =>
            {
                entered.TrySetResult();
                await release.Task;
            },
        };
        var wake = new ProviderGrantWake();
        ProviderGrantHostedWork work = Work(store, wake, clock);

        Task first = work.TickAsync(default);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        wake.Signal();
        await work.TickAsync(default);
        release.SetResult();
        await first;

        Assert.Equal(1, store.Passes);
    }

    [Fact]
    public async Task TheHostedServiceDoesNothingWithoutTheStore()
    {
        await using ServiceProvider bare = new ServiceCollection()
            .AddLogging()
            .BuildServiceProvider();
        IHostedService service = HostedService(bare);

        await service.StartAsync(default);
        await service.StopAsync(default);
        ((IDisposable)service).Dispose();
        ((IDisposable)service).Dispose();

        await using ServiceProvider half = new ServiceCollection()
            .AddSingleton<IProviderGrantHostedStore>(new CountingStore())
            .BuildServiceProvider();
        IHostedService withoutWake = HostedService(half);
        await withoutWake.StartAsync(default);
        await withoutWake.StopAsync(default);
        ((IDisposable)withoutWake).Dispose();
    }

    [Fact]
    public async Task TheHostedServiceRunsAPassAtStartAndStopsCleanly()
    {
        var store = new CountingStore();
        var wake = new ProviderGrantWake();
        await using ServiceProvider provider = new ServiceCollection()
            .AddLogging()
            .AddSingleton<IProviderGrantHostedStore>(store)
            .AddSingleton(wake)
            .AddScoped<IProviderTokenRevocation, ScopedRevocation>()
            .BuildServiceProvider();
        IHostedService service = HostedService(provider);

        await service.StartAsync(default);
        Assert.True(await UntilAsync(() => store.Passes >= 1));
        wake.Signal();
        Assert.True(await UntilAsync(() => store.Passes >= 2));
        await service.StopAsync(default);
        await service.StopAsync(default);
        int stopped = store.Passes;
        await Task.Delay(ProviderGrantHostedWork.TickInterval * 2);
        Assert.Equal(stopped, store.Passes);
        ((IDisposable)service).Dispose();
    }

    [Fact]
    public void AddTasselliIdentityRegistersTheHostedServiceOnceAndNothingElse()
    {
        var services = new ServiceCollection();
        services.AddTasselliIdentity(_ => { });
        services.AddTasselliIdentity(_ => { });

        Assert.Single(services, descriptor =>
            descriptor.ServiceType == typeof(IHostedService)
            && descriptor.ImplementationType?.Name
                == "ProviderGrantHostedService"
        );
        // The marker the store's start check reads, with the hosted service.
        Assert.Single(services, descriptor =>
            descriptor.ServiceType == typeof(ProviderGrantPrunerRegistration)
        );
        Assert.DoesNotContain(services, descriptor =>
            descriptor.ServiceType == typeof(IProviderGrantStore)
        );
        Assert.DoesNotContain(services, descriptor =>
            descriptor.ServiceType == typeof(IProviderTokenSink)
        );
    }

    [Fact]
    public async Task TheRegistrationAddsTheStoreTheSinkTheParticipantAndTheWake()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);
        await using ServiceProvider provider = Registered(h);

        IProviderGrantStore store =
            provider.GetRequiredService<IProviderGrantStore>();
        Assert.Same(store, provider.GetRequiredService<IProviderGrantStore>());
        Assert.Same(
            store,
            Assert.Single(provider.GetServices<IProviderTokenSink>())
        );
        Assert.NotNull(provider.GetService<IProviderGrantHostedStore>());
        Assert.NotNull(provider.GetService<ProviderGrantWake>());
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        ISubjectErasureParticipant participant = Assert.Single(
            scope.ServiceProvider.GetServices<ISubjectErasureParticipant>()
        );
        Assert.Equal("tasselli.provider-grants", participant.Name);
        // The sink check of a provider with retention is met by the store.
        Assert.True(
            provider
                .GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(IProviderTokenSink))
        );
        // A second call adds nothing.
        var again = new ServiceCollection();
        again.AddTasselliProviderGrantStore<GrantContext>();
        again.AddTasselliProviderGrantStore<GrantContext>();
        Assert.Single(again, descriptor =>
            descriptor.ServiceType == typeof(IProviderTokenSink)
        );
        Assert.Single(again, descriptor =>
            descriptor.ServiceType == typeof(ISubjectErasureParticipant)
        );
    }

    [Fact]
    public async Task StartFailsWithoutWhatTheStoreNeedsOrWithBadBounds()
    {
        await using GrantHarness h = await GrantHarness.CreateAsync(false);

        foreach (
            Type missing in new[]
            {
                typeof(ISecretProtector),
                typeof(IProviderTokenRevocation),
                typeof(IAuthenticationStateProtector),
                typeof(IStrongAuthenticationAuthority),
                typeof(ProviderGrantPrunerRegistration),
                typeof(IDbContextFactory<GrantContext>),
            }
        )
        {
            await using ServiceProvider provider = Registered(h, skip: missing);
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<IOptions<ProviderGrantStoreOptions>>()
                    .Value
            );
        }
        await using (
            ServiceProvider bounds = Registered(h, options =>
                options.UnboundLifetime = TimeSpan.FromSeconds(1)
            )
        )
        {
            Assert.Throws<OptionsValidationException>(() =>
                bounds
                    .GetRequiredService<IOptions<ProviderGrantStoreOptions>>()
                    .Value
            );
        }
        // An unbound Login grant must outlive the registration of its login.
        await using (
            ServiceProvider registering = Registered(
                h,
                options => options.UnboundLifetime = TimeSpan.FromMinutes(34),
                identity: ExternalLogins(TimeSpan.FromMinutes(30))
            )
        )
        {
            Assert.Throws<OptionsValidationException>(() =>
                registering
                    .GetRequiredService<IOptions<ProviderGrantStoreOptions>>()
                    .Value
            );
        }
        await using (
            ServiceProvider outlives = Registered(
                h,
                options => options.UnboundLifetime = TimeSpan.FromMinutes(35),
                identity: ExternalLogins(TimeSpan.FromMinutes(30))
            )
        )
        {
            _ = outlives
                .GetRequiredService<IOptions<ProviderGrantStoreOptions>>()
                .Value;
        }
        // Without external provider logins there is no registration handle.
        await using (
            ServiceProvider noExternal = Registered(
                h,
                options => options.UnboundLifetime = TimeSpan.FromMinutes(5),
                identity: options =>
                    options.OidcRegistrationLifetime = TimeSpan.FromMinutes(30)
            )
        )
        {
            _ = noExternal
                .GetRequiredService<IOptions<ProviderGrantStoreOptions>>()
                .Value;
        }
        await using (ServiceProvider authority = Registered(h, authority: " "))
        {
            Assert.Throws<OptionsValidationException>(() =>
                authority
                    .GetRequiredService<IOptions<ProviderGrantStoreOptions>>()
                    .Value
            );
        }
        // A context that does not map provider_grants.
        await using var unmapped = AccessChainFixture.WithContext();
        await using ServiceProvider unmappedProvider = Registered(h, unmapped);
        Assert.Throws<OptionsValidationException>(() =>
            unmappedProvider
                .GetRequiredService<IOptions<ProviderGrantStoreOptions>>()
                .Value
        );

        await using ServiceProvider good = Registered(h);
        Assert.True(
            good.GetRequiredService<IOptions<ProviderGrantStoreOptions>>()
                .Value.IsValid()
        );
    }

    [Fact]
    public async Task AHostThatRegistersNoStoreHasNoGrantServices()
    {
        await using ServiceProvider provider =
            new ServiceCollection().BuildServiceProvider();

        Assert.Null(provider.GetService<IProviderGrantStore>());
        Assert.Empty(provider.GetServices<IProviderTokenSink>());
        Assert.Null(provider.GetService<IProviderGrantHostedStore>());
    }

    private static ServiceProvider Registered(
        GrantHarness h,
        Action<ProviderGrantStoreOptions>? configure = null,
        Type? skip = null,
        string authority = "cloud",
        Action<TasselliIdentityOptions>? identity = null
    ) => Registered<GrantContext>(h, h.F, configure, skip, authority, identity);

    private static Action<TasselliIdentityOptions> ExternalLogins(
        TimeSpan registration
    ) =>
        options =>
        {
            options.LoginMethods |= LoginMethods.ExternalProvider;
            options.OidcRegistrationLifetime = registration;
        };

    private static ServiceProvider Registered<TContext>(
        GrantHarness h,
        IDbContextFactory<TContext> factory,
        Action<ProviderGrantStoreOptions>? configure = null,
        Type? skip = null,
        string authority = "cloud",
        Action<TasselliIdentityOptions>? identity = null
    )
        where TContext : DbContext
    {
        var services = new ServiceCollection();
        if (identity is not null)
        {
            services.Configure(identity);
        }
        services.AddLogging();
        if (skip != typeof(IDbContextFactory<TContext>))
        {
            services.AddSingleton(factory);
        }
        if (skip != typeof(ISecretProtector))
        {
            services.AddSingleton<ISecretProtector>(h.Protector);
        }
        if (skip != typeof(IAuthenticationStateProtector))
        {
            services.AddSingleton(h.F.StateProtector);
        }
        if (skip != typeof(IProviderTokenRevocation))
        {
            services.AddScoped<IProviderTokenRevocation>(_ => h.Revocation);
        }
        if (skip != typeof(IStrongAuthenticationAuthority))
        {
            services.AddScoped<IStrongAuthenticationAuthority>(_ => null!);
        }
        if (skip != typeof(ProviderGrantPrunerRegistration))
        {
            services.AddSingleton<ProviderGrantPrunerRegistration>();
        }
        services.Configure<StrongAuthenticationOptions>(options =>
            options.Authority = authority
        );
        services.AddTasselliProviderGrantStore<TContext>(configure);
        return services.BuildServiceProvider();
    }

    private static ProviderGrantHostedWork Work(
        CountingStore store,
        ProviderGrantWake wake,
        TimeProvider clock,
        Action<string, Exception>? onError = null
    )
    {
        ServiceProvider provider = new ServiceCollection()
            .AddScoped<IProviderTokenRevocation, ScopedRevocation>()
            .BuildServiceProvider();
        return new ProviderGrantHostedWork(
            store,
            provider.GetRequiredService<IServiceScopeFactory>(),
            wake,
            clock,
            onError
        );
    }

    // The hosted service is internal to the AspNetCore package.
    private static IHostedService HostedService(IServiceProvider provider) =>
        (IHostedService)
            ActivatorUtilities.CreateInstance(
                provider,
                typeof(TasselliAccess).Assembly.GetType(
                    "Tasselli.Authentication.AspNetCore.ProviderGrantHostedService",
                    throwOnError: true
                )!
            );

    private static async Task<bool> UntilAsync(
        Func<bool> condition,
        int milliseconds = 20_000
    )
    {
        DateTime until = DateTime.UtcNow.AddMilliseconds(milliseconds);
        while (DateTime.UtcNow < until)
        {
            if (condition())
            {
                return true;
            }
            await Task.Delay(25);
        }
        return condition();
    }

    private sealed class ScopedRevocation
        : IProviderTokenRevocation,
            IDisposable
    {
        public bool Disposed { get; private set; }

        public Task<ProviderTokenRevocationResult> RevokeAsync(
            ProviderTokenRevocationRequest request,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public void Dispose() => Disposed = true;
    }

    private sealed class CountingStore : IProviderGrantHostedStore
    {
        private int _passes;
        private readonly ConcurrentQueue<int> _batches = new();
        private readonly ConcurrentQueue<IProviderTokenRevocation> _revocations =
            new();

        public int Passes => Volatile.Read(ref _passes);

        public int Handled { get; set; }

        public Exception? Failure { get; set; }

        public Func<Task>? Hold { get; set; }

        public IReadOnlyList<int> Batches => [.. _batches];

        public List<IProviderTokenRevocation> Revocations => [.. _revocations];

        public async Task<int> PassAsync(
            IProviderTokenRevocation revocation,
            int batchSize,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _passes);
            _batches.Enqueue(batchSize);
            _revocations.Enqueue(revocation);
            if (Hold is { } hold)
            {
                await hold();
            }
            if (Failure is { } failure)
            {
                throw failure;
            }
            return Handled;
        }
    }
}
