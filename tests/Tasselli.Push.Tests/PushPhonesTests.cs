using System.Data.Common;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Integrations.Tests;
using Tasselli.Push.EntityFrameworkCore;

namespace Tasselli.Push.Tests;

public sealed class PushPhonesTests
{
    [Fact]
    public Task A_phone_and_its_handles_live_and_end() => LifeAsync(false);

    [PostgresFact]
    [Trait("Category", "Postgres")]
    public Task A_phone_and_its_handles_live_and_end_on_the_server() =>
        LifeAsync(true);

    [Fact]
    public Task Calls_at_the_same_moment_stay_within_the_handles_of_a_phone() =>
        MaximumAsync(false);

    [PostgresFact]
    [Trait("Category", "Postgres")]
    public Task Calls_at_the_same_moment_stay_within_the_handles_of_a_phone_on_the_server() =>
        MaximumAsync(true);

    [Fact]
    public Task The_operations_join_the_transaction_of_the_host() =>
        TransactionAsync(false);

    [PostgresFact]
    [Trait("Category", "Postgres")]
    public Task The_operations_join_the_transaction_of_the_host_on_the_server() =>
        TransactionAsync(true);

    [Fact]
    public Task Silent_and_dead_phones_are_forgotten() => ForgetAsync(false);

    [PostgresFact]
    [Trait("Category", "Postgres")]
    public Task Silent_and_dead_phones_are_forgotten_on_the_server() =>
        ForgetAsync(true);

    [Fact]
    public async Task A_handle_is_created_under_a_retrying_strategy()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        string id = await host.AddAsync(PhoneHost.Apple("aaaa"));
        await using PhoneContext context = host.Open(retry: true);

        PushHandleCreation created = await host.Phones.CreateHandleAsync(
            context,
            id
        );

        Assert.Equal(PushHandleStatus.Created, created.Status);
    }

    [Fact]
    public async Task A_handle_survives_a_commit_whose_answer_is_lost()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        string id = await host.AddAsync(PhoneHost.Apple("aaaa"));
        var lost = new FailingCommit();
        lost.Arm(afterCommit: true);
        await using PhoneContext context = host.Open(true, lost);

        PushHandleCreation created = await host.Phones.CreateHandleAsync(
            context,
            id
        );

        Assert.False(lost.Armed);
        Assert.Equal(PushHandleStatus.Created, created.Status);
        Assert.Equal(
            1,
            await host.WithAsync(x => x.Set<PushHandleRecord>().CountAsync())
        );
        Assert.Equal(
            PushHandleOutcome.Sent,
            (await host.SendAsync(created.Handle!)).Outcome
        );
    }

    [Fact]
    public async Task A_handle_is_not_created_over_unsaved_changes()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        await using PhoneContext context = host.Open();
        string id = host.Phones.Add(context, "main", PhoneHost.Apple("aaaa"));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.Phones.CreateHandleAsync(context, id)
        );
        Assert.Null(await host.FindAsync(id));
    }

    [Fact]
    public async Task The_database_has_no_target_and_no_handle()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        string token = PhoneHost.NewToken();
        (string id, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple(token)
        );

        PushPhoneRecord phone = (await host.FindAsync(id))!;
        PushHandleRecord stored = await host.WithAsync(context =>
            context.Set<PushHandleRecord>().SingleAsync()
        );

        Assert.DoesNotContain(
            token,
            Encoding.Latin1.GetString(phone.SealedTarget),
            StringComparison.Ordinal
        );
        Assert.Equal(32, stored.Hash.Length);
        Assert.NotEqual(Encoding.ASCII.GetBytes(handle), stored.Hash);
    }

    [Fact]
    public async Task The_sweep_forgets_when_the_host_starts_it()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        string id = await host.AddAsync(PhoneHost.Apple("aaaa"));
        host.Clock.Advance(TimeSpan.FromDays(11));
        using var removed = new Signal("were removed");
        ServiceProvider process = host.Build(extra: services =>
        {
            services.AddLogging(logging => logging.AddProvider(removed));
            services.AddTasselliPushPhoneSweep<PhoneContext>(options =>
                options.SilentFor = TimeSpan.FromDays(10)
            );
        });
        IHostedService sweep = process.GetServices<IHostedService>().Single();

        await sweep.StartAsync(default);
        await removed.Seen.WaitAsync(TimeSpan.FromSeconds(30));
        await sweep.StopAsync(default);

        Assert.Null(await host.FindAsync(id));
    }

    [Fact]
    public async Task Bad_options_and_a_missing_port_are_refused()
    {
        var bare = new ServiceCollection();
        Assert.Throws<InvalidOperationException>(() =>
            bare.AddTasselliPushPhones<PhoneContext>()
        );

        bare.AddTasselliPush(_ => { });
        bare.AddTasselliPushPhones<PhoneContext>();
        await using ServiceProvider without = bare.BuildServiceProvider();
        OptionsValidationException missing =
            Assert.Throws<OptionsValidationException>(() =>
                without.GetRequiredService<IOptions<PushPhoneOptions>>().Value
            );
        Assert.Contains(
            "IBinarySecretProtector",
            missing.Message,
            StringComparison.Ordinal
        );

        await using PhoneHost host = await PhoneHost.StartAsync();
        foreach (
            PushLimit limit in (PushLimit[])
                [new(0, TimeSpan.FromHours(1)), new(5, TimeSpan.MaxValue)]
        )
        {
            ServiceProvider wrong = host.Build(options =>
                options.HandleLimits = [limit]
            );
            Assert.Throws<OptionsValidationException>(() =>
                wrong.GetRequiredService<IOptions<PushPhoneOptions>>().Value
            );
        }
    }

    private static async Task LifeAsync(bool server)
    {
        await using PhoneHost host = await PhoneHost.StartAsync(server);
        string first = PhoneHost.NewToken();
        (string id, string handle, string tag) = await host.PhoneAsync(
            PhoneHost.Apple(first)
        );
        PushPhoneRecord added = (await host.FindAsync(id))!;
        Assert.Equal(43, id.Length);
        Assert.Equal(
            (PushPlatform.Apple, PushTargetKind.AppleDeviceToken),
            (added.Platform, added.TargetKind)
        );

        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Sent),
            await host.SendAsync(handle)
        );
        Assert.Equal(first, host.Providers.Sends[0].Token);
        Assert.Equal(tag, host.Providers.Sends[0].Headers["apns-collapse-id"]);

        // The server may ignore case, the seal of the target does not.
        string spelled = string.Concat(
            id.Select(letter =>
                char.IsLower(letter)
                    ? char.ToUpperInvariant(letter)
                    : char.ToLowerInvariant(letter)
            )
        );
        Assert.False(
            await host.WithAsync(context =>
                host.Phones.ReplaceTargetAsync(
                    context,
                    spelled,
                    PhoneHost.Apple(first)
                )
            )
        );

        host.Clock.Advance(TimeSpan.FromDays(3));
        Assert.True(
            await host.WithAsync(context =>
                host.Phones.ReplaceTargetAsync(
                    context,
                    id,
                    PushTarget.ForFirebaseInstallation("an-installation")
                )
            )
        );
        PushPhoneRecord replaced = (await host.FindAsync(id))!;
        Assert.Equal(
            (PushPlatform.Google, PushTargetKind.FirebaseInstallationId),
            (replaced.Platform, replaced.TargetKind)
        );
        Assert.Null(replaced.Environment);
        Assert.Equal(added.LastUsedOn, replaced.LastUsedOn);

        Assert.True(
            await host.WithAsync(context =>
                host.Phones.MarkUsedAsync(context, id)
            )
        );
        Assert.Equal(
            added.LastUsedOn.AddDays(3),
            (await host.FindAsync(id))!.LastUsedOn
        );

        Assert.Equal(
            PushHandleOutcome.Sent,
            (await host.SendAsync(handle)).Outcome
        );
        Assert.Contains(
            "\"fid\":\"an-installation\"",
            host.Providers.Sends[1].Body,
            StringComparison.Ordinal
        );

        PushHandleCreation second = await host.HandleAsync(id);
        Assert.NotEqual(tag, second.Tag);
        Assert.True(
            await host.WithAsync(context =>
                host.Phones.RevokeHandleAsync(context, id, tag)
            )
        );
        Assert.False(
            await host.WithAsync(context =>
                host.Phones.RevokeHandleAsync(context, id, tag)
            )
        );
        Assert.Equal(
            PushHandleOutcome.UnknownHandle,
            (await host.SendAsync(handle)).Outcome
        );
        Assert.Equal(
            PushHandleOutcome.UnknownHandle,
            (await host.SendAsync("not a handle")).Outcome
        );

        Assert.True(
            await host.WithAsync(context =>
                host.Phones.RemoveAsync(context, id)
            )
        );
        Assert.Equal(
            PushHandleOutcome.UnknownHandle,
            (await host.SendAsync(second.Handle!)).Outcome
        );
        await using PhoneContext left = host.Open();
        Assert.Empty(await left.Set<PushHandleRecord>().ToListAsync());
        Assert.Empty(await left.Set<HostDevice>().ToListAsync());
        Assert.False(await host.Phones.RemoveAsync(left, id));
        Assert.False(await host.Phones.MarkUsedAsync(left, id));
        Assert.False(
            await host.Phones.ReplaceTargetAsync(
                left,
                id,
                PhoneHost.Apple(first)
            )
        );
        Assert.Equal(
            new PushHandleCreation(PushHandleStatus.UnknownPhone),
            await host.Phones.CreateHandleAsync(left, id)
        );
    }

    private static async Task MaximumAsync(bool server)
    {
        await using PhoneHost host = await PhoneHost.StartAsync(
            server,
            options => options.HandlesPerPhone = 1
        );
        string id = await host.AddAsync(PhoneHost.Apple("aaaa"));
        await using PhoneContext first = host.Open();
        await using IDbContextTransaction held =
            await first.Database.BeginTransactionAsync();
        PushHandleCreation one = await host.Phones.CreateHandleAsync(first, id);
        var starting = new TransactionSignal();

        // The second call starts while the first one is not committed.
        Task<PushHandleCreation> other = Task.Run(async () =>
        {
            await using PhoneContext second = host.Open(false, starting);
            return await host.Phones.CreateHandleAsync(second, id);
        });
        await starting.Seen.WaitAsync(TimeSpan.FromSeconds(30));
        await held.CommitAsync();

        Assert.Equal(PushHandleStatus.Created, one.Status);
        Assert.Equal(PushHandleStatus.TooMany, (await other).Status);

        string next = await host.AddAsync(PhoneHost.Apple("bbbb"));
        PushHandleCreation[] all = await Task.WhenAll(
            Enumerable
                .Range(0, 6)
                .Select(_ => Task.Run(() => host.HandleAsync(next)))
        );
        Assert.Single(all, x => x.Status == PushHandleStatus.Created);
        Assert.Equal(5, all.Count(x => x.Status == PushHandleStatus.TooMany));
    }

    private static async Task TransactionAsync(bool server)
    {
        await using PhoneHost host = await PhoneHost.StartAsync(server);
        string kept = await host.AddAsync(PhoneHost.Apple("aaaa"));
        string id;
        await using (PhoneContext context = host.Open())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            id = host.Phones.Add(context, "main", PhoneHost.Apple("bbbb"));
            context.Add(new HostDevice { Id = id, Owner = "someone" });
            await context.SaveChangesAsync();
            await host.Phones.CreateHandleAsync(context, id);
            await host.Phones.RemoveAsync(context, kept);
            await transaction.RollbackAsync();
        }

        Assert.Null(await host.FindAsync(id));
        Assert.NotNull(await host.FindAsync(kept));
        await using PhoneContext left = host.Open();
        Assert.Empty(await left.Set<PushHandleRecord>().ToListAsync());
    }

    private static async Task ForgetAsync(bool server)
    {
        await using PhoneHost host = await PhoneHost.StartAsync(server);
        var small = new EfPushPhones(
            host.Services.GetRequiredService<PushPhoneSeal>(),
            host.Services.GetRequiredService<IOptions<PushPhoneOptions>>(),
            host.Clock
        )
        {
            BatchSize = 2,
        };
        List<string> silent = [];
        for (int i = 0; i < 5; i++)
        {
            silent.Add((await host.PhoneAsync(PhoneHost.Apple("aaaa"))).Id);
        }
        string dead = await host.AddAsync(PhoneHost.Apple("bbbb"));
        host.Clock.Advance(TimeSpan.FromDays(1));
        string atTheAge = await host.AddAsync(PhoneHost.Apple("cccc"));
        host.Clock.Advance(TimeSpan.FromDays(60));
        await MarkDeadAsync(host, dead);
        string lately = await host.AddAsync(PhoneHost.Apple("dddd"));
        host.Clock.Advance(TimeSpan.FromDays(30));
        await MarkDeadAsync(host, lately);

        int forgotten = await host.WithAsync(context =>
            small.ForgetAsync(
                context,
                TimeSpan.FromDays(90),
                TimeSpan.FromDays(30)
            )
        );

        Assert.Equal(6, forgotten);
        foreach (string id in silent.Append(dead))
        {
            Assert.Null(await host.FindAsync(id));
        }
        Assert.NotNull(await host.FindAsync(atTheAge));
        Assert.NotNull(await host.FindAsync(lately));
        await using PhoneContext left = host.Open();
        Assert.Empty(await left.Set<PushHandleRecord>().ToListAsync());
        Assert.Equal(2, await left.Set<HostDevice>().CountAsync());
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            host.Phones.ForgetAsync(left, TimeSpan.Zero, TimeSpan.Zero)
        );
    }

    private static Task<int> MarkDeadAsync(PhoneHost host, string id) =>
        host.WithAsync(context =>
        {
            long now = host.Clock.Now.UtcTicks;
            return context
                .Set<PushPhoneRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(set =>
                    set.SetProperty(row => row.DeadSinceUtcTicks, now)
                );
        });

    private sealed class TransactionSignal : DbTransactionInterceptor
    {
        private readonly TaskCompletionSource _seen = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public Task Seen => _seen.Task;

        public override ValueTask<
            InterceptionResult<DbTransaction>
        > TransactionStartingAsync(
            DbConnection connection,
            TransactionStartingEventData eventData,
            InterceptionResult<DbTransaction> result,
            CancellationToken cancellationToken = default
        )
        {
            _seen.TrySetResult();
            return ValueTask.FromResult(result);
        }
    }

    private sealed class Signal(string text) : ILoggerProvider, ILogger
    {
        private readonly TaskCompletionSource _seen = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public Task Seen => _seen.Task;

        public ILogger CreateLogger(string categoryName) => this;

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
            if (
                formatter(state, exception)
                    .Contains(text, StringComparison.Ordinal)
            )
            {
                _seen.TrySetResult();
            }
        }

        public void Dispose() { }
    }
}
