using System.Collections.Concurrent;
using System.Data.Common;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.WebSockets;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Notifications.AspNetCore;
using Tasselli.Tenancy;
using Xunit.Abstractions;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The load items of NT 12 (plan P22) on the PostgreSQL test server: the
// unread count of one reader among 10 000, 1 000 idle databases at the 30 s
// IdleInterval counted command by command, and one notice to 10 000 hub
// watchers that each read the count after a random wait of 0 to spreadMs.
// They assert correctness only and print each figure next to the plan's
// threshold: a figure above it is recorded, not a failure. Opt-in through
// TASSELLI_TEST_LOAD=1; TASSELLI_TEST_LOAD_RESULTS appends the figures to a
// file, TASSELLI_TEST_LOAD_WATCHERS, _STORES and _WINDOW (seconds) change
// the sizes.
[Trait("Category", "Load")]
[SuppressMessage(
    "Security",
    "CA5394",
    Justification = "Seeded on purpose: every run repeats the same rows, readers and delays."
)]
public sealed class NotificationLoadTests(ITestOutputHelper output)
{
    private const string Route = "/hubs/notifications";
    private const int Readers = 10_000;
    private const int WarmUp = 200;
    private const int Samples = 2_000;
    private const int SpreadMs = 2_000;

    // The idle doubling reaches 30 s after 1 + 2 + 4 + 8 + 16 s.
    private static readonly TimeSpan IdleWarmUp = TimeSpan.FromSeconds(65);

    private static int Watchers =>
        Number("TASSELLI_TEST_LOAD_WATCHERS", Readers);

    private static int Stores => Number("TASSELLI_TEST_LOAD_STORES", 1_000);

    // Five minutes by default, so every database's retention purge
    // (MaintenanceInterval) runs once inside the window.
    private static TimeSpan Window =>
        TimeSpan.FromSeconds(Number("TASSELLI_TEST_LOAD_WINDOW", 300));

    [LoadFact]
    public async Task UnreadCountOfOneReaderAmongTenThousand()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server: true,
            prefix: "p22load"
        );
        try
        {
            var store = new LoadStore(fixture, stores: 1, pool: 40);
            Seed seed = await Seed.WriteAsync(store, fixture.Clock.Now);
            ClaimsPrincipal[] readers = seed.Register(fixture.Access);
            using IHost host = fixture.Build(extra: services =>
                services.AddSingleton<ITenantDatabaseRouter>(store.Router)
            );
            using IServiceScope scope = host.Services.CreateScope();
            INotificationInbox inbox =
                scope.ServiceProvider.GetRequiredService<INotificationInbox>();
            var random = new Random(22);
            for (int round = 0; round < WarmUp; round++)
            {
                await inbox.UnreadAsync(
                    readers[random.Next(Readers)],
                    Seed.Scope
                );
            }
            double[] times = new double[Samples];
            for (int sample = 0; sample < Samples; sample++)
            {
                int reader = random.Next(Readers);
                long start = Stopwatch.GetTimestamp();
                InboxUnread unread = await inbox.UnreadAsync(
                    readers[reader],
                    Seed.Scope
                );
                times[sample] = Stopwatch
                    .GetElapsedTime(start)
                    .TotalMilliseconds;
                Assert.Equal(seed.Expected(reader), unread.Unread);
                Assert.False(unread.Capped);
            }
            Array.Sort(times);
            Report(
                "unread",
                $"{seed.Shape}; {Samples} sequential UnreadAsync calls of random readers after {WarmUp} warm-up calls: ",
                $"p50 {Percentile(times, 0.50):F2} ms, p95 {Percentile(times, 0.95):F2} ms, ",
                $"p99 {Percentile(times, 0.99):F2} ms, max {times[^1]:F2} ms, mean {times.Average():F2} ms; ",
                $"threshold p95 50 ms: {Verdict(Percentile(times, 0.95), 50)}"
            );
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
        }
    }

    // One physical database serves every index: the commands of a pass do
    // not depend on which database an index names, and 1 000 databases with
    // a pool each would exceed the shared server's max_connections.
    [LoadFact]
    public async Task IdleDatabasesAtTheIdleInterval()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server: true,
            prefix: "p22load"
        );
        try
        {
            int stores = Stores;
            var store = new LoadStore(fixture, stores, pool: 20);
            using IHost host = fixture.Build(extra: services =>
            {
                services.AddSingleton<ITenantDatabaseRouter>(store.Router);
                // The passes wait on this clock; the fixture's never moves.
                services.AddSingleton<TimeProvider>(TimeProvider.System);
            });
            store.Commands.Recording = true;
            await host.StartAsync();
            await Task.Delay(IdleWarmUp);
            long commitsBefore = await CommitsAsync(store);
            long from = Stopwatch.GetTimestamp();
            int[] opensBefore = store.Router.Opens();
            await Task.Delay(Window);
            long until = Stopwatch.GetTimestamp();
            int[] opensAfter = store.Router.Opens();
            long commitsAfter = await CommitsAsync(store);
            await host.StopAsync();
            double seconds = Stopwatch.GetElapsedTime(from, until).TotalSeconds;
            (long At, string Text)[] window =
            [
                .. store.Commands.Executed.Where(command =>
                    command.At >= from && command.At < until
                ),
            ];
            int maintenance = window.Count(command =>
                IsMaintenance(command.Text)
            );
            int claims = window.Length - maintenance;
            // An idle pass runs one claim query each for realtime, mail and
            // digest; the retention purge opens a fourth context, so the
            // claims, not the opened contexts, count the passes.
            double passes = claims / 3.0;
            int[] perStore = [.. opensAfter.Zip(opensBefore, (a, b) => a - b)];
            Assert.All(perStore, count => Assert.True(count > 0));
            Assert.Empty(store.Commands.Failed);
            foreach (
                IGrouping<string, (long At, string Text)> text in window
                    .GroupBy(command => Shorten(command.Text))
                    .OrderByDescending(group => group.Count())
            )
            {
                output.WriteLine($"{text.Count(), 7}  {text.Key}");
            }
            double total = window.Length / seconds;
            Report(
                "idle",
                $"{stores} idle database indexes on one PostgreSQL database, IdleInterval 30 s, Parallelism 4, ",
                $"{IdleWarmUp.TotalSeconds:F0} s warm-up then a {seconds:F0} s window: ",
                $"{total:F1} commands per second ({claims / seconds:F1} claim, {maintenance / seconds:F1} retention purge), ",
                $"{passes / seconds:F1} passes per second, a database passed every {seconds * stores / passes:F1} s on average ",
                $"(contexts opened per database {perStore.Min()} to {perStore.Max()}), ",
                $"{(commitsAfter - commitsBefore) / seconds:F1} transactions per second by pg_stat_database; ",
                $"threshold 200 per second: {Verdict(total, 200)}"
            );
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
        }
    }

    [LoadFact]
    public async Task OneNoticeToTenThousandWatchersThroughTheHub()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server: true,
            prefix: "p22load"
        );
        try
        {
            var store = new LoadStore(fixture, stores: 1, pool: 40);
            Seed seed = await Seed.WriteAsync(store, fixture.Clock.Now);
            _ = seed.Register(fixture.Access);
            await using WebApplication app = await StartAsync(fixture, store);
            NotificationDispatcher dispatcher =
                app.Services.GetRequiredService<NotificationDispatcher>();
            using HttpClient client = app.GetTestClient();
            int count = Math.Min(Watchers, Readers);
            var run = new Run(count);
            var random = new Random(22);
            int[] delays =
            [
                .. Enumerable
                    .Range(0, count)
                    .Select(_ => random.Next(SpreadMs + 1)),
            ];
            var watchers = new Watcher[count];
            long connecting = Stopwatch.GetTimestamp();
            await Parallel.ForEachAsync(
                Enumerable.Range(0, count),
                new ParallelOptions { MaxDegreeOfParallelism = 64 },
                async (index, cancellationToken) =>
                    watchers[index] = await Watcher.ConnectAsync(
                        app.GetTestServer(),
                        client,
                        run,
                        index,
                        delays[index]
                    )
            );
            TimeSpan connected = Stopwatch.GetElapsedTime(connecting);
            await fixture.PublishAsync(
                Publication(
                    Seed.Scope,
                    "load-notice",
                    InboxAudience.ForGroup(Seed.Everyone)
                )
            );

            run.Start = Stopwatch.GetTimestamp();
            int sent = await dispatcher.SendRealtimeAsync(new(0), default);
            TimeSpan fanOut = Stopwatch.GetElapsedTime(run.Start);
            await run.Finished.Task.WaitAsync(TimeSpan.FromMinutes(2));

            Assert.Equal(1, sent);
            Assert.Empty(run.Errors);
            for (int index = 0; index < count; index++)
            {
                Assert.Equal(1, run.Reads[index]);
                Assert.Equal(seed.Expected(index) + 1, run.Unread[index]);
            }
            double[] latencies = [.. run.Latency.Order()];
            double last = run.Received.Max() * 1000.0 / Stopwatch.Frequency;
            double finish = run.Done.Max() * 1000.0 / Stopwatch.Frequency;
            Report(
                "refetch",
                $"{seed.Shape}; {count} watchers on raw JSON hub protocol WebSockets through TestServer ",
                $"(connected and watching in {connected.TotalSeconds:F1} s); one Group notice published by the writer and sent by ",
                $"SendRealtimeAsync in {fanOut.TotalMilliseconds:F0} ms, last watcher received it at {last:F0} ms; ",
                $"each watcher waits a seeded random 0 to {SpreadMs} ms, then GET /notifications/unread: ",
                $"last read done at {finish:F0} ms, read latency p50 {Percentile(latencies, 0.50):F1} ms, ",
                $"p95 {Percentile(latencies, 0.95):F1} ms, max {latencies[^1]:F1} ms, ",
                $"{count / (finish / 1000.0):F0} reads per second over the run; ",
                $"threshold spreadMs + 3 s = {SpreadMs + 3_000} ms: {Verdict(finish, SpreadMs + 3_000)}"
            );
            foreach (Watcher watcher in watchers)
            {
                watcher.Dispose();
            }
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
        }
    }

    private void Report(string name, params FormattableString[] parts)
    {
        string line =
            name
            + ": "
            + string.Concat(parts.Select(FormattableString.Invariant));
        output.WriteLine(line);
        string? file = Environment.GetEnvironmentVariable(
            "TASSELLI_TEST_LOAD_RESULTS"
        );
        if (!string.IsNullOrWhiteSpace(file))
        {
            File.AppendAllText(
                file,
                DateTimeOffset.UtcNow.ToString(
                    "O",
                    CultureInfo.InvariantCulture
                )
                    + " "
                    + line
                    + Environment.NewLine
            );
        }
    }

    private static async Task<WebApplication> StartAsync(
        NotificationStoreFixture fixture,
        LoadStore store
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        // A console line per request would measure the console.
        builder.Logging.ClearProviders();
        fixture.AddServices(builder.Services);
        builder.Services.AddSingleton<ITenantDatabaseRouter>(store.Router);
        builder.Services.RemoveAll<IInboxRealtimeChannel>();
        builder.Services.AddSingleton<NotificationDispatcher>();
        builder.Services.AddTasselliNotificationHub();
        builder
            .Services.AddAuthentication("reader")
            .AddScheme<
                AuthenticationSchemeOptions,
                NotificationHttpTests.ReaderAuthentication
            >("reader", null);
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("notifications", policy =>
                policy.RequireAuthenticatedUser()
            );
        builder.Services.AddRateLimiter(options =>
            options.AddPolicy("inbox", _ =>
                RateLimitPartition.GetNoLimiter("inbox")
            )
        );
        WebApplication app = builder.Build();
        app.UseWebSockets();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapTasselliNotificationHub(Route, "notifications");
        app.MapTasselliNotifications(
            "/notifications",
            "notifications",
            "inbox"
        );
        await app.StartAsync();
        return app;
    }

    private static async Task<long> CommitsAsync(LoadStore store)
    {
        await using TenantStoreContext context = store.Open();
        return await context
            .Database.SqlQueryRaw<long>(
                "SELECT xact_commit AS \"Value\" FROM pg_stat_database WHERE datname = current_database()"
            )
            .SingleAsync();
    }

    private static bool IsMaintenance(string text) =>
        text.StartsWith("DELETE", StringComparison.Ordinal)
        || text.Contains("OFFSET", StringComparison.Ordinal)
        // The probe that skips the retention deletes when nothing expired.
        || text.Contains("EXISTS", StringComparison.Ordinal)
            && text.Contains("notifications", StringComparison.Ordinal)
            && text.Contains("ExpiresUtcTicks", StringComparison.Ordinal);

    private static string Shorten(string text)
    {
        string flat = string.Join(
            ' ',
            text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
        );
        return flat.Length <= 110 ? flat : flat[..110];
    }

    // Nearest rank of a sorted array.
    private static double Percentile(double[] sorted, double rank) =>
        sorted[Math.Max(0, (int)Math.Ceiling(rank * sorted.Length) - 1)];

    private static string Verdict(double value, double threshold) =>
        value <= threshold ? "PASS"
        : value <= 2 * threshold ? "above threshold"
        : "above twice threshold";

    private static int Number(string name, int fallback) =>
        int.TryParse(
            Environment.GetEnvironmentVariable(name),
            NumberStyles.None,
            CultureInfo.InvariantCulture,
            out int value
        )
        && value > 0
            ? value
            : fallback;

    // The fixture's database 0 through a pool of its own, bounded so a load
    // run cannot take the shared server's connections, with every command
    // counted.
    private sealed class LoadStore
    {
        public CommandCounter Commands { get; } = new();

        public DbContextOptions<TenantStoreContext> Options { get; }

        public LoadRouter Router { get; }

        public LoadStore(NotificationStoreFixture fixture, int stores, int pool)
        {
            string connection;
            using (DbContext probe = fixture.Open(0))
            {
                connection = new NpgsqlConnectionStringBuilder(
                    probe.Database.GetConnectionString()
                )
                {
                    MaxPoolSize = pool,
                }.ConnectionString;
            }
            Options = new DbContextOptionsBuilder<TenantStoreContext>(
                TestServer.Options<TenantStoreContext>(connection)
            )
                .AddInterceptors(Commands)
                .Options;
            Router = new LoadRouter(this, stores);
        }

        public TenantStoreContext Open() => new(Options);
    }

    // Indexes 0 to stores - 1, all on the one database; index 0 is also the
    // account database and holds every scope.
    private sealed class LoadRouter(LoadStore store, int stores)
        : ITenantDatabaseRouter
    {
        private readonly int[] _opens = new int[stores];

        public TenantDatabase AccountDatabase { get; } = new(0);

        public int[] Opens()
        {
            int[] copy = new int[_opens.Length];
            for (int index = 0; index < copy.Length; index++)
            {
                copy[index] = Volatile.Read(ref _opens[index]);
            }
            return copy;
        }

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<TenantDatabase?>(new(0));

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<TenantDatabase?>(
                index >= 0 && index < stores ? new(index) : null
            );

        public async IAsyncEnumerable<TenantDatabase> AllAsync(
            [System.Runtime.CompilerServices.EnumeratorCancellation]
                CancellationToken cancellationToken
        )
        {
            await Task.CompletedTask;
            for (short index = 0; index < stores; index++)
            {
                yield return new(index);
            }
        }

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<short?>(0);

#pragma warning disable CA2000 // the caller owns the opened context
        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _opens[database.Index]);
            return ValueTask.FromResult<DbContext>(store.Open());
        }
#pragma warning restore CA2000
    }

    // Every command at the moment it starts, failed ones too.
    private sealed class CommandCounter : DbCommandInterceptor
    {
        public bool Recording { get; set; }

        public ConcurrentQueue<(long At, string Text)> Executed { get; } = [];

        public ConcurrentQueue<string> Failed { get; } = [];

        public override InterceptionResult<DbDataReader> ReaderExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result
        )
        {
            Record(command);
            return result;
        }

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

        public override InterceptionResult<int> NonQueryExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result
        )
        {
            Record(command);
            return result;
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

        public override InterceptionResult<object> ScalarExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<object> result
        )
        {
            Record(command);
            return result;
        }

        public override ValueTask<
            InterceptionResult<object>
        > ScalarExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<object> result,
            CancellationToken cancellationToken = default
        )
        {
            Record(command);
            return ValueTask.FromResult(result);
        }

        public override Task CommandFailedAsync(
            DbCommand command,
            CommandErrorEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            if (Recording)
            {
                Failed.Enqueue(eventData.Exception.GetType().Name);
            }
            return Task.CompletedTask;
        }

        private void Record(DbCommand command)
        {
            if (Recording)
            {
                Executed.Enqueue(
                    (Stopwatch.GetTimestamp(), command.CommandText)
                );
            }
        }
    }

    // 10 000 readers in one database, written directly rather than through
    // the writer. Each reader has 16 subject rows in the read scope
    // (alternately TicketType and DigestType), 8 in another scope and 2
    // mandatory rows in the account scope, and has read 4 of its own rows;
    // every second reader has a read-all mark 15 days back in the read
    // scope, every tenth turned DigestType off in-app there. Everyone is in
    // a group with 100 rows; each of 100 teams has 20 rows, joined 20 days
    // back (even teams) or 40 days back (odd teams). Rows are spread over
    // the last 30 days. Expected repeats the inbox's visibility rules on
    // the rows it wrote.
    private sealed class Seed
    {
        public const string Scope = "load/1";
        public const string OtherScope = "load/2";
        public const string Everyone = "everyone";

        private const int Teams = 100;
        private const int TeamRows = 20;
        private const int GroupRows = 100;

        private readonly int[] _expected = new int[Readers];
        private readonly DateTimeOffset _now;

        public int Notifications { get; private set; }

        public int ReadRows { get; private set; }

        public string Shape =>
            $"{Readers} readers, {Notifications} notification rows, {ReadRows} read rows, "
            + $"{Readers / 2} read marks, {Readers / 10} preferences, {Teams + 1} groups, ANALYZE after the seed";

        private Seed(DateTimeOffset now) => _now = now;

        public static async Task<Seed> WriteAsync(
            LoadStore store,
            DateTimeOffset now
        )
        {
            var seed = new Seed(now);
            var random = new Random(2222);
            long nowTicks = now.UtcTicks;
            long span = TimeSpan.FromDays(30).Ticks;
            long life = TimeSpan.FromDays(90).Ticks;
            long mark = now.AddDays(-15).UtcTicks;
            int source = 0;
            var rows = new List<object>();

            NotificationRecord Row(
                string scope,
                string type,
                InboxAudienceKind kind,
                string key,
                bool mandatory
            )
            {
                long created = nowTicks - 1 - random.NextInt64(span);
                if (created == mark)
                {
                    created--;
                }
                var row = new NotificationRecord
                {
                    Id = Guid.NewGuid(),
                    Scope = scope,
                    PublisherApp = App,
                    Type = type,
                    Tone = InboxTone.Info,
                    AudienceKind = kind,
                    AudienceKey = key,
                    SourceKey = "load-" + source++,
                    Mandatory = mandatory,
                    CreatedUtcTicks = created,
                    ExpiresUtcTicks = created + life,
                };
                rows.Add(row);
                seed.Notifications++;
                return row;
            }

            var everyone = new List<NotificationRecord>();
            for (int number = 0; number < GroupRows; number++)
            {
                everyone.Add(
                    Row(
                        Scope,
                        TicketType,
                        InboxAudienceKind.Group,
                        Everyone,
                        false
                    )
                );
            }
            var teams = new List<NotificationRecord>[Teams];
            for (int team = 0; team < Teams; team++)
            {
                teams[team] = [];
                for (int number = 0; number < TeamRows; number++)
                {
                    teams[team]
                        .Add(
                            Row(
                                Scope,
                                TicketType,
                                InboxAudienceKind.Group,
                                Team(team),
                                false
                            )
                        );
                }
            }
            for (int reader = 0; reader < Readers; reader++)
            {
                string key = InboxRealtimeGroups.SubjectKey(
                    Subject(reader + 1)
                );
                bool marked = reader % 2 == 0;
                bool off = reader % 10 == 0;
                var own = new List<NotificationRecord>();
                for (int number = 0; number < 16; number++)
                {
                    own.Add(
                        Row(
                            Scope,
                            number % 2 == 0 ? TicketType : DigestType,
                            InboxAudienceKind.Subject,
                            key,
                            false
                        )
                    );
                }
                for (int number = 0; number < 2; number++)
                {
                    own.Add(
                        Row(
                            NotificationKeys.AccountScope,
                            SecurityType,
                            InboxAudienceKind.Subject,
                            key,
                            true
                        )
                    );
                }
                for (int number = 0; number < 8; number++)
                {
                    Row(
                        OtherScope,
                        TicketType,
                        InboxAudienceKind.Subject,
                        key,
                        false
                    );
                }
                var read = new HashSet<Guid>();
                while (read.Count < 4)
                {
                    NotificationRecord chosen = own[random.Next(own.Count)];
                    if (read.Add(chosen.Id))
                    {
                        rows.Add(
                            new NotificationReadRecord
                            {
                                SubjectKey = key,
                                NotificationId = chosen.Id,
                                ReadUtcTicks = nowTicks,
                            }
                        );
                        seed.ReadRows++;
                    }
                }
                if (marked)
                {
                    rows.Add(
                        new NotificationReadMarkRecord
                        {
                            SubjectKey = key,
                            Scope = Scope,
                            ReadBeforeUtcTicks = mark,
                            ReadBeforeId = Guid.Empty,
                        }
                    );
                }
                if (off)
                {
                    rows.Add(
                        new NotificationPreferenceRecord
                        {
                            SubjectKey = key,
                            Scope = Scope,
                            Type = DigestType,
                            Channel = InboxChannel.InApp,
                            Setting = InboxSetting.Off,
                            UpdatedUtcTicks = nowTicks,
                        }
                    );
                }
                bool Unread(NotificationRecord row) =>
                    !read.Contains(row.Id)
                    && !(
                        marked
                        && row.Scope == Scope
                        && row.CreatedUtcTicks < mark
                    );
                long joined = seed.Joined(reader % Teams).UtcTicks;
                seed._expected[reader] =
                    own.Count(row =>
                        (row.Mandatory || !off || row.Type != DigestType)
                        && Unread(row)
                    )
                    + everyone.Count(Unread)
                    + teams[reader % Teams]
                        .Count(row =>
                            row.CreatedUtcTicks >= joined && Unread(row)
                        );
            }
            foreach (object[] chunk in rows.Chunk(5_000))
            {
                await using TenantStoreContext context = store.Open();
                context.ChangeTracker.AutoDetectChangesEnabled = false;
                context.AddRange(chunk);
                await context.SaveChangesAsync();
            }
            await using (TenantStoreContext context = store.Open())
            {
                await context.Database.ExecuteSqlRawAsync("ANALYZE");
            }
            return seed;
        }

        public int Expected(int reader) => _expected[reader];

        // Reader n is "r{n}" with Subject(n + 1), in Everyone and its team.
        public ClaimsPrincipal[] Register(FakeAccess access) =>
            [
                .. Enumerable
                    .Range(0, Readers)
                    .Select(reader =>
                        access.Reader(
                            "r" + reader.ToString(CultureInfo.InvariantCulture),
                            Scope,
                            Subject(reader + 1),
                            null,
                            new InboxGroup(Everyone, _now.AddDays(-60)),
                            new InboxGroup(
                                Team(reader % Teams),
                                Joined(reader % Teams)
                            )
                        )
                    ),
            ];

        private DateTimeOffset Joined(int team) =>
            _now.AddDays(team % 2 == 0 ? -20 : -40);

        private static string Team(int team) =>
            "team-" + team.ToString(CultureInfo.InvariantCulture);
    }

    // The timings of one hub run, in Stopwatch ticks from Start.
    private sealed class Run(int count)
    {
        private int _left = count;

        public long Start { get; set; }

        public long[] Received { get; } = new long[count];

        public long[] Done { get; } = new long[count];

        public double[] Latency { get; } = new double[count];

        public int[] Unread { get; } = new int[count];

        public int[] Reads { get; } = new int[count];

        public ConcurrentQueue<string> Errors { get; } = [];

        public TaskCompletionSource Finished { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void Complete()
        {
            if (Interlocked.Decrement(ref _left) == 0)
            {
                Finished.TrySetResult();
            }
        }
    }

    // A JSON hub protocol client on a raw WebSocket, as the browser library
    // and the kit's stream speak it: one Watch, then on each "inbox" notice
    // a wait of its delay, after which one count read covers every notice
    // that arrived meanwhile.
    private sealed class Watcher : IDisposable
    {
        private readonly WebSocket _socket;
        private readonly HttpClient _client;
        private readonly Run _run;
        private readonly int _index;
        private readonly int _delay;
        private readonly string _name;
        private int _pending;

        private Watcher(
            WebSocket socket,
            HttpClient client,
            Run run,
            int index,
            int delay
        )
        {
            _socket = socket;
            _client = client;
            _run = run;
            _index = index;
            _delay = delay;
            _name = "r" + index.ToString(CultureInfo.InvariantCulture);
        }

        public static async Task<Watcher> ConnectAsync(
            Microsoft.AspNetCore.TestHost.TestServer server,
            HttpClient client,
            Run run,
            int index,
            int delay
        )
        {
            WebSocketClient sockets = server.CreateWebSocketClient();
            string name = "r" + index.ToString(CultureInfo.InvariantCulture);
            sockets.ConfigureRequest = request =>
                request.Headers["X-Reader"] = name;
            WebSocket socket = await sockets.ConnectAsync(
                new Uri("ws://localhost" + Route),
                CancellationToken.None
            );
            await WriteAsync(socket, """{"protocol":"json","version":1}""");
            Assert.Equal("{}\u001e", await ReadAsync(socket));
            await WriteAsync(
                socket,
                $$"""{"type":1,"invocationId":"1","target":"Watch","arguments":["{{Seed.Scope}}"]}"""
            );
            while (true)
            {
                string frames = await ReadAsync(socket);
                if (frames.Contains("\"type\":3", StringComparison.Ordinal))
                {
                    Assert.DoesNotContain(
                        "\"error\"",
                        frames,
                        StringComparison.Ordinal
                    );
                    break;
                }
            }
            var watcher = new Watcher(socket, client, run, index, delay);
            _ = Task.Run(watcher.ListenAsync);
            return watcher;
        }

        public void Dispose() => _socket.Dispose();

        private async Task ListenAsync()
        {
            try
            {
                while (_socket.State == WebSocketState.Open)
                {
                    string frames = await ReadAsync(_socket);
                    if (
                        frames.Contains(
                            "\"target\":\"inbox\"",
                            StringComparison.Ordinal
                        )
                    )
                    {
                        _run.Received[_index] =
                            Stopwatch.GetTimestamp() - _run.Start;
                        if (Interlocked.Exchange(ref _pending, 1) == 0)
                        {
                            _ = Task.Run(RefetchAsync);
                        }
                    }
                }
            }
            catch (Exception error)
                when (error
                        is WebSocketException
                            or OperationCanceledException
                            or ObjectDisposedException
                            or IOException
                )
            {
                // The test host closed the socket.
            }
        }

        // Failures are counted, not thrown: nothing awaits this task.
        private async Task RefetchAsync()
        {
            try
            {
                await Task.Delay(_delay);
                Volatile.Write(ref _pending, 0);
                long start = Stopwatch.GetTimestamp();
                using var request = new HttpRequestMessage(
                    HttpMethod.Get,
                    "/notifications/unread?scope=" + Seed.Scope
                );
                request.Headers.Add("X-Reader", _name);
                using HttpResponseMessage response = await _client.SendAsync(
                    request
                );
                string body = await response.Content.ReadAsStringAsync();
                long end = Stopwatch.GetTimestamp();
                _run.Latency[_index] = Stopwatch
                    .GetElapsedTime(start, end)
                    .TotalMilliseconds;
                _run.Done[_index] = end - _run.Start;
                if (response.StatusCode != HttpStatusCode.OK)
                {
                    _run.Errors.Enqueue(
                        "HTTP "
                            + ((int)response.StatusCode).ToString(
                                CultureInfo.InvariantCulture
                            )
                    );
                    return;
                }
                using var json = JsonDocument.Parse(body);
                _run.Unread[_index] = json
                    .RootElement.GetProperty("value")
                    .GetProperty("unread")
                    .GetInt32();
            }
            catch (Exception error)
            {
                _run.Errors.Enqueue(error.GetType().Name);
            }
            finally
            {
                Interlocked.Increment(ref _run.Reads[_index]);
                _run.Complete();
            }
        }

        private static Task WriteAsync(WebSocket socket, string message) =>
            socket.SendAsync(
                Encoding.UTF8.GetBytes(message + "\u001e"),
                WebSocketMessageType.Text,
                true,
                CancellationToken.None
            );

        private static async Task<string> ReadAsync(WebSocket socket)
        {
            byte[] buffer = new byte[1024];
            var text = new StringBuilder();
            while (text.Length == 0 || text[^1] != '\u001e')
            {
                WebSocketReceiveResult result = await socket.ReceiveAsync(
                    buffer,
                    CancellationToken.None
                );
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    throw new WebSocketException("Closed.");
                }
                text.Append(Encoding.UTF8.GetString(buffer, 0, result.Count));
            }
            return text.ToString();
        }
    }
}
