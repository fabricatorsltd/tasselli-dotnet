using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Tasselli.Recovery;

namespace Tasselli.Integrations.Tests;

public sealed class BackupHealthCheckTests
{
    private static readonly TimeSpan Day = TimeSpan.FromDays(1);
    private static readonly TimeSpan Month = TimeSpan.FromDays(30);
    private readonly TestClock _clock = new();

    [Theory]
    [InlineData(1, null, 1, null)]
    [InlineData(24, null, 24 * 30, null)]
    [InlineData(1, 2, 1, null)]
    [InlineData(25, null, 1, "success-too-old")]
    [InlineData(-1, null, 1, "success-in-future")]
    [InlineData(null, null, 1, "no-success")]
    [InlineData(2, 1, 1, "failed")]
    [InlineData(2, 2, 1, "failed")]
    [InlineData(null, 2, 1, "no-success, failed")]
    [InlineData(1, null, null, "no-restore-test")]
    [InlineData(1, null, 721, "restore-test-too-old")]
    [InlineData(1, null, -1, "restore-test-in-future")]
    [InlineData(25, null, null, "success-too-old, no-restore-test")]
    public async Task Each_case_gives_its_status_and_reason(
        int? success,
        int? failure,
        int? test,
        string? reason
    )
    {
        var source = new Source(
            (_, _) =>
                new(new BackupStatus(Ago(success), Ago(failure), Ago(test)))
        );

        HealthReportEntry entry = await CheckAsync(source, backups =>
            backups.Add("database", Day, Month)
        );

        Assert.Equal(
            reason is null ? HealthStatus.Healthy : HealthStatus.Degraded,
            entry.Status
        );
        Assert.Equal(
            reason,
            entry.Data.TryGetValue("database", out object? found) ? found : null
        );
    }

    [Fact]
    public async Task Without_a_limit_the_restore_test_does_not_count()
    {
        var source = new Source((_, _) => new(Fresh()));

        HealthReportEntry entry = await CheckAsync(source, backups =>
            backups.Add("database", Day)
        );

        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Contains("backup", entry.Tags);
        Assert.DoesNotContain("ready", entry.Tags);
    }

    [Fact]
    public async Task Each_name_is_judged_on_its_own_and_no_error_text_leaves()
    {
        const string Secret = "https://monitoring.internal/token=abc";
        var source = new Source(
            (name, _) =>
                name switch
                {
                    "database" => new(Fresh()),
                    "files" => new((BackupStatus?)null),
                    "mail" => throw new InvalidOperationException(Secret),
                    _ => ValueTask.FromException<BackupStatus?>(
                        new OperationCanceledException(Secret)
                    ),
                }
        );

        HealthReportEntry entry = await CheckAsync(source, backups =>
        {
            backups.Add("database", Day);
            backups.Add("files", Day);
            backups.Add("mail", Day);
            backups.Add("search", Day);
        });

        Assert.Equal(HealthStatus.Degraded, entry.Status);
        Assert.Equal(
            "Backups that need attention: files, mail, search.",
            entry.Description
        );
        Assert.Null(entry.Exception);
        Assert.Equal(3, entry.Data.Count);
        Assert.Equal("no-status", entry.Data["files"]);
        Assert.Equal("InvalidOperationException", entry.Data["mail"]);
        Assert.EndsWith(
            "CanceledException",
            (string)entry.Data["search"],
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_source_that_does_not_answer_times_out(bool blocks)
    {
        var clock = new StepClock();
        var entered = new TaskCompletionSource();
        using var release = new ManualResetEventSlim();
        var never = new TaskCompletionSource<BackupStatus?>();
        var source = new Source(
            (name, _) =>
            {
                if (name == "database")
                {
                    return new(
                        new BackupStatus(DateTimeOffset.UtcNow, null, null)
                    );
                }
                entered.TrySetResult();
                if (blocks)
                {
                    release.Wait(CancellationToken.None);
                }
                return new(never.Task);
            }
        );
        await using ServiceProvider services = Services(
            source,
            clock,
            backups =>
            {
                backups.Add("database", Day);
                backups.Add("files", Day);
            }
        );
        HealthCheckService health =
            services.GetRequiredService<HealthCheckService>();
        try
        {
            Task<HealthReport> first = health.CheckHealthAsync();
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
            // The healthy name has to be answered before the time moves.
            Assert.True(
                SpinWait.SpinUntil(
                    () =>
                        Measure(services)
                            .ContainsKey(("tasselli.backup.age", "database")),
                    TimeSpan.FromSeconds(30)
                )
            );
            clock.Advance(TimeSpan.FromSeconds(4));
            Assert.False(first.IsCompleted);
            clock.Advance(TimeSpan.FromSeconds(1));
            HealthReportEntry entry = (
                await first.WaitAsync(TimeSpan.FromSeconds(30))
            ).Entries["tasselli-backups"];

            Assert.Equal(HealthStatus.Degraded, entry.Status);
            Assert.Equal("TimeoutException", Assert.Single(entry.Data).Value);
            // The hung call is not repeated, and the answer comes at once.
            HealthReport second = await health
                .CheckHealthAsync()
                .WaitAsync(TimeSpan.FromSeconds(30));
            Assert.Equal(
                HealthStatus.Degraded,
                second.Entries["tasselli-backups"].Status
            );
            Assert.Equal(1, source.Calls("files"));
            Assert.Equal(2, source.Calls("database"));
        }
        finally
        {
            release.Set();
        }
    }

    [Fact]
    public async Task A_cancelled_check_throws()
    {
        using var cancellation = new CancellationTokenSource();
        var source = new Source(
            async (_, _) =>
            {
                await cancellation.CancelAsync();
                return await new TaskCompletionSource<BackupStatus?>().Task;
            }
        );
        await using ServiceProvider services = Services(
            source,
            _clock,
            backups => backups.Add("database", Day)
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            services
                .GetRequiredService<HealthCheckService>()
                .CheckHealthAsync(cancellation.Token)
                .WaitAsync(TimeSpan.FromSeconds(30))
        );
    }

    [Fact]
    public async Task A_source_that_fails_a_cancelled_check_is_not_quoted()
    {
        using var cancellation = new CancellationTokenSource();
        var source = new Source(
            async (_, _) =>
            {
                await cancellation.CancelAsync();
                throw new InvalidOperationException("internal address");
            }
        );
        await using ServiceProvider services = Services(
            source,
            _clock,
            backups => backups.Add("database", Day)
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            services
                .GetRequiredService<HealthCheckService>()
                .CheckHealthAsync(cancellation.Token)
                .WaitAsync(TimeSpan.FromSeconds(30))
        );
    }

    [Fact]
    public async Task The_gauges_grow_from_the_last_answer()
    {
        bool fails = false;
        var source = new Source(
            (name, _) =>
                fails ? throw new InvalidOperationException()
                : name == "database"
                    ? new(new BackupStatus(Ago(1), null, Ago(48)))
                : new(new BackupStatus(Ago(-1), null, null))
        );
        await using ServiceProvider services = Services(
            source,
            _clock,
            backups =>
            {
                backups.Add("database", Day);
                backups.Add("files", Day);
            }
        );
        HealthCheckService health =
            services.GetRequiredService<HealthCheckService>();
        await health.CheckHealthAsync();
        fails = true;
        await health.CheckHealthAsync();
        _clock.Advance(TimeSpan.FromMinutes(1));

        Dictionary<(string, string), double> measured = Measure(services);
        Meter meter = services.GetRequiredService<BackupMonitor>().Meter;

        Assert.Equal("Tasselli.Recovery", meter.Name);
        Assert.Equal(2, measured.Count);
        Assert.Equal(3660, measured[("tasselli.backup.age", "database")]);
        Assert.Equal(
            172860,
            measured[("tasselli.backup.restore_test_age", "database")]
        );
    }

    [Fact]
    public void The_options_are_checked_at_registration()
    {
        var options = new BackupHealthOptions();
        options.Add("database", Day);

        Assert.Throws<ArgumentException>(() => options.Add("database", Day));
        Assert.Throws<ArgumentException>(() => options.Add(" ", Day));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            options.Add("files", TimeSpan.Zero)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            options.Add("files", Day, TimeSpan.Zero)
        );
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection()
                .AddHealthChecks()
                .AddTasselliBackups(_ => { })
        );
    }

    private static Dictionary<(string, string), double> Measure(
        IServiceProvider services
    )
    {
        var measured = new Dictionary<(string, string), double>();
        Meter meter = services.GetRequiredService<BackupMonitor>().Meter;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, self) =>
        {
            if (instrument.Meter == meter)
            {
                self.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<double>(
            (instrument, value, tags, _) =>
                measured[(instrument.Name, (string)tags[0].Value!)] = value
        );
        listener.Start();
        listener.RecordObservableInstruments();
        return measured;
    }

    private static ServiceProvider Services(
        IBackupStatusSource source,
        TimeProvider clock,
        Action<BackupHealthOptions> configure
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(clock);
        services.AddSingleton(source);
        services.AddHealthChecks().AddTasselliBackups(configure);
        return services.BuildServiceProvider();
    }

    private DateTimeOffset? Ago(int? hours) =>
        hours is { } value ? _clock.Now - TimeSpan.FromHours(value) : null;

    private async Task<HealthReportEntry> CheckAsync(
        IBackupStatusSource source,
        Action<BackupHealthOptions> configure
    )
    {
        await using ServiceProvider services = Services(
            source,
            _clock,
            configure
        );
        HealthReport report = await services
            .GetRequiredService<HealthCheckService>()
            .CheckHealthAsync();
        return report.Entries["tasselli-backups"];
    }

    private BackupStatus Fresh() => new(_clock.Now, null, null);

    private sealed class Source(
        Func<string, CancellationToken, ValueTask<BackupStatus?>> read
    ) : IBackupStatusSource
    {
        private readonly ConcurrentDictionary<string, int> _calls = new();

        public int Calls(string name) => _calls.GetValueOrDefault(name);

        public ValueTask<BackupStatus?> ReadAsync(
            string name,
            CancellationToken cancellationToken
        )
        {
            _calls.AddOrUpdate(name, 1, (_, count) => count + 1);
            return read(name, cancellationToken);
        }
    }
}
