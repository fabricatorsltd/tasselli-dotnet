using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Recovery;
using Tasselli.Recovery.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// A run from its checks to its last write, with steps that only count. The
// scenarios whose result depends on the database run on the test server too.
public sealed class RecoveryRunnerTests
{
    private static readonly SubjectErased Erased = new(
        new SubjectErasureRequest(
            new AuthenticationSubject("authority", Guid.NewGuid()),
            "ops:someone"
        )
    );

    [Fact]
    public Task A_run_records_its_steps_and_the_hosts_start() => Whole(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_a_run_records_its_steps_and_the_hosts_start() =>
        Whole(true);

    [Fact]
    public Task A_step_that_fails_stops_the_run_and_the_next_one_goes_on() =>
        Resumed(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_a_step_that_fails_stops_the_run_and_the_next_one_goes_on() =>
        Resumed(true);

    [Fact]
    public Task One_of_two_runs_is_refused() => TwoRuns(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_one_of_two_runs_is_refused() => TwoRuns(true);

    [Fact]
    public Task A_run_that_lost_its_lease_writes_nothing_more() => Lost(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_a_run_that_lost_its_lease_writes_nothing_more() =>
        Lost(true);

    [Fact]
    public Task One_of_two_writes_of_the_same_row_wins() => TwoWrites(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_one_of_two_writes_of_the_same_row_wins() =>
        TwoWrites(true);

    [Fact]
    public Task A_run_without_apply_sends_no_write() => DryRun(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_a_run_without_apply_sends_no_write() => DryRun(true);

    [Fact]
    public Task A_step_is_recorded_without_running_it() => Acknowledged(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_a_step_is_recorded_without_running_it() =>
        Acknowledged(true);

    [Theory]
    [InlineData("no history")]
    [InlineData("short history")]
    [InlineData("no eraser")]
    [InlineData("several databases")]
    [InlineData("newer row")]
    [InlineData("no row")]
    [InlineData("two names")]
    public async Task A_run_that_is_refused_writes_nothing(string cause)
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        if (cause != "no row")
        {
            await fixture.SeedAsync();
        }
        var step = new FakeStep("step")
        {
            Newest =
                cause == "newer row"
                    ? RecoveryFixture.RestorePoint.AddMinutes(6)
                    : null,
        };
        IServiceCollection services = fixture.Services(
            cause == "two names" ? [step, new FakeStep("step")] : [step],
            history: cause switch
            {
                "short history" => new FakeHistory
                {
                    Failure = new NotSupportedException("secret"),
                },
                "no eraser" => new FakeHistory(Erased),
                _ => null,
            }
        );
        if (cause == "no history")
        {
            services.Remove(
                services.Single(item =>
                    item.ServiceType == typeof(IRecoveryHistory)
                )
            );
        }
        if (cause == "several databases")
        {
            services.AddSingleton<ITenantDatabaseRouter>(
                new FakeTenantRouter(0)
            );
        }
        ServiceProvider process = fixture.Build(services);
        fixture.Commands.Texts.Clear();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                process.RunAsync(RecoveryFixture.Request())
            );

        Assert.DoesNotContain("secret", error.Message);
        Assert.Empty(fixture.Commands.Writes);
        Assert.Empty(step.Runs);
        Assert.Null((await fixture.RowAsync())?.RunId);
    }

    [Fact]
    public async Task A_run_that_finds_the_row_changed_at_its_claim_is_refused()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        fixture.Commands.Writing = () =>
        {
            using RecoveryDb context = fixture.Open();
            context
                .Set<RecoveryStateRecord>()
                .ExecuteUpdate(update =>
                    update.SetProperty(row => row.Generation, 1)
                );
        };
        var step = new FakeStep("step");

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                fixture.Process([step]).RunAsync(RecoveryFixture.Request())
            );

        Assert.StartsWith("Another run", error.Message);
        Assert.Empty(step.Runs);
        Assert.Null((await fixture.RowAsync())!.RunId);
    }

    [Fact]
    public async Task A_run_without_the_table_is_refused()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await using (RecoveryDb context = fixture.Open())
        {
            await context.Database.ExecuteSqlRawAsync(
                "DROP TABLE recovery_state"
            );
        }
        var step = new FakeStep("step");

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Process([step]).RunAsync(RecoveryFixture.Request())
        );

        Assert.Empty(step.Runs);
    }

    // An erasure that is already recorded needs no eraser here.
    [Fact]
    public async Task The_history_with_an_erased_person_needs_an_eraser_until_the_erasure_is_done()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var history = new FakeHistory(Erased);
        RecoveryReport first = await fixture
            .Process([new FakeErasure("mail")], history: history)
            .RunAsync(RecoveryFixture.Request());

        var step = new FakeStep("worker");
        RecoveryReport second = await fixture
            .Process([step], history: history)
            .RunAsync(RecoveryFixture.Request());

        Assert.True(first.Succeeded);
        Assert.True(second.Succeeded);
        Assert.Single(step.Runs);
    }

    [Fact]
    public async Task A_newer_row_is_accepted_when_the_request_says_so()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        DateTimeOffset newest = RecoveryFixture.RestorePoint.AddMinutes(20);
        ServiceProvider process = fixture.Process([
            new FakeStep("first") { Newest = newest },
            new FakeStep("second") { Newest = newest.AddMinutes(-1) },
            new FakeStep("unmapped")
            {
                Applies = false,
                Newest = newest.AddMinutes(1),
            },
        ]);

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request() with
            {
                AcceptNewerRows = true,
            }
        );

        Assert.True(report.Succeeded);
        Assert.Equal(newest, report.NewestRow);
    }

    [Fact]
    public async Task The_steps_get_the_values_of_the_run_and_the_history()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var history = new FakeHistory(new ApiKeyRevoked("key-id"));
        List<RecoveryEvent> seen = [];
        var step = new FakeStep("step")
        {
            Work = async (context, token) =>
            {
                seen.AddRange(
                    await context.HistoryAsync(token).ToListAsync(token)
                );
                return RecoveryWork.Result(context);
            },
        };
        DateTimeOffset now = fixture.Clock.GetUtcNow();

        await fixture
            .Process([step], history: history)
            .RunAsync(RecoveryFixture.Request() with { StoppedAt = null });

        RecoveryContext context = Assert.Single(step.Runs);
        Assert.Equal(now, context.Request.StoppedAt);
        Assert.Equal(now.AddMinutes(5), context.HoldUntil);
        Assert.False(context.WithoutHistory);
        Assert.IsType<ApiKeyRevoked>(Assert.Single(seen));
        // Once for the check and once for the step.
        DateTimeOffset since = RecoveryFixture.RestorePoint.AddMinutes(-5);
        Assert.Equal([since, since], history.Reads);
    }

    [Fact]
    public async Task A_host_without_a_history_gives_none_and_the_report_says_it_first()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        // Its log is lost, and the registration is still there.
        var history = new FakeHistory(Erased);
        List<RecoveryEvent> seen = [];
        var step = new FakeStep("step")
        {
            Work = async (context, token) =>
            {
                seen.AddRange(
                    await context.HistoryAsync(token).ToListAsync(token)
                );
                return RecoveryWork.Result(context);
            },
        };

        RecoveryReport report = await fixture
            .Process(
                [step, new FakeErasure()],
                options => options.WithoutHistory = true,
                history
            )
            .RunAsync(RecoveryFixture.Request());

        Assert.True(Assert.Single(step.Runs).WithoutHistory);
        Assert.Empty(seen);
        Assert.Empty(history.Reads);
        string[] lines = report.ToText().Split(Environment.NewLine);
        Assert.StartsWith("People who were erased", lines[1]);
        Assert.Contains(lines, line =>
            line.StartsWith("- API keys revoked", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task The_report_names_what_the_database_cannot_show()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        ServiceProvider process = fixture.Process([
            new FakeStep("mail"),
            new FakeStep("unmapped") { Applies = false },
        ]);

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request()
        );

        string[] lines = report.ToText().Split(Environment.NewLine);
        Assert.Equal("Newest row: not known", lines[1]);
        Assert.Equal("mail: Done (ended 2)", lines[2]);
        Assert.Equal("unmapped: NotApplicable", lines[3]);
        Assert.Contains(lines, line =>
            line.StartsWith("- Recovery codes", StringComparison.Ordinal)
        );
        Assert.Contains(lines, line => line.Contains("decoy registry"));
        // The history has these.
        Assert.DoesNotContain(lines, line =>
            line.StartsWith("- API keys revoked", StringComparison.Ordinal)
        );
        Assert.Equal(["mail:Done"], await fixture.MarksAsync());
    }

    [Theory]
    [InlineData(RecoveryOutcome.WouldChange)]
    [InlineData(RecoveryOutcome.NotApplicable)]
    [InlineData(RecoveryOutcome.Failed)]
    public async Task A_step_that_does_not_say_done_fails_the_run(
        RecoveryOutcome outcome
    )
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        ServiceProvider process = fixture.Process([
            new FakeStep("step")
            {
                Work = (_, _) => Task.FromResult(FakeStep.Answer(outcome)),
            },
        ]);

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.False(report.Succeeded);
        RecoveryStepReport step = Assert.Single(report.Steps);
        Assert.Equal(RecoveryOutcome.Failed, step.Result.Outcome);
        Assert.Equal(1, step.Result.Counts["left"]);
        Assert.Empty(await fixture.MarksAsync());
    }

    [Fact]
    public async Task A_cancelled_run_throws_and_the_next_one_does_not_wait_for_its_lease()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        using var cancelled = new CancellationTokenSource();
        var step = new FakeStep("step")
        {
            Work = async (_, token) =>
            {
                await cancelled.CancelAsync();
                token.ThrowIfCancellationRequested();
                return null!;
            },
        };
        ServiceProvider process = fixture.Process([step]);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            process.RunAsync(RecoveryFixture.Request(), cancelled.Token)
        );
        RecoveryStateRecord stopped = (await fixture.RowAsync())!;
        step.Work = null;
        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.NotNull(stopped.RunId);
        Assert.Null(stopped.LeaseToken);
        Assert.True(report.Succeeded);
        Assert.Equal(stopped.RunId, report.RunId);
    }

    // The lease lasts 10 minutes, and this wait lasts longer.
    [Fact]
    public async Task A_run_waits_for_the_completed_proofs_and_keeps_its_lease()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        // The run begins at the restore point, with clocks 30 minutes apart.
        fixture.Clock.Advance(TimeSpan.FromHours(-1));
        DateTimeOffset end = RecoveryFixture.RestorePoint.AddMinutes(35);
        DateTimeOffset? audited = null;
        var audit = new FakeStep("audit", RecoveryStage.Audit)
        {
            Work = (context, _) =>
            {
                audited = fixture.Clock.GetUtcNow();
                return Task.FromResult(RecoveryWork.Result(context));
            },
        };
        List<TimeSpan> leases = [];
        fixture.Clock.Waiting = () =>
        {
            using RecoveryDb context = fixture.Open();
            RecoveryStateRecord row = context
                .Set<RecoveryStateRecord>()
                .AsNoTracking()
                .Single();
            leases.Add(
                TimeSpan.FromTicks(
                    row.LeaseExpiresUtcTicks!.Value
                        - fixture.Clock.GetUtcNow().UtcTicks
                )
            );
        };
        ServiceProvider process = fixture.Process(
            [new FakeStep("step"), audit],
            options => options.MaxClockSkew = TimeSpan.FromMinutes(30)
        );
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            StoppedAt = null,
        };

        RecoveryReport dry = await process.RunAsync(
            request with
            {
                Apply = false,
            }
        );
        Assert.True(dry.Succeeded);
        Assert.Empty(fixture.Clock.Waits);
        RecoveryReport report = await process.RunAsync(request);

        Assert.True(report.Succeeded);
        Assert.Equal(35, leases.Count);
        Assert.All(leases, left =>
            Assert.Equal(TimeSpan.FromMinutes(10), left)
        );
        Assert.True(audited >= end);
        Assert.Null((await fixture.RowAsync())!.RunId);
    }

    // Without an audit trail the wait comes before the last write.
    [Fact]
    public async Task A_run_without_an_audit_step_waits_too()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        fixture.Clock.Advance(TimeSpan.FromHours(-1));

        await fixture
            .Process([new FakeStep("step")])
            .RunAsync(RecoveryFixture.Request() with { StoppedAt = null });

        Assert.True(
            fixture.Clock.GetUtcNow()
                >= RecoveryFixture.RestorePoint.AddMinutes(10)
        );
    }

    [Fact]
    public async Task A_copy_skips_the_keys_and_the_erasures_and_takes_the_number_of_its_host()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync("production", 9);
        FakeStep keys = new("keys", RecoveryStage.Keys);
        FakeStep before = new("before", RecoveryStage.BeforeErasure);
        FakeErasure erasure = new("mail");
        FakeStep mail = new("mail", RecoveryStage.Outgoing)
        {
            Work = async (context, token) =>
            {
                Assert.Empty(
                    await context.HistoryAsync(token).ToListAsync(token)
                );
                return RecoveryWork.Result(context);
            },
        };
        var history = new FakeHistory { Failure = new NotSupportedException() };
        ServiceProvider process = fixture.Process(
            [erasure, mail, before, keys],
            options => options.Environment = "test",
            history
        );
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            Purpose = RecoveryPurpose.Copy,
            SourceEnvironment = "production",
        };

        RecoveryReport report = await process.RunAsync(request);

        Assert.True(report.Succeeded);
        Assert.Empty(history.Reads);
        Assert.Empty(keys.Runs.Concat(before.Runs).Concat(erasure.Runs));
        Assert.Single(mail.Runs);
        Assert.Equal(
            [
                "keys:NotApplicable",
                "mail:Done",
                "before:NotApplicable",
                "tasselli.erasure:NotApplicable",
                "tasselli.audit:NotApplicable",
            ],
            report.Steps.Select(step => $"{step.Name}:{step.Result.Outcome}")
        );
        Assert.StartsWith(
            "This copy can hold people who were erased",
            report.ToText().Split(Environment.NewLine)[1]
        );
        Assert.Equal(
            [
                "before:Skipped",
                "keys:Skipped",
                "mail:Done",
                "tasselli.erasure:Skipped",
                "tasselli.erasure/mail:Skipped",
            ],
            await fixture.MarksAsync()
        );
        RecoveryStateRecord row = (await fixture.RowAsync())!;
        Assert.Equal("test", row.Environment);
        Assert.Equal(1, row.Generation);
        await process.StartAsync();

        // Its next missing step runs as a copy too, and only as one.
        var late = new FakeStep("late");
        ServiceProvider worker = fixture.Process([late], options =>
            options.Environment = "test"
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            worker.RunAsync(RecoveryFixture.Request())
        );
        await worker.RunAsync(request with { SourceEnvironment = null });
        Assert.Equal(
            RecoveryPurpose.Copy,
            Assert.Single(late.Runs).Request.Purpose
        );
    }

    [Fact]
    public async Task A_missing_step_runs_alone_and_does_not_lower_the_generation()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var web = new FakeStep("web");
        await fixture
            .Process([web], options => options.Generation = 3)
            .RunAsync(RecoveryFixture.Request());
        // Newer than the restore point: the hosts have worked since.
        var worker = new FakeStep("worker")
        {
            Newest = RecoveryFixture.RestorePoint.AddMinutes(50),
        };
        ServiceProvider process = fixture.Process([web, worker]);
        await Assert.ThrowsAsync<InvalidOperationException>(process.StartAsync);

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request() with
            {
                StoppedAt = null,
            }
        );

        Assert.True(report.Succeeded);
        Assert.Single(web.Runs);
        Assert.Equal(
            RecoveryFixture.RestorePoint.AddMinutes(30),
            Assert.Single(worker.Runs).Request.StoppedAt
        );
        Assert.Equal(3, (await fixture.RowAsync())!.Generation);
        await process.StartAsync();
    }

    [Fact]
    public async Task A_restart_runs_every_step_again_with_the_new_values()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var first = new FakeStep("first");
        var second = new FakeStep("second")
        {
            Work = (_, _) => throw new TimeoutException(),
        };
        ServiceProvider process = fixture.Process([first, second]);
        await process.RunAsync(RecoveryFixture.Request());
        second.Work = null;
        DateTimeOffset later = RecoveryFixture.RestorePoint.AddMinutes(40);

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request() with
            {
                StoppedAt = later,
                Restart = true,
            }
        );

        Assert.True(report.Succeeded);
        Assert.Equal(2, first.Runs.Count);
        Assert.Equal(later, first.Runs[1].Request.StoppedAt);
        Assert.NotEqual(first.Runs[0].RunId, first.Runs[1].RunId);
    }

    // The run in progress can have come with the backup. Its own rows are newer
    // too, so only another restore point is checked.
    [Fact]
    public async Task A_restart_with_another_restore_point_looks_for_newer_rows()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var broken = new FakeStep("broken")
        {
            Newest = RecoveryFixture.RestorePoint,
            Work = (_, _) => throw new TimeoutException(),
        };
        ServiceProvider process = fixture.Process([broken]);
        await process.RunAsync(RecoveryFixture.Request());
        RecoveryStateRecord row = (await fixture.RowAsync())!;
        RecoveryRequest earlier = RecoveryFixture.Request() with
        {
            RestorePoint = RecoveryFixture.RestorePoint.AddHours(-1),
            Restart = true,
        };

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                process.RunAsync(earlier)
            );

        Assert.StartsWith("The database has a row of", error.Message);
        Assert.Equal(row.RunId, (await fixture.RowAsync())!.RunId);
        broken.Work = null;
        RecoveryReport report = await process.RunAsync(
            earlier with
            {
                AcceptNewerRows = true,
            }
        );
        Assert.True(report.Succeeded);
        Assert.Equal(RecoveryFixture.RestorePoint, report.NewestRow);
    }

    // The report has the type alone, and a person has to find the cause.
    [Fact]
    public async Task A_failure_is_logged_with_its_stack_and_without_its_text()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var logger = new TextLogger();
        var step = new FakeStep("product.step") { Work = FailAsync };
        IServiceCollection services = fixture.Services([step]);
        services.AddSingleton<ILogger<RecoveryRunner>>(logger);

        RecoveryReport report = await fixture
            .Build(services)
            .RunAsync(RecoveryFixture.Request());

        Assert.False(report.Succeeded);
        string text = Assert.Single(logger.Lines);
        Assert.Contains("The recovery step product.step failed", text);
        Assert.Contains("System.AggregateException", text);
        Assert.Contains("System.InvalidOperationException", text);
        Assert.Contains("System.TimeoutException", text);
        Assert.Contains(nameof(FailAsync), text);
        Assert.DoesNotContain("person@example.com", text);

        static async Task<RecoveryStepResult> FailAsync(
            RecoveryContext context,
            CancellationToken cancellationToken
        )
        {
            await Task.Yield();
            throw new AggregateException(
                "person@example.com",
                new InvalidOperationException("1 person@example.com"),
                new FormatException(
                    "2 person@example.com",
                    new TimeoutException("3 person@example.com")
                )
            );
        }
    }

    [Fact]
    public async Task A_history_that_cannot_be_read_is_logged_and_not_quoted()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var logger = new TextLogger();
        IServiceCollection services = fixture.Services(
            [],
            history: new FakeHistory
            {
                Failure = new NotSupportedException("person@example.com"),
            }
        );
        services.AddSingleton<ILogger<RecoveryRunner>>(logger);
        ServiceProvider process = fixture.Build(services);

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                process.RunAsync(RecoveryFixture.Request())
            );

        // A host prints the whole exception when it does not catch it.
        Assert.DoesNotContain("person@example.com", error.ToString());
        Assert.Contains("NotSupportedException", error.Message);
        string text = Assert.Single(logger.Lines);
        Assert.Contains("System.NotSupportedException", text);
        Assert.Contains(nameof(FakeHistory), text);
        Assert.DoesNotContain("person@example.com", text);
    }

    [Fact]
    public async Task The_report_says_whether_the_run_applied_and_for_what()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        ServiceProvider process = fixture.Process([], options =>
            options.Environment = "test"
        );
        RecoveryRequest copy = RecoveryFixture.Request() with
        {
            Purpose = RecoveryPurpose.Copy,
            Apply = false,
        };

        RecoveryReport dry = await process.RunAsync(copy);
        RecoveryReport report = await process.RunAsync(
            copy with
            {
                Apply = true,
            }
        );

        Assert.Equal(
            (RecoveryPurpose.Copy, false, true),
            (dry.Purpose, dry.Applied, dry.Succeeded)
        );
        Assert.DoesNotContain("succeeded", dry.ToText());
        Assert.Equal(
            (RecoveryPurpose.Copy, true, true),
            (report.Purpose, report.Applied, report.Succeeded)
        );
    }

    [Fact]
    public async Task The_erasure_runs_again_for_a_store_that_only_this_process_has()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var left = Guid.NewGuid();
        await fixture
            .Process([new FakeErasure("mail")])
            .RunAsync(RecoveryFixture.Request());
        var erasure = new FakeErasure("mail", "product")
        {
            Incomplete = [left],
        };
        ServiceProvider process = fixture.Process([erasure]);
        await Assert.ThrowsAsync<InvalidOperationException>(process.StartAsync);

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.Single(erasure.Runs);
        Assert.Equal(left, Assert.Single(report.IncompleteErasures));
        Assert.Equal(
            [
                "tasselli.erasure:Done",
                "tasselli.erasure/mail:Done",
                "tasselli.erasure/product:Done",
            ],
            await fixture.MarksAsync()
        );
        await process.StartAsync();
    }

    // The answer of each write is lost once, and the strategy repeats it.
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task A_write_whose_answer_is_lost_does_not_lose_the_run(
        int write
    )
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        if (write > 0)
        {
            await fixture.SeedAsync();
        }
        var step = new FakeStep("step")
        {
            Work = async (context, token) =>
            {
                if (write == 2)
                {
                    fixture.Commands.LoseAnswer();
                    await context.ContinueAsync(token);
                }
                return RecoveryWork.Result(context);
            },
        };
        // The last write comes right after the wait.
        fixture.Clock.Advance(TimeSpan.FromMinutes(-51));
        fixture.Clock.Waiting = () =>
        {
            if (write == 3)
            {
                fixture.Commands.LoseAnswer();
            }
        };
        ServiceProvider process = fixture.Process([step]);
        if (write < 2)
        {
            fixture.Commands.LoseAnswer();
        }

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request() with
            {
                StoppedAt = null,
                SourceEnvironment = "production",
            }
        );

        Assert.True(report.Succeeded);
        Assert.Null((await fixture.RowAsync())!.RunId);
        Assert.False(fixture.Commands.Loses);
    }

    // The stores of the sessions and the factors refuse it too, and by then
    // others have changed their rows.
    [Fact]
    public async Task An_actor_that_the_stores_refuse_is_refused_before_any_write()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var step = new FakeStep("step");
        ServiceProvider process = fixture.Process([step]);
        fixture.Commands.Texts.Clear();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            process.RunAsync(
                RecoveryFixture.Request() with
                {
                    ActorKey = "ops restore",
                }
            )
        );

        Assert.Empty(step.Runs);
        Assert.Empty(fixture.Commands.Writes);
        await process.RunAsync(RecoveryFixture.Request());
        ServiceProvider later = fixture.Process([step, new FakeStep("late")]);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            later.AcknowledgeAsync("late", "ops upgrade")
        );
        Assert.Equal(["step:Done"], await fixture.MarksAsync());
    }

    // Each process has a key ring of its own to prove.
    [Fact]
    public async Task The_keys_are_checked_again_by_every_attempt()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var keys = new FakeStep("keys", RecoveryStage.Keys);
        var broken = new FakeStep("broken")
        {
            Work = (_, _) => throw new TimeoutException(),
        };
        await fixture
            .Process([keys, broken])
            .RunAsync(RecoveryFixture.Request());
        broken.Work = null;
        // This one cannot read what the first one could.
        var unreadable = new FakeStep("keys", RecoveryStage.Keys)
        {
            Work = (_, _) =>
                Task.FromResult(FakeStep.Answer(RecoveryOutcome.Failed)),
        };
        ServiceProvider other = fixture.Process([unreadable, broken]);

        RecoveryReport stopped = await other.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.False(stopped.Succeeded);
        Assert.Single(unreadable.Runs);
        Assert.Single(broken.Runs);
        Assert.Equal(["keys:Done"], await fixture.MarksAsync());
        // The start asks for the record only.
        unreadable.Work = null;
        RecoveryReport report = await other.RunAsync(RecoveryFixture.Request());
        Assert.True(report.Succeeded);
        Assert.Equal(2, unreadable.Runs.Count);
        await other.StartAsync();
        Assert.Equal(2, unreadable.Runs.Count);
    }

    private static async Task Whole(bool server)
    {
        await using RecoveryFixture fixture = await RecoveryFixture.CreateAsync(
            server
        );
        await fixture.SeedAsync();
        List<string> order = [];
        FakeStep Step(string name, RecoveryStage stage) =>
            new(name, stage)
            {
                Work = (context, _) =>
                {
                    order.Add(name);
                    return Task.FromResult(RecoveryWork.Result(context));
                },
            };
        ServiceProvider process = fixture.Process([
            Step("product", RecoveryStage.Product),
            Step("mail", RecoveryStage.Outgoing),
            Step("sessions", RecoveryStage.Access),
            Step("keys", RecoveryStage.Keys),
            Step("alerts", RecoveryStage.Outgoing),
            Step("before", RecoveryStage.BeforeErasure),
        ]);
        await Assert.ThrowsAsync<InvalidOperationException>(process.StartAsync);

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.True(report.Succeeded);
        string[] expected =
        [
            "keys",
            "sessions",
            "mail",
            "alerts",
            "before",
            "product",
        ];
        Assert.Equal(expected, order);
        Assert.Equal(
            [
                .. expected[..^1],
                "tasselli.erasure",
                "product",
                "tasselli.audit",
            ],
            report.Steps.Select(step => step.Name)
        );
        RecoveryStateRecord row = (await fixture.RowAsync())!;
        Assert.Equal(1, row.Generation);
        Assert.Equal("production", row.Environment);
        Assert.Equal(
            RecoveryFixture.RestorePoint.UtcTicks,
            row.RestorePointUtcTicks
        );
        Assert.Equal(RecoveryPurpose.Production, row.Purpose);
        Assert.Null(row.RunId);
        Assert.Null(row.LeaseToken);
        Assert.Null(row.LeaseExpiresUtcTicks);
        await process.StartAsync();
        // After it, only another restore needs one.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            process.RunAsync(RecoveryFixture.Request())
        );
        Assert.Equal(6, order.Count);
    }

    private static async Task Resumed(bool server)
    {
        await using RecoveryFixture fixture = await RecoveryFixture.CreateAsync(
            server
        );
        var done = new FakeStep("done");
        var broken = new FakeStep("broken", RecoveryStage.Outgoing)
        {
            Work = (_, _) => throw new TimeoutException("person@example.com"),
        };
        var after = new FakeStep("after", RecoveryStage.Product);
        // Without a row and a stop instant: both are stored when it begins.
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            StoppedAt = null,
            SourceEnvironment = "production",
        };

        RecoveryReport failed = await fixture
            .Process([done, broken, after])
            .RunAsync(request);

        Assert.False(failed.Succeeded);
        Assert.Equal(
            ["done", "broken"],
            failed.Steps.Select(step => step.Name)
        );
        Assert.Contains("broken: Failed (TimeoutException 1)", failed.ToText());
        Assert.DoesNotContain("person@example.com", failed.ToText());
        RecoveryStateRecord row = (await fixture.RowAsync())!;
        Assert.Equal(failed.RunId, row.RunId);
        Assert.Null(row.LeaseToken);
        Assert.Equal(0, row.Generation);
        Assert.Equal(["done:Done"], await fixture.MarksAsync());

        // Another process, later, with a step of an earlier stage of its own.
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        broken.Work = null;
        var own = new FakeStep("own", RecoveryStage.Keys)
        {
            Newest = fixture.Clock.GetUtcNow(),
        };
        ServiceProvider other = fixture.Process([after, broken, done, own]);
        await Assert.ThrowsAsync<InvalidOperationException>(other.StartAsync);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            other.RunAsync(
                request with
                {
                    RestorePoint = request.RestorePoint.AddMinutes(1),
                }
            )
        );
        RecoveryReport report = await other.RunAsync(request);

        Assert.True(report.Succeeded);
        Assert.Equal(failed.RunId, report.RunId);
        Assert.Equal(
            ["own", "broken", "tasselli.erasure", "after", "tasselli.audit"],
            report.Steps.Select(step => step.Name)
        );
        Assert.Equal(
            RecoveryFixture.RestorePoint.AddHours(1),
            Assert.Single(own.Runs).Request.StoppedAt
        );
        Assert.Single(done.Runs);
        await other.StartAsync();
    }

    private static async Task TwoRuns(bool server)
    {
        await using RecoveryFixture fixture = await RecoveryFixture.CreateAsync(
            server
        );
        await fixture.SeedAsync();
        var other = new FakeStep("step");
        ServiceProvider second = fixture.Process([other]);
        List<string> refused = [];
        var step = new FakeStep("step")
        {
            Work = async (context, _) =>
            {
                foreach (bool restart in new[] { false, true })
                {
                    InvalidOperationException error =
                        await Assert.ThrowsAsync<InvalidOperationException>(
                            () =>
                                second.RunAsync(
                                    RecoveryFixture.Request() with
                                    {
                                        Restart = restart,
                                    },
                                    CancellationToken.None
                                )
                        );
                    refused.Add(error.Message);
                }
                return RecoveryWork.Result(context);
            },
        };

        RecoveryReport report = await fixture
            .Process([step])
            .RunAsync(RecoveryFixture.Request());

        Assert.True(report.Succeeded);
        Assert.Equal(2, refused.Count);
        Assert.All(refused, message =>
            Assert.StartsWith("Another run", message)
        );
        Assert.Empty(other.Runs);
    }

    // The first run is suspended for longer than its lease, and another one
    // finishes the recovery meanwhile.
    private static async Task Lost(bool server)
    {
        foreach (string way in new[] { "passes", "hides", "wraps", "fails" })
        {
            await LostAsync(server, way);
        }
    }

    private static async Task LostAsync(bool server, string way)
    {
        await using RecoveryFixture fixture = await RecoveryFixture.CreateAsync(
            server
        );
        await fixture.SeedAsync();
        ServiceProvider second = fixture.Process([new FakeStep("step")]);
        RecoveryStateRecord? completed = null;
        var after = new FakeStep("after", RecoveryStage.Product);
        var step = new FakeStep("step")
        {
            Work = async (context, token) =>
            {
                fixture.Clock.Advance(TimeSpan.FromMinutes(11));
                RecoveryReport report = await second.RunAsync(
                    RecoveryFixture.Request(),
                    token
                );
                Assert.Equal(context.RunId, report.RunId);
                completed = await fixture.RowAsync();
                if (way == "fails")
                {
                    throw new TimeoutException();
                }
                try
                {
                    await context.ContinueAsync(token);
                }
                catch (RecoveryLeaseLostException) when (way == "hides") { }
                catch (RecoveryLeaseLostException error) when (way == "wraps")
                {
                    throw new TimeoutException("", error);
                }
                return RecoveryWork.Result(context);
            },
        };
        Task<RecoveryReport> run = fixture
            .Process([step, after])
            .RunAsync(RecoveryFixture.Request());

        // A step that failed for its own reason did not see the loss, and
        // the row still belongs to the other run.
        if (way == "fails")
        {
            Assert.False((await run).Succeeded);
        }
        else
        {
            await Assert.ThrowsAsync<RecoveryLeaseLostException>(() => run);
        }

        Assert.Empty(after.Runs);
        Assert.NotNull(completed);
        Assert.Null(completed.RunId);
        Assert.Equivalent(completed, await fixture.RowAsync());
    }

    private static async Task TwoWrites(bool server)
    {
        await using RecoveryFixture fixture = await RecoveryFixture.CreateAsync(
            server
        );
        await using AsyncServiceScope scope = fixture
            .Process([])
            .CreateAsyncScope();
        IRecoveryStateStore store =
            scope.ServiceProvider.GetRequiredService<IRecoveryStateStore>();
        RecoveryState Next(RecoveryState row) =>
            row with
            {
                RunId = Guid.NewGuid(),
                LeaseToken = Guid.NewGuid(),
                LeaseExpires = fixture.Clock.GetUtcNow(),
            };
        var none = new RecoveryState { Environment = "production" };

        bool[] added = await Task.WhenAll(
            Enumerable
                .Range(0, 4)
                .Select(_ => store.AddAsync(Next(none), default))
        );
        RecoveryState seen = (await store.ReadAsync(default))!;
        bool[] replaced = await Task.WhenAll(
            Enumerable
                .Range(0, 4)
                .Select(_ => store.ReplaceAsync(seen, Next(seen), default))
        );

        Assert.Single(added, won => won);
        Assert.Single(replaced, won => won);
        // Every column counts, also one that a run does not use.
        RecoveryState now = (await store.ReadAsync(default))!;
        RecoveryState[] older =
        [
            now with
            {
                Environment = "other",
            },
            now with
            {
                Generation = 1,
            },
            now with
            {
                RestorePoint = RecoveryFixture.RestorePoint,
            },
            now with
            {
                StoppedAt = RecoveryFixture.RestorePoint,
            },
            now with
            {
                Purpose = RecoveryPurpose.Production,
            },
            now.Mark(["step"], new(RecoveryStepState.Done)),
            now with
            {
                RunId = null,
            },
            now with
            {
                LeaseToken = null,
            },
            now with
            {
                LeaseExpires = null,
            },
        ];
        foreach (RecoveryState old in older)
        {
            Assert.False(await store.ReplaceAsync(old, Next(now), default));
        }
        Assert.False(
            await store.WriteAsync(Guid.NewGuid(), Next(now), default)
        );
        Assert.Equal(now, await store.ReadAsync(default));
    }

    private static async Task DryRun(bool server)
    {
        await using RecoveryFixture fixture = await RecoveryFixture.CreateAsync(
            server
        );
        var step = new FakeStep("step");
        ServiceProvider process = fixture.Process([
            step,
            new FakeErasure("mail"),
        ]);
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            Apply = false,
            SourceEnvironment = "production",
        };
        fixture.Commands.Texts.Clear();

        RecoveryReport empty = await process.RunAsync(request);

        Assert.True(empty.Succeeded);
        Assert.NotEmpty(fixture.Commands.Texts);
        Assert.Empty(fixture.Commands.Writes);
        Assert.Null(await fixture.RowAsync());

        await fixture.SeedAsync();
        RecoveryStateRecord before = (await fixture.RowAsync())!;
        fixture.Commands.Texts.Clear();
        step.Work = async (context, token) =>
        {
            await context.ContinueAsync(token);
            return RecoveryWork.Result(context, ("ended", 7));
        };
        RecoveryReport report = await process.RunAsync(request);
        step.Work = (_, _) => throw new TimeoutException();
        RecoveryReport failed = await process.RunAsync(request);

        Assert.True(report.Succeeded);
        Assert.Contains("step: WouldChange (ended 7)", report.ToText());
        Assert.False(failed.Succeeded);
        Assert.Empty(fixture.Commands.Writes);
        Assert.Equivalent(before, await fixture.RowAsync());
    }

    private static async Task Acknowledged(bool server)
    {
        await using RecoveryFixture fixture = await RecoveryFixture.CreateAsync(
            server
        );
        var old = new FakeStep("old");
        var added = new FakeStep("added");
        var other = new FakeStep("other");
        ServiceProvider process = fixture.Process([old, added, other]);
        async Task Refused(string step = "added") =>
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                process.AcknowledgeAsync(step)
            );

        // No row, no recovery, then one of an earlier generation.
        await Refused();
        await fixture.SeedAsync();
        await Refused();
        await fixture
            .Process([old], options => options.Generation = 1)
            .RunAsync(RecoveryFixture.Request());
        ServiceProvider ahead = fixture.Process([old, added], options =>
            options.Generation = 2
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ahead.AcknowledgeAsync("added")
        );
        ServiceProvider elsewhere = fixture.Process([old, added], options =>
            options.Environment = "test"
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            elsewhere.AcknowledgeAsync("added")
        );
        // Not missing, or not of this process.
        await Refused("old");
        await Refused("unknown");
        await Assert.ThrowsAsync<ArgumentException>(() =>
            process.AcknowledgeAsync("added", " ")
        );
        // While a run is in progress.
        other.Work = async (context, _) =>
        {
            await Refused();
            throw new TimeoutException();
        };
        await process.RunAsync(RecoveryFixture.Request());
        await Refused("other");
        Assert.Single(other.Runs);
        other.Work = null;
        await process.RunAsync(RecoveryFixture.Request());

        // A later version brings two steps, and two operators record them.
        ServiceProvider upgraded = fixture.Process([
            old,
            new FakeStep("first"),
            new FakeStep("second"),
        ]);
        await Assert.ThrowsAsync<InvalidOperationException>(
            upgraded.StartAsync
        );
        await Task.WhenAll(
            upgraded.AcknowledgeAsync("first", "ops:one"),
            upgraded.AcknowledgeAsync("second", "ops:two")
        );

        RecoveryStateRecord row = (await fixture.RowAsync())!;
        Assert.Contains("\"by\":\"ops:one\"", row.Steps);
        Assert.Contains("\"by\":\"ops:two\"", row.Steps);
        Assert.Contains("first:Acknowledged", await fixture.MarksAsync());
        Assert.Contains("second:Acknowledged", await fixture.MarksAsync());
        await upgraded.StartAsync();
    }

    // What a provider of the host would write, the exception included.
    private sealed class TextLogger : ILogger<RecoveryRunner>
    {
        public List<string> Lines { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => Lines.Add(formatter(state, exception) + exception);
    }
}
