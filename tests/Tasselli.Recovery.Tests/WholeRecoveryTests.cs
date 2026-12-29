using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Recovery;

namespace Tasselli.Integrations.Tests;

// The recovery as an operator lives it, with every store that has a step in
// one database: a restore point, a life after it, the restore, the command,
// and the host with all its workers.
public sealed class WholeRecoveryTests
{
    // What a restored database gives back when nobody recovers it.
    private static readonly string[] Everything =
    [
        "session",
        "refresh session",
        "password",
        "passkey",
        "totp",
        "recovery code",
        "link",
        "challenge",
        "api key",
        "login continuation",
        "oidc login",
        "external login",
        "confirmation",
        "remembered factor",
        "cam",
        "disconnected mailbox",
        "disconnected calendar",
    ];

    [Fact]
    public Task A_restored_database_is_recovered() =>
        RecoverAsync(server: false);

    // The state of the restore point is made and not restored: the old system
    // never ran after it.
    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_database_of_the_restore_point_is_recovered_on_the_server() =>
        RecoverAsync(server: true);

    // The same database and the same host without the recovery: what the test
    // above finds gone or silent is there and speaks.
    [Fact]
    public async Task Without_the_recovery_everything_comes_back()
    {
        await using WholeHost whole = await RestoredAsync(server: false);
        var clock = new TestClock(WholeHost.RestorePoint.AddHours(1));
        using IHost host = whole.Process(
            clock,
            new() { Keys = whole.Keys, Generation = null }
        );
        Assert.Equal(
            [
                "account",
                "grant",
                "mail",
                "notification",
                "mailbox",
                "calendar",
                "calendar publication",
            ],
            await whole.CamAsync()
        );
        await host.StartAsync();

        Assert.Equal(Everything, await whole.AliveAsync(host.Services));
        await whole.UntilAsync(() =>
            Count(whole.World.Mail, "due") == 2
            && Count(whole.World.Mail, WholeHost.Notice) == 2
            && Hooks(whole, WholeHost.Withdrawn).Length == 2
        );
        await host.StopAsync();
    }

    [Fact]
    public Task A_copy_without_the_keys_is_silent() =>
        CopyAsync(server: false, keys: false);

    // With them the rows can be read, so only their state keeps them silent.
    [Fact]
    public Task A_copy_with_the_keys_is_silent() =>
        CopyAsync(server: false, keys: true);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_copy_is_silent_on_the_server() =>
        CopyAsync(server: true, keys: false);

    // Two contexts in one database, the row of the recovery in the second.
    [Fact]
    public Task A_database_of_two_contexts_is_recovered() =>
        RecoverAsync(server: false, split: true);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_database_of_two_contexts_is_recovered_on_the_server() =>
        RecoverAsync(server: true, split: true);

    // A web process with the identity and a worker with the rest: each has
    // steps, and participants of the erasure, that the other does not have.
    [Fact]
    public async Task Each_process_runs_the_steps_that_only_it_has()
    {
        await using WholeHost whole = await RestoredAsync(false, split: true);
        string[] before = whole.World.Calls;
        var clock = new WaitClock(WholeHost.RestorePoint.AddHours(1));
        var process = new WholeProcess { Keys = whole.Keys, Generation = 1 };
        using IHost web = whole.Process(clock, process, services =>
        {
            services.AddDbContextFactory<WorkDb>(whole.Use);
            whole.AddIdentity<IdentityDb>(services);
        });
        using IHost worker = whole.Process(clock, process, services =>
        {
            services
                .AddDbContextFactory<IdentityDb>(whole.Use)
                .AddStrongAuthenticationStore<IdentityDb>()
                .AddTasselliSubjectErasure()
                .AddTasselliIdentityErasure<IdentityDb>();
            whole.AddWork<WorkDb, IdentityDb>(services, process);
        });
        await RefusedAsync(web, "at the recovery generation 0");
        await RefusedAsync(worker, "at the recovery generation 0");

        RecoveryReport first = await web.RecoverAsync(
            RecoveryFixture.Request()
        );
        Assert.True(first.Succeeded, first.ToText());
        await web.CheckAsync();
        await RefusedAsync(worker, "tasselli.mail, ");

        RecoveryReport second = await worker.RecoverAsync(
            RecoveryFixture.Request()
        );
        Assert.True(second.Succeeded, second.ToText());
        await web.CheckAsync();
        await worker.CheckAsync();
        // The keys are read in every run, and the erasure has participants in
        // both. What is recorded does not run again.
        Assert.Equal(
            ["tasselli.accounts.keys", "tasselli.erasure"],
            Done(first).Intersect(Done(second))
        );
        Assert.Equal(
            ["product.forget", .. RecoveryCoverageTests.Steps],
            Done(first).Union(Done(second)).Order(StringComparer.Ordinal)
        );

        // A third process has a step of its own, and it needs nothing.
        const string added = "product.search";
        using IHost third = whole.Process(
            clock,
            process with
            {
                More = services =>
                    services.AddScoped<IRecoveryStep>(_ => new FakeStep(added)),
            }
        );
        await RefusedAsync(third, added);
        await using (
            AsyncServiceScope scope = third.Services.CreateAsyncScope()
        )
        {
            await scope
                .ServiceProvider.GetRequiredService<IRecoveryRunner>()
                .AcknowledgeStepAsync(added, "ops:restore");
        }
        await third.CheckAsync();

        await StartAsync(whole, process, clock.GetUtcNow(), before, 1);
    }

    // The log could not be read, so the operator went on without it, and the
    // attempt ended before the recovery was complete. Then the log is back.
    [Theory]
    [InlineData("a later step fails")]
    [InlineData("stopped in the wait for the proofs")]
    public async Task A_history_that_comes_back_is_repeated(string end)
    {
        await using WholeHost whole = await RestoredAsync(false);
        var clock = new WaitClock(WholeHost.RestorePoint.AddMinutes(2));
        var process = new WholeProcess { Keys = whole.Keys, Generation = 1 };
        using var stop = new CancellationTokenSource();
        using IHost blind = whole.Process(
            clock,
            process with
            {
                More = services =>
                {
                    services.Configure<RecoveryOptions>(options =>
                        options.WithoutHistory = true
                    );
                    if (end == "a later step fails")
                    {
                        services.AddScoped<IRecoveryStep>(_ => new FakeStep(
                            "product.broken",
                            RecoveryStage.Product
                        )
                        {
                            Work = (_, _) => throw new TimeoutException(),
                        });
                    }
                    else
                    {
                        clock.Waiting = stop.Cancel;
                    }
                },
            }
        );
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            StoppedAt = WholeHost.RestorePoint.AddMinutes(1),
        };
        if (end == "a later step fails")
        {
            Assert.False((await blind.RecoverAsync(request)).Succeeded);
        }
        else
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                blind.RecoverAsync(request, stop.Token)
            );
        }
        clock.Waiting = null;
        // The erasure has run, and everybody is still there.
        Assert.Equal(
            [
                "account",
                "grant",
                "mail",
                "notification",
                "mailbox",
                "calendar",
                "calendar publication",
            ],
            await whole.CamAsync()
        );

        using IHost command = whole.Process(clock, process);
        RecoveryReport report = await command.RecoverAsync(request);

        Assert.True(report.Succeeded, report.ToText());
        Assert.DoesNotContain("API keys revoked", report.ToText());
        Assert.Empty(await whole.CamAsync());
        using IHost host = whole.Process(
            new TestClock(clock.GetUtcNow()),
            process
        );
        await host.StartAsync();
        Assert.Empty(await whole.AliveAsync(host.Services));
        await host.StopAsync();
    }

    // The database of production in a test host.
    private static async Task CopyAsync(bool server, bool keys)
    {
        await using WholeHost whole = await WholeHost.CreateAsync(server);
        await whole.FillAsync();
        Assert.Equal(
            [
                "mail",
                "notification mail",
                "digest",
                "webhook message",
                "webhook subscription",
                "alert",
                "provider grant",
                "mailbox",
                "mailbox revocation",
                "calendar",
                "calendar publication",
            ],
            await whole.WaitingAsync()
        );
        var none = new KeyRing();
        var process = new WholeProcess
        {
            Environment = "test",
            Generation = 1,
            Keys = keys ? whole.Keys : new KeyRing(),
            Secret = (byte)(keys ? 1 : 5),
        };
        var clock = new WaitClock(WholeHost.RestorePoint.AddHours(1));
        using IHost command = whole.Process(
            clock,
            process with
            {
                Keys = keys ? whole.Keys : none,
                CreatesKeys = false,
            }
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            command.StartAsync()
        );

        RecoveryReport report = await command.RecoverAsync(
            RecoveryFixture.Request() with
            {
                Purpose = RecoveryPurpose.Copy,
                SourceEnvironment = "production",
            }
        );

        Assert.True(report.Succeeded, report.ToText());
        Assert.Equal(
            [
                "product.forget",
                "tasselli.accounts.keys",
                "tasselli.calendar-grants.keys",
                "tasselli.erasure",
                "tasselli.mail.keys",
                "tasselli.mailbox-grants.keys",
                "tasselli.provider-grants.keys",
                "tasselli.webhooks.keys",
            ],
            report
                .Steps.Where(step =>
                    step.Result.Outcome == RecoveryOutcome.NotApplicable
                )
                .Select(step => step.Name)
                .Order(StringComparer.Ordinal)
        );
        Assert.Equal(0, none.Count);
        Assert.Empty(whole.World.Calls);
        // Some workers look only every few seconds or minutes, so the rows
        // say it too.
        Assert.Empty(await whole.WaitingAsync());

        var now = new TestClock(clock.GetUtcNow());
        using IHost host = whole.Process(now, process);
        await host.StartAsync();
        // A mail of the test host shows that its workers run, now and after
        // everything that was waiting is due.
        await SendAsync("first");
        now.Advance(TimeSpan.FromDays(2));
        await SendAsync("second");
        await host.StopAsync();
        Assert.Equal(["first", "second"], whole.World.Mail);
        Assert.Empty(whole.World.Hooks);
        Assert.Empty(whole.World.Revoked);
        Assert.DoesNotContain(
            SecurityRules.DecoyLoginVerified,
            whole.World.Alerts
        );

        // And the other way round: production does not take this database.
        using IHost production = whole.Process(
            now,
            new() { Keys = whole.Keys, Generation = 1 }
        );
        const string foreign = "belongs to the environment 'test'";
        Assert.Contains(
            foreign,
            (
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    production.StartAsync()
                )
            ).Message
        );
        Assert.Contains(
            foreign,
            (
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    production.RecoverAsync(RecoveryFixture.Request())
                )
            ).Message
        );

        async Task SendAsync(string name)
        {
            await using AsyncServiceScope scope =
                host.Services.CreateAsyncScope();
            await scope
                .ServiceProvider.GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(WholeHost.Mail(name, now.GetUtcNow()));
            await whole.UntilAsync(() => whole.World.Mail.Contains(name));
        }
    }

    private static async Task RecoverAsync(bool server, bool split = false)
    {
        await using WholeHost whole = await RestoredAsync(server, split);
        string[] before = whole.World.Calls;
        int sent = server ? 0 : 1;
        var clock = new WaitClock(WholeHost.RestorePoint.AddHours(1));
        var process = new WholeProcess { Keys = whole.Keys, Generation = 1 };
        using IHost command = whole.Process(
            clock,
            process with
            {
                CreatesKeys = false,
            }
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            command.StartAsync()
        );

        RecoveryReport report = await command.RecoverAsync(
            RecoveryFixture.Request()
        );

        Assert.True(report.Succeeded, report.ToText());
        Assert.Equal(
            ["product.forget", .. RecoveryCoverageTests.Steps],
            Done(report)
        );
        await StartAsync(whole, process, clock.GetUtcNow(), before, sent);
    }

    // The real host after the recovery. The old one sent everything that was
    // due so many times.
    private static async Task StartAsync(
        WholeHost whole,
        WholeProcess process,
        DateTimeOffset start,
        string[] before,
        int sent
    )
    {
        // The providers are asked again to revoke what the erased person
        // granted, and nobody else heard of the recovery.
        Assert.Equal(
            before
                .Concat([
                    "revoked cam",
                    "revoked box-cam",
                    "revoked calendar-cam",
                ])
                .Order(),
            whole.World.Calls.Order()
        );

        var now = new TestClock(start);
        using IHost host = whole.Process(now, process);
        await host.StartAsync();
        Assert.Empty(await whole.AliveAsync(host.Services));
        await whole.UntilAsync(() =>
            Hooks(whole, WholeHost.Kept).Length == sent + 1
            && Count(whole.World.Alerts, SecurityRules.DecoyLoginVerified)
                == sent + 1
            && Count(whole.World.Revoked, "unbound") == 1
            && Count(whole.World.Revoked, "box-gone")
                == Count(before, "revoked box-gone") + 1
            && Count(whole.World.Revoked, "calendar-gone")
                == Count(before, "revoked calendar-gone") + 1
            && Count(whole.World.Revoked, "box-before")
                == Count(before, "revoked box-before") + 1
        );
        // The digest of the next morning and the mail due after the stop.
        now.Advance(TimeSpan.FromDays(1));
        await whole.UntilAsync(now, () =>
            Count(whole.World.Mail, "later") == 1
            && Count(whole.World.Mail, WholeHost.Digest) == 1
        );
        await host.StopAsync();

        // One webhook-id, so the receiver knows the second call.
        Assert.Single(Hooks(whole, WholeHost.Kept).Distinct());
        Assert.Equal(sent, Hooks(whole, WholeHost.Withdrawn).Length);
        Assert.Equal(sent, Count(whole.World.Mail, "due"));
        Assert.Equal(sent, Count(whole.World.Mail, WholeHost.Notice));
        Assert.Equal(sent, Count(whole.World.Mail, "since"));
        Assert.Equal(1, Count(whole.World.Mail, WholeHost.Digest));
        Assert.DoesNotContain("cam", whole.World.Mail);
        Assert.DoesNotContain("ada", whole.World.Revoked);
        Assert.DoesNotContain("box-kept", whole.World.Revoked);
        Assert.Empty(await whole.CamAsync());
        await using DbContext work = whole.Work();
        Assert.Equal(
            ["due"],
            await work.Set<MailOutboxRecord>()
                .Where(row => row.State == MailOutboxState.UnknownOutcome)
                .Select(row => row.TemplateKey)
                .ToArrayAsync()
        );
    }

    private static async Task RefusedAsync(IHost host, string reason) =>
        Assert.Contains(
            reason,
            (
                await Assert.ThrowsAsync<InvalidOperationException>(
                    host.CheckAsync
                )
            ).Message
        );

    private static string[] Done(RecoveryReport report) =>
        [
            .. report
                .Steps.Where(step =>
                    step.Result.Outcome == RecoveryOutcome.Done
                )
                .Select(step => step.Name)
                .Order(StringComparer.Ordinal),
        ];

    private static async Task<WholeHost> RestoredAsync(
        bool server,
        bool split = false
    )
    {
        WholeHost whole = await WholeHost.CreateAsync(server, split);
        await whole.FillAsync();
        if (!server)
        {
            whole.Keep();
            await whole.LiveAsync();
            whole.PutBack();
        }
        whole.Log();
        return whole;
    }

    private static int Count(IEnumerable<string> calls, string name) =>
        calls.Count(call => call == name);

    private static string[] Hooks(WholeHost whole, string host) =>
        [
            .. whole
                .World.Hooks.Where(hook => hook.Host == host)
                .Select(hook => hook.Id),
        ];
}
