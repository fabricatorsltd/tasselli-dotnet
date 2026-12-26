using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Recovery;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The consents of connected mailboxes after a restore, through the
// registration of their store: each row of the table of RFC 0022. The erasures
// are in WholeErasureTests.
public sealed class MailboxRecoveryTests
{
    private const string Step = "tasselli.mailbox-grants";
    private const string Keys = "tasselli.mailbox-grants.keys";
    private const string Google = "google-mail";
    private const string Microsoft = "microsoft-mail";

    private const string Notice =
        "- Mailboxes disconnected after the restore point are connected again and can send, and those changed to small messages have the larger permission again. Before you start the processes, compare the host's list of mailboxes with what you know, and disable and disconnect those that should not be there. At Microsoft the old token still works.";
    private const string Lost =
        "- The consent of a mailbox connected after the restore point is lost here";
    private const string Erased =
        "without a history no erasure is repeated. The mailboxes they connected are connected again too.";

    // Two are disconnected since and one is changed to small messages.
    private static readonly RecoveryEvent[] Since =
    [
        new MailboxDisconnected("gone"),
        new MailboxDisconnected("small"),
        new ApiKeyRevoked("stays"),
        new MailboxDisconnected("office"),
        new MailboxDisconnected("gone"),
        new MailboxDisconnected("GONE"),
        new MailboxDisconnected("later"),
    ];

    [Fact]
    public async Task The_store_registers_two_steps_with_their_tables()
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(false);
        await using AsyncServiceScope scope = host.Process(services =>
                services.AddTasselliMailboxGrants<MailboxDb>()
            )
            .CreateAsyncScope();

        RecoverySteps steps = await RecoverySteps.LoadAsync(
            scope.ServiceProvider.GetServices<IRecoveryStep>(),
            default
        );

        Assert.Equal(
            [
                Keys + "/mailbox_grants",
                Keys + "/mailbox_revocations",
                Step + "/mailbox_grants",
                Step + "/mailbox_revocations",
            ],
            steps.Entries.SelectMany(entry => entry.Tables)
        );
    }

    [Fact]
    public async Task A_context_without_the_tables_has_no_step()
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(false);
        await using ServiceProvider process = new ServiceCollection()
            .AddDbContextFactory<RecoveryDb>(host.Fixture.Use)
            .AddSingleton<ISecretProtector>(host.Protector)
            .AddTasselliMailboxGrants<RecoveryDb>()
            .BuildServiceProvider();
        await using AsyncServiceScope scope = process.CreateAsyncScope();

        IRecoveryStep[] steps =
        [
            .. scope.ServiceProvider.GetServices<IRecoveryStep>(),
        ];

        Assert.Equal(2, steps.Length);
        foreach (IRecoveryStep step in steps)
        {
            Assert.False(await step.AppliesAsync(default));
        }
    }

    // With a router the seals name the index of its database.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task The_named_consents_end_as_at_a_disconnect(bool router) =>
        NamedAsync(server: false, router);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task The_named_consents_end_on_the_server() =>
        NamedAsync(server: true, router: true);

    // Also what was disconnected since: nobody can say which ones.
    [Fact]
    public Task Without_a_history_every_consent_stays() =>
        KeptAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Without_a_history_every_consent_stays_on_the_server() =>
        KeptAsync(server: true);

    // What the table says about the rows that nobody has to touch: a token
    // replaced since, a consent that ended since, a revocation that was done
    // or taken back since.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task What_no_event_names_goes_on_from_the_restore_point(
        bool without
    )
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(false);
        ServiceProvider process = host.Process();
        await host.ConnectAsync(process, "ends", Google, "one");
        await host.ConnectAsync(process, "done", Google, "two");
        await host.ConnectAsync(process, "taken back", Google, "three");
        await host.DisconnectAsync(process, "done");
        await host.DisconnectAsync(process, "taken back");
        // Under a new id, given before the restore point in the same minute as
        // the disconnect: the database has both.
        await host.ConnectAsync(process, "again", Google, "three", keep: true);
        // The old system has revoked it already.
        await host.World.RevokeAsync(
            new(
                Mailboxes.Account(Google, "two"),
                "done",
                "token of done",
                ProviderTokenType.RefreshToken
            ),
            default
        );
        string[] before = await host.RowsAsync();

        await RunAsync(
            process,
            Step,
            new FakeRecoveryContext { NoHistory = without }
        );

        Assert.Equal(before, await host.RowsAsync());
        host.Fixture.Clock.Advance(TimeSpan.FromMinutes(20));
        await PassAsync(process);
        // Revoked once more, which harms nobody. The other one would end the
        // consent that the database has for the same account.
        Assert.Equal(["done", "done"], host.World.Revoked);
        MailboxRevocationRecord row = Assert.Single(
            await host.RevocationsAsync()
        );
        Assert.NotNull(row.FinishedUtcTicks);
        Assert.Null(row.ProtectedPayload);

        // The provider refuses the token at the next renewal, and the three
        // days of its mail start at that time.
        IMailboxGrantStore store =
            process.GetRequiredService<IMailboxGrantStore>();
        MailboxGrant grant = (await host.GrantAsync(process, "ends"))!;
        Assert.Null(grant.EndedAt);
        DateTimeOffset now = host.Fixture.Clock.GetUtcNow();
        Assert.True(await store.TryEndAsync(grant, now, default));
        Assert.Equal(now, (await host.GrantAsync(process, "ends"))!.EndedAt);
    }

    // Mail that waited for a person is mail like all the other.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Held_mail_that_was_due_has_an_unknown_outcome(
        bool without
    )
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(false);
        await using (MailboxDb context = host.Open())
        {
            context.AddRange(
                Held("due", TimeSpan.FromMinutes(15)),
                Held("later", TimeSpan.FromHours(3))
            );
            await context.SaveChangesAsync();
        }
        var step = new MailRecovery(
            _ => new ValueTask<DbContext>(host.Open()),
            host.Fixture.Clock
        );

        await step.RunAsync(
            new FakeRecoveryContext { NoHistory = without },
            default
        );

        await using MailboxDb after = host.Open();
        Assert.Equal(
            ["due UnknownOutcome", "later Pending"],
            (
                await after
                    .Set<MailOutboxRecord>()
                    .OrderBy(row => row.TemplateKey)
                    .ToArrayAsync()
            ).Select(row => $"{row.TemplateKey} {row.State}")
        );

        static MailOutboxRecord Held(string name, TimeSpan due) =>
            new()
            {
                Id = Guid.NewGuid(),
                TemplateKey = name,
                State = MailOutboxState.Pending,
                LastError = "Held; attempt=kept; failure=AuthenticationFailed",
                DueUtcTicks = (RecoveryFixture.RestorePoint + due).UtcTicks,
            };
    }

    // A token that nobody can read cannot be revoked. An outage says nothing
    // about the token, so nothing is written.
    [Fact]
    public async Task A_consent_that_cannot_be_read_ends_without_a_revocation()
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(false);
        using var log = new WarningLines();
        ServiceProvider process = host.Process(services =>
            services.AddLogging(logging => logging.AddProvider(log))
        );
        await host.FillAsync(process);
        host.Protector.Fails = scope =>
            scope.Contains("gone") || scope.Contains("stays")
                ? new CryptographicException()
                : null;
        var run = new FakeRecoveryContext { History = Since };
        string[] before = await host.RowsAsync();
        Func<string, Exception?> unreadable = host.Protector.Fails;

        host.Protector.Fails = scope =>
            scope.Contains("gone") ? new TimeoutException() : null;
        await Assert.ThrowsAsync<TimeoutException>(() =>
            RunAsync(process, Step, run)
        );
        Assert.Equal(before, await host.RowsAsync());

        host.Protector.Fails = unreadable;
        RecoveryStepResult result = await RunAsync(process, Step, run);

        Assert.Equal(3, result.Counts["ended"]);
        Assert.Equal(2, result.Counts["unreadable"]);
        Assert.Equal(3, result.Counts["waiting for revocation"]);
        Assert.Equal(["Gone", "ended", "stays"], await host.GrantsAsync());
        Assert.Equal(
            ["before", "office", "small"],
            (await host.RevocationsAsync()).Select(row => row.ConnectionId)
        );
        // The one that ended. The other one stays as it is.
        Assert.Contains("cannot be read", Assert.Single(log.Lines));
    }

    // Only the operator can say that such a failure means lost keys, and the
    // named consents then end all the same.
    [Theory]
    [InlineData(typeof(InvalidOperationException), true)]
    [InlineData(typeof(ObjectDisposedException), false)]
    public async Task A_key_ring_that_fails_ends_nothing_unless_accepted(
        Type type,
        bool acceptable
    )
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(false);
        ServiceProvider process = host.Process();
        await host.FillAsync(process);
        string[] before = await host.RowsAsync();
        host.Protector.Fails = _ => new CryptographicException(
            "key",
            (Exception)Activator.CreateInstance(type, "")!
        );

        await Assert.ThrowsAsync<CryptographicException>(() =>
            RunAsync(process, Step, new() { History = Since })
        );
        Assert.Equal(before, await host.RowsAsync());

        var accepted = new FakeRecoveryContext
        {
            History = Since,
            With = RecoveryFixture.Request() with
            {
                AcceptUnreadableKeys = true,
            },
        };
        if (!acceptable)
        {
            await Assert.ThrowsAsync<CryptographicException>(() =>
                RunAsync(process, Step, accepted)
            );
            Assert.Equal(before, await host.RowsAsync());
            return;
        }
        RecoveryStepResult result = await RunAsync(process, Step, accepted);
        Assert.Equal(3, result.Counts["ended"]);
        Assert.Equal(5, result.Counts["unreadable"]);
        Assert.Equal(1, result.Counts["waiting for revocation"]);
        Assert.Equal(["Gone", "ended", "stays"], await host.GrantsAsync());
    }

    [Fact]
    public Task A_run_stopped_between_two_pages_is_resumed() =>
        PagesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_run_stopped_between_two_pages_is_resumed_on_the_server() =>
        PagesAsync(server: true);

    [Fact]
    public Task A_copy_deletes_everything_without_a_key_or_a_call() =>
        CopyAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_copy_deletes_everything_on_the_server() =>
        CopyAsync(server: true);

    [Theory]
    [InlineData("nothing", 7, 0, false)]
    [InlineData("a consent", 6, 1, false)]
    [InlineData("a revocation", 6, 1, false)]
    [InlineData("everything", 0, 7, true)]
    [InlineData("the key of the hashes", 0, 7, true)]
    public async Task The_keys_are_read_before_anything_changes(
        string lost,
        long readable,
        long unreadable,
        bool fails
    )
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(false);
        ServiceProvider process = host.Process(router: true);
        await host.FillAsync(process, 0);
        string[] before = await host.RowsAsync();
        host.Protector.Fails = scope =>
            lost switch
            {
                "a consent" => scope.Contains("stays"),
                "a revocation" => scope.Contains("revocation"),
                "everything" => true,
                "the key of the hashes" => scope.Contains(
                    MailboxGrantKey.RowKey
                ),
                _ => false,
            }
                ? new CryptographicException()
                : null;

        RecoveryStepResult result = await RunAsync(process, Keys, new());
        RecoveryStepResult accepted = await RunAsync(
            process,
            Keys,
            new()
            {
                With = RecoveryFixture.Request() with
                {
                    AcceptUnreadableKeys = true,
                },
            }
        );

        Assert.Equal(
            fails ? RecoveryOutcome.Failed : RecoveryOutcome.Done,
            result.Outcome
        );
        Assert.Equal(RecoveryOutcome.Done, accepted.Outcome);
        Assert.Equal(readable, result.Counts["readable"]);
        Assert.Equal(unreadable, result.Counts["unreadable"]);
        Assert.Equal(before, await host.RowsAsync());
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task The_newest_hundred_rows_are_read_on_the_server() =>
        await SampleAsync(server: true);

    [Fact]
    public Task The_newest_hundred_rows_are_read() =>
        SampleAsync(server: false);

    // Only the key of the hashes, as before the first mailbox.
    [Fact]
    public async Task The_key_of_the_hashes_answers_alone_and_is_never_made()
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(false);
        ServiceProvider process = host.Process();

        RecoveryStepResult empty = await RunAsync(process, Keys, new());
        Assert.Equal(RecoveryOutcome.Done, empty.Outcome);
        Assert.Equal(0, empty.Counts["readable"]);
        Assert.Empty(await host.RowsAsync());

        await PassAsync(process);
        Assert.Equal(
            1,
            (await RunAsync(process, Keys, new())).Counts["readable"]
        );
        host.Protector.Fails = _ => new CryptographicException();
        Assert.Equal(
            RecoveryOutcome.Failed,
            (await RunAsync(process, Keys, new())).Outcome
        );
        // An outage is not a key that is lost.
        host.Protector.Fails = _ => new TimeoutException();
        await Assert.ThrowsAsync<TimeoutException>(() =>
            RunAsync(process, Keys, new())
        );

        // Consents without the key: nobody can connect a mailbox any more.
        host.Protector.Fails = null;
        await host.ConnectAsync(process, "stays", Google, "one");
        await using (MailboxDb context = host.Open())
        {
            await context
                .Set<MailboxGrantRecord>()
                .Where(row => row.KeyHash == MailboxGrantKey.RowKey)
                .ExecuteDeleteAsync();
        }
        Assert.Equal(
            RecoveryOutcome.Failed,
            (await RunAsync(process, Keys, new())).Outcome
        );
    }

    // The log could not be read at first. The attempt without it ends nothing,
    // so the one with it ends the named consents and no other.
    [Fact]
    public Task A_history_that_comes_back_ends_the_named_consents() =>
        AttemptsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_history_that_comes_back_ends_them_on_the_server() =>
        AttemptsAsync(server: true);

    // The process that goes on does not have the store.
    [Fact]
    public async Task Another_process_still_names_what_is_unknown()
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(false);
        await host.Fixture.SeedAsync();
        ServiceProvider worker = host.Process(configure: options =>
            options.WithoutHistory = true
        );
        await worker.RunAsync(RecoveryFixture.Request());

        RecoveryReport report = await host
            .Fixture.Process(
                [new FakeStep("web"), new FakeErasure()],
                options => options.WithoutHistory = true
            )
            .RunAsync(RecoveryFixture.Request());

        Assert.Contains(Notice, report.ToText());
        Assert.Contains(Lost, report.ToText());
    }

    // Nor does a copy, which has no mailbox any more.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_host_without_connected_mailboxes_reads_nothing_of_them(
        bool copy
    )
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(false);
        await host.Fixture.SeedAsync();
        void Without(RecoveryOptions options)
        {
            options.WithoutHistory = true;
            options.Environment = copy ? "test" : "production";
        }
        ServiceProvider process = copy
            ? host.Process(configure: Without)
            : host.Fixture.Process(
                [new FakeStep("step"), new FakeErasure()],
                Without
            );

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request() with
            {
                Purpose = copy
                    ? RecoveryPurpose.Copy
                    : RecoveryPurpose.Production,
            }
        );

        Assert.True(report.Succeeded);
        Assert.Equal(copy ? 0 : 12, report.Unknown.Length);
        Assert.EndsWith(
            copy
                ? "a copy repeats no erasure."
                : "without a history no erasure is repeated.",
            report.First
        );
    }

    private static async Task NamedAsync(bool server, bool router)
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(server);
        ServiceProvider process = host.Process(router: router);
        short? index = router ? (short)0 : null;
        await host.FillAsync(process, index);
        string[] before = await host.RowsAsync();
        Dictionary<string, long> expected = new()
        {
            ["ended"] = 3,
            ["ended before"] = 1,
            ["kept " + Google] = 2,
            ["unknown"] = 2,
            ["unreadable"] = 0,
            ["waiting for revocation"] = 4,
        };

        RecoveryStepResult dry = await RunAsync(
            process,
            Step,
            new FakeRecoveryContext { History = Since, Apply = false }
        );

        Assert.Equal(RecoveryOutcome.WouldChange, dry.Outcome);
        Assert.Equal(expected, dry.Counts);
        Assert.Equal(before, await host.RowsAsync());

        RecoveryStepResult result = await RunAsync(
            process,
            Step,
            new FakeRecoveryContext { History = Since }
        );

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(expected, result.Counts);
        Assert.Equal(["Gone", "ended", "stays"], await host.GrantsAsync());
        MailboxRevocationRecord[] waiting = await host.RevocationsAsync();
        Assert.Equal(
            ["before", "gone", "office", "small"],
            waiting.Select(row => row.ConnectionId)
        );
        // Each row opens as itself, for the pass and for an erasure.
        foreach (MailboxRevocationRecord row in waiting)
        {
            MailboxGrantSecret? secret = MailboxGrantSeal.Open(
                host.Protector,
                MailboxGrantSeal.Revocation(row.Id, index),
                row.ProtectedPayload!
            );
            Assert.Equal(
                "token of " + row.ConnectionId,
                secret!.RevealRefreshToken()
            );
            Assert.Equal(Mailboxes.PersonKey, row.SubjectKey);
        }
        Assert.Empty(host.World.Calls);

        // The same event again, in a run that is resumed.
        string[] after = await host.RowsAsync();
        result = await RunAsync(
            process,
            Step,
            new FakeRecoveryContext { History = Since }
        );
        Assert.Equal(0, result.Counts["ended"]);
        Assert.Equal(after, await host.RowsAsync());

        // The pass of the host that starts then.
        host.Fixture.Clock.Advance(TimeSpan.FromMinutes(20));
        await PassAsync(process);
        Assert.Equal(
            ["before", "gone", "office", "small"],
            host.World.Revoked.Order()
        );
    }

    private static async Task KeptAsync(bool server)
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(server);
        ServiceProvider process = host.Process();
        await host.FillAsync(process);
        string[] before = await host.RowsAsync();

        RecoveryStepResult result = await RunAsync(
            process,
            Step,
            new FakeRecoveryContext { NoHistory = true, History = Since }
        );

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(
            new Dictionary<string, long>
            {
                ["ended"] = 0,
                ["ended before"] = 1,
                ["kept " + Google] = 4,
                ["kept " + Microsoft] = 1,
                ["unknown"] = 0,
                ["unreadable"] = 0,
                ["waiting for revocation"] = 1,
            },
            result.Counts
        );
        Assert.Equal(before, await host.RowsAsync());
        await PassAsync(process);
        Assert.Empty(host.World.Calls);
        // The larger grant too.
        Assert.True((await host.GrantAsync(process, "small"))!.LargeMessages);
    }

    private static async Task PagesAsync(bool server)
    {
        const int Count = 600;
        await using Mailboxes host = await Mailboxes.CreateAsync(server);
        ServiceProvider process = host.Process();
        string[] ids = [.. Enumerable.Range(0, Count).Select(n => "box" + n)];
        await host.ConnectAsync(process, ids);
        RecoveryEvent[] history =
        [
            .. ids.Select(id => new MailboxDisconnected(id)),
        ];

        // The history, the two pages that count, and the first page that
        // writes with the look for another one after it.
        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            RunAsync(
                process,
                Step,
                new FakeRecoveryContext { History = history, LoseLeaseAt = 6 }
            )
        );
        Assert.Equal(100, (await host.GrantsAsync()).Length);
        Assert.Equal(500, (await host.RevocationsAsync()).Length);

        RecoveryStepResult result = await RunAsync(
            process,
            Step,
            new FakeRecoveryContext { History = history }
        );

        Assert.Equal(100, result.Counts["ended"]);
        Assert.Empty(await host.GrantsAsync());
        Assert.Equal(
            ids.Order(StringComparer.Ordinal),
            (await host.RevocationsAsync()).Select(row => row.ConnectionId)
        );
    }

    private static async Task CopyAsync(bool server)
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(server);
        ServiceProvider process = host.Process();
        await host.FillAsync(process);
        host.Protector.Fails = _ => new InvalidOperationException("No keys.");
        host.Protector.Reads = 0;
        string[] before = await host.RowsAsync();
        Dictionary<string, long> expected = new()
        {
            ["deleted"] = 6,
            ["deleted revocations"] = 1,
        };

        RecoveryStepResult dry = await RunAsync(
            process,
            Step,
            new FakeRecoveryContext
            {
                Purpose = RecoveryPurpose.Copy,
                Apply = false,
            }
        );
        Assert.Equal(expected, dry.Counts);
        Assert.Equal(before, await host.RowsAsync());

        // Stopped before the last delete: only the key of the hashes is left.
        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            RunAsync(
                process,
                Step,
                new FakeRecoveryContext
                {
                    Purpose = RecoveryPurpose.Copy,
                    LoseLeaseAt = 5,
                }
            )
        );
        Assert.Contains(
            MailboxGrantKey.RowKey,
            Assert.Single(await host.RowsAsync())
        );

        await RunAsync(
            process,
            Step,
            new FakeRecoveryContext { Purpose = RecoveryPurpose.Copy }
        );
        Assert.Empty(await host.RowsAsync());
        Assert.Equal(0, host.Protector.Reads);
        Assert.Empty(host.World.Calls);
    }

    private static async Task SampleAsync(bool server)
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(server);
        ServiceProvider process = host.Process();
        await host.ConnectAsync(
            process,
            [.. Enumerable.Range(0, 150).Select(n => "old" + n)]
        );
        // Written now, and so newer than each of them.
        for (int n = 0; n < 2; n++)
        {
            await host.ConnectAsync(process, "new" + n, Google, "new" + n);
            await host.DisconnectAsync(process, "new" + n);
        }
        host.Protector.Fails = scope =>
            scope.Contains("revocation") ? new CryptographicException() : null;

        RecoveryStepResult result = await RunAsync(process, Keys, new());

        Assert.Equal(98, result.Counts["readable"]);
        Assert.Equal(2, result.Counts["unreadable"]);
    }

    private static async Task AttemptsAsync(bool server)
    {
        await using Mailboxes host = await Mailboxes.CreateAsync(server);
        await host.Fixture.SeedAsync();
        var broken = new FakeStep("broken", RecoveryStage.Product)
        {
            Work = (_, _) => throw new TimeoutException(),
        };
        void More(IServiceCollection services)
        {
            services.RemoveErasure();
            services
                .AddSingleton<IRecoveryStep>(broken)
                .AddSingleton<IRecoveryStep>(new FakeErasure());
        }
        ServiceProvider blind = host.Process(More, configure: options =>
            options.WithoutHistory = true
        );
        await host.FillAsync(blind);
        string[] before = await host.RowsAsync();

        RecoveryReport first = await blind.RunAsync(RecoveryFixture.Request());

        Assert.False(first.Succeeded);
        Assert.Equal(before, await host.RowsAsync());
        Assert.Contains(Notice, first.ToText());
        Assert.Contains(Lost, first.ToText());
        Assert.Contains(Erased, first.ToText());
        Assert.Contains(
            Step
                + ": Done (ended 0, ended before 1, kept google-mail 4, kept microsoft-mail 1, unknown 0, unreadable 0, waiting for revocation 1)",
            first.ToText()
        );

        broken.Work = null;
        ServiceProvider repaired = host.Process(
            More,
            history: new FakeHistory(Since)
        );
        RecoveryReport second = await repaired.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.True(second.Succeeded, second.ToText());
        Assert.Equal(["Gone", "ended", "stays"], await host.GrantsAsync());
        Assert.DoesNotContain(Notice, second.ToText());
        Assert.DoesNotContain(Erased, second.ToText());
        Assert.Contains(Lost, second.ToText());
        Assert.Empty(host.World.Calls);
        await repaired.StartAsync();
    }

    private static async Task<RecoveryStepResult> RunAsync(
        ServiceProvider process,
        string name,
        FakeRecoveryContext context
    )
    {
        await using AsyncServiceScope scope = process.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetServices<IRecoveryStep>()
            .Single(step => step.Name == name)
            .RunAsync(context, default);
    }

    private static Task PassAsync(ServiceProvider process) =>
        process
            .GetRequiredService<MailboxGrantPass>()
            .RunAsync(
                process.GetRequiredService<MailboxGrantDatabases>().Account,
                default
            );

    // The database of a host that connects mailboxes, with the row of the
    // recovery in the same one.
    private sealed class Mailboxes : IAsyncDisposable
    {
        private static readonly AuthenticationSubject Person = new(
            "cloud",
            TestUserIds.Of("ada")
        );
        private static readonly DateTimeOffset Given =
            RecoveryFixture.RestorePoint.AddDays(-1);

        public static string PersonKey { get; } =
            InboxRealtimeGroups.SubjectKey(Person);

        public required RecoveryFixture Fixture { get; init; }

        public OutsideWorld World { get; } = new();

        public LostKeys Protector { get; } = new();

        public static async Task<Mailboxes> CreateAsync(bool server)
        {
            var host = new Mailboxes
            {
                Fixture = await RecoveryFixture.CreateAsync(server),
            };
            await using MailboxDb context = host.Open();
            await context
                .Database.GetService<IRelationalDatabaseCreator>()
                .CreateTablesAsync();
            return host;
        }

        public MailboxDb Open()
        {
            var options = new DbContextOptionsBuilder<MailboxDb>();
            Fixture.Use(options);
            return new(options.Options);
        }

        public ServiceProvider Process(
            Action<IServiceCollection>? more = null,
            bool router = false,
            Action<RecoveryOptions>? configure = null,
            IRecoveryHistory? history = null
        )
        {
            IServiceCollection services = Fixture
                .Services([], configure, history)
                .AddDbContextFactory<MailboxDb>(Fixture.Use)
                .AddSingleton<ISecretProtector>(Protector)
                .AddSingleton<IProviderTokenRevocation>(World)
                .AddSingleton<IMailboxGrantRenewal, NoRenewal>()
                .AddTasselliMailboxGrants<MailboxDb>(options =>
                    options.RenewIdleAfter = null
                );
            if (router)
            {
                services.AddTasselliSingleTenantDatabase<MailboxDb>();
            }
            more?.Invoke(services);
            return Fixture.Build(services);
        }

        // Five live consents, two of which differ only in case, one that ended
        // before the restore point, and one that waits for its revocation.
        public async Task FillAsync(
            ServiceProvider process,
            short? index = null
        )
        {
            foreach (string id in new[] { "gone", "Gone", "stays", "small" })
            {
                await ConnectAsync(process, id, Google, id, index);
            }
            await ConnectAsync(process, "office", Microsoft, "office", index);
            await ConnectAsync(process, "ended", Google, "ended", index);
            IMailboxGrantStore store =
                process.GetRequiredService<IMailboxGrantStore>();
            Assert.True(
                await store.TryEndAsync(
                    (await store.FindAsync("ended", index, default))!,
                    Given,
                    default
                )
            );
            await ConnectAsync(process, "before", Google, "before", index);
            await DisconnectAsync(process, "before");
        }

        // With keep, the waiting revocations of the account stay, as when the
        // two were committed in the other order.
        public async Task ConnectAsync(
            ServiceProvider process,
            string id,
            string provider,
            string account,
            short? index = null,
            bool keep = false
        )
        {
            await using MailboxDb context = Open();
            await using AsyncServiceScope scope = process.CreateAsyncScope();
            MailboxRevocationRecord[] waiting = await context
                .Set<MailboxRevocationRecord>()
                .AsNoTracking()
                .ToArrayAsync();
            await scope
                .ServiceProvider.GetRequiredService<IMailboxGrantWriter>()
                .SaveAsync(Consent(id, provider, account, index), context);
            await context.SaveChangesAsync();
            if (keep)
            {
                context.ChangeTracker.Clear();
                string[] left =
                [
                    .. (await RevocationsAsync()).Select(row =>
                        row.ConnectionId
                    ),
                ];
                context.AddRange(
                    waiting.Where(row => !left.Contains(row.ConnectionId))
                );
                await context.SaveChangesAsync();
            }
        }

        public async Task ConnectAsync(ServiceProvider process, string[] ids)
        {
            await using MailboxDb context = Open();
            IMailboxGrantWriter writer =
                process.GetRequiredService<IMailboxGrantWriter>();
            foreach (string id in ids)
            {
                await writer.SaveAsync(Consent(id, Google, id, null), context);
            }
            await context.SaveChangesAsync();
        }

        public async Task DisconnectAsync(ServiceProvider process, string id)
        {
            await using MailboxDb context = Open();
            Assert.True(
                await process
                    .GetRequiredService<IMailboxGrantWriter>()
                    .DisconnectAsync(id, context)
            );
            await context.SaveChangesAsync();
        }

        public Task<MailboxGrant?> GrantAsync(
            ServiceProvider process,
            string id
        ) =>
            process
                .GetRequiredService<IMailboxGrantStore>()
                .FindAsync(id, null, default);

        public async Task<string[]> GrantsAsync()
        {
            await using MailboxDb context = Open();
            string[] ids = await context
                .Set<MailboxGrantRecord>()
                .Where(row => row.KeyHash != MailboxGrantKey.RowKey)
                .Select(row => row.ConnectionId)
                .ToArrayAsync();
            return [.. ids.Order(StringComparer.Ordinal)];
        }

        public async Task<MailboxRevocationRecord[]> RevocationsAsync()
        {
            await using MailboxDb context = Open();
            MailboxRevocationRecord[] rows = await context
                .Set<MailboxRevocationRecord>()
                .AsNoTracking()
                .ToArrayAsync();
            return
            [
                .. rows.OrderBy(
                    row => row.ConnectionId,
                    StringComparer.Ordinal
                ),
            ];
        }

        // Both tables, every value.
        public async Task<string[]> RowsAsync()
        {
            await using MailboxDb context = Open();
            MailboxGrantRecord[] grants = await context
                .Set<MailboxGrantRecord>()
                .AsNoTracking()
                .ToArrayAsync();
            return
            [
                .. grants
                    .Select(row => JsonSerializer.Serialize(row))
                    .Order(StringComparer.Ordinal),
                .. (await RevocationsAsync()).Select(row =>
                    JsonSerializer.Serialize(row)
                ),
            ];
        }

        public static ProviderAccountKey Account(
            string provider,
            string subject
        ) =>
            new(
                provider,
                provider == Google
                    ? "https://accounts.google.com"
                    : "https://login.microsoftonline.com/0f0f0f0f-0000-4000-8000-000000000001/v2.0",
                subject
            );

        public async ValueTask DisposeAsync()
        {
            await Fixture.DisposeAsync();
            World.Dispose();
        }

        // Large messages, a client id and a token that say which mailbox.
        private MailboxConsent Consent(
            string id,
            string provider,
            string account,
            short? index
        )
        {
            ProviderAccountKey key = Account(provider, account);
            return new(
                id,
                index,
                1,
                Person,
                key,
                provider == Google
                    ? MailProvider.Gmail
                    : MailProvider.MicrosoftGraph,
                "mailbox",
                "ada@example.test",
                MailCapability.Send,
                // Begun after the revocation that keep leaves in place.
                Fixture.Clock.GetUtcNow(),
                new(
                    id,
                    index,
                    Given.UtcTicks,
                    provider,
                    PersonKey,
                    MailCapability.Send,
                    true,
                    Given,
                    null,
                    MailboxGrantSeal.Protect(
                        Protector,
                        MailboxGrantSeal.Grant(id, index),
                        new(key, id, ["openid"], "token of " + id)
                    )
                )
            );
        }
    }

    private sealed class WarningLines : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Lines { get; } = [];

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) =>
            logLevel == LogLevel.Warning;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            string line = formatter(state, exception);
            if (
                IsEnabled(logLevel)
                && line.Contains("mailbox", StringComparison.Ordinal)
            )
            {
                Lines.Enqueue(line);
            }
        }

        public void Dispose() { }
    }

    private sealed class LostKeys : ISecretProtector
    {
        private readonly DataProtectionSecretProtector _inner = new(
            new EphemeralDataProtectionProvider()
        );

        // By the purposes of the scope, with a comma between them.
        public Func<string, Exception?>? Fails { get; set; }

        public int Reads { get; set; }

        public string Protect(SecretProtectionScope scope, string plaintext) =>
            _inner.Protect(scope, plaintext);

        public string Unprotect(SecretProtectionScope scope, string ciphertext)
        {
            Reads++;
            return Fails?.Invoke(string.Join(',', scope.Purposes)) is { } error
                ? throw error
                : _inner.Unprotect(scope, ciphertext);
        }
    }
}

internal sealed class MailboxDb(DbContextOptions<MailboxDb> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliMailboxGrants();
        modelBuilder.ApplyConfiguration(new MailOutboxConfiguration());
    }
}
