using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// The pass over the stored consents (RFC 0022): due revocations, unused
// consents, finished rows.
public sealed class MailboxGrantPassTests
{
    private static readonly TimeSpan Due = TimeSpan.FromMinutes(15);

    [Fact]
    public Task SqliteEveryOutcomeEndsTheRowAndIsReported() =>
        OutcomesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresEveryOutcomeEndsTheRowAndIsReported() =>
        OutcomesAsync(true);

    [Fact]
    public Task SqliteARefusedRevocationIsAbandonedAfterAboutADay() =>
        AbandonedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARefusedRevocationIsAbandonedAfterAboutADay() =>
        AbandonedAsync(true);

    [Fact]
    public Task SqliteTheClaimOfADeadNodeCountsAsACall() =>
        DeadNodeAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheClaimOfADeadNodeCountsAsACall() =>
        DeadNodeAsync(true);

    [Fact]
    public Task SqliteACallWithoutAnAnswerCountsUntilTheEndOfItsClaim() =>
        UnansweredAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresACallWithoutAnAnswerCountsUntilTheEndOfItsClaim() =>
        UnansweredAsync(true);

    [Fact]
    public Task SqliteTwoNodesCallOnceForEachRow() => TwoNodesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTwoNodesCallOnceForEachRow() => TwoNodesAsync(true);

    [Fact]
    public Task SqliteOnlyUnusedConsentsOfLiveMailboxesAreRenewed() =>
        IdleAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOnlyUnusedConsentsOfLiveMailboxesAreRenewed() =>
        IdleAsync(true);

    [Fact]
    public Task SqliteTheWorkerGoesThroughEveryTenant() => WorkerAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheWorkerGoesThroughEveryTenant() => WorkerAsync(true);

    [Fact]
    public async Task AnObserverThatFailsTakesTheMarkBack()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await WaitingAsync(f, node, "a");
        f.Observer.Failure = () => new InvalidCastException();

        await node.PassAsync();
        Assert.Empty(await f.NotesAsync());
        MailboxRevocationRecord row = Assert.Single(await f.RevocationsAsync());
        Assert.Null(row.FinishedUtcTicks);
        Assert.NotNull(row.ProtectedPayload);

        // The claim runs out, and the repeated call finds nothing to end.
        await node.PassAsync();
        Assert.Single(f.Revocation.Calls);
        f.Observer.Failure = null;
        f.Revocation.Result = new(
            ProviderTokenRevocationOutcome.AlreadyInvalid
        );
        f.Clock.Advance(MailboxGrantPass.Claim);
        await node.PassAsync();
        Assert.Equal(2, f.Revocation.Calls.Count);
        Assert.Equal(["a  google-mail Revoked"], await f.NotesAsync());
    }

    [Fact]
    public async Task ACallThatIsCutOffCountsUntilTheEndOfTheClaim()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        var timers = new StepClock();
        await using MailboxGrantFixture.Node node = f.Start(
            clock: new Clocks(f.Clock, timers)
        );
        await WaitingAsync(f, node, "a");
        var never = new TaskCompletionSource();
        f.Revocation.During = _ =>
        {
            // It does not look at its token.
            timers.Advance(MailboxGrantPass.CallLimit);
            return never.Task;
        };

        long until = (f.Clock.Now + MailboxGrantPass.Claim).UtcTicks;
        await node.PassAsync();

        MailboxRevocationRecord row = Assert.Single(await f.RevocationsAsync());
        Assert.Equal(1, row.Attempts);
        Assert.Equal(until, row.LastCallUtcTicks);
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        await Assert.ThrowsAsync<MailboxConsentConflictException>(() =>
            node.ConnectAsync(f.Consent("b", "account-a"))
        );
        f.Clock.Advance(TimeSpan.FromMinutes(1.1));
        await node.ConnectAsync(f.Consent("b", "account-a"));
        never.SetResult();
    }

    [Fact]
    public async Task ACallThatCannotStartInTimeIsNotMade()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await WaitingAsync(f, node, "a");
        f.Protector.OnRead = () =>
            f.Clock.Advance(
                MailboxGrantPass.CallWithin + TimeSpan.FromSeconds(1)
            );
        await node.PassAsync();
        Assert.Empty(f.Revocation.Calls);
        await FreeAsync();

        // Nor when the keys cannot be reached, which is no try.
        f.Protector.OnRead = () => throw new TimeoutException();
        await node.PassAsync();
        Assert.Empty(f.Revocation.Calls);
        await FreeAsync();

        f.Protector.OnRead = null;
        await node.PassAsync();
        Assert.Single(f.Revocation.Calls);

        async Task FreeAsync()
        {
            MailboxRevocationRecord row = Assert.Single(
                await f.RevocationsAsync()
            );
            Assert.Null(row.ClaimedUntilUtcTicks);
            Assert.Null(row.LastCallUtcTicks);
            Assert.Equal(0, row.Attempts);
            Assert.NotNull(row.ProtectedPayload);
        }
    }

    [Fact]
    public async Task ATokenNobodyCanReadIsGivenUpAfterTheLastTry()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await WaitingAsync(f, node, "a");
        // Copied from another row.
        await f.EditAsync<MailboxRevocationRecord>(
            row => row.ProtectedPayload = "damaged",
            row => row.ConnectionId == "a"
        );
        await node.PassAsync();
        MailboxRevocationRecord row = Assert.Single(await f.RevocationsAsync());
        Assert.Equal(1, row.Attempts);
        Assert.Null(row.LastCallUtcTicks);
        Assert.NotNull(row.ProtectedPayload);
        await f.EditAsync<MailboxRevocationRecord>(
            value => value.Attempts = MailboxGrantPass.MaximumAttempts - 1,
            value => value.ConnectionId == "a"
        );
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        await node.PassAsync();
        Assert.Empty(f.Revocation.Calls);
        Assert.Equal(
            ["a  google-mail RevocationAbandoned"],
            await f.NotesAsync()
        );
    }

    [Fact]
    public async Task ManyRowsAreDoneInOnePass()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            for (int index = 0; index < 205; index++)
            {
                await node.Writer.SaveAsync(
                    f.Consent("box-" + index, "account-" + index),
                    context
                );
            }
            await context.SaveChangesAsync();
        }
        f.Clock.Advance(TimeSpan.FromDays(31));
        await node.PassAsync();
        Assert.Equal(
            205,
            f.Renewal.Grants.Select(grant => grant.ConnectionId)
                .Distinct()
                .Count()
        );
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            for (int index = 0; index < 205; index++)
            {
                await node.Writer.DisconnectAsync("box-" + index, context);
            }
            await context.SaveChangesAsync();
        }
        f.Clock.Advance(Due);
        await node.PassAsync();
        Assert.Equal(205, f.Revocation.Calls.Count);
        f.Clock.Advance(Due);
        await node.PassAsync();
        Assert.Empty(await f.RevocationsAsync());
        Assert.Equal(205, f.Revocation.Calls.Count);
    }

    [Fact]
    public async Task ARenewalThatFailsIsLeftAloneForLongerEachTime()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a", "account-a"));
        f.Renewal.Failure = _ => new MailSubmissionException(
            MailFailure.InvalidConfiguration
        );
        f.Clock.Advance(TimeSpan.FromDays(30));
        await node.PassAsync();
        int tries = 1;
        foreach (int hours in new[] { 1, 2, 4, 8, 16, 24, 24 })
        {
            f.Clock.Advance(TimeSpan.FromHours(hours) - TimeSpan.FromTicks(1));
            await node.PassAsync();
            Assert.Equal(tries, f.Renewal.Grants.Count);
            f.Clock.Advance(TimeSpan.FromTicks(1));
            await node.PassAsync();
            Assert.Equal(++tries, f.Renewal.Grants.Count);
        }
        Assert.Contains(
            nameof(MailFailure.InvalidConfiguration),
            Assert.Single(f.Log.Warnings),
            StringComparison.Ordinal
        );

        // Neither another consent nor a revocation waits with it.
        await node.ConnectAsync(f.Consent("b", "account-b"));
        await node.DisconnectAsync("b");
        await node.ConnectAsync(f.Consent("c", "account-c"));
        await f.EditAsync<MailboxGrantRecord>(
            row => row.RenewedUtcTicks = 0,
            row => row.ConnectionId == "c"
        );
        f.Clock.Advance(Due);
        await node.PassAsync();
        Assert.Single(f.Revocation.Calls);
        Assert.Equal("c", f.Renewal.Grants.Last().ConnectionId);
        Assert.Equal(++tries, f.Renewal.Grants.Count);

        // A new consent starts from the beginning.
        await node.ConnectAsync(f.Consent("a", "account-a"));
        f.Clock.Advance(TimeSpan.FromDays(30));
        f.Renewal.Grants.Clear();
        f.Log.Warnings.Clear();
        await node.PassAsync();
        f.Clock.Advance(TimeSpan.FromHours(1));
        await node.PassAsync();
        Assert.Equal(
            2,
            f.Renewal.Grants.Count(grant => grant.ConnectionId == "a")
        );
        Assert.Single(f.Log.Warnings);
    }

    [Fact]
    public async Task ARenewalThatCannotBeStoredIsLeftAloneToo()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a", "account-a"));
        f.Clock.Advance(TimeSpan.FromDays(30));
        // The played renewal answers and stores nothing.
        await node.PassAsync();
        await node.PassAsync();
        Assert.Single(f.Renewal.Grants);
        Assert.Empty(f.Log.Warnings);

        // The first failure is still told, also after it.
        f.Renewal.Failure = _ => new InvalidCastException();
        f.Clock.Advance(TimeSpan.FromHours(1));
        await node.PassAsync();
        await node.PassAsync();
        Assert.Equal(2, f.Renewal.Grants.Count);
        Assert.Single(f.Log.Warnings);
    }

    // A mailbox that the host disabled without a disconnect.
    [Fact]
    public async Task AnUnusedMailboxTheHostDoesNotKnowIsLeftAloneInSilence()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("gone"));
        f.Authority.Gone.Add("gone");
        f.Clock.Advance(TimeSpan.FromDays(30));

        await node.PassAsync();
        await node.PassAsync();

        Assert.Single(f.Authority.Asked);
        Assert.Empty(f.Log.Warnings);
        f.Authority.Gone.Clear();
        f.Clock.Advance(TimeSpan.FromHours(1));
        await node.PassAsync();
        Assert.Single(f.Renewal.Grants);
    }

    // The renewal has logged the end itself, and no later try follows.
    [Fact]
    public async Task ARenewalThatFindsTheEndPromisesNoOtherTry()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a"));
        f.Clock.Advance(TimeSpan.FromDays(30));
        f.Renewal.Failure = _ => new MailSubmissionException(
            MailFailure.AuthenticationRequired
        );

        await node.PassAsync();

        Assert.Single(f.Renewal.Grants);
        Assert.Empty(f.Log.Warnings);
    }

    // Those of one pass end after five minutes and the renewals still run. An
    // erasure goes through all of them.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ManySlowRevocationsLeaveTimeForTheRenewals(bool erasure)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(
            f.Consent("idle", "account-idle", person: MailboxGrantFixture.Bob)
        );
        f.Clock.Advance(TimeSpan.FromDays(30));
        for (int index = 0; index < 5; index++)
        {
            await WaitingAsync(f, node, "box-" + index);
        }
        f.Revocation.During = _ =>
        {
            f.Clock.Advance(TimeSpan.FromMinutes(2));
            return Task.CompletedTask;
        };
        if (erasure)
        {
            await node.EraseAsync(MailboxGrantFixture.Ada);
            Assert.Equal(5, f.Revocation.Calls.Count);
            return;
        }
        await node.PassAsync();
        Assert.Equal(3, f.Revocation.Calls.Count);
        Assert.Single(f.Renewal.Grants);
        await node.PassAsync();
        Assert.Equal(5, f.Revocation.Tokens.Distinct().Count());
    }

    [Fact]
    public async Task ManySlowRenewalsLeaveTheRestToTheNextPass()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        for (int index = 0; index < 5; index++)
        {
            await node.ConnectAsync(f.Consent("box-" + index));
        }
        f.Renewal.Failure = _ =>
        {
            f.Clock.Advance(TimeSpan.FromMinutes(2));
            return new MailSubmissionException(MailFailure.Unavailable);
        };
        f.Clock.Advance(TimeSpan.FromDays(30));
        await node.PassAsync();
        Assert.Equal(3, f.Renewal.Grants.Count);
        await node.PassAsync();
        Assert.Equal(
            5,
            f.Renewal.Grants.Select(grant => grant.ConnectionId)
                .Distinct()
                .Count()
        );
        Assert.Equal(5, f.Renewal.Grants.Count);
    }

    [Fact]
    public async Task TheWorkerRunsAPassWhenTheHostStarts()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await WaitingAsync(f, node, "a");
        var called = new TaskCompletionSource();
        f.Revocation.During = _ =>
        {
            called.SetResult();
            return Task.CompletedTask;
        };
        await node.Worker.StartAsync(default);
        await called.Task.WaitAsync(TimeSpan.FromSeconds(60));
        await node.Worker.StopAsync(default);
    }

    [Theory]
    [InlineData("nothing", null)]
    [InlineData("protector", "ISecretProtector")]
    [InlineData("revocation", "AddTasselliMailboxProviders")]
    [InlineData("renewal", "AddTasselliMailboxProviders")]
    [InlineData("authority", "IMailConnectionAuthority")]
    [InlineData("authority, no renewals", null)]
    [InlineData("factory", "IDbContextFactory")]
    [InlineData("tables", "ApplyTasselliMailboxGrants")]
    [InlineData("hours", "RenewIdleAfter")]
    [InlineData("years", "RenewIdleAfter")]
    public async Task AHostThatLacksSomethingDoesNotStart(
        string missing,
        string? named
    )
    {
        await using var f = new MailboxGrantFixture(false);
        var services = new ServiceCollection();
        services.AddLogging();
        Add<ISecretProtector>("protector", f.Protector);
        Add<IProviderTokenRevocation>("revocation", f.Revocation);
        Add<IMailboxGrantRenewal>("renewal", f.Renewal);
        Add<IMailConnectionAuthority>("authority", f.Authority);
        Add<IDbContextFactory<MailboxGrantContext>>("factory", f);
        services.AddDbContextFactory<EmptyContext>(options =>
            options.UseSqlite("Data Source=:memory:")
        );
        void Configure(MailboxGrantStoreOptions options) =>
            options.RenewIdleAfter = missing switch
            {
                "authority, no renewals" => null,
                "hours" => TimeSpan.FromHours(23),
                "years" => TimeSpan.FromDays(366),
                _ => options.RenewIdleAfter,
            };
        if (missing == "tables")
        {
            services.AddTasselliMailboxGrants<EmptyContext>(Configure);
        }
        else
        {
            services.AddTasselliMailboxGrants<MailboxGrantContext>(Configure);
        }
        await using ServiceProvider provider = services.BuildServiceProvider();
        IStartupValidator start =
            provider.GetRequiredService<IStartupValidator>();
        if (named is null)
        {
            start.Validate();
            return;
        }
        Assert.Contains(
            named,
            Assert
                .Throws<OptionsValidationException>(() => start.Validate())
                .Message,
            StringComparison.Ordinal
        );

        void Add<T>(string name, T service)
            where T : class
        {
            if (!missing.StartsWith(name, StringComparison.Ordinal))
            {
                services.AddSingleton(service);
            }
        }
    }

    // An authority that looks at the capability returns no mailbox for one it
    // does not have, and its consent would run out.
    [Fact]
    public async Task SqliteAnIdleConsentIsAskedForWithACapabilityItHas()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        MailCapability[] all =
        [
            MailCapability.Send,
            MailCapability.Read,
            MailCapability.ListFolders,
            MailCapability.Send | MailCapability.Read,
        ];
        foreach (MailCapability capabilities in all)
        {
            string id = "box-" + (int)capabilities;
            await node.ConnectAsync(
                f.Consent(
                    id,
                    "account-" + id,
                    provider: MailboxGrantFixture.Microsoft,
                    capabilities: capabilities
                )
            );
            Assert.Equal(
                capabilities,
                (await node.Store.FindAsync(id, null, default))!.Capabilities
            );
        }
        f.Clock.Advance(TimeSpan.FromDays(31));

        await node.PassAsync();

        Assert.Equal(
            [
                ("box-1", MailCapability.Send),
                ("box-2", MailCapability.Read),
                ("box-3", MailCapability.Send),
                ("box-8", MailCapability.ListFolders),
            ],
            f.Authority.Asked.Select(asked => (asked.Item1, asked.Item3))
                .OrderBy(asked => asked.Item1, StringComparer.Ordinal)
        );
        Assert.Equal(4, f.Renewal.Grants.Count);
    }

    [Fact]
    public async Task SqliteAConsentStaysAliveWhileTheHostOnlyReads()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(
            f.Consent(
                "both",
                provider: MailboxGrantFixture.Microsoft,
                capabilities: MailCapability.Send | MailCapability.Read
            )
        );
        await node.ConnectAsync(
            f.Consent(
                "send",
                "account-2",
                provider: MailboxGrantFixture.Microsoft
            )
        );
        f.Authority.Off = MailCapability.Send;
        f.Clock.Advance(TimeSpan.FromDays(31));

        await node.PassAsync();

        Assert.Equal("both", Assert.Single(f.Renewal.Grants).ConnectionId);
    }

    // A consent of an account of its own, disconnected and due.
    private static async Task WaitingAsync(
        MailboxGrantFixture f,
        MailboxGrantFixture.Node node,
        string id,
        string provider = MailboxGrantFixture.Google,
        short? index = null
    )
    {
        await node.ConnectAsync(
            f.Consent(id, "account-" + id, provider, index: index, token: id)
        );
        await node.DisconnectAsync(id, index: index);
        f.Clock.Advance(Due);
    }

    private static async Task OutcomesAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        foreach (
            (
                string id,
                ProviderTokenRevocationOutcome outcome,
                MailboxGrantOutcome told
            ) in new[]
            {
                (
                    "a",
                    ProviderTokenRevocationOutcome.Revoked,
                    MailboxGrantOutcome.Revoked
                ),
                (
                    "b",
                    ProviderTokenRevocationOutcome.AlreadyInvalid,
                    MailboxGrantOutcome.Revoked
                ),
                (
                    "c",
                    ProviderTokenRevocationOutcome.Unsupported,
                    MailboxGrantOutcome.RevocationUnsupported
                ),
            }
        )
        {
            await node.ConnectAsync(f.Consent(id, "account-" + id, token: id));
            await node.DisconnectAsync(id);
            f.Revocation.Result = new(outcome);
            f.Clock.Advance(Due - TimeSpan.FromTicks(1));
            await node.PassAsync();
            Assert.DoesNotContain(id, f.Revocation.Tokens);
            f.Clock.Advance(TimeSpan.FromTicks(1));
            await node.PassAsync();
            Assert.Contains(id, f.Revocation.Tokens);
            Assert.Contains($"{id}  google-mail {told}", await f.NotesAsync());
            MailboxRevocationRecord row = (await f.RevocationsAsync()).Single(
                value => value.ConnectionId == id
            );
            Assert.Equal(f.Clock.Now.UtcTicks, row.FinishedUtcTicks);
            Assert.Equal(f.Clock.Now.UtcTicks, row.LastCallUtcTicks);
            Assert.Null(row.ClaimedUntilUtcTicks);
            Assert.Null(row.ProtectedPayload);
            Assert.Null(row.SubjectKey);
            Assert.NotNull(row.AccountHash);
        }
        // One call for each, and the last row goes after its 15 minutes.
        Assert.Equal(3, f.Revocation.Calls.Count);
        f.Clock.Advance(Due - TimeSpan.FromTicks(1));
        await node.PassAsync();
        Assert.Equal(
            "c",
            Assert.Single(await f.RevocationsAsync()).ConnectionId
        );
        f.Clock.Advance(TimeSpan.FromTicks(1));
        await node.PassAsync();
        Assert.Empty(await f.RevocationsAsync());

        // Microsoft has nothing to end, so its row does not wait.
        await node.ConnectAsync(
            f.Consent("m", provider: MailboxGrantFixture.Microsoft)
        );
        await node.DisconnectAsync("m");
        await node.PassAsync();
        Assert.Contains(
            "m  microsoft-mail RevocationUnsupported",
            await f.NotesAsync()
        );
        Assert.Equal(4, f.Revocation.Calls.Count);
        Assert.Equal(4, (await f.NotesAsync()).Length);
    }

    private static async Task AbandonedAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        await WaitingAsync(f, node, "a");
        DateTimeOffset first = f.Clock.Now;
        for (int tries = 1; ; tries++)
        {
            f.Revocation.Result = new(
                tries % 2 == 0
                    ? ProviderTokenRevocationOutcome.Rejected
                    : ProviderTokenRevocationOutcome.Unavailable
            )
            {
                // Longer than the delay of the third try, and capped.
                RetryAfter = tries switch
                {
                    3 => TimeSpan.FromHours(1),
                    4 => TimeSpan.FromDays(30),
                    _ => null,
                },
            };
            await node.PassAsync();
            Assert.Equal(tries, f.Revocation.Calls.Count);
            MailboxRevocationRecord row = Assert.Single(
                await f.RevocationsAsync()
            );
            Assert.Equal(tries, row.Attempts);
            Assert.Null(row.ClaimedUntilUtcTicks);
            // Unavailable can be a timeout: such a call may still arrive, also
            // when the second try, a minute later, was answered.
            DateTimeOffset called = tries switch
            {
                2 => first + MailboxGrantPass.Claim,
                _ when tries % 2 == 0 => f.Clock.Now,
                _ => f.Clock.Now + MailboxGrantPass.Claim,
            };
            Assert.Equal(called.UtcTicks, row.LastCallUtcTicks);
            if (tries == 12)
            {
                Assert.NotNull(row.FinishedUtcTicks);
                Assert.Null(row.ProtectedPayload);
                break;
            }
            Assert.Null(row.FinishedUtcTicks);
            var wait = TimeSpan.FromTicks(
                row.NextAttemptUtcTicks - f.Clock.Now.UtcTicks
            );
            Assert.Equal(
                tries switch
                {
                    1 => TimeSpan.FromMinutes(1),
                    2 => TimeSpan.FromMinutes(2),
                    3 => TimeSpan.FromHours(1),
                    4 => TimeSpan.FromDays(1),
                    5 => TimeSpan.FromMinutes(16),
                    9 => TimeSpan.FromMinutes(256),
                    10 or 11 => TimeSpan.FromHours(6),
                    _ => wait,
                },
                wait
            );
            // Not a moment earlier.
            f.Clock.Advance(wait - TimeSpan.FromTicks(1));
            await node.PassAsync();
            Assert.Equal(tries, f.Revocation.Calls.Count);
            f.Clock.Advance(TimeSpan.FromTicks(1));
        }
        Assert.InRange(
            f.Clock.Now - first,
            TimeSpan.FromHours(20),
            TimeSpan.FromHours(47)
        );
        Assert.Equal(
            ["a  google-mail RevocationAbandoned"],
            await f.NotesAsync()
        );
    }

    private static async Task DeadNodeAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node dead = f.Start();
        await using MailboxGrantFixture.Node node = f.Start();
        await WaitingAsync(f, dead, "a");
        using var stop = new CancellationTokenSource();
        f.Revocation.During = async token =>
        {
            await stop.CancelAsync();
            await Task.Delay(Timeout.Infinite, token);
        };
        DateTimeOffset end = f.Clock.Now + MailboxGrantPass.Claim;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            dead.PassAsync(null, stop.Token)
        );
        f.Revocation.During = null;

        // Its claim holds: no second call, and no new consent of the account.
        await node.PassAsync();
        Assert.Single(f.Revocation.Calls);
        await ConflictAsync(f.Clock.Now);
        f.Clock.Now = end;
        await ConflictAsync(end.AddSeconds(-1));
        await ConflictAsync(end);

        // The next node takes the row over and gives it back without a call.
        // The end of the first claim is still the time of a call.
        f.Protector.OnRead = () => throw new TimeoutException();
        await node.PassAsync();
        f.Protector.OnRead = null;
        MailboxRevocationRecord row = Assert.Single(await f.RevocationsAsync());
        Assert.Null(row.ClaimedUntilUtcTicks);
        Assert.Equal(end.UtcTicks, row.LastCallUtcTicks);
        await ConflictAsync(end);

        f.Clock.Advance(TimeSpan.FromSeconds(1));
        await node.ConnectAsync(f.Consent("b", "account-a"));
        await node.PassAsync();
        Assert.Single(f.Revocation.Calls);

        async Task ConflictAsync(DateTimeOffset started) =>
            await Assert.ThrowsAsync<MailboxConsentConflictException>(() =>
                node.ConnectAsync(f.Consent("b", "account-a", started: started))
            );
    }

    private static async Task UnansweredAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        await WaitingAsync(f, node, "a");
        f.Revocation.Result = new(ProviderTokenRevocationOutcome.Unavailable);
        DateTimeOffset end = f.Clock.Now + MailboxGrantPass.Claim;
        await node.PassAsync();
        await ConflictAsync();

        // The next try is answered while the first may still arrive.
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        f.Revocation.Result = new(ProviderTokenRevocationOutcome.Revoked);
        await node.PassAsync();
        Assert.Equal(2, f.Revocation.Calls.Count);
        f.Clock.Advance(TimeSpan.FromSeconds(1));
        await ConflictAsync();
        f.Clock.Now = end;
        await ConflictAsync();

        // The row stays for 15 minutes after that, not after the mark.
        DateTimeOffset early = f.Clock.Now;
        f.Clock.Advance(Due - TimeSpan.FromTicks(1));
        await node.PassAsync();
        await ConflictAsync(early);
        f.Clock.Advance(TimeSpan.FromTicks(1));
        await node.PassAsync();
        Assert.Empty(await f.RevocationsAsync());
        await node.ConnectAsync(f.Consent("b", "account-a"));

        async Task ConflictAsync(DateTimeOffset? started = null) =>
            await Assert.ThrowsAsync<MailboxConsentConflictException>(() =>
                node.ConnectAsync(f.Consent("b", "account-a", started: started))
            );
    }

    private static async Task TwoNodesAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node one = f.Start();
        await using MailboxGrantFixture.Node two = f.Start();
        for (int index = 0; index < 12; index++)
        {
            await WaitingAsync(f, one, "box-" + index);
        }
        // Both nodes have read the page before the first call returns.
        int waiting = 0;
        var both = new TaskCompletionSource();
        f.Revocation.During = async token =>
        {
            if (Interlocked.Increment(ref waiting) == 2)
            {
                both.SetResult();
            }
            await both.Task.WaitAsync(TimeSpan.FromSeconds(60), token);
        };
        await Task.WhenAll(
            Task.Run(() => one.PassAsync()),
            Task.Run(() => two.PassAsync())
        );
        Assert.Equal(12, f.Revocation.Calls.Count);
        Assert.Equal(12, f.Revocation.Tokens.Distinct().Count());
        Assert.Equal(12, (await f.NotesAsync()).Length);
    }

    private static async Task IdleAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        foreach (string id in new[] { "a", "b", "c", "gone", "ended" })
        {
            await node.ConnectAsync(f.Consent(id, "account-" + id));
        }
        await node.Store.TryEndAsync(
            (await node.Store.FindAsync("ended", null, default))!,
            f.Clock.Now,
            default
        );
        f.Clock.Advance(TimeSpan.FromDays(30) - TimeSpan.FromTicks(1));
        await node.ConnectAsync(f.Consent("fresh", "account-fresh"));
        await node.PassAsync();
        Assert.Empty(f.Authority.Asked);
        f.Clock.Advance(TimeSpan.FromTicks(1));
        f.Authority.Gone.Add("gone");
        f.Renewal.Failure = grant =>
            grant.ConnectionId switch
            {
                "a" => new MailSubmissionException(MailFailure.Unavailable),
                "b" => new InvalidCastException(),
                _ => null,
            };

        await node.PassAsync();

        Assert.Equal(
            ["a", "b", "c"],
            f.Renewal.Grants.Select(grant => grant.ConnectionId).Order()
        );
        Assert.Equal(
            await node.Store.FindAsync("c", null, default),
            f.Renewal.Grants.Single(grant => grant.ConnectionId == "c")
        );
        Assert.Equal(4, f.Authority.Asked.Count);
        Assert.All(f.Authority.Asked, asked =>
        {
            Assert.Null(asked.Item2);
            Assert.Equal(MailCapability.Send, asked.Item3);
        });
        await using MailboxGrantFixture.Node never = f.Start(options =>
            options.RenewIdleAfter = null
        );
        await never.PassAsync();
        Assert.Equal(3, f.Renewal.Grants.Count);
    }

    private static async Task WorkerAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server, tenants: 4);
        await using MailboxGrantFixture.Node node = f.Start();
        foreach (short index in new short[] { 1, 2, 3 })
        {
            await WaitingAsync(f, node, "box-" + index, index: index);
            await node.ConnectAsync(f.Consent("idle", index: index));
        }
        f.Clock.Advance(TimeSpan.FromDays(31));
        f.Unmapped.Add(0);
        f.Router!.Broken.Add(2);
        // Nobody sends for it, but somebody asked for the access to end.
        f.Router.Suspended.Add(3);

        await Task.WhenAll(await node.Worker.Passes!.StartDueAsync(default));

        Assert.Equal(["box-1", "box-3"], f.Revocation.Tokens.Order());
        Assert.Equal(["box-1 1 google-mail Revoked"], await f.NotesAsync(1));
        Assert.Equal(["box-3 3 google-mail Revoked"], await f.NotesAsync(3));
        Assert.Empty(await f.NotesAsync(2));
        Assert.Equal(
            [(short)1, (short)3],
            f.Renewal.Grants.Select(grant => grant.DatabaseIndex!.Value).Order()
        );
        // Every five minutes, and no sooner.
        f.Router.Broken.Clear();
        f.Renewal.Grants.Clear();
        f.Clock.Advance(MailboxGrantWorker.Interval - TimeSpan.FromTicks(1));
        // Only the broken one: that of a context without the tables is no
        // failure.
        await Assert.Single(await node.Worker.Passes.StartDueAsync(default));
        Assert.Equal((short)2, Assert.Single(f.Renewal.Grants).DatabaseIndex);
        f.Clock.Advance(TimeSpan.FromTicks(1));
        Task[] others = [.. await node.Worker.Passes.StartDueAsync(default)];
        Assert.Equal(3, others.Length);
        await Task.WhenAll(others);
        // The played renewal stores nothing, so each is left alone for an hour.
        Assert.Single(f.Renewal.Grants);
        f.Clock.Advance(TimeSpan.FromHours(1) - MailboxGrantWorker.Interval);
        await Task.WhenAll(await node.Worker.Passes.StartDueAsync(default));
        Assert.Equal(
            [(short)1, (short)2, (short)3],
            f.Renewal.Grants.Select(grant => grant.DatabaseIndex!.Value).Order()
        );
        Assert.Equal(3, f.Revocation.Calls.Count);
    }

    // The time of the test, with timers of their own.
    private sealed class Clocks(TimeProvider now, TimeProvider timers)
        : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now.GetUtcNow();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) => timers.CreateTimer(callback, state, dueTime, period);
    }

    private sealed class EmptyContext(DbContextOptions<EmptyContext> options)
        : DbContext(options);
}
