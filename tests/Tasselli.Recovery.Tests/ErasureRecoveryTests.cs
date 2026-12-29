using System.Collections.Immutable;
using System.Reflection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Calendars;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Calendars;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Recovery;

namespace Tasselli.Integrations.Tests;

// The step of the erasures with an eraser that answers what the test says.
// ErasureRecoveryRoundTripTests has the real one.
public sealed class ErasureRecoveryTests
{
    private static readonly TimeSpan Skew = new RecoveryOptions().MaxClockSkew;
    private static readonly TimeSpan Day = TimeSpan.FromDays(1);
    private static readonly TimeSpan TwoMinutes = TimeSpan.FromMinutes(2);

    private static readonly SubjectErasureStoreReport Provider = new(
        ErasureRecovery.ProviderGrants,
        ErasureRecovery.ProviderGrantStore,
        SubjectErasureOutcome.Partial
    )
    {
        Pending = 1,
        RerunAfter = Day,
    };

    private static readonly SubjectErasureStoreReport Mailbox = new(
        ErasureRecovery.MailboxGrants,
        ErasureRecovery.MailboxRevocationStore,
        SubjectErasureOutcome.Partial
    )
    {
        Pending = 1,
        RerunAfter = Day,
    };

    private static readonly SubjectErasureStoreReport Usage = new(
        "tasselli.usage",
        "usage_entries",
        SubjectErasureOutcome.Done
    )
    {
        RerunAfter = TwoMinutes,
    };

    [Fact]
    public async Task Every_request_runs_in_the_order_of_the_history_with_its_own_id()
    {
        using var host = new Host();
        // The second one is the rest of the first: a person with more
        // addresses than a request takes. The last one is a repeated event.
        SubjectErasureRequest one = Person() with
        {
            MailAddresses = ["a@example.invalid"],
        };
        SubjectErasureRequest rest = one with
        {
            MailAddresses = ["b@example.invalid"],
        };
        SubjectErasureRequest two = Person();
        var run = new FakeRecoveryContext
        {
            History =
            [
                new SubjectErased(one),
                new ApiKeyRevoked("key"),
                new SubjectErased(rest),
                new SubjectErased(two),
                new SubjectErased(one),
            ],
        };

        RecoveryStepResult result = await host.RunAsync(run);

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        AssertSame([one, rest, two, one], host.Requests);
        Assert.Equal(2, result.Counts["erased"]);
        Assert.Equal(0, result.Counts["incomplete"]);
        Assert.Empty(host.Step.Incomplete);
        Assert.Empty(host.Clock.Waits);
        // The registry, and each request.
        Assert.Equal(5, run.Continued);
        // No erasure sees what another one left in its scope.
        Assert.Equal(4, host.Scopes.Distinct().Count());
    }

    [Fact]
    public async Task A_run_that_does_not_apply_counts_the_people_and_calls_nothing()
    {
        using var host = new Host();
        SubjectErasureRequest one = Person();

        RecoveryStepResult result = await host.RunAsync(
            new FakeRecoveryContext
            {
                Apply = false,
                History = Events(one, one, Person()),
            }
        );

        Assert.Equal(RecoveryOutcome.WouldChange, result.Outcome);
        Assert.Equal(2, result.Counts["erased"]);
        Assert.Empty(host.Log);
        Assert.Empty(host.Step.Incomplete);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Without_an_erased_person_the_step_is_done_at_once(
        bool noHistory
    )
    {
        using var host = new Host();

        RecoveryStepResult result = await host.RunAsync(
            new FakeRecoveryContext
            {
                NoHistory = noHistory,
                History = noHistory
                    ? Events(Person())
                    : [new ApiKeyRevoked("key")],
            }
        );

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(0, result.Counts["erased"]);
        Assert.Empty(host.Log);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_decoy_registry_is_read_once_before_the_first_erasure(
        bool unreadable
    )
    {
        using var host = new Host
        {
            Refresh = () =>
                unreadable
                    ? throw new InvalidOperationException()
                    : Task.CompletedTask,
        };

        RecoveryStepResult result = await host.RunAsync(
            new FakeRecoveryContext { History = Events(Person(), Person()) }
        );

        // The eraser says whether it can work without the registry.
        Assert.Equal(["refresh", "erase", "erase"], host.Log);
        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
    }

    [Fact]
    public async Task A_host_without_decoys_erases_too()
    {
        using var host = new Host(decoys: false);

        await host.RunAsync(
            new FakeRecoveryContext { History = Events(Person()) }
        );

        Assert.Equal(["erase"], host.Log);
    }

    [Fact]
    public async Task One_wait_serves_every_erasure_that_asks_for_a_second_call()
    {
        using var host = new Host();
        SubjectErasureRequest[] people = [Person(), Person(), Person()];
        host.Answer = (request, call) =>
            call > 1 || request == people[1] ? Completed(request)
            : request == people[0] ? Incomplete(request, Usage)
            : Incomplete(
                request,
                Usage with
                {
                    RerunAfter = TimeSpan.FromMinutes(5),
                }
            );
        DateTimeOffset start = host.Clock.GetUtcNow();
        var run = new FakeRecoveryContext { History = Events(people) };

        RecoveryStepResult result = await host.RunAsync(run);

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(3, result.Counts["erased"]);
        AssertSame([.. people, people[0], people[2]], host.Requests);
        TimeSpan waited = host.Clock.GetUtcNow() - start;
        Assert.InRange(
            waited,
            TimeSpan.FromMinutes(5) + Skew,
            TimeSpan.FromMinutes(6) + Skew
        );
        // The lease was kept while it waited.
        Assert.True(run.Continued > 6 + 5);
    }

    [Fact]
    public async Task A_second_call_that_is_not_enough_is_the_last_one()
    {
        using var host = new Host
        {
            Answer = (request, _) => Incomplete(request, Usage),
        };
        SubjectErasureRequest person = Person();

        RecoveryStepResult result = await host.RunAsync(
            new FakeRecoveryContext { History = Events(person) }
        );

        Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
        Assert.Equal(2, host.Requests.Count);
        Assert.Equal([person.ErasureId], host.Step.Incomplete);
        Assert.Equal(1, result.Counts["incomplete"]);
        Assert.Equal(1, result.Counts["tasselli.usage/usage_entries"]);
    }

    // An hour is the most it waits, with the clock skew.
    [Theory]
    [InlineData(55, 2)]
    [InlineData(56, 1)]
    public async Task A_long_delay_is_not_waited_for(int minutes, int calls)
    {
        using var host = new Host
        {
            Answer = (request, call) =>
                call > 1
                    ? Completed(request)
                    : Incomplete(
                        request,
                        Usage with
                        {
                            RerunAfter = TimeSpan.FromMinutes(minutes),
                        }
                    ),
        };

        RecoveryStepResult result = await host.RunAsync(
            new FakeRecoveryContext { History = Events(Person()) }
        );

        Assert.Equal(calls, host.Requests.Count);
        Assert.Equal(
            calls == 2 ? RecoveryOutcome.Done : RecoveryOutcome.Failed,
            result.Outcome
        );
        Assert.Equal(calls == 1, host.Clock.Waits.Count == 0);
    }

    // The report of the eraser has the longest delay only, the one of the
    // provider.
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task A_provider_that_does_not_answer_is_accepted_when_the_request_says_so(
        bool accept,
        bool mailbox
    )
    {
        SubjectErasureStoreReport down = mailbox ? Mailbox : Provider;
        using var host = new Host
        {
            Answer = (request, call) =>
                call > 1
                    ? Incomplete(request, down)
                    : Incomplete(request, down, Usage),
        };
        SubjectErasureRequest person = Person();

        RecoveryStepResult result = await host.RunAsync(
            Accepting(accept, person)
        );

        Assert.Equal(2, host.Requests.Count);
        Assert.Equal(
            accept ? RecoveryOutcome.Done : RecoveryOutcome.Failed,
            result.Outcome
        );
        Assert.Equal([person.ErasureId], host.Step.Incomplete);
        Assert.Equal(0, result.Counts["erased"]);
        Assert.Equal(1, result.Counts["incomplete"]);
        Assert.Equal(1, result.Counts[down.Participant + "/" + down.Store]);
    }

    // A person with both features, and a provider that answers for neither. A
    // consent of the calendars that is still there is another matter.
    [Theory]
    [InlineData(true, false, true)]
    [InlineData(false, false, false)]
    [InlineData(true, true, false)]
    public async Task The_calendars_are_accepted_as_the_mailboxes_are(
        bool accept,
        bool stays,
        bool done
    )
    {
        SubjectErasureStoreReport calendar = Mailbox with
        {
            Participant = ErasureRecovery.CalendarGrants,
            Store = stays
                ? CalendarGrantConfiguration.Table
                : ErasureRecovery.CalendarRevocationStore,
        };
        using var host = new Host
        {
            Answer = (request, _) => Incomplete(request, Mailbox, calendar),
        };

        RecoveryStepResult result = await host.RunAsync(
            Accepting(accept, Person())
        );

        Assert.Equal(
            done ? RecoveryOutcome.Done : RecoveryOutcome.Failed,
            result.Outcome
        );
    }

    [Theory]
    [InlineData("another store")]
    [InlineData("another store of the participant")]
    [InlineData("the same store of another participant")]
    [InlineData("a consent of a mailbox that stays")]
    [InlineData("a mailbox that cannot be read")]
    [InlineData("grants that threw")]
    [InlineData("grants that cannot be read")]
    [InlineData("a participant that did not run")]
    [InlineData("rows in flight")]
    [InlineData("rows that cannot be read")]
    [InlineData("rows left")]
    [InlineData("account recreated")]
    [InlineData("no cause")]
    [InlineData("refused")]
    public async Task Any_other_cause_fails_the_step(string cause)
    {
        SubjectErasureStoreReport other = new(
            "product.users",
            "users",
            SubjectErasureOutcome.Done
        );
        using var host = new Host
        {
            Answer = (request, _) =>
                cause switch
                {
                    "another store" => Incomplete(
                        request,
                        Provider,
                        other with
                        {
                            Outcome = SubjectErasureOutcome.Failed,
                        }
                    ),
                    "another store of the participant" => Incomplete(
                        request,
                        Provider with
                        {
                            Store = "others",
                        }
                    ),
                    "the same store of another participant" => Incomplete(
                        request,
                        Provider with
                        {
                            Participant = "product.grants",
                        }
                    ),
                    // Its key store did not answer, and the person can still
                    // send from there.
                    "a consent of a mailbox that stays" => Incomplete(
                        request,
                        Mailbox,
                        Mailbox with
                        {
                            Store = MailboxGrantConfiguration.Table,
                        }
                    ),
                    "a mailbox that cannot be read" => Incomplete(
                        request,
                        Mailbox with
                        {
                            Unreadable = 1,
                        }
                    ),
                    "grants that threw" => Incomplete(
                        request,
                        Provider with
                        {
                            Outcome = SubjectErasureOutcome.Failed,
                        }
                    ),
                    "grants that cannot be read" => Incomplete(
                        request,
                        Provider with
                        {
                            Unreadable = 1,
                        }
                    ),
                    "a participant that did not run" => Incomplete(
                        request,
                        Provider,
                        other with
                        {
                            Outcome = SubjectErasureOutcome.Skipped,
                            ErrorCode = SubjectErasureErrors.ParticipantNotRun,
                        }
                    ),
                    "rows in flight" => Incomplete(
                        request,
                        Provider,
                        other with
                        {
                            Pending = 1,
                        }
                    ),
                    "rows that cannot be read" => Incomplete(
                        request,
                        Provider,
                        other with
                        {
                            Unreadable = 1,
                        }
                    ),
                    "rows left" => Incomplete(
                        request,
                        Provider,
                        other with
                        {
                            Outcome = SubjectErasureOutcome.Partial,
                        }
                    ),
                    "account recreated" => Incomplete(request, Provider) with
                    {
                        AccountRecreated = true,
                    },
                    "no cause" => Incomplete(request, other),
                    _ => Refused(request),
                },
        };
        SubjectErasureRequest person = Person();

        RecoveryStepResult result = await host.RunAsync(
            Accepting(true, person)
        );

        Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
        Assert.Equal([person.ErasureId], host.Step.Incomplete);
        Assert.Empty(host.Clock.Waits);
        if (cause is "account recreated")
        {
            Assert.Equal(1, result.Counts[cause]);
        }
    }

    // The others are erased, and nobody waits for a run that fails anyway.
    [Fact]
    public async Task A_refused_erasure_does_not_stop_the_others()
    {
        using var host = new Host();
        SubjectErasureRequest[] people = [Person(), Person(), Person()];
        host.Answer = (request, _) =>
            request == people[0] ? Refused(request)
            : request == people[1] ? Incomplete(request, Usage)
            : Completed(request);

        RecoveryStepResult result = await host.RunAsync(
            new FakeRecoveryContext { History = Events(people) }
        );

        Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
        AssertSame(people, host.Requests);
        Assert.Empty(host.Clock.Waits);
        Assert.Equal(1, result.Counts["erased"]);
        Assert.Equal(2, result.Counts["incomplete"]);
        Assert.Equal(1, result.Counts[SubjectErasureErrors.NotConfirmed]);
        Assert.Equal(
            [people[0].ErasureId, people[1].ErasureId],
            host.Step.Incomplete
        );
    }

    // A person whose first request is complete and whose second is not.
    [Fact]
    public async Task One_request_of_a_person_does_not_hide_another_one()
    {
        using var host = new Host();
        SubjectErasureRequest one = Person();
        SubjectErasureRequest rest = one with { Logins = ["ada"] };
        host.Answer = (request, _) =>
            ReferenceEquals(request, one)
                ? Refused(request)
                : Completed(request);

        RecoveryStepResult result = await host.RunAsync(
            new FakeRecoveryContext { History = Events(one, rest) }
        );

        Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
        Assert.Equal([one.ErasureId], host.Step.Incomplete);
        Assert.Equal(0, result.Counts["erased"]);
    }

    // A key that is missing where the eraser does not expect it.
    [Fact]
    public async Task An_eraser_that_throws_fails_the_run_and_the_report_has_the_ids()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        using var host = new Host();
        SubjectErasureRequest[] people = [Person(), Person(), Person()];
        bool missing = true;
        host.Answer = (request, _) =>
            missing && request == people[1]
                ? throw new System.Security.Cryptography.CryptographicException(
                    "ada@example.invalid"
                )
                : Completed(request);
        ServiceProvider process = fixture.Build(
            host.Add(
                fixture.Services([], history: new FakeHistory(Events(people)))
            )
        );

        RecoveryReport failed = await process.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.False(failed.Succeeded);
        Assert.Equal<Guid>(
            [people[1].ErasureId, people[2].ErasureId],
            failed.IncompleteErasures
        );
        string text = failed.ToText();
        Assert.Contains(
            "tasselli.erasure: Failed (CryptographicException 1)",
            text
        );
        Assert.DoesNotContain("ada@example.invalid", text);
        Assert.All(people, person =>
        {
            Assert.DoesNotContain(person.Subject.UserId.ToString("D"), text);
            Assert.DoesNotContain(person.Subject.Authority, text);
        });
        Assert.Empty(await fixture.MarksAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(process.StartAsync);

        // The resumed run begins with the first person again.
        missing = false;
        host.Requests.Clear();
        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request()
        );
        Assert.True(report.Succeeded);
        Assert.Equal(failed.RunId, report.RunId);
        AssertSame(people, host.Requests);
        Assert.Empty(report.IncompleteErasures);
        await process.StartAsync();
    }

    [Fact]
    public async Task A_run_that_loses_its_lease_between_two_erasures_stops()
    {
        using var host = new Host();

        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            host.RunAsync(
                new FakeRecoveryContext
                {
                    History = Events(Person(), Person()),
                    LoseLeaseAt = 3,
                }
            )
        );

        Assert.Single(host.Requests);
    }

    [Theory]
    [InlineData("refresh")]
    [InlineData("erase")]
    [InlineData("wait")]
    public async Task A_cancelled_run_stops(string moment)
    {
        using var source = new CancellationTokenSource();
        void StopAt(string now)
        {
            if (moment == now)
            {
                source.Cancel();
                source.Token.ThrowIfCancellationRequested();
            }
        }
        using var host = new Host();
        host.Refresh = () =>
        {
            StopAt("refresh");
            return Task.CompletedTask;
        };
        host.Answer = (request, _) =>
        {
            StopAt("erase");
            return Incomplete(request, Usage);
        };
        host.Clock.Waiting = source.Cancel;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            host.RunAsync(
                new FakeRecoveryContext
                {
                    History = Events(Person(), Person()),
                },
                source.Token
            )
        );

        Assert.Equal(
            moment switch
            {
                "refresh" => 0,
                "erase" => 1,
                _ => 2,
            },
            host.Requests.Count
        );
    }

    // The accepted ids are in the report of a run that succeeded.
    [Fact]
    public async Task An_accepted_erasure_opens_the_gate_and_stays_in_the_report()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        using var host = new Host
        {
            Answer = (request, _) => Incomplete(request, Provider),
        };
        SubjectErasureRequest person = Person();
        ServiceProvider process = fixture.Build(
            host.Add(
                fixture.Services([], history: new FakeHistory(Events(person)))
            )
        );
        RecoveryReport failed = await process.RunAsync(
            RecoveryFixture.Request()
        );

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request() with
            {
                AcceptIncompleteErasures = true,
            }
        );

        Assert.False(failed.Succeeded);
        Assert.True(report.Succeeded);
        Assert.Equal<Guid>([person.ErasureId], report.IncompleteErasures);
        await process.StartAsync();
    }

    [Fact]
    public async Task A_host_without_an_eraser_is_not_asked_for_the_step()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        ServiceProvider worker = fixture.Process([]);

        RecoveryReport report = await worker.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.Contains("tasselli.erasure: NotApplicable", report.ToText());
        Assert.Empty(await fixture.MarksAsync());
        await worker.StartAsync();

        // The process that erases comes later, and is.
        using var host = new Host();
        ServiceProvider web = fixture.Build(host.Add(fixture.Services([])));
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(web.StartAsync);
        Assert.Contains("tasselli.erasure", error.Message);
        await web.RunAsync(RecoveryFixture.Request());
        await web.StartAsync();
        await worker.StartAsync();
    }

    // The parts of this process, whatever the other one had: a store and a
    // participant can have one name.
    [Fact]
    public async Task The_start_asks_for_the_stores_and_the_participants_of_this_process()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        using var host = new Host();
        SubjectErasureRequest person = Person();
        ServiceProvider Process(string[] stores, params string[] participants)
        {
            IServiceCollection services = host.Add(
                fixture.Services([], history: new FakeHistory(Events(person)))
            );
            foreach (string store in stores)
            {
                services.AddSingleton<ISubjectErasureStore>(new Store(store));
            }
            foreach (string participant in participants)
            {
                services.AddScoped<ISubjectErasureParticipant>(
                    _ => new Participant(participant)
                );
            }
            return fixture.Build(services);
        }
        ServiceProvider first = Process(["users"]);
        await first.RunAsync(RecoveryFixture.Request());
        await first.StartAsync();
        ServiceProvider second = Process([], "users");

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(
                second.StartAsync
            );

        Assert.Contains(
            "steps of this process: tasselli.erasure/participant:users.",
            error.Message
        );
        host.Requests.Clear();
        await second.RunAsync(RecoveryFixture.Request());
        Assert.Equal([person], host.Requests);
        await second.StartAsync();
        await first.StartAsync();
        Assert.Equal(
            [
                "tasselli.erasure:Done",
                "tasselli.erasure/participant:users:Done",
                "tasselli.erasure/users:Done",
            ],
            await fixture.MarksAsync()
        );

        // One that is added later has no person to erase, or it runs.
        ServiceProvider third = Process(["users", "orders"], "users");
        await Assert.ThrowsAsync<InvalidOperationException>(third.StartAsync);
        await third.AcknowledgeAsync("tasselli.erasure/orders");
        await third.StartAsync();
    }

    [Fact]
    public async Task A_copy_repeats_no_erasure_and_asks_for_none_later()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        using var host = new Host();
        ServiceProvider process = fixture.Build(
            host.Add(
                    fixture.Services(
                        [],
                        options => options.Environment = "test",
                        new FakeHistory(Events(Person()))
                    )
                )
                .AddSingleton<ISubjectErasureStore>(new Store("users"))
        );

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request() with
            {
                Purpose = RecoveryPurpose.Copy,
            }
        );

        Assert.True(report.Succeeded);
        Assert.Empty(host.Log);
        Assert.Equal(
            ["tasselli.erasure:Skipped", "tasselli.erasure/users:Skipped"],
            await fixture.MarksAsync()
        );
        await process.StartAsync();
    }

    // Their names are the only thing the step knows of those packages.
    [Fact]
    public void The_participants_that_wait_for_a_provider_have_the_names_that_are_accepted()
    {
        Type grants = new ServiceCollection()
            .AddTasselliProviderGrantStore<RecoveryDb>()
            .Single(item =>
                item.ServiceType == typeof(ISubjectErasureParticipant)
            )
            .ImplementationType!;
        object? Constant(string name) =>
            grants
                .GetField(name, BindingFlags.Static | BindingFlags.NonPublic)!
                .GetRawConstantValue();

        Assert.Equal(
            ErasureRecovery.ProviderGrants,
            Constant("ParticipantName")
        );
        Assert.Equal(ErasureRecovery.ProviderGrantStore, Constant("StoreName"));
        Assert.Equal(
            ErasureRecovery.MailboxGrants,
            MailboxGrantSeal.Names.Store
        );
        Assert.Equal(
            ErasureRecovery.MailboxRevocationStore,
            MailboxRevocationConfiguration.Table
        );
        Assert.Equal(
            ErasureRecovery.CalendarGrants,
            CalendarGrantSeal.Names.Store
        );
        Assert.Equal(
            ErasureRecovery.CalendarRevocationStore,
            CalendarRevocationConfiguration.Table
        );
    }

    // The very requests of the history: nothing of them is lost.
    private static void AssertSame(
        SubjectErasureRequest[] expected,
        List<SubjectErasureRequest> actual
    ) =>
        Assert.Equal<SubjectErasureRequest>(
            expected,
            actual,
            ReferenceEqualityComparer.Instance
        );

    private static SubjectErasureRequest Person() =>
        new(new AuthenticationSubject("authority", Guid.NewGuid()), "ops:one");

    private static RecoveryEvent[] Events(
        params SubjectErasureRequest[] requests
    ) => [.. requests.Select(request => new SubjectErased(request))];

    private static FakeRecoveryContext Accepting(
        bool accept,
        SubjectErasureRequest person
    ) =>
        new()
        {
            With = RecoveryFixture.Request() with
            {
                AcceptIncompleteErasures = accept,
            },
            History = Events(person),
        };

    private static SubjectErasureReport Completed(
        SubjectErasureRequest request
    ) => Report(request, SubjectErasureStatus.Completed);

    private static SubjectErasureReport Refused(
        SubjectErasureRequest request
    ) =>
        Report(request, SubjectErasureStatus.Refused) with
        {
            ErrorCode = SubjectErasureErrors.NotConfirmed,
        };

    private static SubjectErasureReport Incomplete(
        SubjectErasureRequest request,
        params SubjectErasureStoreReport[] stores
    ) =>
        Report(request, SubjectErasureStatus.Incomplete) with
        {
            Stores = [.. stores],
            RerunAfter = stores.Max(store => store.RerunAfter),
        };

    private static SubjectErasureReport Report(
        SubjectErasureRequest request,
        SubjectErasureStatus status
    ) => new(request.ErasureId, status, default, default, []);

    // A process that erases, and what its eraser saw.
    private sealed class Host : IDisposable
    {
        private readonly bool _decoys;
        private readonly ServiceProvider _services;

        public WaitClock Clock { get; } =
            new(RecoveryFixture.RestorePoint.AddHours(1));

        public ErasureRecovery Step { get; }

        public List<string> Log { get; } = [];

        public List<SubjectErasureRequest> Requests { get; } = [];

        public List<object> Scopes { get; } = [];

        // The answer to a request at its first, second, ... call.
        public Func<
            SubjectErasureRequest,
            int,
            SubjectErasureReport
        > Answer { get; set; } = (request, _) => Completed(request);

        public Func<Task> Refresh { get; set; } = () => Task.CompletedTask;

        public Host(bool decoys = true)
        {
            _decoys = decoys;
            _services = Add(new ServiceCollection())
                .BuildServiceProvider(validateScopes: true);
            Step = new(_services, Options.Create(new RecoveryOptions()), Clock);
        }

        public IServiceCollection Add(IServiceCollection services)
        {
            services.AddScoped<ISubjectEraser>(_ => new Eraser(this));
            if (_decoys)
            {
                services.AddSingleton<IDecoyCatalog>(new Catalog(this));
            }
            return services;
        }

        public Task<RecoveryStepResult> RunAsync(
            RecoveryContext context,
            CancellationToken cancellationToken = default
        ) => Step.RunAsync(context, cancellationToken);

        public void Dispose() => _services.Dispose();
    }

    private sealed class Eraser(Host host) : ISubjectEraser
    {
        public Task<SubjectErasureReport> EraseAsync(
            SubjectErasureRequest request,
            CancellationToken cancellationToken
        )
        {
            host.Log.Add("erase");
            host.Requests.Add(request);
            host.Scopes.Add(this);
            return Task.FromResult(
                host.Answer(
                    request,
                    host.Requests.Count(item => ReferenceEquals(item, request))
                )
            );
        }
    }

    // Anything but the refresh is for the eraser.
    private sealed class Catalog(Host host) : IDecoyCatalog
    {
        public Task RefreshAsync(CancellationToken cancellationToken)
        {
            host.Log.Add("refresh");
            return host.Refresh();
        }

        public bool IsDecoySubject(AuthenticationSubject subject) =>
            throw new NotSupportedException();

        public bool TryFindAccount(
            AuthenticationSubject subject,
            out Guid entryId
        ) => throw new NotSupportedException();

        public bool IsDecoyLogin(string login) =>
            throw new NotSupportedException();

        public bool TryFindLogin(string login, out Guid entryId) =>
            throw new NotSupportedException();

        public bool IsDecoyAccountKey(string accountKey) =>
            throw new NotSupportedException();

        public DecoyEntry? FindCredential(string selector) =>
            throw new NotSupportedException();

        public DecoyExclusions GetExclusions(string placementKey) =>
            throw new NotSupportedException();

        public DecoyExclusions GetAllExclusions() =>
            throw new NotSupportedException();

        public int Count(
            DecoyKind kind,
            Func<string, bool>? placementFilter = null
        ) => throw new NotSupportedException();

        public Task<DecoyLookup> FindAccountFreshAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<DecoyLookup> FindAccountKeyFreshAsync(
            string accountKey,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class Store(string name) : ISubjectErasureStore
    {
        public string Name => name;

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class Participant(string name) : ISubjectErasureParticipant
    {
        public string Name => name;

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public ImmutableArray<string> Stores => ["rows"];

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
