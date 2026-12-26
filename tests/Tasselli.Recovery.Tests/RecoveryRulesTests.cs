using Tasselli.Application.Recovery;
using Tasselli.Authentication;
using Tasselli.Recovery;

namespace Tasselli.Integrations.Tests;

// The tables of RFC 0021, on the row alone: who may start and who may run.
public sealed class RecoveryRulesTests
{
    private static readonly DateTimeOffset Now =
        RecoveryFixture.RestorePoint.AddHours(1);

    private static readonly RecoveryOptions Options = new()
    {
        Environment = "production",
        Generation = 2,
    };

    public static TheoryData<
        string?,
        int,
        RecoveryPurpose?,
        bool,
        RecoveryPurpose,
        bool
    > Rows() =>
        new()
        {
            // environment, generation, stored purpose, a step is missing,
            // purpose of the request, runs
            {
                "production",
                1,
                null,
                false,
                RecoveryPurpose.Production,
                true
            },
            { "production", 1, null, false, RecoveryPurpose.Copy, false },
            {
                "production",
                2,
                RecoveryPurpose.Production,
                true,
                RecoveryPurpose.Production,
                true
            },
            {
                "production",
                2,
                RecoveryPurpose.Production,
                true,
                RecoveryPurpose.Copy,
                false
            },
            {
                "production",
                2,
                RecoveryPurpose.Copy,
                true,
                RecoveryPurpose.Copy,
                true
            },
            {
                "production",
                2,
                RecoveryPurpose.Copy,
                true,
                RecoveryPurpose.Production,
                false
            },
            {
                "production",
                2,
                RecoveryPurpose.Production,
                false,
                RecoveryPurpose.Production,
                false
            },
            {
                "production",
                2,
                RecoveryPurpose.Copy,
                false,
                RecoveryPurpose.Copy,
                false
            },
            // It never had a recovery, so no step is missing either.
            { "production", 2, null, true, RecoveryPurpose.Production, false },
            { "production", 2, null, true, RecoveryPurpose.Copy, false },
            // The generation of another environment says nothing here.
            { "other", 1, null, false, RecoveryPurpose.Production, false },
            { "other", 1, null, false, RecoveryPurpose.Copy, true },
            { "other", 9, null, false, RecoveryPurpose.Production, false },
            { "other", 9, null, false, RecoveryPurpose.Copy, true },
        };

    [Theory]
    [MemberData(nameof(Rows))]
    public async Task The_purpose_fits_the_row(
        string? environment,
        int generation,
        RecoveryPurpose? stored,
        bool missing,
        RecoveryPurpose purpose,
        bool runs
    )
    {
        RecoverySteps steps = await StepsAsync();
        RecoveryState state = State(environment!, generation, stored);
        if (!missing)
        {
            state = state.Mark(["step"], new(RecoveryStepState.Done));
        }
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            Purpose = purpose,
        };

        RecoveryPlan? plan = Try(() =>
            RecoveryRules.Plan(state, request, Options, steps, Now)
        );

        Assert.Equal(runs, plan is not null);
        if (plan is not null)
        {
            Assert.Equal(
                stored is null ? RecoveryKind.New : RecoveryKind.Missing,
                plan.Kind
            );
            Assert.Equal(purpose, plan.Next.Purpose);
            Assert.NotNull(plan.Next.RunId);
        }
    }

    [Theory]
    [InlineData("production", RecoveryPurpose.Production, true)]
    [InlineData("production", RecoveryPurpose.Copy, false)]
    [InlineData("other", RecoveryPurpose.Production, false)]
    [InlineData("other", RecoveryPurpose.Copy, true)]
    [InlineData(null, RecoveryPurpose.Production, false)]
    [InlineData(null, RecoveryPurpose.Copy, false)]
    public async Task Without_a_row_the_request_says_where_the_data_comes_from(
        string? source,
        RecoveryPurpose purpose,
        bool runs
    )
    {
        RecoverySteps steps = await StepsAsync();
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            Purpose = purpose,
            SourceEnvironment = source,
        };

        RecoveryPlan? plan = Try(() =>
            RecoveryRules.Plan(null, request, Options, steps, Now)
        );

        Assert.Equal(runs, plan is not null);
        if (plan is not null)
        {
            Assert.Equal(source, plan.Next.Environment);
            Assert.Equal(0, plan.Next.Generation);
        }
    }

    [Theory]
    [InlineData("production", true)]
    [InlineData("other", false)]
    [InlineData("Production", false)]
    public async Task A_named_source_is_the_one_of_the_row(
        string source,
        bool runs
    )
    {
        RecoverySteps steps = await StepsAsync();
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            SourceEnvironment = source,
        };

        Assert.Equal(
            runs,
            Try(() =>
                RecoveryRules.Plan(
                    State("production", 1, null),
                    request,
                    Options,
                    steps,
                    Now
                )
            )
                is not null
        );
    }

    [Fact]
    public async Task A_new_recovery_empties_the_steps_of_the_last_one()
    {
        RecoverySteps steps = await StepsAsync();
        RecoveryState state = State("production", 1, RecoveryPurpose.Production)
            .Mark(["step"], new(RecoveryStepState.Done));
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            RestorePoint = RecoveryFixture.RestorePoint.AddMinutes(10),
            StoppedAt = null,
        };

        RecoveryPlan plan = RecoveryRules.Plan(
            state,
            request,
            Options,
            steps,
            Now
        );

        Assert.Equal(RecoveryKind.New, plan.Kind);
        Assert.Empty(plan.Next.Marks());
        Assert.Equal(request.RestorePoint, plan.Next.RestorePoint);
        // Without a stop instant, the start of the run.
        Assert.Equal(Now, plan.Next.StoppedAt);
        // Those of the last completed one, until this one completes.
        Assert.Equal(1, plan.Next.Generation);
    }

    [Fact]
    public async Task A_run_in_progress_goes_on_only_with_its_own_values()
    {
        RecoverySteps steps = await StepsAsync();
        RecoveryState state = State(
            "production",
            1,
            RecoveryPurpose.Production
        ) with
        {
            RunId = Guid.NewGuid(),
        };
        RecoveryRequest same = RecoveryFixture.Request();

        RecoveryPlan? Plan(RecoveryRequest request) =>
            Try(() => RecoveryRules.Plan(state, request, Options, steps, Now));

        Assert.Equal(new(RecoveryKind.Resumed, state), Plan(same));
        Assert.Equal(
            new(RecoveryKind.Resumed, state),
            Plan(same with { StoppedAt = null })
        );
        // The accepted choices can change.
        Assert.NotNull(
            Plan(
                same with
                {
                    AcceptNewerRows = true,
                    AcceptUnreadableKeys = true,
                    AcceptIncompleteErasures = true,
                }
            )
        );
        Assert.Null(
            Plan(same with { RestorePoint = same.RestorePoint.AddTicks(1) })
        );
        Assert.Null(
            Plan(same with { StoppedAt = same.StoppedAt!.Value.AddTicks(1) })
        );
        Assert.Null(Plan(same with { Purpose = RecoveryPurpose.Copy }));
    }

    [Fact]
    public async Task Missing_steps_run_only_with_the_values_of_the_row()
    {
        RecoverySteps steps = await StepsAsync();
        RecoveryState state = State("production", 2, RecoveryPurpose.Production)
            .Mark(["earlier"], new(RecoveryStepState.Done));
        RecoveryRequest same = RecoveryFixture.Request();

        RecoveryPlan? Plan(RecoveryRequest request) =>
            Try(() => RecoveryRules.Plan(state, request, Options, steps, Now));

        RecoveryPlan plan = Plan(same with { StoppedAt = null })!;
        Assert.Equal(RecoveryKind.Missing, plan.Kind);
        Assert.Equal(state with { RunId = plan.Next.RunId }, plan.Next);
        Assert.Null(
            Plan(same with { RestorePoint = same.RestorePoint.AddTicks(1) })
        );
        Assert.Null(
            Plan(same with { StoppedAt = same.StoppedAt!.Value.AddTicks(1) })
        );
    }

    [Theory]
    // generation, in progress, a purpose for another environment, runs
    [InlineData(1, true, false, true)]
    [InlineData(1, false, false, false)]
    [InlineData(1, true, true, false)]
    // The rest of a completed recovery.
    [InlineData(2, true, false, false)]
    [InlineData(2, false, false, false)]
    public async Task A_restart_needs_a_run_in_progress_that_is_not_the_rest_of_a_completed_one(
        int generation,
        bool inProgress,
        bool copy,
        bool runs
    )
    {
        RecoverySteps steps = await StepsAsync();
        RecoveryState state = State(
                "production",
                generation,
                RecoveryPurpose.Production
            )
            .Mark(["step"], new(RecoveryStepState.Done)) with
        {
            RunId = inProgress ? Guid.NewGuid() : null,
        };
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            StoppedAt = Now,
            Restart = true,
            Purpose = copy ? RecoveryPurpose.Copy : RecoveryPurpose.Production,
        };

        RecoveryPlan? plan = Try(() =>
            RecoveryRules.Plan(state, request, Options, steps, Now)
        );

        Assert.Equal(runs, plan is not null);
        if (plan is not null)
        {
            Assert.Equal(RecoveryKind.Restarted, plan.Kind);
            Assert.Empty(plan.Next.Marks());
            Assert.Equal(Now, plan.Next.StoppedAt);
            Assert.NotEqual(state.RunId, plan.Next.RunId);
        }
    }

    // A first recovery at the generation 0 writes the row it runs on.
    [Fact]
    public async Task A_first_recovery_at_the_generation_0_can_begin_again()
    {
        RecoverySteps steps = await StepsAsync();
        var options = new RecoveryOptions
        {
            Environment = "production",
            Generation = 0,
        };
        RecoveryState state = State(
            "production",
            0,
            RecoveryPurpose.Production
        ) with
        {
            RunId = Guid.NewGuid(),
        };
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            StoppedAt = Now,
            Restart = true,
        };

        Assert.Equal(
            RecoveryKind.Restarted,
            RecoveryRules.Plan(state, request, options, steps, Now).Kind
        );
        Assert.Null(
            Try(() =>
                RecoveryRules.Plan(
                    state,
                    request with
                    {
                        Purpose = RecoveryPurpose.Copy,
                    },
                    options,
                    steps,
                    Now
                )
            )
        );
    }

    [Theory]
    [InlineData(1, false, false)]
    [InlineData(0, true, false)]
    [InlineData(1, false, true)]
    public async Task A_live_lease_refuses_every_run(
        int seconds,
        bool runs,
        bool restart
    )
    {
        RecoverySteps steps = await StepsAsync();
        RecoveryState state = State(
            "production",
            1,
            RecoveryPurpose.Production
        ) with
        {
            RunId = Guid.NewGuid(),
            LeaseToken = Guid.NewGuid(),
            LeaseExpires = Now.AddSeconds(seconds),
        };

        Assert.Equal(
            runs,
            Try(() =>
                RecoveryRules.Plan(
                    state,
                    RecoveryFixture.Request() with
                    {
                        Restart = restart,
                    },
                    Options,
                    steps,
                    Now
                )
            )
                is not null
        );
    }

    [Theory]
    // environment, generation, had a recovery, in progress, step, starts
    [InlineData("production", 2, false, false, null, true)]
    [InlineData("production", 3, false, false, null, true)]
    [InlineData("production", 1, false, false, null, false)]
    [InlineData("other", 2, false, false, null, false)]
    [InlineData("other", 3, false, false, null, false)]
    [InlineData("Production", 2, false, false, null, false)]
    [InlineData("production", 2, true, true, "step", false)]
    [InlineData("production", 2, true, false, "step", true)]
    [InlineData("production", 3, true, false, "step", true)]
    [InlineData("production", 2, true, false, null, false)]
    [InlineData("production", 3, true, false, "another", false)]
    public async Task The_start_stops_on_every_row_that_is_not_ready(
        string environment,
        int generation,
        bool recovered,
        bool inProgress,
        string? done,
        bool starts
    )
    {
        RecoverySteps steps = await StepsAsync();
        RecoveryState state = State(
            environment,
            generation,
            recovered ? RecoveryPurpose.Production : null
        ) with
        {
            RunId = inProgress ? Guid.NewGuid() : null,
        };
        if (done is not null)
        {
            state = state.Mark([done], new(RecoveryStepState.Done));
        }

        string? reason = RecoveryRules.StopsStart(state, Options, steps);

        Assert.Equal(starts, reason is null);
    }

    [Theory]
    [InlineData(nameof(RecoveryStepState.Done))]
    [InlineData(nameof(RecoveryStepState.Skipped))]
    [InlineData(nameof(RecoveryStepState.Acknowledged))]
    public async Task Every_recorded_step_lets_the_host_start(string state)
    {
        RecoverySteps steps = await StepsAsync();

        Assert.Null(
            RecoveryRules.StopsStart(
                State("production", 2, RecoveryPurpose.Copy)
                    .Mark(["step"], new(Enum.Parse<RecoveryStepState>(state))),
                Options,
                steps
            )
        );
    }

    [Fact]
    public async Task A_process_asks_only_for_the_steps_that_apply_and_for_each_erasure_store()
    {
        RecoverySteps steps = await RecoverySteps.LoadAsync(
            [
                new FakeStep("unmapped") { Applies = false },
                new FakeErasure("mail", "product"),
            ],
            default
        );
        RecoveryState state = State("production", 2, RecoveryPurpose.Production)
            .Mark(
                ["tasselli.erasure", "tasselli.erasure/mail"],
                new(RecoveryStepState.Done)
            );

        Assert.Equal(
            "tasselli.erasure/product",
            Assert.Single(steps.Missing(state))
        );
        Assert.Contains(
            "tasselli.erasure/product",
            RecoveryRules.StopsStart(state, Options, steps)
        );
    }

    [Theory]
    [InlineData("step", "step")]
    [InlineData("tasselli.erasure/mail", "tasselli.erasure")]
    public async Task Two_steps_with_one_name_are_refused(
        string first,
        string second
    )
    {
        IRecoveryStep other =
            second == RecoverySteps.Erasure
                ? new FakeErasure("mail")
                : new FakeStep(second, RecoveryStage.Product);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            RecoverySteps.LoadAsync([new FakeStep(first), other], default)
        );
    }

    [Fact]
    public async Task A_step_without_a_name_or_a_known_stage_is_refused()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            RecoverySteps.LoadAsync([new FakeStep(" ")], default)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            RecoverySteps.LoadAsync(
                [new FakeStep("step", (RecoveryStage)7)],
                default
            )
        );
    }

    [Fact]
    public void A_request_that_cannot_be_right_is_refused()
    {
        RecoveryRequest good = RecoveryFixture.Request();
        RecoveryRequest[] wrong =
        [
            good with
            {
                ActorKey = " ",
            },
            good with
            {
                ActorKey = new string('a', 129),
            },
            good with
            {
                RestorePoint = default,
            },
            good with
            {
                RestorePoint = Now.AddTicks(1),
                StoppedAt = null,
            },
            good with
            {
                StoppedAt = Now.AddTicks(1),
            },
            good with
            {
                StoppedAt = good.RestorePoint.AddTicks(-1),
            },
            good with
            {
                Purpose = (RecoveryPurpose)2,
            },
            good with
            {
                SourceEnvironment = "",
            },
        ];

        RecoveryRules.Check(good, Now);
        RecoveryRules.Check(
            good with
            {
                RestorePoint = Now,
                StoppedAt = Now,
            },
            Now
        );
        Assert.All(wrong, request =>
            Assert.Throws<ArgumentException>(() =>
                RecoveryRules.Check(request, Now)
            )
        );
    }

    // The recovery has a copy of the rule, because it does not reference the
    // package of the stores.
    [Fact]
    public void An_actor_has_the_form_that_the_authentication_accepts()
    {
        string[] actors =
        [
            .. Enumerable
                .Range(0, 0x250)
                .Select(code => "ops" + (char)code + "restore"),
            "",
            new('a', 128),
            new('a', 129),
        ];

        Assert.All(actors, actor =>
            Assert.Equal(
                Record.Exception(() => AuthenticationRules.ActorKey(actor))
                    is null,
                Record.Exception(() => RecoveryRules.CheckActor(actor, "actor"))
                    is null
            )
        );
        Assert.Throws<ArgumentException>(() =>
            RecoveryRules.CheckActor(null!, "actor")
        );
    }

    [Fact]
    public void A_newer_row_is_refused_beyond_the_clock_skew()
    {
        RecoveryRequest request = RecoveryFixture.Request();
        DateTimeOffset last = request.RestorePoint + Options.MaxClockSkew;

        RecoveryRules.CheckNewest(null, request, Options);
        RecoveryRules.CheckNewest(last, request, Options);
        RecoveryRules.CheckNewest(
            last.AddTicks(1),
            request with
            {
                AcceptNewerRows = true,
            },
            Options
        );
        Assert.Throws<InvalidOperationException>(() =>
            RecoveryRules.CheckNewest(last.AddTicks(1), request, Options)
        );
    }

    [Fact]
    public void The_options_need_an_environment_and_a_generation()
    {
        static bool Valid(Action<RecoveryOptions> change)
        {
            var options = new RecoveryOptions
            {
                Environment = "production",
                Generation = 0,
            };
            change(options);
            return new RecoveryOptionsCheck().Validate(null, options).Succeeded;
        }

        Assert.True(Valid(_ => { }));
        Assert.True(Valid(options => options.MaxClockSkew = TimeSpan.Zero));
        Assert.False(Valid(options => options.Environment = ""));
        Assert.False(Valid(options => options.Environment = "production "));
        Assert.False(
            Valid(options => options.Environment = new string('a', 65))
        );
        Assert.False(Valid(options => options.Generation = null));
        Assert.False(Valid(options => options.Generation = -1));
        Assert.False(
            Valid(options => options.MaxClockSkew = TimeSpan.FromTicks(-1))
        );
        Assert.False(
            Valid(options => options.MaxClockSkew = TimeSpan.FromDays(2))
        );
    }

    private static Task<RecoverySteps> StepsAsync() =>
        RecoverySteps.LoadAsync([new FakeStep("step")], default);

    private static RecoveryState State(
        string environment,
        int generation,
        RecoveryPurpose? purpose
    )
    {
        var state = new RecoveryState
        {
            Environment = environment,
            Generation = generation,
        };
        return purpose is null
            ? state
            : state with
            {
                RestorePoint = RecoveryFixture.RestorePoint,
                StoppedAt = RecoveryFixture.RestorePoint.AddMinutes(30),
                Purpose = purpose,
            };
    }

    private static RecoveryPlan? Try(Func<RecoveryPlan> plan)
    {
        try
        {
            return plan();
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }
}
