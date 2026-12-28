using Tasselli.Kernel.Common;
using Tasselli.Kernel.Security.Authorization;
using static Tasselli.Workflows.Tests.WorkflowFixture;

namespace Tasselli.Workflows.Tests;

public sealed class WorkflowRulesTests
{
    private const string Mail = """
        { "mail": { "to": "requester", "title": { "en": "{subject}" }, "text": { "en": "{price}" } } }
        """;

    [Theory]
    [InlineData(
        """{ "permission": "helpdesk.tickets.close" }""",
        "permission:helpdesk.tickets.close"
    )]
    [InlineData("""{ "role": "support" }""", "role:support")]
    [InlineData("""{ "person": "assignee" }""", "person:assignee")]
    [InlineData("""{ "everyone": true }""", "everyone")]
    [InlineData(
        """{ "permission": "orders.refund" }, { "person": "assignee" }, { "everyone": true }""",
        "person:assignee"
    )]
    public async Task OneMatchIsEnoughAndIsNamed(string who, string authority)
    {
        var host = new Host(Go($$""" "who": [{{who}}] """));
        host.Granted.Add("helpdesk.tickets.close");
        host.Roles.Held.Add("support");

        WorkflowDecision decision = await host.MoveAsync("a", "go");

        Assert.Equal(authority, decision.Authority);
        Assert.Equal("a", decision.From!.Key);
        Assert.Equal("b", decision.To.Key);
    }

    [Theory]
    [InlineData("a")]
    [InlineData("b")]
    [InlineData("lost")]
    public async Task ForbiddenAndUnknownGetTheSameAnswerFromEveryState(
        string state
    )
    {
        var host = new Host(
            Definition(
                """
                { "key": "go", "from": ["a"], "to": "b", "label": { "en": "Go" },
                  "who": [{ "permission": "helpdesk.tickets.close" }, { "role": "support" }],
                  "when": { "all": [{ "field": "subject", "is": "empty" }] } },
                { "key": "auto", "from": ["a"], "to": "b", "label": { "en": "Auto" }, "trigger": "customer-answered" }
                """
            )
        );

        foreach (string key in new[] { "go", "auto", "nothing" })
        {
            WorkflowException exception = await host.RefusedAsync(state, key);
            Assert.Equal(WorkflowErrors.NotAllowed, exception.Code);
            Assert.Equal(
                "The transition is not allowed.",
                exception.ClientError!.Description
            );
        }
        // Nothing of the entity was read for someone who may not move it.
        Assert.Empty(host.Read);
    }

    [Fact]
    public async Task WithoutARolePortNobodyHasARole()
    {
        var host = new Host(Go(""" "who": [{ "role": "support" }] """))
        {
            UsesRoles = false,
        };

        Assert.Equal(
            WorkflowErrors.NotAllowed,
            (await host.RefusedAsync("a", "go")).Code
        );
    }

    [Fact]
    public async Task AnActorWithoutAKindMovesNothing()
    {
        var host = new Host(Go(""" "who": [{ "everyone": true }] """))
        {
            Actor = Human(Anna) with { Kind = PermissionActorKind.None },
        };

        Assert.Equal(
            WorkflowErrors.NotAllowed,
            (await host.RefusedAsync("a", "go")).Code
        );
    }

    [Theory]
    [InlineData(
        """ "who": [{ "person": "assignee" }] """,
        WorkflowErrors.NotAllowed
    )]
    [InlineData(
        """ "who": [{ "everyone": true }], "when": { "all": [{ "field": "assignee", "is": "actor" }] } """,
        WorkflowErrors.ConditionNotMet
    )]
    public async Task ARequestCannotMakeItsSenderTheAssignee(
        string members,
        string code
    )
    {
        var host = new Host(Go(members))
        {
            Loaded = WorkflowValue.People([Person(Bruno)]),
        };
        host.Values["assignee"] = WorkflowValue.People([Person(Anna)]);

        Assert.Equal(code, (await host.RefusedAsync("a", "go")).Code);
    }

    [Fact]
    public async Task WhetherSomeoneIsAssignedIsReadNow()
    {
        var host = new Host(
            When("""{ "all": [{ "field": "assignee", "is": "not-empty" }] }""")
        )
        {
            Loaded = WorkflowValue.Empty,
        };

        Assert.Equal("b", (await host.MoveAsync("a", "go")).To.Key);
    }

    [Theory]
    [InlineData("b")]
    [InlineData("c")]
    [InlineData("lost")]
    public async Task AnotherStateIsRefused(string state) =>
        Assert.Equal(
            WorkflowErrors.OtherState,
            (
                await new Host(
                    Go(""" "who": [{ "everyone": true }] """)
                ).RefusedAsync(state, "go")
            ).Code
        );

    [Fact]
    public async Task NothingEntersARetiredState() =>
        Assert.Equal(
            WorkflowErrors.OtherState,
            (
                await new Host(
                    Definition(
                        """{ "key": "go", "from": ["a"], "to": "old", "label": { "en": "Go" }, "who": [{ "everyone": true }] }"""
                    )
                ).RefusedAsync("a", "go")
            ).Code
        );

    [Fact]
    public async Task ARefusedConditionAnswersWithTheMessage()
    {
        const string Rule =
            """ "who": [{ "everyone": true }], "when": { "all": [{ "field": "subject", "is": "empty" }] } """;
        var host = new Host(
            Go(Rule + """, "message": { "en": "Wait", "it": "Aspetta" } """)
        );

        Assert.Equal(
            "Aspetta",
            (await host.RefusedAsync("a", "go", "it")).ClientError!.Description
        );
        WorkflowException silent = await new Host(Go(Rule)).RefusedAsync(
            "a",
            "go"
        );
        Assert.Equal(WorkflowErrors.ConditionNotMet, silent.Code);
        Assert.DoesNotContain(
            "Fire",
            silent.ClientError!.Description,
            StringComparison.Ordinal
        );
    }

    // In the host the subject is "Fire", the price 10, and resolution and due are empty.
    [Theory]
    [InlineData(
        """{ "all": [{ "field": "subject", "is": "equal", "value": "secret" }, { "field": "price", "is": "at-least", "value": 5 }, { "field": "resolution", "is": "not-empty" }] }""",
        new[] { ".all[0] subject equal", ".all[2] resolution not-empty" }
    )]
    [InlineData(
        """{ "any": [{ "field": "subject", "is": "empty" }, { "field": "resolution", "is": "not-empty" }] }""",
        new[] { "  " }
    )]
    [InlineData(
        """{ "all": [{ "any": [{ "field": "subject", "is": "empty" }, { "all": [{ "field": "price", "is": "less", "value": 5 }, { "field": "due", "is": "not-empty" }] }] }, { "all": [{ "field": "subject", "is": "not-empty" }, { "field": "due", "is": "not-empty" }, { "any": [{ "field": "price", "is": "more", "value": 77 }] }] }, { "any": [{ "field": "subject", "is": "empty" }, { "field": "price", "is": "equal", "value": 10 }] }] }""",
        new[]
        {
            ".all[0]  ",
            ".all[1].all[1] due not-empty",
            ".all[1].all[2]  ",
        }
    )]
    [InlineData(
        """{ "all": [{ "field": "assignee", "is": "not-actor" }, { "field": "priority", "is": "none-of", "value": ["High"] }] }""",
        new[] { ".all[0] assignee not-actor", ".all[1] priority none-of" }
    )]
    public async Task ARefusalSaysWhichConditionsAreNotMet(
        string when,
        string[] unmet
    )
    {
        var host = new Host(When(when));

        WorkflowException refused = await host.RefusedAsync("a", "go");

        Assert.Equal(
            unmet.Select(item => "$.transitions[0].when" + item),
            refused.UnmetConditions.Select(item =>
                item.Path + " " + item.Field + " " + item.Operator
            )
        );
        // The host decides what a person sees of it.
        Assert.Equal(
            Error.Conflict(
                WorkflowErrors.ConditionNotMet,
                "A condition of the transition is not met."
            ),
            refused.ClientError
        );
        Assert.Equal(
            "Workflow error Workflows.ConditionNotMet.",
            refused.Message
        );
    }

    [Theory]
    [InlineData("""{ "permission": "gone.now" }, { "everyone": true }""", "")]
    [InlineData(
        """{ "everyone": true }""",
        """, "when": { "any": [{ "field": "subject", "is": "not-empty" }, { "field": "custom.gone", "is": "empty" }] }"""
    )]
    [InlineData(
        """{ "everyone": true }""",
        """, "when": { "any": [{ "field": "subject", "is": "not-empty" }, { "field": "priority", "is": "none-of", "value": ["Urgent"] }] }"""
    )]
    [InlineData(
        """{ "everyone": true }""",
        """, "when": { "any": [{ "field": "subject", "is": "not-empty" }, { "field": "subject", "is": "more", "value": 1 }] }"""
    )]
    [InlineData(
        """{ "everyone": true }""",
        """, "then": [{ "action": "gone" }]"""
    )]
    [InlineData(
        """{ "everyone": true }""",
        """, "then": [{ "webhook": "gone.now" }]"""
    )]
    [InlineData(
        """{ "everyone": true }""",
        """, "then": [{ "mail": { "to": "requester", "title": { "en": "{gone}" }, "text": { "en": "x" } } }]"""
    )]
    public async Task WhatTheApplicationNoLongerHasBreaksTheTransition(
        string who,
        string rest
    )
    {
        var host = new Host(Go($$""" "who": [{{who}}] {{rest}} """));

        WorkflowException exception = await host.RefusedAsync("a", "go");

        Assert.Equal(WorkflowErrors.Broken, exception.Code);
        IReadOnlyList<WorkflowOffer> offers = await host.OffersAsync("a");
        WorkflowOffer offer = Assert.Single(offers);
        Assert.False(offer.Allowed);
        Assert.Null(offer.Message);
    }

    // What is missing is told only to someone whom another entry admits.
    [Theory]
    [InlineData("""{ "permission": "gone.now" }""")]
    [InlineData("""{ "person": "gone" }""")]
    [InlineData("""{ "person": "subject" }""")]
    [InlineData("""{ "permission": "gone.now" }, { "role": "support" }""")]
    public async Task ABrokenWhoAdmitsNobodyAndIsNotNamed(string who)
    {
        var host = new Host(Go($$""" "who": [{{who}}] """));
        host.Granted.Add("gone.now");

        WorkflowException refused = await host.RefusedAsync("a", "go");

        Assert.Equal(WorkflowErrors.NotAllowed, refused.Code);
        Assert.Equal(
            (await host.RefusedAsync("a", "unknown")).ClientError!.Description,
            refused.ClientError!.Description
        );
        Assert.Empty(await host.OffersAsync("a"));

        var admitted = new Host(
            Go($$""" "who": [{{who}}, { "role": "boss" }] """)
        );
        admitted.Roles.Held.Add("boss");
        Assert.Equal(
            WorkflowErrors.Broken,
            (await admitted.RefusedAsync("a", "go")).Code
        );
    }

    [Theory]
    [InlineData("""{ "person": "assignee" }""", WorkflowErrors.NotAllowed)]
    [InlineData(
        """{ "person": "assignee" }, { "everyone": true }""",
        WorkflowErrors.Broken
    )]
    public async Task APersonThatCannotBeReadIsToldToWhoIsAdmitted(
        string who,
        string code
    )
    {
        var host = new Host(Go($$""" "who": [{{who}}] """))
        {
            Loaded = WorkflowValue.Unreadable,
        };

        Assert.Equal(code, (await host.RefusedAsync("a", "go")).Code);
    }

    [Fact]
    public async Task AnUnreadableValueBreaksTheTransitionAlsoWhenAnotherConditionIsMet()
    {
        var host = new Host(
            When(
                """{ "any": [{ "field": "subject", "is": "not-empty" }, { "field": "priority", "is": "empty" }] }"""
            )
        );
        host.Values["priority"] = WorkflowValue.Unreadable;

        WorkflowException exception = await host.RefusedAsync("a", "go");

        Assert.Equal(WorkflowErrors.Broken, exception.Code);
        Assert.Contains(
            "priority",
            exception.ClientError!.Description,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheFloorOfAnActionHoldsWhateverWhoSays()
    {
        string json = Definition(
            """
            { "key": "go", "from": ["a"], "to": "b", "label": { "en": "Go" }, "who": [{ "everyone": true }],
              "trigger": "customer-answered", "then": [{ "action": "refund" }] }
            """,
            """{ "to": "a", "then": [{ "action": "refund" }] }"""
        );
        var host = new Host(json);

        Assert.Equal(
            WorkflowErrors.NotAllowed,
            (await host.RefusedAsync("a", "go")).Code
        );
        Assert.Empty(await host.OffersAsync("a"));
        Assert.Equal(
            WorkflowErrors.NotAllowed,
            (
                await Assert.ThrowsAsync<WorkflowException>(() =>
                    host.TriggerAsync("a")
                )
            ).Code
        );
        Assert.Equal(
            WorkflowErrors.NotAllowed,
            (
                await Assert.ThrowsAsync<WorkflowException>(() =>
                    host.Rules().StartAsync(default).AsTask()
                )
            ).Code
        );

        host.Granted.Add("orders.refund");
        Assert.Equal("everyone", (await host.MoveAsync("a", "go")).Authority);
        Assert.NotNull(await host.TriggerAsync("a"));
        WorkflowDecision start = await host.Rules().StartAsync(default);
        Assert.Null(start.From);
        Assert.Equal("a", start.To.Key);
        Assert.Equal("start", start.Authority);
        Assert.Single(start.Effects);
    }

    [Fact]
    public async Task TheStartIsCheckedAndItsTextsAreRead()
    {
        var host = new Host(
            Definition("", $$"""{ "to": "a", "then": [{{Mail}}] }""")
        );
        await host.Rules().StartAsync(default);
        Assert.Equal(["requester", "subject", "price"], host.Read);

        var broken = new Host(
            Definition("", """{ "to": "a", "then": [{ "action": "gone" }] }""")
        );
        Assert.Equal(
            WorkflowErrors.Broken,
            (
                await Assert.ThrowsAsync<WorkflowException>(() =>
                    broken.Rules().StartAsync(default).AsTask()
                )
            ).Code
        );
    }

    [Fact]
    public async Task AFieldThatTheReaderForgetsStopsTheCall()
    {
        var values = new WorkflowValues((_, _, _) => default);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            values.LoadAsync(["subject"], default).AsTask()
        );
        values.Set("assignee", WorkflowValue.Empty);
        Assert.Throws<InvalidOperationException>(() =>
            values.Loaded("assignee")
        );
    }

    [Fact]
    public void EveryFieldWithPersonsKeepsItsLoadedValue()
    {
        var values = new WorkflowValues((_, _, _) => default);
        values.SetPeople(
            "assignee",
            WorkflowValue.People([Person(Anna)]),
            WorkflowValue.Empty
        );
        values.SetPeople("watchers", WorkflowValue.Empty, WorkflowValue.Empty);

        Assert.False(values.Loaded("assignee").IsEmpty);
        Assert.True(values.Current("assignee").IsEmpty);
    }

    [Fact]
    public async Task FieldsAreReadOnceAndOnlyWhenTheyAreNamed()
    {
        var host = new Host(
            Definition(
                $$"""
                { "key": "go", "from": ["a"], "to": "b", "label": { "en": "Go" }, "who": [{ "everyone": true }],
                  "when": { "all": [{ "field": "subject", "is": "not-empty" }, { "field": "subject", "is": "contains", "value": "fire" }] },
                  "then": [{{Mail}}] },
                { "key": "other", "from": ["a"], "to": "c", "label": { "en": "Other" }, "who": [{ "everyone": true }],
                  "when": { "all": [{ "field": "due", "is": "empty" }] } }
                """
            )
        );

        await host.MoveAsync("a", "go");

        Assert.Equal(["subject", "requester", "price"], host.Read);
    }

    [Fact]
    public async Task RecipientsAreReadBeforeAnythingChanges()
    {
        const string Notify = """
            { "notify": { "to": [{ "person": "assignee" }, { "role": "support" }], "title": { "en": "T" }, "text": { "en": "X" } } }
            """;
        var host = new Host(Then(Notify));
        await host.MoveAsync("a", "go");
        Assert.Equal(["assignee"], host.Read);

        var unreadable = new Host(Then(Mail));
        unreadable.Values["requester"] = WorkflowValue.Unreadable;
        Assert.Equal(
            WorkflowErrors.Broken,
            (await unreadable.RefusedAsync("a", "go")).Code
        );
    }

    [Theory]
    [InlineData("price")]
    [InlineData("requester")]
    public async Task AFieldThatFailsToBeReadStopsTheMove(string field)
    {
        var host = new Host(Then(Mail));
        host.Values.Remove(field);

        await Assert.ThrowsAsync<KeyNotFoundException>(() =>
            host.MoveAsync("a", "go")
        );
    }

    [Fact]
    public async Task TheFirstTransitionWhoseConditionsAreMetAnswersToATrigger()
    {
        var host = new Host(
            Definition(
                """
                { "key": "never", "from": ["a"], "to": "b", "label": { "en": "1" }, "trigger": "customer-answered",
                  "when": { "all": [{ "field": "subject", "is": "empty" }] } },
                { "key": "elsewhere", "from": ["b"], "to": "c", "label": { "en": "2" }, "trigger": "customer-answered" },
                { "key": "buried", "from": ["a"], "to": "old", "label": { "en": "3" }, "trigger": "customer-answered" },
                { "key": "first", "from": ["a"], "to": "c", "label": { "en": "4" }, "trigger": "customer-answered" },
                { "key": "second", "from": ["a"], "to": "b", "label": { "en": "5" }, "trigger": "customer-answered" }
                """
            )
        )
        {
            Actor = new("jobs", "mail-reader", PermissionActorKind.Workload),
        };

        WorkflowDecision? decision = await host.TriggerAsync("a");

        Assert.Equal("first", decision!.Transition!.Key);
        Assert.Equal("trigger:customer-answered", decision.Authority);
        Assert.Null(await host.TriggerAsync("c"));
        Assert.Null(await host.TriggerAsync("lost"));
    }

    [Fact]
    public async Task ABrokenTransitionStopsATrigger()
    {
        var host = new Host(
            Definition(
                """
                { "key": "broken", "from": ["a"], "to": "b", "label": { "en": "1" }, "trigger": "customer-answered",
                  "when": { "all": [{ "field": "custom.gone", "is": "empty" }] } },
                { "key": "next", "from": ["a"], "to": "c", "label": { "en": "2" }, "trigger": "customer-answered" }
                """
            )
        );

        Assert.Equal(
            WorkflowErrors.Broken,
            (
                await Assert.ThrowsAsync<WorkflowException>(() =>
                    host.TriggerAsync("a")
                )
            ).Code
        );
    }

    [Fact]
    public async Task ATriggerThatTheKindDoesNotDeclareIsAMistakeOfTheCode() =>
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new Host(Sample).TriggerAsync("new", "silent")
        );

    [Fact]
    public async Task ButtonsAreThoseOfTheActorWithTheirMessage()
    {
        var host = new Host(
            Definition(
                """
                { "key": "yes", "from": ["a"], "to": "b", "label": { "en": "1" }, "who": [{ "role": "support" }] },
                { "key": "later", "from": ["a"], "to": "c", "label": { "en": "2" }, "who": [{ "role": "support" }],
                  "when": { "all": [{ "field": "subject", "is": "empty" }] }, "message": { "en": "Wait", "it": "Aspetta" } },
                { "key": "forbidden", "from": ["a"], "to": "b", "label": { "en": "3" }, "who": [{ "role": "boss" }] },
                { "key": "elsewhere", "from": ["b"], "to": "c", "label": { "en": "4" }, "who": [{ "everyone": true }] },
                { "key": "auto", "from": ["a"], "to": "b", "label": { "en": "5" }, "trigger": "customer-answered" },
                { "key": "buried", "from": ["a"], "to": "old", "label": { "en": "6" }, "who": [{ "everyone": true }] }
                """
            )
        );
        host.Roles.Held.Add("support");

        IReadOnlyList<WorkflowOffer> offers = await host.OffersAsync("a", "it");

        Assert.Equal(
            [("yes", true, null), ("later", false, "Aspetta")],
            offers.Select(offer =>
                (offer.Transition.Key, offer.Allowed, offer.Message)
            )
        );
        Assert.Equal(0, host.PermissionsAsked);
        // Each role is asked once, whatever the number of buttons.
        Assert.Equal(["support", "boss"], host.Roles.Asked);
        Assert.Empty(await host.OffersAsync("lost"));
    }

    [Fact]
    public async Task APermissionIsAskedOnceForAllTheButtons()
    {
        const string Rest = """
            "from": ["a"], "to": "b", "label": { "en": "1" }, "who": [{ "permission": "orders.refund" }], "then": [{ "action": "refund" }]
            """;
        var host = new Host(
            Definition(
                $$"""{ "key": "x", {{Rest}} }, { "key": "y", {{Rest}} }"""
            )
        );
        host.Granted.Add("orders.refund");

        Assert.Equal(2, (await host.OffersAsync("a")).Count);
        Assert.Equal(1, host.PermissionsAsked);
    }

    [Fact]
    public async Task TheHostIsAskedAboutTheEntityInItsScope()
    {
        var host = new Host(
            Go(
                """ "who": [{ "permission": "orders.refund" }, { "role": "support" }] """
            )
        );
        host.Roles.Held.Add("support");

        await host.MoveAsync("a", "go");

        Assert.Equal(Host.Entity, host.Resource);
        Assert.Equal(Host.Entity, host.Roles.Entity);
        Assert.Equal("company:1", host.Roles.Scope);
    }

    [Fact]
    public async Task APortThatFailsStopsTheMove()
    {
        var host = new Host(Go(""" "who": [{ "role": "support" }] """));
        host.Roles.Fails = true;

        await Assert.ThrowsAsync<TimeoutException>(() =>
            host.MoveAsync("a", "go")
        );
        await Assert.ThrowsAsync<TimeoutException>(() => host.OffersAsync("a"));
    }

    [Fact]
    public async Task WhoIsInBothListsPassesTheConditionsWithAReason()
    {
        var host = new Host(Pass());
        host.Roles.Held.UnionWith(["support", "boss"]);

        WorkflowDecision decision = await host.MoveAsync(
            "a",
            "go",
            reason: " \n The customer waits.\t"
        );

        Assert.Equal("b", decision.To.Key);
        Assert.Equal("role:support", decision.Authority);
        Assert.Equal("The customer waits.", decision.Override!.Reason);
        Assert.Equal("role:boss", decision.Override.Authority);
        Assert.Equal(
            [new("$.transitions[0].when.all[0]", "subject", "empty")],
            decision.Override.Unmet
        );
        Assert.True(Assert.Single(await host.OffersAsync("a")).CanOverride);
    }

    // The reason, its length included, changes nothing for somebody who may not pass.
    [Theory]
    [InlineData("support", WorkflowErrors.ConditionNotMet)]
    [InlineData("boss", WorkflowErrors.NotAllowed)]
    [InlineData("nobody", WorkflowErrors.NotAllowed)]
    public async Task WhoIsInOneListOnlyIsRefusedAsBefore(
        string role,
        string code
    )
    {
        var host = new Host(Pass());
        host.Roles.Held.Add(role);

        foreach (string? reason in new[] { null, "Urgent", new('x', 5000) })
        {
            if (code == WorkflowErrors.ConditionNotMet)
            {
                await RefusedAsBeforeAsync(host, reason);
            }
            Assert.Equal(
                code,
                (await host.RefusedAsync("a", "go", reason: reason)).Code
            );
        }
        Assert.DoesNotContain(await host.OffersAsync("a"), offer =>
            offer.CanOverride
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" \t\r\n\u00a0")]
    public async Task WithoutAReasonNobodyPassesAndNobodyIsAsked(string? reason)
    {
        var host = new Host(Pass());
        host.Roles.Held.UnionWith(["support", "boss"]);

        await RefusedAsBeforeAsync(host, reason);

        Assert.Equal(["support"], host.Roles.Asked);
    }

    [Fact]
    public async Task AReasonHasAThousandCharactersWithoutTheSpacesAround()
    {
        var host = new Host(Pass());
        host.Roles.Held.UnionWith(["support", "boss"]);
        string longest = new('x', 1000);

        Assert.Equal(
            longest,
            (await host.MoveAsync("a", "go", reason: "  " + longest + "\n"))
                .Override!
                .Reason
        );
        WorkflowException refused = await host.RefusedAsync(
            "a",
            "go",
            reason: longest + "x"
        );
        Assert.Equal(WorkflowErrors.ReasonTooLong, refused.Code);
        Assert.Contains(
            "1000",
            refused.ClientError!.Description,
            StringComparison.Ordinal
        );
    }

    // Nor does an override that is broken, or that the host cannot keep, stop it.
    [Theory]
    [InlineData("""{ "role": "boss" }""", true)]
    [InlineData("""{ "role": "boss" }""", false)]
    [InlineData("""{ "role": "boss" }, { "person": "gone" }""", true)]
    public async Task AReasonIsIgnoredWhenTheConditionsAreMet(
        string who,
        bool overrides
    )
    {
        var host = new Host(Pass(who)) { Overrides = overrides };
        host.Roles.Held.UnionWith(["support", "boss"]);
        host.Values["subject"] = WorkflowValue.Empty;

        WorkflowDecision decision = await host.MoveAsync(
            "a",
            "go",
            reason: new('x', 5000)
        );

        Assert.Null(decision.Override);
        WorkflowOffer offer = Assert.Single(await host.OffersAsync("a"));
        Assert.True(offer.Allowed);
        Assert.False(offer.CanOverride);
        Assert.DoesNotContain("boss", host.Roles.Asked);
    }

    // A version that a host with the audit trail published, in one without.
    [Fact]
    public async Task WithoutTheAuditTrailNobodyPasses()
    {
        var host = new Host(Pass()) { Overrides = false };
        host.Roles.Held.UnionWith(["support", "boss"]);

        await RefusedAsBeforeAsync(host, "Urgent");

        WorkflowOffer offer = Assert.Single(await host.OffersAsync("a", "it"));
        Assert.Equal(
            (false, "Aspetta", false),
            (offer.Allowed, offer.Message, offer.CanOverride)
        );
    }

    [Fact]
    public async Task AReasonPassesOnlyTheConditions()
    {
        const string Reason = "Urgent";
        Host Boss(string json)
        {
            var host = new Host(json);
            host.Roles.Held.UnionWith(["support", "boss"]);
            return host;
        }
        async Task<string> CodeAsync(Host host, string state = "a") =>
            (await host.RefusedAsync(state, "go", reason: Reason)).Code;

        Assert.Equal(
            WorkflowErrors.OtherState,
            await CodeAsync(Boss(Pass()), "b")
        );
        // The permission of an action.
        Host refund = Boss(
            Pass(more: """, "then": [{ "action": "refund" }]""")
        );
        Assert.Equal(WorkflowErrors.NotAllowed, await CodeAsync(refund));
        refund.Granted.Add("orders.refund");
        Assert.NotNull(
            (await refund.MoveAsync("a", "go", reason: Reason)).Override
        );
        // A condition that names nothing, one that cannot be read, and an effect that is gone.
        Assert.Equal(
            WorkflowErrors.Broken,
            await CodeAsync(
                Boss(Pass(when: """{ "field": "gone", "is": "empty" }"""))
            )
        );
        Host unreadable = Boss(
            Pass(when: """{ "field": "priority", "is": "empty" }""")
        );
        unreadable.Values["priority"] = WorkflowValue.Unreadable;
        Assert.Equal(WorkflowErrors.Broken, await CodeAsync(unreadable));
        Assert.False(
            Assert.Single(await unreadable.OffersAsync("a")).CanOverride
        );
        Assert.Equal(
            WorkflowErrors.Broken,
            await CodeAsync(
                Boss(Pass(more: """, "then": [{ "action": "gone" }]"""))
            )
        );
    }

    [Fact]
    public async Task ATriggerNeverPasses()
    {
        var host = new Host(
            Pass(
                """{ "everyone": true }""",
                """, "trigger": "customer-answered" """
            )
        );
        host.Roles.Held.Add("support");

        Assert.Null(await host.TriggerAsync("a"));
        Assert.NotNull(
            (await host.MoveAsync("a", "go", reason: "Urgent")).Override
        );
    }

    // As in who: only somebody whom another entry admits learns what is missing.
    [Theory]
    [InlineData("""{ "permission": "gone.now" }""")]
    [InlineData("""{ "person": "gone" }""")]
    [InlineData("""{ "person": "subject" }""")]
    public async Task ABrokenOverrideAdmitsNobody(string who)
    {
        var host = new Host(Pass(who));
        host.Roles.Held.UnionWith(["support", "boss"]);
        host.Granted.Add("gone.now");
        await RefusedAsBeforeAsync(host, "Urgent");

        var admitted = new Host(Pass(who + """, { "role": "boss" }"""));
        admitted.Roles.Held.UnionWith(["support", "boss"]);
        Assert.Equal(
            WorkflowErrors.Broken,
            (await admitted.RefusedAsync("a", "go", reason: "Urgent")).Code
        );
        // The button keeps its message, and does not offer what would fail.
        WorkflowOffer offer = Assert.Single(
            await admitted.OffersAsync("a", "it")
        );
        Assert.Equal(("Aspetta", false), (offer.Message, offer.CanOverride));
        await RefusedAsBeforeAsync(admitted, null);
    }

    // A human whose subject is no user id: nobody knows whether they are the assignee.
    [Theory]
    [InlineData("""{ "field": "assignee", "is": "not-actor" }""")]
    [InlineData(
        """{ "field": "subject", "is": "empty" }, { "field": "assignee", "is": "not-actor" }"""
    )]
    [InlineData(
        """{ "any": [{ "field": "subject", "is": "empty" }, { "field": "assignee", "is": "not-actor" }] }"""
    )]
    [InlineData(
        """{ "field": "subject", "is": "empty" }, { "any": [{ "field": "priority", "is": "not-empty" }, { "field": "assignee", "is": "actor" }] }"""
    )]
    public async Task APersonWhoCannotBeComparedNeverPasses(string when)
    {
        Host As(PermissionActor actor)
        {
            var host = new Host(Pass(when: when)) { Actor = actor };
            host.Roles.Held.UnionWith(["support", "boss"]);
            return host;
        }
        Host unknown = As(Human(Anna) with { Subject = "anna" });

        foreach (string reason in new[] { "Urgent", new('x', 5000) })
        {
            WorkflowException refused = await unknown.RefusedAsync(
                "a",
                "go",
                "it",
                reason
            );
            Assert.Equal(WorkflowErrors.ConditionNotMet, refused.Code);
            Assert.Equal("Aspetta", refused.ClientError!.Description);
            Assert.NotEmpty(refused.UnmetConditions);
        }
        WorkflowOffer offer = Assert.Single(
            await unknown.OffersAsync("a", "it")
        );
        Assert.Equal(
            (false, "Aspetta", false),
            (offer.Allowed, offer.Message, offer.CanOverride)
        );

        // The assignee, who is known, passes the same conditions.
        Host known = As(Human(Anna));
        Assert.NotNull(
            (await known.MoveAsync("a", "go", reason: "Urgent")).Override
        );
        Assert.True(Assert.Single(await known.OffersAsync("a")).CanOverride);
    }

    // There is nobody to compare with.
    [Fact]
    public async Task AnEmptyPersonIsAConditionLikeAnother()
    {
        var host = new Host(
            Pass(when: """{ "field": "assignee", "is": "not-actor" }""")
        )
        {
            Actor = Human(Anna) with { Subject = "anna" },
            Loaded = WorkflowValue.Empty,
        };
        host.Roles.Held.UnionWith(["support", "boss"]);

        Assert.NotNull(
            (await host.MoveAsync("a", "go", reason: "Urgent")).Override
        );
    }

    // The field is read for the override alone, before the decision, and as it was loaded.
    [Fact]
    public async Task APersonPassesAsLoaded()
    {
        const string Assignee = """{ "person": "assignee" }""";
        var host = new Host(Pass(Assignee));
        host.Roles.Held.Add("support");
        host.Values["assignee"] = WorkflowValue.Empty;

        Assert.Equal(
            "person:assignee",
            (await host.MoveAsync("a", "go", reason: "Urgent"))
                .Override!
                .Authority
        );
        Assert.Equal(["subject", "assignee"], host.Read);
        Assert.True(Assert.Single(await host.OffersAsync("a")).CanOverride);

        // A request cannot first make its sender the assignee.
        host.Values["assignee"] = host.Loaded;
        host.Loaded = WorkflowValue.People([Person(Bruno)]);
        await RefusedAsBeforeAsync(host, "Urgent");
        Assert.False(Assert.Single(await host.OffersAsync("a")).CanOverride);
    }

    // The first button asks for a subject that is empty, and a boss may pass that.
    private static string Pass(
        string who = """{ "role": "boss" }""",
        string more = "",
        string when = """{ "field": "subject", "is": "empty" }"""
    ) =>
        Go(
            $$"""
            "who": [{ "role": "support" }], "when": { "all": [{{when}}] }, "message": { "en": "Wait", "it": "Aspetta" },
              "override": { "who": [{{who}}] }{{more}}
            """
        );

    private static async Task RefusedAsBeforeAsync(Host host, string? reason)
    {
        WorkflowException refused = await host.RefusedAsync(
            "a",
            "go",
            "it",
            reason
        );
        Assert.Equal(WorkflowErrors.ConditionNotMet, refused.Code);
        Assert.Equal("Aspetta", refused.ClientError!.Description);
        Assert.Equal(
            new("$.transitions[0].when.all[0]", "subject", "empty"),
            Assert.Single(refused.UnmetConditions)
        );
    }

    private sealed class Host(string json) : IPermissionAuthorizer
    {
        public static readonly PermissionResource Entity = new(
            "ticket",
            "42",
            "company:1"
        );

        private readonly WorkflowDefinition _definition =
            WorkflowDefinition.Load(json);

        public HashSet<string> Granted { get; } = [];

        public FakeRoles Roles { get; } = new();

        public bool UsesRoles { get; init; } = true;

        // Whether the host has the audit trail.
        public bool Overrides { get; init; } = true;

        public PermissionActor Actor { get; init; } = Human(Anna);

        public PermissionResource? Resource { get; private set; }

        public int PermissionsAsked { get; private set; }

        public List<string> Read { get; } = [];

        public WorkflowValue Loaded { get; set; } =
            WorkflowValue.People([Person(Anna)]);

        public Dictionary<string, WorkflowValue> Values { get; } =
            new()
            {
                ["subject"] = WorkflowValue.Text("Fire"),
                ["resolution"] = WorkflowValue.Empty,
                ["price"] = WorkflowValue.Number(10),
                ["priority"] = WorkflowValue.Choice("High"),
                ["due"] = WorkflowValue.Empty,
                ["assignee"] = WorkflowValue.People([Person(Anna)]),
                ["requester"] = WorkflowValue.Address("anna@example.org"),
            };

        public Task<bool> IsGrantedAsync(
            PermissionRequest request,
            CancellationToken cancellationToken = default
        )
        {
            Resource = request.Resource;
            PermissionsAsked++;
            return Task.FromResult(Granted.Contains(request.Permission.Id));
        }

        public WorkflowRules Rules() =>
            new(
                _definition,
                new WorkflowCatalog(Kind with { Overrides = Overrides }),
                new WorkflowValues(ReadAsync),
                new WorkflowAdmission(
                    new WorkflowActor(Actor),
                    Entity,
                    "company:1",
                    new PermissionChecker(
                        new PermissionCatalog(
                            Kind.Permissions.Select(
                                id => new PermissionDefinition(
                                    id,
                                    "helpdesk",
                                    "A permission"
                                )
                            )
                        ),
                        this
                    ),
                    UsesRoles ? Roles : null
                ),
                new WorkflowMoment(Now, Rome)
            );

        public Task<WorkflowDecision> MoveAsync(
            string state,
            string key,
            string? language = null,
            string? reason = null
        ) => Rules().MoveAsync(state, key, language, reason, default).AsTask();

        public Task<WorkflowException> RefusedAsync(
            string state,
            string key,
            string? language = null,
            string? reason = null
        ) =>
            Assert.ThrowsAsync<WorkflowException>(() =>
                MoveAsync(state, key, language, reason)
            );

        public Task<WorkflowDecision?> TriggerAsync(
            string state,
            string trigger = "customer-answered"
        ) => Rules().TriggerAsync(state, trigger, default).AsTask();

        public Task<IReadOnlyList<WorkflowOffer>> OffersAsync(
            string state,
            string? language = null
        ) => Rules().OffersAsync(state, language, default).AsTask();

        private ValueTask ReadAsync(
            IReadOnlyList<string> fields,
            WorkflowValues values,
            CancellationToken cancellationToken
        )
        {
            foreach (string field in fields)
            {
                Read.Add(field);
                if (field == "assignee")
                {
                    values.SetPeople(field, Loaded, Values[field]);
                }
                else
                {
                    values.Set(field, Values[field]);
                }
            }
            return default;
        }
    }

    private sealed class FakeRoles : IWorkflowRoles
    {
        public HashSet<string> Held { get; } = [];

        public List<string> Asked { get; } = [];

        public PermissionResource? Entity { get; private set; }

        public string? Scope { get; private set; }

        public bool Fails { get; set; }

        public Task<IReadOnlyList<WorkflowOption>> ListAsync(
            string scope,
            CancellationToken cancellationToken
        ) => Task.FromResult<IReadOnlyList<WorkflowOption>>([]);

        public Task<bool> HasAsync(
            string scope,
            PermissionActor actor,
            string role,
            PermissionResource entity,
            CancellationToken cancellationToken
        )
        {
            if (Fails)
            {
                throw new TimeoutException();
            }
            Asked.Add(role);
            Entity = entity;
            Scope = scope;
            return Task.FromResult(Held.Contains(role));
        }
    }
}
