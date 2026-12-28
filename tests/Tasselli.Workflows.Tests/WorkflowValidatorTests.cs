using System.Globalization;
using static Tasselli.Workflows.Tests.WorkflowFixture;

namespace Tasselli.Workflows.Tests;

public sealed class WorkflowValidatorTests
{
    private const string Everyone = """ "who": [{ "everyone": true }] """;

    [Fact]
    public void AnEmptyDefinitionSaysWhatIsMissing() =>
        Assert.Equal(
            [
                Problem("Missing", "$.languages"),
                Problem("Missing", "$.states"),
                Problem("Missing", "$.start.to"),
            ],
            Problems("{}")
        );

    [Fact]
    public void EveryProblemIsListedWithItsPlace() =>
        Assert.Equal(
            [
                Problem("UnknownLanguage", "$.languages[1]"),
                Problem("Duplicate", "$.languages[2]"),
                Problem("Missing", "$.states[0].label.en"),
                Problem("UnknownCategory", "$.states[0].category"),
                Problem("InvalidKey", "$.states[0].marks[0]"),
                Problem("InvalidKey", "$.states[1].key"),
                Problem("Duplicate", "$.states[2].key"),
                Problem("Missing", "$.states[3]"),
                Problem("RetiredState", "$.start.to"),
                Problem("UnknownLanguage", "$.languages[3]"),
                Problem("UnknownMark", "$.states[0].marks[1]"),
            ],
            Problems(
                """
                {
                  "languages": ["en", "?", "EN", "fr"],
                  "start": { "to": "a" },
                  "states": [
                    { "key": "a", "label": { "fr": "A" }, "category": "later", "marks": ["?", "lost"], "retired": true },
                    { "key": "b c", "label": { "en": "B" }, "category": "done" },
                    { "key": "A", "label": { "en": "A" }, "category": "done" },
                    null
                  ]
                }
                """
            )
        );

    [Fact]
    public void AnOverrideIsChecked()
    {
        const string When = """
            "when": { "all": [{ "field": "subject", "is": "empty" }] }
            """;
        const string Boss =
            """ "override": { "who": [{ "everyone": true }] } """;

        Assert.Empty(Problems(Go($"{Everyone}, {When}, {Boss}")));
        // There is nothing to pass.
        Assert.Equal(
            [Problem("Missing", "$.transitions[0].when")],
            Problems(Go($"{Everyone}, {Boss}"))
        );
        Assert.Equal(
            [Problem("Missing", "$.transitions[0].when")],
            Problems(Go($"""{Everyone}, "when": null, {Boss}"""))
        );
        // Only the trigger makes it.
        Assert.Equal(
            [Problem("Missing", "$.transitions[0].who")],
            Problems(
                Go(
                    $"""
                    "trigger": "customer-answered", {When}, {Boss}
                    """
                )
            )
        );
        foreach (string empty in new[] { "{}", """{ "who": [] }""" })
        {
            Assert.Equal(
                [Problem("Missing", "$.transitions[0].override.who")],
                Problems(Go($"""{Everyone}, {When}, "override": {empty}"""))
            );
        }
        Assert.Equal(
            [Problem("Malformed", "$.transitions[0].override.reason")],
            Problems(
                Go(
                    $$"""{{Everyone}}, {{When}}, "override": { "who": [{ "everyone": true }], "reason": true }"""
                )
            )
        );
        Assert.Equal(
            [Problem("TooMany", "$.transitions[0].override.who")],
            Problems(
                Go(
                    $$"""{{Everyone}}, {{When}}, "override": { "who": [{{string.Join(
                        ',',
                        Enumerable.Repeat("""{ "everyone": true }""", 21)
                    )}}] }"""
                )
            )
        );
        Assert.Equal(
            [
                Problem("InvalidEntry", "$.transitions[0].override.who[1]"),
                Problem(
                    "UnknownPermission",
                    "$.transitions[0].override.who[0].permission"
                ),
                Problem(
                    "WrongField",
                    "$.transitions[0].override.who[2].person"
                ),
                Problem("UnknownRole", "$.transitions[0].override.who[3].role"),
            ],
            Problems(
                Go(
                    $$"""
                    {{Everyone}}, {{When}}, "override": { "who": [{ "permission": "gone" }, {}, { "person": "subject" }, { "role": "gone" }] }
                    """
                )
            )
        );
    }

    [Fact]
    public void AnOverrideNeedsTheAuditTrail() =>
        Assert.Equal(
            [Problem("AuditRequired", "$.transitions[0].override")],
            Problems(
                Go(
                    $$"""
                    {{Everyone}}, "when": { "all": [{ "field": "subject", "is": "empty" }] }, "override": { "who": [{ "everyone": true }] }
                    """
                ),
                new WorkflowCatalog(Kind with { Overrides = false })
            )
        );

    [Fact]
    public void TransitionsAreChecked() =>
        Assert.Equal(
            [
                Problem("Missing", "$.transitions[0].key"),
                Problem("Missing", "$.transitions[0].label"),
                Problem("Missing", "$.transitions[0].to"),
                Problem("NobodyCan", "$.transitions[0]"),
                Problem("Missing", "$.transitions[0].from"),
                Problem("SameState", "$.transitions[1].from[0]"),
                Problem("UnknownState", "$.transitions[1].from[1]"),
                Problem("Duplicate", "$.transitions[1].from[3]"),
                Problem("Duplicate", "$.transitions[2].key"),
                Problem("UnknownState", "$.transitions[2].to"),
                Problem("UnknownTrigger", "$.transitions[2].trigger"),
            ],
            Problems(
                Definition(
                    """
                    { "who": [] },
                    { "key": "x", "from": ["b", "z", "a", "a"], "to": "b", "label": { "en": "X" }, "who": [{ "everyone": true }] },
                    { "key": "x", "from": "*", "to": "z", "label": { "en": "X" }, "trigger": "silent" }
                    """
                )
            )
        );

    [Fact]
    public void WhoIsChecked()
    {
        WorkflowCatalog catalog = Catalog.In(
            new WorkflowScopeInfo { Roles = [new("support", "Support")] }
        );

        Assert.Equal(
            [
                Problem("InvalidEntry", "$.transitions[0].who[0]"),
                Problem("InvalidEntry", "$.transitions[0].who[1]"),
                Problem("InvalidEntry", "$.transitions[0].who[2]"),
                Problem(
                    "UnknownPermission",
                    "$.transitions[0].who[3].permission"
                ),
                Problem("UnknownField", "$.transitions[0].who[4].person"),
                Problem("WrongField", "$.transitions[0].who[5].person"),
                Problem("UnknownRole", "$.transitions[0].who[6].role"),
            ],
            Problems(
                Go(
                    """
                    "who": [
                      {},
                      { "everyone": false },
                      { "role": "support", "everyone": true },
                      { "permission": "helpdesk.delete" },
                      { "person": "nobody" },
                      { "person": "subject" },
                      { "role": "boss" },
                      { "role": "support" }
                    ]
                    """
                ),
                catalog
            )
        );
    }

    [Fact]
    public void WithoutRolesOfTheHostNoRoleIsPublished() =>
        Assert.Equal(
            [Problem("UnknownRole", "$.transitions[0].who[0].role")],
            Problems(Go(""" "who": [{ "role": "boss" }] """))
        );

    [Theory]
    [InlineData(
        """{ "field": "subject", "is": "empty" }""",
        "InvalidEntry",
        ""
    )]
    [InlineData("""{ "all": [] }""", "Missing", ".all")]
    [InlineData("""{ "any": [] }""", "Missing", ".any")]
    [InlineData("""{ "any": [{}] }""", "InvalidEntry", ".any[0]")]
    [InlineData("""{ "any": [null] }""", "Missing", ".any[0]")]
    [InlineData(
        """{ "all": [{ "field": "subject", "is": "empty" }], "any": [{ "field": "subject", "is": "empty" }] }""",
        "InvalidEntry",
        ""
    )]
    [InlineData(
        """{ "all": [{ "field": "subject", "is": "empty", "any": [] }] }""",
        "InvalidEntry",
        ".all[0]"
    )]
    [InlineData(
        """{ "all": [{ "field": "subject" }] }""",
        "Missing",
        ".all[0].is"
    )]
    [InlineData(
        """{ "all": [{ "is": "empty" }] }""",
        "Missing",
        ".all[0].field"
    )]
    [InlineData(
        """{ "all": [{ "field": "subject", "is": "like", "value": "a" }] }""",
        "UnknownOperator",
        ".all[0].is"
    )]
    [InlineData(
        """{ "all": [{ "field": "subject", "is": "less", "value": 1 }] }""",
        "UnknownOperator",
        ".all[0].is"
    )]
    [InlineData(
        """{ "all": [{ "field": "requester", "is": "equal", "value": "a" }] }""",
        "UnknownOperator",
        ".all[0].is"
    )]
    [InlineData(
        """{ "all": [{ "field": "subject", "is": "empty", "value": 1 }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "subject", "is": "equal" }] }""",
        "Missing",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "subject", "is": "contains", "value": "" }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "subject", "is": "contains", "value": true }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "price", "is": "equal", "value": "1" }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "price", "is": "equal", "value": 1e99 }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "due", "is": "on", "value": "27/12/2026" }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "due", "is": "within", "value": 1.5 }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "due", "is": "within", "value": -1 }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "answered", "is": "before", "value": "2026-12-27T10:00:00" }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "answered", "is": "older-than", "value": "P1M" }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "answered", "is": "older-than", "value": "P" }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "answered", "is": "older-than", "value": "P1DT" }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "answered", "is": "older-than", "value": "P999999W" }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "priority", "is": "one-of", "value": "High" }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "priority", "is": "one-of", "value": [] }] }""",
        "InvalidValue",
        ".all[0].value"
    )]
    [InlineData(
        """{ "all": [{ "field": "priority", "is": "none-of", "value": ["high", "Higher"] }] }""",
        "UnknownOption",
        ".all[0].value[1]"
    )]
    [InlineData(
        """{ "all": [{ "field": "gone", "is": "empty" }] }""",
        "UnknownField",
        ".all[0].field"
    )]
    [InlineData(
        """{ "any": [{ "all": [{ "any": [{ "all": [{ "field": "subject", "is": "empty" }] }] }] }] }""",
        "TooDeep",
        ".any[0].all[0].any[0]"
    )]
    public void ConditionsAreChecked(string group, string code, string place) =>
        Assert.Equal(
            [Problem(code, "$.transitions[0].when" + place)],
            Problems(When(group))
        );

    [Theory]
    [InlineData("""{ "field": "subject", "is": "equal", "value": "a" }""")]
    [InlineData("""{ "field": "price", "is": "at-least", "value": 1.50 }""")]
    [InlineData("""{ "field": "urgent", "is": "yes" }""")]
    [InlineData(
        """{ "field": "due", "is": "before", "value": "2026-12-27" }"""
    )]
    [InlineData("""{ "field": "due", "is": "older-than", "value": 14 }""")]
    [InlineData(
        """{ "field": "answered", "is": "after", "value": "2026-12-27T10:00Z" }"""
    )]
    [InlineData(
        """{ "field": "answered", "is": "after", "value": "2026-12-27T10:00:00.5+01:00" }"""
    )]
    [InlineData(
        """{ "field": "answered", "is": "within", "value": "P2WT12H30M" }"""
    )]
    [InlineData("""{ "field": "tags", "is": "all-of", "value": ["red"] }""")]
    [InlineData("""{ "field": "assignee", "is": "not-actor" }""")]
    [InlineData("""{ "field": "requester", "is": "not-empty" }""")]
    [InlineData(
        """{ "any": [{ "all": [{ "field": "subject", "is": "empty" }] }] }"""
    )]
    public void AConditionThatFitsHasNoProblem(string rule) =>
        Assert.Empty(Problems(When($$"""{ "all": [{{rule}}] }""")));

    [Fact]
    public void EffectsAreChecked()
    {
        WorkflowCatalog catalog = Catalog.In(
            new WorkflowScopeInfo { Roles = [new("support", "Support")] }
        );
        const string Text =
            """ "title": { "en": "T" }, "text": { "en": "X" } """;

        Assert.Equal(
            [
                Problem("InvalidEntry", "$.transitions[0].then[0]"),
                Problem("InvalidEntry", "$.transitions[0].then[1]"),
                Problem("Missing", "$.transitions[0].then[2].notify.to"),
                Problem("Missing", "$.transitions[0].then[2].notify.title"),
                Problem("Missing", "$.transitions[0].then[2].notify.text"),
                Problem(
                    "InvalidEntry",
                    "$.transitions[0].then[3].notify.to[0]"
                ),
                Problem(
                    "WrongField",
                    "$.transitions[0].then[3].notify.to[1].person"
                ),
                Problem(
                    "UnknownRole",
                    "$.transitions[0].then[3].notify.to[2].role"
                ),
                Problem("WrongField", "$.transitions[0].then[4].mail.to"),
                Problem("NotOffered", "$.transitions[0].then[5].webhook"),
                Problem("UnknownAction", "$.transitions[0].then[6].action"),
                Problem("Missing", "$.transitions[0].then[7].parameters.team"),
                Problem(
                    "UnknownParameter",
                    "$.transitions[0].then[7].parameters.who"
                ),
                Problem(
                    "UnknownOption",
                    "$.transitions[0].then[8].parameters.team"
                ),
            ],
            Problems(
                Then(
                    $$"""
                    {},
                    { "webhook": "ticket.closed", "action": "stop-timers" },
                    { "notify": {} },
                    { "notify": { "to": [{ "person": "assignee", "role": "support" }, { "person": "requester" }, { "role": "boss" }], {{Text}} } },
                    { "mail": { "to": "assignee", {{Text}} } },
                    { "webhook": "ticket.opened" },
                    { "action": "delete-all" },
                    { "action": "assign", "parameters": { "who": "me" } },
                    { "action": "assign", "parameters": { "team": "board" } },
                    { "action": "assign", "parameters": { "team": "sales" } }
                    """
                ),
                catalog
            )
        );
    }

    [Fact]
    public void AnEffectThatTheKindDoesNotOfferIsAProblem()
    {
        var catalog = new WorkflowCatalog(
            Kind with
            {
                Mail = false,
                Notifications = false,
                StartEffects = false,
            }
        );
        const string Notify = """
            { "notify": { "to": [{ "person": "assignee" }], "title": { "en": "T" }, "text": { "en": "X" } } }
            """;

        Assert.Equal(
            [
                Problem("NotOffered", "$.start.then"),
                Problem("NotOffered", "$.start.then[0].notify"),
            ],
            Problems(
                Definition("", $$"""{ "to": "a", "then": [{{Notify}}] }"""),
                catalog
            )
        );
        Assert.Equal(
            [Problem("NotOffered", "$.transitions[0].then[0].mail")],
            Problems(
                Then(
                    """{ "mail": { "to": "requester", "title": { "en": "T" }, "text": { "en": "X" } } }"""
                ),
                catalog
            )
        );
        Assert.Empty(
            Problems(
                Definition("", $$"""{ "to": "a", "then": [{{Notify}}] }""")
            )
        );
    }

    [Theory]
    [InlineData("{subject} {move.from} {move.to} {{x}}", null)]
    [InlineData("{vip} {requester} {tags}", null)]
    [InlineData("{gone}", "UnknownField")]
    [InlineData("{custom.gone}", "UnknownField")]
    [InlineData("{margin}", "WrongField")]
    [InlineData("{assignee}", "WrongField")]
    [InlineData("{urgent}", "WrongField")]
    [InlineData("{ subject }", "InvalidPlaceholder")]
    [InlineData("{subject", "InvalidPlaceholder")]
    [InlineData("a } b", "InvalidPlaceholder")]
    [InlineData("a {", "InvalidPlaceholder")]
    [InlineData("{}", "InvalidPlaceholder")]
    [InlineData("a\\u0007b", "InvalidText")]
    [InlineData("a\\nb", null)]
    [InlineData("  ", "Missing")]
    public void TheTextOfAnEffectIsChecked(string text, string? code)
    {
        string[] problems = Problems(
            Then(
                $$"""{ "mail": { "to": "requester", "title": { "en": "T" }, "text": { "en": "{{text}}" } } }"""
            )
        );
        const string Path = "$.transitions[0].then[0].mail.text";

        Assert.Equal(
            code switch
            {
                null => [],
                "UnknownField" or "WrongField" => [Problem(code, Path)],
                _ => [Problem(code, Path + ".en")],
            },
            problems
        );
    }

    [Fact]
    public void AMessageHasLinesAndANameHasNot() =>
        Assert.Equal(
            [Problem("InvalidText", "$.transitions[0].label.en")],
            Problems(
                Definition(
                    """
                    { "key": "go", "from": "*", "to": "b", "label": { "en": "a\nb" },
                      "who": [{ "everyone": true }], "message": { "en": "a\nb" } }
                    """
                )
            )
        );

    [Fact]
    public void ATitleHasNoLineBreak() =>
        Assert.Equal(
            [Problem("InvalidText", "$.transitions[0].then[0].mail.title.en")],
            Problems(
                Then(
                    """{ "mail": { "to": "requester", "title": { "en": "a\nb" }, "text": { "en": "x" } } }"""
                )
            )
        );

    [Fact]
    public void ATextIsInTheLanguagesOfTheWorkflow() =>
        Assert.Equal(
            [
                Problem("UnknownLanguage", "$.transitions[0].message.de"),
                Problem("UnknownLanguage", "$.transitions[0].message['x y']"),
                Problem("Missing", "$.transitions[0].message.en"),
            ],
            Problems(
                Go(
                    """ "who": [{ "everyone": true }], "message": { "it": "a", "de": "b", "x y": "c" } """
                )
            )
        );

    [Fact]
    public void TheTextsOfANotificationAreChecked() =>
        Assert.Equal(
            [
                Problem(
                    "UnknownField",
                    "$.transitions[0].then[0].notify.title"
                ),
                Problem("WrongField", "$.transitions[0].then[0].notify.text"),
            ],
            Problems(
                Then(
                    """{ "notify": { "to": [{ "person": "assignee" }], "title": { "en": "{gone}" }, "text": { "en": "{margin}" } } }"""
                )
            )
        );

    [Theory]
    [InlineData("null", "$")]
    [InlineData("""{ "start": null }""", "$.languages")]
    public void NullIsMissing(string json, string path) =>
        Assert.Equal(Problem("Missing", path), Problems(json)[0]);

    [Fact]
    public void EmptyKeysAreNoEntries() =>
        Assert.Equal(
            [
                Problem("InvalidEntry", "$.transitions[0].who[0]"),
                Problem("InvalidEntry", "$.transitions[0].who[1]"),
                Problem("InvalidEntry", "$.transitions[0].who[2]"),
                Problem("Missing", "$.transitions[0].who[3]"),
                Problem("InvalidEntry", "$.transitions[0].then[0]"),
                Problem("InvalidEntry", "$.transitions[0].then[1]"),
                Problem("Missing", "$.transitions[0].then[2].parameters.team"),
            ],
            Problems(
                    Go(
                        """
                        "who": [{ "permission": "" }, { "role": "" }, { "person": "" }, null],
                        "then": [{ "webhook": "" }, { "action": "" }, { "action": "assign", "parameters": { "team": "" } }]
                        """
                    )
                )
                .Distinct()
        );

    [Fact]
    public void APublishedStateIsRetiredNotRemoved()
    {
        WorkflowProblem problem = Assert.Single(
            WorkflowValidator
                .Validate(Definition(""), Catalog, ["a", "old", "waiting"], [])
                .Problems
        );

        Assert.Equal(WorkflowProblems.RemovedState, problem.Code);
        Assert.Contains(
            "waiting",
            problem.Description,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ADefinitionWithProblemsIsNotGiven()
    {
        Assert.Null(
            WorkflowValidator
                .Validate(Definition(""), Catalog, ["x"], [])
                .Definition
        );
        Assert.NotNull(
            WorkflowValidator
                .Validate(Definition(""), Catalog, [], [])
                .Definition
        );
    }

    [Fact]
    public void EveryLimitHoldsAtTheLastValueAndRefusesTheNext()
    {
        Check(WorkflowLimits.MaximumStates, "TooMany", "$.states", States);
        Check(
            WorkflowLimits.MaximumTransitions,
            "TooMany",
            "$.transitions",
            count =>
                Definition(
                    Join(count, index =>
                        $$"""{ "key": "t{{index}}", "from": "*", "to": "a", "label": { "en": "T" }, {{Everyone}} }"""
                    )
                )
        );
        Check(
            WorkflowLimits.MaximumWho,
            "TooMany",
            "$.transitions[0].who",
            count =>
                Go(
                    $$""" "who": [{{Join(count, _ => """{ "everyone": true }""")}}] """
                )
        );
        Check(
            WorkflowLimits.MaximumConditions,
            "TooMany",
            "$.transitions[0].when",
            count =>
                When(
                    $$"""{ "any": [{ "all": [{{Join(count - 1, _ => """{ "field": "subject", "is": "empty" }""")}}] }, { "field": "subject", "is": "empty" }] }"""
                )
        );
        Check(
            WorkflowLimits.MaximumEffects,
            "TooMany",
            "$.transitions[0].then",
            count => Then(Join(count, _ => """{ "action": "stop-timers" }"""))
        );
        Check(
            WorkflowLimits.MaximumRecipients,
            "TooMany",
            "$.transitions[0].then[0].notify.to",
            count =>
                Then(
                    $$"""{ "notify": { "to": [{{Join(count, _ => """{ "person": "assignee" }""")}}], "title": { "en": "T" }, "text": { "en": "X" } } }"""
                )
        );
        Check(
            WorkflowLimits.MaximumOptions,
            "TooMany",
            "$.transitions[0].when.all[0].value",
            count =>
                When(
                    $$"""{ "all": [{ "field": "priority", "is": "one-of", "value": [{{Join(count, _ => "\"High\"")}}] }] }"""
                )
        );
        Check(
            WorkflowLimits.MaximumTitleLength,
            "TooLong",
            "$.transitions[0].then[0].mail.title.en",
            count =>
                Then(
                    $$"""{ "mail": { "to": "requester", "title": { "en": "{{new string('x', count)}}" }, "text": { "en": "X" } } }"""
                )
        );
        Check(
            WorkflowLimits.MaximumTextLength,
            "TooLong",
            "$.transitions[0].message.en",
            count =>
                Go(
                    $$""" {{Everyone}}, "message": { "en": "{{new string('x', count)}}" } """
                )
        );
        Check(
            WorkflowLimits.MaximumKeyLength,
            "InvalidKey",
            "$.transitions[0].key",
            count =>
                Definition(
                    $$"""{ "key": "{{new string('x', count)}}", "from": "*", "to": "a", "label": { "en": "T" }, {{Everyone}} }"""
                ),
            limited: false
        );
    }

    [Fact]
    public void LanguagesHaveALimit()
    {
        var catalog = new WorkflowCatalog(Kind with { Languages = [] });
        static string Languages(int count) =>
            Definition("")
                .Replace(
                    "[\"en\", \"it\"]",
                    $$"""["en", "it", {{Join(count - 2, index => $"\"x{(char)('a' + index)}\"")}}]""",
                    StringComparison.Ordinal
                );

        Assert.Empty(Problems(Languages(16), catalog));
        Assert.Equal(
            [Problem("TooMany", "$.languages")],
            Problems(Languages(17), catalog).Take(1)
        );
    }

    [Fact]
    public void TheSizeCountsUtf8Bytes()
    {
        // Each of these characters has one unit in memory and three bytes.
        string json = Definition("");
        int characters = (WorkflowLimits.MaximumBytes - json.Length) / 3;

        Assert.Equal(
            [Problem("Malformed", "$")],
            Problems(json + new string('\u4e00', characters))
        );
        WorkflowProblem problem = Assert.Single(
            WorkflowValidator
                .Validate(
                    json + new string('\u4e00', characters + 1),
                    Catalog,
                    [],
                    []
                )
                .Problems
        );
        Assert.Equal(WorkflowProblems.TooLarge, problem.Code);
        Assert.Equal(WorkflowLimits.MaximumBytes, problem.Max);
    }

    [Fact]
    public void TheListOfProblemsEnds() =>
        Assert.Equal(100, Problems(Definition(Join(200, _ => "null"))).Length);

    [Fact]
    public void AScopeAddsItsOwnFieldsAndOptions()
    {
        WorkflowCatalog catalog = Catalog.In(
            new WorkflowScopeInfo
            {
                CustomFields =
                [
                    new("floor", "Floor", WorkflowFieldType.Number),
                ],
                FieldOptions = Options("priority", "Huge"),
                ParameterOptions = Options(("assign", "team"), "board"),
                Roles = [new("support", "Support")],
                Variants = [new("incident", "Incident")],
            }
        );

        Assert.Empty(
            Problems(
                Go(
                    """
                    "who": [{ "role": "support" }],
                    "when": { "all": [
                      { "field": "custom.floor", "is": "more", "value": 3 },
                      { "field": "priority", "is": "one-of", "value": ["Huge"] }
                    ] },
                    "then": [{ "action": "assign", "parameters": { "team": "board" } }]
                    """
                ),
                catalog
            )
        );
        Assert.Null(catalog.Field("floor"));
        WorkflowKindInfo info = catalog.ToInfo();
        // In the order of the code, then the fields of the scope.
        Assert.Equal(
            [.. Kind.Fields.Select(field => field.Key), "custom.floor"],
            info.Fields.Select(field => field.Key)
        );
        Assert.Equal(
            "Huge",
            info.Fields.Single(field => field.Key == "priority").Options[0].Key
        );
        Assert.Equal("support", Assert.Single(info.Roles).Key);
        Assert.Equal("incident", Assert.Single(info.Variants).Key);
        Assert.Equal(3, info.Actions.Count);
        Assert.Equal(
            ["empty", "not-empty", "actor", "not-actor"],
            info.Fields.Single(field => field.Key == "assignee").Operators
        );
    }

    [Theory]
    [InlineData(WorkflowFieldType.Person)]
    [InlineData(WorkflowFieldType.Address)]
    public void ACustomFieldHoldsNoPersonAndNoAddress(WorkflowFieldType type) =>
        Assert.Throws<InvalidOperationException>(() =>
            Catalog.In(
                new WorkflowScopeInfo { CustomFields = [new("x", "X", type)] }
            )
        );

    // What the code promises about a field or an action does not depend on who writes its options.
    [Fact]
    public void AScopeBringsOptionsAndNothingElse()
    {
        var declared = new WorkflowCatalog(
            Kind with
            {
                Fields =
                [
                    WorkflowFieldInfo.From(
                        new WorkflowField(
                            "risk",
                            "Risk",
                            WorkflowFieldType.Choice
                        )
                        {
                            ConditionsOnly = true,
                        },
                        custom: false
                    ),
                ],
                Actions =
                [
                    new("refund", "Refunds", "orders.refund")
                    {
                        Parameters =
                        [
                            new("by", "By", []),
                            new("why", "Why", []),
                        ],
                    },
                ],
            }
        );
        WorkflowCatalog catalog = declared.In(
            new WorkflowScopeInfo
            {
                FieldOptions = Options("risk", "High"),
                ParameterOptions = new Dictionary<
                    (string, string),
                    IReadOnlyList<WorkflowOption>
                >
                {
                    [("refund", "by")] = [new("card", "Card")],
                    [("refund", "why")] = [new("late", "Late")],
                },
            }
        );

        WorkflowFieldInfo risk = catalog.Field("risk")!;
        Assert.Equal("High", Assert.Single(risk.Options).Key);
        Assert.False(risk.Texts);
        WorkflowActionInfo refund = catalog.Action("refund")!;
        Assert.Equal("orders.refund", refund.Permission);
        Assert.Equal(
            ["card", "late"],
            refund.Parameters.Select(item => item.Options[0].Key)
        );
        foreach (
            WorkflowScopeInfo scope in new WorkflowScopeInfo[]
            {
                new() { FieldOptions = Options("gone", "x") },
                new() { ParameterOptions = Options(("gone", "by"), "x") },
                new() { ParameterOptions = Options(("refund", "gone"), "x") },
            }
        )
        {
            Assert.Throws<InvalidOperationException>(() => declared.In(scope));
        }
    }

    [Fact]
    public void AFieldOfAScopeHasAKeyOfItsOwn()
    {
        static WorkflowField Named(string key) =>
            new(key, "X", WorkflowFieldType.Text);

        Assert.Throws<InvalidOperationException>(() =>
            Catalog.In(new WorkflowScopeInfo { CustomFields = [Named("a.b")] })
        );
        Assert.Throws<InvalidOperationException>(() =>
            Catalog.In(
                new WorkflowScopeInfo
                {
                    CustomFields = [Named("a"), Named("a")],
                }
            )
        );
    }

    [Theory]
    [InlineData("subject", "equal", "\"\\ud800\"")]
    [InlineData("due", "on", "\"\\ud800\"")]
    [InlineData("answered", "within", "\"\\udc00\"")]
    [InlineData("priority", "one-of", "[\"High\", \"\\ud800\"]")]
    public void HalfACharacterIsNoValue(
        string field,
        string operation,
        string value
    ) =>
        Assert.Equal(
            [Problem("InvalidValue", "$.transitions[0].when.all[0].value")],
            Problems(
                When(
                    $$"""{ "all": [{ "field": "{{field}}", "is": "{{operation}}", "value": {{value}} }] }"""
                )
            )
        );

    [Theory]
    [InlineData("a\\tb")]
    [InlineData("a\\rb")]
    [InlineData("a\\u202eb")]
    [InlineData("a\\u2066b")]
    [InlineData("a\\u2028b")]
    [InlineData("a\\u2029b")]
    [InlineData("a\\ufff9b")]
    public void ACharacterThatWouldBeLeftOutIsRefused(string text) =>
        Assert.Equal(
            [
                Problem("InvalidText", "$.transitions[0].label.en"),
                Problem("InvalidText", "$.transitions[0].message.en"),
                Problem("InvalidText", "$.transitions[0].then[0].mail.text.en"),
            ],
            Problems(
                    Definition(
                        $$"""
                        { "key": "go", "from": ["a"], "to": "b", "label": { "en": "{{text}}" }, {{Everyone}},
                          "then": [{ "mail": { "to": "requester", "title": { "en": "T" }, "text": { "en": "{{text}}" } } }],
                          "message": { "en": "{{text}}" } }
                        """
                    )
                )
                .Order(StringComparer.Ordinal)
        );

    [Theory]
    [InlineData("a\\u200db")]
    [InlineData("a\\u200fb")]
    [InlineData("\\ud83d\\ude00")]
    public void ACharacterThatStaysIsAccepted(string text) =>
        Assert.Empty(
            Problems(
                Go($$""" {{Everyone}}, "message": { "en": "{{text}}" } """)
            )
        );

    // Both would leave a transition that the administrator did not draw.
    [Fact]
    public void ANullConditionAndAnEmptyTriggerAreRefused() =>
        Assert.Equal(
            [
                Problem("Missing", "$.transitions[0].trigger"),
                Problem("Missing", "$.transitions[0].when"),
            ],
            Problems(Go($$""" {{Everyone}}, "when": null, "trigger": "" """))
        );

    [Fact]
    public void TheStatesOfATransitionAreNoMoreThanThoseOfTheWorkflow() =>
        Assert.Equal(
            [Problem("TooMany", "$.transitions[0].from")],
            Problems(
                Definition(
                    $$"""{ "key": "go", "from": ["a", "a", "a", "a", "a"], "to": "b", "label": { "en": "Go" }, {{Everyone}} }"""
                )
            )
        );

    // What comes after the limit is not read, so its own problems are not listed.
    [Fact]
    public void ReadingStopsAtALimit()
    {
        Assert.Equal(
            [Problem("TooMany", "$.transitions[0].when")],
            Problems(
                When(
                    $$"""{ "all": [{{Join(WorkflowLimits.MaximumConditions, _ => """{ "field": "subject", "is": "empty" }""")}}, { "field": "subject", "is": "empty" }, { "is": "?" }, {}] }"""
                )
            )
        );
        Assert.Equal(
            [Problem("TooMany", "$.states")],
            Problems(
                States(WorkflowLimits.MaximumStates + 1)
                    .Replace("\"to-do\"", "\"later\"", StringComparison.Ordinal)
            )
        );
    }

    [Fact]
    public void AnOptionIsGivenOnce()
    {
        IReadOnlyList<WorkflowOption> twice =
        [
            new("high", "High"),
            new("High", "High"),
        ];

        Assert.Throws<InvalidOperationException>(() =>
            Catalog.In(
                new WorkflowScopeInfo
                {
                    FieldOptions = new Dictionary<
                        string,
                        IReadOnlyList<WorkflowOption>
                    >
                    {
                        ["priority"] = twice,
                    },
                }
            )
        );
        Assert.Throws<InvalidOperationException>(() =>
            Catalog.In(
                new WorkflowScopeInfo
                {
                    CustomFields =
                    [
                        new("size", "Size", WorkflowFieldType.Choice)
                        {
                            Options = twice,
                        },
                    ],
                }
            )
        );
        Assert.Throws<InvalidOperationException>(() =>
            Catalog.In(
                new WorkflowScopeInfo
                {
                    ParameterOptions = new Dictionary<
                        (string, string),
                        IReadOnlyList<WorkflowOption>
                    >
                    {
                        [("assign", "team")] = twice,
                    },
                }
            )
        );
        Assert.Throws<InvalidOperationException>(() =>
            new WorkflowCatalog(
                Kind with
                {
                    Fields =
                    [
                        Field("size", WorkflowFieldType.Choice, "s", "S"),
                    ],
                }
            )
        );
    }

    private static Dictionary<
        TKey,
        IReadOnlyList<WorkflowOption>
    > Options<TKey>(TKey key, string option)
        where TKey : notnull => new() { [key] = [new(option, option)] };

    private static void Check(
        int limit,
        string code,
        string path,
        Func<int, string> definition,
        bool limited = true
    )
    {
        Assert.Empty(Problems(definition(limit)));
        WorkflowProblem problem = Assert.Single(
            WorkflowValidator
                .Validate(definition(limit + 1), Catalog, [], [])
                .Problems
        );
        Assert.Equal(Problem(code, path), problem.Code + " " + problem.Path);
        Assert.Equal(limited ? limit : null, problem.Max);
    }

    // The retired states do not count.
    private static string States(int count) =>
        $$"""
            {
              "languages": ["en"], "start": { "to": "s0" },
              "states": [
                {{Join(
                count,
                index =>
                    $$"""{ "key": "s{{index}}", "label": { "en": "S" }, "category": "to-do" }"""
            )}},
                { "key": "old", "label": { "en": "S" }, "category": "to-do", "retired": true }
              ]
            }
            """;

    private static string Join(int count, Func<int, string> item) =>
        string.Join(
            ", ",
            Enumerable
                .Range(0, count)
                .Select(index =>
                    item(index).ToString(CultureInfo.InvariantCulture)
                )
        );
}
