using System.Text.Json;
using static Tasselli.Workflows.Tests.WorkflowFixture;

namespace Tasselli.Workflows.Tests;

public sealed class WorkflowDefinitionTests
{
    [Fact]
    public void ReadsTheDefinitionOfTheRfc()
    {
        WorkflowValidation result = WorkflowValidator.Validate(
            Sample,
            Catalog,
            [],
            []
        );

        Assert.Empty(result.Problems);
        WorkflowDefinition definition = result.Definition!;
        Assert.Equal("new", definition.Start);
        Assert.Equal(["en", "it"], definition.Languages);
        Assert.Equal(
            ["new", "waiting", "closed"],
            definition.States.Select(state => state.Key)
        );
        Assert.Equal(
            WorkflowCategory.InProgress,
            definition.State("waiting")!.Category
        );
        WorkflowTransition close = definition.Transition("close")!;
        Assert.Equal(
            ["permission:helpdesk.tickets.close", "person:assignee"],
            close.Who.Select(who => who.Authority)
        );
        Assert.Equal(["assignee"], close.WhoFields);
        Assert.Equal(["resolution", "open-tasks"], close.ConditionFields);
        Assert.Equal(
            ["requester", "subject", "resolution"],
            close.EffectFields
        );
        Assert.IsType<WorkflowMail>(close.Effects[0]);
        Assert.Equal(
            "stop-timers",
            Assert.IsType<WorkflowActionCall>(close.Effects[1]).Key
        );
        Assert.Equal(
            "customer-answered",
            definition.Transition("reopen")!.Trigger
        );
    }

    [Theory]
    [InlineData(
        """{ "states": [{ "key": "a", "colour": 1 }] }""",
        "$.states[0].colour"
    )]
    [InlineData(
        """{ "transitions": [{ "key": "a", "when": { "all": [{ "not": {} }] } }] }""",
        "$.transitions[0].when.all[0].not"
    )]
    [InlineData(
        """{ "transitions": [{ "key": "a", "when": null, "when": null }] }""",
        "$.transitions[0].when"
    )]
    [InlineData(
        """{ "states": [{ "label": { "en": "a", "en": "b" } }] }""",
        "$.states[0].label.en"
    )]
    [InlineData("""{ "states": [{ "key": 1 }] }""", "$.states[0].key")]
    [InlineData("""{ "states": [{ "key": "\ud800" }] }""", "$.states[0].key")]
    [InlineData(
        """{ "transitions": [{ "from": "a" }] }""",
        "$.transitions[0].from"
    )]
    [InlineData(
        """{ "transitions": [{ "from": [1] }] }""",
        "$.transitions[0].from"
    )]
    [InlineData("""{ "Languages": [] }""", "$.Languages")]
    [InlineData("[]", "$")]
    [InlineData("", "$")]
    [InlineData("""{ "states": [], }""", "$")]
    public void AMemberThatIsUnknownOrRepeatedAndAWrongFormAreMalformed(
        string json,
        string path
    ) => Assert.Equal([Problem("Malformed", path)], Problems(json));

    [Fact]
    public void AProblemNeverNamesATypeOfThePackage()
    {
        WorkflowProblem problem = Assert.Single(
            WorkflowValidator
                .Validate("""{ "states": [{ "key": {} }] }""", Catalog, [], [])
                .Problems
        );

        Assert.DoesNotContain(
            "Tasselli",
            problem.Description,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void AStoredVersionThatCannotBeReadIsBroken()
    {
        WorkflowException exception = Assert.Throws<WorkflowException>(() =>
            WorkflowDefinition.Load("""{ "later": true }""")
        );

        Assert.Equal(WorkflowErrors.Broken, exception.Code);
        Assert.NotNull(WorkflowDefinition.Load(Sample).Transition("close"));
    }

    // Every part could be read, but one of them means nothing.
    [Fact]
    public void AStoredVersionWithAProblemIsBroken() =>
        Assert.Throws<WorkflowException>(() =>
            WorkflowDefinition.Load(
                When("""{ "all": [{ "field": "subject", "is": "like" }] }""")
            )
        );

    [Fact]
    public void AStoredVersionIsReadWithoutTheKind() =>
        Assert.NotNull(
            WorkflowDefinition.Load(
                When(
                    """{ "all": [{ "field": "gone", "is": "one-of", "value": ["x"] }] }"""
                )
            )
        );

    [Fact]
    public void AllMeansEveryStateButTheDestination()
    {
        var definition = WorkflowDefinition.Load(
            Definition(
                """
                { "key": "go", "from": "*", "to": "b", "label": { "en": "Go" }, "who": [{ "everyone": true }] },
                { "key": "back", "from": ["old"], "to": "a", "label": { "en": "Back" }, "who": [{ "everyone": true }] },
                { "key": "bury", "from": ["a"], "to": "old", "label": { "en": "Bury" }, "who": [{ "everyone": true }] }
                """
            )
        );
        WorkflowTransition go = definition.Transition("go")!;

        Assert.True(definition.Leads(go, "a"));
        Assert.True(definition.Leads(go, "old"));
        Assert.False(definition.Leads(go, "b"));
        // An entity in a state the workflow lacks has no way out.
        Assert.False(definition.Leads(go, "lost"));
        Assert.True(definition.Leads(definition.Transition("back")!, "old"));
        // Nothing enters a retired state.
        Assert.False(definition.Leads(definition.Transition("bury")!, "a"));
    }

    [Fact]
    public void AStateHasItsNameInTheLanguageOrInTheFirstOne()
    {
        var definition = WorkflowDefinition.Load(Definition(""));

        Assert.Equal("A it", definition.State("a")!.ToState("it-CH").Label);
        Assert.Equal("A", definition.State("a")!.ToState(null).Label);
        WorkflowState won = definition.State("c")!.ToState("it");
        Assert.Equal("C", won.Label);
        Assert.Equal(["won"], won.Marks);
        Assert.True(definition.State("old")!.ToState(null).Retired);
    }

    [Fact]
    public void TheFirstLanguageStandsInWhereverItIsWritten()
    {
        var definition = WorkflowDefinition.Load(
            Go(
                """ "who": [{ "everyone": true }], "message": { "it": "Aspetta", "en": "Wait" } """
            )
        );

        Assert.Equal("Wait", definition.Transition("go")!.Message!.In("de"));
    }

    [Fact]
    public void ATextIsAnObjectOfLanguages()
    {
        string option = JsonSerializer.Serialize(
            new WorkflowOption("x", Words("Yes", "Sì"))
        );
        WorkflowOption read = JsonSerializer.Deserialize<WorkflowOption>(
            option
        )!;

        Assert.Equal("Sì", read.Label.In("it-IT"));
        Assert.Equal("Yes", read.Label.In("fr"));
        Assert.Equal(
            """{"und":"Support"}""",
            JsonSerializer.Serialize<WorkflowText>("Support")
        );
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<WorkflowText>("""{"en":"a","EN":"b"}""")
        );
        foreach (string json in new[] { "{}", "[]", """{"en":1}""" })
        {
            Assert.Throws<JsonException>(() =>
                JsonSerializer.Deserialize<WorkflowText>(json)
            );
        }
        Assert.Throws<ArgumentException>(() => new WorkflowText([]));
        Assert.Throws<ArgumentException>(() =>
            new WorkflowText([new("not a language", "x")])
        );
    }
}
