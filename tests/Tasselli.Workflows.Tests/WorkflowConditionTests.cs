using System.Globalization;
using Tasselli.Kernel.Security.Authorization;
using static Tasselli.Workflows.Tests.WorkflowFixture;

namespace Tasselli.Workflows.Tests;

public sealed class WorkflowConditionTests
{
    [Theory]
    [InlineData("equal", "\"PRINTER on fire\"", true)]
    [InlineData("equal", "\"printer\"", false)]
    [InlineData("not-equal", "\"printer\"", true)]
    [InlineData("not-equal", "\"printer ON fire\"", false)]
    [InlineData("contains", "\"ON\"", true)]
    [InlineData("contains", "\"off\"", false)]
    [InlineData("starts-with", "\"print\"", true)]
    [InlineData("starts-with", "\"fire\"", false)]
    public void Texts(string operation, string value, bool met) =>
        Check(
            "subject",
            operation,
            value,
            WorkflowValue.Text("Printer on fire"),
            met
        );

    [Theory]
    [InlineData(0, true)]
    [InlineData(1, false)]
    public void ContainsLooksAtTheStartOfALongText(int beyond, bool met) =>
        Check(
            "subject",
            "contains",
            "\"fire\"",
            WorkflowValue.Text(
                new string(
                    '-',
                    WorkflowConditions.SearchedLength - "fire".Length + beyond
                ) + "fire, and more"
            ),
            met
        );

    [Theory]
    [InlineData("equal", "10", true)]
    [InlineData("equal", "10.0", true)]
    [InlineData("equal", "11", false)]
    [InlineData("not-equal", "11", true)]
    [InlineData("not-equal", "10", false)]
    [InlineData("less", "11", true)]
    [InlineData("less", "10", false)]
    [InlineData("at-most", "10", true)]
    [InlineData("at-most", "9", false)]
    [InlineData("more", "9", true)]
    [InlineData("more", "10", false)]
    [InlineData("at-least", "10", true)]
    [InlineData("at-least", "11", false)]
    public void Numbers(string operation, string value, bool met) =>
        Check("price", operation, value, WorkflowValue.Number(10), met);

    [Theory]
    [InlineData("yes", true, true)]
    [InlineData("yes", false, false)]
    [InlineData("no", false, true)]
    [InlineData("no", true, false)]
    public void YesAndNo(string operation, bool value, bool met) =>
        Check("urgent", operation, null, WorkflowValue.YesNo(value), met);

    // It is 23:30 in UTC on the 27th, and already the 28th in Rome.
    [Theory]
    [InlineData("before", "\"2026-12-20\"", "2026-12-19", true)]
    [InlineData("before", "\"2026-12-20\"", "2026-12-20", false)]
    [InlineData("after", "\"2026-12-20\"", "2026-12-21", true)]
    [InlineData("after", "\"2026-12-20\"", "2026-12-20", false)]
    [InlineData("on", "\"2026-12-20\"", "2026-12-20", true)]
    [InlineData("on", "\"2026-12-20\"", "2026-12-21", false)]
    [InlineData("older-than", "3", "2026-12-24", true)]
    [InlineData("older-than", "3", "2026-12-25", false)]
    [InlineData("older-than", "0", "2026-12-29", false)]
    [InlineData("within", "3", "2026-12-25", true)]
    [InlineData("within", "3", "2026-12-24", false)]
    [InlineData("within", "3", "2026-12-31", true)]
    [InlineData("within", "3", "2027-01-01", false)]
    public void Dates(string operation, string value, string date, bool met) =>
        Check(
            "due",
            operation,
            value,
            WorkflowValue.Date(
                DateOnly.Parse(date, CultureInfo.InvariantCulture)
            ),
            met
        );

    [Theory]
    [InlineData("before", "\"2026-12-27T23:00:00Z\"", 60, true)]
    [InlineData("before", "\"2026-12-27T23:00:00+01:00\"", 60, false)]
    [InlineData("after", "\"2026-12-27T23:00:00+01:00\"", 60, true)]
    [InlineData("after", "\"2026-12-27T23:00:00Z\"", 60, false)]
    [InlineData("older-than", "\"PT1H\"", 61, true)]
    [InlineData("older-than", "\"PT1H\"", 60, false)]
    [InlineData("within", "\"PT1H\"", 60, true)]
    [InlineData("within", "\"PT1H\"", 61, false)]
    [InlineData("within", "\"PT1H\"", -60, true)]
    [InlineData("within", "\"PT1H\"", -61, false)]
    public void Instants(
        string operation,
        string value,
        int minutesAgo,
        bool met
    ) =>
        Check(
            "answered",
            operation,
            value,
            WorkflowValue.Instant(Now.AddMinutes(-minutesAgo)),
            met
        );

    [Theory]
    [InlineData("P2W", 14 * 24 * 60)]
    [InlineData("P1W2DT3H4M", 13_144)]
    [InlineData("PT90M", 90)]
    [InlineData("P36500D", 36_500 * 24 * 60)]
    public void DurationsAreWeeksDaysHoursAndMinutes(string text, int minutes)
    {
        string value = "\"" + text + "\"";
        Check(
            "answered",
            "older-than",
            value,
            WorkflowValue.Instant(Now.AddMinutes(-minutes - 1)),
            true
        );
        Check(
            "answered",
            "older-than",
            value,
            WorkflowValue.Instant(Now.AddMinutes(-minutes)),
            false
        );
    }

    [Theory]
    [InlineData("before")]
    [InlineData("after")]
    public void TheMomentItselfIsNeitherBeforeNorAfter(string operation) =>
        Check(
            "answered",
            operation,
            "\"2026-12-27T23:30Z\"",
            WorkflowValue.Instant(Now),
            false
        );

    [Theory]
    [InlineData("one-of", "[\"High\"]", true)]
    [InlineData("one-of", "[\"Low\"]", false)]
    [InlineData("none-of", "[\"Low\"]", true)]
    [InlineData("none-of", "[\"Low\", \"High\"]", false)]
    public void OneChoice(string operation, string value, bool met) =>
        Check("priority", operation, value, WorkflowValue.Choice("High"), met);

    [Theory]
    [InlineData("any-of", "[\"red\", \"blue\"]", true)]
    [InlineData("any-of", "[\"blue\"]", false)]
    [InlineData("all-of", "[\"red\"]", true)]
    [InlineData("all-of", "[\"red\", \"blue\"]", false)]
    [InlineData("none-of", "[\"blue\"]", true)]
    [InlineData("none-of", "[\"blue\", \"red\"]", false)]
    public void ManyChoices(string operation, string value, bool met) =>
        Check("tags", operation, value, WorkflowValue.Choices(["red"]), met);

    [Theory]
    [InlineData("one-of", "[\"1\"]", true)]
    [InlineData("none-of", "[\"1\"]", false)]
    [InlineData("one-of", "[\"2\"]", false)]
    [InlineData("none-of", "[\"2\"]", true)]
    public void ANumberIsTheOptionWhateverItsZeros(
        string operation,
        string value,
        bool met
    )
    {
        WorkflowCatalog catalog = Sizes("1", "2");
        Check(
            "size",
            operation,
            value,
            From(WorkflowFieldType.Choice, 1.00m),
            met,
            catalog: catalog
        );
        bool many = operation == "none-of";
        Check(
            "sizes",
            many ? operation : "any-of",
            value,
            From(WorkflowFieldType.Choices, new List<decimal> { 1.00m }),
            met,
            catalog: catalog
        );
    }

    // The zeros can be those of the option too.
    [Theory]
    [InlineData("1.50", 1.5)]
    [InlineData("0.0", 0)]
    [InlineData("-2.0", -2)]
    public void AnOptionWithZerosIsTheNumber(string option, double number)
    {
        string value = "[\"" + option + "\"]";
        WorkflowCatalog catalog = Sizes(option);
        decimal held = (decimal)number;
        WorkflowValue one = From(WorkflowFieldType.Choice, held);
        WorkflowValue many = From(
            WorkflowFieldType.Choices,
            new List<decimal> { held }
        );

        Check("size", "one-of", value, one, true, catalog: catalog);
        Check("sizes", "none-of", value, many, false, catalog: catalog);
        foreach (WorkflowValue written in new[] { one, many })
        {
            Assert.Equal(
                option + " (it)",
                written.Write(
                    catalog.Options("size"),
                    "it",
                    CultureInfo.InvariantCulture,
                    Rome
                )
            );
        }
    }

    // A text is another key: only a number is compared as one.
    [Fact]
    public void ATextIsNotComparedAsANumber()
    {
        WorkflowCatalog catalog = Sizes("1.0");
        var text = WorkflowValue.Choice("1");
        Check("size", "one-of", "[\"1.0\"]", text, false, catalog: catalog);
        Check(
            "sizes",
            "any-of",
            "[\"1.0\"]",
            WorkflowValue.Choices(["1"]),
            false,
            catalog: catalog
        );
    }

    [Theory]
    [InlineData("0197F000-0000-7000-8000-000000000001")]
    [InlineData("0197f000000070008000000000000001")]
    [InlineData("{0197f000-0000-7000-8000-000000000001}")]
    public void AnIdIsTheOptionInEveryForm(string option)
    {
        string value = "[\"" + option + "\"]";
        WorkflowCatalog catalog = Sizes(option);
        foreach (object held in new object[] { Anna, Anna.ToString("N") })
        {
            WorkflowValue read = From(WorkflowFieldType.Choice, held);
            Check("size", "one-of", value, read, true, catalog: catalog);
            Check("size", "none-of", value, read, false, catalog: catalog);
        }
    }

    [Fact]
    public void AnOptionIsTheSameInUpperAndLowerCase()
    {
        var one = WorkflowValue.Choice("HIGH");
        var many = WorkflowValue.Choices(["RED"]);

        Check("priority", "one-of", "[\"High\"]", one, true);
        Check("priority", "none-of", "[\"high\"]", one, false);
        Check("tags", "any-of", "[\"red\"]", many, true);
        Check("tags", "all-of", "[\"red\"]", many, true);
        Check("tags", "none-of", "[\"red\"]", many, false);
    }

    // An option that was deleted since is another one: the rule can be checked.
    [Fact]
    public void AnOptionThatIsGoneIsNoneOfTheOthers() =>
        Check(
            "priority",
            "none-of",
            "[\"High\"]",
            WorkflowValue.Choice("Urgent"),
            true
        );

    // In summer Rome is two hours ahead: 22:30 in UTC on the 27th is the 28th there, and 21:30 is not.
    [Theory]
    [InlineData(22, "2026-07-24", true)]
    [InlineData(22, "2026-07-25", false)]
    [InlineData(21, "2026-07-24", false)]
    [InlineData(21, "2026-07-23", true)]
    public void DaysAreThoseOfTheZoneInSummer(
        int hour,
        string date,
        bool met
    ) =>
        Check(
            "due",
            "older-than",
            "3",
            WorkflowValue.Date(
                DateOnly.Parse(date, CultureInfo.InvariantCulture)
            ),
            met,
            now: new DateTimeOffset(2026, 7, 27, hour, 30, 0, TimeSpan.Zero)
        );

    [Fact]
    public void AnEmptyValueFailsEveryOperatorButEmpty()
    {
        (string Field, string Value)[] fields =
        [
            ("subject", "\"a\""),
            ("price", "1"),
            ("urgent", ""),
            ("due", ""),
            ("answered", ""),
            ("priority", "[\"High\"]"),
            ("tags", "[\"red\"]"),
            ("assignee", ""),
            ("requester", ""),
        ];
        foreach ((string field, string value) in fields)
        {
            WorkflowFieldInfo info = Catalog.Field(field)!;
            foreach (string operation in info.Operators)
            {
                bool days = operation is "older-than" or "within";
                string? wanted = !WorkflowOperators.TakesValue(
                    WorkflowOperators.Find(operation)!.Value
                )
                    ? null
                    : field switch
                    {
                        "due" => days ? "1" : "\"2026-12-27\"",
                        "answered" => days
                            ? "\"P1D\""
                            : "\"2026-12-27T00:00Z\"",
                        _ => value,
                    };
                Check(
                    field,
                    operation,
                    wanted,
                    WorkflowValue.Empty,
                    operation == "empty"
                );
            }
        }
    }

    [Fact]
    public void BlankTextsAndEmptyListsAreEmpty()
    {
        Assert.True(WorkflowValue.Text(" \n").IsEmpty);
        Assert.True(WorkflowValue.Choice("").IsEmpty);
        Assert.True(WorkflowValue.Choices([]).IsEmpty);
        Assert.True(WorkflowValue.Choices(["", " "]).IsEmpty);
        Assert.Equal(["red"], WorkflowValue.Choices(["", "red"]).AsKeys);
        Assert.True(
            From(WorkflowFieldType.Choices, new List<string> { "" }).IsEmpty
        );
        Check("tags", "not-empty", null, WorkflowValue.Choices([""]), false);
        Assert.True(WorkflowValue.People([]).IsEmpty);
        Assert.True(WorkflowValue.Number(null).IsEmpty);
        Assert.False(WorkflowValue.Number(0).IsEmpty);
        Assert.False(WorkflowValue.YesNo(false).IsEmpty);
        Check("price", "not-empty", null, WorkflowValue.Number(0), true);
    }

    [Fact]
    public void PersonsAreComparedWithTheActor()
    {
        var people = WorkflowValue.People([Person(Bruno), Person(Anna)]);
        var others = WorkflowValue.People([Person(Bruno)]);
        PermissionActor anna = Human(Anna);

        Check("assignee", "actor", null, people, true, anna);
        Check("assignee", "actor", null, others, false, anna);
        Check("assignee", "not-actor", null, people, false, anna);
        Check("assignee", "not-actor", null, others, true, anna);
        // The same id of another authority is another person.
        PermissionActor other = anna with { Authority = "partner" };
        Check("assignee", "actor", null, people, false, other);
        Check("assignee", "not-actor", null, people, true, other);
    }

    [Theory]
    [InlineData("anna@example.org", PermissionActorKind.Human)]
    [InlineData(
        "00000000-0000-0000-0000-000000000000",
        PermissionActorKind.Human
    )]
    [InlineData(
        "0197f000-0000-7000-8000-000000000001",
        PermissionActorKind.None
    )]
    public void AnActorThatCannotBeComparedFailsBothRules(
        string subject,
        PermissionActorKind kind
    )
    {
        var people = WorkflowValue.People([Person(Anna)]);
        var actor = new PermissionActor("helpdesk", subject, kind);

        Check("assignee", "actor", null, people, false, actor);
        Check("assignee", "not-actor", null, people, false, actor);
    }

    [Fact]
    public void AWorkloadIsNeverAPerson()
    {
        var people = WorkflowValue.People([Person(Anna)]);
        PermissionActor job = Human(Anna) with
        {
            Kind = PermissionActorKind.Workload,
        };

        Check("assignee", "actor", null, people, false, job);
        Check("assignee", "not-actor", null, people, true, job);
    }

    [Theory]
    [InlineData("""{ "all": [YES, YES] }""", true)]
    [InlineData("""{ "all": [YES, NO] }""", false)]
    [InlineData("""{ "any": [NO, YES] }""", true)]
    [InlineData("""{ "any": [NO, NO] }""", false)]
    [InlineData(
        """{ "all": [YES, { "any": [NO, { "all": [YES, YES] }] }] }""",
        true
    )]
    [InlineData(
        """{ "all": [YES, { "any": [NO, { "all": [YES, NO] }] }] }""",
        false
    )]
    public void Groups(string group, bool met)
    {
        string json = When(
            group
                .Replace(
                    "YES",
                    """{ "field": "subject", "is": "empty" }""",
                    StringComparison.Ordinal
                )
                .Replace(
                    "NO",
                    """{ "field": "subject", "is": "not-empty" }""",
                    StringComparison.Ordinal
                )
        );

        Assert.Equal(met, IsMet(json, "subject", WorkflowValue.Empty));
    }

    [Fact]
    public void AnObjectOfTheHostBecomesTheValueOfItsType()
    {
        Assert.Equal(3, From(WorkflowFieldType.Number, 3L).AsNumber);
        Assert.Equal(1.5m, From(WorkflowFieldType.Number, 1.5m).AsNumber);
        Assert.Equal(
            Anna.ToString(),
            From(WorkflowFieldType.Text, Anna).AsText
        );
        Assert.Equal(
            "High",
            From(WorkflowFieldType.Choice, Priority.High).AsText
        );
        Assert.Equal("7", From(WorkflowFieldType.Choice, 7).AsText);
        Assert.Equal(
            ["Low", "High"],
            From(
                WorkflowFieldType.Choices,
                new[] { Priority.Low, Priority.High }
            ).AsKeys
        );
        // Without a kind, a time is UTC.
        Assert.Equal(
            Now,
            From(
                WorkflowFieldType.Instant,
                new DateTime(2026, 12, 27, 23, 30, 0, DateTimeKind.Unspecified)
            ).AsInstant
        );
        Assert.Equal(
            Now,
            From(
                WorkflowFieldType.Instant,
                Now.UtcDateTime.ToLocalTime()
            ).AsInstant
        );
        Assert.Equal(
            Anna,
            From(WorkflowFieldType.Person, Person(Anna)).AsPeople[0].UserId
        );
        Assert.True(From(WorkflowFieldType.Number, null).IsEmpty);
    }

    [Fact]
    public void AnObjectOfAnotherTypeIsUnreadableNotEmpty()
    {
        (WorkflowFieldType, object)[] wrong =
        [
            (WorkflowFieldType.Text, 1),
            (WorkflowFieldType.Number, "1"),
            (WorkflowFieldType.Number, 1.5d),
            (WorkflowFieldType.YesNo, "yes"),
            (WorkflowFieldType.Date, Now),
            (WorkflowFieldType.Instant, "2026-12-27"),
            (WorkflowFieldType.Choice, (Priority)9),
            (WorkflowFieldType.Choices, "red"),
            (WorkflowFieldType.Choices, new object[] { Priority.Low, 1.5d }),
            (WorkflowFieldType.Choices, new object[] { "red", 1 }),
            (WorkflowFieldType.Person, Anna),
            (WorkflowFieldType.Address, Anna),
        ];
        foreach ((WorkflowFieldType type, object value) in wrong)
        {
            var read = WorkflowValue.From(type, value);
            Assert.False(read.IsEmpty);
            Assert.False(read.Reads(type));
        }
        Assert.False(WorkflowValue.Number(1).Reads(WorkflowFieldType.Text));
    }

    private static WorkflowCatalog Sizes(params string[] options) =>
        new(
            Kind with
            {
                Fields =
                [
                    Field("size", WorkflowFieldType.Choice, options),
                    Field("sizes", WorkflowFieldType.Choices, options),
                ],
            }
        );

    private static WorkflowValue From(WorkflowFieldType type, object? value)
    {
        var read = WorkflowValue.From(type, value);
        Assert.True(read.Reads(type));
        return read;
    }

    private static void Check(
        string field,
        string operation,
        string? value,
        WorkflowValue held,
        bool met,
        PermissionActor? actor = null,
        WorkflowCatalog? catalog = null,
        DateTimeOffset? now = null
    )
    {
        string rest = value is null ? "" : ", \"value\": " + value;
        string json = When(
            $$"""{ "all": [{ "field": "{{field}}", "is": "{{operation}}"{{rest}} }] }"""
        );
        Assert.Empty(Problems(json, catalog));
        Assert.True(
            met == IsMet(json, field, held, actor, now),
            field + " " + operation + " " + value
        );
    }

    private static bool IsMet(
        string json,
        string field,
        WorkflowValue held,
        PermissionActor? actor = null,
        DateTimeOffset? now = null
    )
    {
        var values = new WorkflowValues((_, _, _) => default);
        if (field == "assignee")
        {
            // Only the actor is compared with what was loaded.
            values.SetPeople(field, held, held);
        }
        else
        {
            values.Set(field, held);
        }
        return WorkflowConditions.Met(
            WorkflowDefinition.Load(json).Transition("go")!.When,
            values,
            new WorkflowActor(actor ?? Human(Anna)),
            new WorkflowMoment(now ?? Now, Rome)
        );
    }

    private enum Priority
    {
        Low,
        High,
    }
}
