using System.Globalization;
using Tasselli.Application.Notifications;
using static Tasselli.Workflows.Tests.WorkflowFixture;

namespace Tasselli.Workflows.Tests;

public sealed class WorkflowTemplateTests
{
    [Theory]
    [InlineData("en", "{price}", "1,234.50")]
    [InlineData("it", "{price}", "1.234,50")]
    [InlineData("en", "{priority}, {tags}", "High, red, green")]
    [InlineData("it", "{priority}, {tags}", "High (it), red (it), green")]
    [InlineData("en", "{vip}", "Yes")]
    [InlineData("it", "{vip}", "Sì")]
    [InlineData("it", "{due}", "domenica 27 dicembre 2026")]
    [InlineData("it", "{requester}", "anna@example.org")]
    [InlineData("it", "[{resolution}]", "[]")]
    [InlineData("it", "{move.from} > {move.to}", "A it > B")]
    [InlineData("en", "{{subject}} {{{subject}}}", "{subject} {Fire {margin}}")]
    public void ValuesAreWrittenInTheLanguage(
        string language,
        string text,
        string expected
    ) => Assert.Equal(expected, Fill(text, language));

    [Fact]
    public void TimesAreThoseOfTheZone()
    {
        string text = Fill("{answered}", "it");

        Assert.Contains("28 dicembre 2026", text, StringComparison.Ordinal);
        Assert.Contains("00:30", text, StringComparison.Ordinal);
    }

    // The value of a field is never read as a text with fields of its own.
    [Fact]
    public void AValueIsNotATemplate() =>
        Assert.Equal("Fire {margin}", Fill("{subject}", "en"));

    [Fact]
    public void TheLanguageOfTheTextIsAlsoTheOneOfItsValues()
    {
        // The text exists in English only, so an Italian reader gets no half of each.
        WorkflowTemplate template = Parse(new([new("en", "Costs {price}")]));

        Assert.Equal(
            "Costs 1,234.50",
            template.Fill("it", InboxFormatLimits.Text, Values())
        );
    }

    [Fact]
    public void ATitleHasNoLineBreakAndBothAreCut()
    {
        string lines = "one\r\ntwo";
        string endless = new('x', 100_000);

        Assert.Equal("one two", Fill("{subject}", "en", lines, title: true));
        Assert.Equal("one\ntwo", Fill("{subject}", "en", lines));
        string title = Fill("{subject}{subject}", "en", endless, title: true);
        Assert.Equal(160, title.Length);
        Assert.EndsWith("...", title, StringComparison.Ordinal);
        Assert.Equal(1000, Fill("{subject}", "en", endless).Length);
    }

    [Theory]
    [InlineData("en", "Go")]
    [InlineData("it", "Vai")]
    public void ABlankTitleIsTheNameOfTheTransition(
        string language,
        string expected
    )
    {
        Assert.Equal(expected, Fill("{resolution}", language, title: true));
        Assert.Equal("", Fill("{resolution}", language));
    }

    [Theory]
    [InlineData("en", "A")]
    [InlineData("it", "A it")]
    public void ABlankTitleAtTheStartIsTheNameOfTheState(
        string language,
        string expected
    ) =>
        Assert.Equal(
            expected,
            Parse(Words("{move.from}", "{move.from}"))
                .Fill(
                    language,
                    InboxFormatLimits.Title,
                    new WorkflowTextValues(
                        Catalog,
                        new WorkflowValues((_, _, _) => default),
                        Rome,
                        Start(
                            WorkflowDefinition.Load(Definition("")).State("a")!
                        )
                    )
                )
        );

    [Fact]
    public void TimesInSummerAreThoseOfTheZone()
    {
        var values = new WorkflowValues((_, _, _) => default);
        values.Set(
            "answered",
            WorkflowValue.Instant(
                new DateTimeOffset(2026, 7, 27, 22, 30, 0, TimeSpan.Zero)
            )
        );

        string text = Write("{answered}", "it", values);

        Assert.Contains("28 luglio 2026", text, StringComparison.Ordinal);
        Assert.Contains("00:30", text, StringComparison.Ordinal);
    }

    // The calendar of this culture goes from 1900 to 2077. The words stay in its language.
    [Theory]
    [InlineData("{due}", 2150)]
    [InlineData("{due}", 1850)]
    [InlineData("{answered}", 2150)]
    [InlineData("{answered}", 1850)]
    public void ADayOutsideTheCalendarOfTheLanguageIsWrittenToo(
        string text,
        int year
    )
    {
        var values = new WorkflowValues((_, _, _) => default);
        values.Set("due", WorkflowValue.Date(new DateOnly(year, 3, 4)));
        values.Set(
            "answered",
            WorkflowValue.Instant(
                new DateTimeOffset(year, 3, 4, 12, 0, 0, TimeSpan.Zero)
            )
        );

        string written = Write(text, "ar-SA", values);

        Assert.Contains(
            year.ToString(CultureInfo.InvariantCulture),
            written,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("March", written, StringComparison.Ordinal);
    }

    [Fact]
    public void ANoIsWrittenToo()
    {
        var values = new WorkflowValues((_, _, _) => default);
        values.Set("vip", WorkflowValue.YesNo(false));
        WorkflowStateNode state = WorkflowDefinition
            .Load(Definition(""))
            .State("a")!;

        Assert.Equal(
            "No",
            Parse("{vip}")
                .Fill(
                    "en",
                    InboxFormatLimits.Text,
                    new WorkflowTextValues(Catalog, values, Rome, Start(state))
                )
        );
    }

    [Fact]
    public void AtTheStartThereIsNoStateToComeFrom() =>
        Assert.Equal(
            "[] A",
            Parse("[{move.from}] {move.to}")
                .Fill(
                    "en",
                    InboxFormatLimits.Text,
                    new WorkflowTextValues(
                        Catalog,
                        new WorkflowValues((_, _, _) => default),
                        Rome,
                        Start(
                            WorkflowDefinition.Load(Definition("")).State("a")!
                        )
                    )
                )
        );

    [Fact]
    public void TheFieldsOfEveryLanguageAreNamedOnce() =>
        Assert.Equal(
            ["subject", "price"],
            Parse(Words("{subject} {move.to}", "{subject} {price}")).Fields
        );

    private static string Fill(
        string text,
        string language,
        string subject = "Fire {margin}",
        bool title = false
    ) =>
        Parse(new([new(language, text)]))
            .Fill(
                language,
                title ? InboxFormatLimits.Title : InboxFormatLimits.Text,
                Values(subject)
            );

    private static string Write(
        string text,
        string language,
        WorkflowValues values
    ) =>
        Parse(new([new(language, text)]))
            .Fill(
                language,
                InboxFormatLimits.Text,
                new WorkflowTextValues(
                    Catalog,
                    values,
                    Rome,
                    Start(WorkflowDefinition.Load(Definition("")).State("a")!)
                )
            );

    private static WorkflowDecision Start(WorkflowStateNode state) =>
        new(null, null, state, [], "start");

    private static WorkflowTemplate Parse(WorkflowText text)
    {
        Assert.True(
            WorkflowTemplate.TryParse(
                text,
                "$",
                out WorkflowTemplate? template,
                out _
            )
        );
        return template;
    }

    private static WorkflowTextValues Values(string subject = "Fire {margin}")
    {
        var values = new WorkflowValues((_, _, _) => default);
        values.Set("subject", WorkflowValue.Text(subject));
        values.Set("resolution", WorkflowValue.Empty);
        values.Set("price", WorkflowValue.Number(1234.50m));
        values.Set("priority", WorkflowValue.Choice("High"));
        // Green is no option any more.
        values.Set("tags", WorkflowValue.Choices(["red", "green"]));
        values.Set("vip", WorkflowValue.YesNo(true));
        values.Set("due", WorkflowValue.Date(new DateOnly(2026, 12, 27)));
        values.Set("answered", WorkflowValue.Instant(Now));
        values.Set("requester", WorkflowValue.Address("anna@example.org"));
        var definition = WorkflowDefinition.Load(
            Definition(
                """{ "key": "go", "from": ["a"], "to": "b", "label": { "en": "Go", "it": "Vai" }, "who": [{ "everyone": true }] }"""
            )
        );
        return new WorkflowTextValues(
            Catalog,
            values,
            Rome,
            new WorkflowDecision(
                definition.Transition("go"),
                definition.State("a"),
                definition.State("b")!,
                [],
                "everyone"
            )
        );
    }
}
