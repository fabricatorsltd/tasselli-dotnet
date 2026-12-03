using Tasselli.Application.Notifications;
using Xunit;

namespace Tasselli.Tests.Notifications;

/// <summary>The generated CLDR cardinal table and the rule registry.</summary>
public sealed class InboxPluralRulesTests
{
    private static readonly string[] Shipped =
    [
        "ar", "cs", "de", "en", "es", "fr", "hr", "it",
        "nl", "pl", "pt", "ro", "ru", "sk", "sl", "uk",
    ];

    public static TheoryData<string, string, long> Samples()
    {
        var data = new TheoryData<string, string, long>();
        foreach (CldrPluralSample sample in CldrPluralSamples.All)
        {
            foreach (long value in sample.Integers)
            {
                data.Add(sample.Language, sample.Category, value);
            }
        }
        return data;
    }

    [Fact]
    public void The_table_has_the_sixteen_shipped_locales_and_its_cldr_version()
    {
        string[] expected = [.. Shipped, "pt-PT"];
        Array.Sort(expected, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(expected, InboxPluralRules.Cldr.Locales);
        Assert.Equal("49", InboxPluralRules.CldrVersion);
        Assert.Equal("49.0.0", InboxCldrPlurals.SourceRelease);
        Assert.Equal(64, InboxCldrPlurals.SourceSha256.Length);
    }

    [Fact]
    public void Every_shipped_locale_has_integer_samples()
    {
        foreach (string locale in Shipped)
        {
            Assert.Contains(
                CldrPluralSamples.All,
                sample => sample.Language == locale && sample.Integers.Length > 0
            );
        }
    }

    [Theory]
    [MemberData(nameof(Samples))]
    public void Every_cldr_integer_sample_gets_its_category(
        string locale,
        string category,
        long value
    )
    {
        Assert.Equal(
            Enum.Parse<InboxPluralCategory>(category, ignoreCase: true),
            InboxPluralRules.Cldr.Select(locale, value)
        );
    }

    [Theory]
    [InlineData("pt-PT", 0, InboxPluralCategory.Other)]
    [InlineData("pt-PT", 1, InboxPluralCategory.One)]
    [InlineData("pt-PT", 2_000_000, InboxPluralCategory.Many)]
    [InlineData("pt-BR", 0, InboxPluralCategory.One)]
    [InlineData("it", 1_000_000, InboxPluralCategory.Many)]
    [InlineData("it", 2_000_000, InboxPluralCategory.Many)]
    [InlineData("it", 1_000, InboxPluralCategory.Other)]
    [InlineData("it", 0, InboxPluralCategory.Other)]
    [InlineData("es", 1_000_000, InboxPluralCategory.Many)]
    [InlineData("pt", 3_000_000, InboxPluralCategory.Many)]
    [InlineData("pt", 0, InboxPluralCategory.One)]
    [InlineData("fr", 0, InboxPluralCategory.One)]
    [InlineData("fr", 1_000_000, InboxPluralCategory.Many)]
    [InlineData("ar", 0, InboxPluralCategory.Zero)]
    [InlineData("ar", 102, InboxPluralCategory.Other)]
    [InlineData("pl", 12, InboxPluralCategory.Many)]
    [InlineData("pl", 22, InboxPluralCategory.Few)]
    [InlineData("ru", 21, InboxPluralCategory.One)]
    [InlineData("ru", 111, InboxPluralCategory.Many)]
    [InlineData("ro", 0, InboxPluralCategory.Few)]
    [InlineData("ro", 20, InboxPluralCategory.Other)]
    [InlineData("sl", 101, InboxPluralCategory.One)]
    [InlineData("sl", 202, InboxPluralCategory.Two)]
    [InlineData("hr", 12, InboxPluralCategory.Other)]
    [InlineData("en", -1, InboxPluralCategory.One)]
    [InlineData("en", 9_007_199_254_740_991, InboxPluralCategory.Other)]
    public void Known_values_get_the_expected_category(
        string locale,
        long value,
        InboxPluralCategory expected
    )
    {
        Assert.Equal(expected, InboxPluralRules.Cldr.Select(locale, value));
    }

    [Theory]
    [InlineData("it-CH")]
    [InlineData("IT")]
    [InlineData("it-Latn-CH")]
    public void A_locale_resolves_through_its_parents_case_insensitively(
        string locale
    )
    {
        Assert.True(InboxPluralRules.Cldr.Supports(locale));
        Assert.Equal(
            InboxPluralCategory.One,
            InboxPluralRules.Cldr.Select(locale, 1)
        );
    }

    [Theory]
    [InlineData("xx")]
    [InlineData("")]
    [InlineData("it_CH")]
    public void A_locale_without_a_rule_is_unsupported(string locale)
    {
        Assert.False(InboxPluralRules.Cldr.Supports(locale));
        Assert.Throws<ArgumentException>(() =>
            InboxPluralRules.Cldr.Select(locale, 1)
        );
    }

    [Fact]
    public void A_product_adds_a_locale_and_overrides_a_region()
    {
        InboxPluralRules rules = InboxPluralRules
            .Cldr.With("xx", n => n == 1 ? InboxPluralCategory.Two : InboxPluralCategory.Other)
            .With("pt-PT", n => n == 1 ? InboxPluralCategory.One : InboxPluralCategory.Other);

        Assert.Equal(InboxPluralCategory.Two, rules.Select("xx", 1));
        Assert.Equal(InboxPluralCategory.Other, rules.Select("pt-PT", 0));
        Assert.Equal(InboxPluralCategory.One, rules.Select("pt", 0));
        Assert.Equal(InboxPluralCategory.Other, rules.Select("pt-PT-x-a", 0));
        Assert.Equal(18, rules.Locales.Count);
        Assert.False(InboxPluralRules.Cldr.Supports("xx"));
        Assert.Equal(17, InboxPluralRules.Cldr.Locales.Count);
    }

    [Theory]
    [InlineData("cs")]
    [InlineData("sk")]
    public void Integers_never_reach_many_in_cs_and_sk(string locale)
    {
        for (long n = 0; n <= 2000; n++)
        {
            Assert.NotEqual(
                InboxPluralCategory.Many,
                InboxPluralRules.Cldr.Select(locale, n)
            );
        }
    }

    [Fact]
    public void A_later_registration_replaces_an_earlier_one()
    {
        InboxPluralRules rules = InboxPluralRules
            .Cldr.With("EN", _ => InboxPluralCategory.Zero);

        Assert.Equal(InboxPluralCategory.Zero, rules.Select("en", 1));
        Assert.Equal(17, rules.Locales.Count);
    }

    [Fact]
    public void An_integer_beyond_safe_range_is_refused()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            InboxPluralRules.Cldr.Select("en", 9_007_199_254_740_992));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            InboxPluralRules.Cldr.Select("en", long.MinValue));
    }
}
