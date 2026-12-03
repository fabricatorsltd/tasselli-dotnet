using System.Globalization;
using System.Text;
using Tasselli.Application.Notifications;
using Xunit;

namespace Tasselli.Tests.Notifications;

/// <summary>The formatter grammar, apostrophes, plurals and value and output rules.</summary>
public sealed class InboxMessagePatternTests
{
    private static InboxFormatResult Run(
        string pattern,
        string locale = "it",
        InboxFormatLimits? limits = null,
        params (string Name, object Value)[] values
    )
    {
        var map = new Dictionary<string, InboxMessageValue>();
        foreach ((string name, object value) in values)
        {
            map[name] = value is string text
                ? InboxMessageValue.FromText(text)
                : InboxMessageValue.FromInteger(Convert.ToInt64(value, CultureInfo.InvariantCulture));
        }
        return InboxMessagePattern
            .Parse(pattern)
            .Format(locale, map, limits ?? InboxFormatLimits.Text);
    }

    private static string Text(
        string pattern,
        string locale = "it",
        params (string Name, object Value)[] values
    )
    {
        InboxFormatResult result = Run(pattern, locale, null, values);
        Assert.True(result.Succeeded, result.Error + " " + result.Parameter);
        return result.Text!;
    }

    private static InboxPatternError Malformed(string pattern)
    {
        InboxPatternException exception = Assert.Throws<InboxPatternException>(
            () => InboxMessagePattern.Parse(pattern)
        );
        return exception.Error;
    }

    // Apostrophes (DOUBLE_OPTIONAL) and the Italian strings of NT 6.4.

    [Fact]
    public void An_apostrophe_before_a_placeholder_swallows_it_and_is_unterminated()
    {
        Assert.Equal(InboxPatternError.UnterminatedQuote, Malformed("l'{name}"));
        Assert.False(InboxMessagePattern.TryParse("l'{name}", out InboxMessagePattern? none));
        Assert.Null(none);
    }

    [Fact]
    public void A_swallowed_placeholder_is_reported_as_an_unused_parameter()
    {
        InboxMessagePattern pattern = InboxMessagePattern.Parse(
            "l'{name} dell'ordine"
        );

        Assert.Empty(pattern.Parameters);
        Assert.Equal(["name"], pattern.Unused(["name"]));
        Assert.Equal("l{name} dellordine", Text("l'{name} dell'ordine"));
    }

    [Fact]
    public void A_doubled_apostrophe_before_a_placeholder_prints_it()
    {
        Assert.Equal(
            "l'Anna",
            Text("l''{name}", "it", ("name", "Anna"))
        );
    }

    [Fact]
    public void A_right_single_quotation_mark_before_a_placeholder_is_plain_text()
    {
        InboxMessagePattern pattern = InboxMessagePattern.Parse("l\u2019{name}");

        Assert.Equal(["name"], pattern.Parameters);
        Assert.Equal(
            "l\u2019Anna",
            Text("l\u2019{name}", "it", ("name", "Anna"))
        );
    }

    [Fact]
    public void Apostrophes_inside_words_need_no_escaping()
    {
        Assert.Equal(
            "L'utente Anna ha caricato 1 file",
            Text(
                "L'utente {name} ha caricato {n, plural, one {# file} other {# file}}",
                "it",
                ("name", "Anna"),
                ("n", 1)
            )
        );
    }

    [Theory]
    [InlineData(0, "nessun articolo")]
    [InlineData(1, "un articolo")]
    [InlineData(5, "5 articoli")]
    public void The_italian_plural_sentence_picks_the_branch(long n, string tail)
    {
        const string Pattern =
            "Nell'ordine '{'bozza'}' ci sono {n, plural, =0 {nessun articolo} one {un articolo} other {# articoli}}";

        Assert.Equal(
            "Nell'ordine {bozza} ci sono " + tail,
            Text(Pattern, "it", ("n", n))
        );
        Assert.Equal(["n"], InboxMessagePattern.Parse(Pattern).Parameters);
    }

    [Fact]
    public void A_doubled_apostrophe_is_one_apostrophe_everywhere()
    {
        Assert.Equal("'", Text("''"));
        Assert.Equal("''", Text("''''"));
        Assert.Equal("a'b", Text("a''b"));
        Assert.Equal("'x", Text("{n, plural, other {''x}}", "en", ("n", 1)));
    }

    [Fact]
    public void A_quoted_span_prints_braces_and_keeps_a_doubled_apostrophe()
    {
        Assert.Equal("{nome}", Text("'{'nome'}'"));
        Assert.Equal("{'}", Text("'{''}'"));
        Assert.Equal("}", Text("'}'"));
    }

    [Fact]
    public void A_hash_outside_a_branch_and_its_apostrophes_are_literal()
    {
        Assert.Equal("a'#b", Text("a'#b"));
        Assert.Equal("'#'", Text("'#'"));
        Assert.Equal("#", Text("#"));
    }

    [Fact]
    public void Apostrophes_next_to_a_hash_inside_a_branch()
    {
        string Branch(string body) =>
            Text("{n, plural, other {" + body + "}}", "en", ("n", 5));

        Assert.Equal("# items", Branch("'#' items"));
        Assert.Equal("5's", Branch("#'s"));
        Assert.Equal("l'5", Branch("l''#"));
        Assert.Equal("5'", Branch("#''"));
        Assert.Equal("#5", Branch("'#'#"));
        Assert.Equal("55", Branch("##"));
        Assert.Equal(InboxPatternError.UnterminatedQuote, Malformed("{n, plural, other {l'#}}"));
        Assert.Equal(InboxPatternError.UnterminatedQuote, Malformed("{n, plural, other {'#}}"));
    }

    [Fact]
    public void A_quoted_span_that_never_closes_is_malformed()
    {
        Assert.Equal(InboxPatternError.UnterminatedQuote, Malformed("'{abc"));
        Assert.Equal(InboxPatternError.UnterminatedQuote, Malformed("'}"));
    }

    // Grammar.

    [Fact]
    public void A_literal_only_pattern_formats_to_itself()
    {
        InboxMessagePattern pattern = InboxMessagePattern.Parse("Ciao");

        Assert.Empty(pattern.Parameters);
        Assert.Equal("Ciao", Text("Ciao"));
    }

    [Fact]
    public void A_placeholder_prints_text_or_an_integer_without_grouping()
    {
        Assert.Equal(
            "Anna ha 1234567 file",
            Text("{ name } ha {n} file", "it", ("name", "Anna"), ("n", 1234567))
        );
    }

    [Fact]
    public void Parameters_are_listed_in_first_use_order_once()
    {
        InboxMessagePattern pattern = InboxMessagePattern.Parse(
            "{b} {a} {n, plural, one {{b} #} other {{c} #}} {a}"
        );

        Assert.Equal(["b", "a", "n", "c"], pattern.Parameters);
        Assert.Equal(new HashSet<string> { "n" }, pattern.PluralParameters);
    }

    [Fact]
    public void White_space_and_newlines_are_allowed_around_plural_tokens()
    {
        const string Pattern =
            "{ n ,\n plural ,\r\n\tone { # file }\n other {\n# files\n}\n}";

        Assert.Equal(" 1 file ", Text(Pattern, "en", ("n", 1)));
        Assert.Equal("\n2 files\n", Text(Pattern, "en", ("n", 2)));
    }

    [Fact]
    public void Pattern_white_space_includes_the_direction_marks_and_line_separators()
    {
        Assert.Equal(
            "x",
            Text(
                "{\u200En\u200F,\u0085plural\u2028,\u2029=1\u200E{x}other{y}}",
                "en",
                ("n", 1)
            )
        );
    }

    [Fact]
    public void A_name_is_ascii_and_at_most_64_characters()
    {
        string longest = "a" + new string('b', 63);
        Assert.Equal(["_x9"], InboxMessagePattern.Parse("{_x9}").Parameters);
        Assert.Equal([longest], InboxMessagePattern.Parse("{" + longest + "}").Parameters);
        Assert.Equal(InboxPatternError.InvalidName, Malformed("{" + longest + "b}"));
        Assert.Equal(InboxPatternError.InvalidName, Malformed("{9a}"));
        Assert.Equal(InboxPatternError.InvalidName, Malformed("{}"));
        Assert.Equal(InboxPatternError.InvalidArgument, Malformed("{na\u00EFve}"));
    }

    [Theory]
    [InlineData("{n, plural, one {a}}", InboxPatternError.MissingOther)]
    [InlineData("{n, plural, =1 {a}}", InboxPatternError.MissingOther)]
    [InlineData("{n, plural, one {a} one {b} other {c}}", InboxPatternError.DuplicateBranch)]
    [InlineData("{n, plural, =1 {a} =01 {b} other {c}}", InboxPatternError.DuplicateBranch)]
    [InlineData("{n, plural, some {a} other {c}}", InboxPatternError.InvalidBranch)]
    [InlineData("{n, plural, =x {a} other {c}}", InboxPatternError.InvalidBranch)]
    [InlineData("{n, plural, =9007199254740992 {a} other {c}}", InboxPatternError.InvalidBranch)]
    [InlineData("{n, plural, other}", InboxPatternError.InvalidBranch)]
    [InlineData("{n, plural, other {a}", InboxPatternError.InvalidArgument)]
    [InlineData("{n, plural, other {a", InboxPatternError.InvalidBranch)]
    [InlineData("{n, select, other {a}}", InboxPatternError.UnsupportedArgumentType)]
    [InlineData("{n, Plural, other {a}}", InboxPatternError.UnsupportedArgumentType)]
    [InlineData("{n plural, other {a}}", InboxPatternError.InvalidArgument)]
    [InlineData("{n, plural other {a}}", InboxPatternError.InvalidArgument)]
    [InlineData("{n, plural, other {{m, plural, other {a}}}}", InboxPatternError.InvalidArgument)]
    [InlineData("{n, plural, other {{m, x}}}", InboxPatternError.InvalidArgument)]
    [InlineData("{n", InboxPatternError.InvalidArgument)]
    [InlineData("a } b", InboxPatternError.UnmatchedBrace)]
    public void A_malformed_pattern_is_refused_with_a_reason(
        string pattern,
        InboxPatternError expected
    )
    {
        Assert.Equal(expected, Malformed(pattern));
    }

    [Fact]
    public void Other_is_required_and_a_pattern_over_the_cap_is_refused()
    {
        Assert.Equal(InboxPatternError.MissingOther, Malformed("{n, plural, one {a} few {b}}"));
        Assert.Equal(
            InboxPatternError.TooLong,
            Malformed(new string('a', InboxMessagePattern.MaximumLength + 1))
        );
        Assert.Empty(
            InboxMessagePattern
                .Parse(new string('a', InboxMessagePattern.MaximumLength))
                .Parameters
        );
    }

    [Fact]
    public void A_pattern_error_never_echoes_the_pattern()
    {
        InboxPatternException exception = Assert.Throws<InboxPatternException>(
            () => InboxMessagePattern.Parse("secret-token {")
        );

        Assert.DoesNotContain("secret", exception.Message, StringComparison.Ordinal);
        Assert.True(exception.Position > 0);
    }

    // Plurals.

    [Fact]
    public void An_exact_branch_wins_over_the_category()
    {
        const string Pattern = "{n, plural, =0 {none} =1 {exact} one {one} other {many}}";

        Assert.Equal("none", Text(Pattern, "en", ("n", 0)));
        Assert.Equal("exact", Text(Pattern, "en", ("n", 1)));
        Assert.Equal("many", Text(Pattern, "en", ("n", 2)));
    }

    [Fact]
    public void A_missing_category_branch_falls_back_to_other()
    {
        Assert.Equal("o", Text("{n, plural, few {f} other {o}}", "en", ("n", 1)));
        Assert.Equal("o", Text("{n, plural, one {a} other {o}}", "ru", ("n", 22)));
    }

    [Theory]
    [InlineData("en", 1, "one")]
    [InlineData("en", 2, "other")]
    [InlineData("ru", 21, "one")]
    [InlineData("ru", 23, "few")]
    [InlineData("ru", 25, "many")]
    [InlineData("pl", 12, "many")]
    [InlineData("ar", 0, "zero")]
    [InlineData("ar", 2, "two")]
    [InlineData("ar", 5, "few")]
    [InlineData("ar", 11, "many")]
    [InlineData("ar", 100, "other")]
    [InlineData("it", 1000000, "many")]
    public void The_locale_rule_picks_the_category(string locale, long n, string expected)
    {
        Assert.Equal(
            expected,
            Text(
                "{n, plural, zero {zero} one {one} two {two} few {few} many {many} other {other}}",
                locale,
                ("n", n)
            )
        );
    }

    [Fact]
    public void A_regional_locale_uses_the_language_rule()
    {
        Assert.Equal("one", Text("{n, plural, one {one} other {other}}", "it-CH", ("n", 1)));
    }

    [Fact]
    public void A_negative_number_uses_its_absolute_value_for_the_category_and_prints_its_sign()
    {
        const string Pattern = "{n, plural, =1 {exact} one {one:#} other {other:#}}";

        Assert.Equal("one:-1", Text(Pattern, "en", ("n", -1)));
        Assert.Equal("other:-5", Text(Pattern, "en", ("n", -5)));
    }

    [Fact]
    public void A_hash_prints_invariant_digits_of_the_plural_number_even_in_a_sibling_branch_placeholder()
    {
        Assert.Equal(
            "1234567 files, 1234567",
            Text("{n, plural, other {# files, {n}}}", "en", ("n", 1234567))
        );
    }

    [Fact]
    public void The_plural_rule_can_come_from_the_product()
    {
        var map = new Dictionary<string, InboxMessageValue>
        {
            ["n"] = InboxMessageValue.FromInteger(1),
        };
        InboxMessagePattern pattern = InboxMessagePattern.Parse(
            "{n, plural, one {a} two {b} other {c}}"
        );

        Assert.Equal(
            "b",
            pattern
                .Format(
                    "xx",
                    map,
                    InboxFormatLimits.Text,
                    InboxPluralRules.Cldr.With("xx", _ => InboxPluralCategory.Two)
                )
                .Text
        );
    }

    // Failures are content problems and come back as results.

    [Fact]
    public void A_missing_parameter_is_a_failed_result_naming_it()
    {
        InboxFormatResult result = Run("{a} {b}", "en", null, ("a", "x"));

        Assert.False(result.Succeeded);
        Assert.Null(result.Text);
        Assert.Equal(InboxFormatError.MissingParameter, result.Error);
        Assert.Equal("b", result.Parameter);
    }

    [Fact]
    public void A_parameter_in_a_branch_that_is_not_chosen_is_still_required()
    {
        InboxFormatResult result = Run(
            "{n, plural, one {a} other {{m}}}",
            "en",
            null,
            ("n", 1)
        );

        Assert.Equal(InboxFormatError.MissingParameter, result.Error);
        Assert.Equal("m", result.Parameter);
    }

    [Fact]
    public void A_text_value_for_a_plural_argument_is_a_failed_result()
    {
        InboxFormatResult result = Run(
            "{n, plural, other {x}}",
            "en",
            null,
            ("n", "3")
        );

        Assert.Equal(InboxFormatError.WrongValueKind, result.Error);
        Assert.Equal("n", result.Parameter);
    }

    [Fact]
    public void An_unset_value_is_a_failed_result()
    {
        var map = new Dictionary<string, InboxMessageValue> { ["a"] = default };

        Assert.Equal(
            InboxFormatError.WrongValueKind,
            InboxMessagePattern.Parse("{a}").Format("en", map, InboxFormatLimits.Text).Error
        );
    }

    [Theory]
    [InlineData(9_007_199_254_740_992)]
    [InlineData(-9_007_199_254_740_992)]
    [InlineData(long.MinValue)]
    [InlineData(long.MaxValue)]
    public void An_integer_beyond_safe_range_is_a_failed_result(long value)
    {
        InboxFormatResult result = Run("{n}", "en", null, ("n", value));

        Assert.Equal(InboxFormatError.UnsafeInteger, result.Error);
    }

    [Fact]
    public void The_largest_safe_integers_format()
    {
        Assert.Equal("9007199254740991", Text("{n}", "en", ("n", 9_007_199_254_740_991)));
        Assert.Equal("-9007199254740991", Text("{n}", "en", ("n", -9_007_199_254_740_991)));
    }

    [Fact]
    public void A_locale_without_a_rule_fails_only_when_the_pattern_has_a_plural()
    {
        InboxFormatResult plural = Run("{n, plural, other {x}}", "xx", null, ("n", 1));

        Assert.Equal(InboxFormatError.MissingPluralRule, plural.Error);
        Assert.Equal("Hi", Text("Hi", "xx"));
    }

    [Fact]
    public void A_plural_needs_a_locale_rule_even_when_an_exact_branch_matches()
    {
        foreach (long n in new long[] { 0, 1, 5 })
        {
            InboxFormatResult result = Run(
                "{n, plural, =0 {zero} other {x}}",
                "xx",
                null,
                ("n", n)
            );

            Assert.Equal(InboxFormatError.MissingPluralRule, result.Error);
            Assert.Equal("n", result.Parameter);
        }
    }

    [Fact]
    public void Line_and_paragraph_separators_in_a_value_become_a_space()
    {
        Assert.Equal(
            "a b c",
            Text("{v}", "en", ("v", "a\u2028b\u2029c"))
        );
    }

    [Fact]
    public void Tags_annotations_and_deprecated_format_characters_are_removed()
    {
        const string Noise =
            "\uDB40\uDC00\uDB40\uDC01\uDB40\uDC41\uDB40\uDC7F\uFFF9\uFFFA\uFFFB\u206A\u206B\u206C\u206D\u206E\u206F";

        Assert.Equal("ab", Text("{v}", "en", ("v", "a" + Noise + "b")));
        Assert.Equal("ab", Text("a" + Noise + "b"));
        Assert.Equal(
            "a\u200D\u200Cb",
            Text("a" + Noise + "\u200D\u200C" + Noise + "b")
        );
    }

    [Fact]
    public void Extra_values_are_ignored()
    {
        Assert.Equal("a", Text("{a}", "en", ("a", "a"), ("unused", 1)));
    }

    [Fact]
    public void A_failed_result_never_carries_a_value()
    {
        InboxFormatResult result = Run("{a} {b}", "en", null, ("a", "top-secret"));

        Assert.DoesNotContain("top-secret", result.Parameter, StringComparison.Ordinal);
        Assert.Null(result.Text);
    }

    // Value rules.

    [Fact]
    public void A_long_value_is_cut_to_120_characters_with_an_ellipsis()
    {
        string text = Text("{v}", "en", ("v", new string('a', 500)));

        Assert.Equal(120, text.Length);
        Assert.Equal(new string('a', 117) + "...", text);
        Assert.Equal(new string('a', 120), Text("{v}", "en", ("v", new string('a', 120))));
        Assert.Equal(new string('a', 117) + "...", Text("{v}", "en", ("v", new string('a', 121))));
    }

    [Fact]
    public void A_value_is_cut_at_a_text_element_boundary()
    {
        string accent = new string('a', 116) + "e\u0301" + "zzzz";
        string flag = new string('a', 115) + "\uD83C\uDDEE\uD83C\uDDF9" + "zzzz";

        Assert.Equal(new string('a', 116) + "...", Text("{v}", "en", ("v", accent)));
        string cut = Text("{v}", "en", ("v", flag));
        Assert.Equal(new string('a', 115) + "...", cut);
        Assert.True(cut.Length <= 120);
    }

    [Fact]
    public void A_cluster_longer_than_the_cap_leaves_only_the_ellipsis()
    {
        string zalgo = "a" + string.Concat(Enumerable.Repeat("\u0301", 300));

        Assert.Equal("...", Text("{v}", "en", ("v", zalgo)));
    }

    [Fact]
    public void A_huge_value_is_cut_without_scanning_it_all()
    {
        string text = Text("{v}", "en", ("v", new string('a', 5_000_000)));

        Assert.Equal(120, text.Length);
    }

    [Fact]
    public void Cc_and_cf_characters_are_removed_from_values()
    {
        string value =
            "a\u200Db\u200Cc\u200Ed\u200Fe\u202Af\u202Eg\u2066h\u2069i\u00ADj\u061Ck\u0000l\tm\nn\ro\u0085p\uFEFFq\uDB40\uDC41r";

        Assert.Equal("abcdefghijklmnopqr", Text("{v}", "en", ("v", value)));
    }

    [Fact]
    public void Removal_happens_before_the_cut()
    {
        string value = new string('a', 100) + new string('\u200B', 100) + new string('b', 20);

        Assert.Equal(new string('a', 100) + new string('b', 20), Text("{v}", "en", ("v", value)));
    }

    [Fact]
    public void Lone_surrogates_are_dropped_from_values_and_text()
    {
        Assert.Equal("ab", Text("{v}", "en", ("v", "a\uD800b\uDC00")));
        Assert.Equal("ab", Text("a\uD800b"));
        Assert.Equal("a\uD83D\uDE00b", Text("{v}", "en", ("v", "a\uD83D\uDE00b")));
    }

    [Fact]
    public void A_value_is_never_scanned_again_for_syntax()
    {
        Assert.Equal(
            "{n, plural, other {x}} '{ #",
            Text("{v}", "en", ("v", "{n, plural, other {x}} '{ #"))
        );
        Assert.Equal(
            "{b} {b}",
            Text("{a} {b}", "en", ("a", "{b}"), ("b", "{b}"))
        );
    }

    // Output rules.

    [Fact]
    public void Zwj_zwnj_lrm_and_rlm_are_kept_in_translator_text()
    {
        const string Pattern = "a\u200Db\u200Cc\u200Ed\u200Fe";

        Assert.Equal(Pattern, Text(Pattern));
        Assert.Equal(Pattern, Text(Pattern, "ar"));
        Assert.Equal(
            "\u0645\u200D\u0646\u200C\u061C\u0645",
            Text("\u0645\u200D\u0646\u200C\u061C\u0645", "ar")
        );
    }

    [Fact]
    public void Direction_marks_in_a_branch_and_around_a_placeholder_stay()
    {
        Assert.Equal(
            "\u200E5\u200F-x\u200E",
            Text(
                "{n, plural, other {\u200E#\u200F-{v}\u200E}}",
                "en",
                ("n", 5),
                ("v", "x")
            )
        );
    }

    [Fact]
    public void Bidi_embedding_override_and_isolate_controls_are_removed_from_text()
    {
        Assert.Equal(
            "abcdefghij",
            Text("a\u202Ab\u202Bc\u202Cd\u202De\u202Ef\u2066g\u2067h\u2068i\u2069j")
        );
        Assert.Equal(
            "x",
            Text("{n, plural, other {\u202A\u2066x\u202C\u2069}}", "en", ("n", 1))
        );
    }

    [Fact]
    public void Cc_is_removed_from_text_except_newline()
    {
        Assert.Equal("abcd\ne", Text("a\tb\rc\u0001d\ne"));
        Assert.Equal("a\nb", Text("a\r\nb"));
        Assert.Equal("a\u2028b", Text("a\u2028b"));
    }

    [Fact]
    public void A_title_has_no_line_break_so_each_becomes_a_space()
    {
        Assert.Equal(
            "a b c",
            Run("a\nb\r\nc", "en", InboxFormatLimits.Title).Text
        );
        Assert.Equal(
            "a b c",
            Run("a\u2028b\u2029c", "en", InboxFormatLimits.Title).Text
        );
    }

    [Fact]
    public void A_value_with_a_line_break_loses_it_before_the_title_rule_applies()
    {
        Assert.Equal(
            "ab",
            Run("{v}", "en", InboxFormatLimits.Title, ("v", "a\nb")).Text
        );
    }

    [Fact]
    public void A_huge_value_used_many_times_is_cleaned_once()
    {
        string noise = new string('\u200B', 1_000_000);
        string pattern = string.Concat(Enumerable.Repeat("{v}", 2500));
        var watch = System.Diagnostics.Stopwatch.StartNew();

        InboxFormatResult result = Run(pattern, "en", null, ("v", noise + "x"));

        Assert.True(result.Succeeded);
        Assert.Equal(1000, result.Text!.Length);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), watch.Elapsed.ToString());
    }

    [Fact]
    public void TryParse_answers_false_for_null()
    {
        Assert.False(InboxMessagePattern.TryParse(null!, out InboxMessagePattern? none));
        Assert.Null(none);
    }

    [Fact]
    public void A_placeholder_accepts_an_integer_as_plain_digits()
    {
        Assert.Equal("n=-42", Text("n={n}", "en", ("n", -42)));
    }

    [Fact]
    public void A_title_over_160_characters_is_cut_with_an_ellipsis()
    {
        InboxFormatResult result = Run(new string('t', 300), "en", InboxFormatLimits.Title);

        Assert.Equal(160, result.Text!.Length);
        Assert.Equal(new string('t', 157) + "...", result.Text);
        Assert.Equal(new string('t', 160), Run(new string('t', 160), "en", InboxFormatLimits.Title).Text);
    }

    [Fact]
    public void A_text_over_1000_characters_is_cut_with_an_ellipsis()
    {
        InboxFormatResult result = Run(new string('t', 5000), "en", InboxFormatLimits.Text);

        Assert.Equal(1000, result.Text!.Length);
        Assert.EndsWith("...", result.Text, StringComparison.Ordinal);
        Assert.Equal(new string('t', 1000), Run(new string('t', 1000), "en", InboxFormatLimits.Text).Text);
    }

    [Fact]
    public void The_output_cut_keeps_text_elements_whole()
    {
        string pattern = new string('t', 154) + "\uD83C\uDDEE\uD83C\uDDF9" + "zzzz";

        InboxFormatResult result = Run(pattern, "en", InboxFormatLimits.Title);

        Assert.Equal(new string('t', 154) + "...", result.Text);
    }

    [Fact]
    public void A_cut_pattern_of_placeholders_stays_within_the_cap()
    {
        string pattern = string.Concat(Enumerable.Repeat("{v} ", 200));

        InboxFormatResult result = Run(pattern, "en", InboxFormatLimits.Title, ("v", new string('x', 500)));

        Assert.Equal(160, result.Text!.Length);
        Assert.EndsWith("...", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void A_limit_too_small_for_the_ellipsis_is_refused()
    {
        InboxMessagePattern pattern = InboxMessagePattern.Parse("x");

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            pattern.Format("en", new Dictionary<string, InboxMessageValue>(), new InboxFormatLimits(3, false)));
        Assert.Equal(
            "x",
            pattern.Format("en", new Dictionary<string, InboxMessageValue>(), new InboxFormatLimits(4, false)).Text
        );
    }

    [Fact]
    public void Every_result_is_valid_utf8()
    {
        string noisy = "a\uD800\uDC00\uDBFF" + new string('\u0301', 10) + "\uD83D";
        InboxFormatResult result = Run("{v}{v}", "en", InboxFormatLimits.Title, ("v", noisy));

        var strict = new UTF8Encoding(false, true);
        _ = strict.GetBytes(result.Text!);
    }
}
