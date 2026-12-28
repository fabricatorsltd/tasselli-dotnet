using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using Tasselli.Authentication;
using Tasselli.Authentication.ActionConfirmation;

namespace Tasselli.Integrations.Tests;

public sealed class ActionPayloadTests
{
    // Built from code points: a formatter rewrites escapes into literals,
    // and a combining accent is invisible in source.
    private static readonly string Eacute = char.ConvertFromUtf32(0xe9);
    private static readonly string Grin = char.ConvertFromUtf32(0x1F600);
    private static readonly string Max = char.ConvertFromUtf32(0xffff);
    private static readonly string Euro = char.ConvertFromUtf32(0x20ac);
    private static readonly string Acute = char.ConvertFromUtf32(0x301);

    private static readonly ImmutableArray<ActionTarget> OneTarget =
    [
        new("project", "4f2a"),
    ];

    [Fact]
    public void ObjectPropertiesSortByUtf16CodeUnitsNotByCulture()
    {
        ActionPayload payload = ActionPayload
            .Create()
            .Add("b", "1")
            .Add("B", "2")
            .Add("a", "3")
            .Add(Eacute, "4")
            .Add(Grin, "5")
            .Add(Max, "6")
            .Add("10", "7")
            .Add("2", "8");

        Assert.Equal(
            "{\"10\":\"7\",\"2\":\"8\",\"B\":\"2\",\"a\":\"3\",\"b\":\"1\","
                + "\""
                + Eacute
                + "\":\"4\",\""
                + Grin
                + "\":\"5\",\""
                + Max
                + "\":\"6\"}",
            Json(payload)
        );
    }

    [Fact]
    public void StringsEscapeOnlyQuoteBackslashAndControls()
    {
        // U+2028 and U+2029 are built from code points: a literal one in
        // C# source ends the line.
        string separators = ((char)0x2028).ToString() + (char)0x2029;
        string text =
            "\"\\\b\t\n\f\r\u0000\u0001\u001f\u007f/<>&'+"
            + separators
            + "\u00e9\u20ac";
        string json = Json(ActionPayload.Create().Add("s", text));

        Assert.Equal(
            "{\"s\":\"\\\"\\\\\\b\\t\\n\\f\\r\\u0000\\u0001\\u001f\u007f/<>&'+"
                + separators
                + "\u00e9\u20ac\"}",
            json
        );
    }

    [Fact]
    public void AstralCharactersStayLiteralAndEncodeAsFourUtf8Bytes()
    {
        ActionPayload payload = ActionPayload.Create().Add("s", Grin);

        Assert.Equal("{\"s\":\"" + Grin + "\"}", Json(payload));
        Assert.Equal(
            [.. "{\"s\":\""u8, 0xf0, 0x9f, 0x98, 0x80, .. "\"}"u8],
            CanonicalJson.ToUtf8(payload.ToNode())
        );
    }

    [Fact]
    public void LiteralsEmptyObjectsAndArraysHaveNoWhitespace()
    {
        ActionPayload payload = ActionPayload
            .Create()
            .Add("t", true)
            .Add("f", false)
            .Add("n", (string?)null)
            .Add("o", ActionPayload.Create())
            .Add("a", []);

        Assert.Equal(
            "{\"a\":[],\"f\":false,\"n\":null,\"o\":{},\"t\":true}",
            Json(payload)
        );
    }

    [Fact]
    public void NestedPayloadsAndListsCanonicaliseRecursively()
    {
        ActionPayload payload = ActionPayload
            .Create()
            .Add("z", ActionPayload.Create().Add("y", "1").Add("x", "2"))
            .Add(
                "items",
                [
                    ActionPayload.Create().Add("b", "1").Add("a", "2"),
                    ActionPayload.Create().Add("c", true),
                ]
            );

        Assert.Equal(
            "{\"items\":[{\"a\":\"2\",\"b\":\"1\"},{\"c\":true}],\"z\":{\"x\":\"2\",\"y\":\"1\"}}",
            Json(payload)
        );
    }

    [Fact]
    public void ListOrderIsKept()
    {
        string first = Json(
            ActionPayload
                .Create()
                .Add(
                    "l",
                    [
                        ActionPayload.Create().Add("a", "1"),
                        ActionPayload.Create().Add("a", "2"),
                    ]
                )
        );
        string second = Json(
            ActionPayload
                .Create()
                .Add(
                    "l",
                    [
                        ActionPayload.Create().Add("a", "2"),
                        ActionPayload.Create().Add("a", "1"),
                    ]
                )
        );

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void ANestedPayloadIsCopiedWhenAdded()
    {
        ActionPayload inner = ActionPayload.Create().Add("a", "1");
        ActionPayload outer = ActionPayload.Create().Add("inner", inner);
        inner.Add("b", "2");

        Assert.Equal("{\"inner\":{\"a\":\"1\"}}", Json(outer));
    }

    [Fact]
    public void APayloadCanBeAddedToItself()
    {
        ActionPayload payload = ActionPayload.Create().Add("a", "1");
        payload.Add("self", payload);

        Assert.Equal("{\"a\":\"1\",\"self\":{\"a\":\"1\"}}", Json(payload));
    }

    [Theory]
    [InlineData("1.50", "1.5")]
    [InlineData("0", "0")]
    [InlineData("0.000", "0")]
    [InlineData("-0.0", "0")]
    [InlineData("100", "100")]
    [InlineData("100.00", "100")]
    [InlineData("-12.340", "-12.34")]
    [InlineData(
        "0.0000000000000000000000000001",
        "0.0000000000000000000000000001"
    )]
    [InlineData(
        "79228162514264337593543950335",
        "79228162514264337593543950335"
    )]
    public void DecimalsUseInvariantTextWithoutTrailingZeros(
        string input,
        string expected
    ) =>
        Assert.Equal(
            "{\"d\":\"" + expected + "\"}",
            Json(
                ActionPayload
                    .Create()
                    .Add(
                        "d",
                        decimal.Parse(input, CultureInfo.InvariantCulture)
                    )
            )
        );

    [Fact]
    public void ADecimalWrittenAsExponentMatchesTheScaledForm() =>
        Assert.Equal(
            "{\"d\":\"0.0000000000000000000000000001\"}",
            Json(ActionPayload.Create().Add("d", 1E-28m))
        );

    [Fact]
    public void LongsGuidsAndInstantsHaveOneFixedText()
    {
        var guid = Guid.Parse("8D3F2A10-0000-4000-8000-ABCDEF012345");
        var instant = new DateTimeOffset(
            2026,
            12,
            4,
            15,
            30,
            0,
            TimeSpan.FromHours(2)
        );
        string previous = CultureInfo.CurrentCulture.Name;

        string json = Json(
            ActionPayload
                .Create()
                .Add("l", long.MinValue)
                .Add("g", guid)
                .Add("t", instant)
                .Add("u", instant.AddTicks(1))
        );

        Assert.Equal(
            "{\"g\":\"8d3f2a10-0000-4000-8000-abcdef012345\","
                + "\"l\":\"-9223372036854775808\","
                + "\"t\":\"2026-12-04T13:30:00.0000000Z\","
                + "\"u\":\"2026-12-04T13:30:00.0000001Z\"}",
            json
        );
        Assert.NotNull(previous);
    }

    [Fact]
    public void ADuplicateNameThrowsAtTheCall()
    {
        ActionPayload payload = ActionPayload.Create().Add("a", "1");

        Assert.Throws<ArgumentException>(() => payload.Add("a", true));
        Assert.Throws<ArgumentException>(() => payload.Add("a", 1L));
        Assert.Equal("{\"a\":\"1\"}", Json(payload));
    }

    [Theory]
    [InlineData("")]
    [InlineData("<hi>")]
    [InlineData("<lo>x")]
    [InlineData("x<hi>y")]
    public void ANameWithNoCharactersOrALoneSurrogateThrows(string name) =>
        Assert.ThrowsAny<ArgumentException>(() =>
            ActionPayload.Create().Add(Lone(name), "v")
        );

    [Fact]
    public void ANullNameThrows() =>
        Assert.ThrowsAny<ArgumentException>(() =>
            ActionPayload.Create().Add(null!, "v")
        );

    [Fact]
    public void NamesAreAtMost64Characters()
    {
        ActionPayload.Create().Add(new string('a', 64), "v");

        Assert.Throws<ArgumentException>(() =>
            ActionPayload.Create().Add(new string('a', 65), "v")
        );
    }

    [Theory]
    [InlineData("<hi>")]
    [InlineData("a<lo>")]
    public void AValueWithALoneSurrogateThrowsAtTheCall(string value) =>
        Assert.Throws<ArgumentException>(() =>
            ActionPayload.Create().Add("a", Lone(value))
        );

    [Fact]
    public void ANullListOrItemThrows()
    {
        Assert.Throws<ArgumentNullException>(() =>
            ActionPayload.Create().Add("a", (IEnumerable<ActionPayload>)null!)
        );
        Assert.Throws<ArgumentNullException>(() =>
            ActionPayload.Create().Add("a", [null!])
        );
        Assert.Throws<ArgumentNullException>(() =>
            ActionPayload.Create().Add("a", (ActionPayload)null!)
        );
    }

    [Fact]
    public void CanonicalByteCountCountsUtf8Bytes()
    {
        ActionPayload payload = ActionPayload.Create().Add("a", Euro);

        Assert.Equal(
            Encoding.UTF8.GetByteCount("{\"a\":\"" + Euro + "\"}"),
            payload.CanonicalByteCount()
        );
        Assert.Equal(11, payload.CanonicalByteCount());
    }

    [Fact]
    public void AnEmptyPayloadIsTwoBytes() =>
        Assert.Equal(2, ActionPayload.Create().CanonicalByteCount());

    [Fact]
    public void TheWriterRefusesWhatTheSubsetDoesNotHave()
    {
        Assert.Throws<ArgumentException>(() => CanonicalJson.Write(1));
        Assert.Throws<ArgumentException>(() => CanonicalJson.Write("\ud83d"));
    }

    [Fact]
    public void TheRequestDocumentHasTheAgreedShape()
    {
        string json = ActionDigests.RequestJson(
            "identity",
            "8d3f",
            "5b1e",
            "team-7",
            "project.delete",
            OneTarget,
            ActionPayload.Create().Add("purge", true),
            null
        );

        Assert.Equal(
            "{\"action\":\"project.delete\",\"authority\":\"identity\","
                + "\"context\":\"team-7\",\"operation\":null,"
                + "\"part\":\"request\",\"payload\":{\"purge\":true},"
                + "\"session\":\"5b1e\",\"targets\":[{\"id\":\"4f2a\",\"kind\":\"project\"}],"
                + "\"user\":\"8d3f\",\"v\":\"1\"}",
            json
        );
    }

    [Fact]
    public void TheStateDocumentHasTheAgreedShape()
    {
        var state = new ActionState([
            new ActionTargetState("17", "Billing API"),
        ])
        {
            TenantId = "acme",
        };

        Assert.Equal(
            "{\"part\":\"state\",\"phrase\":\"Billing API\",\"tenant\":\"acme\","
                + "\"v\":\"1\",\"versions\":[\"17\"]}",
            ActionDigests.StateJson(OneTarget, state, "Billing API")
        );
    }

    [Fact]
    public void DigestsAre64LowercaseHexWithTheirOwnPurpose()
    {
        string request = Request();
        var state = new ActionState([new ActionTargetState("17", "x")]);
        string stateDigest = ActionDigests.State(OneTarget, state, null);

        Assert.Matches("^[0-9a-f]{64}$", request);
        Assert.Matches("^[0-9a-f]{64}$", stateDigest);
        Assert.Equal(
            AuthenticationRules.Hash(
                "action-state:"
                    + ActionDigests.StateJson(OneTarget, state, null)
            ),
            stateDigest
        );
        Assert.Equal(request, Request());
    }

    [Fact]
    public void EachBoundRequestInputChangesTheDigest()
    {
        string baseline = Request();
        string[] changed =
        [
            Request(authority: "other"),
            Request(user: "other"),
            Request(session: "other"),
            Request(context: "other"),
            Request(context: null),
            Request(action: "project.archive"),
            Request(targets: [new ActionTarget("project", "other")]),
            Request(targets: [new ActionTarget("team", "4f2a")]),
            Request(
                targets:
                [
                    new ActionTarget("project", "4f2a"),
                    new ActionTarget("project", "9"),
                ]
            ),
            Request(payload: ActionPayload.Create().Add("purge", false)),
            Request(payload: ActionPayload.Create()),
            Request(operationKey: "key-1"),
        ];

        Assert.DoesNotContain(baseline, changed);
        Assert.Equal(changed.Length, changed.Distinct().Count());
        Assert.NotEqual(
            Request(operationKey: "key-1"),
            Request(operationKey: "key-2")
        );
    }

    [Fact]
    public void TargetOrderAndPayloadInsertionOrderDoNotChangeTheDigest()
    {
        ImmutableArray<ActionTarget> forward =
        [
            new("project", "b"),
            new("project", "B"),
            new("a-kind", "z"),
        ];
        ImmutableArray<ActionTarget> reversed = [.. forward.Reverse()];

        Assert.Equal(
            Request(
                targets: forward,
                payload: ActionPayload.Create().Add("x", "1").Add("y", "2")
            ),
            Request(
                targets: reversed,
                payload: ActionPayload.Create().Add("y", "2").Add("x", "1")
            )
        );
    }

    [Fact]
    public void StateVersionsFollowTheSortedTargetOrder()
    {
        ImmutableArray<ActionTarget> a = [new("p", "2"), new("p", "1")];
        ImmutableArray<ActionTarget> b = [new("p", "1"), new("p", "2")];
        var stateA = new ActionState([
            new ActionTargetState("v2", "x"),
            new ActionTargetState("v1", "x"),
        ]);
        var stateB = new ActionState([
            new ActionTargetState("v1", "x"),
            new ActionTargetState("v2", "x"),
        ]);

        Assert.Equal(
            ActionDigests.State(a, stateA, null),
            ActionDigests.State(b, stateB, null)
        );
        Assert.Contains(
            "[\"v1\",\"v2\"]",
            ActionDigests.StateJson(a, stateA, null)
        );
        Assert.NotEqual(
            ActionDigests.State(a, stateA, null),
            ActionDigests.State(a, stateB, null)
        );
    }

    [Fact]
    public void EachBoundStateInputChangesTheDigest()
    {
        static ActionState Make(string version, string? tenant) =>
            new([new ActionTargetState(version, "name")]) { TenantId = tenant };

        string baseline = ActionDigests.State(
            OneTarget,
            Make("17", "acme"),
            "Billing"
        );
        string[] changed =
        [
            ActionDigests.State(OneTarget, Make("18", "acme"), "Billing"),
            ActionDigests.State(OneTarget, Make("17", "other"), "Billing"),
            ActionDigests.State(OneTarget, Make("17", null), "Billing"),
            ActionDigests.State(OneTarget, Make("17", "acme"), "Billing 2"),
            ActionDigests.State(OneTarget, Make("17", "acme"), null),
        ];

        Assert.DoesNotContain(baseline, changed);
        Assert.Equal(changed.Length, changed.Distinct().Count());
    }

    [Fact]
    public void RequestAndStateDigestsOfTheSameTextNeverCollide()
    {
        Assert.NotEqual(
            AuthenticationRules.Hash("action-request:x"),
            AuthenticationRules.Hash("action-state:x")
        );
        Assert.NotEqual(
            ActionDigests.PhraseDigest("id", "x", false),
            AuthenticationRules.Hash("x")
        );
    }

    // Noncharacters by number: Normalize throws on U+FFFE.
    [Theory]
    [InlineData(0xFFFE)]
    [InlineData(0xFFFF)]
    [InlineData(0xFDD0)]
    [InlineData(0x1FFFE)]
    public void ANoncharacterInThePhraseIsLeftOut(int code)
    {
        string hidden = char.ConvertFromUtf32(code);

        Assert.Equal(
            "BILLING",
            ActionDigests.NormalizePhrase("Bil" + hidden + "ling", false)
        );
        // Nothing to type: the phrase stays one that nobody types by leaving
        // the field empty.
        Assert.Equal("\uFFFD", ActionDigests.NormalizePhrase(hidden, true));
    }

    [Fact]
    public void PhrasesNormaliseToNfcTrimmedAndFolded()
    {
        Assert.Equal(
            "CAF" + char.ConvertFromUtf32(0xc9),
            ActionDigests.NormalizePhrase("  Cafe" + Acute + " \t", false)
        );
        Assert.Equal(
            "Caf" + Eacute,
            ActionDigests.NormalizePhrase("  Cafe" + Acute + " \t", true)
        );
        Assert.Equal(
            ActionDigests.PhraseDigest("c1", "Billing API", false),
            ActionDigests.PhraseDigest("c1", " BILLING api\n", false)
        );
        Assert.NotEqual(
            ActionDigests.PhraseDigest("c1", "Billing API", true),
            ActionDigests.PhraseDigest("c1", "billing api", true)
        );
        Assert.Equal(
            ActionDigests.PhraseDigest("c1", "Cafe" + Acute, true),
            ActionDigests.PhraseDigest("c1", "Caf" + Eacute, true)
        );
    }

    // Soft hyphen, grapheme joiner, Khmer vowel, reserved and Hangul fillers, zero-width space, joiners
    // and marks, word joiner, byte order mark, variation selectors and a tag.
    [Theory]
    [InlineData("\u00AD")]
    [InlineData("\u034F")]
    [InlineData("\u061C")]
    [InlineData("\u17B5")]
    [InlineData("\u2065")]
    [InlineData("\u3164")]
    [InlineData("\u200B")]
    [InlineData("\u200D")]
    [InlineData("\u200E")]
    [InlineData("\u200F")]
    [InlineData("\u2060")]
    [InlineData("\uFEFF")]
    [InlineData("\uFE0F")]
    [InlineData("\uDB40\uDD00")]
    [InlineData("\uDB40\uDC41")]
    public void PhrasesCompareWithoutTheCharactersNobodySees(string invisible)
    {
        string phrase = "Billing" + invisible + " API" + invisible;
        Assert.Equal(
            ActionDigests.PhraseDigest("c1", phrase, true),
            ActionDigests.PhraseDigest("c1", "Billing API", true)
        );
        Assert.Equal(
            ActionDigests.PhraseDigest("c1", "Billing API", true),
            ActionDigests.PhraseDigest("c1", phrase, true)
        );
        // Nothing typed is no answer to a phrase that shows nothing.
        Assert.NotEqual(
            ActionDigests.PhraseDigest("c1", invisible, true),
            ActionDigests.PhraseDigest("c1", "", true)
        );
    }

    [Fact]
    public void PhrasesCompareWithEveryRunOfWhiteSpaceAsOneSpace()
    {
        // The white space of the Kit: \p{Z}, U+0009 to U+000D and U+0085.
        int[] spaces =
        [
            .. Enumerable.Range(0x2000, 11),
            .. Enumerable.Range(0x09, 5),
            0x20,
            0x85,
            0xA0,
            0x1680,
            0x2028,
            0x2029,
            0x202F,
            0x205F,
            0x3000,
        ];
        Assert.Equal(
            spaces.Order(),
            Enumerable.Range(0, 0x10000).Where(c => char.IsWhiteSpace((char)c))
        );
        foreach (int code in spaces)
        {
            string space = char.ToString((char)code);
            foreach (
                string phrase in (string[])
                    [
                        "Billing" + space + "API",
                        "Billing" + space + " " + space + "API" + space,
                        "Billing" + space + "\u200B" + space + "API",
                    ]
            )
            {
                Assert.Equal(
                    "Billing API",
                    ActionDigests.NormalizePhrase(phrase, true)
                );
            }
        }
        Assert.NotEqual(
            ActionDigests.PhraseDigest("c1", "BillingAPI", true),
            ActionDigests.PhraseDigest("c1", "Billing\u00A0API", true)
        );
        // Invisible characters only: they stay, and the rule applies.
        Assert.Equal(
            "\u200B \u200B",
            ActionDigests.NormalizePhrase(
                "\u00A0\u200B\u00A0\u2003\u200B",
                true
            )
        );
    }

    [Fact]
    public void PhrasesCompareWithoutTheirBidiEmbeddingsOverridesAndIsolates()
    {
        // As the Kit shows it: the override and the isolate are gone.
        Assert.Equal(
            ActionDigests.PhraseDigest(
                "c1",
                "\u2066\u202Egnp.exe\u2069",
                false
            ),
            ActionDigests.PhraseDigest("c1", "gnp.exe", false)
        );
        foreach (
            char control in "\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069"
        )
        {
            Assert.Equal(
                "AB",
                ActionDigests.NormalizePhrase("a" + control + "b", false)
            );
        }
        // A control between a letter and its combining mark: the typed
        // precomposed letter matches.
        Assert.Equal(
            ActionDigests.NormalizePhrase("\u00E9", false),
            ActionDigests.NormalizePhrase("e\u202C\u0301", false)
        );
        // Letters still count, in their stored order.
        Assert.NotEqual(
            ActionDigests.PhraseDigest("c1", "\u202Egnp.exe", false),
            ActionDigests.PhraseDigest("c1", "exe.png", false)
        );
    }

    [Fact]
    public void ThePhraseDigestIsBoundToTheChallenge()
    {
        string digest = ActionDigests.PhraseDigest("c1", "x", false);

        Assert.Equal(AuthenticationRules.Hash("action-phrase:c1\nX"), digest);
        Assert.NotEqual(digest, ActionDigests.PhraseDigest("c2", "x", false));
        Assert.NotEqual(digest, ActionDigests.PhraseDigest("c1", "y", false));
    }

    [Fact]
    public void RecordsAreValidatedByTheCallerWithTheRfcLimits()
    {
        var good = new ActionRequest(OneTarget, ActionPayload.Create());
        Assert.True(ActionRules.IsValid(good));
        Assert.False(
            ActionRules.IsValid(new ActionRequest([], ActionPayload.Create()))
        );
        Assert.False(
            ActionRules.IsValid(
                new ActionRequest(default, ActionPayload.Create())
            )
        );
        Assert.False(ActionRules.IsValid(new ActionRequest(OneTarget, null!)));
        Assert.True(
            ActionRules.IsValid(
                new ActionRequest(
                    [
                        .. Enumerable
                            .Range(0, 100)
                            .Select(i => new ActionTarget(
                                "k",
                                i.ToString(CultureInfo.InvariantCulture)
                            )),
                    ],
                    ActionPayload.Create()
                )
            )
        );
        Assert.False(
            ActionRules.IsValid(
                new ActionRequest(
                    [
                        .. Enumerable
                            .Range(0, 101)
                            .Select(i => new ActionTarget(
                                "k",
                                i.ToString(CultureInfo.InvariantCulture)
                            )),
                    ],
                    ActionPayload.Create()
                )
            )
        );
    }

    [Theory]
    [InlineData("project", "x", true)]
    [InlineData("a.b-c9", "x", true)]
    [InlineData("Project", "x", false)]
    [InlineData("pro ject", "x", false)]
    [InlineData("", "x", false)]
    [InlineData("project", "", false)]
    [InlineData("project", "<hi>", false)]
    public void TargetsFollowKindAndIdRules(
        string kind,
        string id,
        bool valid
    ) =>
        Assert.Equal(
            valid,
            ActionRules.IsValid(new ActionTarget(kind, Lone(id)))
        );

    [Fact]
    public void TargetLengthLimitsAreExact()
    {
        Assert.True(
            ActionRules.IsValid(
                new ActionTarget(new string('k', 64), new string('i', 128))
            )
        );
        Assert.False(
            ActionRules.IsValid(new ActionTarget(new string('k', 65), "i"))
        );
        Assert.False(
            ActionRules.IsValid(new ActionTarget("k", new string('i', 129)))
        );
    }

    [Fact]
    public void StatesFollowVersionNameTenantAndPhraseRules()
    {
        static ActionState Make(string version = "1", string name = "n") =>
            new([new ActionTargetState(version, name)]);

        Assert.True(ActionRules.IsValid(Make(), 1));
        Assert.False(ActionRules.IsValid(Make(), 2));
        Assert.False(ActionRules.IsValid(null, 1));
        Assert.False(ActionRules.IsValid(new ActionState(default), 1));
        Assert.True(
            ActionRules.IsValid(
                Make(new string('v', 64), new string('n', 200)),
                1
            )
        );
        Assert.False(ActionRules.IsValid(Make(new string('v', 65)), 1));
        Assert.False(ActionRules.IsValid(Make(name: new string('n', 201)), 1));
        Assert.False(ActionRules.IsValid(Make(version: ""), 1));
        Assert.False(ActionRules.IsValid(Make(name: ""), 1));
        Assert.False(ActionRules.IsValid(Make(name: "a\nb"), 1));
        Assert.False(ActionRules.IsValid(Make(name: "   "), 1));
        Assert.True(
            ActionRules.IsValid(
                Make() with
                {
                    TenantId = new string('t', 128),
                },
                1
            )
        );
        Assert.False(
            ActionRules.IsValid(
                Make() with
                {
                    TenantId = new string('t', 129),
                },
                1
            )
        );
        Assert.True(
            ActionRules.IsValid(
                Make() with
                {
                    Phrase = new string('p', 200),
                },
                1
            )
        );
        Assert.False(
            ActionRules.IsValid(
                Make() with
                {
                    Phrase = new string('p', 201),
                },
                1
            )
        );
        Assert.False(ActionRules.IsValid(Make() with { Phrase = "" }, 1));
        Assert.False(ActionRules.IsValid(Make() with { Phrase = "a\tb" }, 1));
    }

    // xUnit turns a lone surrogate in InlineData into U+FFFD, so the data
    // carries markers.
    private static string Lone(string text) =>
        text.Replace(
                "<hi>",
                ((char)0xd83d).ToString(),
                StringComparison.Ordinal
            )
            .Replace(
                "<lo>",
                ((char)0xde00).ToString(),
                StringComparison.Ordinal
            );

    private static string Json(ActionPayload payload) => payload.Canonical();

    private static string Request(
        string authority = "identity",
        string user = "8d3f",
        string session = "5b1e",
        string? context = "team-7",
        string action = "project.delete",
        ImmutableArray<ActionTarget>? targets = null,
        ActionPayload? payload = null,
        string? operationKey = null
    ) =>
        ActionDigests.Request(
            authority,
            user,
            session,
            context,
            action,
            targets ?? OneTarget,
            payload ?? ActionPayload.Create().Add("purge", true),
            operationKey
        );
}
