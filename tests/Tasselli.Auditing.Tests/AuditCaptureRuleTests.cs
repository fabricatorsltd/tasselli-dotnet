using System.Linq.Expressions;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Protect and Exclude of a property that is more than one value: the rule
// holds for every field an entry stores below it, however it is mapped.
public sealed partial class AuditCaptureRuleTests
{
    private static readonly string[] Words =
    [
        "home",
        "geo",
        "work",
        "account",
        "contact",
        "phone",
        "card",
        "slip",
        "vault",
        "tag",
    ];

    private static readonly Dictionary<
        string,
        (Expression<Func<RuleParty, object?>> Path, string[] Covered)
    > Rules = new(StringComparer.Ordinal)
    {
        ["owned"] = (row => row.Home, ["home", "geo"]),
        ["nested owned"] = (row => row.Home!.Geo, ["geo"]),
        ["owned value"] = (row => row.Home!.Iban, ["home"]),
        ["owned in its own table"] = (row => row.Work, ["work"]),
        ["owned collection"] = (row => row.Accounts, ["account"]),
        ["complex"] = (row => row.Contact, ["contact", "phone"]),
        ["nested complex"] = (row => row.Contact.Phone, ["phone"]),
        ["json"] = (row => row.Card, ["card"]),
        ["json collection"] = (row => row.Slips, ["slip"]),
        ["complex json"] = (row => row.Vault, ["vault"]),
        ["list of values"] = (row => row.Tags, ["tag"]),
    };

    public static TheoryData<string, AuditFieldCapture> Cases()
    {
        var cases = new TheoryData<string, AuditFieldCapture>();
        foreach (string name in Rules.Keys)
        {
            cases.Add(name, AuditFieldCapture.Protected);
            cases.Add(name, AuditFieldCapture.Excluded);
        }
        return cases;
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task ARuleHoldsForEveryFieldBelowItsProperty(
        string name,
        AuditFieldCapture capture
    )
    {
        (Expression<Func<RuleParty, object?>> path, string[] covered) = Rules[
            name
        ];
        await using var f = new AuditFixture();
        RuleContext Open() =>
            new(f, options =>
                _ =
                    capture == AuditFieldCapture.Protected
                        ? options.EntityType("party").Protect(path)
                        : options.EntityType("party").Exclude(path)
            );
        List<AuditEntryRecord> entries = await LiveAsync(f, Open);

        Assert.Equal(
            [
                AuditAction.Created,
                AuditAction.Modified,
                AuditAction.Modified,
                AuditAction.Deleted,
            ],
            entries.Select(entry => entry.Action)
        );
        foreach (AuditEntryRecord entry in entries)
        {
            foreach (string word in Words)
            {
                bool hidden = covered.Contains(word);
                Assert.Equal(
                    !hidden,
                    entry.Payload.Contains(
                        "v-" + word + "-",
                        StringComparison.Ordinal
                    )
                );
            }
            Assert.Contains(
                capture == AuditFieldCapture.Protected
                    ? "\"capture\":\"protected\""
                    : "\"capture\":\"excluded\"",
                entry.Payload,
                StringComparison.Ordinal
            );
            // What the rule hides is still there for who may reveal it.
            string revealed = AuditPayload
                .Reveal(
                    entry.Payload,
                    AuditFixture.Protector,
                    "default",
                    "party"
                )
                .GetRawText();
            Assert.All(covered, word =>
                Assert.Equal(
                    capture == AuditFieldCapture.Protected,
                    revealed.Contains(
                        "v-" + word + "-",
                        StringComparison.Ordinal
                    )
                )
            );
        }

        await using RuleContext read = Open();
        var source = new EfRecordsChainSource<DbContext>(_ =>
            ValueTask.FromResult<DbContext>(Open())
        );
        await f.Sealer()
            .SealAsync(source, "Records:default", "sealer-a", default);
        foreach (
            AuditExportFormat format in Enum.GetValues<AuditExportFormat>()
        )
        {
            using var output = new MemoryStream();
            await new AuditExporter([source], [], f.Clock).ExportAsync(
                output,
                AuditExportRequest.For(AuditStream.Records, "default", format),
                default
            );
            string text = Encoding.UTF8.GetString(output.ToArray());
            Assert.Contains("v-name-", text, StringComparison.Ordinal);
            Assert.All(covered, word =>
                Assert.DoesNotContain(
                    "v-" + word + "-",
                    text,
                    StringComparison.Ordinal
                )
            );
        }
        string shape = AuditModelSnapshot.Describe(read.Model);
        Assert.Contains(
            capture == AuditFieldCapture.Protected
                ? " protected\n"
                : " excluded\n",
            shape,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void TheStricterOfTwoRulesWinsWhateverTheirOrderAndDepth()
    {
        string expected =
            "  Home.City protected\n"
            + "  Home.Geo.Point excluded\n"
            + "  Home.Iban protected\n";
        Assert.Contains(
            expected,
            Describe(options =>
                options
                    .Protect(row => row.Home)
                    .Exclude(row => row.Home!.Geo.Point)
            ),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "  Home.City excluded\n"
                + "  Home.Geo.Point excluded\n"
                + "  Home.Iban excluded\n",
            Describe(options =>
                options
                    .Protect(row => row.Home!.Geo.Point)
                    .Exclude(row => row.Home)
            ),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "  Name excluded\n",
            Describe(options =>
                options.Exclude(row => row.Name).Protect(row => row.Name)
            ),
            StringComparison.Ordinal
        );
        // Homestead starts with Home and is not below it.
        Assert.Contains(
            "  Homestead plain\n",
            Describe(options => options.Protect(row => row.Home)),
            StringComparison.Ordinal
        );
    }

    public static TheoryData<string, string> Uncovered() =>
        new()
        {
            { "navigation", "Friend" },
            { "below a navigation", "Friend.Name" },
            { "below a value", "Name.Length" },
            { "count of a collection", "Accounts.Count" },
            { "unmapped", "Computed" },
            { "complex collection", "Stops" },
            { "below a converted value", "Converted.Iban" },
        };

    [Theory]
    [MemberData(nameof(Uncovered))]
    public void ARuleThatCoversNothingIsRefused(string name, string path)
    {
        Expression<Func<RuleParty, object?>> property = name switch
        {
            "navigation" => row => row.Friend,
            "below a navigation" => row => row.Friend!.Name,
            "below a value" => row => row.Name.Length,
            "count of a collection" => row => row.Accounts.Count,
            "unmapped" => row => row.Computed,
            "complex collection" => row => row.Stops,
            _ => row => row.Converted.Iban,
        };
        foreach (bool exclude in new[] { false, true })
        {
            InvalidOperationException error =
                Assert.Throws<InvalidOperationException>(() =>
                    Describe(options =>
                        _ = exclude
                            ? options.Exclude(property)
                            : options.Protect(property)
                    )
                );
            Assert.Contains(path, error.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task ARefusedRuleFailsTheFirstSaveAndWritesNothing()
    {
        await using var f = new AuditFixture();
        await using var db = new RuleContext(f, options =>
            options.Protect(row => row.Friend)
        );
        await db.Database.EnsureCreatedAsync();
        db.Add(Party());
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                db.SaveChangesAsync()
            );
        }
        db.ChangeTracker.Clear();
        Assert.False(await db.Set<RuleParty>().AnyAsync());
    }

    // An entry names its record by the key in plain text: no rule can hide it.
    // A value stays one when a number stores it.
    [Theory]
    [InlineData(nameof(RuleNamed.Iban))]
    [InlineData(nameof(RuleNamed.Status))]
    [InlineData(nameof(RuleNamed.Day))]
    public void ARuleOnARecordKeyThatIsAValueIsRefused(string key)
    {
        using var named = new RuleNamedContext(key);
        Assert.Contains(
            "RuleNamed: " + key + " is part of the key",
            Assert
                .Throws<InvalidOperationException>(() =>
                    AuditModelSnapshot.Describe(named.Model)
                )
                .Message,
            StringComparison.Ordinal
        );
    }

    // An entry names an element by its own key. That the database could
    // generate the key does not say who assigned it.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ARuleOnAKeyStoredAsPlainTextIsRefused(bool generated)
    {
        Assert.Contains(
            "Seats",
            Assert
                .Throws<InvalidOperationException>(() =>
                    Describe(
                        options => options.Exclude(row => row.Seats),
                        party =>
                        {
                            if (generated)
                            {
                                party.OwnsMany(
                                    row => row.Seats,
                                    seat =>
                                        seat.Property(row => row.Code)
                                            .ValueGeneratedOnAdd()
                                );
                            }
                        }
                    )
                )
                .Message,
            StringComparison.Ordinal
        );
    }

    // A number or a Guid says nothing about what it names, however it is
    // stored. It stays readable as the key of the record or of the element.
    [Fact]
    public async Task ARuleOnANumberOrAGuidThatIsAKeyHoldsForTheField()
    {
        Assert.Contains(
            "  Seats[].Code excluded\n",
            Describe(
                options => options.Exclude(row => row.Seats),
                party =>
                    party.OwnsMany(
                        row => row.Seats,
                        seat =>
                        {
                            seat.HasKey("PartyId", nameof(RuleSeat.Row));
                            seat.Property(row => row.Row)
                                .HasConversion<string>()
                                .ValueGeneratedOnAdd();
                        }
                    )
            ),
            StringComparison.Ordinal
        );
        using var named = new RuleNamedContext(nameof(RuleNamed.Number));
        Assert.Contains(
            "  Number protected",
            AuditModelSnapshot.Describe(named.Model),
            StringComparison.Ordinal
        );

        await using var f = new AuditFixture();
        await using var db = new RuleContext(f, options =>
            options.Exclude(row => row.Id)
        );
        await db.Database.EnsureCreatedAsync();
        RuleParty party = Party();
        db.Add(party);
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await db.SaveChangesAsync();
        }
        AuditEntryRecord entry = await db.Set<AuditEntryRecord>().SingleAsync();
        Assert.Contains(
            party.Id.ToString("D"),
            entry.EntityKey,
            StringComparison.Ordinal
        );
        Assert.Contains(("Id", AuditFieldCapture.Excluded), Captures(entry));
    }

    [Fact]
    public void AnEnumLabelBelowARuleIsRefused()
    {
        var hint = AuditFieldHint.Enum<LedgerStatus>(LedgerKeys.Of);
        foreach (bool first in new[] { false, true })
        {
            Assert.Throws<InvalidOperationException>(() =>
                Describe(options =>
                    _ = first
                        ? options
                            .Protect(row => row.Contact)
                            .Field(row => row.Contact.Status, "status", hint)
                        : options
                            .Field(row => row.Contact.Status, "status", hint)
                            .Protect(row => row.Contact)
                )
            );
        }
        Assert.Contains(
            "  city protected text\n",
            Describe(options =>
                options
                    .Protect(row => row.Contact)
                    .Field(row => row.Contact.City, "city", AuditFieldHint.Text)
            ),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ABaseTypesRulesHoldForADerivedTypeWithItsOwnSettings()
    {
        using var db = new RuleTreeContext(
            root => root.EntityType("root").Protect(row => row.Secret),
            leaf => leaf.EntityType("leaf").Exclude(row => row.Extra)
        );
        string shape = AuditModelSnapshot.Describe(db.Model);
        Assert.Contains(
            "leaf\n  Discriminator plain\n  Extra.City excluded\n  Id plain\n  Secret protected\n",
            shape,
            StringComparison.Ordinal
        );

        using var labels = new RuleTreeContext(
            root => root.Protect(row => row.Status),
            leaf =>
                leaf.Field(
                    row => row.Status,
                    "status",
                    AuditFieldHint.Enum<LedgerStatus>(LedgerKeys.Of)
                )
        );
        Assert.Throws<InvalidOperationException>(() =>
            AuditModelSnapshot.Describe(labels.Model)
        );
    }

    [Fact]
    public void OneEntityIsDescribedAsInTheWholeModel()
    {
        using var tree = new RuleTreeContext(
            root => root.EntityType("root").Protect(row => row.Secret),
            leaf => leaf.EntityType("leaf").Exclude(row => row.Extra)
        );
        string leaf = AuditModelSnapshot.Describe(
            tree.Model.FindEntityType(typeof(RuleLeaf))!
        );
        string root = AuditModelSnapshot.Describe(
            tree.Model.FindEntityType(typeof(RuleRoot))!
        );
        Assert.StartsWith("leaf\n", leaf, StringComparison.Ordinal);
        Assert.StartsWith("root\n", root, StringComparison.Ordinal);
        Assert.Equal(AuditModelSnapshot.Describe(tree.Model), leaf + root);
    }

    [Fact]
    public async Task ADerivedEntityIsDescribedWithTheBaseItIsAuditedWith()
    {
        await using var f = new AuditFixture();
        await using AuditTestContext db = f.CreateDbContext();
        string document = AuditModelSnapshot.Describe(
            db.Model.FindEntityType(typeof(AuditDocument))!
        );
        Assert.Contains(
            document,
            AuditModelSnapshot.Describe(db.Model),
            StringComparison.Ordinal
        );
        Assert.Equal(
            document,
            AuditModelSnapshot.Describe(
                db.Model.FindEntityType(typeof(AuditInvoice))!
            )
        );
        Assert.Contains("  Amount plain\n", document, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnEntityThatIsNotAuditedHasNoDescription()
    {
        await using var f = new AuditFixture();
        await using AuditTestContext db = f.CreateDbContext();
        foreach (
            Type type in new[] { typeof(AuditEntryRecord), typeof(AuditLine) }
        )
        {
            ArgumentException error = Assert.Throws<ArgumentException>(() =>
                AuditModelSnapshot.Describe(db.Model.FindEntityType(type)!)
            );
            Assert.Equal("type", error.ParamName);
            Assert.Contains(type.Name, error.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task AnExplicitDraftKeepsTheRulesOfItsEntityType()
    {
        await using var f = new AuditFixture();
        await using var db = new RuleContext(f, options =>
            options
                .EntityType("party")
                .Protect(row => row.Home)
                .Exclude(row => row.Accounts)
                .Protect(row => row.Contact.City)
                .Field(row => row.Contact.City, "city")
        );
        await db.Database.EnsureCreatedAsync();
        static AuditFieldChange Change(string field) =>
            new(
                field,
                null,
                JsonSerializer.SerializeToElement("v-" + field),
                AuditFieldCapture.Plain
            );
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            foreach (string type in new[] { "party", "other" })
            {
                await f.Trail.AppendAsync(
                    db,
                    new AuditEntryDraft(AuditAction.Annotated, type, "[1]")
                    {
                        TargetEntryId = Guid.NewGuid(),
                        Changes =
                        [
                            Change("Home.Iban"),
                            Change("Accounts[7].Iban"),
                            Change("city"),
                            Change("Name"),
                            Change("Homestead"),
                        ],
                    },
                    default
                );
            }
            await db.SaveChangesAsync();
        }
        List<AuditEntryRecord> entries = await db.Set<AuditEntryRecord>()
            .AsNoTracking()
            .ToListAsync();
        Assert.Equal(
            [
                ("Accounts[7].Iban", AuditFieldCapture.Excluded),
                ("Home.Iban", AuditFieldCapture.Protected),
                ("Homestead", AuditFieldCapture.Plain),
                ("Name", AuditFieldCapture.Plain),
                ("city", AuditFieldCapture.Protected),
            ],
            Captures(entries.Single(entry => entry.EntityType == "party"))
        );
        Assert.All(
            Captures(entries.Single(entry => entry.EntityType == "other")),
            field => Assert.Equal(AuditFieldCapture.Plain, field.Capture)
        );
    }

    // The change holds the whole object, so also the field the rule names.
    [Fact]
    public async Task ADraftChangeOfAnObjectTakesTheStrictestRuleBelowIt()
    {
        await using var f = new AuditFixture();
        await using var db = new RuleContext(f, options =>
            options
                .EntityType("party")
                .Protect(row => row.Home!.Iban)
                .Exclude(row => row.Home!.Geo.Point)
                .Protect(row => row.Contact.City)
        );
        await db.Database.EnsureCreatedAsync();
        static AuditFieldChange Change(string field, object value) =>
            new(
                field,
                null,
                JsonSerializer.SerializeToElement(value),
                AuditFieldCapture.Plain
            );
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await f.Trail.AppendAsync(
                db,
                new AuditEntryDraft(AuditAction.Annotated, "party", "[1]")
                {
                    TargetEntryId = Guid.NewGuid(),
                    Changes =
                    [
                        Change("Home", new { Iban = "v-home" }),
                        Change("Home.Geo", new { Point = "v-geo" }),
                        Change("Contact", new { City = "v-contact" }),
                        Change("Homestead", "v-homestead"),
                        Change("Hom", "v-hom"),
                        Change("Card", new { Iban = "v-card" }),
                    ],
                },
                default
            );
            await db.SaveChangesAsync();
        }
        AuditEntryRecord entry = await db.Set<AuditEntryRecord>().SingleAsync();
        Assert.Equal(
            [
                ("Card", AuditFieldCapture.Plain),
                ("Contact", AuditFieldCapture.Protected),
                ("Hom", AuditFieldCapture.Plain),
                ("Home", AuditFieldCapture.Excluded),
                ("Home.Geo", AuditFieldCapture.Excluded),
                ("Homestead", AuditFieldCapture.Plain),
            ],
            Captures(entry)
        );
        Assert.All(["v-home\"", "v-geo", "v-contact"], value =>
            Assert.DoesNotContain(
                value,
                entry.Payload,
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task ADraftChangeAboveADeclaredKeyTakesTheRuleOfItsField()
    {
        await using var f = new AuditFixture();
        await using var db = new RuleContext(f, options =>
            options
                .EntityType("party")
                .Protect(row => row.Contact.City)
                .Field(row => row.Contact.City, "contact.city")
        );
        await db.Database.EnsureCreatedAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await f.Trail.AppendAsync(
                db,
                new AuditEntryDraft(AuditAction.Annotated, "party", "[1]")
                {
                    TargetEntryId = Guid.NewGuid(),
                    Changes =
                    [
                        new(
                            "contact",
                            null,
                            JsonSerializer.SerializeToElement(
                                new { city = "v-contact" }
                            ),
                            AuditFieldCapture.Plain
                        ),
                    ],
                },
                default
            );
            await db.SaveChangesAsync();
        }
        AuditEntryRecord entry = await db.Set<AuditEntryRecord>().SingleAsync();
        Assert.Equal(
            [("contact", AuditFieldCapture.Protected)],
            Captures(entry)
        );
        Assert.DoesNotContain(
            "v-contact",
            entry.Payload,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AReplacedObjectRevealsItsOldAndItsNewValue()
    {
        await using var f = new AuditFixture();
        List<AuditEntryRecord> entries = await LiveAsync(f, () =>
            new RuleContext(f, options => options.Protect(row => row.Home))
        );
        JsonElement iban = AuditPayload
            .Reveal(
                entries[2].Payload,
                AuditFixture.Protector,
                "default",
                entries[2].EntityType
            )
            .GetProperty("Home.Iban");
        Assert.Equal("v-home-2", iban.GetProperty("old").GetString());
        Assert.Equal("v-home-3", iban.GetProperty("new").GetString());
    }

    [Fact]
    public async Task TheSnapshotListsExactlyTheFieldsAnEntryStores()
    {
        await using var f = new AuditFixture();
        List<AuditEntryRecord> entries = await LiveAsync(f, () =>
            new RuleContext(f, options => options.EntityType("party"))
        );
        Assert.Equal(
            Describe(options => options.EntityType("party"))
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Skip(1)
                .Select(line => line.Trim().Split(' ')[0])
                .Where(name =>
                    !name.StartsWith("Seats", StringComparison.Ordinal)
                ),
            Captures(entries[0])
                .Select(field => ElementKey().Replace(field.Name, "[]"))
                .Order(StringComparer.Ordinal)
        );
    }

    [GeneratedRegex(@"\[[^\]]*\]")]
    private static partial Regex ElementKey();

    private static IEnumerable<(
        string Name,
        AuditFieldCapture Capture
    )> Captures(AuditEntryRecord entry) =>
        AuditPayload
            .Read(entry.Payload, entry.PayloadVersion)
            .Select(field => (field.Name, field.Capture));

    // Created, one value changed in every shape, every object replaced whole,
    // deleted.
    private static async Task<List<AuditEntryRecord>> LiveAsync(
        AuditFixture f,
        Func<RuleContext> open
    )
    {
        await using (RuleContext db = open())
        {
            await db.Database.EnsureCreatedAsync();
        }
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            foreach (int step in new[] { 1, 2, 3, 4 })
            {
                await using RuleContext db = open();
                if (step == 1)
                {
                    db.Add(Party());
                }
                else
                {
                    RuleParty party = await db.Set<RuleParty>().SingleAsync();
                    if (step == 2)
                    {
                        party.Name = "v-name-2";
                        party.Home!.Iban = "v-home-2";
                        party.Home.Geo.Point = "v-geo-2";
                        party.Work!.Iban = "v-work-2";
                        party.Accounts[0].Iban = "v-account-2";
                        party.Contact.City = "v-contact-2";
                        party.Contact.Phone.Number = "v-phone-2";
                        party.Card!.Iban = "v-card-2";
                        party.Slips[0].Iban = "v-slip-2";
                        party.Vault.City = "v-vault-2";
                        party.Tags = ["v-tag-2"];
                    }
                    else if (step == 3)
                    {
                        party.Name = "v-name-3";
                        Fill(party, 3);
                    }
                    else
                    {
                        db.Remove(party);
                    }
                }
                await db.SaveChangesAsync();
                f.Clock.Advance(TimeSpan.FromSeconds(1));
            }
        }
        await using RuleContext read = open();
        return await read.Set<AuditEntryRecord>()
            .AsNoTracking()
            .OrderBy(entry => entry.RecordedUtcTicks)
            .ToListAsync();
    }

    private static RuleParty Party()
    {
        var party = new RuleParty { Name = "v-name-1" };
        Fill(party, 1);
        return party;
    }

    private static void Fill(RuleParty party, int step)
    {
        party.Home = new RuleHome
        {
            Iban = "v-home-" + step,
            Geo = new RuleGeo { Point = "v-geo-" + step },
        };
        party.Work = new RuleBank { Iban = "v-work-" + step };
        party.Accounts = [new RuleBank { Iban = "v-account-" + step }];
        party.Contact = new RuleContact
        {
            City = "v-contact-" + step,
            Phone = new RulePhone { Number = "v-phone-" + step },
        };
        party.Card = new RuleBank { Iban = "v-card-" + step };
        party.Slips = [new RuleBank { Iban = "v-slip-" + step }];
        party.Vault = new RulePlace { City = "v-vault-" + step };
        party.Stops = [new RulePlace { City = "v-stop-" + step }];
        party.Tags = ["v-tag-" + step];
    }

    private static string Describe(
        Action<AuditedRecordOptions<RuleParty>> configure,
        Action<EntityTypeBuilder<RuleParty>>? map = null
    )
    {
        using var db = new RuleContext(null, configure, map);
        return AuditModelSnapshot.Describe(db.Model);
    }
}

[AuditedRecord]
internal sealed class RuleParty
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Homestead { get; set; } = "";
    public RuleHome? Home { get; set; }
    public RuleBank? Work { get; set; }
    public List<RuleBank> Accounts { get; set; } = [];
    public List<RuleSeat> Seats { get; set; } = [];
    public RuleContact Contact { get; set; } = new();
    public RuleBank? Card { get; set; }
    public List<RuleBank> Slips { get; set; } = [];
    public RulePlace Vault { get; set; } = new();
    public List<RulePlace> Stops { get; set; } = [];
    public List<string> Tags { get; set; } = [];
    public RuleBank Converted { get; set; } = new();
    public RuleFriend? Friend { get; set; }
    public string Computed => Name + Homestead;
    public Guid Version { get; set; } = Guid.NewGuid();
}

internal sealed class RuleHome
{
    public string Iban { get; set; } = "";
    public string City { get; set; } = "";
    public RuleGeo Geo { get; set; } = new();
}

internal sealed class RuleGeo
{
    public string Point { get; set; } = "";
}

internal sealed class RuleBank
{
    public string Iban { get; set; } = "";
}

internal sealed class RuleSeat
{
    public string Code { get; set; } = "";
    public int Row { get; set; }
}

internal sealed class RuleContact
{
    public string City { get; set; } = "";
    public LedgerStatus Status { get; set; }
    public RulePhone Phone { get; set; } = new();
}

internal sealed class RulePhone
{
    public string Number { get; set; } = "";
}

internal sealed class RulePlace
{
    public string City { get; set; } = "";
}

internal sealed class RuleFriend
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
}

internal sealed class RuleContext(
    AuditFixture? fixture,
    Action<AuditedRecordOptions<RuleParty>> configure,
    Action<EntityTypeBuilder<RuleParty>>? map = null,
    string connection = "Data Source=:memory:"
) : DbContext
{
    protected override void OnConfiguring(
        DbContextOptionsBuilder optionsBuilder
    )
    {
        ArgumentNullException.ThrowIfNull(optionsBuilder);
        optionsBuilder.ReplaceService<
            IModelCacheKeyFactory,
            FreshModelKeyFactory
        >();
        if (fixture is null)
        {
            optionsBuilder.UseSqlite(connection);
            return;
        }
        optionsBuilder
            .UseSqlite("Data Source=" + fixture.Path + ";Pooling=False")
            .UseTasselliAuditTrail(fixture.Services);
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder.Entity<RuleParty>(party =>
        {
            party.ToTable("parties");
            party.Property(row => row.Version).IsConcurrencyToken();
            party.OwnsOne(
                row => row.Home,
                home => home.OwnsOne(row => row.Geo)
            );
            party.OwnsOne(row => row.Work, work => work.ToTable("party_work"));
            party.OwnsMany(
                row => row.Accounts,
                account =>
                {
                    account.Property<Guid>("Id").ValueGeneratedOnAdd();
                    account.HasKey("Id");
                }
            );
            party.OwnsMany(
                row => row.Seats,
                seat =>
                {
                    seat.WithOwner().HasForeignKey("PartyId");
                    seat.HasKey("PartyId", nameof(RuleSeat.Code));
                }
            );
            party.ComplexProperty(
                row => row.Contact,
                contact => contact.ComplexProperty(row => row.Phone)
            );
            party.OwnsOne(row => row.Card, card => card.ToJson());
            party.OwnsMany(row => row.Slips, slip => slip.ToJson());
            party.ComplexProperty(row => row.Vault, vault => vault.ToJson());
            party.ComplexCollection(row => row.Stops, stop => stop.ToJson());
            party
                .Property(row => row.Converted)
                .HasConversion(
                    bank => bank.Iban,
                    text => new RuleBank { Iban = text }
                );
            map?.Invoke(party);
            party.IsAuditedRecord(configure);
        });
        modelBuilder.Entity<RuleFriend>().ToTable("friends");
    }
}

[AuditedRecord]
internal sealed class RuleNamed
{
    public string Iban { get; set; } = "";
    public LedgerStatus Status { get; set; }
    public DateTime Day { get; set; }
    public RuleNumber Number { get; set; }
    public Guid Version { get; set; } = Guid.NewGuid();
}

internal readonly record struct RuleNumber(int Value);

// A record with one of its properties as the key, and a rule on that one.
internal sealed class RuleNamedContext(string key) : DbContext
{
    protected override void OnConfiguring(
        DbContextOptionsBuilder optionsBuilder
    )
    {
        ArgumentNullException.ThrowIfNull(optionsBuilder);
        optionsBuilder
            .UseSqlite("Data Source=:memory:")
            .ReplaceService<IModelCacheKeyFactory, FreshModelKeyFactory>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.Entity<RuleNamed>(row =>
        {
            row.HasKey(key);
            row.Property(item => item.Day).HasConversion<long>();
            row.Property(item => item.Number)
                .HasConversion(
                    number => number.Value,
                    value => new RuleNumber(value)
                );
            row.Property(item => item.Version).IsConcurrencyToken();
            row.IsAuditedRecord(options =>
                _ = key switch
                {
                    nameof(RuleNamed.Iban) => options.Protect(item =>
                        item.Iban
                    ),
                    nameof(RuleNamed.Status) => options.Protect(item =>
                        item.Status
                    ),
                    nameof(RuleNamed.Day) => options.Protect(item => item.Day),
                    _ => options.Protect(item => item.Number),
                }
            );
        });
    }
}

[AuditedRecord]
internal class RuleRoot
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Secret { get; set; } = "";
    public LedgerStatus Status { get; set; }
    public Guid Version { get; set; } = Guid.NewGuid();
}

[AuditedRecord]
internal sealed class RuleLeaf : RuleRoot
{
    public RulePlace Extra { get; set; } = new();
}

internal sealed class RuleTreeContext(
    Action<AuditedRecordOptions<RuleRoot>> root,
    Action<AuditedRecordOptions<RuleLeaf>> leaf
) : DbContext
{
    protected override void OnConfiguring(
        DbContextOptionsBuilder optionsBuilder
    )
    {
        ArgumentNullException.ThrowIfNull(optionsBuilder);
        optionsBuilder
            .UseSqlite("Data Source=:memory:")
            .ReplaceService<IModelCacheKeyFactory, FreshModelKeyFactory>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.Entity<RuleRoot>(row =>
        {
            row.Property(item => item.Version).IsConcurrencyToken();
            row.IsAuditedRecord(root);
        });
        modelBuilder.Entity<RuleLeaf>(row =>
        {
            row.ComplexProperty(item => item.Extra);
            row.IsAuditedRecord(leaf);
        });
    }
}
