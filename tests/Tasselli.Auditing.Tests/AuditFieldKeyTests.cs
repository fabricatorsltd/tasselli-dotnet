using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class AuditFieldKeyTests
{
    private const string LedgerSnapshot =
        "ledger\n"
        + "  Id plain\n"
        + "  Version plain\n"
        + "  customer plain reference sales.customer\n"
        + "  memo protected text\n"
        + "  previous plain enum [Draft=draft, Paid=paid, Void=void]\n"
        + "  status plain enum [Draft=draft, Paid=paid, Void=void]\n"
        + "  title plain\n"
        + "  total plain decimal\n";

    [Theory]
    [InlineData("")]
    [InlineData("Status")]
    [InlineData("has space")]
    [InlineData("caf\u00e9")]
    public void AKeyOutsideTheAllowedCharactersIsRefused(string key)
    {
        Assert.Throws<ArgumentException>(() =>
            new AuditedRecordOptions<AuditLedger>().Field(
                row => row.Status,
                key
            )
        );
    }

    [Fact]
    public void AKeyOfMoreThan128CharactersIsRefusedAndExactly128Passes()
    {
        new AuditedRecordOptions<AuditLedger>().Field(
            row => row.Status,
            new string('a', 128)
        );
        Assert.Throws<ArgumentException>(() =>
            new AuditedRecordOptions<AuditLedger>().Field(
                row => row.Status,
                new string('a', 129)
            )
        );
    }

    [Fact]
    public void DuplicateKeysAndDuplicatePathsAreRefused()
    {
        AuditedRecordOptions<AuditLedger> options =
            new AuditedRecordOptions<AuditLedger>().Field(
                row => row.Status,
                "status"
            );
        Assert.Throws<InvalidOperationException>(() =>
            options.Field(row => row.Title, "status")
        );
        Assert.Throws<InvalidOperationException>(() =>
            options.Field(row => row.Status, "other")
        );
    }

    [Fact]
    public void AnUnmappedFieldPathIsRefusedWhenTheModelIsChecked()
    {
        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                DescribeLedger(options =>
                    options.Field(row => row.Title.Length, "title-length")
                )
            );
        Assert.Contains(
            "Title.Length",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void AKeyThatIsAnotherFieldsStoredNameIsRefused()
    {
        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
            {
                using AuditCaseContext context = new(options =>
                    options.Field(row => row.Title, "name")
                );
                return AuditModelSnapshot.Describe(context.Model);
            });
        Assert.Contains("name", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AnEnumHintNeedsAnEnumPropertyOfThatTypeAndDistinctLabels()
    {
        Assert.Throws<InvalidOperationException>(() =>
            DescribeLedger(options =>
                options.Field(
                    row => row.Title,
                    "title",
                    AuditFieldHint.Enum<LedgerStatus>(LedgerKeys.Of)
                )
            )
        );
        Assert.Throws<InvalidOperationException>(() =>
            DescribeLedger(options =>
                options.Field(
                    row => row.Status,
                    "status",
                    AuditFieldHint.Enum<LedgerStatus>(_ => "same")
                )
            )
        );
        Assert.Throws<InvalidOperationException>(() =>
            DescribeLedger(options =>
                options.Field(
                    row => row.Status,
                    "status",
                    AuditFieldHint.Enum<LedgerStatus>(_ => "")
                )
            )
        );
    }

    [Fact]
    public void LabelsAreRefusedOnProtectedAndExcludedFieldsInEitherOrder()
    {
        var hint = AuditFieldHint.Enum<LedgerStatus>(LedgerKeys.Of);
        Assert.Throws<InvalidOperationException>(() =>
            DescribeLedger(options =>
                options
                    .Field(row => row.Status, "status", hint)
                    .Protect(row => row.Status)
            )
        );
        Assert.Throws<InvalidOperationException>(() =>
            DescribeLedger(options =>
                options
                    .Protect(row => row.Status)
                    .Field(row => row.Status, "status", hint)
            )
        );
        Assert.Throws<InvalidOperationException>(() =>
            DescribeLedger(options =>
                options
                    .Field(row => row.Status, "status", hint)
                    .Exclude(row => row.Status)
            )
        );
    }

    [Fact]
    public void AFormatHintWithoutLabelsIsAllowedOnAProtectedField()
    {
        Assert.Contains(
            "memo protected text",
            DescribeLedger(options => LedgerKeys.Configure(options)),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void TheSnapshotListsKeysCapturesHintsAndLabelSets()
    {
        Assert.Equal(
            LedgerSnapshot,
            DescribeLedger(options => LedgerKeys.Configure(options))
        );

        using var context = new AuditTestContext(
            new DbContextOptionsBuilder<AuditTestContext>()
                .UseSqlite("Data Source=:memory:")
                .Options
        );
        string batches = AuditModelSnapshot.Describe(context.Model);
        Assert.Contains(
            "batch\n"
                + "  Address.City plain\n"
                + "  Address.Street plain\n"
                + "  Id plain\n"
                + "  Lines[].AuditBatchId plain\n"
                + "  Lines[].Count plain\n"
                + "  Lines[].Sku plain\n"
                + "  Name plain\n"
                + "  Note protected\n"
                + "  Quantity plain\n"
                + "  Secret excluded\n"
                + "  Tenant plain\n"
                + "  Version plain\n",
            batches,
            StringComparison.Ordinal
        );
        Assert.Contains(LedgerSnapshot, batches, StringComparison.Ordinal);
        Assert.Contains("\nrelease\n", batches, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HintedFieldsAreWrittenAsFormat2UnderTheirKeysAndOthersStayFormat1()
    {
        await using AuditFixture f = new();
        await f.InitializeAsync();
        var customer = Guid.NewGuid();
        var ledger = new AuditLedger
        {
            Status = LedgerStatus.Draft,
            CustomerId = customer,
            Total = 12.5m,
            Title = "T",
            Memo = "secret memo",
        };
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Add(ledger);
                await db.SaveChangesAsync();
            }
            await using (AuditTestContext db = f.CreateDbContext())
            {
                AuditLedger row = await db.Set<AuditLedger>().SingleAsync();
                row.Status = LedgerStatus.Paid;
                row.Previous = LedgerStatus.Draft;
                row.Total = 20m;
                row.Memo = "changed memo";
                row.Version = Guid.NewGuid();
                await db.SaveChangesAsync();
            }
            await using (AuditTestContext db = f.CreateDbContext())
            {
                AuditLedger row = await db.Set<AuditLedger>().SingleAsync();
                row.Title = "T2";
                await db.SaveChangesAsync();
            }
        }

        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal([2, 2, 1], entries.Select(entry => entry.PayloadVersion));
        Assert.All(entries, entry =>
            Assert.Equal(entry.ToContent().ComputeHash(), entry.ContentHash)
        );

        Dictionary<string, JsonElement> created = Fields(entries[0]);
        Assert.Equal(
            [
                "Id",
                "Version",
                "customer",
                "memo",
                "previous",
                "status",
                "title",
                "total",
            ],
            created.Keys.Order(StringComparer.Ordinal)
        );
        Assert.Equal(
            "enum",
            created["status"].GetProperty("format").GetString()
        );
        Assert.Equal(
            "draft",
            created["status"].GetProperty("newLabel").GetString()
        );
        Assert.False(created["status"].TryGetProperty("oldLabel", out _));
        Assert.False(created["previous"].TryGetProperty("newLabel", out _));
        Assert.Equal(
            "reference",
            created["customer"].GetProperty("format").GetString()
        );
        Assert.Equal(
            "sales.customer",
            created["customer"].GetProperty("ref").GetString()
        );
        Assert.Equal(
            "decimal",
            created["total"].GetProperty("format").GetString()
        );
        Assert.False(created["title"].TryGetProperty("format", out _));
        Assert.False(created["Id"].TryGetProperty("format", out _));

        Dictionary<string, JsonElement> modified = Fields(entries[1]);
        Assert.Equal(
            "draft",
            modified["status"].GetProperty("oldLabel").GetString()
        );
        Assert.Equal(
            "paid",
            modified["status"].GetProperty("newLabel").GetString()
        );
        Assert.False(modified["previous"].TryGetProperty("oldLabel", out _));
        Assert.Equal(
            "draft",
            modified["previous"].GetProperty("newLabel").GetString()
        );
        JsonElement memo = modified["memo"];
        Assert.Equal("protected", memo.GetProperty("capture").GetString());
        Assert.Equal("text", memo.GetProperty("format").GetString());
        Assert.False(memo.TryGetProperty("oldLabel", out _));
        Assert.False(memo.TryGetProperty("newLabel", out _));
        Assert.DoesNotContain(
            "changed memo",
            entries[1].Payload,
            StringComparison.Ordinal
        );

        Assert.Equal(
            "[{\"name\":\"title\",\"old\":\"T\",\"new\":\"T2\"}]",
            entries[2].Payload
        );

        JsonElement revealed = AuditPayload.Reveal(
            entries[0].Payload,
            AuditFixture.Protector,
            "default",
            "ledger"
        );
        Assert.Equal(
            "secret memo",
            revealed.GetProperty("memo").GetProperty("new").GetString()
        );

        await f.SealAsync();
        AuditFixture.Consistent(await f.VerifyAsync());
    }

    [Fact]
    public async Task AnExplicitDraftCarriesHintsAndRefusesUnsafeOnes()
    {
        await using AuditFixture f = new();
        await f.InitializeAsync();
        JsonElement one = JsonSerializer.SerializeToElement(1);
        JsonElement two = JsonSerializer.SerializeToElement(2);

        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            await AppendAsync(
                f,
                db,
                new AuditFieldChange("state", one, two, AuditFieldCapture.Plain)
                {
                    Format = AuditValueFormat.Enum,
                    OldLabel = "open",
                    NewLabel = "closed",
                }
            );
            await db.SaveChangesAsync();
        }
        AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
        Assert.Equal(2, entry.PayloadVersion);
        Assert.Equal(
            "[{\"name\":\"state\",\"format\":\"enum\",\"old\":1,\"new\":2,\"oldLabel\":\"open\",\"newLabel\":\"closed\"}]",
            entry.Payload
        );

        AuditFieldChange[] refused =
        [
            new("state", one, two, AuditFieldCapture.Protected)
            {
                Format = AuditValueFormat.Enum,
                OldLabel = "open",
            },
            new("state", one, two, AuditFieldCapture.Excluded)
            {
                Format = AuditValueFormat.Enum,
                NewLabel = "closed",
            },
            new("state", one, two, AuditFieldCapture.Plain)
            {
                OldLabel = "open",
            },
            new("state", one, two, AuditFieldCapture.Plain)
            {
                Format = AuditValueFormat.Text,
                NewLabel = "closed",
            },
            new("state", one, two, AuditFieldCapture.Plain)
            {
                Format = AuditValueFormat.Enum,
                NewLabel = new string('x', 129),
            },
            new("state", one, two, AuditFieldCapture.Plain)
            {
                Format = AuditValueFormat.Enum,
                NewLabel = "",
            },
            new("state", one, two, AuditFieldCapture.Plain)
            {
                Format = AuditValueFormat.Reference,
            },
            new("state", one, two, AuditFieldCapture.Plain)
            {
                Format = AuditValueFormat.Text,
                ReferenceType = "sales.customer",
            },
            new("state", one, two, AuditFieldCapture.Plain)
            {
                ReferenceType = "sales.customer",
            },
            new("state", one, two, AuditFieldCapture.Plain)
            {
                Format = (AuditValueFormat)99,
            },
        ];
        foreach (AuditFieldChange change in refused)
        {
            using (f.Scope.RunAs(AuditFixture.Staff))
            {
                await using AuditTestContext db = f.CreateDbContext();
                AuditException error = await Assert.ThrowsAsync<AuditException>(
                    () =>
                        AppendAsync(f, db, change)
                );
                Assert.Equal(AuditErrorCodes.InvalidValue, error.Code);
            }
        }
        Assert.Single(await f.EntriesAsync());
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresFormat2EntriesSealAndVerify()
    {
        await using AuditFixture f = new(true);
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Add(
                new AuditLedger
                {
                    Status = LedgerStatus.Paid,
                    CustomerId = Guid.NewGuid(),
                    Total = 5m,
                    Memo = "m",
                }
            );
            await db.SaveChangesAsync();
        }
        AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
        Assert.Equal(2, entry.PayloadVersion);
        Assert.Equal(
            "paid",
            Fields(entry)["status"].GetProperty("newLabel").GetString()
        );
        await f.SealAsync();
        AuditFixture.Consistent(await f.VerifyAsync());
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("sales\0customer")]
    [InlineData(null)]
    public void AnInvalidReferenceTypeIsRefused(string? entityType)
    {
        Assert.Equal(
            "entityType",
            Assert
                .Throws<ArgumentException>(() =>
                    AuditFieldHint.Reference(entityType ?? new string('a', 257))
                )
                .ParamName
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("ledger\0")]
    [InlineData(AuditCaptureSwitches.EntityType)]
    [InlineData(null)]
    public void AnInvalidStableEntityTypeIsRefused(string? stableName)
    {
        Assert.Equal(
            "stableName",
            Assert
                .Throws<ArgumentException>(() =>
                    new AuditedRecordOptions<AuditLedger>().EntityType(
                        stableName ?? new string('a', 257)
                    )
                )
                .ParamName
        );
    }

    [Fact]
    public void NamesAndLabelsAtTheirLimitsAreAccepted()
    {
        string type = new('a', 256);
        Assert.Equal(type, AuditFieldHint.Reference(type).ReferenceType);
        new AuditedRecordOptions<AuditLedger>().EntityType(type);
        string tail = new('x', AuditPayload.MaximumLabelLength - 1);
        Assert.Equal(
            ["d" + tail, "p" + tail, "v" + tail],
            AuditFieldHint
                .Enum<LedgerStatus>(status => LedgerKeys.Of(status)[..1] + tail)
                .Members()
                .Select(member => member.Label)
        );
        Assert.Throws<InvalidOperationException>(() =>
            AuditFieldHint
                .Enum<LedgerStatus>(status =>
                    LedgerKeys.Of(status)[..1] + tail + "x"
                )
                .Members()
        );
    }

    [Theory]
    [InlineData("a")]
    [InlineData("z")]
    [InlineData("0")]
    [InlineData("9")]
    public void AFieldKeyMayUseTheEndsOfItsCharacterRanges(string key)
    {
        Assert.True(AuditFieldKeys.IsValid(key));
    }

    private static string DescribeLedger(
        Action<AuditedRecordOptions<AuditLedger>> configure
    )
    {
        using AuditFieldKeyContext context = new(configure);
        return AuditModelSnapshot.Describe(context.Model);
    }

    private static Task AppendAsync(
        AuditFixture f,
        AuditTestContext db,
        AuditFieldChange change
    ) =>
        f
            .Trail.AppendAsync(
                db,
                new AuditEntryDraft(
                    AuditAction.Modified,
                    "document",
                    "[\"d-1\"]"
                )
                {
                    Changes = [change],
                },
                default
            )
            .AsTask();

    private static Dictionary<string, JsonElement> Fields(
        AuditEntryRecord entry
    )
    {
        using var document = JsonDocument.Parse(entry.Payload);
        return document
            .RootElement.EnumerateArray()
            .ToDictionary(
                field => field.GetProperty("name").GetString()!,
                field => field.Clone(),
                StringComparer.Ordinal
            );
    }
}

// Every context builds its own model: the options differ per test.
internal sealed class FreshModelKeyFactory : IModelCacheKeyFactory
{
    public object Create(DbContext context, bool designTime) => new();
}

[AuditedRecord]
internal sealed class AuditCaseRecord
{
    public Guid Id { get; set; }
    public string Title { get; set; } = "";
#pragma warning disable IDE1006 // A lowercase property is the point: its stored name is its path.
    public string name { get; set; } = "";
#pragma warning restore IDE1006
    public Guid Version { get; set; }
}

internal sealed class AuditCaseContext(
    Action<AuditedRecordOptions<AuditCaseRecord>> configure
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
        modelBuilder.Entity<AuditCaseRecord>(record =>
        {
            record.Property(row => row.Version).IsConcurrencyToken();
            record.IsAuditedRecord(configure);
        });
    }
}

internal sealed class AuditFieldKeyContext(
    Action<AuditedRecordOptions<AuditLedger>> configure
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
        modelBuilder.Entity<AuditLedger>(ledger =>
        {
            ledger.ToTable("ledgers");
            ledger.Property(row => row.Version).IsConcurrencyToken();
            ledger.IsAuditedRecord(configure);
        });
    }
}
