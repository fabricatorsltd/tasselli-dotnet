using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed class AuditEntryReaderTests
{
    [Fact]
    public void ReadParsesFormat1WithoutProtectedOrExcludedValues()
    {
        ImmutableArray<AuditPayloadField> fields = AuditPayload.Read(
            """
            [{"name":"Name","old":"B-1","new":"B-2"},{"name":"Note","capture":"protected","old":"enc:x","new":null},{"name":"Quantity","new":3},{"name":"Secret","capture":"excluded"},{"name":"Version","storeGenerated":true}]
            """,
            1
        );
        Assert.Equal(
            ["Name", "Note", "Quantity", "Secret", "Version"],
            fields.Select(field => field.Name)
        );
        Assert.Equal("B-1", fields[0].Old!.Value.GetString());
        Assert.Equal("B-2", fields[0].New!.Value.GetString());
        Assert.Equal(AuditFieldCapture.Protected, fields[1].Capture);
        Assert.Null(fields[1].Old);
        Assert.Null(fields[1].New);
        Assert.Null(fields[2].Old);
        Assert.Equal(3, fields[2].New!.Value.GetInt32());
        Assert.Equal(AuditFieldCapture.Excluded, fields[3].Capture);
        Assert.Null(fields[3].New);
        Assert.True(fields[4].StoreGenerated);
        Assert.Null(fields[4].New);
        Assert.All(fields, field => Assert.Null(field.Format));
    }

    [Fact]
    public void ReadParsesFormat2HintsAndKeepsProtectedValuesOut()
    {
        AuditPayloadField[] written =
        [
            new("status", AuditFieldCapture.Plain, Json("1"), Json("2"))
            {
                Format = AuditValueFormat.Enum,
                OldLabel = "draft",
                NewLabel = "posted",
            },
            new("customer", AuditFieldCapture.Plain, null, Json("\"c-1\""))
            {
                Format = AuditValueFormat.Reference,
                ReferenceType = "sales.customer",
            },
            new("iban", AuditFieldCapture.Protected, null, Json("\"IT60\""))
            {
                Format = AuditValueFormat.Text,
            },
            new("notes", AuditFieldCapture.Excluded, null, null)
            {
                Format = AuditValueFormat.Text,
            },
        ];
        string payload = AuditPayload.Write(
            written,
            AuditFixture.Protector,
            "default",
            "sales.invoice"
        );
        Assert.Equal(2, AuditPayload.VersionOf(written));

        ImmutableArray<AuditPayloadField> fields = AuditPayload.Read(
            payload,
            2
        );
        AuditPayloadField status = fields.Single(field =>
            field.Name == "status"
        );
        Assert.Equal(AuditValueFormat.Enum, status.Format);
        Assert.Equal("draft", status.OldLabel);
        Assert.Equal("posted", status.NewLabel);
        Assert.Equal(2, status.New!.Value.GetInt32());
        AuditPayloadField customer = fields.Single(field =>
            field.Name == "customer"
        );
        Assert.Equal("sales.customer", customer.ReferenceType);
        AuditPayloadField iban = fields.Single(field => field.Name == "iban");
        Assert.Equal(AuditFieldCapture.Protected, iban.Capture);
        Assert.Equal(AuditValueFormat.Text, iban.Format);
        Assert.Null(iban.New);
        Assert.DoesNotContain("IT60", payload, StringComparison.Ordinal);
        AuditPayloadField notes = fields.Single(field => field.Name == "notes");
        Assert.Equal(AuditFieldCapture.Excluded, notes.Capture);
        Assert.Null(notes.New);

        // Format 1 never carries hints.
        Assert.Equal(
            AuditErrorCodes.InvalidValue,
            Assert
                .Throws<AuditException>(() => AuditPayload.Read(payload, 1))
                .Code
        );
    }

    [Theory]
    [InlineData("", 1)]
    [InlineData("{}", 1)]
    [InlineData("[1]", 1)]
    [InlineData("[{\"old\":1}]", 1)]
    [InlineData("[{\"name\":1}]", 1)]
    [InlineData("[{\"name\":\"a\",\"name\":\"b\"}]", 1)]
    [InlineData("[{\"name\":\"a\",\"extra\":1}]", 1)]
    [InlineData("[{\"name\":\"a\",\"capture\":\"secret\"}]", 1)]
    [InlineData("[{\"name\":\"a\",\"capture\":\"excluded\",\"new\":1}]", 1)]
    [InlineData("[{\"name\":\"a\",\"capture\":\"protected\",\"new\":1}]", 1)]
    [InlineData("[{\"name\":\"a\",\"storeGenerated\":false}]", 1)]
    [InlineData("[{\"name\":\"a\",\"storeGenerated\":true,\"new\":1}]", 1)]
    [InlineData("[{\"name\":\"a\",\"new\":1}", 1)]
    [InlineData("[{\"name\":\"a\",\"new\":1}]", 3)]
    [InlineData("[{\"name\":\"a\",\"format\":\"money\"}]", 2)]
    [InlineData("[{\"name\":\"a\",\"format\":\"reference\",\"new\":1}]", 2)]
    [InlineData("[{\"name\":\"a\",\"format\":\"text\",\"ref\":\"x\"}]", 2)]
    [InlineData(
        "[{\"name\":\"a\",\"format\":\"enum\",\"capture\":\"protected\",\"newLabel\":\"x\"}]",
        2
    )]
    [InlineData("[{\"name\":\"a\",\"format\":\"text\",\"newLabel\":\"x\"}]", 2)]
    [InlineData("[{\"name\":\"\\uD800\"}]", 1)]
    public void ReadRefusesMalformedPayloads(string payload, int version)
    {
        Assert.Equal(
            AuditErrorCodes.InvalidValue,
            Assert
                .Throws<AuditException>(() =>
                    AuditPayload.Read(payload, version)
                )
                .Code
        );
    }

    [Fact]
    public void QueriesValidateAndCursorsStayWithTheirQuery()
    {
        var query = new AuditEntryQuery("default") { EntityType = "sales." };
        Assert.True(query.IsValid());
        foreach (
            AuditEntryQuery invalid in new[]
            {
                new AuditEntryQuery("Default"),
                query with
                {
                    EntityKey = "[\"1\"]",
                },
                new AuditEntryQuery("default") { EntityKey = "[\"1\"]" },
                query with
                {
                    Limit = 0,
                },
                query with
                {
                    Limit = AuditEntryQuery.MaximumLimit + 1,
                },
                query with
                {
                    Action = (AuditAction)4,
                },
                query with
                {
                    EntityType = "",
                },
                query with
                {
                    EntityType = new string('a', 257),
                },
                query with
                {
                    FromUtc = AuditFixture.Start,
                    ToUtc = AuditFixture.Start.AddTicks(-1),
                },
            }
        )
        {
            Assert.False(invalid.IsValid());
        }

        string cursor = AuditEntryCursor.Write(query, 42, Guid.NewGuid());
        Assert.Equal(
            42,
            AuditEntryCursor.Read(query with { Cursor = cursor, Limit = 7 }).Key
        );
        foreach (
            AuditEntryQuery other in new[]
            {
                query with
                {
                    Cursor = cursor,
                    EntityType = "sales.invoice",
                },
                query with
                {
                    Cursor = cursor,
                    Order = AuditEntryOrder.Sequence,
                },
                new AuditEntryQuery("other")
                {
                    Cursor = cursor,
                    EntityType = "sales.",
                },
                query with
                {
                    Cursor = cursor[..^2],
                },
                query with
                {
                    Cursor = cursor + "==",
                },
                query with
                {
                    Cursor = "not a cursor",
                },
            }
        )
        {
            Assert.Equal(
                AuditErrorCodes.InvalidValue,
                Assert
                    .Throws<AuditException>(() => AuditEntryCursor.Read(other))
                    .Code
            );
        }

        // The recorded hash covers cursor and limit as well.
        Assert.NotEqual(query.Hash(), (query with { Limit = 7 }).Hash());
        Assert.NotEqual(query.Hash(), (query with { Cursor = cursor }).Hash());
        Assert.Matches("^[0-9a-f]{64}$", query.Hash());
    }

    [Fact]
    public void QueriesAtTheirLimitsAreValid()
    {
        var query = new AuditEntryQuery("default");
        foreach (
            AuditEntryQuery valid in new[]
            {
                query with
                {
                    FromUtc = AuditFixture.Start,
                    ToUtc = AuditFixture.Start,
                },
                query with
                {
                    EntityType = new string('a', 256),
                },
                query with
                {
                    Cursor = new string('c', 128),
                },
            }
        )
        {
            Assert.True(valid.IsValid());
        }
        Assert.False((query with { Cursor = "" }).IsValid());
        Assert.False((query with { Cursor = new string('c', 129) }).IsValid());
    }

    [Fact]
    public void RevealAndViewInspectionsHashWithTheExistingDigest()
    {
        string format = "reveal:" + new AuditEntryQuery("default").Hash();
        Assert.Equal(71, format.Length);
        foreach (string code in new[] { "reveal:", "view:" })
        {
            var details = new AccessInspectionDetails(
                "Records:default",
                3,
                9,
                code + new string('a', 64),
                code == "reveal:",
                "auditor-1",
                null
            );
            var buffer = new System.Buffers.ArrayBufferWriter<byte>();
            using (var writer = new Utf8JsonWriter(buffer))
            {
                details.Write(writer);
            }
            using var json = JsonDocument.Parse(buffer.WrittenMemory);
            var read = AccessInspectionDetails.Read(json.RootElement);
            Assert.Equal(details, read);
            Assert.Equal(details.Digest(), read.Digest());
            Assert.Equal(
                new AuditCanonicalWriter("access-inspection")
                    .Text(details.ChainId)
                    .Number64(3)
                    .Number64(9)
                    .Text(details.Format)
                    .Number32(details.IncludesProtectedValues ? 1 : 0)
                    .Text("auditor-1")
                    .Text(null)
                    .Sha256(),
                details.Digest()
            );
        }
    }

    [Fact]
    public Task A71CharacterFormatRoundTrips() => FormatRoundTripAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresA71CharacterFormatRoundTrips() =>
        FormatRoundTripAsync(true);

    [Fact]
    public Task BothOrdersPageCorrectly() => PagesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresBothOrdersPageCorrectly() => PagesAsync(true);

    [Fact]
    public Task ALateCommitBehindTheRecordedCursorIsFoundInSequenceOrder() =>
        LateCommitAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresALateCommitBehindTheRecordedCursorIsFoundInSequenceOrder() =>
        LateCommitAsync(true);

    [Fact]
    public Task ThePrefixFilterIsTranslatedWithItsWildcardsEscaped() =>
        PrefixAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresThePrefixFilterIsTranslatedWithItsWildcardsEscaped() =>
        PrefixAsync(true);

    [Fact]
    public async Task APageOfExactlyTheLimitEndsAndToUtcIsExclusive()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        long ticks = AuditFixture.Start.UtcTicks;
        AuditEntryRecord first = Row("Records:default", "batch", ticks);
        await using (AuditTestContext context = f.CreateDbContext())
        {
            context.AddRange(first, Row("Records:default", "batch", ticks + 1));
            await context.SaveChangesAsync();
        }
        IAuditEntryReader reader = Reader(f);
        AuditEntryPage full = (
            await reader.ListAsync(
                new AuditEntryQuery("default") { Limit = 2 },
                default
            )
        )!;
        Assert.Equal(2, full.Items.Length);
        Assert.Null(full.NextCursor);
        Assert.NotNull(
            (
                await reader.ListAsync(
                    new AuditEntryQuery("default") { Limit = 1 },
                    default
                )
            )!.NextCursor
        );
        Assert.Equal(
            [first.Id],
            (
                await reader.ListAsync(
                    new AuditEntryQuery("default")
                    {
                        FromUtc = AuditFixture.Start,
                        ToUtc = AuditFixture.Start.AddTicks(1),
                    },
                    default
                )
            )!.Items.Select(item => item.Id)
        );
    }

    [Fact]
    public async Task AnInvalidQueryOrPartitionIsRefusedBeforeADatabaseOpens()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        IAuditEntryReader reader = Reader(f);
        Assert.Equal(
            AuditErrorCodes.InvalidValue,
            (
                await Assert.ThrowsAsync<AuditException>(() =>
                    reader.ListAsync(
                        new AuditEntryQuery("default")
                        {
                            Limit = AuditEntryQuery.MaximumLimit + 1,
                        },
                        default
                    )
                )
            ).Code
        );
        // Index 0 is the only database here.
        Assert.Null(
            await reader.GetAsync("s1.c-acme", Guid.NewGuid(), default)
        );

        // Where partitions name databases, an invalid one opens none.
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IDbContextFactory<AuditTestContext>>(f);
        services.AddTasselliSingleTenantDatabase<AuditTestContext>();
        services.Configure<AuditPartitionOptions>(options =>
            options.PrefixedPartitionsOnly = true
        );
        services.AddTasselliAuditEntryReader<AuditTestContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            (
                await Assert.ThrowsAsync<AuditException>(() =>
                    provider
                        .GetRequiredService<IAuditEntryReader>()
                        .GetAsync("Default", Guid.NewGuid(), default)
                )
            ).Code
        );
    }

    internal static AuditEntryRecord Row(
        string chainId,
        string entityType,
        long ticks,
        string payload = "[]"
    ) =>
        new()
        {
            Id = Guid.NewGuid(),
            ChainId = chainId,
            RecordedUtcTicks = ticks,
            Stream = AuditStream.Records,
            Action = AuditAction.Created,
            EntityType = entityType,
            EntityKey = "[\"1\"]",
            PerformedByKey = "job-1",
            ActorKind = AuditActorKind.Service,
            TransactionId = Guid.NewGuid(),
            PayloadVersion = 1,
            Payload = payload,
            ContentHash = new string('0', 64),
        };

    internal static IAuditEntryReader Reader(AuditFixture f)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<AuditTestContext>>(f);
        services.AddTasselliAuditEntryReader<AuditTestContext>();
        return services
            .BuildServiceProvider()
            .GetRequiredService<IAuditEntryReader>();
    }

    internal static async Task SealAllAsync(
        AuditFixture f,
        string chainId = "Records:default"
    )
    {
        while (await f.SealAsync(chainId) > 0) { }
    }

    private static async Task FormatRoundTripAsync(bool postgres)
    {
        await using var f = AccessChainFixture.WithContext(postgres);
        await f.InitializeAsync();
        var recorder = new EfAuditInspectionRecorder<AccessChainContext>(
            f,
            f.StateProtector,
            f.Clock
        );
        string format = "reveal:" + new AuditEntryQuery("t1").Hash();
        Assert.Equal(71, format.Length);
        await recorder.RecordAsync(
            new AuditInspection(AuditInspection.Revealed, "Records:t1", 0, 0)
            {
                Format = format,
                IncludesProtectedValues = true,
                SubjectKey = "auditor-1",
            },
            default
        );
        await using (AccessChainContext db = f.CreateDbContext())
        {
            Assert.Equal(
                format,
                (
                    await db.Set<AuthenticationAuditInspectionRecord>()
                        .SingleAsync()
                ).Format
            );
        }
        Assert.Equal(1, await f.SealAsync("Access:t1"));
        AuditFixture.Consistent(await f.VerifyAsync("Access:t1"));
        await foreach (
            AuditChainItem item in f.Source.ReadSealedAsync(
                "Access:t1",
                1,
                long.MaxValue,
                default
            )
        )
        {
            Assert.Equal(
                format,
                item.Content!.Value.GetProperty("inspection")
                    .GetProperty("format")
                    .GetString()
            );
        }
    }

    private static async Task PagesAsync(bool postgres)
    {
        await using var f = new AuditFixture(postgres);
        await f.InitializeAsync();
        await f.AddBatchesAsync("b1", "b2", "b3", "b4", "b5");
        await SealAllAsync(f);
        // Ties on the recorded instant are ordered by id, and another chain
        // never shows.
        long tied = AuditFixture.Start.AddHours(1).UtcTicks;
        await using (AuditTestContext context = f.CreateDbContext())
        {
            context.AddRange(
                Row("Records:default", "batch", tied),
                Row("Records:default", "batch", tied),
                Row("Records:default", "batch", tied),
                Row("Records:other", "batch", tied)
            );
            await context.SaveChangesAsync();
        }
        IAuditEntryReader reader = Reader(f);

        var all = (
            await reader.ListAsync(
                new AuditEntryQuery("default") { Limit = 100 },
                default
            )
        )!.Items.ToList();
        Assert.Equal(8, all.Count);
        Assert.True(
            all.Zip(all.Skip(1))
                .All(pair => pair.First.RecordedUtc >= pair.Second.RecordedUtc)
        );
        Assert.Equal(5, all.Count(item => item.Sealed));
        List<AuditEntryView> paged = await PageAsync(
            reader,
            new AuditEntryQuery("default") { Limit = 2 }
        );
        Assert.Equal(
            all.Select(item => item.Id),
            paged.Select(item => item.Id)
        );

        List<AuditEntryView> sealedOnes = await PageAsync(
            reader,
            new AuditEntryQuery("default")
            {
                Order = AuditEntryOrder.Sequence,
                Limit = 2,
            }
        );
        Assert.Equal(
            [5L, 4, 3, 2, 1],
            sealedOnes.Select(item => item.Sequence!.Value)
        );
        Assert.Equal(
            ["b5", "b4", "b3", "b2", "b1"],
            sealedOnes.Select(item =>
                AuditPayload
                    .Read(item.Payload, item.PayloadVersion)
                    .Single(field => field.Name == "Name")
                    .New!.Value.GetString()
            )
        );

        // A cursor belongs to its query.
        string cursor = (
            await reader.ListAsync(
                new AuditEntryQuery("default") { Limit = 1 },
                default
            )
        )!.NextCursor!;
        Assert.Equal(
            AuditErrorCodes.InvalidValue,
            (
                await Assert.ThrowsAsync<AuditException>(() =>
                    reader.ListAsync(
                        new AuditEntryQuery("default")
                        {
                            Order = AuditEntryOrder.Sequence,
                            Cursor = cursor,
                        },
                        default
                    )
                )
            ).Code
        );

        // A get is scoped to its partition.
        AuditEntryView first = all[^1];
        Assert.Equal(
            first.Id,
            (await reader.GetAsync("default", first.Id, default))!.Id
        );
        Assert.Null(await reader.GetAsync("other", first.Id, default));
        // Index 0 is the only database here.
        Assert.Null(
            await reader.ListAsync(new AuditEntryQuery("s1.c-acme"), default)
        );
    }

    private static async Task LateCommitAsync(bool postgres)
    {
        await using var f = new AuditFixture(postgres);
        await f.InitializeAsync();
        await f.AddBatchesAsync("b1", "b2", "b3", "b4");
        IAuditEntryReader reader = Reader(f);
        var query = new AuditEntryQuery("default") { Limit = 2 };
        AuditEntryPage first = (await reader.ListAsync(query, default))!;

        // A transaction that read the clock between b3 and b4 commits only
        // now, behind the cursor already returned.
        f.Clock.Advance(TimeSpan.FromSeconds(-1.5));
        await f.AddBatchesAsync("late");
        Guid late = (await f.EntriesAsync())
            .Single(entry =>
                entry.Payload.Contains("\"late\"", StringComparison.Ordinal)
            )
            .Id;
        List<AuditEntryView> rest = await PageAsync(
            reader,
            query with
            {
                Cursor = first.NextCursor,
            }
        );
        Assert.DoesNotContain(
            late,
            first.Items.Concat(rest).Select(item => item.Id)
        );

        await SealAllAsync(f);
        List<AuditEntryView> sealedOnes = await PageAsync(
            reader,
            query with
            {
                Order = AuditEntryOrder.Sequence,
            }
        );
        Assert.Equal(5, sealedOnes.Count);
        Assert.Contains(late, sealedOnes.Select(item => item.Id));
    }

    private static async Task PrefixAsync(bool postgres)
    {
        await using var f = new AuditFixture(postgres);
        await f.InitializeAsync();
        long ticks = AuditFixture.Start.UtcTicks;
        AuditEntryRecord match = Row("Records:default", "sales_x.a", ticks);
        await using (AuditTestContext context = f.CreateDbContext())
        {
            context.AddRange(
                match,
                Row("Records:default", "salesAx.b", ticks + 1),
                Row("Records:default", "sales%x.c", ticks + 2),
                Row("Records:default", "sales_x", ticks + 3),
                Row("Records:other", "sales_x.d", ticks + 4)
            );
            await context.SaveChangesAsync();
        }
        IAuditEntryReader reader = Reader(f);
        Assert.Equal(
            [match.Id],
            (
                await reader.ListAsync(
                    new AuditEntryQuery("default") { EntityType = "sales_x." },
                    default
                )
            )!.Items.Select(item => item.Id)
        );
        Assert.Equal(
            ["sales%x.c"],
            (
                await reader.ListAsync(
                    new AuditEntryQuery("default") { EntityType = "sales%x." },
                    default
                )
            )!.Items.Select(item => item.EntityType)
        );
        // Without the trailing dot the type is exact.
        Assert.Equal(
            ["sales_x"],
            (
                await reader.ListAsync(
                    new AuditEntryQuery("default") { EntityType = "sales_x" },
                    default
                )
            )!.Items.Select(item => item.EntityType)
        );
        Assert.Equal(
            [match.Id],
            (
                await reader.ListAsync(
                    new AuditEntryQuery("default")
                    {
                        EntityType = "sales_x.a",
                        EntityKey = "[\"1\"]",
                        Action = AuditAction.Created,
                        FromUtc = AuditFixture.Start,
                        ToUtc = AuditFixture.Start.AddTicks(1),
                    },
                    default
                )
            )!.Items.Select(item => item.Id)
        );
    }

    private static async Task<List<AuditEntryView>> PageAsync(
        IAuditEntryReader reader,
        AuditEntryQuery query
    )
    {
        var items = new List<AuditEntryView>();
        for (int pages = 0; pages < 50; pages++)
        {
            AuditEntryPage page = (await reader.ListAsync(query, default))!;
            Assert.True(page.Items.Length <= query.Limit);
            items.AddRange(page.Items);
            if (page.NextCursor is null)
            {
                Assert.Equal(
                    items.Count,
                    items.Select(item => item.Id).Distinct().Count()
                );
                return items;
            }
            query = query with { Cursor = page.NextCursor };
        }
        throw new InvalidOperationException("The cursor never ended.");
    }

    private static JsonElement Json(string text)
    {
        using var document = JsonDocument.Parse(text);
        return document.RootElement.Clone();
    }
}
