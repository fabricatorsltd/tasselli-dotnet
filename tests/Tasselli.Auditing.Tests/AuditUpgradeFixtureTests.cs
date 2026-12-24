using System.Collections.Immutable;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Fixtures/audit-0.31.0.db was written and sealed by Tasselli 0.31.0 (five
// entries, five seals, one checkpoint signed with key k1, whose public key
// sits beside it). The hashes below were read from that file.
public sealed class AuditUpgradeFixtureTests
{
    private static readonly string[] EntryHashes =
    [
        "1cb94071e9b9c53ed6c9d3e1858ce000732e1211d75aaa5a2de7c8dc94d3deda",
        "90734576ebe2989d83c25abfc186f0afcd6b23148af1e8cda7407506a5f6a616",
        "fb554a5aebe59e41412c968760e12bd6ea332b023b501c4070cdc67f6823d79e",
        "cb988db611beb08806d776722145408c4ef16df3f3a38783d2aec0c54c7d1bd8",
        "0ad9771a1e2e703ab12b733e8449725d13b7037fffd0671a090faafd07109d44",
    ];

    private const string HeadHash =
        "4c564fae59638ba44eac83b161bd0da03863caf475137c0cfb0d0c9cfd5fde24";

    [Fact]
    public async Task A031FixtureStillVerifiesAndItsEntriesKeepTheirHashes()
    {
        await using AuditFixture f = Open();
        List<AuditEntryRecord> entries = await f.EntriesAsync();

        Assert.Equal(EntryHashes.Length, entries.Count);
        Assert.All(entries, entry =>
        {
            Assert.Equal(1, entry.PayloadVersion);
            Assert.Equal(entry.ToContent().ComputeHash(), entry.ContentHash);
        });
        Assert.Equal(
            EntryHashes.Order(StringComparer.Ordinal),
            entries
                .Select(entry => entry.ContentHash)
                .Order(StringComparer.Ordinal)
        );

        AuditVerificationReport report = await Verify(f);
        AuditFixture.Consistent(report);
        Assert.Equal(5, report.EntriesChecked);
        Assert.Equal(
            HeadHash,
            (
                await f.Source.ReadHeadAsync("Records:default", default)
            )!.ChainHash
        );
    }

    [Fact]
    public async Task A031ChainTakesFormat2EntriesIsSealedAndStillVerifies()
    {
        await using AuditFixture f = Open();
        f.Clock.Advance(TimeSpan.FromHours(1));
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            await f.Trail.AppendAsync(
                db,
                new AuditEntryDraft(AuditAction.Modified, "ledger", "[\"l-1\"]")
                {
                    Changes =
                    [
                        new AuditFieldChange(
                            "status",
                            JsonSerializer.SerializeToElement(0),
                            JsonSerializer.SerializeToElement(1),
                            AuditFieldCapture.Plain
                        )
                        {
                            Format = AuditValueFormat.Enum,
                            OldLabel = "draft",
                            NewLabel = "paid",
                        },
                    ],
                },
                default
            );
            db.Add(new AuditNote { Text = "unaudited" });
            await db.SaveChangesAsync();
        }
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        await f.SealAsync();

        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(
            [1, 1, 1, 1, 1, 2],
            entries.Select(entry => entry.PayloadVersion)
        );
        Assert.Equal(
            EntryHashes,
            entries.Take(5).Select(entry => entry.ContentHash)
        );
        AuditVerificationReport report = await Verify(f);
        Assert.True(report.IsValid);
        Assert.Equal(6, report.EntriesChecked);
        Assert.Equal(2, report.CheckpointsVerified);
    }

    // Exports the named release wrote, with what its own verifier answered;
    // entries with revealed values, an object replaced whole, access events
    // with their details and chains that start after a retirement.
    [Theory]
    [InlineData("exports-0.31.0.json")]
    [InlineData("exports-0.39.1.json")]
    public async Task AnExportOfAnEarlierReleaseVerifiesAsItDidThere(
        string file
    )
    {
        ReleasedExport[] exports = JsonSerializer.Deserialize<ReleasedExport[]>(
            await File.ReadAllTextAsync(FixturePath(file)),
            JsonSerializerOptions.Web
        )!;
        Assert.NotEmpty(exports);
        foreach (ReleasedExport export in exports)
        {
            using var bundle = new MemoryStream(
                Encoding.UTF8.GetBytes(string.Join('\n', export.Lines))
            );
            AuditVerificationReport report = await new AuditChainVerifier(
                [],
                new TestClock(new DateTimeOffset(export.ReadUtcTicks, default))
            ).VerifyBundleAsync(
                bundle,
                export.Keys,
                [],
                new AuditVerificationOptions
                {
                    RetentionKeys = export.RetentionKeys,
                    MinimumRetention =
                        export.MinimumRetentionTicks.ToImmutableDictionary(
                            item => item.Key,
                            item => TimeSpan.FromTicks(item.Value)
                        ),
                }
            );

            Assert.Equal(
                export.Issues,
                report.Issues.Select(issue => issue.Kind + " " + issue.Sequence)
            );
            Assert.Equal(export.Entries, report.EntriesChecked);
        }
    }

    // After a key rotation: k2 signs, the 0.31.0 key k1 stays published as retired.
    internal static AuditFixture Open() =>
        new(
            seedDatabase: FixturePath("audit-0.31.0.db"),
            signingKeyId: "k2",
            retiredKeys: JsonSerializer.Deserialize<
                ImmutableArray<AuditPublicKey>
            >(File.ReadAllText(FixturePath("audit-0.31.0.keys.json")))
        );

    private static string FixturePath(string name) =>
        Path.Combine(AppContext.BaseDirectory, "Fixtures", name);

    private static Task<AuditVerificationReport> Verify(AuditFixture f) =>
        new AuditChainVerifier([]).VerifySourceAsync(
            f.Source,
            "Records:default",
            f.Signer.PublicKeys
        );

    private sealed record ReleasedExport(
        string Name,
        long ReadUtcTicks,
        ImmutableArray<AuditPublicKey> Keys,
        ImmutableArray<AuditPublicKey> RetentionKeys,
        Dictionary<string, long> MinimumRetentionTicks,
        long Entries,
        string[] Issues,
        string[] Lines
    );
}
