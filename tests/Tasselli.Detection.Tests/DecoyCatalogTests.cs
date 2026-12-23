using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection.Crypto;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Registry;

namespace Tasselli.Integrations.Tests;

public sealed class DecoyCatalogTests
{
    private const string Authority = RegistryFixture.Authority;

    [Fact]
    public void AnAccountMatchesOnItsUserIdUnderTheConfiguredAuthorityOnly()
    {
        DecoyEntry entry = RegistryFixture.Account("tenant-a", "u-1");
        DecoySnapshot snapshot = Snapshot((3, [entry]));

        Assert.True(
            snapshot.TryFindAccount(
                new(Authority, TestUserIds.Of("u-1")),
                out Guid id
            )
        );
        Assert.Equal(entry.Id, id);
        Assert.False(
            snapshot.TryFindAccount(new("other", TestUserIds.Of("u-1")), out id)
        );
        Assert.Equal(Guid.Empty, id);
        Assert.False(
            snapshot.TryFindAccount(
                new(Authority, TestUserIds.Of("U-1")),
                out _
            )
        );
        Assert.False(
            snapshot.TryFindAccount(
                new(Authority, TestUserIds.Of("u-2")),
                out _
            )
        );
        Assert.True(
            snapshot.IsDecoyAccountKey(
                AuthenticationRules.SubjectKey(
                    new(Authority, TestUserIds.Of("u-1"))
                )
            )
        );
        Assert.False(
            snapshot.IsDecoyAccountKey(
                AuthenticationRules.SubjectKey(
                    new("other", TestUserIds.Of("u-1"))
                )
            )
        );
    }

    [Fact]
    public void EitherConfiguredAuthorityMatchesAndEmptyOnesAreIgnored()
    {
        var snapshot = DecoySnapshot.Build(
            [
                .. Enumerable
                    .Range(0, 64)
                    .Select(id => new DecoySnapshot.Shard(
                        id,
                        "key",
                        1,
                        id == 0 ? [RegistryFixture.Account("t", "u-1")] : []
                    )),
            ],
            ["strong", "sessions", "", null, "strong"],
            16,
            1000,
            1
        );

        Assert.True(
            snapshot.TryFindAccount(new("strong", TestUserIds.Of("u-1")), out _)
        );
        Assert.True(
            snapshot.TryFindAccount(
                new("sessions", TestUserIds.Of("u-1")),
                out _
            )
        );
        Assert.False(
            snapshot.TryFindAccount(new("", TestUserIds.Of("u-1")), out _)
        );
        Assert.True(
            snapshot.IsDecoyAccountKey(
                AuthenticationRules.SubjectKey(
                    new("sessions", TestUserIds.Of("u-1"))
                )
            )
        );
    }

    [Fact]
    public void LoginsAreTrimmedWhenTheSnapshotIsBuiltAndComparedOrdinally()
    {
        DecoyEntry entry = RegistryFixture.Account(
            "tenant-a",
            "u-1",
            "  Mixed.Case@Example.test "
        );
        DecoySnapshot snapshot = Snapshot((0, [entry]));

        Assert.True(
            snapshot.TryFindLogin("Mixed.Case@Example.test", out Guid id)
        );
        Assert.Equal(entry.Id, id);
        Assert.False(snapshot.TryFindLogin("mixed.case@example.test", out _));
        Assert.False(snapshot.TryFindLogin(" Mixed.Case@Example.test", out _));
        Assert.Equal(
            "Mixed.Case@Example.test",
            PasswordCredentialService.Login(entry.Login)
        );
    }

    [Fact]
    public void LookupsReadTheWholeSnapshotNotOnlyTheShardOfThePlacement()
    {
        using var cipher = new DecoyRegistryCipher(
            DetectionTestTime.Key(40),
            []
        );
        int home = cipher.ShardOf("tenant-a");
        int elsewhere = (home + 1) % 64;
        DecoyEntry account = RegistryFixture.Account("tenant-a", "u-1");
        DecoyEntry credential = RegistryFixture.Credential(
            "tenant-a",
            "fpat_x",
            "planted"
        );
        DecoySnapshot snapshot = Snapshot((elsewhere, [account, credential]));

        Assert.Equal(account, snapshot.Find(account.Id));
        Assert.Equal(2, snapshot.EntriesOf("tenant-a").Length);
        Assert.True(snapshot.TryFindLogin(account.Login!, out _));
        Assert.Same(credential, snapshot.FindCredential("fpat_x"));
        Assert.Equal<string>(
            [TestUserIds.Text("u-1")],
            snapshot.GetExclusions("tenant-a").UserIds
        );
    }

    [Fact]
    public void AnEntryReadFromTwoShardsMidRekeyIsIndexedOnce()
    {
        DecoyEntry entry = RegistryFixture.Account("tenant-a", "u-1");
        DecoyEntry other = RegistryFixture.Account(
            "tenant-a",
            "u-1",
            "dup@example.test"
        );

        DecoySnapshot snapshot = Snapshot((1, [entry]), (2, [entry, other]));

        Assert.Equal(2, snapshot.Entries.Length);
        Assert.Equal(2, snapshot.Count(DecoyKind.Account, null));
        Assert.True(
            snapshot.TryFindAccount(
                new(Authority, TestUserIds.Of("u-1")),
                out _
            )
        );
    }

    [Fact]
    public async Task LookupsAllocateNothingOnAMissOrAHit()
    {
        DecoyEntry account = RegistryFixture.Account("tenant-a", "u-1");
        DecoyEntry credential = RegistryFixture.Credential(
            "tenant-a",
            "fpat_x",
            "s"
        );
        DecoySnapshot snapshot = Snapshot((0, [account, credential]));
        await using var fixture = new RegistryFixture();
        await fixture.AppendAsync("tenant-a", account, credential);
        using DecoyCatalog catalog = fixture.Catalog();
        await catalog.InitializeAsync(default);
        Assert.True(catalog.IsDecoyLogin(account.Login!));
        var miss = new AuthenticationSubject(
            Authority,
            TestUserIds.Of("u-404")
        );
        var hit = new AuthenticationSubject(Authority, TestUserIds.Of("u-1"));
        string missKey = AuthenticationRules.SubjectKey(miss);
        string hitKey = AuthenticationRules.SubjectKey(hit);
        for (int i = 0; i < 1000; i++)
        {
            Lookups(
                snapshot,
                catalog,
                miss,
                missKey,
                "nobody@example.test",
                "fpat_missing"
            );
            Lookups(snapshot, catalog, hit, hitKey, account.Login!, "fpat_x");
        }

        // The runtime can allocate once on this thread while it recompiles hot
        // code. A lookup that allocates does so in every round.
        Assert.Equal(0, Enumerable.Range(0, 5).Min(_ => Allocated()));

        long Allocated()
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 10_000; i++)
            {
                Lookups(
                    snapshot,
                    catalog,
                    miss,
                    missKey,
                    "nobody@example.test",
                    "fpat_missing"
                );
                Lookups(
                    snapshot,
                    catalog,
                    hit,
                    hitKey,
                    account.Login!,
                    "fpat_x"
                );
            }
            return GC.GetAllocatedBytesForCurrentThread() - before;
        }
    }

    [Fact]
    public void LookupsNeverThrowOnNullInput()
    {
        DecoySnapshot snapshot = Snapshot(
            (0, [RegistryFixture.Account("tenant-a", "u-1")])
        );

        Assert.False(snapshot.TryFindAccount(null, out _));
        Assert.False(
            snapshot.TryFindAccount(new(null!, TestUserIds.Of("u-1")), out _)
        );
        Assert.False(
            snapshot.TryFindAccount(new(Authority, Guid.Empty), out _)
        );
        Assert.False(snapshot.TryFindLogin(null, out _));
        Assert.False(snapshot.IsDecoyAccountKey(null));
        Assert.Null(snapshot.FindCredential(null));
        Assert.Empty(snapshot.GetExclusions(null!).UserIds);
        Assert.Empty(snapshot.EntriesOf(null!));
    }

    [Fact]
    public void ExclusionsAreBoundedAtMaxPerPlacementAndReusedWithinASnapshot()
    {
        DecoyEntry[] entries =
        [
            .. Enumerable
                .Range(0, 6)
                .Select(i => RegistryFixture.Account("tenant-a", $"{i}")),
        ];
        DecoySnapshot snapshot = Snapshot(4, 1000, (0, entries));

        DecoyExclusions exclusions = snapshot.GetExclusions("tenant-a");

        Assert.Equal(4, exclusions.UserIds.Length);
        Assert.Equal(4, exclusions.Logins.Length);
        Assert.Same(exclusions, snapshot.GetExclusions("tenant-a"));
        Assert.Empty(snapshot.GetExclusions("tenant-z").UserIds);
        ImmutableArray<Guid> parsed = exclusions.UserIdsAs(Parse);
        Assert.Equal(4, parsed.Length);
        Assert.Equal(
            parsed,
            snapshot
                .GetExclusions("tenant-a")
                .UserIdsAs<Guid>(_ =>
                    throw new InvalidOperationException("Parsed twice.")
                )
        );
    }

    [Fact]
    public void AllExclusionsAreRefusedAboveMaxGlobalExclusion()
    {
        DecoyEntry[] entries =
        [
            .. Enumerable
                .Range(0, 3)
                .Select(i => RegistryFixture.Account($"tenant-{i}", $"u-{i}")),
            RegistryFixture.Credential("tenant-0", "fpat_x", "s"),
        ];

        // Three user ids, three logins and one selector.
        Assert.Equal(
            3,
            Snapshot(16, 7, (0, entries)).GetAllExclusions().UserIds.Length
        );
        Assert.Equal(
            DetectionErrors.ExclusionTooLarge,
            Assert
                .Throws<InvalidOperationException>(() =>
                    Snapshot(16, 6, (0, entries)).GetAllExclusions()
                )
                .Message
        );
    }

    [Fact]
    public void ASnapshotNeedsEveryShard()
    {
        ImmutableArray<DecoySnapshot.Shard> shards = DecoySnapshot.Empty.Shards;

        ImmutableArray<DecoySnapshot.Shard>[] wrongs =
        [
            shards.RemoveAt(63),
            shards.Add(DecoySnapshot.Shard.Unread(64)),
        ];
        foreach (ImmutableArray<DecoySnapshot.Shard> wrong in wrongs)
        {
            ArgumentException refused = Assert.Throws<ArgumentException>(() =>
                DecoySnapshot.Build(wrong, [Authority], 16, 1000, 1)
            );
            Assert.Equal("shards", refused.ParamName);
            Assert.StartsWith(
                "A snapshot holds every shard.",
                refused.Message,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public void TheGlobalBudgetCountsEachListAtItsPaddedSize()
    {
        DecoyEntry[] entries =
        [
            .. Enumerable
                .Range(0, 6)
                .Select(i => RegistryFixture.Account($"tenant-{i}", $"u-{i}")),
        ];

        // Six user ids and six logins: 12 values, 10 + 10 parameters.
        Assert.Equal(
            6,
            Snapshot(16, 20, (0, entries)).GetAllExclusions().Logins.Length
        );
        Assert.Equal(
            DetectionErrors.ExclusionTooLarge,
            Assert
                .Throws<InvalidOperationException>(() =>
                    Snapshot(16, 19, (0, entries)).GetAllExclusions()
                )
                .Message
        );
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(5, 5)]
    [InlineData(6, 10)]
    [InlineData(11, 20)]
    [InlineData(150, 150)]
    [InlineData(191, 200)]
    [InlineData(201, 250)]
    [InlineData(999, 1000)]
    [InlineData(1001, 1100)]
    [InlineData(1499, 1500)]
    public void PaddedParametersFollowTheMeasuredEfCorePadding(
        int values,
        int parameters
    )
    {
        Assert.Equal(parameters, DecoySnapshot.PaddedParameters(values));
    }

    // Fails when an EF Core update changes how a Contains list is padded.
    [Theory]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(200)]
    [InlineData(201)]
    [InlineData(1000)]
    [InlineData(1001)]
    public void PaddedParametersMatchTheParametersEfCoreEmits(int values)
    {
        using var context = new RegistryContext(
            new DbContextOptionsBuilder<RegistryContext>()
                .UseSqlite("Data Source=:memory:")
                .Options
        );
        int[] ids = [.. Enumerable.Range(0, values)];

        string sql = context
            .Set<DecoyRegistryShardRecord>()
            .Where(row => ids.Contains(row.ShardId))
            .ToQueryString();

        Assert.Equal(
            DecoySnapshot.PaddedParameters(values),
            sql.Split('\n')
                .Count(line =>
                    line.StartsWith(".param set ", StringComparison.Ordinal)
                )
        );
    }

    [Fact]
    public void CountsFilterByKindAndPlacement()
    {
        DecoySnapshot snapshot = Snapshot(
            (
                0,
                [
                    RegistryFixture.Account("tenant-a", "u-1"),
                    RegistryFixture.Account("tenant-a", "u-2"),
                    RegistryFixture.Account("tenant-b", "u-3"),
                    RegistryFixture.Credential("tenant-b", "fpat_x", "s"),
                ]
            )
        );

        Assert.Equal(3, snapshot.Count(DecoyKind.Account, null));
        Assert.Equal(
            2,
            snapshot.Count(DecoyKind.Account, placement =>
                placement == "tenant-a"
            )
        );
        Assert.Equal(1, snapshot.Count(DecoyKind.Credential, null));
        Assert.Equal(0, snapshot.Count(DecoyKind.Record, null));
    }

    [Fact]
    public void ARekeyIsCompleteOnlyWhenEveryShardCarriesTheNewKeyId()
    {
        ImmutableArray<DecoySnapshot.Shard> shards =
        [
            .. Enumerable
                .Range(0, 64)
                .Select(id => new DecoySnapshot.Shard(id, "new", 1, [])),
        ];

        Assert.True(
            DecoySnapshot
                .Build(shards, [Authority], 16, 1000, 1)
                .AllShardsUnder("new")
        );
        Assert.False(
            DecoySnapshot
                .Build(
                    shards.SetItem(9, new(9, "old", 1, [])),
                    [Authority],
                    16,
                    1000,
                    1
                )
                .AllShardsUnder("new")
        );
    }

    [Fact]
    public async Task TheCatalogAnswersFromItsSnapshotAndANewSnapshotReparsesUserIds()
    {
        await using var fixture = new RegistryFixture();
        using DecoyCatalog catalog = fixture.Catalog();
        DecoyEntry entry = RegistryFixture.Account(
            "tenant-a",
            "41",
            "a@example.test"
        );
        await fixture.AppendAsync("tenant-a", entry);
        await catalog.InitializeAsync(default);

        Assert.True(
            catalog.IsDecoySubject(new(Authority, TestUserIds.Of("41")))
        );
        Assert.True(
            catalog.TryFindAccount(
                new(Authority, TestUserIds.Of("41")),
                out Guid id
            )
        );
        Assert.Equal(entry.Id, id);
        Assert.True(catalog.TryFindLogin("a@example.test", out id));
        Assert.Equal(entry.Id, id);
        Assert.True(
            catalog.IsDecoyAccountKey(
                AuthenticationRules.SubjectKey(
                    new(Authority, TestUserIds.Of("41"))
                )
            )
        );
        Assert.Equal(1, catalog.Count(DecoyKind.Account));
        Assert.Equal<Guid>(
            [TestUserIds.Of("41")],
            catalog.GetExclusions("tenant-a").UserIdsAs(Parse)
        );
        Assert.Equal("[decoy catalog]", catalog.ToString());
        Assert.Equal("[decoy snapshot]", catalog.Snapshot.ToString());

        int parses = 0;
        await fixture.AppendAsync(
            "tenant-a",
            RegistryFixture.Account("tenant-a", "42")
        );
        await catalog.RefreshAsync(default);
        Assert.Equal<Guid>(
            new[] { TestUserIds.Of("41"), TestUserIds.Of("42") }.Order(),
            catalog
                .GetExclusions("tenant-a")
                .UserIdsAs(value =>
                {
                    parses++;
                    return Guid.ParseExact(value, "D");
                })
                .Order()
        );
        Assert.Equal(2, parses);
    }

    private static void Lookups(
        DecoySnapshot snapshot,
        DecoyCatalog catalog,
        AuthenticationSubject subject,
        string accountKey,
        string login,
        string selector
    )
    {
        _ = snapshot.TryFindAccount(subject, out _);
        _ = snapshot.TryFindLogin(login, out _);
        _ = snapshot.IsDecoyAccountKey(accountKey);
        _ = snapshot.FindCredential(selector);
        _ = snapshot.GetExclusions("tenant-z");
        _ = catalog.IsDecoySubject(subject);
        _ = catalog.TryFindAccount(subject, out _);
        _ = catalog.IsDecoyLogin(login);
        _ = catalog.TryFindLogin(login, out _);
        _ = catalog.IsDecoyAccountKey(accountKey);
        _ = catalog.FindCredential(selector);
        _ = catalog.GetExclusions("tenant-z");
    }

    private static Guid Parse(string value) => Guid.ParseExact(value, "D");

    private static DecoySnapshot Snapshot(
        params (int Shard, DecoyEntry[] Entries)[] shards
    ) => Snapshot(16, 1000, shards);

    private static DecoySnapshot Snapshot(
        int maxPerPlacement,
        int maxGlobalExclusion,
        params (int Shard, DecoyEntry[] Entries)[] shards
    )
    {
        DecoySnapshot.Shard[] all =
        [
            .. Enumerable
                .Range(0, 64)
                .Select(id => new DecoySnapshot.Shard(id, "key", 1, [])),
        ];
        foreach ((int shard, DecoyEntry[] entries) in shards)
        {
            all[shard] = new(shard, "key", 1, [.. entries]);
        }
        return DecoySnapshot.Build(
            [.. all],
            [Authority],
            maxPerPlacement,
            maxGlobalExclusion,
            1
        );
    }
}
