using System.Collections.Immutable;
using System.Security.Cryptography;
using Fabricators.Application.Security;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.OneTimeIntents;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.AspNetCore;
using Fabricators.Authentication.EntityFrameworkCore;
using Fabricators.Detection;
using Fabricators.Detection.Decoys;
using Fabricators.Detection.EntityFrameworkCore;
using Fabricators.Detection.Registry;
using Fabricators.Detection.Signals;
using Fabricators.Infrastructure.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Fabricators.Integrations.Tests;

// Design 10.1, D-9, T-7 and the sealing bullets of section 19: decoy and
// real failed logins in the same hour, then a dump of every detection table
// and of authentication_audit, authentication_access_context and the access
// chain tables. Nothing in clear may tie a signal to its PasswordRejected
// row or to a signal of another bucket, and a decoy run leaves rows of the
// shapes a run without decoys leaves.
[Collection(DecoyRegistryCollection.Name)]
public sealed class DetectionDumpTests
{
    private const string Wrong = "not the password at all";

    [Fact]
    public async Task NoClearColumnLinksASignalToItsRejectedRowOrAcrossBuckets()
    {
        await using DumpHost host = await DumpHost.StartAsync();
        Accounts accounts = await host.SeedAsync();
        long firstBucket = host.EnterNextBucket();
        // Decoy and real failures interleaved in one bucket; decoy A three
        // times, as a scripted attacker would retry it.
        await host.FailAsync(accounts.DecoyA);
        await host.FailAsync(accounts.RealA);
        await host.FailAsync(accounts.DecoyA);
        await host.FailAsync(accounts.DecoyB);
        await host.FailAsync(accounts.RealB);
        await host.FailAsync("nobody@example.test");
        await host.FailAsync(accounts.DecoyA);
        await host.DeliverAsync();
        long secondBucket = host.EnterNextBucket();
        await host.FailAsync(accounts.DecoyA);
        await host.FailAsync(accounts.RealA);
        await host.DeliverAsync();

        Dump dump = await host.DumpAsync();
        List<AuthenticationAuditRecord> rejected = await host.RejectedAsync();
        Assert.Equal(9, rejected.Count);
        Assert.NotEmpty(dump.Rows("authentication_access_context"));
        Assert.NotEmpty(dump.Rows("authentication_audit_chain"));
        Assert.NotEmpty(dump.Rows(DetectionTableNames.Markers));
        List<SecuritySignalRecord> signals = await host.SignalRowsAsync();
        Assert.Equal(5, signals.Count);

        // Inside the seal each signal is linkable: its exact time and its
        // subject key name exactly one PasswordRejected row.
        var opened = signals.ToDictionary(row => row.Id, host.Open);
        foreach (SecuritySignal signal in opened.Values)
        {
            AuthenticationAuditRecord row = Assert.Single(rejected, audit =>
                audit.OccurredUtcTicks == signal.OccurredAt.UtcTicks
            );
            Assert.Equal(row.AccountKey, signal.SubjectKey);
            Assert.Equal(SecurityRules.DecoyLoginAttempt, signal.Rule);
        }

        // In clear: every instant of a detection row is a bucket (buckets
        // are public: identity rows hold window starts on the same grid),
        // and no other value of a detection row equals a value of an
        // identity row.
        HashSet<string> identity = dump.ClearValues(Dump.IsIdentity);
        foreach ((string table, Dictionary<string, object?> row) in dump.All())
        {
            if (!Dump.IsDetection(table))
            {
                continue;
            }
            foreach ((string column, object? value) in row)
            {
                if (value is long ticks && Dump.IsInstant(ticks))
                {
                    // The registry's UpdatedUtcTicks is the recorded finding
                    // RegistryShardTimesDoNotNameTheDecoyCreatedThen.
                    Assert.True(
                        ticks % host.BucketTicks == 0
                            || table == DetectionTableNames.Registry
                                && column == "UpdatedUtcTicks",
                        table + "." + column + " holds an exact time"
                    );
                    continue;
                }
                if (Dump.Normalize(value) is { } clear)
                {
                    Assert.False(
                        identity.Contains(clear),
                        table + "." + column + " repeats an identity value"
                    );
                }
            }
        }
        foreach (SecuritySignalRecord row in signals)
        {
            Assert.Equal(4, row.Id.Version);
            Assert.Equal(DetectionTables.SealedSignalBytes, row.Sealed.Length);
            Assert.DoesNotContain(rejected, audit =>
                audit.Id == row.Id
                || audit.AccountKey == row.SubjectTag
                || audit.AccountKey == row.PlacementTag
            );
        }

        // Decoy A is in both buckets; its rows there share no clear value.
        Assert.Contains(signals, row =>
            row.HourBucket == firstBucket
            && opened[row.Id].SubjectKey == accounts.DecoyAKey
        );
        Assert.Contains(signals, row =>
            row.HourBucket == secondBucket
            && opened[row.Id].SubjectKey == accounts.DecoyAKey
        );
        HashSet<string> first = Clear(
            signals.Where(row => row.HourBucket == firstBucket)
        );
        HashSet<string> second = Clear(
            signals.Where(row => row.HourBucket == secondBucket)
        );
        Assert.Empty(first.Intersect(second));

        // Delivered rows keep no exact time and no lease.
        List<SecurityAlertDeliveryRecord> deliveries =
            await host.DeliveryRowsAsync();
        Assert.NotEmpty(deliveries);
        foreach (SecurityAlertDeliveryRecord row in deliveries)
        {
            Assert.Equal(AlertDeliveryState.Delivered, row.State);
            Assert.Equal(0, row.DueUtcTicks % host.BucketTicks);
            Assert.Null(row.LeaseToken);
            Assert.Null(row.LeaseExpiresUtcTicks);
            Assert.NotNull(row.CompletedBucket);
            Assert.Equal(0, row.CompletedBucket!.Value % host.BucketTicks);
            Assert.Equal(4, row.Id.Version);
            Assert.Equal(DetectionTables.SealedAlertBytes, row.Sealed.Length);
        }
        // An alert id names one alert of one bucket.
        Assert.All(deliveries.GroupBy(row => row.AlertId), group =>
            Assert.Single(group.Select(row => row.CreatedBucket).Distinct())
        );
    }

    [Fact]
    public async Task ADecoyRunLeavesRowsOfTheShapesARunWithoutDecoysLeaves()
    {
        // The same deployment twice: decoys and real accounts provisioned
        // alike. The decoy run fails logins of decoys; the other run fails
        // the same number of real logins and raises non-decoy signals
        // (honeypot hits carry no subject and no placement).
        await using DumpHost decoyHost = await DumpHost.StartAsync();
        Accounts decoys = await decoyHost.SeedAsync();
        decoyHost.EnterNextBucket();
        await decoyHost.FailAsync(decoys.DecoyA);
        await decoyHost.FailAsync(decoys.DecoyB);
        await decoyHost.FailAsync(decoys.DecoyA);
        await decoyHost.DeliverAsync();
        Dump decoyRun = await decoyHost.DumpAsync();

        await using DumpHost plainHost = await DumpHost.StartAsync();
        Accounts plain = await plainHost.SeedAsync();
        plainHost.EnterNextBucket();
        await plainHost.FailAsync(plain.RealA);
        await plainHost.FailAsync(plain.RealB);
        await plainHost.FailAsync(plain.RealA);
        plainHost.Honeypot("ip:198.51.100.0");
        plainHost.Honeypot("ip:203.0.113.0");
        plainHost.Honeypot("ip:198.51.100.0");
        await plainHost.DeliverAsync();
        Dump plainRun = await plainHost.DumpAsync();

        Assert.NotEmpty(decoyRun.Rows(DetectionTableNames.Signals));
        Assert.NotEmpty(plainRun.Rows(DetectionTableNames.Signals));
        Assert.NotEmpty(decoyRun.Rows(DetectionTableNames.Deliveries));
        Assert.NotEmpty(plainRun.Rows(DetectionTableNames.Deliveries));
        foreach (
            string table in decoyRun
                .Tables()
                .Union(plainRun.Tables())
                .Order(StringComparer.Ordinal)
        )
        {
            string[] decoyShapes = decoyRun.Shapes(table);
            string[] plainShapes = plainRun.Shapes(table);
            if (Dump.IsDetection(table))
            {
                // The same shapes after either run: one size class for
                // every rule, severity and subject. Markers come in two
                // kinds (a dedup marker holds its alert id, a cap counter
                // none), and both runs write both.
                string[] both = [.. decoyShapes.Union(plainShapes).Distinct()];
                Assert.True(
                    decoyShapes
                        .Distinct()
                        .Order(StringComparer.Ordinal)
                        .SequenceEqual(
                            plainShapes.Distinct().Order(StringComparer.Ordinal)
                        ),
                    table + " differs: " + string.Join(" / ", both)
                );
                Assert.True(
                    both.Length
                        <= (table == DetectionTableNames.Markers ? 2 : 1),
                    table + " has more row shapes: " + string.Join(" / ", both)
                );
            }
            else
            {
                // The identity side: the same multiset of shapes.
                Assert.True(
                    decoyShapes.SequenceEqual(plainShapes),
                    table
                        + " differs: "
                        + string.Join(" / ", decoyShapes)
                        + " against "
                        + string.Join(" / ", plainShapes)
                );
            }
        }
    }

    [Fact(
        Skip = "Finding (WP-13): security_decoy_registry.UpdatedUtcTicks is an exact time in clear (EfDecoyRegistryStore.cs:55,167). Each shard write takes the provisioner's now, so a dump names the decoy whose PasswordSet row has the same instant (equal under the test clock; live, as far apart as the two writes) (D-9, T-7, T-11). Route to WP-2/WP-3."
    )]
    public async Task RegistryShardTimesDoNotNameTheDecoyCreatedThen()
    {
        await using DumpHost host = await DumpHost.StartAsync();
        Accounts accounts = await host.SeedAsync();

        List<AuthenticationAuditRecord> set = await host.AuditAsync(
            "Authentication.PasswordSet"
        );
        HashSet<long> decoySets =
        [
            .. set.Where(row =>
                    row.AccountKey == accounts.DecoyAKey
                    || row.AccountKey == accounts.DecoyBKey
                )
                .Select(row => row.OccurredUtcTicks),
        ];
        Assert.Equal(2, decoySets.Count);
        long[] shardTimes =
        [
            .. (await host.ShardsAsync()).Select(row => row.UpdatedUtcTicks),
        ];

        // Not even near: the provisioner writes the shard and the product
        // row of a decoy within the same second.
        Assert.DoesNotContain(shardTimes, ticks =>
            decoySets.Any(time =>
                Math.Abs(time - ticks) < TimeSpan.TicksPerMinute
            )
        );
    }

    [Fact(
        Skip = "Finding (WP-13, design level): every signal of one subject in a bucket carries the same SubjectTag (EfSignalStore.cs:215; the sweep and the eraser look signals up by it), so the number of rows per tag matches the number of PasswordRejected rows per AccountKey in that hour and, when that count is unique in the bucket, names the decoy account (T-7 says the anonymity set is every failed login of the bucket). Coordinator decides: accept and document, or change the tag."
    )]
    public async Task TheSignalCountOfATagDoesNotNameTheAccount()
    {
        await using DumpHost host = await DumpHost.StartAsync();
        Accounts accounts = await host.SeedAsync();
        long bucket = host.EnterNextBucket();
        await host.FailAsync(accounts.DecoyA);
        await host.FailAsync(accounts.RealA);
        await host.FailAsync(accounts.DecoyA);
        await host.FailAsync(accounts.RealB);
        await host.FailAsync(accounts.DecoyA);
        await host.FailAsync(accounts.DecoyB);
        await host.DeliverAsync();

        // Only clear columns: signals of the bucket grouped by tag, failed
        // logins of the bucket grouped by account key.
        int[] perTag =
        [
            .. (await host.SignalRowsAsync())
                .Where(row => row.HourBucket == bucket)
                .GroupBy(row => row.SubjectTag)
                .Select(group => group.Count()),
        ];
        var perAccount = (await host.RejectedAsync())
            .Where(row =>
                row.OccurredUtcTicks >= bucket
                && row.OccurredUtcTicks < bucket + host.BucketTicks
            )
            .GroupBy(row => row.AccountKey ?? "")
            .ToDictionary(group => group.Key, group => group.Count());
        Assert.Equal([3, 1], perTag.OrderDescending());

        // A tag with three signals has one account with three failures.
        Assert.True(
            perAccount.Count(pair => pair.Value == 3) != 1,
            "the dump names " + accounts.DecoyAKey
        );
    }

    private static HashSet<string> Clear(
        IEnumerable<SecuritySignalRecord> rows
    ) =>
        [
            .. rows.SelectMany(row =>
                    new[]
                    {
                        row.Id.ToString("N"),
                        row.SubjectTag,
                        row.PlacementTag,
                    }
                )
                .OfType<string>(),
        ];

    internal sealed record Accounts(
        string DecoyA,
        string DecoyB,
        string RealA,
        string RealB,
        string DecoyAKey,
        string DecoyBKey
    );

    // Every table of one context, read row by row through the EF model, by
    // table and column name.
    internal sealed class Dump(
        Dictionary<string, List<Dictionary<string, object?>>> tables
    )
    {
        private static readonly string[] DetectionTables =
        [
            DetectionTableNames.Registry,
            DetectionTableNames.Signals,
            DetectionTableNames.Markers,
            DetectionTableNames.Deliveries,
        ];

        public static bool IsDetection(string table) =>
            DetectionTables.Contains(table);

        public static bool IsIdentity(string table) => !IsDetection(table);

        // Tick values from year 1980 on; counters and versions stay below.
        public static bool IsInstant(long value) =>
            value > new DateTime(1980, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks;

        public IEnumerable<string> Tables() => tables.Keys;

        public List<Dictionary<string, object?>> Rows(string table) =>
            tables.GetValueOrDefault(table) ?? [];

        public IEnumerable<(
            string Table,
            Dictionary<string, object?> Row
        )> All() =>
            tables.SelectMany(pair =>
                pair.Value.Select(row => (pair.Key, row))
            );

        // The comparable clear values: strings, ids and instants. Small
        // integers (states, counts, versions) repeat everywhere by nature.
        public static string? Normalize(object? value) =>
            value switch
            {
                string text when text.Length > 0 => text.ToUpperInvariant(),
                Guid id => id.ToString("N"),
                long ticks when IsInstant(ticks) => ticks.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                ),
                _ => null,
            };

        public HashSet<string> ClearValues(Func<string, bool> table) =>
            [
                .. All()
                    .Where(entry => table(entry.Table))
                    .SelectMany(entry => entry.Row.Values)
                    .Select(Normalize)
                    .OfType<string>(),
            ];

        // A row's shape: every column with null, its size or its type.
        // Data Protection payloads (the only texts over 256 characters) take
        // one of several lengths row to row in either run, whatever the
        // account, so their size is not compared.
        public string[] Shapes(string table) =>
            [
                .. Rows(table)
                    .Select(row =>
                        string.Join(
                            ",",
                            row.OrderBy(
                                    pair => pair.Key,
                                    StringComparer.Ordinal
                                )
                                .Select(pair =>
                                    pair.Key + "=" + Size(pair.Value)
                                )
                        )
                    )
                    .Order(StringComparer.Ordinal),
            ];

        private static string Size(object? value) =>
            value switch
            {
                null => "null",
                string { Length: > 256 } => "protected",
                string text => "s" + text.Length,
                byte[] bytes => "b" + bytes.Length,
                _ => value.GetType().Name,
            };
    }

    // One SQLite database with the identity tables (audit, access context,
    // access chain), the registry and the alert tables; real password,
    // decoy and alert services; a fixed client context so access context
    // rows are written.
    internal sealed class DumpHost : IAsyncDisposable
    {
        private const string ActorKey = "svc:provisioning";
        private static readonly ECDiffieHellman EscrowKey =
            ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        private readonly ServiceProvider _provider;

        private DumpHost()
        {
            // Off the hour, so no exact time equals a bucket by chance.
            Clock = new TestClock(
                DetectionTestTime.Start + new TimeSpan(0, 17, 23)
            );
            Factory = new DumpContextFactory(
                new DbContextOptionsBuilder<DumpContext>()
                    .UseSqlite(
                        "Data Source="
                            + Path
                            + ";Pooling=False;Default Timeout=30"
                    )
                    .Options
            );
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<IDbContextFactory<DumpContext>>(Factory);
            services.AddSingleton<IAuthenticationStateProtector>(
                new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                )
            );
            services.AddSingleton<IPasswordHasher>(
                new Argon2idPasswordHasher()
            );
            services.AddSingleton<IStrongAuthenticationAuthority>(
                new PasswordAuthority(
                    new(
                        new("cloud", "staff-1"),
                        "session-binding",
                        Clock.GetUtcNow(),
                        AuthenticationAssurance.Primary,
                        0
                    )
                )
            );
            services.AddSingleton<IAuthenticationAccountResolver>(Resolver);
            services.AddStrongAuthentication(value =>
            {
                value.Authority = "cloud";
                value.Issuer = "Test product";
                value.Methods = StrongAuthenticationMethods.Primary;
            });
            services.AddSingleton<IAccessContextAccessor>(
                new FixedAccessContext(
                    new SessionLoginInformation(
                        "Mozilla/5.0 (test)",
                        "198.51.100.7"
                    )
                )
            );
            services.AddFoundationAccessContext(value =>
            {
                value.CaptureIpAddress = true;
                value.CaptureUserAgent = true;
            });
            services.AddStrongAuthenticationStore<DumpContext>();
            services.AddFoundationAccessContextStore<DumpContext>();
            services.AddFoundationActionLimiter<DumpContext>(value =>
                value.PartitionKey = [
                    .. Enumerable.Range(1, 32).Select(i => (byte)i),
                ]
            );
            services.AddFoundationPasswordStore<DumpContext>();
            services.AddFoundationPasswords(null);
            services.AddFoundationOneTimeIntents();
            services.AddSingleton<IOneTimeIntentStore>(
                new RecordingIntentStore([], true)
            );
            services.AddSingleton<IDecoyAccountWriter>(
                new RecordingDecoyWriter([], Clock)
            );
            services.AddSingleton<IDecoyPersonaSource>(new TestPersonaSource());
            services.AddFoundationSecurityAlerts<DumpContext>(
                value => value.Key = DetectionTestTime.Key(20),
                sinks =>
                    sinks.Services.AddSingleton<ISecurityAlertSink>(
                        new NamedSink("sink-a")
                    )
            );
            services.AddFoundationDecoys<DumpContext>(value =>
            {
                value.Key = DetectionTestTime.Key(60);
                value.EscrowRecipients =
                [
                    EscrowKey.ExportSubjectPublicKeyInfoPem(),
                ];
                value.ProvisioningActorKey = ActorKey;
            });
            _provider = services.BuildServiceProvider(
                new ServiceProviderOptions
                {
                    ValidateScopes = true,
                    ValidateOnBuild = true,
                }
            );
        }

        public string Path { get; } =
            System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "foundation-dump-" + Guid.NewGuid().ToString("N") + ".db"
            );

        public TestClock Clock { get; }
        public DumpContextFactory Factory { get; }
        public TestResolver Resolver { get; } = new();

        public long BucketTicks =>
            _provider
                .GetRequiredService<Microsoft.Extensions.Options.IOptions<DetectionOptions>>()
                .Value.BucketSize.Ticks;

        private DecoyCatalog Catalog =>
            _provider.GetRequiredService<DecoyCatalog>();

        private DecoyProvisioner Provisioner =>
            _provider.GetRequiredService<DecoyProvisioner>();

        public static async Task<DumpHost> StartAsync()
        {
            var host = new DumpHost();
            try
            {
                await using (
                    DumpContext context = host.Factory.CreateDbContext()
                )
                {
                    await context.Database.EnsureCreatedAsync();
                }
                foreach (
                    IHostedService service in host._provider.GetServices<IHostedService>()
                )
                {
                    if (
                        service is DecoyRegistryRefresher
                        || service.GetType().Name == "DecoyStartup`2"
                    )
                    {
                        await service.StartAsync(default);
                    }
                }
                return host;
            }
            catch
            {
                await host.DisposeAsync();
                throw;
            }
        }

        // Two decoys created by the provisioner at their planned times and
        // two real accounts whose passwords the same system actor set.
        public async Task<Accounts> SeedAsync()
        {
            await Provisioner.EnsureAccountsAsync("tenant-a", 2, default);
            for (
                int pass = 0;
                pass < 16 && Provisioner.NextDue() is { } due;
                pass++
            )
            {
                if (due > Clock.GetUtcNow())
                {
                    Clock.Advance(due - Clock.GetUtcNow());
                }
                await Provisioner.RunDueAsync(default);
                await Catalog.RefreshAsync(default);
            }
            DecoyEntry[] entries =
            [
                .. Catalog
                    .Snapshot.EntriesOf("tenant-a")
                    .Where(entry => entry.Generation == DecoyGeneration.Created)
                    .OrderBy(entry => entry.CreatedAt),
            ];
            Assert.Equal(2, entries.Length);
            foreach (DecoyEntry entry in entries)
            {
                Resolver.Add(entry.Login!, new("cloud", entry.UserId!));
            }
            string[] real =
            [
                "robin.real@example.test",
                "kim.real@example.test",
            ];
            await using (AsyncServiceScope scope = _provider.CreateAsyncScope())
            {
                PasswordCredentialService passwords =
                    scope.ServiceProvider.GetRequiredService<PasswordCredentialService>();
                for (int i = 0; i < real.Length; i++)
                {
                    var subject = new AuthenticationSubject(
                        "cloud",
                        "real-" + i
                    );
                    Resolver.Add(real[i], subject);
                    Clock.Advance(TimeSpan.FromMinutes(7 + i));
                    await passwords.SetPasswordAsync(
                        subject,
                        "a real person's passphrase " + i,
                        ActorKey,
                        FactorChangeSessionEffect.Preserve
                    );
                }
            }
            return new(
                entries[0].Login!,
                entries[1].Login!,
                real[0],
                real[1],
                AuthenticationRules.SubjectKey(
                    new("cloud", entries[0].UserId!)
                ),
                AuthenticationRules.SubjectKey(new("cloud", entries[1].UserId!))
            );
        }

        // Moves to an instant 17 minutes 23 seconds into the next bucket
        // and returns that bucket.
        public long EnterNextBucket()
        {
            long now = Clock.GetUtcNow().UtcTicks;
            long next = now - now % BucketTicks + BucketTicks;
            Clock.Advance(
                TimeSpan.FromTicks(next - now) + new TimeSpan(0, 17, 23)
            );
            return next;
        }

        // One failed password login, at its own instant of the bucket.
        public async Task FailAsync(string login)
        {
            Clock.Advance(TimeSpan.FromSeconds(97));
            await using AsyncServiceScope scope = _provider.CreateAsyncScope();
            PasswordLoginResult result = await scope
                .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                .VerifyLoginAsync(
                    new(login, Wrong, PasswordFixture.NewClient())
                    {
                        NetworkPartition = PasswordFixture.Network,
                    }
                );
            Assert.Equal(PasswordLoginStatus.Failed, result.Status);
        }

        // A honeypot hit as the honeypot monitor queues it.
        public void Honeypot(string source)
        {
            Clock.Advance(TimeSpan.FromSeconds(41));
            Assert.True(
                _provider
                    .GetRequiredService<ISecuritySignalWriter>()
                    .TryWrite(
                        new(
                            Guid.NewGuid(),
                            SecurityRules.HoneypotHits,
                            SecuritySeverity.Low,
                            Clock.GetUtcNow()
                        )
                        {
                            SourcePartition = source,
                            Detail = "/wp-admin/setup.php",
                        }
                    )
            );
        }

        // Flushes the queued signals and delivers every due alert.
        public async Task DeliverAsync()
        {
            SignalFlushService flush =
                _provider.GetRequiredService<SignalFlushService>();
            while (await flush.FlushOnceAsync() > 0) { }
            SecurityAlertDispatcher<DumpContext> dispatcher =
                _provider.GetRequiredService<
                    SecurityAlertDispatcher<DumpContext>
                >();
            while (await dispatcher.DispatchOnceAsync() > 0) { }
        }

        public SecuritySignal Open(SecuritySignalRecord row) =>
            _provider
                .GetRequiredService<ISignalPlaintextCodec>()
                .Decode(
                    _provider
                        .GetRequiredService<IDetectionCrypto>()
                        .Unseal(DetectionTableNames.Signals, row.Id, row.Sealed)
                );

        public async Task<List<SecuritySignalRecord>> SignalRowsAsync()
        {
            await using DumpContext context = Factory.CreateDbContext();
            return await context
                .Set<SecuritySignalRecord>()
                .AsNoTracking()
                .ToListAsync();
        }

        public async Task<List<SecurityAlertDeliveryRecord>> DeliveryRowsAsync()
        {
            await using DumpContext context = Factory.CreateDbContext();
            return await context
                .Set<SecurityAlertDeliveryRecord>()
                .AsNoTracking()
                .ToListAsync();
        }

        public async Task<List<DecoyRegistryShardRecord>> ShardsAsync()
        {
            await using DumpContext context = Factory.CreateDbContext();
            return await context
                .Set<DecoyRegistryShardRecord>()
                .AsNoTracking()
                .ToListAsync();
        }

        public Task<List<AuthenticationAuditRecord>> RejectedAsync() =>
            AuditAsync("Authentication.PasswordRejected");

        public async Task<List<AuthenticationAuditRecord>> AuditAsync(
            string code
        )
        {
            await using DumpContext context = Factory.CreateDbContext();
            return await context
                .Set<AuthenticationAuditRecord>()
                .AsNoTracking()
                .Where(row => row.EventCode == code)
                .ToListAsync();
        }

        // Every mapped table, every row, every column.
        public async Task<Dump> DumpAsync()
        {
            await using DumpContext context = Factory.CreateDbContext();
            var tables = new Dictionary<
                string,
                List<Dictionary<string, object?>>
            >(StringComparer.Ordinal);
            foreach (IEntityType type in context.Model.GetEntityTypes())
            {
                string table = type.GetTableName()!;
                var rows = new List<Dictionary<string, object?>>();
                var store = StoreObjectIdentifier.Table(
                    table,
                    type.GetSchema()
                );
                IProperty[] properties = [.. type.GetProperties()];
                foreach (object row in await RowsAsync(context, type.ClrType))
                {
                    rows.Add(
                        properties.ToDictionary(
                            property => property.GetColumnName(store)!,
                            property => property.PropertyInfo!.GetValue(row)
                        )
                    );
                }
                tables[table] = rows;
            }
            return new Dump(tables);
        }

        public async ValueTask DisposeAsync()
        {
            await _provider.DisposeAsync();
            File.Delete(Path);
        }

        private static async Task<List<object>> RowsAsync(
            DbContext context,
            Type type
        )
        {
            var query =
                (IQueryable<object>)
                    typeof(DbContext)
                        .GetMethod(nameof(DbContext.Set), Type.EmptyTypes)!
                        .MakeGenericMethod(type)
                        .Invoke(context, null)!;
            return await query.AsNoTracking().ToListAsync();
        }
    }

    private sealed class FixedAccessContext(SessionLoginInformation current)
        : IAccessContextAccessor
    {
        public SessionLoginInformation? Current { get; } = current;

        public void AddClientReported(SessionLoginInformation information) { }
    }
}

internal sealed class DumpContext(DbContextOptions<DumpContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccountConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationCredentialConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationChallengeConfiguration()
        );
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(
            new InteractiveSessionTokenConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationPasswordConfiguration()
        );
        modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccessContextConfiguration()
        );
        modelBuilder.ApplyFoundationAccessChainTables();
        modelBuilder.AddFoundationDecoyRegistryTable();
        modelBuilder.AddFoundationSecurityAlertTables();
    }
}

internal sealed class DumpContextFactory(DbContextOptions<DumpContext> options)
    : IDbContextFactory<DumpContext>
{
    public DumpContext CreateDbContext() => new(options);
}
