using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using Fabricators.Application.Security;
using Fabricators.Application.Security.Credentials;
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
using Fabricators.Infrastructure.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

// Provisioning, retirement, rekey and export (design 5.1, 5.2, 5.5) over the
// real registry store, catalog and password service on SQLite.
[Collection(DecoyRegistryCollection.Name)]
public sealed class DecoyProvisioningTests
{
    private const string Placement = "tenant-a";

    [Fact]
    public async Task AccountsArePlannedOverTheSpreadAndCreatedAtTheirTime()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DateTimeOffset start = host.Clock.GetUtcNow();

        ImmutableArray<DecoyEntry> planned =
            await host.Provisioner.EnsureAccountsAsync(Placement, 3, default);

        Assert.Equal(3, planned.Length);
        Assert.All(planned, entry =>
        {
            Assert.Equal(DecoyProvisioner.PlannedGeneration, entry.Generation);
            Assert.InRange(
                entry.CreatedAt,
                start + host.Options.RefreshInterval,
                start
                    + host.Options.RefreshInterval
                    + host.Options.ProvisionSpread
            );
            Assert.NotNull(entry.UserId);
            Assert.EndsWith("@decoys.example.test", entry.Login);
        });
        Assert.Equal(
            3,
            planned.Select(entry => entry.CreatedAt).Distinct().Count()
        );
        await host.Provisioner.RunDueAsync(default);
        Assert.Empty(host.Writer.Created);
        Assert.Equal(0, await host.PasswordSetCountAsync());

        DecoyEntry first = planned.MinBy(entry => entry.CreatedAt)!;
        host.Clock.Advance(first.CreatedAt - start);
        await host.Provisioner.RunDueAsync(default);

        DecoyAccountSpec created = Assert.Single(host.Writer.Created);
        Assert.Equal(first.UserId, created.Subject.UserId);
        Assert.Equal("cloud", created.Subject.Authority);
        Assert.Equal(first.Login, created.Login);
        AuthenticationAuditRecord row = Assert.Single(
            await host.AuditAsync("Authentication.PasswordSet")
        );
        Assert.Equal(DecoyHost.ActorKey, row.ActorKey);
        Assert.Equal(host.Clock.GetUtcNow().UtcTicks, row.OccurredUtcTicks);
        Assert.Equal(
            AuthenticationRules.SubjectKey(created.Subject),
            row.AccountKey
        );
        DecoyEntry now = host.Catalog.Snapshot.Find(first.Id)!;
        Assert.Equal(DecoyProvisioner.CreatedGeneration, now.Generation);
        Assert.Equal(host.Clock.GetUtcNow(), now.CreatedAt);
        Assert.True(host.Catalog.IsDecoySubject(created.Subject));

        host.Clock.Advance(
            host.Options.ProvisionSpread + host.Options.RefreshInterval
        );
        await host.Provisioner.RunDueAsync(default);
        Assert.Equal(3, host.Writer.Created.Count);
        Assert.Equal(3, await host.PasswordSetCountAsync());
        Assert.All(host.Catalog.Snapshot.EntriesOf(Placement), entry =>
            Assert.Equal(DecoyProvisioner.CreatedGeneration, entry.Generation)
        );
    }

    [Fact]
    public async Task EnsureAccountsIsIdempotentAndBoundedByThePlacement()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(options =>
            options.MaxPerPlacement = 4
        );

        ImmutableArray<DecoyEntry> first =
            await host.Provisioner.EnsureAccountsAsync(Placement, 2, default);
        ImmutableArray<DecoyEntry> again =
            await host.Provisioner.EnsureAccountsAsync(Placement, 2, default);
        ImmutableArray<DecoyEntry> more =
            await host.Provisioner.EnsureAccountsAsync(Placement, 3, default);

        Assert.Equal(
            first.Select(entry => entry.Id).Order(),
            again.Select(entry => entry.Id).Order()
        );
        Assert.Equal(3, more.Length);
        InvalidOperationException full =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync(Placement, 5, default)
            );
        Assert.Equal(DetectionErrors.PlacementFull, full.Message);
        InvalidOperationException invalid =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync("Tenant A", 1, default)
            );
        Assert.Equal(DetectionErrors.InvalidPlacement, invalid.Message);
    }

    [Fact]
    public async Task TwoNodesNeverProvisionMoreThanAskedNorCreateADecoyTwice()
    {
        await using DecoyHost first = await DecoyHost.StartAsync();
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );

        await Task.WhenAll(
            first.Provisioner.EnsureAccountsAsync(Placement, 3, default),
            second.Provisioner.EnsureAccountsAsync(Placement, 3, default)
        );
        await second.Catalog.RefreshAsync(default);
        Assert.Equal(3, second.Catalog.Snapshot.EntriesOf(Placement).Length);

        await first.Catalog.RefreshAsync(default);
        TimeSpan ahead =
            first.Options.ProvisionSpread + first.Options.RefreshInterval;
        first.Clock.Advance(ahead);
        second.Clock.Advance(ahead);
        await Task.WhenAll(
            first.Provisioner.RunDueAsync(default),
            second.Provisioner.RunDueAsync(default)
        );

        Assert.Equal(
            3,
            first.Writer.Created.Count + second.Writer.Created.Count
        );
        Assert.Equal(3, await first.PasswordSetCountAsync());
    }

    [Fact]
    public async Task ANodeThatLosesTheClaimCreatesNothing()
    {
        var racing = new RacingStore();
        await using DecoyHost first = await DecoyHost.StartAsync(
            more: racing.Register
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );
        await first.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        await second.Catalog.RefreshAsync(default);
        TimeSpan ahead =
            first.Options.ProvisionSpread + first.Options.RefreshInterval;
        first.Clock.Advance(ahead);
        second.Clock.Advance(ahead);

        // The other node claims and creates the decoy between this node's
        // read and its CAS.
        racing.BeforeNextUpdate = () => second.Provisioner.RunDueAsync(default);
        await first.Provisioner.RunDueAsync(default);

        Assert.Empty(first.Writer.Created);
        Assert.Single(second.Writer.Created);
        Assert.Equal(1, await first.PasswordSetCountAsync());
    }

    [Fact]
    public async Task ALostRaceRecountsThePlacementBeforePlanning()
    {
        var racing = new RacingStore();
        await using DecoyHost first = await DecoyHost.StartAsync(
            more: racing.Register
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );

        racing.BeforeNextUpdate = () =>
            second.Provisioner.EnsureAccountsAsync(Placement, 2, default);
        await first.Provisioner.EnsureAccountsAsync(Placement, 2, default);

        await first.Catalog.RefreshAsync(default);
        Assert.Equal(2, first.Catalog.Snapshot.EntriesOf(Placement).Length);
        Assert.True(racing.Lost > 0);
    }

    [Fact]
    public async Task RetiringAPlannedDecoyThatAnotherNodeClaimedDeletesItsRows()
    {
        var racing = new RacingStore();
        await using DecoyHost first = await DecoyHost.StartAsync(
            more: racing.Register
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );
        DecoyEntry planned = Assert.Single(
            await first.Provisioner.EnsureAccountsAsync(Placement, 1, default)
        );
        await second.Catalog.RefreshAsync(default);
        second.Clock.Advance(
            first.Options.ProvisionSpread + first.Options.RefreshInterval
        );

        racing.BeforeNextUpdate = () => second.Provisioner.RunDueAsync(default);
        await first.Provisioner.RetireAsync(planned.Id, default);

        Assert.Single(second.Writer.Created);
        Assert.Equal(
            second.Writer.Created.Single(),
            Assert.Single(first.Writer.Deleted)
        );
        await first.Catalog.RefreshAsync(default);
        Assert.Empty(first.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task PasswordsPassThePolicyAndTheCandidateChecks()
    {
        var check = new RefusingCandidateCheck(refusals: 2);
        await using DecoyHost host = await DecoyHost.StartAsync(
            options =>
            {
                options.Crackable = true;
                options.AllNodesConfirmed = true;
                options.ValidateCrackableAtStartup = false;
            },
            more: services =>
                services.AddSingleton<IPasswordCandidateCheck>(check)
        );

        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        host.Clock.Advance(
            host.Options.ProvisionSpread + host.Options.RefreshInterval
        );
        await host.Provisioner.RunDueAsync(default);

        Assert.Equal(3, check.Candidates.Count);
        Assert.Equal(1, await host.PasswordSetCountAsync());
        string accepted = check.Candidates.Last();
        Assert.True(accepted.Length >= 12);
        Assert.Equal(
            PasswordPolicyResult.Accepted,
            PasswordPolicyChecker.Measure(accepted, new PasswordPolicy(12, 128))
        );
    }

    [Fact]
    public async Task TenantDomainPlacementsRefusePublicMailDomainsAndNeedEveryNode()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(options =>
            options.AllNodesConfirmed = true
        );
        host.Persona.Mode = DecoyDomainMode.TenantDomain;

        host.Persona.DomainName = "GMail.com.";
        InvalidOperationException packaged =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
            );
        host.Persona.DomainName = "mail.customer.example.test";
        host.Persona.PublicDomains.Add("mail.customer.example.test");
        InvalidOperationException product =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync(Placement, 1, default)
            );
        host.Persona.PublicDomains.Clear();
        ImmutableArray<DecoyEntry> allowed =
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);

        Assert.Equal(DetectionErrors.DomainRefused, packaged.Message);
        Assert.Equal(DetectionErrors.DomainRefused, product.Message);
        Assert.EndsWith(
            "@mail.customer.example.test",
            Assert.Single(allowed).Login
        );

        await using DecoyHost unconfirmed = await DecoyHost.StartAsync();
        unconfirmed.Persona.Mode = DecoyDomainMode.TenantDomain;
        InvalidOperationException nodes =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                unconfirmed.Provisioner.EnsureAccountsAsync(
                    Placement,
                    1,
                    default
                )
            );
        Assert.Equal(DetectionErrors.NodesNotConfirmed, nodes.Message);
        Assert.Empty(unconfirmed.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task RetireRevokesIntentsThenDeletesTheRowsThenTheEntry()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry account = await host.CreateAccountAsync(Placement);
        PlantedCredential credential =
            await host.Provisioner.IssueCredentialAsync(
                Placement,
                CredentialKind.PersonalAccessToken,
                "build server",
                default
            );
        host.Log.Clear();

        await host.Provisioner.RetireAsync(account.Id, default);
        await host.Provisioner.RetireAsync(credential.EntryId, default);
        await host.Provisioner.RetireAsync(account.Id, default);

        Assert.Equal(
            [
                "revoke " + account.UserId,
                "delete " + account.UserId,
                "delete credential " + host.Writer.Credentials.Single().Id,
            ],
            host.Log
        );
        DecoyAccountSpec deleted = Assert.Single(host.Writer.Deleted);
        Assert.Equal(host.Writer.Created.Single(), deleted);
        Assert.Empty(host.Catalog.Snapshot.Entries);
        await using DecoyHost fresh = await DecoyHost.StartAsync(shared: host);
        Assert.Empty(fresh.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task RetireCountsAStoreWithoutRevocationAndContinues()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(
            revocation: false
        );
        DecoyEntry account = await host.CreateAccountAsync(Placement);
        using var recorder = new CounterRecorder(
            "fabricators.detection.retire_revocation_unsupported"
        );

        await host.Provisioner.RetireAsync(account.Id, default);

        Assert.Equal(1, recorder.Total);
        Assert.Single(host.Writer.Deleted);
        Assert.Empty(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task AFailedProductWriteRetiresTheDecoy()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        host.Writer.FailCreate = true;
        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        host.Clock.Advance(
            host.Options.ProvisionSpread + host.Options.RefreshInterval
        );

        await host.Provisioner.RunDueAsync(default);

        Assert.Empty(host.Catalog.Snapshot.Entries);
        Assert.Single(host.Writer.Deleted);
        Assert.Equal(0, await host.PasswordSetCountAsync());
    }

    [Fact]
    public async Task AnAccountLeftWithoutAPasswordIsRetiredAndPlannedAgain()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        host.Clock.Advance(
            host.Options.ProvisionSpread + host.Options.RefreshInterval
        );
        using (var stop = new CancellationTokenSource())
        {
            // The node stops after the product row, before the password.
            host.Writer.OnCreate = stop.Cancel;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                host.Provisioner.RunDueAsync(stop.Token)
            );
            host.Writer.OnCreate = null;
        }
        DecoyEntry orphan = Assert.Single(host.Catalog.Snapshot.Entries);
        Assert.Equal(DecoyProvisioner.CreatedGeneration, orphan.Generation);

        await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);
        Assert.Equal(
            orphan.Id,
            Assert.Single(host.Catalog.Snapshot.Entries).Id
        );
        host.Clock.Advance(TimeSpan.FromHours(2));
        ImmutableArray<DecoyEntry> replanned =
            await host.Provisioner.EnsureAccountsAsync(Placement, 1, default);

        Assert.Single(host.Writer.Deleted);
        DecoyEntry next = Assert.Single(replanned);
        Assert.NotEqual(orphan.Id, next.Id);
        Assert.Equal(DecoyProvisioner.PlannedGeneration, next.Generation);
    }

    [Fact]
    public async Task CredentialsArePlantedOnceWithAProductRowThatCannotAuthenticate()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(options =>
            options.MaxPerPlacement = 2
        );
        DecoyEntry owner = await host.CreateAccountAsync(Placement);

        PlantedCredential token = await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "deploy repository",
            default
        );
        PlantedCredential machine = await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.MachineClientSecret,
            "ci variables",
            default
        );

        DecoyEntry entry = host.Catalog.Snapshot.Find(token.EntryId)!;
        Assert.Equal(entry.PlantedSecret, token.Secret);
        Assert.StartsWith(
            "fpat_" + entry.CredentialSelector + ".",
            token.Secret
        );
        Assert.Equal("deploy repository", entry.Label);
        Assert.Equal(
            entry,
            host.Catalog.FindCredential(entry.CredentialSelector!)
        );
        Assert.Equal("[planted credential]", token.ToString());
        CredentialRecord row = host.Writer.Credentials.First();
        Assert.Equal(entry.CredentialSelector, row.Id);
        Assert.Equal(CredentialKind.PersonalAccessToken, row.Kind);
        Assert.NotEqual(AuthenticationRules.Hash(token.Secret), row.SecretHash);
        Assert.Equal(64, row.SecretHash.Length);
        Assert.Equal(
            new CredentialOwner(
                CredentialOwnerKind.User,
                "cloud",
                owner.UserId!
            ),
            row.Owner
        );
        Assert.Empty(row.Scopes);
        Assert.InRange(
            row.ExpiresAt,
            host.Clock.GetUtcNow().AddDays(30),
            host.Clock.GetUtcNow().AddDays(366)
        );
        CredentialRecord secret = host.Writer.Credentials.Last();
        Assert.Equal(CredentialOwnerKind.Workload, secret.Owner.Kind);
        Assert.StartsWith("fmcs_", machine.Secret);
        Assert.Equal(
            token.Secret,
            (
                await host.Provisioner.RedisplayCredentialAsync(
                    token.EntryId,
                    default
                )
            ).Secret
        );
        InvalidOperationException full =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.IssueCredentialAsync(
                    Placement,
                    CredentialKind.PersonalAccessToken,
                    "third",
                    default
                )
            );
        Assert.Equal(DetectionErrors.PlacementFull, full.Message);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            host.Provisioner.RedisplayCredentialAsync(owner.Id, default)
        );
    }

    [Fact]
    public async Task WithoutTheProductRowOptionNoCredentialRowIsWritten()
    {
        await using DecoyHost host = await DecoyHost.StartAsync(options =>
            options.CreateCredentialRow = false
        );

        await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "wiki page",
            default
        );

        Assert.Empty(host.Writer.Credentials);
        Assert.Single(host.Catalog.Snapshot.Entries);
    }

    [Fact]
    public async Task RekeyKeepsPlantedSecretsAndMovesEveryShardToTheCurrentKey()
    {
        await using DecoyHost old = await DecoyHost.StartAsync();
        PlantedCredential planted = await old.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "backup archive",
            default
        );
        DecoyEntry account = await old.CreateAccountAsync("tenant-b");
        await using DecoyHost rotated = await DecoyHost.StartAsync(
            options =>
            {
                options.Key = DetectionTestTime.Key(90);
                options.RetiredKeys = [DecoyHost.Key];
            },
            shared: old
        );

        InvalidOperationException early =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                rotated.Provisioner.RekeyAsync(default)
            );
        Assert.StartsWith(DetectionErrors.RegistryConflict, early.Message);
        rotated.Clock.Advance(rotated.Options.RefreshInterval);
        await rotated.Provisioner.RekeyAsync(default);

        Assert.True(
            rotated.Catalog.Snapshot.AllShardsUnder(rotated.Cipher.CurrentKeyId)
        );
        Assert.Equal(
            planted.Secret,
            (
                await rotated.Provisioner.RedisplayCredentialAsync(
                    planted.EntryId,
                    default
                )
            ).Secret
        );
        await using DecoyHost current = await DecoyHost.StartAsync(
            options => options.Key = DetectionTestTime.Key(90),
            shared: old
        );
        Assert.Equal(2, current.Catalog.Snapshot.Entries.Length);
        Assert.Equal(account, current.Catalog.Snapshot.Find(account.Id));
        Assert.Equal(
            planted.Secret,
            current
                .Catalog.FindCredential(
                    current
                        .Catalog.Snapshot.Find(planted.EntryId)!
                        .CredentialSelector!
                )!
                .PlantedSecret
        );
        Assert.All(current.Catalog.Snapshot.Shards, shard =>
            Assert.All(shard.Entries, entry =>
                Assert.Equal(
                    current.Cipher.ShardOf(entry.PlacementKey),
                    shard.ShardId
                )
            )
        );

        // A node still on the old key alone refuses to write over the
        // rekeyed shards.
        InvalidOperationException stale =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                old.Provisioner.IssueCredentialAsync(
                    Placement,
                    CredentialKind.PersonalAccessToken,
                    "stale node",
                    default
                )
            );
        Assert.StartsWith(DetectionErrors.RegistryConflict, stale.Message);
    }

    [Fact]
    public async Task AWriterRefusesAShardRolledBackBelowItsSnapshot()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        int shardId = host.Cipher.ShardOf(Placement);
        DecoyRegistryShardRecord before = await host.ShardAsync(shardId);
        await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.PersonalAccessToken,
            "first",
            default
        );
        await host.RestoreAsync(before);

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.IssueCredentialAsync(
                    Placement,
                    CredentialKind.PersonalAccessToken,
                    "second",
                    default
                )
            );

        Assert.StartsWith(DetectionErrors.RegistryConflict, refused.Message);
        Assert.Equal(before.Version, (await host.ShardAsync(shardId)).Version);
    }

    [Fact]
    public async Task TheExportOpensWithAnEscrowKeyAndHoldsEveryEntry()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        PlantedCredential planted = await host.Provisioner.IssueCredentialAsync(
            Placement,
            CredentialKind.MachineClientSecret,
            "object storage",
            default
        );
        await host.Provisioner.EnsureAccountsAsync("tenant-b", 2, default);
        using var output = new MemoryStream();

        await host.Provisioner.ExportRegistryAsync(output, default);

        ImmutableArray<DecoyEntry> entries = DecoyRegistryEscrow.Decrypt(
            output.ToArray(),
            host.Escrow
        );
        Assert.Equal(
            host.Catalog.Snapshot.Entries.OrderBy(entry => entry.Id),
            entries.OrderBy(entry => entry.Id)
        );
        Assert.Contains(entries, entry =>
            entry.PlantedSecret == planted.Secret
        );
        using var other = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        Assert.ThrowsAny<CryptographicException>(() =>
            DecoyRegistryEscrow.Decrypt(output.ToArray(), other)
        );
    }

    // The real store, with a hook that runs once before the next CAS, so a
    // test can let another node write in between.
    private sealed class RacingStore : IDecoyRegistryStore
    {
        private EfDecoyRegistryStore<DecoyHostContext>? _inner;
        private int _lost;

        public Func<Task>? BeforeNextUpdate { get; set; }

        public int Lost => Volatile.Read(ref _lost);

        public void Register(IServiceCollection services) =>
            services.AddSingleton<IDecoyRegistryStore>(provider =>
            {
                _inner = new EfDecoyRegistryStore<DecoyHostContext>(
                    provider.GetRequiredService<
                        IDbContextFactory<DecoyHostContext>
                    >(),
                    provider.GetRequiredService<IDecoyRegistryCipher>(),
                    provider.GetRequiredService<TimeProvider>()
                );
                return this;
            });

        public Task EnsureShardsAsync(CancellationToken cancellationToken) =>
            _inner!.EnsureShardsAsync(cancellationToken);

        public Task<ImmutableArray<long>> ReadVersionsAsync(
            CancellationToken cancellationToken
        ) => _inner!.ReadVersionsAsync(cancellationToken);

        public Task<ImmutableArray<RegistryShard>> ReadShardsAsync(
            IReadOnlyCollection<int> shardIds,
            CancellationToken cancellationToken
        ) => _inner!.ReadShardsAsync(shardIds, cancellationToken);

        public async Task<bool> TryUpdateAsync(
            RegistryShard shard,
            long expectedVersion,
            CancellationToken cancellationToken
        )
        {
            Func<Task>? hook = BeforeNextUpdate;
            BeforeNextUpdate = null;
            if (hook is not null)
            {
                await hook();
            }
            bool written = await _inner!.TryUpdateAsync(
                shard,
                expectedVersion,
                cancellationToken
            );
            if (!written)
            {
                Interlocked.Increment(ref _lost);
            }
            return written;
        }
    }

    private sealed class RefusingCandidateCheck(int refusals)
        : IPasswordCandidateCheck
    {
        public ConcurrentQueue<string> Candidates { get; } = new();

        public ValueTask<bool> IsAcceptableAsync(
            string candidate,
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        )
        {
            Candidates.Enqueue(candidate);
            return ValueTask.FromResult(Candidates.Count > refusals);
        }
    }

    private sealed class CounterRecorder : IDisposable
    {
        private readonly MeterListener _listener = new();
        private long _total;

        public CounterRecorder(string name)
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (
                    instrument.Meter.Name == "Fabricators.Detection"
                    && instrument.Name == name
                )
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (_, value, _, _) => Interlocked.Add(ref _total, value)
            );
            _listener.Start();
        }

        public long Total => Interlocked.Read(ref _total);

        public void Dispose() => _listener.Dispose();
    }
}

// One SQLite database with the password and registry tables, the real
// password services, product port doubles and AddFoundationDecoys with the
// signal writer marker set by hand (AddFoundationSecurityAlerts is another
// package's). Hosts created with shared use the same database, as nodes do.
internal sealed class DecoyHost : IAsyncDisposable
{
    public const string ActorKey = "svc:provisioning";

    public static readonly ImmutableArray<byte> Key = DetectionTestTime.Key(60);

    private static readonly ECDiffieHellman EscrowKey = ECDiffieHellman.Create(
        ECCurve.NamedCurves.nistP256
    );

    private readonly ServiceProvider _provider;
    private readonly bool _owner;

    private DecoyHost(
        string path,
        bool owner,
        Action<DecoyOptions>? configure,
        Action<IServiceCollection>? more,
        bool revocation,
        TestClock? clock,
        string? identityPath
    )
    {
        Path = path;
        _owner = owner;
        Clock = clock ?? DetectionTestTime.Clock();
        DbContextOptions<DecoyHostContext> options =
            new DbContextOptionsBuilder<DecoyHostContext>()
                .UseSqlite(
                    "Data Source=" + path + ";Pooling=False;Default Timeout=30"
                )
                .Options;
        Factory = new DecoyHostContextFactory(options);
        Intents = new RecordingIntentStore(Log, revocation);
        Writer = new RecordingDecoyWriter(Log);

        var services = new ServiceCollection();
        services.AddLogging(logging => logging.AddProvider(Logs));
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<IDbContextFactory<DecoyHostContext>>(Factory);
        services.AddSingleton<IAuthenticationStateProtector>(
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            )
        );
        services.AddSingleton<IPasswordHasher>(new Argon2idPasswordHasher());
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
        services.AddStrongAuthenticationStore<DecoyHostContext>();
        services.AddFoundationActionLimiter<DecoyHostContext>(value =>
            value.PartitionKey = [
                .. Enumerable.Range(1, 32).Select(i => (byte)i),
            ]
        );
        services.AddFoundationPasswordStore<DecoyHostContext>();
        services.AddFoundationPasswords(null);
        services.AddFoundationOneTimeIntents();
        services.AddSingleton<IOneTimeIntentStore>(Intents);
        services.AddSingleton<IDecoyAccountWriter>(Writer);
        services.AddSingleton<IDecoyPersonaSource>(Persona);
        services.AddSingleton<ISecuritySignalWriter>(Signals);
        more?.Invoke(services);
        DetectionRegistrationState.For(services).DetectionContext =
            typeof(DecoyHostContext);
        Action<DecoyOptions> decoys = value =>
        {
            value.Key = Key;
            value.EscrowRecipients =
            [
                EscrowKey.ExportSubjectPublicKeyInfoPem(),
            ];
            value.ProvisioningActorKey = ActorKey;
            configure?.Invoke(value);
        };
        if (identityPath is null)
        {
            services.AddFoundationDecoys<DecoyHostContext>(decoys);
        }
        else
        {
            // A separate identity context, over its own file or this one.
            services.AddSingleton<IDbContextFactory<PasswordContext>>(
                new PasswordContextFactory(
                    new DbContextOptionsBuilder<PasswordContext>()
                        .UseSqlite(
                            "Data Source=" + identityPath + ";Pooling=False"
                        )
                        .Options
                )
            );
            services.AddFoundationDecoys<PasswordContext>(decoys);
        }
        _provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true,
            }
        );
    }

    public string Path { get; }
    public TestClock Clock { get; }
    public DecoyHostContextFactory Factory { get; }
    public List<string> Log { get; } = [];
    public RecordingIntentStore Intents { get; }
    public RecordingDecoyWriter Writer { get; }
    public TestPersonaSource Persona { get; } = new();
    public TestResolver Resolver { get; } = new();
    public RecordingSignalWriter Signals { get; } = new();
    public RecordingLoggerProvider Logs { get; } = new();
    public IServiceProvider Services => _provider;
    public ECDiffieHellman Escrow => EscrowKey;
    public DecoyOptions Options =>
        _provider.GetRequiredService<IOptions<DecoyOptions>>().Value;
    public DecoyCatalog Catalog => _provider.GetRequiredService<DecoyCatalog>();
    public DecoyProvisioner Provisioner =>
        _provider.GetRequiredService<DecoyProvisioner>();
    public IDecoyRegistryCipher Cipher =>
        _provider.GetRequiredService<IDecoyRegistryCipher>();

    // Creates the database (first host only), then runs the decoy start
    // gates and the registry's first load, as host start does.
    public static async Task<DecoyHost> StartAsync(
        Action<DecoyOptions>? configure = null,
        Action<IServiceCollection>? more = null,
        bool revocation = true,
        DecoyHost? shared = null,
        string? identityPath = null
    )
    {
        var host = new DecoyHost(
            shared?.Path
                ?? System.IO.Path.Combine(
                    System.IO.Path.GetTempPath(),
                    "foundation-decoys-" + Guid.NewGuid().ToString("N") + ".db"
                ),
            shared is null,
            configure,
            more,
            revocation,
            shared is null ? null : new TestClock(shared.Clock.GetUtcNow()),
            identityPath
        );
        try
        {
            if (shared is null)
            {
                await using DecoyHostContext context =
                    host.Factory.CreateDbContext();
                await context.Database.EnsureCreatedAsync();
            }
            await host.StartDecoysAsync();
            return host;
        }
        catch
        {
            await host.DisposeAsync();
            throw;
        }
    }

    // The decoy start gates and the registry load, without the job's timer.
    public async Task StartDecoysAsync()
    {
        foreach (
            IHostedService service in _provider.GetServices<IHostedService>()
        )
        {
            if (service is not DecoyProvisioningJob)
            {
                await service.StartAsync(default);
            }
        }
    }

    // A planned account made due and created.
    public async Task<DecoyEntry> CreateAccountAsync(string placementKey)
    {
        int before = Catalog.Snapshot.EntriesOf(placementKey).Length;
        ImmutableArray<DecoyEntry> planned =
            await Provisioner.EnsureAccountsAsync(
                placementKey,
                before + 1,
                default
            );
        DecoyEntry entry = planned.Single(entry =>
            entry.Generation == DecoyProvisioner.PlannedGeneration
        );
        Clock.Advance(entry.CreatedAt - Clock.GetUtcNow());
        await Provisioner.RunDueAsync(default);
        return Catalog.Snapshot.Find(entry.Id)!;
    }

    public async Task<List<AuthenticationAuditRecord>> AuditAsync(string code)
    {
        await using DecoyHostContext context = Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .Where(row => row.EventCode == code)
            .ToListAsync();
    }

    public async Task<int> PasswordSetCountAsync() =>
        (await AuditAsync("Authentication.PasswordSet")).Count;

    public async Task<DecoyRegistryShardRecord> ShardAsync(int shardId)
    {
        await using DecoyHostContext context = Factory.CreateDbContext();
        return await context
            .Set<DecoyRegistryShardRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.ShardId == shardId);
    }

    // Puts an earlier copy of a shard row back, as a database restore would.
    public async Task RestoreAsync(DecoyRegistryShardRecord row)
    {
        await using DecoyHostContext context = Factory.CreateDbContext();
        await context
            .Set<DecoyRegistryShardRecord>()
            .Where(stored => stored.ShardId == row.ShardId)
            .ExecuteUpdateAsync(update =>
                update
                    .SetProperty(stored => stored.KeyId, row.KeyId)
                    .SetProperty(stored => stored.Ciphertext, row.Ciphertext)
                    .SetProperty(stored => stored.Version, row.Version)
            );
    }

    public async ValueTask DisposeAsync()
    {
        await _provider.DisposeAsync();
        if (_owner)
        {
            File.Delete(Path);
        }
    }
}

internal sealed class DecoyHostContext(
    DbContextOptions<DecoyHostContext> options
) : DbContext(options)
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
        modelBuilder.AddFoundationDecoyRegistryTable();
    }
}

internal sealed class DecoyHostContextFactory(
    DbContextOptions<DecoyHostContext> options
) : IDbContextFactory<DecoyHostContext>
{
    public DecoyHostContext CreateDbContext() => new(options);
}

// Records what the product port is asked to do, in order.
internal sealed class RecordingDecoyWriter(List<string> log)
    : IDecoyAccountWriter
{
    public ConcurrentQueue<DecoyAccountSpec> Created { get; } = new();
    public ConcurrentQueue<DecoyAccountSpec> Deleted { get; } = new();
    public ConcurrentQueue<CredentialRecord> Credentials { get; } = new();
    public bool FailCreate { get; set; }
    public Action? OnCreate { get; set; }

    public string FormatUserId(
        ReadOnlySpan<byte> seed,
        DateTimeOffset createdAt
    ) => new Guid(seed[..16]).ToString("N");

    public Task CreateAsync(
        DecoyAccountSpec spec,
        CancellationToken cancellationToken
    )
    {
        if (FailCreate)
        {
            throw new InvalidOperationException("Product write failed.");
        }
        Created.Enqueue(spec);
        OnCreate?.Invoke();
        return Task.CompletedTask;
    }

    public Task DeleteAsync(
        DecoyAccountSpec spec,
        CancellationToken cancellationToken
    )
    {
        lock (log)
        {
            log.Add("delete " + spec.Subject.UserId);
        }
        Deleted.Enqueue(spec);
        return Task.CompletedTask;
    }

    public Task CreateCredentialAsync(
        CredentialRecord record,
        CancellationToken cancellationToken
    )
    {
        Credentials.Enqueue(record);
        return Task.CompletedTask;
    }

    public Task DeleteCredentialAsync(
        string selector,
        CancellationToken cancellationToken
    )
    {
        lock (log)
        {
            log.Add("delete credential " + selector);
        }
        return Task.CompletedTask;
    }
}

// A persona from the seed: names from its first bytes and a two digit
// suffix in the local part.
internal sealed class TestPersonaSource : IDecoyPersonaSource
{
    private static readonly string[] Given =
    [
        "anna",
        "marco",
        "giulia",
        "luca",
    ];
    private static readonly string[] Family =
    [
        "rossi",
        "bianchi",
        "ferrari",
        "russo",
    ];

    public string DomainName { get; set; } = "decoys.example.test";
    public DecoyDomainMode? Mode { get; set; }
    public HashSet<string> PublicDomains { get; } =
        new(StringComparer.OrdinalIgnoreCase);

    public DecoyPersona Create(ReadOnlySpan<byte> seed, string placementKey)
    {
        string given = Given[seed[0] % Given.Length];
        string family = Family[seed[1] % Family.Length];
        return new(given, family, given + "." + family + (10 + seed[2] % 90));
    }

    public string Domain(
        ReadOnlySpan<byte> seed,
        string placementKey,
        DecoyDomainMode mode
    ) => DomainName;

    public bool IsPublicMailDomain(string domain) =>
        PublicDomains.Contains(domain);

    public DecoyDomainMode? ModeFor(string placementKey) => Mode;
}

internal sealed class RecordingIntentStore(List<string> log, bool revocation)
    : IOneTimeIntentStore
{
    public Task AddAsync(
        OneTimeIntent intent,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;

    public Task<OneTimeIntent?> FindAsync(
        Guid id,
        CancellationToken cancellationToken
    ) => Task.FromResult<OneTimeIntent?>(null);

    public Task<bool> TryConsumeAsync(
        Guid id,
        string tokenHash,
        string purpose,
        long credentialVersion,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => Task.FromResult(false);

    public Task<bool> TryFinishAsync(
        Guid id,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => Task.FromResult(false);

    public Task<int> PurgeAsync(
        DateTimeOffset expiredBefore,
        CancellationToken cancellationToken
    ) => Task.FromResult(0);

    public Task<int> RevokeForSubjectAsync(
        AuthenticationSubject subject,
        string? purpose,
        CancellationToken cancellationToken
    )
    {
        if (!revocation)
        {
            throw new NotSupportedException("No revocation.");
        }
        lock (log)
        {
            log.Add(
                "revoke "
                    + subject.UserId
                    + (purpose is null ? "" : " " + purpose)
            );
        }
        return Task.FromResult(0);
    }
}

internal sealed class RecordingLoggerProvider : ILoggerProvider
{
    public ConcurrentQueue<(
        LogLevel Level,
        string Category,
        string Message
    )> Entries { get; } = new();

    public ILogger CreateLogger(string categoryName) =>
        new Logger(this, categoryName);

    public void Dispose() { }

    private sealed class Logger(RecordingLoggerProvider owner, string category)
        : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) =>
            owner.Entries.Enqueue(
                (logLevel, category, formatter(state, exception))
            );
    }
}
