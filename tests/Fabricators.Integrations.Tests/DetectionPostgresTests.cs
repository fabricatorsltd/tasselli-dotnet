using System.Collections.Immutable;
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
using Npgsql;
using Xunit.Abstractions;

namespace Fabricators.Integrations.Tests;

// The concurrency reference of the detection stores (design 10.3): the
// scenarios of DetectionProviderTests on a real PostgreSQL server, plus two
// provisioner nodes racing the shard CAS. Run by `scripts/verify.sh postgres`.
[Collection(DecoyRegistryCollection.Name)]
public sealed class DetectionPostgresTests(ITestOutputHelper output)
{
    private const string Placement = "tenant-pg";

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionAtMaxPerPlacement16FiltersAllThreeKeyTypes()
    {
        await ProviderScenarios.PlacementExclusionAsync(
            DetectionProvider.Postgres,
            16
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionAtMaxPerPlacement64FiltersAllThreeKeyTypes()
    {
        await ProviderScenarios.PlacementExclusionAsync(
            DetectionProvider.Postgres,
            64
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionAtMaxGlobalExclusion1000FiltersAllThreeKeyTypes()
    {
        await ProviderScenarios.GlobalExclusionAsync(
            DetectionProvider.Postgres,
            1_000
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionAtMaxGlobalExclusion1500FiltersAllThreeKeyTypes()
    {
        await ProviderScenarios.GlobalExclusionAsync(
            DetectionProvider.Postgres,
            1_500
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionSendsOneArrayParameterPerList()
    {
        await ProviderScenarios.ExclusionParameterCountsAsync(
            DetectionProvider.Postgres
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionQueryAcceptsTheImmutableArrayInline()
    {
        await ProviderScenarios.InlineImmutableArrayAsync(
            DetectionProvider.Postgres
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresTwoDispatchersNeverDeliverARowTwice()
    {
        await ProviderScenarios.TwoDispatchersAsync(
            DetectionProvider.Postgres,
            output.WriteLine
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresALostClaimRaceChangesNothing()
    {
        await ProviderScenarios.ClaimRaceAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresSeverityCountersKeepCriticalAdmittedUnderALowFloodAcrossTwoStores()
    {
        await ProviderScenarios.FloodAsync(
            DetectionProvider.Postgres,
            output.WriteLine
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresSourceAndPlacementCapsHoldAcrossTwoFlushingStores()
    {
        await ProviderScenarios.CapsAsync(
            DetectionProvider.Postgres,
            output.WriteLine
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresCriticalIsFlushedBeforeALowBacklog()
    {
        await ProviderScenarios.CriticalFirstAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresConcurrentFlushesCountEveryHitOnTheSameMarkers()
    {
        await ProviderScenarios.MarkerHitsAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresRetentionPurgesBeyondOneBatchOfKeys()
    {
        await ProviderScenarios.RetentionAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresErasureWorksAcrossTagChunks()
    {
        await ProviderScenarios.ErasureAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresRegistryCasLetsExactlyOneWriterWin()
    {
        await ProviderScenarios.RegistryCasAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresSweepReadsKeysInChunksOfAThousand()
    {
        await ProviderScenarios.SweepChunksAsync(DetectionProvider.Postgres);
    }

    // Two nodes of one registry database provision the same placement at the
    // same moment: the shard CAS lets each decoy be claimed once, so the
    // placement holds exactly what was asked and every product row and
    // PasswordSet row is written once.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresTwoProvisionersNeverCreateADecoyTwice()
    {
        await using PostgresDecoyNode first =
            await PostgresDecoyNode.StartAsync();
        await using PostgresDecoyNode second =
            await PostgresDecoyNode.StartAsync(first);

        var gate = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task[] races =
        [
            Task.Run(async () =>
            {
                await gate.Task;
                await first.Provisioner.EnsureAccountsAsync(
                    Placement,
                    3,
                    default
                );
            }),
            Task.Run(async () =>
            {
                await gate.Task;
                await second.Provisioner.EnsureAccountsAsync(
                    Placement,
                    3,
                    default
                );
            }),
        ];
        gate.SetResult();
        await Task.WhenAll(races);
        await second.Catalog.RefreshAsync(default);
        Assert.Equal(3, second.Catalog.Snapshot.EntriesOf(Placement).Length);

        await first.RunAllDueAsync(second);

        Assert.Equal(
            3,
            first.Writer.Created.Count + second.Writer.Created.Count
        );
        Assert.Equal(3, await first.PasswordSetCountAsync());
        output.WriteLine(
            $"Postgres: {first.Writer.Created.Count} rows created by the first node, {second.Writer.Created.Count} by the second."
        );
    }

    // Both nodes plan more decoys for several placements at once, so some
    // placements share a shard: no placement exceeds its count and the
    // shards open under their stored versions on a third, fresh node.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresProvisionersAcrossPlacementsLeaveOneConsistentRegistry()
    {
        await using PostgresDecoyNode first =
            await PostgresDecoyNode.StartAsync();
        await using PostgresDecoyNode second =
            await PostgresDecoyNode.StartAsync(first);
        string[] placements =
        [
            .. Enumerable.Range(0, 12).Select(index => "tenant-" + index),
        ];

        await Task.WhenAll(
            placements.SelectMany(placement =>
                new[]
                {
                    Task.Run(() =>
                        first.Provisioner.EnsureAccountsAsync(
                            placement,
                            2,
                            default
                        )
                    ),
                    Task.Run(() =>
                        second.Provisioner.EnsureAccountsAsync(
                            placement,
                            2,
                            default
                        )
                    ),
                }
            )
        );

        await using PostgresDecoyNode third =
            await PostgresDecoyNode.StartAsync(first);
        await third.Catalog.RefreshAsync(default);
        foreach (string placement in placements)
        {
            Assert.Equal(2, third.Catalog.Snapshot.EntriesOf(placement).Length);
        }
        Assert.Equal(24, third.Catalog.Snapshot.Entries.Length);
    }
}

// A decoy node over PostgreSQL: the real registry store, catalog,
// provisioner and password service, as DecoyHost builds them on SQLite.
internal sealed class PostgresDecoyNode : IAsyncDisposable
{
    private const string ActorKey = "svc:provisioning";

    private static readonly ImmutableArray<byte> Key = DetectionTestTime.Key(
        60
    );

    private static readonly System.Security.Cryptography.ECDiffieHellman Escrow =
        System.Security.Cryptography.ECDiffieHellman.Create(
            System.Security.Cryptography.ECCurve.NamedCurves.nistP256
        );

    private readonly ServiceProvider _provider;
    private readonly string? _database;
    private readonly DbContextOptions<DecoyHostContext> _options;

    private PostgresDecoyNode(
        DbContextOptions<DecoyHostContext> options,
        string? database,
        PostgresDecoyNode? shared
    )
    {
        _options = options;
        _database = database;
        Clock = shared is null
            ? DetectionTestTime.Clock()
            : new TestClock(shared.Clock.GetUtcNow());
        Factory = new DecoyHostContextFactory(options);
        var log = new List<string>();
        Writer = new RecordingDecoyWriter(log, Clock);
        Protector = shared?.Protector
            ?? new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            );

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<IDbContextFactory<DecoyHostContext>>(Factory);
        services.AddSingleton(Protector);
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
        services.AddSingleton<IAuthenticationAccountResolver>(
            new TestResolver()
        );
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
        services.AddSingleton<IOneTimeIntentStore>(
            new RecordingIntentStore(log, true)
        );
        services.AddSingleton<IDecoyAccountWriter>(Writer);
        services.AddSingleton<IDecoyPersonaSource>(new TestPersonaSource());
        services.AddSingleton<ISecuritySignalWriter>(
            new RecordingSignalWriter()
        );
        services.AddFoundationSecurityAlerts<DecoyHostContext>(value =>
            value.Key = DetectionTestTime.Key(20)
        );
        services.AddFoundationDecoys<DecoyHostContext>(value =>
        {
            value.Key = Key;
            value.EscrowRecipients = [Escrow.ExportSubjectPublicKeyInfoPem()];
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

    public TestClock Clock { get; }

    public DecoyHostContextFactory Factory { get; }

    public RecordingDecoyWriter Writer { get; }

    public IAuthenticationStateProtector Protector { get; }

    public DecoyCatalog Catalog => _provider.GetRequiredService<DecoyCatalog>();

    public DecoyProvisioner Provisioner =>
        _provider.GetRequiredService<DecoyProvisioner>();

    // Creates the database (first node only), then runs the decoy start gates
    // and the registry's first load, as host start does.
    public static async Task<PostgresDecoyNode> StartAsync(
        PostgresDecoyNode? shared = null
    )
    {
        string? database = null;
        DbContextOptions<DecoyHostContext> options;
        if (shared is null)
        {
            database = "foundation_decoys_" + Guid.NewGuid().ToString("N");
            options = new DbContextOptionsBuilder<DecoyHostContext>()
                .UseNpgsql(
                    new NpgsqlConnectionStringBuilder(
                        Environment.GetEnvironmentVariable(
                            "FOUNDATION_TEST_POSTGRES"
                        )!
                    )
                    {
                        Database = database,
                        Pooling = false,
                    }.ConnectionString
                )
                .Options;
        }
        else
        {
            options = shared._options;
        }
        var node = new PostgresDecoyNode(options, database, shared);
        try
        {
            if (shared is null)
            {
                await using DecoyHostContext context =
                    node.Factory.CreateDbContext();
                await context.Database.EnsureCreatedAsync();
            }
            foreach (
                IHostedService service in node._provider.GetServices<IHostedService>()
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
            return node;
        }
        catch
        {
            await node.DisposeAsync();
            throw;
        }
    }

    // Moves the clock to each planned time in turn and runs the job's pass
    // there, on this node and on the others.
    public async Task RunAllDueAsync(params PostgresDecoyNode[] others)
    {
        for (int pass = 0; pass < 64; pass++)
        {
            await Catalog.RefreshAsync(default);
            foreach (PostgresDecoyNode other in others)
            {
                await other.Catalog.RefreshAsync(default);
            }
            if (Provisioner.NextDue() is not { } due)
            {
                return;
            }
            AdvanceTo(due);
            foreach (PostgresDecoyNode other in others)
            {
                other.AdvanceTo(due);
            }
            await Task.WhenAll([
                Provisioner.RunDueAsync(default),
                .. others.Select(other =>
                    other.Provisioner.RunDueAsync(default)
                ),
            ]);
        }
        throw new InvalidOperationException("Provisioning did not settle.");
    }

    public void AdvanceTo(DateTimeOffset instant)
    {
        if (instant > Clock.GetUtcNow())
        {
            Clock.Advance(instant - Clock.GetUtcNow());
        }
    }

    public async Task<int> PasswordSetCountAsync()
    {
        await using DecoyHostContext context = Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == "Authentication.PasswordSet");
    }

    public async ValueTask DisposeAsync()
    {
        await _provider.DisposeAsync();
        if (_database is not null)
        {
            await using DecoyHostContext context = Factory.CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
    }
}
