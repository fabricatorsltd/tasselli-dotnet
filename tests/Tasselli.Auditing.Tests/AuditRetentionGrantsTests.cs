using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// Runs the documented PostgreSQL grants script, then writes, seals and
// retires a chain with each principal on its own role: the script must be
// enough for retention and must not let retention or the application
// rewrite history.
public sealed class AuditRetentionGrantsTests
{
    [PostgresFact, Trait("Category", "Postgres")]
    [SuppressMessage(
        "Security",
        "CA2100",
        Justification = "The documented script and generated role names; tests may run SQL."
    )]
    public async Task PostgresGrantsScriptRunsAndRetentionWorksUnderItsRoles()
    {
        // The script under test is the PostgreSQL one.
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        string suffix = Guid.NewGuid().ToString("N")[..12];
        string database = TestServer.NewDatabase("grants");
        string owner = TestServer.ConnectionString(database, pooling: false);
        string[] roles =
        [
            "audit_app_" + suffix,
            "audit_sealer_" + suffix,
            "audit_retention_" + suffix,
        ];
        await using (
            GrantsContext context = new RoleFactory(owner).CreateDbContext()
        )
        {
            await context.Database.EnsureCreatedAsync();
        }
        try
        {
            string script = Script()
                .Replace("audit_app", roles[0], StringComparison.Ordinal)
                .Replace("audit_sealer", roles[1], StringComparison.Ordinal)
                .Replace("audit_retention", roles[2], StringComparison.Ordinal);
            await using (var connection = new NpgsqlConnection(owner))
            {
                await connection.OpenAsync();
                await using NpgsqlCommand command = connection.CreateCommand();
                command.CommandText = script;
                await command.ExecuteNonQueryAsync();
            }
            await RetireUnderRolesAsync(owner, roles);
        }
        finally
        {
            await using var cleanup = new NpgsqlConnection(
                TestServer.ConnectionString("postgres", pooling: false)
            );
            await cleanup.OpenAsync();
            await using NpgsqlCommand drop = cleanup.CreateCommand();
            drop.CommandText =
                "DROP DATABASE IF EXISTS \""
                + database
                + "\" WITH (FORCE); "
                + string.Join(
                    " ",
                    roles.Select(role => "DROP ROLE IF EXISTS " + role + ";")
                );
            await drop.ExecuteNonQueryAsync();
        }
    }

    [PostgresFact, Trait("Category", "Postgres")]
    [SuppressMessage(
        "Security",
        "CA2100",
        Justification = "The documented scripts and generated role names; tests may run SQL."
    )]
    public async Task PostgresRowLevelSecurityScriptKeepsSealingAndMaintenanceWorking()
    {
        // The scripts under test are the PostgreSQL ones.
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        string suffix = Guid.NewGuid().ToString("N")[..12];
        string database = TestServer.NewDatabase("rls");
        string owner = TestServer.ConnectionString(database, pooling: false);
        string[] roles =
        [
            "audit_app_" + suffix,
            "audit_sealer_" + suffix,
            "audit_retention_" + suffix,
            "audit_maintenance_" + suffix,
            "audit_status_" + suffix,
        ];
        await using (
            GrantsContext context = new RoleFactory(owner).CreateDbContext()
        )
        {
            await context.Database.EnsureCreatedAsync();
        }
        try
        {
            string script = (
                Script()
                + "\n"
                + RowLevelSecurityScript(
                    "PostgreSQL row-level security for the audit tables."
                )
            )
                .Replace("audit_app", roles[0], StringComparison.Ordinal)
                .Replace("audit_sealer", roles[1], StringComparison.Ordinal)
                .Replace("audit_retention", roles[2], StringComparison.Ordinal)
                .Replace(
                    "audit_maintenance",
                    roles[3],
                    StringComparison.Ordinal
                )
                .Replace("audit_status", roles[4], StringComparison.Ordinal);
            await using (var connection = new NpgsqlConnection(owner))
            {
                await connection.OpenAsync();
                await using NpgsqlCommand command = connection.CreateCommand();
                command.CommandText = script;
                await command.ExecuteNonQueryAsync();
            }
            await SealAndMaintainUnderPoliciesAsync(owner, roles);
        }
        finally
        {
            await using var cleanup = new NpgsqlConnection(
                TestServer.ConnectionString("postgres", pooling: false)
            );
            await cleanup.OpenAsync();
            await using NpgsqlCommand drop = cleanup.CreateCommand();
            drop.CommandText =
                "DROP DATABASE IF EXISTS \""
                + database
                + "\" WITH (FORCE); "
                + string.Join(
                    " ",
                    roles.Select(role => "DROP ROLE IF EXISTS " + role + ";")
                );
            await drop.ExecuteNonQueryAsync();
        }
    }

    private static async Task RetireUnderRolesAsync(
        string owner,
        string[] roles
    )
    {
        RoleFactory As(string role) =>
            new(
                new NpgsqlConnectionStringBuilder(owner)
                {
                    Options = "-c role=" + role,
                }.ConnectionString
            );
        RoleFactory app = As(roles[0]);
        RoleFactory sealer = As(roles[1]);
        RoleFactory retention = As(roles[2]);
        var clock = new TestClock(AuditFixture.Start);
        using var signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        var retentionSigning = new AuditCheckpointSigningOptions
        {
            Keys = [new("r1", AuditFixture.Pem())],
        };
        using var retentionKeys = new PemAuditCheckpointSigner(
            retentionSigning
        );
        const string chain = "Records:default";
        var records = new AuditChainSealer(
            new AuditSealerSettings
            {
                CheckpointEvery = 3,
                CheckpointInterval = TimeSpan.FromDays(10_000),
            },
            signer,
            [],
            clock
        );
        var sealerSource = new EfRecordsChainSource<GrantsContext>(sealer);
        for (int index = 0; index < 5; index++)
        {
            await using (GrantsContext context = app.CreateDbContext())
            {
                var entry = new AuditEntryRecord
                {
                    Id = Guid.CreateVersion7(),
                    ChainId = chain,
                    RecordedUtcTicks = clock.GetUtcNow().UtcTicks,
                    Stream = AuditStream.Records,
                    Action = AuditAction.Created,
                    EntityType = "batch",
                    EntityKey =
                        "[\"b-"
                        + index.ToString(CultureInfo.InvariantCulture)
                        + "\"]",
                    PerformedByKey = "staff-1",
                    ActorKind = AuditActorKind.User,
                    TransactionId = Guid.NewGuid(),
                    PayloadVersion = 1,
                    Payload = "[]",
                };
                entry.ContentHash = entry.ToContent().ComputeHash();
                context.AddRange(
                    entry,
                    new AuditPendingRecord
                    {
                        EntryId = entry.Id,
                        ChainId = chain,
                        RecordedUtcTicks = entry.RecordedUtcTicks,
                    }
                );
                await context.SaveChangesAsync();
            }
            await records.SealAsync(sealerSource, chain, "sealer", default);
            clock.Advance(TimeSpan.FromHours(1));
        }
        clock.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));

        var accessSealer = new AuditChainSealer(
            new AuditSealerSettings(),
            signer,
            [],
            clock
        );
        var accessForSealer = new EfAccessChainSource<GrantsContext>(sealer);
        var recorder = new SealingRecorder(
            new EfAuditInspectionRecorder<GrantsContext>(
                app,
                new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                ),
                clock
            ),
            _ =>
                accessSealer.SealAsync(
                    accessForSealer,
                    "Access:default",
                    "access-sealer",
                    default
                )
        );
        using var retentionService = new AuditRetention(
            Microsoft.Extensions.Options.Options.Create(
                new AuditRetentionOptions
                {
                    Signing = retentionSigning,
                    Classes = new(StringComparer.Ordinal)
                    {
                        [""] = AuditRetentionFixture.Year,
                    },
                    CheckpointKeys = signer.PublicKeys,
                    AttestationTimeout = TimeSpan.FromSeconds(5),
                    AttestationPollInterval = TimeSpan.FromMilliseconds(20),
                }
            ),
            new SingleTenantDatabaseRouter<GrantsContext>(
                app,
                sealer,
                retention,
                NullLogger.Instance
            ),
            [new EfAccessChainSource<GrantsContext>(app)],
            [recorder],
            clock,
            NullLogger<AuditRetention>.Instance
        );

        AuditRetentionResult result = await retentionService.RetireAsync();

        Assert.Equal(1, result.ChainsRetired);
        Assert.Equal(0, result.ChainsRefused);
        var appSource = new EfRecordsChainSource<GrantsContext>(app);
        AuditRetirement origin = (
            await appSource.ReadOriginAsync(chain, default)
        )!;
        Assert.Equal(4, origin.ThroughSequence);
        AuditVerificationReport report = await new AuditChainVerifier(
            [],
            clock
        ).VerifySourceAsync(
            appSource,
            chain,
            signer.PublicKeys,
            new AuditVerificationOptions
            {
                RetentionKeys = retentionKeys.PublicKeys,
                MinimumRetention =
                    System.Collections.Immutable.ImmutableDictionary<
                        string,
                        TimeSpan
                    >.Empty.Add("", AuditRetentionFixture.Year),
                AccessSource = new EfAccessChainSource<GrantsContext>(app),
            }
        );
        AuditFixture.Consistent(report);
        Assert.Equal(4, report.RetiredThrough);
        Assert.Equal(1, report.EntriesChecked);

        // What the script must not allow.
        await Denied(retention, context =>
            context
                .Set<AuditEntryRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.EntityType, "forged")
                )
        );
        await Denied(retention, context =>
            context
                .Set<AuditSealRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.SealedUtcTicks, 1L)
                )
        );
        await Denied(retention, context =>
            context
                .Set<AuditChainHeadRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Sequence, 0L)
                )
        );
        await Denied(retention, async context =>
        {
            context.Add(
                new AuditCheckpointRecord
                {
                    Id = Guid.NewGuid(),
                    ChainId = chain,
                    Sequence = 99,
                    ChainHash = new string('a', 64),
                    KeyId = "k1",
                    Algorithm = "ES256",
                    Signature = "x",
                }
            );
            return await context.SaveChangesAsync();
        });
        await Denied(retention, context =>
            context.Set<AccessSealRecord>().ExecuteDeleteAsync()
        );
        await Denied(retention, context =>
            context
                .Set<AuditRetirementRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.RetiredUtcTicks, 1L)
                )
        );
        await Denied(app, context =>
            context.Set<AuditEntryRecord>().ExecuteDeleteAsync()
        );
        await Denied(app, context =>
            context.Set<AuditRetirementRecord>().ExecuteDeleteAsync()
        );
        await Denied(sealer, context =>
            context.Set<AuditSealRecord>().ExecuteDeleteAsync()
        );
        await Denied(retention, context => Insert(
                context,
                new AccessSealRecord
                {
                    AuditId = Guid.NewGuid(),
                    ChainId = "Access:default",
                    Sequence = 99,
                    PreviousHash = new string('a', 64),
                    ContentHash = new string('a', 64),
                    ChainHash = new string('a', 64),
                    Status = AuditSealStatus.Sealed,
                }
            ));
        await Denied(retention, context => Insert(
                context,
                new AuditSealRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = chain,
                    Sequence = 99,
                    PreviousHash = new string('a', 64),
                    ContentHash = new string('a', 64),
                    ChainHash = new string('a', 64),
                    Status = AuditSealStatus.Sealed,
                }
            ));
        await Denied(retention, context =>
            context.Set<AuditRetirementRecord>().ExecuteDeleteAsync()
        );
        foreach (RoleFactory writer in new[] { app, sealer })
        {
            await Denied(writer, context => Insert(
                    context,
                    new AuditRetirementRecord
                    {
                        Id = Guid.NewGuid(),
                        ChainId = chain,
                        ThroughSequence = 5,
                        ThroughChainHash = new string('a', 64),
                        KeyId = "r1",
                        Algorithm = "ES256",
                        Signature = "x",
                    }
                ));
        }
    }

    private static async Task SealAndMaintainUnderPoliciesAsync(
        string owner,
        string[] roles
    )
    {
        RoleFactory As(string role, string? tenant = null) =>
            new(
                new NpgsqlConnectionStringBuilder(owner)
                {
                    Options =
                        "-c role="
                        + role
                        + (tenant is null ? "" : " -c app.tenant=" + tenant),
                }.ConnectionString
            );
        RoleFactory app = As(roles[0]);
        RoleFactory sealer = As(roles[1]);
        RoleFactory retention = As(roles[2]);
        RoleFactory maintenance = As(roles[3]);
        var clock = new TestClock(AuditFixture.Start);
        using var signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        var records = new AuditChainSealer(
            new AuditSealerSettings
            {
                CheckpointEvery = 3,
                CheckpointInterval = TimeSpan.FromDays(10_000),
            },
            signer,
            [],
            clock
        );
        var sealerSource = new EfRecordsChainSource<GrantsContext>(sealer);

        // The exact match: acme sees and writes Records:acme only, not the
        // partition acme.eu of another tenant, nor Records:acmex.
        await WriteAsync(app, "acme", "Records:acme", clock, pending: true);
        await WriteAsync(
            app,
            "acme.eu",
            "Records:acme.eu",
            clock,
            pending: true
        );
        Assert.Equal(
            "Records:acme",
            Assert.Single(
                await ChainsAsync(app, "acme", context =>
                    context.Set<AuditEntryRecord>().Select(row => row.ChainId)
                )
            )
        );
        Assert.Equal(
            "Records:acme",
            Assert.Single(
                await ChainsAsync(app, "acme", context =>
                    context.Set<AuditPendingRecord>().Select(row => row.ChainId)
                )
            )
        );
        await RefusedByPolicy(() =>
            WriteAsync(app, "acme", "Records:acme.eu", clock, pending: true)
        );
        await RefusedByPolicy(() =>
            WriteAsync(app, "acme", "Records:acmex", clock, pending: true)
        );

        // No tenant set: nothing visible and nothing written.
        Assert.Empty(
            await ChainsAsync(app, null, context =>
                context.Set<AuditEntryRecord>().Select(row => row.ChainId)
            )
        );
        Assert.Empty(
            await ChainsAsync(app, null, context =>
                context.Set<AuditPendingRecord>().Select(row => row.ChainId)
            )
        );
        await RefusedByPolicy(() =>
            WriteAsync(app, null, "Records:acme", clock, pending: true)
        );

        // The retention class variant, with company partitions as tenants.
        await RunAsync(
            owner,
            RowLevelSecurityScript("The retention class variant.")
        );
        const string t1 = "s0.c-acme";
        const string t2 = "s0.c-beta";
        string own = "Records:" + t1;
        string ownClass = "Records:" + t1 + ".r2";
        string other = "Records:" + t2;
        await WriteAsync(app, t1, ownClass, clock, pending: true);
        await WriteAsync(app, t2, other, clock, pending: true);
        Assert.Equal(
            ownClass,
            Assert.Single(
                await ChainsAsync(app, t1, context =>
                    context.Set<AuditPendingRecord>().Select(row => row.ChainId)
                )
            )
        );
        await RefusedByPolicy(() =>
            WriteAsync(app, t1, other, clock, pending: true)
        );
        await RefusedByPolicy(() =>
            WriteAsync(app, t1, "Records:s0.c-acmex", clock, pending: true)
        );

        // The sealer sees and seals every tenant's chain.
        string[] pendingChains =
        [
            "Records:acme",
            "Records:acme.eu",
            ownClass,
            other,
        ];
        Assert.Equal(
            pendingChains.Order(StringComparer.Ordinal),
            (await sealerSource.ListPendingChainsAsync(100, default)).Order(
                StringComparer.Ordinal
            )
        );
        foreach (string chain in pendingChains)
        {
            Assert.Equal(
                1,
                await records.SealAsync(sealerSource, chain, "sealer", default)
            );
        }
        // The chain retention retires below, written and sealed as the
        // grants test does.
        for (int index = 0; index < 5; index++)
        {
            await WriteAsync(app, t1, own, clock, pending: true);
            Assert.Equal(
                1,
                await records.SealAsync(sealerSource, own, "sealer", default)
            );
            clock.Advance(TimeSpan.FromHours(1));
        }

        // The application with t1 set reads t1's seals and heads only.
        string[] ownChains = [own, ownClass];
        Assert.Equal(
            ownChains.Order(StringComparer.Ordinal),
            (
                await ChainsAsync(app, t1, context =>
                    context.Set<AuditSealRecord>().Select(row => row.ChainId)
                )
            )
                .Distinct()
                .Order(StringComparer.Ordinal)
        );
        Assert.Equal(
            ownChains.Order(StringComparer.Ordinal),
            (
                await ChainsAsync(app, t1, context =>
                    context
                        .Set<AuditChainHeadRecord>()
                        .Select(row => row.ChainId)
                )
            ).Order(StringComparer.Ordinal)
        );

        // Entries without a pending row in both tenants: the orphan scan on
        // the maintenance factory sees both, the application's sees none.
        await WriteAsync(app, t1, ownClass, clock, pending: false);
        await WriteAsync(app, t2, other, clock, pending: false);
        clock.Advance(TimeSpan.FromHours(2));
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(clock);
        services.AddSingleton<IDbContextFactory<GrantsContext>>(app);
        services.AddTasselliAuditTrail<GrantsContext>();
        services.AddTasselliAuditSealer<GrantsContext>(
            options => options.RequireSealerContextFactory = true,
            _ => sealer,
            _ => maintenance
        );
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );
        Assert.True(
            provider
                .GetRequiredService<IOptions<AuditSealerOptions>>()
                .Value.RequireSealerContextFactory
        );
        AuditTrailMaintenance<GrantsContext> trail =
            provider.GetRequiredService<AuditTrailMaintenance<GrantsContext>>();
        var applicationOnly = new AuditTrailMaintenance<GrantsContext>(
            new AuditSealerContextFactory<GrantsContext>(sealer, false),
            app,
            Microsoft.Extensions.Options.Options.Create(
                new AuditSealerOptions()
            ),
            clock,
            NullLogger<AuditTrailMaintenance<GrantsContext>>.Instance
        );
        Assert.Equal(0, await applicationOnly.CountOrphansAsync(default));
        Assert.Equal(2, await trail.CountOrphansAsync(default));
        Assert.Equal(2, await trail.RequeueOrphansAsync());
        Assert.Equal(0, await trail.CountOrphansAsync(default));
        foreach (string chain in new[] { ownClass, other })
        {
            Assert.Equal(
                1,
                await records.SealAsync(sealerSource, chain, "sealer", default)
            );
        }

        // Retention retires a chain under the policies, as in the grants test.
        clock.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        var retentionSigning = new AuditCheckpointSigningOptions
        {
            Keys = [new("r1", AuditFixture.Pem())],
        };
        var accessSealer = new AuditChainSealer(
            new AuditSealerSettings(),
            signer,
            [],
            clock
        );
        var accessForSealer = new EfAccessChainSource<GrantsContext>(sealer);
        var accessSealed = new List<string>();
        var recorder = new SealingRecorder(
            new EfAuditInspectionRecorder<GrantsContext>(
                app,
                new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                ),
                clock
            ),
            // Audit.Retired of a company chain lands in that company's
            // access chain: seal whichever chain has it pending.
            async _ =>
            {
                foreach (
                    string accessChain in await accessForSealer.ListPendingChainsAsync(
                        100,
                        default
                    )
                )
                {
                    accessSealed.Add(accessChain);
                    await accessSealer.SealAsync(
                        accessForSealer,
                        accessChain,
                        "access-sealer",
                        default
                    );
                }
            }
        );
        using var retentionService = new AuditRetention(
            Microsoft.Extensions.Options.Options.Create(
                new AuditRetentionOptions
                {
                    Signing = retentionSigning,
                    Classes = new(StringComparer.Ordinal)
                    {
                        [""] = AuditRetentionFixture.Year,
                    },
                    CheckpointKeys = signer.PublicKeys,
                    AttestationTimeout = TimeSpan.FromSeconds(5),
                    AttestationPollInterval = TimeSpan.FromMilliseconds(20),
                }
            ),
            new SingleTenantDatabaseRouter<GrantsContext>(
                app,
                sealer,
                retention,
                NullLogger.Instance
            ),
            [new EfAccessChainSource<GrantsContext>(app)],
            [recorder],
            clock,
            NullLogger<AuditRetention>.Instance
        );
        AuditRetirement? retired = await retentionService.RetireChainAsync(
            new TenantDatabase(0),
            own
        );
        Assert.NotNull(retired);
        Assert.Equal(4, retired.ThroughSequence);
        Assert.Contains("Access:" + t1, accessSealed);

        // The application with t1 set reads t1's checkpoints and retirements
        // only, while other tenants have checkpoints too.
        Assert.Contains(
            other,
            await ChainsAsync(sealer, null, context =>
                context.Set<AuditCheckpointRecord>().Select(row => row.ChainId)
            )
        );
        List<string> checkpoints = await ChainsAsync(app, t1, context =>
            context.Set<AuditCheckpointRecord>().Select(row => row.ChainId)
        );
        Assert.Contains(own, checkpoints);
        Assert.All(checkpoints, chain => Assert.Contains(chain, ownChains));
        Assert.Equal(
            own,
            Assert.Single(
                await ChainsAsync(app, t1, context =>
                    context
                        .Set<AuditRetirementRecord>()
                        .Select(row => row.ChainId)
                )
            )
        );

        // The list of the chains: every one through the status role, those of
        // the tenant of the connection as the application, none without one.
        RoleFactory status = As(roles[4]);
        string[] every =
        [
            .. await ChainsAsync(sealer, null, context =>
                context.Set<AuditChainHeadRecord>().Select(row => row.ChainId)
            ),
        ];
        Assert.Contains(other, every);
        Assert.Equal(
            every.Order(StringComparer.Ordinal),
            await ListedAsync(app, status)
        );
        Assert.Equal(
            ownChains.Order(StringComparer.Ordinal),
            await ListedAsync(As(roles[0], t1), null)
        );
        Assert.Empty(await ListedAsync(app, null));
        await Denied(status, context =>
            context.Set<AuditPendingRecord>().ExecuteDeleteAsync()
        );
        await Denied(status, context =>
            context
                .Set<AuditChainHeadRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Sequence, 0L)
                )
        );

        // The maintenance role writes no seal and cannot change or delete
        // entries.
        await Denied(maintenance, context => Insert(
                context,
                new AuditSealRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = own,
                    Sequence = 99,
                    PreviousHash = new string('a', 64),
                    ContentHash = new string('a', 64),
                    ChainHash = new string('a', 64),
                    Status = AuditSealStatus.Sealed,
                }
            ));
        await Denied(maintenance, context =>
            context.Set<AuditEntryRecord>().ExecuteDeleteAsync()
        );
        await Denied(maintenance, context =>
            context
                .Set<AuditEntryRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.EntityType, "forged")
                )
        );
    }

    private static async Task WriteAsync(
        RoleFactory role,
        string? tenant,
        string chain,
        TestClock clock,
        bool pending
    )
    {
        await using GrantsContext context = role.CreateDbContext();
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync();
        await SetTenantAsync(context, tenant);
        var entry = new AuditEntryRecord
        {
            Id = Guid.CreateVersion7(),
            ChainId = chain,
            RecordedUtcTicks = clock.GetUtcNow().UtcTicks,
            Stream = AuditStream.Records,
            Action = AuditAction.Created,
            EntityType = "batch",
            EntityKey = "[\"b-" + Guid.NewGuid().ToString("N") + "\"]",
            PerformedByKey = "staff-1",
            ActorKind = AuditActorKind.User,
            TransactionId = Guid.NewGuid(),
            PayloadVersion = 1,
            Payload = "[]",
        };
        entry.ContentHash = entry.ToContent().ComputeHash();
        context.Add(entry);
        if (pending)
        {
            context.Add(
                new AuditPendingRecord
                {
                    EntryId = entry.Id,
                    ChainId = chain,
                    RecordedUtcTicks = entry.RecordedUtcTicks,
                }
            );
        }
        await context.SaveChangesAsync();
        await transaction.CommitAsync();
    }

    // The chain ids a role reads in a transaction that set tenant (none when null).
    private static async Task<List<string>> ChainsAsync(
        RoleFactory role,
        string? tenant,
        Func<GrantsContext, IQueryable<string>> query
    )
    {
        await using GrantsContext context = role.CreateDbContext();
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync();
        await SetTenantAsync(context, tenant);
        return await query(context).ToListAsync();
    }

    private static async Task<IEnumerable<string>> ListedAsync(
        RoleFactory application,
        RoleFactory? contextFactory
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<GrantsContext>>(application);
        services.AddTasselliAuditChainReader<GrantsContext>(
            contextFactory is null ? null : _ => contextFactory
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        IAuditChainReader reader =
            provider.GetRequiredService<IAuditChainReader>();
        AuditChainPage page = (
            await reader.ListAsync(
                new AuditChainQuery(AuditStream.Records),
                default
            )
        )!;
        AuditChainTotals totals = (
            await reader.TotalAsync(AuditStream.Records, 0, default)
        )!;
        Assert.Equal(page.Items.Sum(chain => chain.Waiting), totals.Waiting);
        Assert.Equal(
            page.Items.Min(chain => chain.UncoveredSince),
            totals.UncoveredSince
        );
        return page
            .Items.Select(chain => chain.ChainId)
            .Order(StringComparer.Ordinal);
    }

    // As the guide shows: transaction-local, because connections are pooled.
    private static async Task SetTenantAsync(
        GrantsContext context,
        string? tenant
    )
    {
        if (tenant is not null)
        {
            await context.Database.ExecuteSqlAsync(
                $"SELECT set_config('app.tenant', {tenant}, true)"
            );
        }
    }

    // A WITH CHECK refusal: 42501 like a missing grant, so the message is
    // checked as well.
    private static async Task RefusedByPolicy(Func<Task> write)
    {
        DbUpdateException refused =
            await Assert.ThrowsAnyAsync<DbUpdateException>(write);
        PostgresException check = Assert.IsType<PostgresException>(
            refused.InnerException
        );
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, check.SqlState);
        Assert.Contains(
            "row-level security",
            check.MessageText,
            StringComparison.Ordinal
        );
    }

    [SuppressMessage(
        "Security",
        "CA2100",
        Justification = "The documented script and generated role names; tests may run SQL."
    )]
    private static async Task RunAsync(string connectionString, string script)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await using NpgsqlCommand command = connection.CreateCommand();
        command.CommandText = script;
        await command.ExecuteNonQueryAsync();
    }

    private static Task<int> Insert(GrantsContext context, object row)
    {
        context.Add(row);
        return context.SaveChangesAsync();
    }

    private static async Task Denied(
        RoleFactory role,
        Func<GrantsContext, Task<int>> write
    )
    {
        await using GrantsContext context = role.CreateDbContext();
        Exception error = await Assert.ThrowsAnyAsync<Exception>(() =>
            write(context)
        );
        PostgresException denied = Assert.IsType<PostgresException>(
            error as PostgresException ?? error.InnerException
        );
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, denied.SqlState);
    }

    // The fenced sql block after the PostgreSQL paragraph of the grants
    // section, so the documentation and this test cannot drift apart.
    private static string Script()
    {
        string path = Path.Combine(Root(), "docs", "content", "audit-trail.md");
        string text = File.ReadAllText(path);
        int section = text.IndexOf(
            "PostgreSQL. Quote the column names",
            StringComparison.Ordinal
        );
        Assert.True(
            section >= 0,
            "The PostgreSQL grants paragraph is missing."
        );
        int start = text.IndexOf("```sql\n", section, StringComparison.Ordinal);
        int end = text.IndexOf("\n```", start + 7, StringComparison.Ordinal);
        return text[(start + 7)..end];
    }

    // The fenced sql block after a paragraph of the row-level security
    // section.
    private static string RowLevelSecurityScript(string paragraph)
    {
        string path = Path.Combine(Root(), "docs", "content", "audit-trail.md");
        string text = File.ReadAllText(path);
        int section = text.IndexOf(paragraph, StringComparison.Ordinal);
        Assert.True(section >= 0, "Missing paragraph: " + paragraph);
        int start = text.IndexOf("```sql\n", section, StringComparison.Ordinal);
        int end = text.IndexOf("\n```", start + 7, StringComparison.Ordinal);
        return text[(start + 7)..end];
    }

    private static string Root()
    {
        for (
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            if (File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx")))
            {
                return directory.FullName;
            }
        }
        throw new InvalidOperationException("Repository root not found.");
    }
}

// The default table names in the audit and security schemas, as the
// PostgreSQL grants script in docs/content/audit-trail.md assumes.
internal sealed class GrantsContext(DbContextOptions<GrantsContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditConfiguration("security")
        );
        modelBuilder.ApplyTasselliAccessChainTables("security");
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditInspectionConfiguration("security")
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditActionConfiguration("security")
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditAccessConfiguration("security")
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditAccessSourceConfiguration("security")
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccessContextConfiguration("security")
        );
        modelBuilder.ApplyTasselliAuditTables("audit");
        modelBuilder.ApplyTasselliAuditRetirements("audit");
    }
}

internal sealed class RoleFactory(string connection)
    : IDbContextFactory<GrantsContext>
{
    public GrantsContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<GrantsContext>();
        TestServer.UseConnection(options, connection);
        return new GrantsContext(options.Options);
    }
}
