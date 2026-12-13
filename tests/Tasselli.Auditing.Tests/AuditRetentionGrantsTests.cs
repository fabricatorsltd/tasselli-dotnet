using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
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
