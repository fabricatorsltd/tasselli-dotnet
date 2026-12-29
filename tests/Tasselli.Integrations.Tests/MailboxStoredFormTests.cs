using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Migrations;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// What release 0.40.0 left in the databases of the hosts: the sealed text, the
// scopes of the seals and the two tables. Change nothing here together with
// the code: a stored consent has to open, and no host needs a migration.
public sealed class MailboxStoredFormTests
{
    private const string Own =
        """{"Version":1,"ProviderId":"google-mail","Issuer":"https://accounts.google.com","Subject":"1234","ClientId":"mail-client","Scopes":["openid","email"],"RefreshToken":"refresh"}""";
    private const string Shared =
        """{"Version":1,"ProviderId":"google-mail","Issuer":"https://accounts.google.com","Subject":"1234","ClientId":"mail-client","Scopes":["openid","email"],"RefreshToken":"refresh","SharedMailbox":"team@example.test"}""";

    public static TheoryData<string> Servers => ["PostgreSQL", "SQL Server"];

    [Theory]
    [InlineData(Own, null)]
    [InlineData(Shared, "team@example.test")]
    public void A_stored_payload_opens_and_is_written_the_same(
        string stored,
        string? shared
    )
    {
        var protector = new PlainProtector();
        SecretProtectionScope scope = MailboxGrantSeal.Grant("Box", 3);

        MailboxGrantSecret secret = MailboxGrantSeal.Open(
            protector,
            scope,
            stored
        )!;

        Assert.Equal(
            new ProviderAccountKey(
                "google-mail",
                "https://accounts.google.com",
                "1234"
            ),
            secret.Account
        );
        Assert.Equal("mail-client", secret.ClientId);
        Assert.Equal<string>(["openid", "email"], secret.Scopes);
        Assert.Equal("refresh", secret.RevealRefreshToken());
        Assert.Equal(shared, secret.SharedMailbox);
        Assert.Equal(
            stored,
            MailboxGrantSeal.Protect(protector, scope, secret)
        );
    }

    [Fact]
    public async Task The_scopes_of_the_seals_are_the_stored_ones()
    {
        Guid id = new("22222222-0000-4000-8000-000000000001");
        AssertScope(
            MailboxGrantSeal.Grant("Box", 3),
            "grant",
            "v1",
            "3",
            "Box"
        );
        AssertScope(
            MailboxGrantSeal.Grant("Box", null),
            "grant",
            "v1",
            "none",
            "Box"
        );
        AssertScope(
            MailboxGrantSeal.Revocation(id, null),
            "revocation",
            "v1",
            "none",
            "22222222-0000-4000-8000-000000000001"
        );

        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server: false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.PassAsync();
        await using DbContext context = f.Open();
        MailboxGrantRecord key = await context
            .Set<MailboxGrantRecord>()
            .SingleAsync();

        Assert.Equal("account-hash-key", key.KeyHash);
        Assert.Equal(
            32,
            Convert
                .FromBase64String(
                    f.Protector.Unprotect(
                        new(
                            "mailbox-grants",
                            ["account-hash-key", "v1", "none"]
                        ),
                        key.ProtectedPayload!
                    )
                )
                .Length
        );
    }

    [Theory]
    [MemberData(nameof(Servers))]
    public void No_host_needs_a_migration(string server)
    {
        using var before = new StoredContext(Options<StoredContext>(server));
        using var after = new MappedContext(Options<MappedContext>(server));

        Assert.Empty(
            after
                .GetService<IMigrationsModelDiffer>()
                .GetDifferences(Model(before), Model(after))
        );
        Assert.Empty(
            after
                .GetService<IMigrationsModelDiffer>()
                .GetDifferences(Model(after), Model(before))
        );
        string[] columns = Columns(before);
        Assert.Equal(24, columns.Length);
        Assert.Equal(columns, Columns(after));
    }

    private static void AssertScope(
        SecretProtectionScope scope,
        params string[] purposes
    )
    {
        Assert.Equal("mailbox-grants", scope.Authority);
        Assert.Equal(purposes, scope.Purposes);
    }

    private static DbContextOptions<T> Options<T>(string server)
        where T : DbContext
    {
        // The model alone: no connection is opened.
        var builder = new DbContextOptionsBuilder<T>();
        _ =
            server == "PostgreSQL"
                ? builder.UseNpgsql("Host=unused")
                : builder.UseSqlServer("Server=unused");
        return builder.Options;
    }

    private static IRelationalModel Model(DbContext context) =>
        context.GetService<IDesignTimeModel>().Model.GetRelationalModel();

    // The differ says nothing about a concurrency token.
    private static string[] Columns(DbContext context) =>
        [
            .. Model(context)
                .Tables.SelectMany(table =>
                    table.Columns.Select(column =>
                    {
                        IProperty property = column
                            .PropertyMappings[0]
                            .Property;
                        return $"{table.Name}.{column.Name} {column.StoreType} null={column.IsNullable} length={property.GetMaxLength()} unicode={property.IsUnicode()} token={property.IsConcurrencyToken} generated={property.ValueGenerated}";
                    })
                )
                .Order(StringComparer.Ordinal),
        ];

    private sealed class PlainProtector : ISecretProtector
    {
        public string Protect(SecretProtectionScope scope, string plaintext) =>
            plaintext;

        public string Unprotect(
            SecretProtectionScope scope,
            string ciphertext
        ) => ciphertext;
    }

    private sealed class MappedContext(DbContextOptions<MappedContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliMailboxGrants("work");
    }

    // The mapping of 0.40.0, copied.
    private sealed class StoredContext(DbContextOptions<StoredContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<StoredGrant>(Grants);
            modelBuilder.Entity<StoredRevocation>(Revocations);
        }

        private static void Grants(EntityTypeBuilder<StoredGrant> builder)
        {
            builder.ToTable("mailbox_grants", "work");
            builder.HasKey(row => row.KeyHash);
            builder
                .Property(row => row.KeyHash)
                .ValueGeneratedNever()
                .HasMaxLength(64)
                .IsUnicode(false);
            builder
                .Property(row => row.ConnectionId)
                .IsRequired()
                .HasMaxLength(200);
            builder.Property(row => row.Version).IsConcurrencyToken();
            builder
                .Property(row => row.ProviderId)
                .IsRequired()
                .HasMaxLength(64)
                .IsUnicode(false);
            builder
                .Property(row => row.AccountHash)
                .HasMaxLength(64)
                .IsUnicode(false);
            builder
                .Property(row => row.SubjectKey)
                .HasMaxLength(64)
                .IsUnicode(false);
            builder
                .Property(row => row.ProtectedPayload)
                .HasMaxLength(256 * 1024);
            builder.HasIndex(row => row.AccountHash);
            builder.HasIndex(row => row.SubjectKey);
            builder.HasIndex(row => new
            {
                row.EndedUtcTicks,
                row.RenewedUtcTicks,
            });
        }

        private static void Revocations(
            EntityTypeBuilder<StoredRevocation> builder
        )
        {
            builder.ToTable("mailbox_revocations", "work");
            builder.HasKey(row => row.Id);
            builder.Property(row => row.Id).ValueGeneratedNever();
            builder
                .Property(row => row.ConnectionId)
                .IsRequired()
                .HasMaxLength(200);
            builder
                .Property(row => row.ProviderId)
                .IsRequired()
                .HasMaxLength(64)
                .IsUnicode(false);
            builder
                .Property(row => row.AccountHash)
                .HasMaxLength(64)
                .IsUnicode(false);
            builder
                .Property(row => row.SubjectKey)
                .HasMaxLength(64)
                .IsUnicode(false);
            builder.Property(row => row.Version).IsConcurrencyToken();
            builder
                .Property(row => row.ProtectedPayload)
                .HasMaxLength(256 * 1024);
            builder.HasIndex(row => row.AccountHash);
            builder.HasIndex(row => row.SubjectKey);
            builder.HasIndex(row => new
            {
                row.FinishedUtcTicks,
                row.NextAttemptUtcTicks,
            });
        }
    }

    private sealed class StoredGrant
    {
        public string KeyHash { get; set; } = "";
        public string ConnectionId { get; set; } = "";
        public long Version { get; set; }
        public string ProviderId { get; set; } = "";
        public string? AccountHash { get; set; }
        public string? SubjectKey { get; set; }
        public MailCapability Capabilities { get; set; }
        public bool LargeMessages { get; set; }
        public long RenewedUtcTicks { get; set; }
        public long? EndedUtcTicks { get; set; }
        public string? ProtectedPayload { get; set; }
    }

    private sealed class StoredRevocation
    {
        public Guid Id { get; set; }
        public string ConnectionId { get; set; } = "";
        public string ProviderId { get; set; } = "";
        public string? AccountHash { get; set; }
        public string? SubjectKey { get; set; }
        public int Attempts { get; set; }
        public long CreatedUtcTicks { get; set; }
        public long NextAttemptUtcTicks { get; set; }
        public long? ClaimedUntilUtcTicks { get; set; }
        public long? LastCallUtcTicks { get; set; }
        public long? FinishedUtcTicks { get; set; }
        public long Version { get; set; }
        public string? ProtectedPayload { get; set; }
    }
}
