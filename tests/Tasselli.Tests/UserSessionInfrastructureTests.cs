using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Isopoh.Cryptography.Argon2;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Conventions;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security;
using Tasselli.Infrastructure.Security.Persistence;
using Xunit;

namespace Tasselli.Tests;

[Trait("Category", "Libsodium")]
public sealed class UserSessionInfrastructureTests
{
    [Fact]
    public void Ef_configurations_define_owned_tables_the_unique_hash_index_and_the_counter_link()
    {
        ModelBuilder modelBuilder = new(new ConventionSet());
        modelBuilder.ApplyConfiguration(
            new RefreshSessionRecordConfiguration()
        );
        modelBuilder.ApplyConfiguration(new UserSessionCounterConfiguration());
        IModel model = modelBuilder.FinalizeModel();
        IEntityType? session = model.FindEntityType(
            typeof(RefreshSessionRecord)
        );
        IEntityType? counter = model.FindEntityType(typeof(UserSessionCounter));

        Assert.NotNull(session);
        Assert.NotNull(counter);
        Assert.Equal("RefreshSessions", session!["Relational:TableName"]);
        Assert.Equal("security", session["Relational:Schema"]);
        Assert.Equal("UserSessionCounters", counter!["Relational:TableName"]);

        // Without this the store resolves a presented token by hash alone and can
        // consume an arbitrary row, revoking a family that never saw the token.
        Assert.Contains(session.GetIndexes(), index =>
            index.IsUnique
            && index.Properties.Single().Name
                == nameof(RefreshSessionRecord.TokenHash)
        );
        Assert.Contains(session.GetForeignKeys(), foreignKey =>
            foreignKey.PrincipalEntityType.ClrType == typeof(UserSessionCounter)
        );
    }

    [Fact]
    public void Refresh_token_digests_are_the_lowercase_hex_the_session_record_accepts()
    {
        Sha256RefreshTokenHasher hasher = new();
        GeneratedRefreshToken token = new RefreshTokenGenerator().Generate();

        string digest = hasher.Hash(token.Plaintext);

        // RefreshSessionRecord rejects anything that is not 64 lowercase hex
        // characters, so an uppercase digest compiles and throws on every insert.
        Assert.Equal(64, digest.Length);
        Assert.All(digest, character =>
            Assert.True(
                char.IsAsciiDigit(character) || character is >= 'a' and <= 'f'
            )
        );
        Assert.Equal(
            digest,
            new RefreshSessionRecord(
                "id",
                new Guid("00000000-0000-4000-8000-000000000042"),
                digest,
                Guid.NewGuid(),
                DateTimeOffset.UnixEpoch,
                DateTimeOffset.UnixEpoch.AddDays(1)
            ).TokenHash
        );
        Assert.Equal(
            Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(token.Plaintext))
            ),
            digest
        );
    }

    [Fact]
    public void Generated_refresh_tokens_carry_256_bits_of_entropy_and_no_structure()
    {
        RefreshTokenGenerator generator = new();

        string[] minted =
        [
            .. Enumerable
                .Range(0, 64)
                .Select(_ => generator.Generate().Plaintext),
        ];

        // 32 bytes base64url without padding is 43 characters. A shorter value
        // would put the stored digest within reach of an offline search.
        Assert.All(minted, token => Assert.Equal(43, token.Length));
        Assert.Equal(
            minted.Length,
            minted.Distinct(StringComparer.Ordinal).Count()
        );
        Assert.All(minted, token =>
            Assert.Equal(32, Base64Url.DecodeFromChars(token).Length)
        );
        Assert.All(minted, token => Assert.DoesNotContain('.', token));
    }

    [Fact]
    public void Generated_refresh_tokens_are_redacted_by_their_own_ToString()
    {
        GeneratedRefreshToken token = new RefreshTokenGenerator().Generate();

        Assert.DoesNotContain(
            token.Plaintext,
            token.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Password_hashing_records_its_parameters_in_the_stored_value()
    {
        Argon2idPasswordHasher hasher = new();

        string stored = hasher.Hash("correct horse battery staple");

        // The parameters are in the stored value because SuccessRehashNeeded is
        // undecidable without them.
        Assert.StartsWith(
            "$argon2id$v=19$m=19456,t=2,p=1$",
            stored,
            StringComparison.Ordinal
        );
        // algorithm, version, cost parameters, salt, hash.
        Assert.Equal(
            5,
            stored.Split('$', StringSplitOptions.RemoveEmptyEntries).Length
        );
    }

    [Fact]
    public void Password_hashing_salts_per_call()
    {
        Argon2idPasswordHasher hasher = new();

        Assert.NotEqual(
            hasher.Hash("same password"),
            hasher.Hash("same password")
        );
    }

    [Fact]
    public void A_correct_password_at_current_parameters_verifies_without_asking_for_a_rehash()
    {
        Argon2idPasswordHasher hasher = new();
        string stored = hasher.Hash("correct horse battery staple");

        Assert.Equal(
            PasswordVerification.Success,
            hasher.Verify("correct horse battery staple", stored)
        );
    }

    [Fact]
    public void A_wrong_password_fails_even_though_the_stored_parameters_are_current()
    {
        Argon2idPasswordHasher hasher = new();
        string stored = hasher.Hash("correct horse battery staple");

        Assert.Equal(
            PasswordVerification.Failed,
            hasher.Verify("Correct horse battery staple", stored)
        );
    }

    [Fact]
    public void A_correct_password_stored_under_weaker_parameters_asks_to_be_rehashed()
    {
        Argon2idPasswordHasher hasher = new();
        string weaker = Argon2.Hash(
            new Argon2Config
            {
                Type = Argon2Type.HybridAddressing,
                Version = Argon2Version.Nineteen,
                Password = Encoding.UTF8.GetBytes(
                    "correct horse battery staple"
                ),
                Salt = RandomNumberGenerator.GetBytes(16),
                MemoryCost = 4096,
                TimeCost = 1,
                Lanes = 1,
                Threads = 1,
                HashLength = 32,
            }
        );

        // The whole point of the format: cost can be raised on a running system
        // and the next successful login upgrades the stored digest in place.
        Assert.Equal(
            PasswordVerification.SuccessRehashNeeded,
            hasher.Verify("correct horse battery staple", weaker)
        );
        Assert.Equal(
            PasswordVerification.Success,
            hasher.Verify(
                "correct horse battery staple",
                hasher.Hash("correct horse battery staple")
            )
        );
    }

    [Fact]
    public void A_stronger_stored_digest_is_not_downgraded_to_the_current_parameters()
    {
        Argon2idPasswordHasher hasher = new();
        string stronger = Argon2.Hash(
            new Argon2Config
            {
                Type = Argon2Type.HybridAddressing,
                Version = Argon2Version.Nineteen,
                Password = Encoding.UTF8.GetBytes(
                    "correct horse battery staple"
                ),
                Salt = RandomNumberGenerator.GetBytes(16),
                MemoryCost = 32768,
                TimeCost = 3,
                Lanes = 1,
                Threads = 1,
                HashLength = 32,
            }
        );

        Assert.Equal(
            PasswordVerification.Success,
            hasher.Verify("correct horse battery staple", stronger)
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData("not a hash")]
    [InlineData("$argon2id$v=19$m=19456,t=2,p=1$truncated")]
    [InlineData("YWJjZGVmZ2hpamtsbW5vcA==:YWJjZGVmZ2hpamtsbW5vcA==")]
    public void A_stored_value_this_hasher_cannot_read_denies_rather_than_throwing(
        string stored
    )
    {
        Argon2idPasswordHasher hasher = new();

        // The last case is the consumer's own base64(salt):base64(hash) format. It does not
        // interoperate, and denying is the fail-closed answer: a product carrying
        // those rows needs a legacy branch before adopting this hasher.
        Assert.Equal(
            PasswordVerification.Failed,
            hasher.Verify("correct horse battery staple", stored)
        );
    }

    [Fact]
    public void Service_registration_resolves_the_store_and_leaves_the_token_issuer_to_the_product()
    {
        ServiceCollection services = new();
        services.AddSingleton<IDbContextFactory<UserSessionContext>>(
            new UnusableFactory()
        );
        services.AddTasselliUserSessions<UserSessionContext>(
            static context => context.Sessions,
            static context => context.Counters
        );
        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.IsType<EfUserSessionStore<UserSessionContext>>(
            provider.GetRequiredService<IUserSessionStore>()
        );
        Assert.IsType<Argon2idPasswordHasher>(
            provider.GetRequiredService<IPasswordHasher>()
        );
        Assert.IsType<Sha256RefreshTokenHasher>(
            provider.GetRequiredService<IRefreshTokenHasher>()
        );
        Assert.IsType<RefreshTokenGenerator>(
            provider.GetRequiredService<IRefreshTokenGenerator>()
        );

        // Signing a JWT needs a dependency this package does not take, so the
        // product supplies the issuer.
        Assert.Null(provider.GetService<IAccessTokenIssuer>());
    }

    private sealed class UnusableFactory : IDbContextFactory<UserSessionContext>
    {
        public UserSessionContext CreateDbContext() =>
            throw new NotSupportedException();

        public Task<UserSessionContext> CreateDbContextAsync(
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }
}
