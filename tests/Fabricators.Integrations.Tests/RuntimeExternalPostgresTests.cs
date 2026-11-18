using System.Text.Json;
using Fabricators.Application.Security.OpenIdConnect;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Fabricators.Integrations.Tests;

public sealed class RuntimeExternalPostgresTests
{
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task DurableRuntimeIntentKeepsTenantAndRevisionIsolationAcrossConcurrentConsumers()
    {
        var connection = new NpgsqlConnectionStringBuilder(
            Environment.GetEnvironmentVariable("FOUNDATION_TEST_POSTGRES")!
        )
        {
            Database = "foundation_external_" + Guid.NewGuid().ToString("N"),
            Pooling = false,
        };
        DbContextOptions<IntentContext> options =
            new DbContextOptionsBuilder<IntentContext>()
                .UseNpgsql(connection.ConnectionString)
                .Options;
        try
        {
            await using (var setup = new IntentContext(options))
            {
                await setup.Database.EnsureCreatedAsync();
            }
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var provider = new ExternalProviderBinding(
                new("tenant-a", "same"),
                "trusted-driver",
                "client-instance-a",
                "1",
                new string('f', 64)
            );
            var intent = new ExternalLoginIntent(
                "durable-intent",
                provider,
                "browser-hash",
                new("product-admission", OidcLoginPurpose.Link, "/done"),
                now,
                now.AddMinutes(5)
            );
            var firstProcess = new DurableStore(options);
            await firstProcess.CreateAsync(intent, CancellationToken.None);
            var secondProcess = new DurableStore(options);
            foreach (
                ExternalProviderBinding wrong in new[]
                {
                    provider with
                    {
                        Key = new("tenant-b", "same"),
                    },
                    provider with
                    {
                        ClientNamespace = "recreated-client",
                    },
                    provider with
                    {
                        Revision = "2",
                    },
                    provider with
                    {
                        Fingerprint = new string('e', 64),
                    },
                }
            )
            {
                Assert.Null(
                    await secondProcess.TryConsumeAsync(
                        intent.Id,
                        wrong,
                        intent.BrowserBindingHash,
                        now,
                        CancellationToken.None
                    )
                );
            }
            Assert.Null(
                await secondProcess.TryConsumeAsync(
                    intent.Id,
                    provider,
                    "wrong-browser",
                    now,
                    CancellationToken.None
                )
            );
            ExternalLoginIntent?[] results = await Task.WhenAll(
                Enumerable
                    .Range(0, 8)
                    .Select(_ =>
                        secondProcess.TryConsumeAsync(
                            intent.Id,
                            provider,
                            intent.BrowserBindingHash,
                            now,
                            CancellationToken.None
                        )
                    )
            );
            Assert.Equal(
                intent,
                Assert.Single(results, value => value is not null)
            );
            Assert.Null(
                await firstProcess.TryConsumeAsync(
                    intent.Id,
                    provider,
                    intent.BrowserBindingHash,
                    now,
                    CancellationToken.None
                )
            );
            await using var inspection = new IntentContext(options);
            Assert.Equal(0, await inspection.Intents.CountAsync());
        }
        finally
        {
            await using var cleanup = new IntentContext(options);
            await cleanup.Database.EnsureDeletedAsync();
        }
    }

    // Consumer-owned PostgreSQL fixture, not a Foundation persistence implementation.
    private sealed class DurableStore(DbContextOptions<IntentContext> options)
        : IExternalLoginIntentStore
    {
        public async Task CreateAsync(
            ExternalLoginIntent intent,
            CancellationToken cancellationToken
        )
        {
            await using var db = new IntentContext(options);
            db.Intents.Add(
                new IntentRow
                {
                    Id = intent.Id,
                    Provider = JsonSerializer.Serialize(intent.Provider),
                    Browser = intent.BrowserBindingHash,
                    CreatedAt = intent.CreatedAt,
                    ExpiresAt = intent.ExpiresAt,
                    Payload = JsonSerializer.Serialize(intent),
                }
            );
            await db.SaveChangesAsync(cancellationToken);
        }

        public async Task<ExternalLoginIntent?> TryConsumeAsync(
            string intentId,
            ExternalProviderBinding provider,
            string browserBindingHash,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            await using var db = new IntentContext(options);
            string binding = JsonSerializer.Serialize(provider);
            IQueryable<IntentRow> match = db.Intents.Where(row =>
                row.Id == intentId
                && row.Provider == binding
                && row.Browser == browserBindingHash
                && row.CreatedAt <= now
                && row.ExpiresAt > now
            );
            IntentRow? row = await match
                .AsNoTracking()
                .SingleOrDefaultAsync(cancellationToken);
            return
                row is not null
                && await match.ExecuteDeleteAsync(cancellationToken) == 1
                ? JsonSerializer.Deserialize<ExternalLoginIntent>(row.Payload)
                : null;
        }
    }

    private sealed class IntentContext(DbContextOptions<IntentContext> options)
        : DbContext(options)
    {
        public DbSet<IntentRow> Intents => Set<IntentRow>();
    }

    private sealed class IntentRow
    {
        public required string Id { get; set; }
        public required string Provider { get; set; }
        public required string Browser { get; set; }
        public DateTimeOffset CreatedAt { get; set; }
        public DateTimeOffset ExpiresAt { get; set; }
        public required string Payload { get; set; }
    }
}
