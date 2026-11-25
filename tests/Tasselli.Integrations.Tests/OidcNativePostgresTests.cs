using System.Net;
using System.Text.Json;
using Fabricators.Application.Security.OpenIdConnect;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Fabricators.Integrations.Tests;

public sealed class OidcNativePostgresTests
{
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task DurableNativeIntentSurvivesContextDisposalAndIsConsumedAtomically()
    {
        var connection = new NpgsqlConnectionStringBuilder(
            Environment.GetEnvironmentVariable("FOUNDATION_TEST_POSTGRES")!
        )
        {
            Database = "foundation_oidc_" + Guid.NewGuid().ToString("N"),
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
            var store = new DurableIntentStore(options);
            await using OidcFixture f = await OidcFixture.StartAsync(
                intentStore: store
            );
            OidcNativeChallenge challenge = await f.BeginNativeAsync();
            string token = f.NativeToken(challenge);
            f.NativeBinding = new('x', 43);
            using (
                HttpResponseMessage mismatch = await f.ExchangeNativeAsync(
                    challenge,
                    token
                )
            )
            {
                Assert.Equal(HttpStatusCode.Unauthorized, mismatch.StatusCode);
            }
            f.NativeBinding = new('b', 43);
            HttpResponseMessage[] results = await Task.WhenAll(
                Enumerable
                    .Range(0, 6)
                    .Select(_ => f.ExchangeNativeAsync(challenge, token))
            );
            try
            {
                Assert.Single(results, result =>
                    result.StatusCode == HttpStatusCode.NoContent
                );
                Assert.Equal(
                    5,
                    results.Count(result =>
                        result.StatusCode == HttpStatusCode.Unauthorized
                    )
                );
                Assert.Single(f.Completion.Logins);
            }
            finally
            {
                foreach (HttpResponseMessage result in results)
                {
                    result.Dispose();
                }
            }
            await using var inspect = new IntentContext(options);
            Assert.Equal(0, await inspect.Intents.CountAsync());
        }
        finally
        {
            await using var cleanup = new IntentContext(options);
            await cleanup.Database.EnsureDeletedAsync();
        }
    }

    // Consumer-owned durable store fixture, not a Foundation persistence fallback.
    private sealed class DurableIntentStore(
        DbContextOptions<IntentContext> options
    ) : IOidcLoginIntentStore
    {
        public async Task CreateAsync(
            OidcLoginIntent intent,
            CancellationToken cancellationToken
        )
        {
            await using var context = new IntentContext(options);
            context.Intents.Add(
                new IntentRow
                {
                    Id = intent.Id,
                    Provider = intent.ProviderId,
                    Binding = intent.BrowserBindingHash,
                    CreatedAt = intent.CreatedAt,
                    ExpiresAt = intent.ExpiresAt,
                    Payload = JsonSerializer.Serialize(intent),
                }
            );
            await context.SaveChangesAsync(cancellationToken);
        }

        public async Task<OidcLoginIntent?> TryConsumeAsync(
            string intentId,
            string providerId,
            string browserBindingHash,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            await using var context = new IntentContext(options);
            IQueryable<IntentRow> candidate = context.Intents.Where(row =>
                row.Id == intentId
                && row.Provider == providerId
                && row.Binding == browserBindingHash
                && row.CreatedAt <= now
                && row.ExpiresAt > now
            );
            IntentRow? stored = await candidate
                .AsNoTracking()
                .SingleOrDefaultAsync(cancellationToken);
            return
                stored is not null
                && await candidate.ExecuteDeleteAsync(cancellationToken) == 1
                ? JsonSerializer.Deserialize<OidcLoginIntent>(stored.Payload)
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
        public required string Binding { get; set; }
        public DateTimeOffset CreatedAt { get; set; }
        public DateTimeOffset ExpiresAt { get; set; }
        public required string Payload { get; set; }
    }
}
