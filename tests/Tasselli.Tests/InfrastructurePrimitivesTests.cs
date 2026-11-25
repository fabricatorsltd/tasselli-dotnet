using Fabricators.Infrastructure.DomainEvents;
using Fabricators.Infrastructure.Persistence;
using Fabricators.Kernel.Events;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Fabricators.Foundation.Tests;

public sealed class InfrastructurePrimitivesTests
{
    [Fact]
    public async Task Domain_dispatcher_resolves_every_handler_in_a_scope()
    {
        ServiceCollection services = new();
        RecordingHandler recording = new();
        services.AddSingleton(recording);
        services.AddScoped<IDomainEventHandler<TestEvent>>(_ => recording);
        await using ServiceProvider provider = services.BuildServiceProvider();
        DomainEventsDispatcher dispatcher = new(provider);

        await dispatcher.DispatchAsync([new TestEvent("value")]);

        Assert.Equal(["value"], recording.Values);
    }

    [Fact]
    public void Batch_upserter_predicate_is_driven_by_incoming_business_keys()
    {
        EfUpsertMap<TestDbContext, TestEntity, int> map = new(
            static context => context.Entities,
            static entity => entity.ExternalId
        );
        EfBatchUpserter<TestDbContext, TestEntity, int> upserter = new(
            new UnsupportedFactory(),
            map,
            NullLogger<EfBatchUpserter<TestDbContext, TestEntity, int>>.Instance
        );

        Func<TestEntity, bool> predicate = upserter
            .BuildKeyPredicate([2, 4])
            .Compile();

        Assert.False(predicate(new TestEntity { ExternalId = 1 }));
        Assert.True(predicate(new TestEntity { ExternalId = 2 }));
        Assert.True(predicate(new TestEntity { ExternalId = 4 }));
    }

    [Fact]
    public async Task Batch_upserter_finds_date_drifted_rows_and_applies_veto_after_copy()
    {
        DbContextOptions<UpsertContext> options =
            new DbContextOptionsBuilder<UpsertContext>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString("N"))
                .Options;
        TestFactory factory = new(options);
        await using (UpsertContext seed = new(options))
        {
            seed.Entities.Add(
                new UpsertEntity
                {
                    ExternalId = 7,
                    Name = "old",
                    ConsumerOwned = true,
                    UtcDate = new DateTime(
                        2025,
                        1,
                        1,
                        0,
                        0,
                        0,
                        DateTimeKind.Utc
                    ),
                }
            );
            await seed.SaveChangesAsync();
        }

        EfUpsertMap<UpsertContext, UpsertEntity, int> map = new(
            static context => context.Entities,
            static entity => entity.ExternalId,
            static (entry, _) =>
                entry.Property(entity => entity.ConsumerOwned).IsModified =
                    false
        );
        EfBatchUpserter<UpsertContext, UpsertEntity, int> upserter = new(
            factory,
            map,
            NullLogger<
                EfBatchUpserter<UpsertContext, UpsertEntity, int>
            >.Instance
        );
        UpsertEntity incoming = new()
        {
            ExternalId = 7,
            Name = "new",
            ConsumerOwned = false,
            UtcDate = new DateTime(2026, 8, 31, 0, 0, 0, DateTimeKind.Utc),
        };

        await upserter.UpsertBatchAsync(
            [incoming],
            entity =>
                entity.UtcDate
                >= new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            CancellationToken.None
        );

        await using UpsertContext verify = new(options);
        UpsertEntity persisted = await verify.Entities.SingleAsync();
        Assert.Equal("new", persisted.Name);
        Assert.True(persisted.ConsumerOwned);
        Assert.Equal(7, persisted.ExternalId);
    }

    private sealed record TestEvent(string Value) : IDomainEvent;

    private sealed class RecordingHandler : IDomainEventHandler<TestEvent>
    {
        public List<string> Values { get; } = [];

        public Task Handle(
            TestEvent domainEvent,
            CancellationToken cancellationToken
        )
        {
            Values.Add(domainEvent.Value);
            return Task.CompletedTask;
        }
    }

    private sealed class TestEntity
    {
        public int Id { get; set; }

        public int ExternalId { get; set; }
    }

    private sealed class TestDbContext : DbContext
    {
        public DbSet<TestEntity> Entities => Set<TestEntity>();
    }

    private sealed class UnsupportedFactory : IDbContextFactory<TestDbContext>
    {
        public TestDbContext CreateDbContext() =>
            throw new NotSupportedException();

        public Task<TestDbContext> CreateDbContextAsync(
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }

    private sealed class UpsertEntity
    {
        public int Id { get; set; }

        public int ExternalId { get; set; }

        public string Name { get; set; } = string.Empty;

        public bool ConsumerOwned { get; set; }

        public DateTime UtcDate { get; set; }
    }

    private sealed class UpsertContext(DbContextOptions<UpsertContext> options)
        : DbContext(options)
    {
        public DbSet<UpsertEntity> Entities => Set<UpsertEntity>();

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder
                .Entity<UpsertEntity>()
                .HasKey(static entity => entity.Id);
            modelBuilder
                .Entity<UpsertEntity>()
                .Property(static entity => entity.Id)
                .ValueGeneratedOnAdd();
        }
    }

    private sealed class TestFactory(DbContextOptions<UpsertContext> options)
        : IDbContextFactory<UpsertContext>
    {
        public UpsertContext CreateDbContext() => new(options);

        public Task<UpsertContext> CreateDbContextAsync(
            CancellationToken cancellationToken = default
        ) => Task.FromResult(CreateDbContext());
    }
}
