using System.Linq.Expressions;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Infrastructure.DomainEvents;
using Tasselli.Infrastructure.Persistence;
using Tasselli.Integrations.Tests;
using Tasselli.Kernel.Events;
using Xunit;

namespace Tasselli.Tests;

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

    [Fact]
    public async Task Batch_upserter_with_a_key_of_two_columns_leaves_the_rows_of_another_tenant()
    {
        await using SqliteConnection connection = new("Data Source=:memory:");
        await connection.OpenAsync();
        DbContextOptions<InvoiceContext> options =
            new DbContextOptionsBuilder<InvoiceContext>()
                .UseSqlite(connection)
                .Options;
        await using (InvoiceContext seed = new(options))
        {
            await seed.Database.EnsureCreatedAsync();
            seed.Invoices.AddRange(
                new()
                {
                    TenantId = "a",
                    Number = "1",
                    Note = "a1",
                },
                new()
                {
                    TenantId = "b",
                    Number = "2",
                    Note = "b2",
                },
                new()
                {
                    TenantId = "b",
                    Number = "3",
                    Note = "b3",
                }
            );
            await seed.SaveChangesAsync();
        }
        EfBatchUpserter<InvoiceContext, Invoice, InvoiceKey> upserter = new(
            new InvoiceFactory(options),
            new EfUpsertMap<InvoiceContext, Invoice, InvoiceKey>(
                static context => context.Invoices,
                static row => new InvoiceKey(row.TenantId, row.Number)
            ),
            NullLogger<
                EfBatchUpserter<InvoiceContext, Invoice, InvoiceKey>
            >.Instance
        );

        await upserter.UpsertBatchAsync(
            [
                new()
                {
                    TenantId = "b",
                    Number = "1",
                    Note = "new",
                },
                new()
                {
                    TenantId = "b",
                    Number = "2",
                    Note = "changed",
                },
            ],
            static row => row.TenantId == "b",
            CancellationToken.None
        );

        await using InvoiceContext verify = new(options);
        Assert.Equal(
            ["a 1 a1", "b 1 new", "b 2 changed", "b 3 b3"],
            await verify
                .Invoices.OrderBy(row => row.TenantId)
                .ThenBy(row => row.Number)
                .Select(row => row.TenantId + " " + row.Number + " " + row.Note)
                .ToArrayAsync()
        );
    }

    // The key itself, or a part of a key that compares its parts.
    [Fact]
    public async Task Batch_upserter_refuses_a_key_compared_by_reference()
    {
        string[][] results =
        [
            await UpsertInvoicesAsync(
                static row => new PlainKey(row.TenantId, row.Number),
                Refused(nameof(PlainKey))
            ),
            await UpsertInvoicesAsync(
                static row => new { row.TenantId, row.Hash },
                Refused("Byte[]")
            ),
            await UpsertInvoicesAsync(
                static row => new HashKey(row.TenantId, row.Hash),
                Refused("Byte[]")
            ),
            await UpsertInvoicesAsync(
                static row => new HashValue(row.TenantId, row.Hash),
                Refused("Byte[]")
            ),
            await UpsertInvoicesAsync(
                static row => new ValueTuple<string, byte[]>(
                    row.TenantId,
                    row.Hash
                ),
                Refused("Byte[]")
            ),
        ];

        Assert.All(results, rows => Assert.Equal(["a 1 old", "b 1 old"], rows));

        static Func<Func<Task>, Task> Refused(string type) =>
            async upsert =>
                Assert.Contains(
                    type,
                    (
                        await Assert.ThrowsAsync<InvalidOperationException>(
                            upsert
                        )
                    ).Message,
                    StringComparison.Ordinal
                );
    }

    [Fact]
    public async Task Batch_upserter_finds_the_stored_row_by_any_key_compared_by_value()
    {
        string[][] results =
        [
            await UpsertInvoicesAsync(static row => new RecordKey(
                row.TenantId,
                row.Branch,
                row.Kind,
                row.Day
            )),
            await UpsertInvoicesAsync(static row => new
            {
                row.TenantId,
                row.Branch,
                row.Kind,
                row.Day,
            }),
            await UpsertInvoicesAsync(static row => new ValueTuple<
                string,
                string?,
                DayOfWeek
            >(row.TenantId, row.Branch, row.Kind)),
            await UpsertInvoicesAsync(static row => new EqualKey(
                row.TenantId,
                row.Number
            )),
            await UpsertInvoicesAsync(static row => new ComparedHashKey(
                row.TenantId,
                row.Hash
            )),
        ];

        Assert.All(results, rows => Assert.Equal(["a 1 old", "b 1 new"], rows));
    }

    // The key is the number alone, and the stored rows are of a and of b.
    [Fact]
    public async Task Batch_upserter_refuses_a_batch_that_reaches_the_row_of_another_owner()
    {
        string[] rows = await UpsertInvoicesAsync(
            static row => row.Number,
            Refused,
            static row => row.TenantId
        );
        Assert.Equal(["a 1 old", "b 1 old"], rows);

        rows = await UpsertInvoicesAsync(
            static row => new InvoiceKey(row.TenantId, row.Number),
            owner: static row => row.TenantId
        );
        Assert.Equal(["a 1 old", "b 1 new"], rows);

        // A binary owner is compared by its bytes.
        rows = await UpsertInvoicesAsync(
            static row => new InvoiceKey(row.TenantId, row.Number),
            owner: static row => Encoding.UTF8.GetBytes(row.TenantId)
        );
        Assert.Equal(["a 1 old", "b 1 new"], rows);

        // Two owners in one batch: the last row would replace the first.
        await using SqliteConnection connection = new("Data Source=:memory:");
        await connection.OpenAsync();
        DbContextOptions<InvoiceContext> options =
            new DbContextOptionsBuilder<InvoiceContext>()
                .UseSqlite(connection)
                .Options;
        await using InvoiceContext context = new(options);
        await context.Database.EnsureCreatedAsync();
        EfBatchUpserter<InvoiceContext, Invoice, string> upserter = new(
            new InvoiceFactory(options),
            new EfUpsertMap<InvoiceContext, Invoice, string>(
                static db => db.Invoices,
                static row => row.Number
            )
            {
                Owner = static row => row.TenantId,
            },
            NullLogger<
                EfBatchUpserter<InvoiceContext, Invoice, string>
            >.Instance
        );
        await Refused(() =>
            upserter.UpsertBatchAsync(
                [
                    new() { TenantId = "a", Number = "1" },
                    new() { TenantId = "b", Number = "1" },
                ],
                static _ => true,
                CancellationToken.None
            )
        );
        Assert.Empty(await context.Invoices.ToArrayAsync());

        static async Task Refused(Func<Task> upsert) =>
            Assert.Contains(
                "another owner",
                (
                    await Assert.ThrowsAsync<InvalidOperationException>(upsert)
                ).Message,
                StringComparison.Ordinal
            );
    }

    [Fact]
    public async Task Upsert_asks_once_for_the_owner_of_an_entity_with_a_tenant()
    {
        // The warning is written once in a process, so each case that counts
        // on it has a context type of its own.
        Assert.Equal(1, await WarningsAsync<First, string>(row => row.Number));
        Assert.Equal(0, await WarningsAsync<First, string>(row => row.Number));

        Assert.Equal(
            0,
            await WarningsAsync<Second, InvoiceKey>(row => new InvoiceKey(
                row.TenantId,
                row.Number
            ))
        );
        Assert.Equal(
            0,
            await WarningsAsync<Second, string>(
                row => row.Number,
                owner: row => row.TenantId
            )
        );
        // The rows of the current tenant are the only ones that it finds.
        Assert.Equal(
            0,
            await WarningsAsync<Second, string>(row => row.Number, owned: true)
        );
        Assert.Equal(1, await WarningsAsync<Second, string>(row => row.Number));
    }

    [Fact]
    public async Task Repository_returns_a_saved_entity_when_a_handler_fails()
    {
        await using SqliteConnection connection = new("Data Source=:memory:");
        await connection.OpenAsync();
        DbContextOptions<InvoiceContext> options =
            new DbContextOptionsBuilder<InvoiceContext>()
                .UseSqlite(connection)
                .Options;
        InvoiceRepository repository = new(new InvoiceFactory(options));
        Invoice invoice = new() { TenantId = "a", Number = "1" };

        // Without its table nothing is saved.
        Assert.Null(await repository.AddAsync(invoice, CancellationToken.None));

        await using InvoiceContext verify = new(options);
        await verify.Database.EnsureCreatedAsync();
        Assert.Same(
            invoice,
            await repository.AddAsync(invoice, CancellationToken.None)
        );
        Assert.Equal(1, await verify.Invoices.CountAsync());
    }

    [Fact]
    public async Task Batch_upserter_keeps_the_columns_that_an_incoming_row_does_not_carry()
    {
        string stored = await UpsertReportAsync("a");

        Assert.Equal("a new, signed new, folder 7, 12 pages", stored);
    }

    // The stored report belongs to a, and its owner is read-only.
    [Fact]
    public async Task Batch_upserter_updates_a_row_with_a_read_only_column()
    {
        Assert.StartsWith("a new", await UpsertReportAsync("a"));
        Assert.StartsWith("a new", await UpsertReportAsync(""));
        Assert.StartsWith(
            "a old",
            await UpsertReportAsync("b", static upsert =>
                Assert.ThrowsAsync<InvalidOperationException>(upsert)
            )
        );
    }

    private static async Task<string> UpsertReportAsync(
        string owner,
        Func<Func<Task>, Task>? check = null
    )
    {
        await using SqliteConnection connection = new("Data Source=:memory:");
        await connection.OpenAsync();
        DbContextOptions<ReportContext> options =
            new DbContextOptionsBuilder<ReportContext>()
                .UseSqlite(connection)
                .Options;
        await using (ReportContext seed = new(options))
        {
            await seed.Database.EnsureCreatedAsync();
            Report report = New("a", "old");
            seed.Add(report);
            seed.Entry(report).Property("FolderId").CurrentValue = 7;
            seed.Entry(report).Property("Pages").CurrentValue = 12;
            await seed.SaveChangesAsync();
        }
        EfBatchUpserter<ReportContext, Report, string> upserter = new(
            new ReportFactory(options),
            new EfUpsertMap<ReportContext, Report, string>(
                static context => context.Reports,
                static report => report.Number
            ),
            NullLogger<EfBatchUpserter<ReportContext, Report, string>>.Instance
        );
        Task Upsert() =>
            upserter.UpsertBatchAsync(
                [New(owner, "new")],
                static _ => true,
                CancellationToken.None
            );
        await (check is null ? Upsert() : check(Upsert));

        await using ReportContext verify = new(options);
        Report stored = await verify.Reports.SingleAsync();
        object? Shadow(string name) =>
            verify.Entry(stored).Property(name).CurrentValue;
        return $"{stored.Owner} {stored.Title}, signed {stored.Signature()}, folder {Shadow("FolderId")}, {Shadow("Pages")} pages";

        static Report New(string owner, string text)
        {
            YearlyReport report = new() { Owner = owner, Title = text };
            report.Sign(text);
            return report;
        }
    }

    // One incoming row, for a stored invoice of tenant b.
    private static async Task<string[]> UpsertInvoicesAsync<TKey>(
        Expression<Func<Invoice, TKey>> key,
        Func<Func<Task>, Task>? check = null,
        Func<Invoice, object?>? owner = null
    )
        where TKey : notnull
    {
        await using SqliteConnection connection = new("Data Source=:memory:");
        await connection.OpenAsync();
        DbContextOptions<InvoiceContext> options =
            new DbContextOptionsBuilder<InvoiceContext>()
                .UseSqlite(connection)
                .Options;
        await using (InvoiceContext seed = new(options))
        {
            await seed.Database.EnsureCreatedAsync();
            seed.Invoices.AddRange(New("a", "old"), New("b", "old"));
            await seed.SaveChangesAsync();
        }
        EfBatchUpserter<InvoiceContext, Invoice, TKey> upserter = new(
            new InvoiceFactory(options),
            new EfUpsertMap<InvoiceContext, Invoice, TKey>(
                static context => context.Invoices,
                key
            )
            {
                Owner = owner,
            },
            NullLogger<EfBatchUpserter<InvoiceContext, Invoice, TKey>>.Instance
        );
        Task Upsert() =>
            upserter.UpsertBatchAsync(
                [New("b", "new")],
                static row => row.TenantId == "b",
                CancellationToken.None
            );
        await (check is null ? Upsert() : check(Upsert));
        await using InvoiceContext verify = new(options);
        return await verify
            .Invoices.OrderBy(row => row.Id)
            .Select(row => row.TenantId + " " + row.Number + " " + row.Note)
            .ToArrayAsync();

        static Invoice New(string tenant, string note) =>
            new()
            {
                TenantId = tenant,
                Number = "1",
                Note = note,
                Kind = DayOfWeek.Friday,
                Day = new(2026, 1, 2),
            };
    }

    // The warnings of one batch, which is written in each case.
    private static async Task<int> WarningsAsync<TCase, TKey>(
        Expression<Func<Invoice, TKey>> key,
        Func<Invoice, object?>? owner = null,
        bool owned = false
    )
        where TKey : notnull
    {
        await using SqliteConnection connection = new("Data Source=:memory:");
        await connection.OpenAsync();
        TenantFactory<TCase> factory = new(connection, owned);
        await using TenantInvoices<TCase> context = factory.CreateDbContext();
        await context.Database.EnsureCreatedAsync();
        CountingLogger<
            EfBatchUpserter<TenantInvoices<TCase>, Invoice, TKey>
        > logger = new();
        EfBatchUpserter<TenantInvoices<TCase>, Invoice, TKey> upserter = new(
            factory,
            new EfUpsertMap<TenantInvoices<TCase>, Invoice, TKey>(
                static db => db.Set<Invoice>(),
                key
            )
            {
                Owner = owner,
            },
            logger
        );

        await upserter.UpsertBatchAsync(
            [new() { TenantId = "a", Number = "1" }],
            static _ => true,
            CancellationToken.None
        );

        Assert.Equal(1, await context.Set<Invoice>().CountAsync());
        return logger.Warnings;
    }

    private sealed class First;

    private sealed class Second;

    private sealed class TenantInvoices<TCase>(
        DbContextOptions<TenantInvoices<TCase>> options,
        bool owned
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<Invoice>();
            if (owned)
            {
                modelBuilder
                    .Entity<Invoice>()
                    .HasAnnotation("Tasselli:TenantOwned", "TenantId");
            }
        }
    }

    private sealed class TenantFactory<TCase>(
        SqliteConnection connection,
        bool owned
    ) : IDbContextFactory<TenantInvoices<TCase>>
    {
        // The model depends on the case, so its cache does not outlive one.
        private readonly DbContextOptions<TenantInvoices<TCase>> _options =
            new DbContextOptionsBuilder<TenantInvoices<TCase>>()
                .UseSqlite(connection)
                .EnableServiceProviderCaching(false)
                .Options;

        public TenantInvoices<TCase> CreateDbContext() => new(_options, owned);
    }

    private sealed class InvoiceRepository(InvoiceFactory factory)
        : EfRepositoryBase<Invoice, InvoiceContext>(
            factory,
            new FailingDispatcher(),
            NullLogger.Instance,
            static context => context.Invoices
        )
    {
        public override Task<Invoice?> UpdateAsync(
            Invoice resource,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class FailingDispatcher : IDomainEventsDispatcher
    {
        public Task DispatchAsync(
            IEnumerable<IDomainEvent> domainEvents,
            CancellationToken cancellationToken = default
        ) => throw new InvalidOperationException("The handler failed.");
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

    private sealed class Invoice
    {
        public int Id { get; set; }

        public string TenantId { get; set; } = string.Empty;

        public string Number { get; set; } = string.Empty;

        public string Note { get; set; } = string.Empty;

        public string? Branch { get; set; }

        public DayOfWeek Kind { get; set; }

        public DateOnly Day { get; set; }

        public byte[] Hash { get; set; } = [1, 2];
    }

    private abstract class Report
    {
        private string _signature = string.Empty;

        public int Id { get; set; }

        public string Number { get; set; } = "1";

        public string Owner { get; set; } = string.Empty;

        public string Title { get; set; } = string.Empty;

        public string Signature() => _signature;

        public void Sign(string signature) => _signature = signature;
    }

    private sealed class YearlyReport : Report;

    private sealed class ReportContext(DbContextOptions<ReportContext> options)
        : DbContext(options)
    {
        public DbSet<Report> Reports => Set<Report>();

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<YearlyReport>();
            modelBuilder.Entity<Report>(static report =>
            {
                report
                    .Property(static row => row.Owner)
                    .Metadata.SetAfterSaveBehavior(PropertySaveBehavior.Throw);
                report.Property<string>("_signature");
                report.Property<int?>("FolderId");
                report.Property<int>("Pages");
            });
        }
    }

    private sealed class ReportFactory(DbContextOptions<ReportContext> options)
        : IDbContextFactory<ReportContext>
    {
        public ReportContext CreateDbContext() => new(options);
    }

    private readonly record struct InvoiceKey(string TenantId, string Number);

    private sealed record RecordKey(
        string TenantId,
        string? Branch,
        DayOfWeek Kind,
        DateOnly Day
    );

    private sealed record HashKey(string TenantId, byte[] Hash);

    private readonly record struct HashValue(string TenantId, byte[] Hash);

    // Its own Equals compares the bytes.
    private sealed record ComparedHashKey(string TenantId, byte[] Hash)
    {
        public bool Equals(ComparedHashKey? other) =>
            other is not null
            && other.TenantId == TenantId
            && other.Hash.AsSpan().SequenceEqual(Hash);

        public override int GetHashCode() =>
            HashCode.Combine(TenantId, Hash.Length);
    }

    private sealed class PlainKey(string tenantId, string number)
    {
        public string TenantId { get; } = tenantId;

        public string Number { get; } = number;
    }

    private sealed class EqualKey(string tenantId, string number)
    {
        private readonly (string, string) _parts = (tenantId, number);

        public override bool Equals(object? obj) =>
            obj is EqualKey other && other._parts == _parts;

        public override int GetHashCode() => _parts.GetHashCode();
    }

    private sealed class InvoiceContext(
        DbContextOptions<InvoiceContext> options
    ) : DbContext(options)
    {
        public DbSet<Invoice> Invoices => Set<Invoice>();
    }

    private sealed class InvoiceFactory(
        DbContextOptions<InvoiceContext> options
    ) : IDbContextFactory<InvoiceContext>
    {
        public InvoiceContext CreateDbContext() => new(options);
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
