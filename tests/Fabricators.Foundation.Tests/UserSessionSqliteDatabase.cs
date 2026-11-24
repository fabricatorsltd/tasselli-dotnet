using Fabricators.Application.Security;
using Fabricators.Infrastructure.Security.Persistence;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace Fabricators.Foundation.Tests;

/// <summary>
/// A real SQLite database behind the session store, one per test.
///
/// The point of it is the connection topology, not the SQL dialect. Every
/// context opens its own connection to a shared-cache in-memory database, so two
/// operations issued in parallel genuinely reach the engine as two connections
/// and the engine, not the fixture, decides how they interleave. One connection
/// reused for every operation would serialise everything the way the in-memory
/// fake does and would prove nothing about a compare-and-set. A keep-alive
/// connection is held for the lifetime of the fixture because a shared-cache
/// in-memory database is destroyed when its last connection closes.
/// </summary>
internal sealed class UserSessionSqliteDatabase : IDisposable
{
    private readonly SqliteConnection _keepAlive;

    public string ConnectionString { get; }

    public IDbContextFactory<UserSessionContext> Factory =>
        new UserSessionContextFactory(Options);

    private DbContextOptions<UserSessionContext> Options =>
        new DbContextOptionsBuilder<UserSessionContext>()
            .UseSqlite(ConnectionString)
            .Options;

    public UserSessionSqliteDatabase()
    {
        ConnectionString =
            $"Data Source=sessions-{Guid.NewGuid():N};Mode=Memory;Cache=Shared;Default Timeout=30";
        _keepAlive = new SqliteConnection(ConnectionString);
        _keepAlive.Open();
        using UserSessionContext context = CreateContext();
        context.Database.EnsureCreated();
    }

    public UserSessionContext CreateContext() => new(Options);

    public void Dispose() => _keepAlive.Dispose();
}

/// <summary>
/// The consuming context, applying the two shipped configurations exactly as a
/// product would, then layering the tick conversion SQLite needs on top.
/// </summary>
internal sealed class UserSessionContext(
    DbContextOptions<UserSessionContext> options
) : DbContext(options)
{
    public DbSet<RefreshSessionRecord> Sessions => Set<RefreshSessionRecord>();

    public DbSet<UserSessionCounter> Counters => Set<UserSessionCounter>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(
            new RefreshSessionRecordConfiguration()
        );
        modelBuilder.ApplyConfiguration(new UserSessionCounterConfiguration());

        // The EF Core 9 SQLite provider cannot translate a DateTimeOffset
        // comparison: both the redeemable predicate and the same predicate inside
        // ExecuteUpdateAsync throw at translation time. Mapping the instants to
        // UtcTicks makes them ordinary integer comparisons. This lives in the
        // fixture and not in the shipped configuration on purpose, because SQL
        // Server and PostgreSQL compare DateTimeOffset natively and would gain
        // nothing but an unreadable timestamp column. It is also the reason a
        // green run here does not prove the column type a SQL Server consumer
        // gets behaves the same way.
        //
        // The larger caveat is not the column type but the engine. Every
        // transaction this fixture opens is BEGIN IMMEDIATE and therefore
        // exclusive database-wide, so no two operations are ever in flight
        // together inside the store and no in-transaction defect can be observed
        // here. The Default Timeout on the connection string is what lets the
        // parallel tests queue at BEGIN rather than error, which is also a
        // flakiness surface under CI parallelism.
        ValueConverter<DateTimeOffset, long> instant = new(
            static value => value.UtcTicks,
            static value => new DateTimeOffset(value, TimeSpan.Zero)
        );
        ValueConverter<DateTimeOffset?, long?> optionalInstant = new(
            static value => value == null ? null : value.Value.UtcTicks,
            static value =>
                value == null
                    ? null
                    : new DateTimeOffset(value.Value, TimeSpan.Zero)
        );

        modelBuilder.Entity<RefreshSessionRecord>(entity =>
        {
            entity
                .Property(static session => session.CreatedUtc)
                .HasConversion(instant);
            entity
                .Property(static session => session.ExpiresUtc)
                .HasConversion(instant);
            entity
                .Property(static session => session.UsedUtc)
                .HasConversion(optionalInstant);
            entity
                .Property(static session => session.RevokedUtc)
                .HasConversion(optionalInstant);
        });
    }
}

internal sealed class UserSessionContextFactory(
    DbContextOptions<UserSessionContext> options
) : IDbContextFactory<UserSessionContext>
{
    public UserSessionContext CreateDbContext() => new(options);

    public Task<UserSessionContext> CreateDbContextAsync(
        CancellationToken cancellationToken = default
    ) => Task.FromResult(CreateDbContext());
}
