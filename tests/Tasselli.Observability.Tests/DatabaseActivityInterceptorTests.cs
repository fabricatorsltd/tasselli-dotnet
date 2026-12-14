using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Observability;
using Tasselli.Observability.EntityFrameworkCore;

#pragma warning disable CA1849 // The cases run the synchronous paths on purpose.

namespace Tasselli.Integrations.Tests;

// One span per EF Core command with the allowlisted tags, on SQLite always
// and on the test server in the Category=Postgres run.
[Collection(TelemetryRegistrationCollection.Name)]
public sealed class DatabaseActivityInterceptorTests
{
    private const string Source = ObservabilityRegistration.DatabaseSourceName;

    [Fact]
    public Task SqliteQueriesGetOneSpanEach() =>
        QueriesGetOneSpanEach(ProbeDatabase.Sqlite());

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerQueriesGetOneSpanEach() =>
        QueriesGetOneSpanEach(ProbeDatabase.Server());

    [Fact]
    public Task SqliteSaveChangesGetsOneSpan() =>
        SaveChangesGetsOneSpan(ProbeDatabase.Sqlite());

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerSaveChangesGetsOneSpan() =>
        SaveChangesGetsOneSpan(ProbeDatabase.Server());

    [Fact]
    public Task SqliteBulkOperationsNameTheirOperation() =>
        BulkOperationsNameTheirOperation(ProbeDatabase.Sqlite());

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerBulkOperationsNameTheirOperation() =>
        BulkOperationsNameTheirOperation(ProbeDatabase.Server());

    [Fact]
    public Task SqliteReaderSpanEndsAfterTheRowsAreRead() =>
        ReaderSpanEndsAfterTheRowsAreRead(ProbeDatabase.Sqlite());

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerReaderSpanEndsAfterTheRowsAreRead() =>
        ReaderSpanEndsAfterTheRowsAreRead(ProbeDatabase.Server());

    [Fact]
    public Task SqliteFailingCommandCarriesOnlyTheExceptionType() =>
        FailingCommandCarriesOnlyTheExceptionType(ProbeDatabase.Sqlite());

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerFailingCommandCarriesOnlyTheExceptionType() =>
        FailingCommandCarriesOnlyTheExceptionType(ProbeDatabase.Server());

    [Fact]
    public Task SqliteCancelledCommandEndsItsSpan() =>
        CancelledCommandEndsItsSpan(ProbeDatabase.Sqlite());

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerCancelledCommandEndsItsSpan() =>
        CancelledCommandEndsItsSpan(ProbeDatabase.Server());

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SqliteDriverCallsRunUnderTheCommandSpan(
        bool anotherInterceptor
    )
    {
        await using var database = ProbeDatabase.Sqlite();
        var seen = new ConcurrentQueue<ActivitySpanId>();
        database.OnDriverCall(() =>
            seen.Enqueue(
                Activity.Current?.Source.Name == Source
                    ? Activity.Current.SpanId
                    : default
            )
        );
        // Two interceptors make EF Core await the Executing events in a
        // composite.
        IInterceptor[] extra = anotherInterceptor
            ? [new RequestTimingDbInterceptor()]
            : [];
        await using ProbeContext db = await database.SeedAsync(extra);
        using var log = new SpanLog(Source);
        Activity? before = Activity.Current;
        await db.Database.ExecuteSqlRawAsync("SELECT tasselli_probe()");
        db.Database.ExecuteSqlRaw("SELECT tasselli_probe()");
        _ = await db
            .Database.SqlQueryRaw<int>("SELECT tasselli_probe() AS \"Value\"")
            .ToListAsync();
        _ = db
            .Database.SqlQueryRaw<int>("SELECT tasselli_probe() AS \"Value\"")
            .ToList();
        Assert.Same(before, Activity.Current);
        Assert.Equal(4, log.Stopped.Count);
        Assert.Equal(log.Started.Count, log.Stopped.Count);
        Assert.Equal(log.Stopped.Select(x => x.SpanId), seen);
    }

    [Fact]
    public async Task AFailedOpenEndsTheCommandSpan()
    {
        string path = Path.Combine(
            Path.GetTempPath(),
            Guid.NewGuid().ToString("N"),
            "missing.db"
        );
        DbContextOptionsBuilder<ProbeContext> options =
            new DbContextOptionsBuilder<ProbeContext>().UseSqlite(
                "Data Source=" + path + ";Mode=ReadOnly"
            );
        options
            .UseTasselliDatabaseTracing()
            .AddInterceptors(new RequestTimingDbInterceptor());
        await using var db = new ProbeContext(options.Options);
        using var log = new SpanLog(Source);
        Activity? before = Activity.Current;
        await Assert.ThrowsAsync<SqliteException>(() =>
            db.Database.ExecuteSqlRawAsync("SELECT 1")
        );
        Assert.Throws<SqliteException>(() =>
            db.Database.ExecuteSqlRaw("SELECT 1")
        );
        Assert.Same(before, Activity.Current);
        await Assert.ThrowsAsync<SqliteException>(() => db.Items.ToListAsync());
        Assert.Equal(2, log.Stopped.Count);
        Assert.Equal(log.Started.Count, log.Stopped.Count);
        Assert.All(log.Stopped, span =>
        {
            Assert.Equal(ActivityStatusCode.Error, span.Status);
            Assert.Equal("SqliteException", span.GetTagItem("error.type"));
        });
    }

    [Fact]
    public async Task RegisteringTwiceKeepsOneSpanPerCommand()
    {
        await using var connection = new SqliteConnection(
            "Data Source=:memory:"
        );
        await connection.OpenAsync();
        var services = new ServiceCollection();
        services.AddDbContext<ProbeContext>(options =>
            options.UseSqlite(connection).UseTasselliDatabaseTracing()
        );
        services.AddTasselliDatabaseTracing<ProbeContext>();
        services.AddTasselliDatabaseTracing<ProbeContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        ProbeContext registered =
            scope.ServiceProvider.GetRequiredService<ProbeContext>();
        DbContextOptionsBuilder<ProbeContext> twiceOptions =
            new DbContextOptionsBuilder<ProbeContext>().UseSqlite(connection);
        twiceOptions.UseTasselliDatabaseTracing().UseTasselliDatabaseTracing();
        await using var twice = new ProbeContext(twiceOptions.Options);
        DbContextOptionsBuilder<ProbeContext> ownOptions =
            new DbContextOptionsBuilder<ProbeContext>()
                .UseSqlite(connection)
                .AddInterceptors(new DatabaseActivityInterceptor());
        ownOptions.UseTasselliDatabaseTracing();
        await using var own = new ProbeContext(ownOptions.Options);
        await registered.Database.EnsureCreatedAsync();
        foreach (ProbeContext db in new[] { registered, twice, own })
        {
            using var log = new SpanLog(Source);
            _ = await db.Items.ToListAsync();
            db.Database.ExecuteSqlRaw("SELECT 1");
            Assert.Equal(2, log.Stopped.Count);
            Assert.Equal(log.Started.Count, log.Stopped.Count);
        }
    }

    private static async Task QueriesGetOneSpanEach(ProbeDatabase database)
    {
        await using ProbeDatabase owner = database;
        await using ProbeContext db = await database.SeedAsync();
        using var log = new SpanLog(Source);
        _ = await db.Items.ToListAsync();
        Activity async = Assert.Single(log.Stopped);
        AssertTags(async, database.System, "SELECT");
        Assert.Equal("SELECT", async.DisplayName);
        Assert.Equal(ActivityKind.Client, async.Kind);
        Assert.Equal(ActivityStatusCode.Unset, async.Status);
        _ = db.Items.Where(x => x.Name == ProbeDatabase.Secret).ToList();
        Assert.Equal(2, log.Stopped.Count);
        AssertTags(log.Stopped.Last(), database.System, "SELECT");
        Assert.Equal(log.Started.Count, log.Stopped.Count);
        Assert.DoesNotContain(log.Stopped.SelectMany(Strings), x =>
            x.Contains(ProbeDatabase.Secret, StringComparison.Ordinal)
        );
    }

    private static async Task SaveChangesGetsOneSpan(ProbeDatabase database)
    {
        await using ProbeDatabase owner = database;
        await using ProbeContext db = await database.SeedAsync();
        using var log = new SpanLog(Source);
        db.Items.Add(new ProbeItem { Name = ProbeDatabase.Secret });
        await db.SaveChangesAsync();
        Activity async = Assert.Single(log.Stopped);
        AssertTags(async, database.System, null);
        Assert.Equal(database.System, async.DisplayName);
        db.Items.Add(new ProbeItem { Name = "sync" });
        db.SaveChanges();
        Assert.Equal(2, log.Stopped.Count);
        AssertTags(log.Stopped.Last(), database.System, null);
        Assert.Equal(log.Started.Count, log.Stopped.Count);
    }

    private static async Task BulkOperationsNameTheirOperation(
        ProbeDatabase database
    )
    {
        await using ProbeDatabase owner = database;
        await using ProbeContext db = await database.SeedAsync();
        using var log = new SpanLog(Source);
        await db.Items.ExecuteUpdateAsync(x => x.SetProperty(i => i.Count, 9));
        AssertTags(Assert.Single(log.Stopped), database.System, "UPDATE");
        await db.Items.ExecuteDeleteAsync();
        Assert.Equal(2, log.Stopped.Count);
        AssertTags(log.Stopped.Last(), database.System, "DELETE");
        Assert.Equal(log.Started.Count, log.Stopped.Count);
    }

    private static async Task ReaderSpanEndsAfterTheRowsAreRead(
        ProbeDatabase database
    )
    {
        await using ProbeDatabase owner = database;
        await using ProbeContext db = await database.SeedAsync();
        using var log = new SpanLog(Source);
        int rows = 0;
        await foreach (ProbeItem _ in db.Items.AsAsyncEnumerable())
        {
            rows++;
            Assert.Empty(log.Stopped);
        }
        Assert.Equal(3, rows);
        Assert.Single(log.Stopped);
        foreach (ProbeItem _ in db.Items.AsEnumerable())
        {
            Assert.Single(log.Stopped);
        }
        Assert.Equal(2, log.Stopped.Count);
        Assert.Equal(log.Started.Count, log.Stopped.Count);
    }

    private static async Task FailingCommandCarriesOnlyTheExceptionType(
        ProbeDatabase database
    )
    {
        await using ProbeDatabase owner = database;
        await using ProbeContext db = await database.SeedAsync();
        using var log = new SpanLog(Source);
        await Assert.ThrowsAnyAsync<Exception>(() =>
            db.Database.ExecuteSqlRawAsync(database.FailingSql)
        );
        Assert.ThrowsAny<Exception>(() =>
            db.Database.ExecuteSqlRaw(database.FailingSql)
        );
        Assert.Equal(2, log.Stopped.Count);
        Assert.Equal(log.Started.Count, log.Stopped.Count);
        foreach (Activity span in log.Stopped)
        {
            Assert.Equal(ActivityStatusCode.Error, span.Status);
            Assert.Null(span.StatusDescription);
            Assert.Empty(span.Events);
            Assert.Equal(
                new Dictionary<string, object?>
                {
                    ["db.system.name"] = database.System,
                    ["error.type"] = database.ExceptionType,
                },
                span.TagObjects.ToDictionary(x => x.Key, x => x.Value)
            );
            Assert.DoesNotContain(Strings(span), x =>
                x.Contains(ProbeDatabase.Secret, StringComparison.Ordinal)
            );
        }
    }

    private static async Task CancelledCommandEndsItsSpan(
        ProbeDatabase database
    )
    {
        await using ProbeDatabase owner = database;
        using var cancellation = new CancellationTokenSource();
        await using ProbeContext db = await database.SeedAsync(
            new CancelOnExecuting(cancellation)
        );
        using var log = new SpanLog(Source);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            db.Database.ExecuteSqlRawAsync("SELECT 7", cancellation.Token)
        );
        Activity span = Assert.Single(log.Stopped);
        Assert.Equal(log.Started.Count, log.Stopped.Count);
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
        Assert.Equal(
            nameof(OperationCanceledException),
            span.GetTagItem("error.type")
        );
    }

    private static void AssertTags(
        Activity span,
        string system,
        string? operation
    )
    {
        var expected = new Dictionary<string, object?>
        {
            ["db.system.name"] = system,
        };
        if (operation is not null)
        {
            expected["db.operation.name"] = operation;
        }
        Assert.Equal(
            expected,
            span.TagObjects.ToDictionary(x => x.Key, x => x.Value)
        );
    }

    private static IEnumerable<string> Strings(Activity span) =>
        SpanSnapshot.Of(span).Strings();
}
