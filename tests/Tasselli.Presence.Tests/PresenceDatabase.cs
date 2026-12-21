using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Infrastructure.Presence;
using Tasselli.Integrations.Tests;

namespace Tasselli.Presence.Tests;

// One presence database on SQLite (a temporary file) or on the disposable
// test server, and as many store instances over it as a test asks for.
internal sealed class PresenceDatabase : IAsyncDisposable
{
    private readonly bool _server;
    private readonly string? _file;
    private readonly DbContextOptions<PresenceContext> _options;

    public FaultInjector Faults { get; } = new();

    private PresenceDatabase(bool server)
    {
        _server = server;
        DbContextOptionsBuilder<PresenceContext> options = new();
        if (server)
        {
            TestServer.UseConnection(
                options,
                TestServer.ConnectionString(TestServer.NewDatabase("presence"))
            );
        }
        else
        {
            _file = Path.Combine(
                Path.GetTempPath(),
                "tasselli-presence-" + Guid.NewGuid().ToString("N") + ".db"
            );
            options.UseSqlite("Data Source=" + _file + ";Pooling=False");
        }
        options.AddInterceptors(Faults);
        _options = options.Options;
    }

    public static async Task<PresenceDatabase> CreateAsync(bool server)
    {
        PresenceDatabase database = new(server);
        await using PresenceContext context = database.Open();
        await context.Database.EnsureCreatedAsync();
        return database;
    }

    public PresenceContext Open() => new(_options);

    public EfPresenceStore<PresenceContext> Store() => new(new Factory(this));

    public async ValueTask DisposeAsync()
    {
        if (_server)
        {
            await using PresenceContext context = Open();
            await context.Database.EnsureDeletedAsync();
        }
        if (_file is not null)
        {
            File.Delete(_file);
        }
    }

    internal sealed class PresenceContext(
        DbContextOptions<PresenceContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyConfiguration(new PresenceEntryConfiguration());
    }

    // Fails every command on presence_entries while on, as a busy SQLite
    // database or a SQL Server deadlock victim does.
    internal sealed class FaultInjector : DbCommandInterceptor
    {
        public bool On { get; set; }

        // The text of every command while Recording.
        public bool Recording { get; set; }

        public System.Collections.Concurrent.ConcurrentQueue<string> Executed { get; } =
        [];

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Fail(command);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Fail(command);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<object>
        > ScalarExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<object> result,
            CancellationToken cancellationToken = default
        )
        {
            Fail(command);
            return ValueTask.FromResult(result);
        }

        private void Fail(DbCommand command)
        {
            if (Recording)
            {
                Executed.Enqueue(command.CommandText);
            }
            if (
                On
                && command.CommandText.Contains(
                    "presence_entries",
                    StringComparison.Ordinal
                )
            )
            {
                throw new Busy();
            }
        }

        internal sealed class Busy() : DbException("database is locked");
    }

    private sealed class Factory(PresenceDatabase database)
        : IDbContextFactory<PresenceContext>
    {
        public PresenceContext CreateDbContext() => database.Open();
    }
}
