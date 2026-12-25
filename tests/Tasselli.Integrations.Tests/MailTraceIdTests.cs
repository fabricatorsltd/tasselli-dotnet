using System.Collections.Immutable;
using System.Data.Common;
using System.Diagnostics;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Erasure;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Kernel.Common.Pagination;

namespace Tasselli.Integrations.Tests;

// The trace id of the request on mail_outbox: a column that exists only with
// ApplyTasselliMailTraceId.
public sealed class MailTraceIdTests
{
    private const string Column = "TraceId";
    private const string Ada = "ada@example.test";
    private const string Bea = "bea@example.test";
    private static readonly OffsetPaginationRequest Page =
        (OffsetPaginationRequest)
            PaginationParser.Parse(new(Page: 1, PageSize: 50)).Value;

    [Theory]
    [InlineData("sqlite")]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public void TheCallAddsOneNullableColumnAndItsIndex(string provider)
    {
        using var before = new PlainContext(Options(provider));
        using var after = new TracedContext(Options(provider));
        IRelationalModel plain = before
            .GetService<IDesignTimeModel>()
            .Model.GetRelationalModel();

        IReadOnlyList<MigrationOperation> operations = after
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                plain,
                after.GetService<IDesignTimeModel>().Model.GetRelationalModel()
            );

        Assert.Equal(2, operations.Count);
        AddColumnOperation column = Assert.IsType<AddColumnOperation>(
            operations[0]
        );
        Assert.Equal(("mail_outbox", Column), (column.Table, column.Name));
        Assert.True(column.IsNullable);
        Assert.Equal(32, column.MaxLength);
        Assert.False(column.IsUnicode);
        Assert.Null(column.DefaultValue);
        Assert.Null(column.DefaultValueSql);
        CreateIndexOperation index = Assert.IsType<CreateIndexOperation>(
            operations[1]
        );
        Assert.Equal("mail_outbox", index.Table);
        Assert.Equal([Column], index.Columns);
        Assert.False(index.IsUnique);
        Assert.Null(index.Filter);
        Assert.DoesNotContain(
            plain.Tables.SelectMany(table => table.Columns),
            item => item.Name == Column
        );
    }

    [Fact]
    public void TheCallIsRefusedBeforeTheTableTwiceAndOverAHostColumn()
    {
        Assert.Contains(
            "MailOutboxConfiguration",
            Refusal(_ => { }),
            StringComparison.Ordinal
        );
        Assert.Contains(
            Column,
            Refusal(model =>
                model
                    .ApplyConfiguration(new MailOutboxConfiguration())
                    .ApplyTasselliMailTraceId()
            ),
            StringComparison.Ordinal
        );
        Assert.Contains(
            Column,
            Refusal(model =>
                model.ApplyConfiguration(
                    new MailOutboxConfiguration(customize: builder =>
                        builder.Property<string?>(Column)
                    )
                )
            ),
            StringComparison.Ordinal
        );
        Assert.Contains(
            Column,
            Refusal(model =>
                model.ApplyConfiguration(
                    new MailOutboxConfiguration(customize: builder =>
                        builder
                            .Property<string?>("Request")
                            .HasColumnName("traceid")
                    )
                )
            ),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task WithoutTheCallNothingIsStoredOrRead()
    {
        var commands = new Commands();
        await using var mail = new MailHarness(false, commands);
        await mail.InitializeAsync();
        using Activity request = Request();

        Guid sent = await mail.EnqueueAsync(Ada);
        Assert.Equal(1, await mail.DispatchAsync());
        await mail.EnqueueAsync(Bea);
        MailOutboxEntry[] entries = await FindAsync(mail.Outbox, new());
        await mail.EraseAsync(mail.Scope(Ada));

        Assert.Equal(2, entries.Length);
        Assert.All(entries, entry => Assert.Null(entry.TraceId));
        Assert.Equal(
            EfMailErasure<MailOutboxContext>.Placeholder,
            (await mail.RowAsync(sent)).Recipient
        );
        Assert.NotEmpty(commands.Texts);
        Assert.DoesNotContain(commands.Texts, text =>
            text.Contains(Column, StringComparison.OrdinalIgnoreCase)
            || text.Contains(Id(request), StringComparison.Ordinal)
        );
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                FindAsync(mail.Outbox, new() { TraceId = Id(request) })
            );
        Assert.Contains(
            "ApplyTasselliMailTraceId",
            error.Message,
            StringComparison.Ordinal
        );
    }

    // A column of the same name that the host added is not Tasselli's: it is
    // neither written, read nor cleared.
    [Fact]
    public async Task AHostColumnOfTheSameNameStaysItsOwn()
    {
        await using var mail = new MailHarness(false, builder =>
            builder.Property<string?>(Column)
        );
        await mail.InitializeAsync();
        using Activity request = Request();
        Guid id = await mail.EnqueueAsync(Ada);
        Assert.Null(await StoredAsync(mail.Fixture, id));
        await using (MailOutboxContext context = mail.Fixture.CreateDbContext())
        {
            await context
                .Set<MailOutboxRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => EF.Property<string?>(row, Column),
                        "the host's"
                    )
                );
        }
        await mail.SetStateAsync(id, MailOutboxState.Accepted);

        Assert.Null(Assert.Single(await FindAsync(mail.Outbox, new())).TraceId);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            FindAsync(mail.Outbox, new() { TraceId = Id(request) })
        );
        await mail.EraseAsync(mail.Scope(Ada));

        Assert.Equal("the host's", await StoredAsync(mail.Fixture, id));
    }

    [Fact]
    public Task EveryEnqueueKeepsTheTraceOfItsRequest() => Enqueues(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresEveryEnqueueKeepsTheTraceOfItsRequest() =>
        Enqueues(true);

    [Fact]
    public async Task TheDispatcherNeitherUsesNorSendsTheId()
    {
        await using var mail = new MailHarness(
            false,
            outbox: null,
            traceId: true
        );
        await mail.InitializeAsync();
        string id;
        Guid item;
        using (Activity request = Request())
        {
            id = Id(request);
            item = await mail.EnqueueAsync(Ada);
        }

        using Activity worker = Request();
        Assert.Equal(1, await mail.DispatchAsync());

        OutgoingMail sent = Assert.Single(mail.Transport.Sent);
        string content = JsonSerializer.Serialize(sent);
        Assert.Contains(Ada, content, StringComparison.Ordinal);
        Assert.DoesNotContain(id, content, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(id, await StoredAsync(mail.Fixture, item));
        Assert.Equal(
            MailOutboxState.Accepted,
            (await mail.RowAsync(item)).State
        );
    }

    // The host's code in the dispatcher sees the entry without the id, so no
    // renderer can write it in a mail.
    [Fact]
    public async Task ARendererDoesNotSeeTheId()
    {
        await using var fixture = new MailOutboxFixture { TraceId = true };
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var seen = new Locales();
        await using ServiceProvider provider = fixture.Services(
            new(),
            extra: services =>
                services.AddSingleton<IMailOutboxLocaleResolver>(seen)
        );
        using Activity request = Request();
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item());
        Assert.Equal(
            1,
            await provider
                .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
                .DispatchOnceAsync()
        );

        Assert.Null(Assert.Single(seen.Entries).TraceId);
        Assert.Equal(
            Id(request),
            Assert.Single(await FindAsync(outbox, new())).TraceId
        );
    }

    [Fact]
    public Task AnErasureClearsTheIdOfTheRowsItKeeps() => Erased(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnErasureClearsTheIdOfTheRowsItKeeps() => Erased(true);

    private static async Task Enqueues(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres)
        {
            TraceId = true,
        };
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(new());
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        IMailOutboxWriter writer =
            provider.GetRequiredService<IMailOutboxWriter>();

        // Before any trace: no id.
        Assert.Null(Activity.Current);
        Guid without = (
            await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item())
        ).ItemId;
        string first;
        Guid single;
        Guid[] batch;
        Guid written;
        using (Activity request = Request())
        {
            first = Id(request);
            Assert.False(request.Recorded);
            single = (
                await outbox.EnqueueAndSaveAsync(
                    MailOutboxFixture.Item() with
                    {
                        DeduplicationKey = "once",
                    }
                )
            ).ItemId;
            batch =
            [
                .. (
                    await ((IBatchMailOutbox)outbox).EnqueueManyAndSaveAsync(
                        [MailOutboxFixture.Item(), MailOutboxFixture.Item(Bea)],
                        default
                    )
                ).Select(result => result!.ItemId),
            ];
            await using MailOutboxContext context = fixture.CreateDbContext();
            written = (
                await writer.EnqueueAsync(MailOutboxFixture.Item(), context)
            ).ItemId;
            await context.SaveChangesAsync();
        }
        string second;
        Guid other;
        using (Activity request = Request())
        {
            second = Id(request);
            // A duplicate leaves the first row as it is.
            MailEnqueueResult again = await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    DeduplicationKey = "once",
                }
            );
            Assert.True(again.Duplicate);
            Assert.Empty(await FindAsync(outbox, new() { TraceId = second }));
            other = (
                await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item())
            ).ItemId;
        }
        Guid hierarchical;
        using (Activity old = Request(ActivityIdFormat.Hierarchical))
        {
            hierarchical = (
                await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item())
            ).ItemId;
        }

        MailOutboxEntry[] found = await FindAsync(
            outbox,
            new() { TraceId = first }
        );
        Assert.Equal(
            new[] { single, written }.Concat(batch).Order(),
            found.Select(entry => entry.Id).Order()
        );
        Assert.All(found, entry => Assert.Equal(first, entry.TraceId));
        Assert.Equal(
            other,
            Assert
                .Single(await FindAsync(outbox, new() { TraceId = second }))
                .Id
        );
        Assert.Single(
            await FindAsync(outbox, new() { TraceId = first, Recipient = Bea })
        );
        Dictionary<Guid, string?> all = (
            await FindAsync(outbox, new())
        ).ToDictionary(entry => entry.Id, entry => entry.TraceId);
        Assert.Equal(7, all.Count);
        Assert.Null(all[without]);
        Assert.Null(all[hierarchical]);
    }

    private static async Task Erased(bool postgres)
    {
        await using var mail = new MailHarness(
            postgres,
            outbox: null,
            traceId: true
        );
        await mail.InitializeAsync();
        using Activity request = Request();
        Guid accepted = await mail.EnqueueAsync(Ada);
        Guid unknown = await mail.EnqueueAsync(Ada);
        Guid retried = await mail.EnqueueAsync(Ada);
        Guid held = await mail.EnqueueAsync(Ada);
        Guid copied = await mail.EnqueueAsync(Bea, cc: [Ada]);
        await mail.SetStateAsync(accepted, MailOutboxState.Accepted);
        await mail.SetStateAsync(unknown, MailOutboxState.UnknownOutcome);
        await mail.SetStateAsync(
            retried,
            MailOutboxState.Pending,
            keepPayload: true,
            unknownAttempts: 1
        );
        await mail.SetStateAsync(held, MailOutboxState.Accepted);
        await mail.AddPreviewAsync(held, new("en", null, "Hi", "Hi", null));
        await mail.CorruptPreviewAsync(held);

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(Ada));

        // Three rows of the subject and the copy list of the fourth.
        Assert.Equal(
            4,
            report.Single(store => store.Store == "mail_outbox").Redacted
        );
        foreach (Guid id in new[] { accepted, unknown, retried, held })
        {
            Assert.Null(await StoredAsync(mail.Fixture, id));
        }
        Assert.Equal(Id(request), await StoredAsync(mail.Fixture, copied));
        Assert.Equal(
            copied,
            Assert
                .Single(
                    await FindAsync(
                        mail.Outbox,
                        new() { TraceId = Id(request) }
                    )
                )
                .Id
        );
    }

    private static Activity Request(
        ActivityIdFormat format = ActivityIdFormat.W3C
    )
    {
        var activity = new Activity("request");
        activity.SetIdFormat(format);
        activity.Start();
        return activity;
    }

    private static string Id(Activity activity) =>
        activity.TraceId.ToHexString();

    private static async Task<MailOutboxEntry[]> FindAsync(
        IMailOutbox outbox,
        MailOutboxFilter filter
    ) => [.. (await outbox.QueryAsync(filter, Page)).Items];

    private static async Task<string?> StoredAsync(
        MailOutboxFixture fixture,
        Guid id
    )
    {
        await using MailOutboxContext context = fixture.CreateDbContext();
        return await context
            .Set<MailOutboxRecord>()
            .Where(row => row.Id == id)
            .Select(row => EF.Property<string?>(row, Column))
            .SingleAsync();
    }

    private static string Refusal(Action<ModelBuilder> map)
    {
        var model = new ModelBuilder();
        map(model);
        return Assert
            .Throws<InvalidOperationException>(() =>
                model.ApplyTasselliMailTraceId()
            )
            .Message;
    }

    private static DbContextOptions Options(string provider)
    {
        var builder = new DbContextOptionsBuilder();
        _ = provider switch
        {
            "sqlite" => builder.UseSqlite("Data Source=:memory:"),
            "postgres" => builder.UseNpgsql("Host=postgres.invalid"),
            _ => builder.UseSqlServer("Server=sqlserver.invalid"),
        };
        return builder.Options;
    }

    private class PlainContext(DbContextOptions options) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyConfiguration(new MailOutboxConfiguration());
    }

    private sealed class TracedContext(DbContextOptions options)
        : PlainContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliMailTraceId();
        }
    }

    private sealed class Locales : IMailOutboxLocaleResolver
    {
        public List<MailOutboxEntry> Entries { get; } = [];

        public ValueTask<string?> ResolveAsync(
            MailOutboxEntry item,
            CancellationToken cancellationToken
        )
        {
            Entries.Add(item);
            return ValueTask.FromResult<string?>("en");
        }
    }

    // Every statement with its parameters.
    private sealed class Commands : DbCommandInterceptor
    {
        public List<string> Texts { get; } = [];

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Record(command);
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
            Record(command);
            return ValueTask.FromResult(result);
        }

        private void Record(DbCommand command)
        {
            Texts.Add(command.CommandText);
            Texts.AddRange(
                command
                    .Parameters.Cast<DbParameter>()
                    .Select(parameter => parameter.Value?.ToString() ?? "")
            );
        }
    }
}
