using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The trace id of the request on notifications, and on the mails made from
// them: columns that exist only with their model calls.
public sealed class NotificationTraceIdTests
{
    private const string Column = "TraceId";
    private const string Scope = "a/1";
    private static readonly TenantDatabase Database = new(0);

    [Theory]
    [InlineData("sqlite")]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public void TheCallAddsOneNullableColumnAndItsIndex(string provider)
    {
        using var before = new PlainModel(Options(provider));
        using var after = new TracedModel(Options(provider));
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
        Assert.Equal(("notifications", Column), (column.Table, column.Name));
        Assert.True(column.IsNullable);
        Assert.Equal(32, column.MaxLength);
        Assert.Null(column.DefaultValue);
        Assert.Null(column.DefaultValueSql);
        CreateIndexOperation index = Assert.IsType<CreateIndexOperation>(
            operations[1]
        );
        Assert.Equal("notifications", index.Table);
        Assert.Equal([Column], index.Columns);
        Assert.False(index.IsUnique);
        Assert.Null(index.Filter);
        Assert.DoesNotContain(
            plain.Tables.SelectMany(table => table.Columns),
            item => item.Name == Column
        );
    }

    [Fact]
    public void TheCallIsRefusedBeforeTheTableAndTwice()
    {
        var model = new ModelBuilder();
        InvalidOperationException early =
            Assert.Throws<InvalidOperationException>(() =>
                model.ApplyTasselliNotificationTraceId()
            );
        Assert.Contains(
            "ApplyTasselliNotifications",
            early.Message,
            StringComparison.Ordinal
        );
        model.ApplyTasselliNotifications().ApplyTasselliNotificationTraceId();
        Assert.Throws<InvalidOperationException>(() =>
            model.ApplyTasselliNotificationTraceId()
        );
    }

    [Fact]
    public async Task WithoutTheCallNothingIsStoredOrRead()
    {
        await using NotificationStoreFixture fixture = await MailAsync(null);
        fixture.Commands.Recording = true;
        using Activity request = Request();

        await PublishAsync(fixture, "s-1");
        await DrainAsync(fixture);
        await EraseAsync(fixture);

        Assert.Equal(1, await fixture.CountAsync<MailOutboxRecord>());
        Assert.NotEmpty(fixture.Commands.Executed);
        Assert.DoesNotContain(fixture.Commands.Executed, command =>
            command.Text.Contains(Column, StringComparison.OrdinalIgnoreCase)
            || command.Values.Any(value => value as string == Id(request))
        );
    }

    [Fact]
    public Task AMailKeepsTheTraceOfThePublication() => MailsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AMailKeepsTheTraceOfThePublicationOnTheTestServer() =>
        MailsAsync(true);

    // Without the column of the notifications a mail has no id, and never the
    // one of the worker.
    [Fact]
    public async Task WithoutTheColumnOfTheNotificationsAMailHasNoId()
    {
        await using NotificationStoreFixture fixture = await MailAsync(
            options => new MailTracedContext(options)
        );
        using (Request())
        {
            await PublishAsync(fixture, "s-1");
        }

        using Activity worker = Request();
        await DrainAsync(fixture);

        Assert.Equal([null], await MailIdsAsync(fixture));
    }

    [Fact]
    public async Task ADigestKeepsNoIdAndItsNotificationsKeepTheirOwn()
    {
        await using NotificationStoreFixture fixture = await MailAsync(
            options => new TracedContext(options)
        );
        var ids = new List<string>();
        for (int number = 1; number <= 2; number++)
        {
            using Activity request = Request();
            ids.Add(Id(request));
            await PublishAsync(fixture, "s-" + number, DigestType);
        }
        using Activity worker = Request();
        await DrainAsync(fixture);
        Assert.Empty(await MailIdsAsync(fixture));
        fixture.Clock.Now = fixture.Clock.Now.AddDays(1).AddHours(12);
        await DrainAsync(fixture);

        Assert.Equal([null], await MailIdsAsync(fixture));
        Assert.Equal(ids.Order(), (await StoredAsync(fixture)).Values.Order());
    }

    [Fact]
    public Task AnErasureClearsTheIdOfTheNotificationsItKeeps() =>
        ErasedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AnErasureClearsTheIdOfTheNotificationsItKeepsOnTheTestServer() =>
        ErasedAsync(true);

    private static async Task MailsAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await MailAsync(
            options => new TracedContext(options),
            server
        );
        // A row from before the call, or of an older node.
        Assert.Null(Activity.Current);
        await PublishAsync(fixture, "old");
        string id;
        using (Activity request = Request())
        {
            id = Id(request);
            Assert.False(request.Recorded);
            await PublishAsync(fixture, "new");
        }
        using (Request())
        {
            // A repeated publication leaves the first row as it is.
            await PublishAsync(fixture, "new");
        }

        using Activity worker = Request();
        await DrainAsync(fixture);

        Dictionary<string, string?> stored = await StoredAsync(fixture);
        Assert.Equal(2, stored.Count);
        Assert.Null(stored["old"]);
        Assert.Equal(id, stored["new"]);
        Assert.Equal([null, id], await MailIdsAsync(fixture));
        await using DbContext context = fixture.Open(0);
        Assert.Equal(
            "new",
            await context
                .Set<NotificationRecord>()
                .Where(row => EF.Property<string?>(row, Column) == id)
                .Select(row => row.SourceKey)
                .SingleAsync()
        );
    }

    // The three kinds of notification that stay: the subject wrote it, is
    // mentioned in it or is the staff member behind it.
    private static async Task ErasedAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await MailAsync(
            options => new TracedContext(options),
            server
        );
        AuthenticationSubject subject = Subject(1);
        AuthenticationSubject reader = Subject(2);
        string id;
        using (Activity request = Request())
        {
            id = Id(request);
            await fixture.PublishAsync(
                Publication(
                    Scope,
                    "written",
                    InboxAudience.ForGroup("team")
                ) with
                {
                    Actor = subject,
                }
            );
            await fixture.PublishAsync(
                Publication(
                    Scope,
                    "mentions",
                    InboxAudience.ForGroup("team")
                ) with
                {
                    Mentions = [subject],
                }
            );
            await fixture
                .Services.GetRequiredService<ITasselliInboxPublisher>()
                .PublishTasselliAndSaveAsync(
                    Publication(
                        NotificationKeys.AccountScope,
                        "staff:" + NotificationSubjects.Key(subject),
                        InboxAudience.ForSubject(reader),
                        SecurityType
                    ) with
                    {
                        PublisherApp = "tasselli",
                        Params = default,
                    },
                    default
                );
            await fixture.PublishAsync(
                Publication(Scope, "other", InboxAudience.ForGroup("team"))
            );
            await fixture.PublishAsync(
                Publication(Scope, "own", InboxAudience.ForSubject(subject))
            );
        }
        Dictionary<string, string?> before = await StoredAsync(fixture);
        Assert.Equal(5, before.Count);
        Assert.All(before.Values, value => Assert.Equal(id, value));

        await EraseAsync(fixture);

        Dictionary<string, string?> after = await StoredAsync(fixture);
        Assert.Equal(4, after.Count);
        Assert.Equal(
            "other",
            Assert.Single(after, row => row.Value is not null).Key
        );
        Assert.Equal(id, after["other"]);
        Assert.Contains("written", after.Keys);
        Assert.Contains("mentions", after.Keys);
        Assert.Contains(after.Keys, key =>
            key.StartsWith("staff:erased-", StringComparison.Ordinal)
        );
    }

    private static async Task<NotificationStoreFixture> MailAsync(
        Func<DbContextOptions<TenantStoreContext>, TenantStoreContext>? context,
        bool server = false
    )
    {
        NotificationStoreFixture fixture = await CreateAsync(
            server,
            realOutbox: true,
            context: context
        );
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        return fixture;
    }

    private static Task<InboxPublishResult> PublishAsync(
        NotificationStoreFixture fixture,
        string source,
        string type = MailType
    ) => fixture.PublishAsync(Publication(Scope, source, type: type));

    private static async Task EraseAsync(NotificationStoreFixture fixture)
    {
        AuthenticationSubject subject = Subject(1);
        var store = new EfNotificationErasure(
            fixture.Router,
            NullLogger<EfNotificationErasure>.Instance
        );
        Assert.All(
            await store.EraseAsync(
                new SubjectErasureScope(
                    Guid.NewGuid(),
                    subject.Authority,
                    subject.UserId.ToString("D"),
                    NotificationSubjects.Key(subject),
                    fixture.Clock.GetUtcNow()
                ),
                default
            ),
            report => Assert.Equal(SubjectErasureOutcome.Done, report.Outcome)
        );
    }

    private static async Task DrainAsync(NotificationStoreFixture fixture)
    {
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        for (int round = 0; round < 100; round++)
        {
            if (!await dispatcher.PassAsync(Database, default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The dispatcher never went idle.");
    }

    private static async Task<Dictionary<string, string?>> StoredAsync(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationRecord>()
            .Select(row => new
            {
                row.SourceKey,
                TraceId = EF.Property<string?>(row, Column),
            })
            .ToDictionaryAsync(row => row.SourceKey, row => row.TraceId);
    }

    // The ids of the queued mails, those without one first.
    private static async Task<IEnumerable<string?>> MailIdsAsync(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        string?[] ids = await context
            .Set<MailOutboxRecord>()
            .Select(row => EF.Property<string?>(row, Column))
            .ToArrayAsync();
        return ids.OrderBy(id => id is not null);
    }

    private static Activity Request()
    {
        var activity = new Activity("request");
        activity.SetIdFormat(ActivityIdFormat.W3C);
        activity.Start();
        return activity;
    }

    private static string Id(Activity activity) =>
        activity.TraceId.ToHexString();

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

    private class PlainModel(DbContextOptions options) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliNotifications();
    }

    private sealed class TracedModel(DbContextOptions options)
        : PlainModel(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliNotificationTraceId();
        }
    }

    private class MailTracedContext(
        DbContextOptions<TenantStoreContext> options
    ) : TenantStoreContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliMailTraceId();
        }
    }

    private sealed class TracedContext(
        DbContextOptions<TenantStoreContext> options
    ) : MailTracedContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliNotificationTraceId();
        }
    }
}
