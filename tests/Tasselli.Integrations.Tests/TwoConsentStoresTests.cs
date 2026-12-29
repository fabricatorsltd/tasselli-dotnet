using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Consents;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// Mailboxes beside a second feature in one host and one database. Both know the
// same connection id, the same account and the same person, so whatever one
// did to the other would show.
public sealed class TwoConsentStoresTests
{
    private const string Id = "Box";

    [Fact]
    public Task Each_disconnect_and_pass_works_on_its_own_rows() =>
        DisconnectAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Each_disconnect_and_pass_works_on_its_own_rows_on_the_server() =>
        DisconnectAsync(server: true);

    [Fact]
    public Task Each_erasure_ends_its_own_consents() =>
        EraseAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Each_erasure_ends_its_own_consents_on_the_server() =>
        EraseAsync(server: true);

    [Fact]
    public Task Each_recovery_works_on_its_own_tables() =>
        RecoverAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Each_recovery_works_on_its_own_tables_on_the_server() =>
        RecoverAsync(server: true);

    [Fact]
    public async Task Both_workers_run()
    {
        await using Host host = await Host.CreateAsync(server: false);
        IHostedService[] workers =
        [
            .. host.Services.GetServices<IHostedService>(),
        ];
        Assert.Equal(
            [typeof(MailboxGrantWorker), typeof(NotebookWorker)],
            workers.Select(worker => worker.GetType())
        );

        // The first thing a pass does is to make the key of its table.
        foreach (IHostedService worker in workers)
        {
            await worker.StartAsync(default);
        }
        using var guard = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        while (
            await host.CountAsync<MailboxGrantRecord>() == 0
            || await host.CountAsync<NotebookGrantRecord>() == 0
        )
        {
            await Task.Delay(20, guard.Token);
        }
        foreach (IHostedService worker in workers)
        {
            await worker.StopAsync(default);
        }

        Assert.Equal(1, await host.CountAsync<MailboxGrantRecord>());
        Assert.Equal(1, await host.CountAsync<NotebookGrantRecord>());
    }

    private static async Task DisconnectAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectBothAsync();
        MailboxGrantRecord mailbox = (await host.MailboxAsync())!;
        NotebookGrantRecord notebook = (await host.NotebookAsync())!;

        // The same id and account, under keys and seals of their own.
        Assert.Equal(mailbox.KeyHash, notebook.KeyHash);
        Assert.NotEqual(mailbox.AccountHash, notebook.AccountHash);
        Assert.Null(
            Notebooks.Seal.Open(
                host.Protector,
                Notebooks.Seal.Grant(Id, null),
                mailbox.ProtectedPayload!
            )
        );
        Assert.Null(
            MailboxGrantSeal.Open(
                host.Protector,
                MailboxGrantSeal.Grant(Id, null),
                notebook.ProtectedPayload!
            )
        );

        // The two payloads differ in shape too, so the scopes are compared.
        Assert.Equal(
            ("mailbox-grants", "notebook-grants"),
            (
                MailboxGrantSeal.Grant(Id, null).Authority,
                Notebooks.Seal.Grant(Id, null).Authority
            )
        );

        await using (TwoContext context = host.CreateDbContext())
        {
            Assert.True(
                await host.Notebooks.DisconnectAsync(
                    Id,
                    context,
                    revokeAtProvider: true,
                    host.Log,
                    default
                )
            );
            await context.SaveChangesAsync();
        }
        Assert.Null(await host.NotebookAsync());
        Assert.Equal(0, await host.CountAsync<MailboxRevocationRecord>());
        Assert.Equal(1, await host.CountAsync<NotebookRevocationRecord>());

        // The pass of the mailboxes finds nothing that is due.
        host.Clock.Advance(ConsentRevocations.Wait);
        await host.PassAsync<MailboxGrantRecord, MailboxRevocationRecord>();
        Assert.Empty(host.Revocation.Calls);
        await host.PassAsync<NotebookGrantRecord, NotebookRevocationRecord>();
        Assert.Equal(["notebook-token"], host.Revocation.Tokens);
        Assert.Equal(
            mailbox.ProtectedPayload,
            (await host.MailboxAsync())!.ProtectedPayload
        );
    }

    private static async Task EraseAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectBothAsync();
        ISubjectErasureParticipant[] participants =
        [
            .. host.Services.GetServices<ISubjectErasureParticipant>(),
        ];
        Assert.Equal(
            [
                "tasselli.mailbox-grants mailbox_grants mailbox_revocations",
                "tasselli.notebook-grants notebook_grants notebook_revocations",
            ],
            participants.Select(item =>
                item.Name + " " + string.Join(' ', item.Stores)
            )
        );

        await participants[1]
            .EraseAsync(
                new(new(MailboxGrantFixture.Ada, "operator"), host.Clock.Now),
                default
            );
        Assert.NotNull((await host.NotebookAsync())!.EndedUtcTicks);
        Assert.Null((await host.NotebookAsync())!.SubjectKey);
        Assert.Null((await host.MailboxAsync())!.EndedUtcTicks);
        Assert.Equal(0, await host.CountAsync<MailboxRevocationRecord>());

        await participants[0]
            .EraseAsync(
                new(new(MailboxGrantFixture.Ada, "operator"), host.Clock.Now),
                default
            );
        Assert.NotNull((await host.MailboxAsync())!.EndedUtcTicks);
        Assert.Equal(1, await host.CountAsync<MailboxRevocationRecord>());
    }

    private static async Task RecoverAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectBothAsync();
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        IRecoveryStep[] steps =
        [
            .. scope.ServiceProvider.GetServices<IRecoveryStep>(),
        ];
        Assert.Equal(
            [
                "tasselli.mailbox-grants.keys",
                "tasselli.mailbox-grants",
                "tasselli.notebook-grants.keys",
                "tasselli.notebook-grants",
            ],
            steps.Select(step => step.Name)
        );

        // An event of the mailboxes says nothing about the same id elsewhere.
        var history = new FakeRecoveryContext
        {
            Apply = true,
            History = [new MailboxDisconnected(Id)],
        };
        foreach (IRecoveryStep step in steps)
        {
            Assert.True(await step.AppliesAsync(default));
            await step.RunAsync(history, default);
        }
        Assert.Null(await host.MailboxAsync());
        Assert.NotNull(await host.NotebookAsync());
        Assert.Equal(1, await host.CountAsync<MailboxRevocationRecord>());
        Assert.Equal(0, await host.CountAsync<NotebookRevocationRecord>());

        // In a copy each empties its own tables.
        await steps[3]
            .RunAsync(
                new FakeRecoveryContext
                {
                    Apply = true,
                    Purpose = RecoveryPurpose.Copy,
                },
                default
            );
        Assert.Equal(0, await host.CountAsync<NotebookGrantRecord>());
        Assert.Equal(1, await host.CountAsync<MailboxGrantRecord>());
        Assert.Equal(1, await host.CountAsync<MailboxRevocationRecord>());
        Assert.Empty(host.Revocation.Calls);
    }

    private sealed class Host : IDbContextFactory<TwoContext>, IAsyncDisposable
    {
        private readonly DbContextOptions<TwoContext> _options;
        private readonly string? _path;

        public TestClock Clock { get; } = new();
        public PlayedProtector Protector { get; } = new();
        public PlayedRevocation Revocation { get; } = new();
        public PlayedLog Log { get; } = new();
        public ServiceProvider Services { get; }
        public ConsentWriter<
            NotebookGrantRecord,
            NotebookRevocationRecord
        > Notebooks =>
            Services.GetRequiredService<
                ConsentWriter<NotebookGrantRecord, NotebookRevocationRecord>
            >();

        private Host(bool server)
        {
            var builder = new DbContextOptionsBuilder<TwoContext>();
            if (server)
            {
                TestServer.Use(builder, "two_consents");
            }
            else
            {
                _path = Path.Combine(
                    Path.GetTempPath(),
                    "tasselli-two-" + Guid.NewGuid().ToString("N") + ".db"
                );
                builder.UseSqlite($"Data Source={_path};Pooling=False");
            }
            _options = builder.Options;
            Services = new ServiceCollection()
                .AddLogging(logging => logging.AddProvider(Log))
                .AddSingleton<TimeProvider>(Clock)
                .AddSingleton<ISecretProtector>(Protector)
                .AddScoped<IProviderTokenRevocation>(_ => Revocation)
                .AddScoped<IMailboxGrantRenewal>(_ => new PlayedRenewal())
                .AddScoped<IMailConnectionAuthority>(_ => new PlayedAuthority())
                .AddSingleton<IDbContextFactory<TwoContext>>(this)
                .AddTasselliMailboxGrants<TwoContext>()
                .AddNotebookGrants()
                .BuildServiceProvider(validateScopes: true);
        }

        public static async Task<Host> CreateAsync(bool server)
        {
            var host = new Host(server);
            await using TwoContext context = host.CreateDbContext();
            await context.Database.EnsureCreatedAsync();
            return host;
        }

        public TwoContext CreateDbContext() => new(_options);

        // In one save of one context.
        public async Task ConnectBothAsync()
        {
            ProviderAccountKey account = MailboxGrantFixture.Account("one");
            string person = InboxRealtimeGroups.SubjectKey(
                MailboxGrantFixture.Ada
            );
            var mailbox = new MailboxGrant(
                Id,
                null,
                Clock.Now.UtcTicks,
                account.ProviderId,
                person,
                MailCapability.Send,
                true,
                Clock.Now,
                null,
                MailboxGrantSeal.Protect(
                    Protector,
                    MailboxGrantSeal.Grant(Id, null),
                    new(account, "client", ["mail"], "mailbox-token")
                )
            );
            var notebook = new NotebookGrant(
                Id,
                null,
                Clock.Now.UtcTicks,
                account.ProviderId,
                person,
                true,
                Clock.Now,
                null,
                Tasselli.Integrations.Tests.Notebooks.Seal.Protect(
                    Protector,
                    Tasselli.Integrations.Tests.Notebooks.Seal.Grant(Id, null),
                    new NotebookSecret(
                        account,
                        "client",
                        ["notes"],
                        "notebook-token"
                    )
                )
            );
            await PassAsync<MailboxGrantRecord, MailboxRevocationRecord>();
            await PassAsync<NotebookGrantRecord, NotebookRevocationRecord>();
            await using TwoContext context = CreateDbContext();
            await Services
                .GetRequiredService<IMailboxGrantWriter>()
                .SaveAsync(
                    new(
                        Id,
                        null,
                        1,
                        MailboxGrantFixture.Ada,
                        account,
                        MailProvider.Gmail,
                        "mailbox",
                        "ada@example.test",
                        MailCapability.Send,
                        Clock.Now,
                        mailbox
                    ),
                    context
                );
            await Notebooks.SaveAsync(
                notebook,
                account,
                Clock.Now,
                row => row.Writes = notebook.Writes,
                context,
                default
            );
            await context.SaveChangesAsync();
        }

        public async Task PassAsync<TGrant, TRevocation>()
            where TGrant : ConsentGrantRecord, new()
            where TRevocation : ConsentRevocationRecord, new() =>
            await Services
                .GetRequiredService<ConsentPass<TGrant, TRevocation>>()
                .RunAsync(
                    Services
                        .GetRequiredService<
                            ConsentDatabases<TGrant, TRevocation>
                        >()
                        .Single,
                    default
                );

        public Task<MailboxGrantRecord?> MailboxAsync() =>
            GrantAsync<MailboxGrantRecord>();

        public Task<NotebookGrantRecord?> NotebookAsync() =>
            GrantAsync<NotebookGrantRecord>();

        public async Task<int> CountAsync<T>()
            where T : class
        {
            await using TwoContext context = CreateDbContext();
            return await context.Set<T>().CountAsync();
        }

        public async ValueTask DisposeAsync()
        {
            await Services.DisposeAsync();
            await using (TwoContext context = CreateDbContext())
            {
                await context.Database.EnsureDeletedAsync();
            }
            if (_path is not null)
            {
                File.Delete(_path);
            }
        }

        private async Task<T?> GrantAsync<T>()
            where T : ConsentGrantRecord
        {
            string key = ConsentKeys.OfConnection(Id);
            await using TwoContext context = CreateDbContext();
            return await context
                .Set<T>()
                .AsNoTracking()
                .SingleOrDefaultAsync(row => row.KeyHash == key);
        }
    }
}

internal sealed class TwoContext(DbContextOptions<TwoContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliMailboxGrants();
        modelBuilder.Entity<NotebookGrantRecord>(builder =>
            ConsentColumns.Grant(builder, null, Notebooks.Names.GrantTable)
        );
        modelBuilder.Entity<NotebookRevocationRecord>(builder =>
            ConsentColumns.Revocation(
                builder,
                null,
                Notebooks.Names.RevocationTable
            )
        );
    }
}

internal sealed class NotebookGrantRecord : ConsentGrantRecord
{
    public bool Writes { get; set; }
}

internal sealed class NotebookRevocationRecord : ConsentRevocationRecord;

internal sealed class NotebookStorage()
    : ConsentStorage<NotebookGrantRecord, NotebookRevocationRecord>(
        Notebooks.Names,
        Notebooks.Seal,
        Meter.CreateCounter<long>("tests.notebook.revocations"),
        "Tests.Notebook"
    )
{
    private static readonly Meter Meter = new("Tests.Notebooks");

    public static NotebookStorage Instance { get; } = new();

    public override TimeSpan? RenewIdleAfter(IServiceProvider services) => null;

    public override ConsentIdleRenewal<NotebookGrantRecord> Renewal(
        IServiceProvider services
    ) => throw new NotSupportedException();

    public override string? RenewalFailure(Exception error) => null;

    public override Exception Conflict() => new InvalidOperationException();

    public override string? Disconnected(RecoveryEvent item) => null;

    protected override Task ReportAsync(
        IServiceProvider services,
        ConsentChange change,
        DbContext context,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;
}

internal sealed class NotebookWorker(
    ConsentDatabases<NotebookGrantRecord, NotebookRevocationRecord> databases,
    ConsentPass<NotebookGrantRecord, NotebookRevocationRecord> pass,
    TimeProvider clock,
    ILogger<NotebookWorker> logger
)
    : ConsentWorker<NotebookGrantRecord, NotebookRevocationRecord>(
        NotebookStorage.Instance,
        databases,
        pass,
        clock,
        logger
    );

internal static class NotebookRegistration
{
    public static IServiceCollection AddNotebookGrants(
        this IServiceCollection services
    )
    {
        services.AddConsentGrants<
            TwoContext,
            NotebookGrantRecord,
            NotebookRevocationRecord,
            NotebookWorker
        >(NotebookStorage.Instance);
        return services;
    }
}
