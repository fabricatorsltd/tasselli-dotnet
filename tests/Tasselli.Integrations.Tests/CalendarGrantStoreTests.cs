using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Calendars;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Calendars;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// The stored consents of calendars, alone and beside those of mailboxes that
// know the same connection id, account and person.
public sealed class CalendarGrantStoreTests
{
    private const string Id = "Box";
    private const CalendarCapability Both =
        CalendarCapability.Read | CalendarCapability.ListCalendars;

    [Fact]
    public Task A_consent_is_stored_renewed_and_ended() =>
        StoreAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_consent_is_stored_renewed_and_ended_on_the_server() =>
        StoreAsync(server: true);

    [Fact]
    public Task A_disconnect_leaves_the_mailbox_alone() =>
        DisconnectAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_disconnect_leaves_the_mailbox_alone_on_the_server() =>
        DisconnectAsync(server: true);

    [Fact]
    public Task An_erasure_ends_the_consents_of_both_features() =>
        EraseAsync(server: false, mail: true);

    [Fact]
    public Task An_erasure_ends_the_consents_of_the_calendars_alone() =>
        EraseAsync(server: false, mail: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task An_erasure_ends_the_consents_of_both_features_on_the_server() =>
        EraseAsync(server: true, mail: true);

    [Fact]
    public Task A_recovery_keeps_to_the_events_of_the_calendars() =>
        RecoverAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_recovery_keeps_to_the_events_of_the_calendars_on_the_server() =>
        RecoverAsync(server: true);

    // A consent that nobody uses is renewed, if the host still lets the
    // calendars be read.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_idle_consent_is_renewed_while_it_may_be_read(
        bool readable
    )
    {
        await using Host host = await Host.CreateAsync(false, mail: false);
        await host.ConnectAsync();
        host.Authority.Readable = readable;
        host.Clock.Advance(TimeSpan.FromDays(29));
        await host.PassAsync();
        Assert.Empty(host.Renewal.Grants);
        host.Clock.Advance(TimeSpan.FromDays(2));
        await host.PassAsync();
        Assert.Equal(readable ? 1 : 0, host.Renewal.Grants.Count);
        Assert.DoesNotContain(host.Log.Warnings, line => line.Contains(Id));
    }

    // The tables follow the features: a host with one has nothing of the
    // other, and each needs its own call on the model.
    [Fact]
    public async Task A_host_has_the_tables_and_services_of_its_features()
    {
        await using Host calendars = await Host.CreateAsync(false, mail: false);
        await using (DbContext context = calendars.CreateDbContext())
        {
            Assert.Equal(
                [
                    "calendar_grants",
                    "calendar_publications",
                    "calendar_revocations",
                ],
                Tables(context.Model)
            );
        }
        Assert.Equal(
            ["tasselli.calendar-grants.keys", "tasselli.calendar-grants"],
            calendars.Steps()
        );
        Assert.Null(calendars.Services.GetService<IMailboxGrantStore>());
        Assert.Null(calendars.Services.GetService<IMailboxGrantWriter>());
        Assert.Null(calendars.Services.GetService<IMailConnectionAuthority>());

        var mail = new ServiceCollection();
        mail.AddTasselliMailboxGrants<MailAndCalendars>();
        Assert.DoesNotContain(mail, service =>
            (service.ServiceType + " " + service.ImplementationType).Contains(
                "Calendar"
            )
            && !service
                .ServiceType.ToString()
                .Contains(nameof(MailAndCalendars))
        );

        static IEnumerable<string?> Tables(IModel model) =>
            model
                .GetEntityTypes()
                .Select(type => type.GetTableName())
                .Order(StringComparer.Ordinal);
    }

    private static async Task StoreAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server, mail: false);
        await host.ConnectAsync();
        ICalendarGrantStore store =
            host.Services.GetRequiredService<ICalendarGrantStore>();
        CalendarGrant grant = (await store.FindAsync(Id, null, default))!;
        Assert.Equal(
            (Id, null, Both, "calendar-token"),
            (
                grant.ConnectionId,
                grant.DatabaseIndex,
                grant.Capabilities,
                CalendarGrantSeal
                    .Consents.Open(
                        host.Protector,
                        CalendarGrantSeal.Consents.Grant(Id, null),
                        grant.ProtectedPayload!
                    )!
                    .RevealRefreshToken()
            )
        );
        // Ids are told apart by case on every server.
        Assert.Null(await store.FindAsync("box", null, default));

        Assert.True(
            await store.TryRenewAsync(
                grant,
                grant.ProtectedPayload!,
                host.Clock.Now.AddDays(1),
                default
            )
        );
        // The snapshot is old now.
        Assert.False(
            await store.TryRenewAsync(
                grant,
                grant.ProtectedPayload!,
                host.Clock.Now.AddDays(2),
                default
            )
        );
        Assert.False(await store.TryEndAsync(grant, host.Clock.Now, default));
        CalendarGrant renewed = (await store.FindAsync(Id, null, default))!;
        Assert.True(await store.TryEndAsync(renewed, host.Clock.Now, default));
        Assert.NotNull((await store.FindAsync(Id, null, default))!.EndedAt);
    }

    private static async Task DisconnectAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server, mail: true);
        await host.ConnectAsync();
        MailboxGrant mailbox = (await host.MailboxAsync())!;
        CalendarGrantRecord calendar = (await host.CalendarAsync())!;
        // Sealed apart, in both directions.
        Assert.Null(
            CalendarGrantSeal.Consents.Open(
                host.Protector,
                CalendarGrantSeal.Consents.Grant(Id, null),
                mailbox.ProtectedPayload!
            )
        );
        Assert.Null(
            MailboxGrantSeal.Open(
                host.Protector,
                MailboxGrantSeal.Grant(Id, null),
                calendar.ProtectedPayload!
            )
        );

        await using (DbContext context = host.CreateDbContext())
        {
            Assert.True(
                await host
                    .Services.GetRequiredService<ICalendarGrantWriter>()
                    .DisconnectAsync(Id, context)
            );
            await context.SaveChangesAsync();
        }
        Assert.Null(await host.CalendarAsync());
        host.Clock.Advance(MailboxRevocations.Wait);
        await host.PassAsync();
        Assert.Equal(["calendar-token"], host.Revocation.Tokens);
        Assert.Equal(
            [CalendarGrantOutcome.Revoked],
            host.Observer.Changes.Select(change => change.Outcome)
        );
        Assert.Equal(
            mailbox.ProtectedPayload,
            (await host.MailboxAsync())!.ProtectedPayload
        );
        Assert.Equal(0, await host.CountAsync<MailboxRevocationRecord>());
    }

    private static async Task EraseAsync(bool server, bool mail)
    {
        await using Host host = await Host.CreateAsync(server, mail);
        await host.ConnectAsync();
        ISubjectErasureParticipant[] participants =
        [
            .. host.Services.GetServices<ISubjectErasureParticipant>(),
        ];
        string[] names =
        [
            .. participants.Select(item =>
                item.Name + " " + string.Join(' ', item.Stores)
            ),
        ];
        Assert.Contains(
            "tasselli.calendar-grants calendar_grants calendar_revocations calendar_publications",
            names
        );
        Assert.Equal(mail ? 2 : 1, names.Length);

        // Another person changes nothing.
        await EraseAsync(MailboxGrantFixture.Bob);
        Assert.NotNull((await host.CalendarAsync())!.SubjectKey);

        await EraseAsync(MailboxGrantFixture.Ada);
        CalendarGrantRecord ended = (await host.CalendarAsync())!;
        Assert.NotNull(ended.EndedUtcTicks);
        Assert.Null(ended.SubjectKey);
        Assert.Null(ended.ProtectedPayload);
        host.Clock.Advance(MailboxRevocations.Wait);
        await host.PassAsync();
        Assert.Equal(["calendar-token"], host.Revocation.Tokens);
        if (mail)
        {
            Assert.NotNull((await host.MailboxAsync())!.EndedAt);
            Assert.Equal(1, await host.CountAsync<MailboxRevocationRecord>());
        }

        async Task EraseAsync(
            Application.Security.StrongAuthentication.AuthenticationSubject who
        )
        {
            foreach (ISubjectErasureParticipant participant in participants)
            {
                await participant.EraseAsync(
                    new(new(who, "operator"), host.Clock.Now),
                    default
                );
            }
        }
    }

    private static async Task RecoverAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server, mail: true);
        await host.ConnectAsync();
        await host.RunStepsAsync(
            new() { Apply = true, History = [new MailboxDisconnected(Id)] }
        );
        Assert.Null(await host.MailboxAsync());
        Assert.NotNull(await host.CalendarAsync());
        Assert.Equal(0, await host.CountAsync<CalendarRevocationRecord>());

        await host.RunStepsAsync(
            new() { Apply = true, History = [new CalendarDisconnected(Id)] }
        );
        Assert.Null(await host.CalendarAsync());
        Assert.Equal(1, await host.CountAsync<CalendarRevocationRecord>());

        await host.RunStepsAsync(
            new() { Apply = true, Purpose = RecoveryPurpose.Copy }
        );
        Assert.Equal(0, await host.CountAsync<CalendarGrantRecord>());
        Assert.Equal(0, await host.CountAsync<CalendarRevocationRecord>());
        Assert.Empty(host.Revocation.Calls);
    }

    private sealed class Host
        : IDbContextFactory<CalendarsOnly>,
            IDbContextFactory<MailAndCalendars>,
            IAsyncDisposable
    {
        private readonly DbContextOptionsBuilder _builder =
            new DbContextOptionsBuilder<CalendarsOnly>();
        private readonly bool _mail;
        private readonly string? _path;

        public TestClock Clock { get; } = new();
        public PlayedProtector Protector { get; } = new();
        public PlayedRevocation Revocation { get; } = new();
        public PlayedLog Log { get; } = new();
        public Authority Authority { get; } = new();
        public Renewal Renewal { get; } = new();
        public Observer Observer { get; } = new();
        public ServiceProvider Services { get; }

        private Host(bool server, bool mail)
        {
            _mail = mail;
            if (mail)
            {
                _builder = new DbContextOptionsBuilder<MailAndCalendars>();
            }
            if (server)
            {
                TestServer.Use(_builder, "calendar_grants");
            }
            else
            {
                _path = Path.Combine(
                    Path.GetTempPath(),
                    "tasselli-calendars-" + Guid.NewGuid().ToString("N") + ".db"
                );
                _builder.UseSqlite($"Data Source={_path};Pooling=False");
            }
            IServiceCollection services = new ServiceCollection()
                .AddLogging(logging => logging.AddProvider(Log))
                .AddSingleton<TimeProvider>(Clock)
                .AddSingleton<ISecretProtector>(Protector)
                .AddScoped<IProviderTokenRevocation>(_ => Revocation)
                .AddScoped<ICalendarGrantRenewal>(_ => Renewal)
                .AddScoped<ICalendarConnectionAuthority>(_ => Authority)
                .AddScoped<ICalendarGrantObserver>(_ => Observer);
            if (mail)
            {
                services
                    .AddScoped<IMailboxGrantRenewal>(_ => new PlayedRenewal())
                    .AddScoped<IMailConnectionAuthority>(
                        _ => new PlayedAuthority()
                    )
                    .AddSingleton<IDbContextFactory<MailAndCalendars>>(this)
                    .AddTasselliMailboxGrants<MailAndCalendars>()
                    .AddTasselliCalendarGrants<MailAndCalendars>();
            }
            else
            {
                services
                    .AddSingleton<IDbContextFactory<CalendarsOnly>>(this)
                    .AddTasselliCalendarGrants<CalendarsOnly>();
            }
            Services = services.BuildServiceProvider(validateScopes: true);
        }

        public static async Task<Host> CreateAsync(bool server, bool mail)
        {
            var host = new Host(server, mail);
            await using DbContext context = host.CreateDbContext();
            await context.Database.EnsureCreatedAsync();
            return host;
        }

        public DbContext CreateDbContext() =>
            _mail
                ? new MailAndCalendars(
                    (DbContextOptions<MailAndCalendars>)_builder.Options
                )
                : new CalendarsOnly(
                    (DbContextOptions<CalendarsOnly>)_builder.Options
                );

        CalendarsOnly IDbContextFactory<CalendarsOnly>.CreateDbContext() =>
            (CalendarsOnly)CreateDbContext();

        MailAndCalendars IDbContextFactory<MailAndCalendars>.CreateDbContext() =>
            (MailAndCalendars)CreateDbContext();

        // Both in one save of one context, as after two flows.
        public async Task ConnectAsync()
        {
            ProviderAccountKey account = MailboxGrantFixture.Account("one");
            string person = InboxRealtimeGroups.SubjectKey(
                MailboxGrantFixture.Ada
            );
            await PassAsync();
            await using DbContext context = CreateDbContext();
            await Services
                .GetRequiredService<ICalendarGrantWriter>()
                .SaveAsync(
                    new(
                        Id,
                        null,
                        1,
                        MailboxGrantFixture.Ada,
                        account,
                        CalendarProvider.Google,
                        "ada@example.test",
                        Both,
                        Clock.Now,
                        new(
                            Id,
                            null,
                            Clock.Now.UtcTicks,
                            account.ProviderId,
                            person,
                            Both,
                            Clock.Now,
                            null,
                            CalendarGrantSeal.Consents.Protect(
                                Protector,
                                CalendarGrantSeal.Consents.Grant(Id, null),
                                new CalendarGrantSecret(
                                    account,
                                    "client",
                                    ["calendars"],
                                    "calendar-token"
                                )
                            )
                        )
                    ),
                    context
                );
            if (_mail)
            {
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
                            new(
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
                                    new(
                                        account,
                                        "client",
                                        ["mail"],
                                        "mailbox-token"
                                    )
                                )
                            )
                        ),
                        context
                    );
            }
            await context.SaveChangesAsync();
        }

        // The worker of the calendars only.
        public Task PassAsync() =>
            Services
                .GetRequiredService<Infrastructure.Consents.ConsentPass<
                    CalendarGrantRecord,
                    CalendarRevocationRecord
                >>()
                .RunAsync(
                    Services
                        .GetRequiredService<Infrastructure.Consents.ConsentDatabases<
                            CalendarGrantRecord,
                            CalendarRevocationRecord
                        >>()
                        .Single,
                    default
                );

        public string[] Steps()
        {
            using IServiceScope scope = Services.CreateScope();
            return
            [
                .. scope
                    .ServiceProvider.GetServices<IRecoveryStep>()
                    .Select(step => step.Name),
            ];
        }

        public async Task RunStepsAsync(FakeRecoveryContext recovery)
        {
            await using AsyncServiceScope scope = Services.CreateAsyncScope();
            foreach (
                IRecoveryStep step in scope.ServiceProvider.GetServices<IRecoveryStep>()
            )
            {
                if (await step.AppliesAsync(default))
                {
                    await step.RunAsync(recovery, default);
                }
            }
        }

        public Task<MailboxGrant?> MailboxAsync() =>
            Services
                .GetRequiredService<IMailboxGrantStore>()
                .FindAsync(Id, null, default);

        public async Task<CalendarGrantRecord?> CalendarAsync()
        {
            string key = Infrastructure.Consents.ConsentKeys.OfConnection(Id);
            await using DbContext context = CreateDbContext();
            return await context
                .Set<CalendarGrantRecord>()
                .AsNoTracking()
                .SingleOrDefaultAsync(row => row.KeyHash == key);
        }

        public async Task<int> CountAsync<T>()
            where T : class
        {
            await using DbContext context = CreateDbContext();
            return await context.Set<T>().CountAsync();
        }

        public async ValueTask DisposeAsync()
        {
            await Services.DisposeAsync();
            await using (DbContext context = CreateDbContext())
            {
                await context.Database.EnsureDeletedAsync();
            }
            if (_path is not null)
            {
                File.Delete(_path);
            }
        }
    }

    private sealed class CalendarsOnly(DbContextOptions<CalendarsOnly> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliCalendarGrants();
    }

    private sealed class MailAndCalendars(
        DbContextOptions<MailAndCalendars> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder
                .ApplyTasselliMailboxGrants()
                .ApplyTasselliCalendarGrants();
    }

    private sealed class Authority : ICalendarConnectionAuthority
    {
        public bool Readable { get; set; } = true;

        public Task<CalendarConnection?> ResolveAsync(
            string connectionId,
            short? databaseIndex,
            CalendarCapability capability,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                Readable
                    ? new CalendarConnection(
                        connectionId,
                        1,
                        CalendarProvider.Google,
                        Both
                    )
                    : null
            );
    }

    private sealed class Renewal : ICalendarGrantRenewal
    {
        public List<CalendarGrant> Grants { get; } = [];

        public Task<CalendarRenewal> RenewAsync(
            CalendarGrant grant,
            CancellationToken cancellationToken
        )
        {
            Grants.Add(grant);
            return Task.FromResult(
                new CalendarRenewal(
                    CalendarProvider.Google,
                    "one",
                    Both,
                    "access",
                    DateTimeOffset.MaxValue
                )
            );
        }
    }

    private sealed class Observer : ICalendarGrantObserver
    {
        public List<CalendarGrantChange> Changes { get; } = [];

        public Task OnChangedAsync(
            CalendarGrantChange change,
            DbContext context,
            CancellationToken cancellationToken
        )
        {
            Changes.Add(change);
            return Task.CompletedTask;
        }
    }
}
