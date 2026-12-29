using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Auditing;
using Tasselli.Application.Calendars;
using Tasselli.Application.Localization;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Detection;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Registry;
using Tasselli.Detection.Signals;
using Tasselli.Infrastructure.Calendars;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Infrastructure.Security;
using Tasselli.Infrastructure.Security.Persistence;
using Tasselli.Infrastructure.Usage;
using Tasselli.Kernel.Security;
using Tasselli.Recovery;
using Tasselli.Recovery.EntityFrameworkCore;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// How one process is configured.
internal sealed record WholeProcess
{
    public string Environment { get; init; } = "production";

    // Null: a host that does not register the recovery.
    public int? Generation { get; init; } = 0;

    public required KeyRing Keys { get; init; }

    // The command of the RFC turns it off.
    public bool CreatesKeys { get; init; } = true;

    // Of the detection and of the decoys.
    public byte Secret { get; init; } = 1;

    public Action<IServiceCollection>? More { get; init; }
}

internal static class WholeProcesses
{
    // What the host does before it starts anything else.
    public static Task CheckAsync(this IHost host) =>
        host
            .Services.GetServices<IHostedService>()
            .OfType<RecoveryStartCheck>()
            .Single()
            .StartingAsync(default);

    public static async Task<RecoveryReport> RecoverAsync(
        this IHost host,
        RecoveryRequest request,
        CancellationToken cancellationToken = default
    )
    {
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<IRecoveryRunner>()
            .RunAsync(request, cancellationToken);
    }
}

// A product that uses every store with a recovery step: its database, the
// processes that open it, what it writes to the log outside the database, and
// what people and endpoints received. The database is a SQLite file, or one of
// its own on the test server.
internal sealed class WholeHost : IAsyncDisposable
{
    public const string OldPassword = "old";
    public const string NewPassword = "new";
    public const string Kept = "kept.example.com";
    public const string Withdrawn = "withdrawn.example.com";
    public const string Scope = "tenant";
    public const string Ping = "crm.ping";

    // The templates of the notification mail.
    public const string Notice = "tasselli.notification";
    public const string Digest = "tasselli.notification-digest";

    public static readonly DateTimeOffset RestorePoint =
        FakeRecoveryContext.RestorePoint;
    public static readonly DateTimeOffset StoppedAt = RestorePoint.AddMinutes(
        30
    );

    // Ada replaces her password and her factors after the restore point, Bea
    // changes nothing, and Cam is erased.
    public static readonly AuthenticationSubject Ada = Subject("ada");
    public static readonly AuthenticationSubject Bea = Subject("bea");
    public static readonly AuthenticationSubject Cam = Subject("cam");

    private static readonly SessionPolicy Policy = new(
        AuthenticationAssurance.Primary,
        StrongAuthenticationMethods.Primary,
        TimeSpan.FromDays(30)
    );

    private readonly bool _server;
    private readonly bool _split;
    private readonly string _file = Path.Combine(
        Path.GetTempPath(),
        "tasselli-whole-" + Guid.NewGuid().ToString("N") + ".db"
    );
    private readonly string _connection;
    private readonly string _recipient = Recipient();
    private readonly List<IHost> _hosts = [];
    private readonly ConcurrentQueue<string> _warnings = new();

    private SessionGrant _session = null!;
    private string _refresh = "";
    private string _link = "";
    private string _apiKey = "";
    private Guid _apiKeyId;
    private Guid _withdrawn;

    public KeyRing Keys { get; } = new();

    public OutsideWorld World { get; } = new();

    // The log of the product, outside the database.
    public List<RecoveryEvent> History { get; } = [];

    public SubjectErasureRequest Erasure { get; } =
        new(Cam, "ops:erasure") { Logins = ["cam@example.test"] };

    private WholeHost(bool server, bool split)
    {
        _server = server;
        _split = split;
        _connection = server
            ? TestServer.ConnectionString(TestServer.NewDatabase("whole"))
            : "Data Source=" + _file + ";Pooling=False";
    }

    public static async Task<WholeHost> CreateAsync(
        bool server = false,
        bool split = false
    )
    {
        var whole = new WholeHost(server, split);
        if (split)
        {
            await using IdentityDb identity = whole.Open<IdentityDb>();
            await using WorkDb work = whole.Open<WorkDb>();
            await identity.Database.EnsureCreatedAsync();
            await work
                .Database.GetService<IRelationalDatabaseCreator>()
                .CreateTablesAsync();
        }
        else
        {
            await using WholeDb context = whole.Open<WholeDb>();
            await context.Database.EnsureCreatedAsync();
        }
        return whole;
    }

    public T Open<T>()
        where T : DbContext
    {
        var options = new DbContextOptionsBuilder<T>();
        Use(options);
        return (T)Activator.CreateInstance(typeof(T), options.Options)!;
    }

    public DbContext Identity() =>
        _split ? Open<IdentityDb>() : Open<WholeDb>();

    public DbContext Work() => _split ? Open<WorkDb>() : Open<WholeDb>();

    // A process that is built and not started, as the command of the recovery.
    public IHost Process(
        TimeProvider clock,
        WholeProcess process,
        Action<IServiceCollection>? stores = null
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        IServiceCollection services = builder.Services;
        services.AddLogging(logging =>
            logging
                .AddProvider(new Warnings(_warnings))
                .SetMinimumLevel(LogLevel.Warning)
        );
        services.AddSingleton(clock);
        AddOutside(services, process);
        if (stores is not null)
        {
            stores(services);
        }
        else if (_split)
        {
            AddIdentity<IdentityDb>(services);
            AddWork<WorkDb, IdentityDb>(services, process);
        }
        else
        {
            AddIdentity<WholeDb>(services);
            AddWork<WholeDb, WholeDb>(services, process);
        }
        if (process.Generation is { } generation)
        {
            if (_split)
            {
                services.AddTasselliRecovery<WorkDb>(Configure);
            }
            else
            {
                services.AddTasselliRecovery<WholeDb>(Configure);
            }
            services.AddSingleton<IRecoveryHistory>(
                new FakeHistory([.. History])
            );

            void Configure(RecoveryOptions options)
            {
                options.Environment = process.Environment;
                options.Generation = generation;
            }
        }
        process.More?.Invoke(services);
        IHost host = builder.Build();
        _hosts.Add(host);
        return host;
    }

    // The database as it is at the restore point. Nothing has been sent yet,
    // and everything that waits is due except what the names call later.
    public async Task FillAsync()
    {
        var clock = new TestClock(RestorePoint.AddMinutes(-20));
        using IHost host = Process(clock, new() { Keys = Keys });
        // The hosted service of the decoys does it at a first start.
        var decoys = (DecoyCatalog)
            host.Services.GetRequiredService<IDecoyCatalog>();
        await decoys.InitializeAsync(default);
        await host.CheckAsync();
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        IServiceProvider services = scope.ServiceProvider;
        using IDisposable actor = Act(services);
        await AddPeopleAsync(services, clock);
        await AddCredentialsAsync(services, clock);
        await AddWorkAsync(services, clock);
        await AddMailboxesAsync(services, clock);
        await AddCalendarsAsync(services, clock);
        await AddOneTimeStateAsync(services, clock);
    }

    // What the product does until the old system stops, with every worker
    // running. Its log outside the database gets the same events.
    public async Task LiveAsync()
    {
        var clock = new TestClock(RestorePoint.AddMinutes(1));
        using IHost host = Process(clock, new() { Keys = Keys });
        await host.StartAsync();
        await UntilAsync(() =>
            World.Mail.Contains(Notice)
            && World.Hooks.Count == 2
            && World.Alerts.Contains(SecurityRules.DecoyLoginVerified)
        );
        await using (AsyncServiceScope scope = host.Services.CreateAsyncScope())
        {
            IServiceProvider services = scope.ServiceProvider;
            using IDisposable actor = Act(services);
            await WritePasswordAsync(services, Ada, NewPassword, clock);
            Assert.True(
                await services
                    .GetRequiredService<IStrongAuthenticationStore>()
                    .ResetFactorsAsync(
                        new(
                            Ada,
                            Guid.NewGuid(),
                            FactorResetScope.All,
                            "ops:reset",
                            clock.GetUtcNow()
                        ),
                        default
                    )
            );
            Assert.True(await UseLinkAsync(services));
            await services
                .GetRequiredService<IInteractiveSessionStore>()
                .RevokeSessionAsync(
                    _session.Session,
                    _session.Session.Id,
                    clock.GetUtcNow(),
                    false,
                    default
                );
            Assert.False(await RefreshAsync(services, clock));
            await StartSessionAsync(services, Bea, clock);
            Assert.True(
                (
                    await services
                        .GetRequiredService<IApiKeyManager>()
                        .RevokeAsync(_apiKeyId.ToString("N"))
                ).IsSuccess
            );
            await services
                .GetRequiredService<IWebhookSubscriptions>()
                .DeleteAsync(Scope, _withdrawn, default);
            await DisconnectAsync(services, "box-gone");
            await DisconnectCalendarAsync(services, "calendar-gone");
            await ForgetAsync(Cam);
            await EraseAsync(services, SubjectErasureStatus.Incomplete);
            // The revocation of a mailbox waits for a quarter of an hour. A
            // worker can have it in its hands, and then the next call counts.
            clock.Advance(TimeSpan.FromMinutes(16));
            await UntilAsync(async () =>
                (
                    await services
                        .GetRequiredService<ISubjectEraser>()
                        .EraseAsync(Erasure, default)
                ).Status == SubjectErasureStatus.Completed
            );
            await services
                .GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(Mail("since", clock.GetUtcNow()));
        }
        clock.Now = StoppedAt.AddMinutes(-1);
        await UntilAsync(clock, () =>
            World.Mail.Contains("due") && World.Mail.Contains("since")
        );
        await host.StopAsync();
    }

    // The entries of the log of the product since the restore point. One names
    // a subscription and a person that the restored database does not know.
    public void Log() =>
        History.AddRange([
            new SubjectToSecure(Ada, true, FactorResetScope.All),
            new SubjectToSecure(Subject("dan"), true, FactorResetScope.All),
            new ApiKeyRevoked(_apiKeyId.ToString("N")),
            new WebhookWithdrawn(_withdrawn),
            new WebhookWithdrawn(Guid.NewGuid()),
            new MailboxDisconnected("box-gone"),
            new MailboxDisconnected("box-since"),
            new CalendarDisconnected("calendar-gone"),
            new SubjectErased(Erasure),
        ]);

    // SQLite only: a copy of the file, also while the recovery runs.
    public void Keep(string name = "backup")
    {
        using var source = new SqliteConnection(_connection);
        using var target = new SqliteConnection(
            "Data Source=" + _file + "." + name + ";Pooling=False"
        );
        source.Open();
        target.Open();
        source.BackupDatabase(target);
    }

    // Nothing has the database open. Connections that close at the same moment
    // can leave the log of the old file, and SQLite would write it into the
    // copy at the next opening.
    public void PutBack(string name = "backup")
    {
        File.Delete(_file + "-wal");
        File.Delete(_file + "-shm");
        File.Copy(_file + "." + name, _file, overwrite: true);
    }

    // Every value of every row, except the given columns. The times of the
    // recovery itself count as one.
    public async Task<string[]> RowsAsync(IReadOnlySet<string> except)
    {
        var lines = new List<string>();
        MethodInfo set = typeof(DbContext).GetMethod(
            nameof(DbContext.Set),
            Type.EmptyTypes
        )!;
        await using DbContext context = Work();
        foreach (IEntityType type in context.Model.GetEntityTypes())
        {
            var rows =
                (IQueryable<object>)
                    set.MakeGenericMethod(type.ClrType).Invoke(context, [])!;
            foreach (object row in await rows.ToArrayAsync())
            {
                EntityEntry entry = context.Entry(row);
                lines.Add(
                    type.GetTableName()
                        + ": "
                        + string.Join(
                            ", ",
                            entry
                                .Properties.Where(value =>
                                    !except.Contains(
                                        type.GetTableName()
                                            + "."
                                            + value.Metadata.GetColumnName()
                                    )
                                )
                                .Select(value =>
                                    value.Metadata.Name
                                    + "="
                                    + Text(value.CurrentValue)
                                )
                        )
                );
            }
        }
        lines.Sort(StringComparer.Ordinal);
        return [.. lines];

        static string Text(object? value)
        {
            long ticks = value switch
            {
                long number => number,
                DateTimeOffset time => time.UtcTicks,
                _ => 0,
            };
            return
                ticks >= RestorePoint.AddHours(1).UtcTicks
                && ticks < RestorePoint.AddHours(2).UtcTicks
                ? "now"
                : JsonSerializer.Serialize(value);
        }
    }

    // What was good at the restore point and still is, in a host that runs.
    public async Task<string[]> AliveAsync(IServiceProvider root)
    {
        await using AsyncServiceScope scope = root.CreateAsyncScope();
        IServiceProvider services = scope.ServiceProvider;
        TimeProvider clock = services.GetRequiredService<TimeProvider>();
        IStrongAuthenticationStore accounts =
            services.GetRequiredService<IStrongAuthenticationStore>();
        AuthenticationAccount? ada = await accounts.ReadAsync(Ada, default);
        PasswordCredential? password = await services
            .GetRequiredService<IPasswordCredentialStore>()
            .ReadAsync(Ada, default);
        await using DbContext identity = Identity();
        await using DbContext work = Work();
        (string Name, bool Works)[] things =
        [
            ("session", await RefreshAsync(services, clock)),
            (
                "refresh session",
                (
                    await services
                        .GetRequiredService<IUserSessionStore>()
                        .TryRedeemAsync(_refresh, clock.GetUtcNow())
                ).Outcome == RefreshRedemptionOutcome.Rotated
            ),
            ("password", password?.Hash == OldPassword),
            (
                "passkey",
                await accounts.FindByPasskeyAsync("cloud", "passkey", default)
                    is not null
            ),
            ("totp", ada?.Totp is not null),
            ("recovery code", ada?.RecoveryHashes.IsEmpty == false),
            ("link", await UseLinkAsync(services)),
            (
                "challenge",
                await accounts.ReadChallengeAsync("challenge", default)
                    is not null
            ),
            (
                "api key",
                services.GetRequiredService<IApiKeyResolver>().Resolve(_apiKey)
                    is not null
            ),
            (
                "login continuation",
                await identity.Set<LoginContinuationRecord>().AnyAsync()
            ),
            (
                "oidc login",
                await identity.Set<OidcLoginIntentRecord>().AnyAsync()
            ),
            (
                "external login",
                await identity.Set<ExternalLoginIntentRecord>().AnyAsync()
            ),
            (
                "confirmation",
                await identity.Set<ActionConfirmationRecord>().AnyAsync()
            ),
            (
                "remembered factor",
                await identity.Set<RememberedFactorRecord>().AnyAsync()
            ),
            ("cam", (await CamAsync()).Length > 0),
            (
                "disconnected mailbox",
                await work.Set<MailboxGrantRecord>()
                    .AnyAsync(row => row.ConnectionId == "box-gone")
            ),
            (
                "disconnected calendar",
                await work.Set<CalendarGrantRecord>()
                    .AnyAsync(row => row.ConnectionId == "calendar-gone")
            ),
        ];
        return [.. things.Where(thing => thing.Works).Select(x => x.Name)];
    }

    // The tables with a row that a worker of the host would still act on.
    public async Task<string[]> WaitingAsync()
    {
        await using DbContext identity = Identity();
        await using DbContext work = Work();
        (string Name, bool Waits)[] tables =
        [
            (
                "mail",
                await work.Set<MailOutboxRecord>()
                    .AnyAsync(row =>
                        row.State == MailOutboxState.Pending
                        || row.State == MailOutboxState.Leased
                        || row.State == MailOutboxState.Submitting
                    )
            ),
            (
                "notification mail",
                await work.Set<NotificationDeliveryRecord>()
                    .AnyAsync(row =>
                        row.Channel == NotificationDeliveryChannel.Mail
                        && (
                            row.State == NotificationDeliveryState.Pending
                            || row.State == NotificationDeliveryState.Leased
                        )
                    )
            ),
            (
                "digest",
                await work.Set<NotificationDigestRecord>()
                    .AnyAsync(row =>
                        row.State == NotificationDigestState.Pending
                        || row.State == NotificationDigestState.Leased
                    )
            ),
            (
                "webhook message",
                await work.Set<WebhookMessageRecord>()
                    .AnyAsync(row => row.State != WebhookMessageState.FannedOut)
            ),
            (
                "webhook delivery",
                await work.Set<WebhookDeliveryRecord>()
                    .AnyAsync(row =>
                        row.State == WebhookDeliveryState.Pending
                        || row.State == WebhookDeliveryState.Leased
                    )
            ),
            (
                "webhook subscription",
                await work.Set<WebhookSubscriptionRecord>()
                    .AnyAsync(row =>
                        row.State != WebhookSubscriptionState.Disabled
                    )
            ),
            (
                "alert",
                await work.Set<SecurityAlertDeliveryRecord>()
                    .AnyAsync(row =>
                        row.State == AlertDeliveryState.Pending
                        || row.State == AlertDeliveryState.Leased
                    )
            ),
            (
                "provider grant",
                await identity.Set<ProviderGrantRecord>().AnyAsync()
            ),
            ("mailbox", await work.Set<MailboxGrantRecord>().AnyAsync()),
            (
                "mailbox revocation",
                await work.Set<MailboxRevocationRecord>().AnyAsync()
            ),
            ("calendar", await work.Set<CalendarGrantRecord>().AnyAsync()),
            (
                "calendar revocation",
                await work.Set<CalendarRevocationRecord>().AnyAsync()
            ),
            (
                "calendar publication",
                await work.Set<CalendarPublicationRecord>().AnyAsync()
            ),
        ];
        return [.. tables.Where(table => table.Waits).Select(x => x.Name)];
    }

    // The rows of the erased person.
    public async Task<string[]> CamAsync()
    {
        string key = AuthenticationRules.SubjectKey(Cam);
        await using DbContext identity = Identity();
        await using DbContext work = Work();
        (string Name, bool Exists)[] rows =
        [
            (
                "account",
                await identity
                    .Set<AuthenticationAccountRecord>()
                    .AnyAsync(row => row.Key == key)
            ),
            (
                "grant",
                await identity
                    .Set<ProviderGrantRecord>()
                    .AnyAsync(row => row.SubjectKey == key)
            ),
            (
                "mail",
                await work.Set<MailOutboxRecord>()
                    .AnyAsync(row => row.SubjectKey == key)
            ),
            (
                "notification",
                await work.Set<NotificationRecord>()
                    .AnyAsync(row => row.AudienceKey == key)
            ),
            (
                "mailbox",
                await work.Set<MailboxGrantRecord>()
                    .AnyAsync(row => row.SubjectKey == key)
                    || await work.Set<MailboxRevocationRecord>()
                        .AnyAsync(row => row.SubjectKey == key)
            ),
            (
                "calendar",
                await work.Set<CalendarGrantRecord>()
                    .AnyAsync(row => row.SubjectKey == key)
                    || await work.Set<CalendarRevocationRecord>()
                        .AnyAsync(row => row.SubjectKey == key)
            ),
            (
                "calendar publication",
                await work.Set<CalendarPublicationRecord>()
                    .AnyAsync(row => row.SubjectKey == key)
            ),
        ];
        return [.. rows.Where(row => row.Exists).Select(row => row.Name)];
    }

    public static MailOutboxItem Mail(
        string template,
        DateTimeOffset due,
        AuthenticationSubject? subject = null
    ) =>
        new(
            "app",
            template,
            template + "@example.test",
            JsonSerializer.SerializeToElement(new { Name = "x" })
        )
        {
            NotBefore = due,
            Subject = subject,
        };

    // A worker reaches it on its own thread; the limit is only for a failure.
    public Task UntilAsync(Func<bool> done) =>
        UntilAsync(() => Task.FromResult(done()));

    // After a jump of the clock. A worker that was at work during the jump looks
    // again a moment after it, and a clock that stands still never gets there.
    public Task UntilAsync(TestClock clock, Func<bool> done) =>
        UntilAsync(() =>
        {
            clock.Advance(TimeSpan.FromMilliseconds(20));
            return Task.FromResult(done());
        });

    public async Task UntilAsync(Func<Task<bool>> done)
    {
        DateTime limit = DateTime.UtcNow.AddSeconds(60);
        while (!await done())
        {
            Assert.True(
                DateTime.UtcNow < limit,
                string.Join(
                    Environment.NewLine,
                    ["It never happened. Calls:", .. World.Calls, .. _warnings]
                )
            );
            await Task.Delay(20);
        }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (IHost host in _hosts)
        {
            host.Dispose();
        }
        World.Dispose();
        if (_server)
        {
            await using DbContext context = Identity();
            await context.Database.EnsureDeletedAsync();
        }
        foreach (
            string file in Directory.EnumerateFiles(
                Path.GetDirectoryName(_file)!,
                Path.GetFileName(_file) + "*"
            )
        )
        {
            File.Delete(file);
        }
    }

    public async Task ForgetAsync(AuthenticationSubject subject)
    {
        await using DbContext context = Identity();
        await context
            .Set<PersonRecord>()
            .Where(row => row.Id == subject.UserId)
            .ExecuteUpdateAsync(set =>
                set.SetProperty(row => row.Known, false)
            );
    }

    // The product calls the eraser again, with the same request.
    public async Task EraseAsync(IHost host)
    {
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        await EraseAsync(scope.ServiceProvider, SubjectErasureStatus.Completed);
    }

    // The stores of the identity, and the product side of it.
    public void AddIdentity<TContext>(IServiceCollection services)
        where TContext : DbContext
    {
        services
            .AddDbContextFactory<TContext>(Use)
            .AddStrongAuthentication(options =>
            {
                options.Authority = "cloud";
                options.Issuer = "Test";
                options.Methods =
                    StrongAuthenticationMethods.Primary
                    | StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Recovery;
            })
            .AddInteractiveSessions(options =>
            {
                options.Authority = "cloud";
                options.ApplicationId = "app";
            })
            .AddTasselliIdentity(
                options => options.LoginMethods = LoginMethods.None,
                passwords: false
            )
            // The decoys ask for it.
            .AddTasselliPasswords()
            .AddTasselliAccess(options =>
                options.AddressSource = ClientAddressSource.SocketPeer
            )
            .AddStrongAuthenticationStore<TContext>()
            .AddTasselliPasswordStore<TContext>()
            .AddTasselliActionLimiter<TContext>(options =>
                options.PartitionKey = Key(3)
            )
            .AddTasselliLoginContinuationStore<TContext>()
            .AddTasselliOidcLoginIntentStore<TContext>()
            .AddTasselliExternalLoginIntentStore<TContext>()
            .AddTasselliOneTimeIntents()
            .AddTasselliOneTimeIntentStore<TContext>()
            .AddTasselliActionConfirmationStore<TContext>()
            .AddTasselliAccessStore<TContext>()
            .AddTasselliProviderGrantStore<TContext>()
            .AddTasselliIdentityCleanup()
            .AddTasselliSessionPruning()
            .AddTasselliSubjectErasure()
            .AddTasselliIdentityErasure<TContext>()
            // The restore brought the person back to the product too.
            .AddScoped<IRecoveryStep>(_ => new FakeStep(
                "product.forget",
                RecoveryStage.BeforeErasure
            )
            {
                Work = async (context, token) =>
                {
                    await foreach (
                        SubjectErased item in context
                            .HistoryAsync(token)
                            .OfType<SubjectErased>()
                            .WithCancellation(token)
                    )
                    {
                        if (context.Request.Apply)
                        {
                            await ForgetAsync(item.Request.Subject);
                        }
                    }
                    return RecoveryWork.Result(context);
                },
            });
    }

    // Everything else, with every worker.
    public void AddWork<TContext, TIdentity>(
        IServiceCollection services,
        WholeProcess process
    )
        where TContext : DbContext
        where TIdentity : DbContext
    {
        var fast = TimeSpan.FromMilliseconds(50);
        services
            .AddDbContextFactory<TContext>(Use)
            .AddTasselliSingleTenantDatabase<TContext>()
            .AddTasselliUserSessions<TContext>(
                context => context.Set<RefreshSessionRecord>(),
                context => context.Set<UserSessionCounter>()
            )
            .AddTasselliApiKeys<TContext>(
                context => context.Set<ApiConsumer>(),
                context => context.Set<ApiKeyRecord>()
            )
            .AddTasselliMailOutbox<TContext>(options =>
            {
                options.MessageIdDomain = "mail.test";
                options.DefaultFrom = "noreply@app.test";
                options.PollInterval = TimeSpan.FromSeconds(1);
            })
            .AddTasselliMailOutboxDispatcher<TContext>()
            .AddTasselliNotificationTypes(types =>
                types
                    .Add("crm.closed", type =>
                        type.Catalog("crm", "title", "text")
                            .Allow(InboxChannel.InApp, InboxChannel.Mail)
                    )
                    .Add("crm.summary", type =>
                        type.Catalog("crm", "title", "text")
                            .Defaults(InboxSetting.On, InboxSetting.Daily)
                            .Allow(InboxChannel.InApp, InboxChannel.Mail)
                    )
                    .Grant("crm", "crm.")
            )
            .AddTasselliNotifications<TContext>(options =>
            {
                options.Locales = ["en"];
                options.DefaultLocale = "en";
                options.UnsubscribeKeys = [new(1, [.. Key(4)])];
            })
            .AddTasselliNotificationDispatcher<TContext>(options =>
            {
                options.PublicOrigin = "https://app.test";
                options.PollInterval = fast;
                options.IdleInterval = fast;
            })
            .AddTasselliWebhooks(webhooks =>
                webhooks.Type(Ping, type => type.Describe("A ping."))
            )
            .AddTasselliWebhookStore<TContext>(options =>
            {
                options.PollInterval = fast;
                options.IdleInterval = fast;
            })
            .AddTasselliSecurityAlerts<TContext>(options =>
                options.Key = Key(process.Secret)
            )
            .AddTasselliDecoys<TIdentity>(options =>
            {
                options.Key = Key((byte)(process.Secret + 1));
                options.EscrowRecipients = [_recipient];
                options.ProvisioningActorKey = "svc:provisioning";
            })
            .AddTasselliAuditTrail<TContext>()
            .AddTasselliUsageStore<TContext>()
            .AddSingleton<IMailboxGrantRenewal, NoRenewal>()
            .AddTasselliMailboxGrants<TContext>(options =>
                options.RenewIdleAfter = null
            )
            .AddSingleton<ICalendarGrantRenewal, NoCalendarRenewal>()
            .AddTasselliCalendarGrants<TContext>(options =>
                options.RenewIdleAfter = null
            )
            .AddTasselliMailErasure<TContext>()
            .AddTasselliNotificationErasure()
            .AddTasselliDetectionErasure<TContext>()
            .AddTasselliUsageErasure<TContext>()
            .AddTasselliLegacySessionErasure<TContext>();
    }

    public void Use(DbContextOptionsBuilder options)
    {
        if (_server)
        {
            TestServer.UseConnection(options, _connection);
        }
        else
        {
            // The store of the API keys opens a TransactionScope.
            options
                .UseSqlite(_connection)
                .ConfigureWarnings(warnings =>
                    warnings.Ignore(RelationalEventId.AmbientTransactionWarning)
                );
        }
    }

    private void AddOutside(IServiceCollection services, WholeProcess process)
    {
        IDataProtectionBuilder protection = services
            .AddDataProtection()
            .SetApplicationName("whole")
            .AddKeyManagementOptions(options =>
                options.XmlRepository = process.Keys
            );
        if (!process.CreatesKeys)
        {
            protection.DisableAutomaticKeyGeneration();
        }
        var inbox = new OpenInbox();
        services
            .AddSingleton<ISecretProtector, DataProtectionSecretProtector>()
            .AddSingleton<
                IBinarySecretProtector,
                DataProtectionSecretProtector
            >()
            .AddSingleton<
                IAuthenticationStateProtector,
                DataProtectionAuthenticationStateProtector
            >()
            .AddSingleton<IPasswordHasher, PlainHasher>()
            .AddSingleton<IAuthenticationFactsSource>(new People(this))
            .AddSingleton<IAuthenticationAccountResolver, NobodyHere>()
            .AddSingleton<IDecoyAccountWriter, NobodyHere>()
            .AddSingleton<IDecoyPersonaSource, NobodyHere>()
            .AddSingleton<IMailTransport>(World)
            .AddSingleton<IWebhookHttpClientSource>(World)
            .AddSingleton<IWebhookNameResolver>(World)
            .AddSingleton<ISecurityAlertSink>(World)
            .AddSingleton<IProviderTokenRevocation>(World)
            .AddScoped<IMailOutboxRenderer, KeyRenderer>()
            .AddSingleton<IInboxAccess>(inbox)
            .AddSingleton<IInboxRecipientDirectory>(inbox)
            .AddSingleton<ITranslationCatalogSource>(inbox);
    }

    // Whom the audit trail names for what the tests do.
    private static IDisposable Act(IServiceProvider services) =>
        services
            .GetRequiredService<IAuditScope>()
            .RunAs(new("ops:product", AuditActorKind.Service));

    private async Task AddPeopleAsync(
        IServiceProvider services,
        TimeProvider clock
    )
    {
        await using DbContext context = Identity();
        context.AddRange(
            new PersonRecord { Id = Ada.UserId },
            new PersonRecord { Id = Bea.UserId },
            new PersonRecord { Id = Cam.UserId }
        );
        await context.SaveChangesAsync();
        DateTimeOffset now = clock.GetUtcNow();
        IStrongAuthenticationStore accounts =
            services.GetRequiredService<IStrongAuthenticationStore>();
        foreach (AuthenticationSubject subject in new[] { Ada, Bea, Cam })
        {
            AuthenticationAccount account = AuthenticationRules.Empty(subject);
            if (subject == Ada)
            {
                account = account with
                {
                    Totp = new("totp", "Phone", "secret", 0, now),
                    Passkeys =
                    [
                        new(
                            "passkey",
                            "Laptop",
                            "public",
                            now,
                            0,
                            [],
                            true,
                            false,
                            false,
                            "",
                            ""
                        ),
                    ],
                    RecoveryHashes = [AuthenticationRules.Hash("recovery")],
                };
            }
            Assert.True(
                await accounts.TryCommitAsync(
                    new(
                        account,
                        -1,
                        null,
                        now,
                        1,
                        "Authentication.SubjectInitialized"
                    ),
                    default
                )
            );
            await WritePasswordAsync(services, subject, OldPassword, clock);
        }
    }

    private async Task AddCredentialsAsync(
        IServiceProvider services,
        TimeProvider clock
    )
    {
        DateTimeOffset now = clock.GetUtcNow();
        _session = await StartSessionAsync(services, Bea, clock);
        _refresh = Convert.ToHexStringLower(SHA256.HashData("refresh"u8));
        Assert.True(
            await services
                .GetRequiredService<IUserSessionStore>()
                .TryAddAsync(
                    new(
                        "refresh",
                        Bea.UserId,
                        _refresh,
                        Guid.NewGuid(),
                        now,
                        now.AddDays(30)
                    ),
                    0
                )
        );
        _link = (
            await services
                .GetRequiredService<OneTimeIntentService>()
                .IssueAsync("product.invitation", Bea, 0, TimeSpan.FromDays(7))
        ).Token;
        await services
            .GetRequiredService<IApiConsumerStore>()
            .AddConsumerAsync(new("consumer", "Consumer", ["read"]));
        IssuedApiKey key = (
            await services
                .GetRequiredService<IApiKeyManager>()
                .IssueAsync("consumer", "key", now.AddDays(30))
        ).Value;
        (_apiKey, _apiKeyId) = (key.Plaintext, Guid.Parse(key.Id));
        IProviderTokenSink grants =
            services.GetRequiredService<IProviderTokenSink>();
        await grants.AcceptAsync(Tokens("ada", Ada, now), default);
        await grants.AcceptAsync(Tokens("cam", Cam, now), default);
        // A login that never became an account: the pruner revokes it.
        await grants.AcceptAsync(Tokens("unbound", null, now), default);
    }

    private async Task AddWorkAsync(
        IServiceProvider services,
        TimeProvider clock
    )
    {
        IWebhookSubscriptions hooks =
            services.GetRequiredService<IWebhookSubscriptions>();
        await SubscribeAsync(Kept);
        _withdrawn = await SubscribeAsync(Withdrawn);
        await services
            .GetRequiredService<IWebhookPublisher>()
            .PublishAndSaveAsync(
                new WebhookEvent(
                    Scope,
                    Ping,
                    JsonSerializer.SerializeToElement(new { Id = 42 }),
                    "source"
                )
            );
        IMailOutbox outbox = services.GetRequiredService<IMailOutbox>();
        await outbox.EnqueueAndSaveAsync(
            Mail("due", RestorePoint.AddMinutes(10))
        );
        await outbox.EnqueueAndSaveAsync(
            Mail("later", RestorePoint.AddHours(3))
        );
        await outbox.EnqueueAndSaveAsync(
            Mail("cam", RestorePoint.AddHours(3), Cam)
        );
        await PublishAsync("crm.summary", Bea);
        await PublishAsync("crm.summary", Cam);
        // The dispatcher made the digests of the next day before the restore
        // point, and what came later still waits for it.
        NotificationDispatcher dispatcher =
            services.GetRequiredService<NotificationDispatcher>();
        TenantDatabase database = services
            .GetRequiredService<ITenantDatabaseRouter>()
            .AccountDatabase;
        while (await dispatcher.PassAsync(database, default)) { }
        await PublishAsync("crm.closed", Bea);
        // Not through the queue of a worker, which this process does not run.
        var signal = new SecuritySignal(
            Guid.NewGuid(),
            SecurityRules.DecoyLoginVerified,
            SecuritySeverity.Critical,
            clock.GetUtcNow()
        );
        Assert.True(
            services
                .GetRequiredService<ISecuritySignalWriter>()
                .TryWrite(signal)
        );
        await services
            .GetRequiredService<SignalFlushService>()
            .FlushOnceAsync(default);

        async Task PublishAsync(string type, AuthenticationSubject reader)
        {
            await using DbContext work = Work();
            await services
                .GetRequiredService<INotificationWriter>()
                .PublishAsync(
                    new InboxPublication(
                        Scope,
                        "crm",
                        type,
                        InboxAudience.ForSubject(reader),
                        type + reader.UserId
                    ),
                    work
                );
            await work.SaveChangesAsync();
        }

        async Task<Guid> SubscribeAsync(string name) =>
            (
                await hooks.CreateAsync(
                    Scope,
                    new(new Uri("https://" + name + "/in"), [])
                    {
                        AllTypes = true,
                    },
                    default
                )
            )
                .Subscription
                .Id;
    }

    // One that is disconnected after the restore point, one that stays, the
    // one of the person who is erased, and one that was disconnected before.
    // The client id of each says which one it is.
    private async Task AddMailboxesAsync(
        IServiceProvider services,
        TimeProvider clock
    )
    {
        DateTimeOffset now = clock.GetUtcNow();
        await ConnectAsync("box-gone", Bea);
        await ConnectAsync("box-kept", Bea);
        await ConnectAsync("box-cam", Cam);
        await ConnectAsync("box-before", Bea);
        await DisconnectAsync(services, "box-before");

        async Task ConnectAsync(string id, AuthenticationSubject person)
        {
            var account = new ProviderAccountKey(
                "google-mail",
                "https://accounts.google.com",
                id
            );
            await using DbContext work = Work();
            await services
                .GetRequiredService<IMailboxGrantWriter>()
                .SaveAsync(
                    new(
                        id,
                        0,
                        1,
                        person,
                        account,
                        MailProvider.Gmail,
                        "mailbox",
                        id + "@example.test",
                        MailCapability.Send,
                        now,
                        new(
                            id,
                            0,
                            now.UtcTicks,
                            account.ProviderId,
                            InboxRealtimeGroups.SubjectKey(person),
                            MailCapability.Send,
                            true,
                            now,
                            null,
                            MailboxGrantSeal.Protect(
                                services.GetRequiredService<ISecretProtector>(),
                                MailboxGrantSeal.Grant(id, 0),
                                new(account, id, ["openid"], "refresh-" + id)
                            )
                        )
                    ),
                    work
                );
            await work.SaveChangesAsync();
        }
    }

    private async Task DisconnectAsync(IServiceProvider services, string id)
    {
        await using DbContext work = Work();
        Assert.True(
            await services
                .GetRequiredService<IMailboxGrantWriter>()
                .DisconnectAsync(id, work)
        );
        await work.SaveChangesAsync();
    }

    // One that is disconnected after the restore point, one that stays and the
    // one of the person who is erased.
    private async Task AddCalendarsAsync(
        IServiceProvider services,
        TimeProvider clock
    )
    {
        DateTimeOffset now = clock.GetUtcNow();
        foreach (
            (string id, AuthenticationSubject person) in new[]
            {
                ("calendar-gone", Bea),
                ("calendar-kept", Bea),
                ("calendar-cam", Cam),
            }
        )
        {
            var account = new ProviderAccountKey(
                "google-calendar",
                "https://accounts.google.com",
                id
            );
            const CalendarCapability all =
                CalendarCapability.Read
                | CalendarCapability.ListCalendars
                | CalendarCapability.Publish;
            await using DbContext work = Work();
            await services
                .GetRequiredService<ICalendarGrantWriter>()
                .SaveAsync(
                    new(
                        id,
                        0,
                        1,
                        person,
                        account,
                        CalendarProvider.Google,
                        id + "@example.test",
                        all,
                        now,
                        new(
                            id,
                            0,
                            now.UtcTicks,
                            account.ProviderId,
                            InboxRealtimeGroups.SubjectKey(person),
                            all,
                            now,
                            null,
                            CalendarGrantSeal.Consents.Protect(
                                services.GetRequiredService<ISecretProtector>(),
                                CalendarGrantSeal.Consents.Grant(id, 0),
                                new CalendarGrantSecret(
                                    account,
                                    id,
                                    ["openid"],
                                    "refresh-" + id
                                )
                            )
                        )
                    ),
                    work
                );
            await work.SaveChangesAsync();
            ICalendarPublicationStore created =
                services.GetRequiredService<ICalendarPublicationStore>();
            Assert.True(
                await created.TryCompleteAsync(
                    (await created.TryReserveAsync(id, 0, id, null, default))!,
                    "created-" + id,
                    default
                )
            );
        }
    }

    private async Task DisconnectCalendarAsync(
        IServiceProvider services,
        string id
    )
    {
        await using DbContext work = Work();
        Assert.True(
            await services
                .GetRequiredService<ICalendarGrantWriter>()
                .DisconnectAsync(id, work)
        );
        await work.SaveChangesAsync();
    }

    // Rows that only a login or a confirmation in progress leaves.
    private async Task AddOneTimeStateAsync(
        IServiceProvider services,
        TimeProvider clock
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        long later = clock.GetUtcNow().AddDays(1).UtcTicks;
        string account = AuthenticationRules.SubjectKey(Bea);
        await using DbContext context = Identity();
        context.AddRange(
            new LoginContinuationRecord
            {
                Id = Guid.NewGuid(),
                AccountKey = account,
                CreatedUtcTicks = now,
                ExpiresUtcTicks = later,
            },
            new OidcLoginIntentRecord
            {
                Id = "oidc",
                CreatedUtcTicks = now,
                ExpiresUtcTicks = later,
            },
            new ExternalLoginIntentRecord
            {
                Id = "external",
                CreatedUtcTicks = now,
                ExpiresUtcTicks = later,
            },
            new ActionConfirmationRecord
            {
                Id = Guid.NewGuid(),
                AccountKey = account,
                CreatedUtcTicks = now,
                ChallengeExpiresUtcTicks = later,
            },
            new RememberedFactorRecord
            {
                Id = Guid.NewGuid(),
                Authority = "cloud",
                UserId = Bea.UserId,
                AccountKey = account,
                CreatedUtcTicks = now,
                ExpiresUtcTicks = later,
            }
        );
        await context.SaveChangesAsync();
        await services
            .GetRequiredService<IStrongAuthenticationStore>()
            .CreateChallengeAsync(
                new(
                    "challenge",
                    "cloud",
                    Bea,
                    "app",
                    "binding",
                    AuthenticationPurpose.StepUp,
                    StrongAuthenticationMethods.Totp,
                    AuthenticationAssurance.MultiFactor,
                    1,
                    "state",
                    clock.GetUtcNow(),
                    clock.GetUtcNow().AddDays(1),
                    0,
                    0
                ),
                default
            );
    }

    private static async Task WritePasswordAsync(
        IServiceProvider services,
        AuthenticationSubject subject,
        string hash,
        TimeProvider clock
    ) =>
        Assert.Equal(
            PasswordWriteStatus.Written,
            await services
                .GetRequiredService<IPasswordCredentialStore>()
                .WriteAsync(
                    new(
                        subject,
                        PasswordWriteKind.Set,
                        hash,
                        clock.GetUtcNow()
                    ),
                    default
                )
        );

    private async Task EraseAsync(
        IServiceProvider services,
        SubjectErasureStatus expected
    )
    {
        SubjectErasureReport report = await services
            .GetRequiredService<ISubjectEraser>()
            .EraseAsync(Erasure, default);
        Assert.True(
            report.Status == expected,
            string.Join(
                ", ",
                report.Stores.Select(store =>
                    $"{store.Participant}/{store.Store} {store.Outcome} {store.ErrorCode} {store.RerunAfter}"
                )
            )
        );
    }

    private async Task<bool> UseLinkAsync(IServiceProvider services) =>
        (
            await services
                .GetRequiredService<OneTimeIntentService>()
                .ConsumeAsync(_link, "product.invitation", 0)
        ).Status == OneTimeIntentStatus.Redeemed;

    // A login with a proof, as a login route makes one.
    private static async Task<SessionGrant> StartSessionAsync(
        IServiceProvider services,
        AuthenticationSubject subject,
        TimeProvider clock
    )
    {
        DateTimeOffset now = clock.GetUtcNow();
        IStrongAuthenticationStore accounts =
            services.GetRequiredService<IStrongAuthenticationStore>();
        AuthenticationAccount account = (
            await accounts.ReadAsync(subject, default)
        )!;
        var client = new SessionClient(
            SessionProfile.Native,
            "ios",
            AuthenticationRules.Token()
        );
        string proof = AuthenticationRules.Hash(AuthenticationRules.Token());
        Assert.True(
            await accounts.TryCommitAsync(
                new(
                    account with
                    {
                        Completions =
                        [
                            new(
                                proof,
                                StrongAuthenticationMethods.Primary,
                                "app",
                                client.Binding,
                                AuthenticationPurpose.Login,
                                AuthenticationAssurance.Primary,
                                now,
                                now.AddMinutes(1),
                                account.SecurityVersion,
                                account.SessionVersion
                            ),
                        ],
                    },
                    account.Version,
                    null,
                    now,
                    1,
                    "Authentication.PrimaryVerified"
                ),
                default
            )
        );
        return await services
            .GetRequiredService<IInteractiveSessionStore>()
            .StartSessionAsync(
                new(
                    subject,
                    "app",
                    client,
                    proof,
                    AuthenticationRules.Hash(AuthenticationRules.Token()),
                    Credentials(client.Binding),
                    Policy,
                    now,
                    TimeSpan.FromMinutes(5),
                    TimeSpan.FromDays(14),
                    TimeSpan.FromDays(30),
                    TimeSpan.FromSeconds(30),
                    10
                ),
                default
            );
    }

    private async Task<bool> RefreshAsync(
        IServiceProvider services,
        TimeProvider clock
    )
    {
        try
        {
            return await services
                .GetRequiredService<IInteractiveSessionStore>()
                .RefreshSessionAsync(
                    new(
                        AuthenticationRules.Hash(_session.RefreshToken),
                        AuthenticationRules.Hash(AuthenticationRules.Token()),
                        "app",
                        new(SessionProfile.Native, "ios", _session.Binding),
                        Credentials(_session.Binding),
                        Policy,
                        clock.GetUtcNow(),
                        TimeSpan.FromMinutes(5),
                        TimeSpan.FromDays(14),
                        TimeSpan.FromSeconds(30)
                    ),
                    default
                )
                is not null;
        }
        catch (StrongAuthenticationException)
        {
            return false;
        }
    }

    private static SessionCredentials Credentials(string binding) =>
        new(AuthenticationRules.Token(), AuthenticationRules.Token(), binding);

    private static ProviderTokens Tokens(
        string name,
        AuthenticationSubject? subject,
        DateTimeOffset now
    ) =>
        new(
            new ProviderAccountKey("google", "https://issuer.test", name),
            name,
            OidcLoginPurpose.Login,
            "context",
            ProviderTokenOrigin.Redirect,
            now,
            subject,
            "refresh-" + name,
            null,
            null,
            []
        );

    private static AuthenticationSubject Subject(string name) =>
        new("cloud", TestUserIds.Of(name));

    private static ImmutableArray<byte> Key(byte value) =>
        [.. Enumerable.Repeat(value, 32)];

    private static string Recipient()
    {
        using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportSubjectPublicKeyInfoPem();
    }

    // The product finds a person until it forgets them.
    private sealed class People(WholeHost whole) : IAuthenticationFactsSource
    {
        public async Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        )
        {
            await using DbContext context = whole.Identity();
            return await context
                .Set<PersonRecord>()
                .AnyAsync(
                    row => row.Id == subject.UserId && row.Known,
                    cancellationToken
                )
                ? new(subject, [])
                : null;
        }

        public async Task<AuthenticationFacts?> GetAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) =>
            await GetPrincipalAsync(subject, applicationId, cancellationToken)
                is { } principal
                ? new(principal)
                : null;

        public Task<AuthenticationTenantFacts?> GetTenantAsync(
            AuthenticationSubject subject,
            string applicationId,
            string tenantId,
            CancellationToken cancellationToken
        ) => Task.FromResult<AuthenticationTenantFacts?>(null);
    }

    // No login by name and no decoy accounts.
    private sealed class NobodyHere
        : IAuthenticationAccountResolver,
            IDecoyAccountWriter,
            IDecoyPersonaSource
    {
        public Task<AuthenticationSubject?> FindByLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) => Task.FromResult<AuthenticationSubject?>(null);

        public Task CreateAsync(
            DecoyAccountSpec spec,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;

        public Task DeleteAsync(
            DecoyAccountSpec spec,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;

        public DecoyPersona Create(
            ReadOnlySpan<byte> seed,
            string placementKey
        ) => throw new NotSupportedException();

        public string Domain(
            ReadOnlySpan<byte> seed,
            string placementKey,
            DecoyDomainMode mode
        ) => throw new NotSupportedException();
    }

    // Shown when a test waits in vain.
    private sealed class Warnings(ConcurrentQueue<string> lines)
        : ILoggerProvider,
            ILogger
    {
        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => lines.Enqueue(formatter(state, exception) + " " + exception);

        public void Dispose() { }
    }

    // The hash is the password.
    private sealed class PlainHasher : IPasswordHasher
    {
        public string Hash(string password) => password;

        public PasswordVerification Verify(
            string password,
            string expectedHash
        ) =>
            password == expectedHash
                ? PasswordVerification.Success
                : PasswordVerification.Failed;

        public bool IsSupportedHash(string storedHash) => true;
    }
}
