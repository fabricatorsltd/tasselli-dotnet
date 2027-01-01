using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Recovery;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The same store on two tables of one database: in two processes, each of them
// recovers its own; in one process, only the first has a step.
public sealed class RecoveryTablesTests
{
    [Fact]
    public Task Each_process_recovers_its_own_outbox() => TwoProcesses(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_each_process_recovers_its_own_outbox() =>
        TwoProcesses(true);

    // The rows of its table need nothing, and an operator says so.
    [Fact]
    public async Task A_table_is_recorded_without_running_its_step()
    {
        await using RecoveryFixture fixture = await CreateAsync();
        await fixture.SeedAsync();
        await using ServiceProvider first = Mail<FirstMail>(fixture);
        await first.RunAsync(RecoveryFixture.Request());
        await using ServiceProvider second = Mail<SecondMail>(fixture);

        await second.AcknowledgeAsync("tasselli.mail.keys/mail_b");
        await second.AcknowledgeAsync("tasselli.mail/mail_b");

        await second.StartAsync();
        Assert.Equal(1, await WaitingAsync<SecondMail>(fixture));
    }

    // A step that never ran is missing as a whole, whatever its tables.
    [Fact]
    public async Task One_name_records_a_new_step_with_its_tables()
    {
        await using RecoveryFixture fixture = await CreateAsync();
        await fixture.SeedAsync();
        await fixture.Process([]).RunAsync(RecoveryFixture.Request());
        await using ServiceProvider upgraded = Mail<FirstMail>(fixture);
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(
                upgraded.StartAsync
            );
        Assert.Contains(": tasselli.mail.keys, tasselli.mail. ", error.Message);

        await upgraded.AcknowledgeAsync("tasselli.mail.keys");
        await upgraded.AcknowledgeAsync("tasselli.mail");

        await upgraded.StartAsync();
        Assert.Equal(
            [
                "tasselli.mail:Acknowledged",
                "tasselli.mail.keys:Acknowledged",
                "tasselli.mail.keys/mail_a:Acknowledged",
                "tasselli.mail/mail_a:Acknowledged",
            ],
            await fixture.MarksAsync()
        );
    }

    // Nobody would hold the mail of the second table, today or after the next
    // restore, so the host does not start at all.
    [Theory]
    [InlineData("same context", null)]
    [InlineData("other context, same table", null)]
    [InlineData("other table", "AddTasselliMailOutboxDispatcher")]
    [InlineData("no outbox", "AddTasselliMailOutboxDispatcher")]
    [InlineData("router, same table", null)]
    [InlineData("router, other table", "AddTasselliTenantMailOutboxDispatcher")]
    public async Task A_dispatcher_without_a_step_for_its_table_stops_the_host(
        string dispatcher,
        string? named
    )
    {
        await using RecoveryFixture fixture = await CreateAsync();
        IServiceCollection services = fixture.Services([], options =>
            options.Generation = 0
        );
        services
            .AddSingleton<IBinarySecretProtector, PlainProtector>()
            .AddDbContextFactory<FirstMail>(fixture.Use)
            .AddDbContextFactory<SameMail>(fixture.Use)
            .AddDbContextFactory<SecondMail>(fixture.Use);
        if (dispatcher != "no outbox")
        {
            services.AddTasselliMailOutbox<FirstMail>(Configure);
        }
        switch (dispatcher)
        {
            case "same context":
                services.AddTasselliMailOutboxDispatcher<FirstMail>();
                break;
            case "other context, same table":
                services.AddTasselliMailOutboxDispatcher<SameMail>();
                break;
            case "router, same table":
                services
                    .AddTasselliSingleTenantDatabase<SameMail>()
                    .AddTasselliTenantMailOutboxDispatcher<SameMail>();
                break;
            case "router, other table":
                services
                    .AddTasselliSingleTenantDatabase<SecondMail>()
                    .AddTasselliTenantMailOutboxDispatcher<SecondMail>();
                break;
            default:
                services
                    .AddTasselliMailOutboxDispatcher<FirstMail>()
                    .AddTasselliMailOutboxDispatcher<SecondMail>();
                break;
        }
        // Not validated: nothing here renders a mail.
        await using ServiceProvider process = services.BuildServiceProvider();

        if (named is null)
        {
            await process.StartAsync();
            return;
        }
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(
                process.StartAsync
            );
        Assert.Contains(named, error.Message);
        Assert.Contains(
            dispatcher == "no outbox" ? "'mail_a'" : "'mail_b'",
            error.Message
        );
    }

    // Two of them have the schema of their configuration, and one name is the
    // part of the step that the row records.
    [Fact]
    public async Task Every_step_of_the_packages_names_its_tables()
    {
        await using WholeHost whole = await WholeHost.CreateAsync();
        using IHost host = whole.Process(
            new WaitClock(RecoveryFixture.RestorePoint.AddHours(1)),
            new() { Keys = whole.Keys }
        );
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();

        RecoverySteps steps = await RecoverySteps.LoadAsync(
            scope.ServiceProvider.GetServices<IRecoveryStep>(),
            default
        );

        Assert.Equal(
            [
                "tasselli.accounts.keys/authentication_accounts",
                "tasselli.action-confirmations/authentication_action_confirmations",
                "tasselli.alerts/security_alert_deliveries",
                "tasselli.api-keys/security.ApiKeys",
                "tasselli.audit/audit_entries",
                "tasselli.calendar-grants.keys/calendar_grants",
                "tasselli.calendar-grants.keys/calendar_revocations",
                "tasselli.calendar-grants/calendar_grants",
                "tasselli.calendar-grants/calendar_publications",
                "tasselli.calendar-grants/calendar_revocations",
                "tasselli.challenges/authentication_challenges",
                "tasselli.decoys/security_decoy_registry",
                "tasselli.external-login-intents/authentication_external_login_intents",
                "tasselli.factors/authentication_accounts",
                "tasselli.login-continuations/authentication_login_continuations",
                "tasselli.mail.keys/mail_outbox",
                "tasselli.mail/mail_outbox",
                "tasselli.mailbox-grants.keys/mailbox_grants",
                "tasselli.mailbox-grants.keys/mailbox_revocations",
                "tasselli.mailbox-grants/mailbox_grants",
                "tasselli.mailbox-grants/mailbox_revocations",
                "tasselli.notifications/notification_deliveries",
                "tasselli.notifications/notification_digests",
                "tasselli.notifications/notification_pushes",
                "tasselli.notifications/notification_recipients",
                "tasselli.oidc-login-intents/authentication_oidc_login_intents",
                "tasselli.one-time-intents/one_time_intents",
                "tasselli.passwords/authentication_passwords",
                "tasselli.provider-grants.keys/provider_grants",
                "tasselli.provider-grants/provider_grants",
                "tasselli.refresh-sessions/security.RefreshSessions",
                "tasselli.refresh-sessions/security.UserSessionCounters",
                "tasselli.remembered-factors/authentication_remembered_factors",
                "tasselli.sessions/interactive_sessions",
                "tasselli.webhooks.keys/webhook_messages",
                "tasselli.webhooks.keys/webhook_secrets",
                "tasselli.webhooks/webhook_deliveries",
                "tasselli.webhooks/webhook_messages",
                "tasselli.webhooks/webhook_subscriptions",
            ],
            steps
                .Entries.SelectMany(entry => entry.Tables)
                .Order(StringComparer.Ordinal)
        );
    }

    private static async Task TwoProcesses(bool server)
    {
        await using RecoveryFixture fixture = await CreateAsync(server);
        await fixture.SeedAsync();
        await using ServiceProvider first = Mail<FirstMail>(fixture);
        await using ServiceProvider second = Mail<SecondMail>(fixture);

        Assert.True(
            (await first.RunAsync(RecoveryFixture.Request())).Succeeded
        );

        await first.StartAsync();
        Assert.Equal(0, await WaitingAsync<FirstMail>(fixture));
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(
                second.StartAsync
            );
        Assert.Contains("tasselli.mail/mail_b", error.Message);
        Assert.Equal(1, await WaitingAsync<SecondMail>(fixture));

        RecoveryReport report = await second.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.True(report.Succeeded);
        Assert.Contains("tasselli.mail: Done (held 1", report.ToText());
        Assert.Equal(0, await WaitingAsync<SecondMail>(fixture));
        await first.StartAsync();
        await second.StartAsync();
    }

    // The table of the recovery, and two outboxes with a mail that waits.
    private static async Task<RecoveryFixture> CreateAsync(bool server = false)
    {
        RecoveryFixture fixture = await RecoveryFixture.CreateAsync(server);
        await AddAsync<FirstMail>(fixture);
        await AddAsync<SecondMail>(fixture);
        return fixture;
    }

    private static async Task AddAsync<TContext>(RecoveryFixture fixture)
        where TContext : DbContext
    {
        await using TContext context = Open<TContext>(fixture);
        await context
            .Database.GetService<IRelationalDatabaseCreator>()
            .CreateTablesAsync();
        context.Add(
            new MailOutboxRecord
            {
                Id = Guid.NewGuid(),
                State = MailOutboxState.Pending,
                DueUtcTicks = RecoveryFixture.RestorePoint.UtcTicks,
            }
        );
        await context.SaveChangesAsync();
    }

    private static async Task<int> WaitingAsync<TContext>(
        RecoveryFixture fixture
    )
        where TContext : DbContext
    {
        await using TContext context = Open<TContext>(fixture);
        return await context
            .Set<MailOutboxRecord>()
            .CountAsync(row => row.State == MailOutboxState.Pending);
    }

    private static TContext Open<TContext>(RecoveryFixture fixture)
        where TContext : DbContext
    {
        var options = new DbContextOptionsBuilder<TContext>();
        fixture.Use(options);
        return (TContext)
            Activator.CreateInstance(typeof(TContext), options.Options)!;
    }

    // The keys of that one mail are not what these tests look at.
    private static ServiceProvider Mail<TContext>(RecoveryFixture fixture)
        where TContext : DbContext
    {
        // Not validated: nothing here renders a mail.
        return fixture
            .Services([])
            .AddDbContextFactory<TContext>(fixture.Use)
            .AddSingleton<IBinarySecretProtector, PlainProtector>()
            .AddTasselliMailOutbox<TContext>(Configure)
            .AddTasselliMailOutboxDispatcher<TContext>()
            .BuildServiceProvider();
    }

    private static void Configure(MailOutboxOptions options)
    {
        options.MessageIdDomain = "mail.test";
        options.DefaultFrom = "noreply@app.test";
    }

    private sealed class PlainProtector : IBinarySecretProtector
    {
        public byte[] Protect(
            SecretProtectionScope scope,
            ReadOnlySpan<byte> plaintext,
            int maximumPlaintextBytes
        ) => plaintext.ToArray();

        public byte[] Unprotect(
            SecretProtectionScope scope,
            byte[] ciphertext,
            int maximumPlaintextBytes
        ) => ciphertext;
    }
}

internal sealed class FirstMail(DbContextOptions<FirstMail> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyConfiguration(
            new MailOutboxConfiguration(table: "mail_a")
        );
}

internal sealed class SameMail(DbContextOptions<SameMail> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyConfiguration(
            new MailOutboxConfiguration(table: "mail_a")
        );
}

internal sealed class SecondMail(DbContextOptions<SecondMail> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyConfiguration(
            new MailOutboxConfiguration(table: "mail_b")
        );
}
