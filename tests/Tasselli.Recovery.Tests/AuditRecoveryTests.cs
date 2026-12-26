using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Secrets;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Recovery;
using Tasselli.Recovery.EntityFrameworkCore;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

// The event a recovery leaves in the audit trail of the host.
public sealed class AuditRecoveryTests
{
    [Fact]
    public Task A_recovery_writes_one_event() => OneEvent(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_a_recovery_writes_one_event() => OneEvent(true);

    // The process ends after the event is saved and before the row says so.
    [Fact]
    public async Task A_run_that_stops_after_the_event_does_not_write_a_second_one()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        ServiceProvider process = Audited(fixture);
        var run = new FakeRecoveryContext();

        RecoveryStepResult first = await StepAsync(process, run);
        RecoveryStepResult second = await StepAsync(process, run);
        RecoveryStepResult other = await StepAsync(
            process,
            new FakeRecoveryContext()
        );

        Assert.Equal(1, first.Counts["written"]);
        Assert.Equal(0, second.Counts["written"]);
        Assert.Equal(1, other.Counts["written"]);
        Assert.Equal(2, (await EntriesAsync(fixture)).Length);
    }

    [Fact]
    public async Task A_dry_run_writes_no_event()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        ServiceProvider process = Audited(fixture);
        fixture.Commands.Texts.Clear();

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request() with
            {
                Apply = false,
            }
        );

        Assert.Contains("tasselli.audit: WouldChange", report.ToText());
        Assert.Empty(fixture.Commands.Writes);
        Assert.Empty(await EntriesAsync(fixture));
    }

    // A test host has other keys than the data, or none that it can use yet.
    [Theory]
    [InlineData(RecoveryPurpose.Copy)]
    [InlineData(RecoveryPurpose.Production)]
    public async Task The_event_needs_no_key(RecoveryPurpose purpose)
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync(
            purpose == RecoveryPurpose.Copy ? "other" : "production"
        );
        var keys = new NoKeys();
        IServiceCollection services = fixture
            .Services([])
            .AddTasselliAuditTrail<RecoveryDb>();
        services.AddDataProtection().DisableAutomaticKeyGeneration();
        services.Configure<KeyManagementOptions>(options =>
            options.XmlRepository = keys
        );
        services.AddSingleton<
            ISecretProtector,
            DataProtectionSecretProtector
        >();
        ServiceProvider process = fixture.Build(services);

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request() with
            {
                Purpose = purpose,
            }
        );

        Assert.True(report.Succeeded);
        Assert.Single(await EntriesAsync(fixture));
        Assert.Equal(0, keys.Stored);
        // The ring is as unusable as the test says.
        Assert.ThrowsAny<Exception>(() =>
            process
                .GetRequiredService<IDataProtectionProvider>()
                .CreateProtector("test")
                .Protect("text")
        );
    }

    [Fact]
    public async Task The_newest_entry_shows_a_database_that_was_not_restored()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        ServiceProvider process = Audited(fixture);
        await StepAsync(process, new FakeRecoveryContext());

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            process.RunAsync(RecoveryFixture.Request())
        );
        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request() with
            {
                AcceptNewerRows = true,
            }
        );

        Assert.Equal(fixture.Clock.GetUtcNow(), report.NewestRow);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task The_step_applies_with_a_trail_and_its_table(
        bool trail,
        bool mapped
    )
    {
        IServiceCollection services = new ServiceCollection().AddLogging();
        void Add<TContext>()
            where TContext : DbContext
        {
            services
                .AddDbContextFactory<TContext>(options =>
                    options.UseSqlite("Data Source=/none/none.db")
                )
                .AddTasselliRecovery<TContext>(_ => { });
            if (trail)
            {
                services.AddTasselliAuditTrail<TContext>();
            }
        }
        if (mapped)
        {
            Add<RecoveryDb>();
        }
        else
        {
            Add<EmptyDb>();
        }
        await using ServiceProvider process = services.BuildServiceProvider();
        await using AsyncServiceScope scope = process.CreateAsyncScope();

        Assert.False(await Step(scope).AppliesAsync(default));
    }

    private static async Task OneEvent(bool server)
    {
        await using RecoveryFixture fixture = await RecoveryFixture.CreateAsync(
            server
        );
        await fixture.SeedAsync();
        ServiceProvider process = Audited(fixture);

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.True(report.Succeeded);
        Assert.Contains("tasselli.audit: Done (written 1)", report.ToText());
        AuditEntryRecord entry = Assert.Single(await EntriesAsync(fixture));
        Assert.Equal("recovery.completed", entry.ReasonCode);
        Assert.Equal("tasselli.recovery", entry.EntityType);
        Assert.Equal(report.RunId.ToString("D"), entry.EntityKey);
        Assert.Equal("ops:restore", entry.PerformedByKey);
        Assert.Equal(AuditActorKind.Service, entry.ActorKind);
        Assert.Contains("2026-11-18T11:00:00", entry.Payload);
        Assert.Equal(
            ["tasselli.audit:Done", "tasselli.audit/audit_entries:Done"],
            await fixture.MarksAsync()
        );
        await process.StartAsync();
    }

    private static ServiceProvider Audited(RecoveryFixture fixture) =>
        fixture.Build(fixture.Services([]).AddTasselliAuditTrail<RecoveryDb>());

    private static async Task<RecoveryStepResult> StepAsync(
        ServiceProvider process,
        RecoveryContext run
    )
    {
        await using AsyncServiceScope scope = process.CreateAsyncScope();
        return await Step(scope).RunAsync(run, default);
    }

    private static IRecoveryStep Step(AsyncServiceScope scope) =>
        scope
            .ServiceProvider.GetServices<IRecoveryStep>()
            .Single(step => step.Name == "tasselli.audit");

    private static async Task<AuditEntryRecord[]> EntriesAsync(
        RecoveryFixture fixture
    )
    {
        await using RecoveryDb context = fixture.Open();
        return await context
            .Set<AuditEntryRecord>()
            .AsNoTracking()
            .ToArrayAsync();
    }

    private sealed class NoKeys : IXmlRepository
    {
        public int Stored { get; private set; }

        public IReadOnlyCollection<XElement> GetAllElements() => [];

        public void StoreElement(XElement element, string friendlyName) =>
            Stored++;
    }
}
