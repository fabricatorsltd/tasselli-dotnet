using Fabricators.Application.Auditing;
using Fabricators.Application.Security.Detection;
using Fabricators.Auditing.EntityFrameworkCore;
using Fabricators.Detection;
using Fabricators.Detection.EntityFrameworkCore;
using Fabricators.Detection.Signals;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Integrations.Tests;

public sealed class DetectionAuditIsolationTests
{
    [Fact]
    public async Task DetectionRowsNeverEnterTheAuditTrail()
    {
        string path = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "foundation-isolation-" + Guid.NewGuid().ToString("N") + ".db"
        );
        try
        {
            var sink = new AlertDispatcherTests.ScriptedSink("hook");
            TestClock clock = DetectionTestTime.Clock();
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<TimeProvider>(clock);
            services.AddFoundationAuditTrail<IsolationContext>();
            services.AddDbContextFactory<IsolationContext>(options =>
                options.UseSqlite("Data Source=" + path + ";Pooling=False")
            );
            services.AddSingleton<ISecurityAlertSink>(sink);
            services.AddFoundationSecurityAlerts<IsolationContext>(options =>
                options.Key = DetectionTestTime.Key(3)
            );
            await using ServiceProvider provider =
                services.BuildServiceProvider(
                    new ServiceProviderOptions
                    {
                        ValidateOnBuild = true,
                        ValidateScopes = true,
                    }
                );
            IDbContextFactory<IsolationContext> factory =
                provider.GetRequiredService<
                    IDbContextFactory<IsolationContext>
                >();
            await using (
                IsolationContext setup = await factory.CreateDbContextAsync()
            )
            {
                await setup.Database.EnsureCreatedAsync();
            }
            var actor = new AuditActor("staff-1", AuditActorKind.User);

            using (provider.GetRequiredService<IAuditScope>().RunAs(actor))
            {
                // The positive control: an audited record on the same
                // context, in the same scope, is captured.
                await using (
                    IsolationContext db = await factory.CreateDbContextAsync()
                )
                {
                    db.Add(new IsolationCounter { Name = "control" });
                    await db.SaveChangesAsync();
                }
                Assert.Equal(1, await EntriesAsync(factory));

                ISecuritySignalWriter writer =
                    provider.GetRequiredService<ISecuritySignalWriter>();
                for (int i = 0; i < 3; i++)
                {
                    Assert.True(
                        writer.TryWrite(
                            new SecuritySignal(
                                Guid.NewGuid(),
                                SecurityRules.DecoyLoginAttempt,
                                SecuritySeverity.High,
                                clock.GetUtcNow()
                            )
                            {
                                SourcePartition = "ip:198.51.100." + i,
                                SubjectKey = "subject-" + i,
                                Detail = "detail",
                            }
                        )
                    );
                }
                Assert.Equal(
                    3,
                    await provider
                        .GetRequiredService<SignalFlushService>()
                        .FlushOnceAsync()
                );
                clock.Advance(TimeSpan.FromMinutes(61));
                await provider
                    .GetRequiredService<
                        SecurityAlertDispatcher<IsolationContext>
                    >()
                    .DispatchOnceAsync();
                await provider
                    .GetRequiredService<
                        SignalRetentionService<IsolationContext>
                    >()
                    .PurgeOnceAsync();
            }

            await using IsolationContext verify =
                await factory.CreateDbContextAsync();
            Assert.Equal(
                3,
                await verify.Set<SecuritySignalRecord>().CountAsync()
            );
            Assert.Equal(
                3,
                await verify.Set<SecurityAlertDeliveryRecord>().CountAsync()
            );
            Assert.True(
                await verify.Set<SecurityAlertMarkerRecord>().AnyAsync()
            );
            // Still only the control record's entry.
            Assert.Equal(1, await EntriesAsync(factory));
            Assert.Equal(
                "IsolationCounter",
                (await verify.Set<AuditEntryRecord>().SingleAsync()).EntityType
            );
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static async Task<int> EntriesAsync(
        IDbContextFactory<IsolationContext> factory
    )
    {
        await using IsolationContext context =
            await factory.CreateDbContextAsync();
        return await context.Set<AuditEntryRecord>().CountAsync();
    }

    [AuditedRecord]
    private sealed class IsolationCounter
    {
        public Guid Id { get; set; } = Guid.NewGuid();
        public string Name { get; set; } = "";
        public Guid Version { get; set; } = Guid.NewGuid();
    }

    private sealed class IsolationContext(
        DbContextOptions<IsolationContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyFoundationAuditTables();
            modelBuilder.AddFoundationSecurityAlertTables();
            modelBuilder.Entity<IsolationCounter>(counter =>
            {
                counter.ToTable("isolation_counters");
                counter.Property(row => row.Version).IsConcurrencyToken();
                counter.IsAuditedRecord(options =>
                    options.EntityType("IsolationCounter")
                );
            });
        }
    }
}
