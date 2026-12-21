using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Access context observers over AddPooledDbContextFactory with a pool of one
// context, so every request gets the instance of the one before.
public sealed class AccessContextPoolTests
{
    private const string Code = "Authentication.EmailLinkRejected";

    [Fact]
    public async Task ObserversSeeTheEventsOfEachRequestOnce()
    {
        await using PoolHost host = await PoolHost.CreateAsync();
        await host.FailAsync(host.First, "198.51.100.1");
        await host.FailAsync(host.Second, "198.51.100.2");
        Assert.Equal(
            [
                (Key(host.First), "198.51.100.1"),
                (Key(host.Second), "198.51.100.2"),
            ],
            host.Seen
        );
    }

    [Fact]
    public async Task TheEventOfAFailedSaveNeverReachesTheNextRequest()
    {
        await using PoolHost host = await PoolHost.CreateAsync();
        host.Saves.Fail = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.FailAsync(host.First, "198.51.100.1")
        );
        host.Saves.Fail = false;
        Assert.Empty(host.Seen);

        await host.FailAsync(host.Second, "198.51.100.2");
        Assert.Equal([(Key(host.Second), "198.51.100.2")], host.Seen);
    }

    [Fact]
    public async Task ARetriedTransactionReportsTheCommittedAttemptOnly()
    {
        await using PoolHost host = await PoolHost.CreateAsync();
        host.Commits.Arm();
        await host.Store.EraseAccessContextAsync(
            host.First,
            null,
            DateTimeOffset.UtcNow,
            default
        );
        Assert.False(host.Commits.Armed);
        AccessContextEvent reported = Assert.Single(host.Events);
        await using AccessContextContext db =
            await host.Factory.CreateDbContextAsync();
        Assert.Equal(
            reported.EventId,
            (await db.Set<AuthenticationAuditRecord>().SingleAsync()).Id
        );
    }

    private static string Key(AuthenticationSubject subject) =>
        AuthenticationRules.SubjectKey(subject);

    private sealed class PoolHost : IAccessContextObserver, IAsyncDisposable
    {
        private readonly AccessContextOptions _options = new()
        {
            CaptureIpAddress = true,
        };
        private readonly string _path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-access-pool-" + Guid.NewGuid().ToString("N") + ".db"
        );
        private readonly ServiceProvider _services;

        public AuthenticationSubject First { get; } =
            new("cloud", TestUserIds.Of("user-1"));
        public AuthenticationSubject Second { get; } =
            new("cloud", TestUserIds.Of("user-2"));
        public FailingSave Saves { get; } = new();
        public FailingCommit Commits { get; } = new();
        public List<AccessContextEvent> Events { get; } = [];
        public IDbContextFactory<AccessContextContext> Factory { get; }
        public EfStrongAuthenticationStore<AccessContextContext> Store { get; }

        public IEnumerable<(string?, string?)> Seen =>
            Events.Select(item => (item.AccountKey, item.Client?.IpAddress));

        private PoolHost()
        {
            _services = new ServiceCollection()
                .AddPooledDbContextFactory<AccessContextContext>(
                    options =>
                        options
                            .UseSqlite(
                                "Data Source=" + _path + ";Pooling=False",
                                sqlite =>
                                    sqlite.ExecutionStrategy(
                                        dependencies => new RetryingStrategy(
                                            dependencies
                                        )
                                    )
                            )
                            .AddInterceptors(Saves, Commits),
                    poolSize: 1
                )
                .BuildServiceProvider();
            Factory = _services.GetRequiredService<
                IDbContextFactory<AccessContextContext>
            >();
            Store = new(
                Factory,
                new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                ),
                new AccessContextAccessor(),
                Options.Create(_options),
                [this],
                TimeProvider.System
            );
        }

        public static async Task<PoolHost> CreateAsync()
        {
            var host = new PoolHost();
            AccessContextContext first;
            await using (
                AccessContextContext db =
                    await host.Factory.CreateDbContextAsync()
            )
            {
                first = db;
                await db.Database.EnsureCreatedAsync();
            }
            await using AccessContextContext next =
                await host.Factory.CreateDbContextAsync();
            Assert.Same(first, next);
            return host;
        }

        public async Task FailAsync(AuthenticationSubject subject, string ip)
        {
            using IDisposable request = AccessContextAccessor.Begin(
                _options,
                TimeProvider.System,
                ip,
                null
            );
            await Store.RecordLoginFailureAsync(
                subject.Authority,
                subject,
                Code,
                DateTimeOffset.UtcNow,
                default
            );
        }

        public Task OnAccessAsync(
            AccessContextEvent accessEvent,
            CancellationToken cancellationToken
        )
        {
            Events.Add(accessEvent);
            return Task.CompletedTask;
        }

        public async ValueTask DisposeAsync()
        {
            await _services.DisposeAsync();
            File.Delete(_path);
        }
    }

    private sealed class FailingSave : SaveChangesInterceptor
    {
        public bool Fail { get; set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) =>
            Fail
                ? throw new InvalidOperationException("Injected save failure.")
                : ValueTask.FromResult(result);
    }
}
