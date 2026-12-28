using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Secrets;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The host checks the audited types and their rules when it starts, on the
// context it can build, so a mistake does not wait for the first save.
public sealed class AuditStartCheckTests
{
    private static readonly Dictionary<
        string,
        (Action<AuditedRecordOptions<RuleParty>> Rule, string Path)
    > Refused = new(StringComparer.Ordinal)
    {
        ["covers nothing"] = (
            options => options.Protect(row => row.Friend),
            "Friend"
        ),
        ["element key"] = (
            options => options.Exclude(row => row.Seats),
            "Seats"
        ),
        ["enum label"] = (
            options =>
                options
                    .Protect(row => row.Contact)
                    .Field(
                        row => row.Contact.Status,
                        "status",
                        AuditFieldHint.Enum<LedgerStatus>(LedgerKeys.Of)
                    ),
            "Contact.Status"
        ),
    };

    public static TheoryData<string, string> Cases()
    {
        var cases = new TheoryData<string, string>();
        foreach (string rule in Refused.Keys)
        {
            foreach (string opens in new[] { "factory", "scoped", "router" })
            {
                cases.Add(rule, opens);
            }
        }
        return cases;
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task ARefusedRuleStopsTheStart(string rule, string opens)
    {
        (Action<AuditedRecordOptions<RuleParty>> configure, string path) =
            Refused[rule];
        using IHost host = Build(services =>
            Register(services, opens, configure)
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );

        Assert.StartsWith(
            "RuleParty: ",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.Contains(path, error.Message, StringComparison.Ordinal);
    }

    // The account database is the only one of the list that opens.
    [Fact]
    public async Task ARowLeftOutOfTheTenantsDoesNotHideARefusedRule()
    {
        using var listed = new ListedTenants(
            TimeProvider.System,
            index =>
                index == 0
                    ? new RuleContext(null, options =>
                        options.Protect(row => row.Friend)
                    )
                    : throw new TenantUnavailableException(),
            new("a", 0),
            new("b", 2),
            new("B", 3)
        );
        using IHost host = Build(services =>
        {
            services.AddSingleton<ITenantDatabaseRouter>(listed.Router);
            services.AddTasselliAuditTrail<RuleContext>();
        });

        Assert.StartsWith(
            "RuleParty: Protect or Exclude of Friend",
            (
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    host.StartAsync()
                )
            ).Message,
            StringComparison.Ordinal
        );
    }

    // A host that only seals or exports never encrypts, so it still starts.
    [Theory]
    [InlineData(false, 1)]
    [InlineData(true, 0)]
    public async Task AProtectRuleWithoutAProtectorIsAWarning(
        bool protector,
        int warnings
    )
    {
        var logger = new CountingLogger<AuditModelStartCheck<RuleContext>>();
        using IHost host = Build(
            services =>
            {
                services.AddSingleton<
                    ILogger<AuditModelStartCheck<RuleContext>>
                >(logger);
                Register(services, "factory", options =>
                    options.Protect(row => row.Home)
                );
            },
            protector
        );

        await host.StartAsync();
        await host.StopAsync();

        Assert.Equal(warnings, logger.Warnings);
    }

    // Exclude stores no value, so a Protect below it encrypts nothing.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RulesThatEncryptNothingNeedNoProtector(bool both)
    {
        var logger = new CountingLogger<AuditModelStartCheck<RuleContext>>();
        using IHost host = Build(
            services =>
            {
                services.AddSingleton<
                    ILogger<AuditModelStartCheck<RuleContext>>
                >(logger);
                Register(services, "factory", options =>
                {
                    options.Exclude(row => row.Home);
                    if (both)
                    {
                        options.Protect(row => row.Home!.Iban);
                    }
                });
            },
            protector: false
        );

        await host.StartAsync();
        await host.StopAsync();

        Assert.Equal(0, logger.Warnings);
    }

    [Theory]
    [InlineData(AuditDisconnectedUpdates.Reload)]
    [InlineData(AuditDisconnectedUpdates.Refuse)]
    public async Task ReloadNeedsAConcurrencyTokenAtTheStart(
        AuditDisconnectedUpdates mode
    )
    {
        using IHost host = Build(services =>
        {
            services.AddDbContextFactory<NoTokenContext>(options =>
                options.UseSqlite("Data Source=:memory:")
            );
            services.AddTasselliAuditTrail<NoTokenContext>(options =>
                options.DisconnectedUpdates = mode
            );
        });

        if (mode == AuditDisconnectedUpdates.Refuse)
        {
            await host.StartAsync();
            await host.StopAsync();
            return;
        }
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        Assert.Contains(
            "NoTokenRecord needs a concurrency token",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ARecordThatAcceptsNoTokenSpeaksForItselfOnly()
    {
        using IHost accepted = Build(services =>
        {
            services.AddDbContextFactory<AcceptedNoTokenContext>(options =>
                options.UseSqlite("Data Source=:memory:")
            );
            services.AddTasselliAuditTrail<AcceptedNoTokenContext>();
        });
        await accepted.StartAsync();
        await accepted.StopAsync();

        using IHost mixed = Build(services =>
        {
            services.AddDbContextFactory<MixedTokenContext>(options =>
                options.UseSqlite("Data Source=:memory:")
            );
            services.AddTasselliAuditTrail<MixedTokenContext>();
        });
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                mixed.StartAsync()
            );
        Assert.StartsWith(
            "NoTokenRecord needs a concurrency token",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData("factory")]
    [InlineData("scoped")]
    [InlineData("router")]
    public async Task AHostWhoseRulesHoldStartsWithoutADatabase(string opens)
    {
        string path = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-start-" + Guid.NewGuid().ToString("N") + ".db"
        );
        using IHost host = Build(services =>
            Register(
                services,
                opens,
                options => options.Protect(row => row.Home),
                "Data Source=" + path + ";Pooling=False"
            )
        );

        await host.StartAsync();
        await host.StopAsync();

        Assert.False(File.Exists(path));
    }

    [Fact]
    public async Task AContextThatCannotBeBuiltYetIsLeftToItsFirstSave()
    {
        var factories = new Func<RuleContext>?[]
        {
            // One that needs a request or a tenant.
            () => throw new InvalidOperationException("No tenant."),
            // One no factory, scope or router opens.
            null,
        };
        foreach (Func<RuleContext>? create in factories)
        {
            using IHost host = Build(services =>
            {
                if (create is not null)
                {
                    services.AddSingleton<IDbContextFactory<RuleContext>>(
                        new RuleFactory(create)
                    );
                }
                services.AddTasselliAuditTrail<RuleContext>();
            });

            await host.StartAsync();
            await host.StopAsync();
        }
    }

    // A factory or a context of a request says nothing about the router beside
    // it, which can open one at any time.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AWayThatFailsLeavesTheNextOneToTry(bool factory)
    {
        using IHost host = Build(services =>
        {
            if (factory)
            {
                services.AddSingleton<IDbContextFactory<RuleContext>>(
                    new RuleFactory(NoTenant)
                );
            }
            else
            {
                services.AddScoped(_ => NoTenant());
            }
            Register(services, "router", options =>
                options.Protect(row => row.Friend)
            );
        });

        Assert.StartsWith(
            "RuleParty: Protect or Exclude of Friend",
            (
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    host.StartAsync()
                )
            ).Message,
            StringComparison.Ordinal
        );

        static RuleContext NoTenant() =>
            throw new InvalidOperationException("No tenant.");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFactoryThatDoesNotAnswerHoldsUpTheStartForALimitedTime(
        bool blocks
    )
    {
        using var answer = new ManualResetEventSlim();
        var factory = new SilentFactory(blocks ? answer : null);
        using IHost host = Build(services =>
        {
            services.AddSingleton<IDbContextFactory<RuleContext>>(factory);
            services.AddTasselliAuditTrail<RuleContext>();
        });
        var check = new AuditModelStartCheck<RuleContext>(host.Services)
        {
            Patience = TimeSpan.FromMilliseconds(20),
        };

        await check.StartedAsync(default).WaitAsync(TimeSpan.FromSeconds(30));

        Assert.False(factory.Answered);
        answer.Set();
    }

    // A factory keeps the options of its first context, so the check must not
    // be the one that builds it before a service of the host loads them.
    [Fact]
    public async Task TheCheckWaitsForTheHostedServicesOfTheHost()
    {
        var settings = new LoadedSettings();
        using IHost host = Build(services =>
        {
            services.AddDbContextFactory<NoTokenContext>(options =>
                options.UseSqlite(settings.Connection)
            );
            services.AddTasselliAuditTrail<NoTokenContext>(options =>
                options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
            );
            services.AddSingleton<IHostedService>(settings);
        });

        await host.StartAsync();
        await using NoTokenContext context = await host
            .Services.GetRequiredService<IDbContextFactory<NoTokenContext>>()
            .CreateDbContextAsync();
        string? connection = context.Database.GetConnectionString();
        await host.StopAsync();

        Assert.Equal(LoadedSettings.Loaded, connection);
    }

    [Fact]
    public async Task AHostWithoutTheAuditTrailChecksNothing()
    {
        int opened = 0;
        using IHost host = Build(services =>
            services.AddSingleton<IDbContextFactory<RuleContext>>(
                new RuleFactory(() =>
                {
                    opened++;
                    return new RuleContext(null, _ => { });
                })
            )
        );

        await host.StartAsync();
        await host.StopAsync();

        Assert.Equal(0, opened);
        Assert.Empty(host.Services.GetServices<IHostedService>());
    }

    private static IHost Build(
        Action<IServiceCollection> register,
        bool protector = true
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        if (protector)
        {
            builder.Services.AddSingleton<ISecretProtector>(
                AuditFixture.Protector
            );
        }
        register(builder.Services);
        return builder.Build();
    }

    private static void Register(
        IServiceCollection services,
        string opens,
        Action<AuditedRecordOptions<RuleParty>> configure,
        string connection = "Data Source=:memory:"
    )
    {
        RuleContext Create() => new(null, configure, null, connection);
        switch (opens)
        {
            case "factory":
                services.AddSingleton<IDbContextFactory<RuleContext>>(
                    new RuleFactory(Create)
                );
                break;
            case "scoped":
                services.AddScoped(_ => Create());
                break;
            default:
                // The account database, listed first, has a model of its own.
                services.AddSingleton<ITenantDatabaseRouter>(
                    new FakeTenantRouter(0, 1, 2)
                    {
                        Open = (database, _, _) =>
                            ValueTask.FromResult<DbContext>(
                                database.Index switch
                                {
                                    0 => new PlainAccountContext(
                                        new DbContextOptionsBuilder<PlainAccountContext>()
                                            .UseSqlite("Data Source=:memory:")
                                            .Options
                                    ),
                                    1 => Create(),
                                    _ => throw new InvalidOperationException(
                                        "One is enough."
                                    ),
                                }
                            ),
                    }
                );
                break;
        }
        services.AddTasselliAuditTrail<RuleContext>();
    }

    private sealed class LoadedSettings : IHostedService
    {
        public const string Loaded = "Data Source=loaded.db";

        public string Connection { get; private set; } = "Data Source=early.db";

        public Task StartAsync(CancellationToken cancellationToken)
        {
            Connection = Loaded;
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }

    private sealed class RuleFactory(Func<RuleContext> create)
        : IDbContextFactory<RuleContext>
    {
        public RuleContext CreateDbContext() => create();
    }

    // Answers after the event, which it waits for on the calling thread, or
    // never.
    private sealed class SilentFactory(ManualResetEventSlim? answer)
        : IDbContextFactory<RuleContext>
    {
        public bool Answered { get; private set; }

        public RuleContext CreateDbContext()
        {
            answer!.Wait(TimeSpan.FromSeconds(20));
            Answered = true;
            throw new InvalidOperationException("Late.");
        }

        public Task<RuleContext> CreateDbContextAsync(
            CancellationToken cancellationToken
        ) =>
            answer is null
                ? new TaskCompletionSource<RuleContext>().Task
                : Task.FromResult(CreateDbContext());
    }
}
