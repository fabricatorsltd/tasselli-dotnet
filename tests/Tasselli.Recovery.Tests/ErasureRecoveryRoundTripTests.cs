using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Application.Usage;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Usage;
using Tasselli.Recovery;
using Tasselli.Recovery.EntityFrameworkCore;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

// A database file that goes back in time, with the eraser and the stores of
// the packages and with decoys, whose registry no service of the command
// loads.
public sealed class ErasureRecoveryRoundTripTests : IAsyncLifetime
{
    private static readonly AuthenticationSubject Ada = new(
        "cloud",
        TestUserIds.Of("ada")
    );
    private static readonly AuthenticationSubject Bea = new(
        "cloud",
        TestUserIds.Of("bea")
    );

    private readonly string _file = Path.Combine(
        Path.GetTempPath(),
        "tasselli-erasure-" + Guid.NewGuid().ToString("N") + ".db"
    );
    private readonly EphemeralDataProtectionProvider _keys = new();
    private readonly ImmutableArray<byte> _decoyKey =
    [
        .. RandomNumberGenerator.GetBytes(32),
    ];
    private readonly string _recipient = Recipient();
    private readonly WaitClock _clock = new(RecoveryFixture.RestorePoint);

    private string Backup => _file + ".backup";

    public async Task InitializeAsync()
    {
        await using ErasureDb context = Open();
        await context.Database.EnsureCreatedAsync();
    }

    public Task DisposeAsync()
    {
        File.Delete(_file);
        File.Delete(Backup);
        return Task.CompletedTask;
    }

    [Fact]
    public async Task A_person_erased_after_the_restore_point_is_erased_again()
    {
        var request = new SubjectErasureRequest(Ada, "ops:one");
        var history = new FakeHistory(new SubjectErased(request));
        await using (ServiceProvider before = Process(0, history))
        {
            await before.StartAsync();
            // What the hosted service of the decoys does at a first start.
            await LoadDecoysAsync(before);
            await AddAsync(before, Ada, "ada@example.invalid");
            await AddAsync(before, Bea, "bea@example.invalid");
        }
        string[] all = await RowsAsync(Ada);
        Assert.Equal(["account", "password", "mail", "usage", "product"], all);
        File.Copy(_file, Backup);

        // The erasure of the product, and both of its calls.
        _clock.Advance(TimeSpan.FromMinutes(10));
        await using (ServiceProvider before = Process(0, history))
        {
            await LoadDecoysAsync(before);
            await ForgetAsync(Ada);
            Assert.Equal(
                SubjectErasureStatus.Incomplete,
                await EraseAsync(before, request)
            );
            _clock.Advance(TimeSpan.FromMinutes(3));
            Assert.Equal(
                SubjectErasureStatus.Completed,
                await EraseAsync(before, request)
            );
        }
        Assert.Empty(await RowsAsync(Ada));

        _clock.Advance(TimeSpan.FromMinutes(30));
        File.Copy(Backup, _file, overwrite: true);
        Assert.Equal(all, await RowsAsync(Ada));
        await using ServiceProvider process = Process(1, history);
        await Assert.ThrowsAsync<InvalidOperationException>(process.StartAsync);

        RecoveryReport report = await process.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.True(report.Succeeded, report.ToText());
        Assert.Empty(await RowsAsync(Ada));
        Assert.Equal(all, await RowsAsync(Bea));
        Assert.Equal(
            1,
            report
                .Steps.Single(step => step.Name == RecoverySteps.Erasure)
                .Result.Counts["erased"]
        );
        Assert.Empty(report.IncompleteErasures);
        await using ErasureDb context = Open();
        // The event has the id of the first erasure, and is there once.
        Assert.Equal(
            request.ErasureId,
            (
                await context
                    .Set<AuthenticationAuditRecord>()
                    .SingleAsync(row => row.ActorKey == "ops:one")
            ).Id
        );
        Assert.Equal(
            [
                "product.forget",
                "tasselli.erasure",
                "tasselli.erasure/participant:product.people",
                "tasselli.erasure/tasselli.mail",
                "tasselli.erasure/tasselli.usage",
            ],
            new RecoveryState
            {
                Environment = "",
                Steps = (
                    await context.Set<RecoveryStateRecord>().SingleAsync()
                ).Steps,
            }
                .Marks()
                .Keys.Where(name =>
                    name == "product.forget"
                    || name.StartsWith(
                        RecoverySteps.Erasure,
                        StringComparison.Ordinal
                    )
                )
        );
        await process.StartAsync();
    }

    private ServiceProvider Process(int generation, IRecoveryHistory history)
    {
        IServiceCollection services = new ServiceCollection()
            .AddLogging()
            .AddSingleton<TimeProvider>(_clock)
            .AddDbContextFactory<ErasureDb>(Use)
            .AddSingleton<IDataProtectionProvider>(_keys)
            .AddSingleton<ISecretProtector, DataProtectionSecretProtector>()
            .AddSingleton<
                IBinarySecretProtector,
                DataProtectionSecretProtector
            >()
            .AddSingleton<IAuthenticationStateProtector, StateProtector>()
            .Configure<StrongAuthenticationOptions>(options =>
                options.Authority = "cloud"
            )
            .AddStrongAuthenticationStore<ErasureDb>()
            .AddTasselliMailOutbox<ErasureDb>(options =>
            {
                options.MessageIdDomain = "mail.test";
                options.DefaultFrom = "noreply@app.test";
            })
            .AddTasselliUsageStore<ErasureDb>()
            .AddTasselliSecurityAlerts<ErasureDb>(options =>
                options.Key = _decoyKey
            )
            .AddTasselliDecoys<ErasureDb>(options =>
            {
                options.Key = _decoyKey;
                options.EscrowRecipients = [_recipient];
                options.ProvisioningActorKey = "svc:provisioning";
            })
            .AddTasselliSubjectErasure()
            .AddTasselliIdentityErasure<ErasureDb>()
            .AddTasselliMailErasure<ErasureDb>()
            .AddTasselliSubjectErasureParticipant<People>()
            .AddTasselliRecovery<ErasureDb>(options =>
            {
                options.Environment = "production";
                options.Generation = generation;
            })
            .AddSingleton(history)
            // The restore brought the person back to the resolver too.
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
                        await ForgetAsync(item.Request.Subject);
                    }
                    return RecoveryWork.Result(context);
                },
            });
        return services.BuildServiceProvider(validateScopes: true);
    }

    private void Use(DbContextOptionsBuilder options) =>
        options.UseSqlite("Data Source=" + _file + ";Pooling=False");

    private ErasureDb Open()
    {
        var options = new DbContextOptionsBuilder<ErasureDb>();
        Use(options);
        return new(options.Options);
    }

    private static Task LoadDecoysAsync(ServiceProvider process)
    {
        IDecoyCatalog catalog = process.GetRequiredService<IDecoyCatalog>();
        return (Task)
            catalog
                .GetType()
                .GetMethod("InitializeAsync")!
                .Invoke(catalog, [CancellationToken.None])!;
    }

    private static async Task<SubjectErasureStatus> EraseAsync(
        ServiceProvider process,
        SubjectErasureRequest request
    )
    {
        await using AsyncServiceScope scope = process.CreateAsyncScope();
        return (
            await scope
                .ServiceProvider.GetRequiredService<ISubjectEraser>()
                .EraseAsync(request, default)
        ).Status;
    }

    private async Task AddAsync(
        ServiceProvider process,
        AuthenticationSubject subject,
        string address
    )
    {
        string key = AuthenticationRules.SubjectKey(subject);
        await using ErasureDb context = Open();
        context.Add(new PersonRecord { Id = subject.UserId });
        await context.SaveChangesAsync();
        // By the store, because the recovery reads what it protected.
        await using (AsyncServiceScope identity = process.CreateAsyncScope())
        {
            Assert.True(
                await identity
                    .ServiceProvider.GetRequiredService<IStrongAuthenticationStore>()
                    .TryCommitAsync(
                        new(
                            AuthenticationRules.Empty(subject),
                            -1,
                            null,
                            _clock.GetUtcNow(),
                            1,
                            "Authentication.SubjectInitialized"
                        ),
                        default
                    )
            );
        }
        context.Add(
            new AuthenticationPasswordRecord
            {
                AccountKey = key,
                ProtectedHash = "hash",
            }
        );
        await context.SaveChangesAsync();
        await process
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                new MailOutboxItem(
                    "app",
                    "welcome",
                    address,
                    JsonSerializer.SerializeToElement(new { Name = "x" })
                )
                {
                    Subject = subject,
                }
            );
        await using AsyncServiceScope scope = process.CreateAsyncScope();
        var work = new WorkScope("tenant", "company", "app");
        await scope
            .ServiceProvider.GetRequiredService<IUsageStore>()
            .InsertAsync(
                key,
                UsageKeys.ScopeKey(work),
                UsageKeys.TenantKey(work.Tenant),
                new UsageRow(UsageKind.Page, "home", 1, 1, 1_209_600, 1, 1)
            );
    }

    private async Task ForgetAsync(AuthenticationSubject subject)
    {
        await using ErasureDb context = Open();
        await context
            .Set<PersonRecord>()
            .Where(row => row.Id == subject.UserId)
            .ExecuteUpdateAsync(set =>
                set.SetProperty(row => row.Known, false)
            );
    }

    private async Task<string[]> RowsAsync(AuthenticationSubject subject)
    {
        string key = AuthenticationRules.SubjectKey(subject);
        await using ErasureDb context = Open();
        (string Name, bool Exists)[] rows =
        [
            (
                "account",
                await context
                    .Set<AuthenticationAccountRecord>()
                    .AnyAsync(row => row.Key == key)
            ),
            (
                "password",
                await context
                    .Set<AuthenticationPasswordRecord>()
                    .AnyAsync(row => row.AccountKey == key)
            ),
            (
                "mail",
                await context
                    .Set<MailOutboxRecord>()
                    .AnyAsync(row => row.SubjectKey == key)
            ),
            (
                "usage",
                await context
                    .Set<UsageEntryRecord>()
                    .AnyAsync(row => row.SubjectKey == key)
            ),
            (
                "product",
                await context
                    .Set<PersonRecord>()
                    .AnyAsync(row => row.Id == subject.UserId)
            ),
        ];
        return [.. rows.Where(row => row.Exists).Select(row => row.Name)];
    }

    private static string Recipient()
    {
        using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportSubjectPublicKeyInfoPem();
    }

    private sealed class PersonRecord
    {
        public Guid Id { get; set; }

        // Whether the resolver of the product finds the person.
        public bool Known { get; set; } = true;
    }

    // Deletes the person only when the product forgot it before.
    private sealed class People(IDbContextFactory<ErasureDb> factory)
        : ISubjectErasureParticipant
    {
        public string Name => "product.people";

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public ImmutableArray<string> Stores => ["people"];

        public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        )
        {
            await using ErasureDb database = await factory.CreateDbContextAsync(
                cancellationToken
            );
            IQueryable<PersonRecord> person = database
                .Set<PersonRecord>()
                .Where(row => row.Id == context.Request.Subject.UserId);
            if (await person.AnyAsync(row => row.Known, cancellationToken))
            {
                throw new InvalidOperationException("The person is known.");
            }
            return
            [
                new(Name, "people", SubjectErasureOutcome.Done)
                {
                    Deleted = await person.ExecuteDeleteAsync(
                        cancellationToken
                    ),
                },
            ];
        }
    }

    private sealed class StateProtector(IDataProtectionProvider keys)
        : IAuthenticationStateProtector
    {
        public string Protect(string purpose, string plaintext) =>
            keys.CreateProtector(purpose).Protect(plaintext);

        public string Unprotect(string purpose, string protectedValue) =>
            keys.CreateProtector(purpose).Unprotect(protectedValue);
    }

    private sealed class ErasureDb(DbContextOptions<ErasureDb> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliRecovery();
            modelBuilder.AddTasselliSecurityAlertTables();
            modelBuilder.AddTasselliDecoyRegistryTable();
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationCredentialConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationChallengeConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationPasswordConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionTokenConfiguration()
            );
            modelBuilder.ApplyConfiguration(new MailOutboxConfiguration());
            modelBuilder.ApplyConfiguration(
                new MailOutboxMarkerConfiguration()
            );
            modelBuilder.ApplyConfiguration(new MailDeliveryLogConfiguration());
            modelBuilder.ApplyConfiguration(new MailPreviewConfiguration());
            modelBuilder.ApplyConfiguration(new UsageEntryConfiguration());
            modelBuilder.ApplyConfiguration(new UsageOptOutConfiguration());
            modelBuilder.Entity<PersonRecord>().ToTable("people");
        }
    }
}
