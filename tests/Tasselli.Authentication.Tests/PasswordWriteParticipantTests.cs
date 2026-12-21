using System.Collections.Concurrent;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

public sealed class PasswordWriteParticipantTests
{
    private const string Hash =
        "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private static readonly AuthenticationSubject Subject = new(
        "cloud",
        TestUserIds.Of("user-1")
    );

    [Fact]
    public Task SqliteAProductRowCommitsWithThePassword() =>
        CommitsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAProductRowCommitsWithThePassword() =>
        CommitsAsync(postgres: true);

    [Fact]
    public Task SqliteARefusalRollsBackThePasswordTheAuditAndTheProductRow() =>
        RefusesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARefusalRollsBackThePasswordTheAuditAndTheProductRow() =>
        RefusesAsync(postgres: true);

    [Fact]
    public async Task RehashUnchangedAndPresentWritesNeverCallIt()
    {
        var epochs = new EpochParticipant();
        await using var f = new ParticipantFixture(postgres: false, epochs);
        await f.InitializeAsync();

        // An import that fills an empty slot is a write: it is called, with
        // the credential version unchanged.
        Assert.Equal(
            PasswordWriteStatus.Written,
            await f.Store.WriteAsync(
                new(Subject, PasswordWriteKind.Import, Hash, f.Now)
                {
                    OnlyIfAbsent = true,
                    ActorKey = "lab:backfill",
                },
                default
            )
        );
        PasswordWriteNotice filled = Assert.Single(epochs.Notices);
        Assert.Equal(PasswordWriteKind.Import, filled.Kind);
        Assert.False(filled.ChangesCredential);
        Assert.Equal(
            (await f.Store.ReadAsync(Subject, default))!.CredentialVersion,
            filled.CredentialVersion
        );

        Assert.Equal(
            PasswordWriteStatus.Present,
            await f.Store.WriteAsync(
                new(Subject, PasswordWriteKind.Import, Hash + "A", f.Now)
                {
                    OnlyIfAbsent = true,
                },
                default
            )
        );
        Assert.Equal(
            PasswordWriteStatus.Unchanged,
            await f.Store.WriteAsync(
                new(Subject, PasswordWriteKind.Import, Hash, f.Now),
                default
            )
        );
        Assert.Equal(
            PasswordWriteStatus.Written,
            await f.Store.WriteAsync(
                new(Subject, PasswordWriteKind.Rehash, Hash + "B", f.Now)
                {
                    ExpectedPasswordVersion = 0,
                    ExpectedHash = Hash,
                },
                default
            )
        );
        Assert.Equal(
            PasswordWriteStatus.Conflict,
            await f.Store.WriteAsync(
                new(Subject, PasswordWriteKind.Set, Hash, f.Now)
                {
                    ExpectedCredentialVersion = 99,
                },
                default
            )
        );

        Assert.Single(epochs.Notices);
    }

    [Fact]
    public async Task ATransientFailureRunsTheWriteAgainOnANewContext()
    {
        var epochs = new EpochParticipant { TransientOnce = true };
        await using var f = new ParticipantFixture(
            postgres: false,
            epochs,
            retry: true
        );
        await f.InitializeAsync();

        Assert.Equal(
            PasswordWriteStatus.Written,
            await f.Store.WriteAsync(
                new(Subject, PasswordWriteKind.Set, Hash, f.Now),
                default
            )
        );

        Assert.Equal(2, epochs.Notices.Count);
        Assert.Equal(2, epochs.Contexts.Distinct().Count());
        Assert.Equal(1, await f.EpochCountAsync());
        Assert.Equal(1, await f.AuditCountAsync("Authentication.PasswordSet"));
    }

    [Fact]
    public async Task ATransientFailureOnEveryAttemptIsWrappedAfterTheLastRetry()
    {
        var epochs = new EpochParticipant { TransientAlways = true };
        await using var f = new ParticipantFixture(
            postgres: false,
            epochs,
            retry: true
        );
        await f.InitializeAsync();

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Store.WriteAsync(
                    new(Subject, PasswordWriteKind.Set, Hash, f.Now),
                    default
                )
            );

        // The first attempt and two retries; EF reports the last failure as
        // the inner exception of RetryLimitExceededException.
        Assert.Equal(3, epochs.Notices.Count);
        Assert.Equal("Authentication.PasswordWriteRefused", error.Code);
        Assert.Same(epochs.Refusal, error.InnerException);
        Assert.Equal(0, await f.EpochCountAsync());
        Assert.Equal(0, await f.AuditCountAsync("Authentication.PasswordSet"));
    }

    [Fact]
    public async Task AProductRowThatFailsAtSaveChangesIsARefusal()
    {
        var id = Guid.NewGuid();
        var epochs = new EpochParticipant { FixedId = id };
        await using var f = new ParticipantFixture(postgres: false, epochs);
        await f.InitializeAsync();
        Assert.Equal(
            PasswordWriteStatus.Written,
            await f.Store.WriteAsync(
                new(Subject, PasswordWriteKind.Set, Hash, f.Now),
                default
            )
        );

        // The second write adds a row with the same key: the store's
        // SaveChanges fails on it, not on a Tasselli row.
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Store.WriteAsync(
                    new(Subject, PasswordWriteKind.Set, Hash + "A", f.Now),
                    default
                )
            );

        Assert.Equal("Authentication.PasswordWriteRefused", error.Code);
        Assert.IsType<DbUpdateException>(error.InnerException);
        Assert.Equal(1, await f.EpochCountAsync());
        Assert.Equal(1, await f.AuditCountAsync("Authentication.PasswordSet"));
    }

    [Fact]
    public Task SqliteAParticipantGoesOnAfterItsOwnFailedSave() =>
        GoesOnAfterAFailedSaveAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAParticipantGoesOnAfterItsOwnFailedSave() =>
        GoesOnAfterAFailedSaveAsync(postgres: true);

    [Fact]
    public async Task TheRegistrationReachesTheStoreAndAResetRefusalSpendsTheLink()
    {
        var calls = new ConcurrentQueue<PasswordWriteNotice>();
        await using var r = new ResetFixture(more: services =>
        {
            services.AddSingleton(calls);
            services.AddTasselliPasswordWriteParticipant<
                PasswordContext,
                RecordingParticipant
            >();
            // Twice: added once.
            services.AddTasselliPasswordWriteParticipant<
                PasswordContext,
                RecordingParticipant
            >();
        });
        await r.InitializeAsync();
        await r.F.SeedAsync();
        Assert.Equal(PasswordWriteKind.Set, Assert.Single(calls).Kind);

        // A staff-issued link (2.7-3): the completion is a Reset write and
        // the participant sees the staff actor.
        calls.Clear();
        await r.Reset.IssueForSubjectAsync(
            r.F.Subject,
            "staff:42",
            revokeSessions: false
        );
        using (IServiceScope scope = r.F.NewScope())
        {
            Assert.Equal(
                PasswordResetStatus.Completed,
                await scope
                    .ServiceProvider.GetRequiredService<PasswordResetService>()
                    .CompleteAsync(
                        r.Mailer.Links.Last().Token,
                        "a staff reset passphrase"
                    )
            );
        }
        PasswordWriteNotice staff = Assert.Single(calls);
        Assert.Equal(PasswordWriteKind.Reset, staff.Kind);
        Assert.Equal("staff:42", staff.ActorKey);
        Assert.True(staff.ChangesCredential);
        Assert.Equal(
            (await r.F.AccountAsync()).CredentialVersion,
            staff.CredentialVersion
        );

        // A refusing participant: the reset answers the refusal, spends the
        // link and leaves the password as it was.
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        string token = r.Mailer.Links.Last().Token;
        AuthenticationAccount before = await r.F.AccountAsync();
        RecordingParticipant.Refuse = true;
        try
        {
            using IServiceScope scope = r.F.NewScope();
            StrongAuthenticationException refused =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    scope
                        .ServiceProvider.GetRequiredService<PasswordResetService>()
                        .CompleteAsync(token, "a refused passphrase")
                );
            Assert.Equal("Authentication.PasswordWriteRefused", refused.Code);
            Assert.IsType<InvalidOperationException>(refused.InnerException);
            Assert.Equal(
                ErrorType.Conflict,
                Assert.IsType<Error>(refused.ClientError).Type
            );
        }
        finally
        {
            RecordingParticipant.Refuse = false;
        }
        Assert.Equal(
            PasswordResetStatus.AlreadyUsed,
            await r.Reset.CompleteAsync(token, "a refused passphrase")
        );
        Assert.Equal(
            before.CredentialVersion,
            (await r.F.AccountAsync()).CredentialVersion
        );
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await r.F.LoginAsync(password: "a staff reset passphrase")).Status
        );
    }

    private static async Task CommitsAsync(bool postgres)
    {
        var epochs = new EpochParticipant();
        await using var f = new ParticipantFixture(postgres, epochs);
        await f.InitializeAsync();

        PasswordWriteReport report = await f.Store.WriteReportingAsync(
            new(Subject, PasswordWriteKind.Set, Hash, f.Now)
            {
                ActorKey = "staff:7",
            },
            default
        );

        Assert.Equal(PasswordWriteStatus.Written, report.Status);
        PasswordWriteNotice notice = Assert.Single(epochs.Notices);
        Assert.Equal(Subject, notice.Subject);
        Assert.Equal(PasswordWriteKind.Set, notice.Kind);
        Assert.Equal("staff:7", notice.ActorKey);
        Assert.Equal(f.Now, notice.Now);
        Assert.True(notice.ChangesCredential);
        Assert.Equal("[password write notice]", notice.ToString());
        long version = (
            await f.Store.ReadAsync(Subject, default)
        )!.CredentialVersion;
        Assert.Equal(version, notice.CredentialVersion);
        await using ParticipantContext context = f.Factory.CreateDbContext();
        ProductEpochRecord epoch = await context
            .Set<ProductEpochRecord>()
            .SingleAsync();
        Assert.Equal(AuthenticationRules.SubjectKey(Subject), epoch.AccountKey);
        Assert.Equal(version, epoch.Epoch);
    }

    // Insert-or-ignore: the participant catches the failed save of a row that
    // exists and drops it. EF's savepoint takes back what that save wrote.
    private static async Task GoesOnAfterAFailedSaveAsync(bool postgres)
    {
        var epochs = new EpochParticipant
        {
            FixedId = Guid.NewGuid(),
            InsertOrIgnore = true,
        };
        await using var f = new ParticipantFixture(postgres, epochs);
        await f.InitializeAsync();
        foreach (string hash in new[] { Hash, Hash + "A" })
        {
            Assert.Equal(
                PasswordWriteStatus.Written,
                await f.Store.WriteAsync(
                    new(Subject, PasswordWriteKind.Set, hash, f.Now),
                    default
                )
            );
        }

        Assert.Equal(1, await f.EpochCountAsync());
        Assert.Equal(2, await f.AuditCountAsync("Authentication.PasswordSet"));
    }

    private static async Task RefusesAsync(bool postgres)
    {
        var epochs = new EpochParticipant { Refuse = true };
        await using var f = new ParticipantFixture(postgres, epochs);
        await f.InitializeAsync();

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Store.WriteReportingAsync(
                    new(Subject, PasswordWriteKind.Set, Hash, f.Now),
                    default
                )
            );

        Assert.Equal("Authentication.PasswordWriteRefused", error.Code);
        Assert.Same(epochs.Refusal, error.InnerException);
        IPasswordCredentialStore passwords = f.Store;
        Assert.Null(await passwords.ReadAsync(Subject, default));
        Assert.Equal(0, await f.AuditCountAsync("Authentication.PasswordSet"));
        Assert.Equal(0, await f.EpochCountAsync());
        // The account row is created before the write's transaction.
        Assert.Equal(
            0,
            (await f.Store.ReadAsync(Subject, default))!.CredentialVersion
        );
    }
}

internal sealed class ProductEpochRecord
{
    public Guid Id { get; set; }
    public string AccountKey { get; set; } = "";
    public long Epoch { get; set; }
}

internal sealed class ParticipantContext(
    DbContextOptions<ParticipantContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccountConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationCredentialConfiguration()
        );
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationPasswordConfiguration()
        );
        modelBuilder.Entity<ProductEpochRecord>(entity =>
        {
            entity.ToTable("product_epochs");
            entity.HasKey(row => row.Id);
            entity.Property(row => row.AccountKey).HasMaxLength(64);
        });
    }
}

// A product credential epoch written in the password transaction.
internal sealed class EpochParticipant
    : IPasswordWriteParticipant<ParticipantContext>
{
    public ConcurrentQueue<PasswordWriteNotice> Notices { get; } = new();
    public ConcurrentQueue<ParticipantContext> Contexts { get; } = new();
    public bool Refuse { get; set; }
    public bool TransientOnce { get; set; }
    public bool TransientAlways { get; set; }
    public bool InsertOrIgnore { get; set; }

    // Adds the epoch row with this ID, so a second row with it fails only
    // at the store's SaveChanges.
    public Guid? FixedId { get; set; }
    public Exception? Refusal { get; private set; }

    public async Task OnWritingAsync(
        ParticipantContext context,
        PasswordWriteNotice write,
        CancellationToken cancellationToken
    )
    {
        Notices.Enqueue(write);
        Contexts.Enqueue(context);
        var epoch = new ProductEpochRecord
        {
            Id = FixedId ?? Guid.NewGuid(),
            AccountKey = AuthenticationRules.SubjectKey(write.Subject),
            Epoch = write.CredentialVersion,
        };
        context.Add(epoch);
        if (InsertOrIgnore)
        {
            try
            {
                await context.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException)
            {
                context.Entry(epoch).State = EntityState.Detached;
            }
        }
        if (TransientOnce || TransientAlways)
        {
            TransientOnce = false;
            Refusal = new TransientParticipantException();
            throw Refusal;
        }
        if (Refuse)
        {
            Refusal = new InvalidOperationException("Epoch store refused.");
            throw Refusal;
        }
    }
}

internal sealed class TransientParticipantException : Exception;

// Retries only the marker exception, as a provider strategy retries a
// transient database error.
internal sealed class MarkerRetryStrategy(
    ExecutionStrategyDependencies dependencies
) : ExecutionStrategy(dependencies, 2, TimeSpan.FromMilliseconds(1))
{
    protected override bool ShouldRetryOn(Exception exception) =>
        exception is TransientParticipantException;
}

internal sealed class RecordingParticipant(
    ConcurrentQueue<PasswordWriteNotice> calls
) : IPasswordWriteParticipant<PasswordContext>
{
    public static bool Refuse { get; set; }

    public Task OnWritingAsync(
        PasswordContext context,
        PasswordWriteNotice write,
        CancellationToken cancellationToken
    )
    {
        calls.Enqueue(write);
        return Refuse
            ? throw new InvalidOperationException("Refused.")
            : Task.CompletedTask;
    }
}

internal sealed class ParticipantFixture
    : IDbContextFactory<ParticipantContext>,
        IAsyncDisposable
{
    private readonly bool _postgres;
    private readonly DbContextOptions<ParticipantContext> _options;

    private readonly string _path = Path.Combine(
        Path.GetTempPath(),
        "tasselli-participants-" + Guid.NewGuid().ToString("N") + ".db"
    );

    public EfStrongAuthenticationStore<ParticipantContext> Store { get; }

    public ParticipantFixture Factory => this;

    public DateTimeOffset Now { get; } =
        new(2026, 11, 25, 12, 0, 0, TimeSpan.Zero);

    public ParticipantFixture(
        bool postgres,
        EpochParticipant participant,
        bool retry = false
    )
    {
        _postgres = postgres;
        var options = new DbContextOptionsBuilder<ParticipantContext>();
        if (postgres)
        {
            TestServer.Use(options, "participants", retry: true);
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + _path + ";Pooling=False;Default Timeout=30",
                provider =>
                {
                    if (retry)
                    {
                        provider.ExecutionStrategy(
                            dependencies => new MarkerRetryStrategy(
                                dependencies
                            )
                        );
                    }
                }
            );
        }
        _options = options.Options;
        Store = new(
            this,
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            ),
            passwordWriteParticipants: [participant]
        );
    }

    public ParticipantContext CreateDbContext() => new(_options);

    public async Task InitializeAsync()
    {
        await using ParticipantContext context = CreateDbContext();
        await context.Database.EnsureCreatedAsync();
    }

    public async Task<int> AuditCountAsync(string code)
    {
        await using ParticipantContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == code);
    }

    public async Task<int> EpochCountAsync()
    {
        await using ParticipantContext context = CreateDbContext();
        return await context.Set<ProductEpochRecord>().CountAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (_postgres)
        {
            await using ParticipantContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        else
        {
            File.Delete(_path);
        }
    }
}
