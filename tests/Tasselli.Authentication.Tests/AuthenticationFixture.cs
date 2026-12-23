using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class StrongAuthenticationTests
{
    internal sealed class AuthenticationFixture : IAsyncDisposable
    {
        private readonly bool _postgres;
        public string Path { get; } =
            System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "tasselli-auth-" + Guid.NewGuid().ToString("N") + ".db"
            );
        public AuthenticationSubject Subject { get; } =
            new("cloud", TestUserIds.Of("user-1"));
        public TestClock Clock { get; } = new();
        public AuditFailure Failure { get; } = new();
        public StoreCommands Commands { get; } = new();
        public AuthenticationFactory Factory { get; }
        public EfStrongAuthenticationStore<AuthenticationContext> Store { get; }
        public IAuthenticationStateProtector StateProtector { get; } =
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            );
        public TestAuthority Authority { get; }
        public StrongAuthenticationService Service { get; }

        // access: the context also maps the access audit detail, which the
        // session /login of a host with access writes.
        public AuthenticationFixture(bool postgres = false, bool access = false)
        {
            _postgres = postgres;
            var options = new DbContextOptionsBuilder<AuthenticationContext>();
            if (postgres)
            {
                TestServer.Use(options, "sessions", retry: true);
            }
            else
            {
                options.UseSqlite(
                    "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
                );
            }
            Factory = new(
                options.AddInterceptors(Failure, Commands).Options,
                access
            );
            Store = new(Factory, StateProtector);
            Authority = new(
                new(
                    Subject,
                    "protected-login-intent",
                    Clock.GetUtcNow(),
                    AuthenticationAssurance.Primary,
                    0
                )
            );
            Service = CreateService();
        }

        public StrongAuthenticationService CreateService(
            StrongAuthenticationMethods methods =
                StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery,
            IPasskeyVerifier? verifier = null
        ) =>
            new(
                Store,
                Authority,
                Options.Create(
                    new StrongAuthenticationOptions
                    {
                        Authority = Subject.Authority,
                        Issuer = "Test product",
                        Methods = methods,
                    }
                ),
                Clock,
                verifier
            );

        public async Task InitializeAsync()
        {
            await using AuthenticationContext context =
                Factory.CreateDbContext();
            await context.Database.EnsureCreatedAsync();
        }

        public string Code(string secret) =>
            Totp.Compute(secret, Clock.GetUtcNow().ToUnixTimeSeconds() / 30);

        public async Task<TotpEnrollment> EnrollTotpAsync()
        {
            TotpEnrollment enrollment = await Service.BeginTotpEnrollmentAsync(
                "Authenticator"
            );
            await Service.CompleteTotpEnrollmentAsync(
                enrollment.ChallengeId,
                Code(enrollment.SharedSecret)
            );
            return enrollment;
        }

        public async Task ElevateAsync(string secret)
        {
            Clock.Advance();
            AuthenticationOptions challenge =
                await Service.BeginVerificationAsync(
                    StrongAuthenticationMethods.Totp
                );
            AuthenticationTicket ticket =
                await Service.CompleteVerificationAsync(
                    challenge.ChallengeId,
                    Code(secret)
                );
            VerifiedAuthentication proof = await Service.RedeemAsync(
                ticket.Token,
                Subject,
                AuthenticationPurpose.StepUp
            );
            Authority.Actor = Authority.Actor with
            {
                AuthenticatedAt = proof.AuthenticatedAt,
                Assurance = proof.Assurance,
                SecurityVersion = proof.SecurityVersion,
            };
        }

        public async ValueTask DisposeAsync()
        {
            if (_postgres)
            {
                await using AuthenticationContext context =
                    Factory.CreateDbContext();
                await context.Database.EnsureDeletedAsync();
            }
            else
            {
                File.Delete(Path);
            }
        }
    }

    internal class AuthenticationContext(DbContextOptions options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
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
                new InteractiveSessionConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionTokenConfiguration()
            );
        }
    }

    // The same tables and the access audit detail; its own type, so the
    // schema tests keep the model without it.
    internal sealed class AccessAuthenticationContext(DbContextOptions options)
        : AuthenticationContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessConfiguration()
            );
            // A host with RememberedFactor revokes the grants with every
            // session, on the session store's context.
            modelBuilder.ApplyConfiguration(
                new RememberedFactorConfiguration()
            );
        }
    }

    internal sealed class AuthenticationFactory(
        DbContextOptions<AuthenticationContext> options,
        bool access = false
    ) : IDbContextFactory<AuthenticationContext>
    {
        public AuthenticationContext CreateDbContext() =>
            access
                ? new AccessAuthenticationContext(options)
                : new AuthenticationContext(options);
    }

    internal sealed class AuditFailure : SaveChangesInterceptor
    {
        public bool Enabled { get; set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                Enabled
                && eventData
                    .Context!.ChangeTracker.Entries<AuthenticationAuditRecord>()
                    .Any()
            )
            {
                throw new InvalidOperationException("Injected audit failure.");
            }
            return ValueTask.FromResult(result);
        }
    }

    internal sealed class TestClock : TimeProvider
    {
        // Starts at the real now: SignalR's expiry close compares the
        // ticket expiry with the wall clock, not this provider.
        private DateTimeOffset _now = DateTimeOffset.FromUnixTimeSeconds(
            DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        );

        public long? Timestamp { get; set; }

        public override DateTimeOffset GetUtcNow() => _now;

        public override long GetTimestamp() => Timestamp ?? base.GetTimestamp();

        public void Advance(TimeSpan? amount = null) =>
            _now += amount ?? TimeSpan.FromSeconds(30);
    }

    internal sealed class TestAuthority(AuthenticationActor actor)
        : IStrongAuthenticationAuthority
    {
        public AuthenticationActor Actor { get; set; } = actor;
        public AuthenticationPolicy Policy { get; set; } =
            new(
                StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Recovery
                    | StrongAuthenticationMethods.Passkey,
                AuthenticationAssurance.MultiFactor,
                true,
                true,
                TimeSpan.FromMinutes(10),
                "test-product"
            );

        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => Task.FromResult(Actor);

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor value,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) => Task.FromResult(Policy);
    }
}

// Every command text a context sends, in order.
internal sealed class StoreCommands : DbCommandInterceptor
{
    private readonly ConcurrentQueue<string> _texts = new();
    private int _failures;

    public int Count => _texts.Count;

    // The commands the database refused, the retried ones included.
    public int Failures => Volatile.Read(ref _failures);

    // Runs before each write that is no SaveChanges.
    public Action<string>? Before { get; set; }

    // Runs after each write that is no SaveChanges.
    public Action<string>? After { get; set; }

    // Deletes the session, as a prune does, just before the next UPDATE of
    // the table, a SaveChanges one included; null once it did.
    public (string Table, Guid Session)? Prune { get; set; }

    // Revokes the session there instead, as another request does.
    public bool PruneRevokes { get; set; }

    public int Of(string verb, string table) =>
        _texts.Count(text =>
            text.TrimStart().StartsWith(verb, StringComparison.Ordinal)
            && text.Contains(table, StringComparison.Ordinal)
        );

    public void Clear() => _texts.Clear();

    public override string ToString() => string.Join("\n---\n", _texts);

    public override ValueTask<
        InterceptionResult<DbDataReader>
    > ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default
    )
    {
        PruneBefore(command);
        _texts.Enqueue(command.CommandText);
        return ValueTask.FromResult(result);
    }

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        Before?.Invoke(command.CommandText);
        PruneBefore(command);
        _texts.Enqueue(command.CommandText);
        return ValueTask.FromResult(result);
    }

    public override ValueTask<int> NonQueryExecutedAsync(
        DbCommand command,
        CommandExecutedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        After?.Invoke(command.CommandText);
        return ValueTask.FromResult(result);
    }

    public override Task CommandFailedAsync(
        DbCommand command,
        CommandErrorEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        Interlocked.Increment(ref _failures);
        return Task.CompletedTask;
    }

    // On the command's own connection: SQLite has one writer at a time.
    private void PruneBefore(DbCommand command)
    {
        if (
            Prune is not { } prune
            || !command.CommandText.Contains(
                "UPDATE \"" + prune.Table + "\"",
                StringComparison.Ordinal
            )
        )
        {
            return;
        }
        Prune = null;
        using DbCommand delete = command.Connection!.CreateCommand();
        delete.Transaction = command.Transaction;
        delete.CommandText =
            "DELETE FROM \"interactive_sessions\" WHERE \"Id\" = @id";
        if (PruneRevokes)
        {
            delete.CommandText =
                "UPDATE \"interactive_sessions\" SET \"RevokedUtcTicks\" = 1 WHERE \"Id\" = @id";
        }
        DbParameter id = delete.CreateParameter();
        id.ParameterName = "@id";
        id.Value = prune.Session;
        delete.Parameters.Add(id);
        Assert.Equal(1, delete.ExecuteNonQuery());
    }
}
