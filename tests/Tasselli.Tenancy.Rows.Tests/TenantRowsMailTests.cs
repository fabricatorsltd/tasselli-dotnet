using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Auditing;
using Tasselli.Application.Mailing;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Secrets;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Tenancy.Rows;

namespace Tasselli.Integrations.Tests;

// A mail dispatcher with a context, and so a connection pool, of its own next
// to audited rows of tenants: the setup that the guide shows.
public sealed class TenantRowsMailTests
{
    [Fact]
    public async Task An_observer_writes_an_audited_row_of_a_tenant()
    {
        string path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-rows-" + Guid.NewGuid().ToString("N") + ".db"
        );
        string connection = "Data Source=" + path + ";Pooling=False";
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        IServiceCollection services = builder.Services;
        services.AddDbContextFactory<MailAppDb>(options =>
            options.UseSqlite(connection)
        );
        services.AddDbContextFactory<MailDispatchDb>(
            (provider, options) =>
                options
                    .UseSqlite(connection + ";Default Timeout=29")
                    .UseTasselliAuditTrail(provider)
        );
        services.AddSingleton<IBinarySecretProtector, PlainProtector>();
        services.AddSingleton<IMailTransport, RefusingTransport>();
        services.AddScoped<IMailOutboxRenderer, FixedRenderer>();
        services.AddSingleton<IMailOutboxObserver, ComplaintObserver>();
        services.AddTasselliMailOutbox<MailAppDb>(options =>
        {
            options.MessageIdDomain = "mail.test";
            options.DefaultFrom = "noreply@app.test";
            options.MaxAttempts = 1;
        });
        services.AddTasselliMailOutboxDispatcher<MailDispatchDb>();
        services.AddTasselliAuditTrail<MailAppDb>();
        services.AddTasselliTenantRows<MailAppDb>();
        services.AddTasselliTenantRows<MailDispatchDb>();
        using IHost host = builder.Build();
        IDbContextFactory<MailAppDb> databases =
            host.Services.GetRequiredService<IDbContextFactory<MailAppDb>>();
        try
        {
            await using (MailAppDb created = databases.CreateDbContext())
            {
                await created.Database.EnsureCreatedAsync();
            }
            await host
                .Services.GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(
                    new MailOutboxItem(
                        "qa",
                        "welcome",
                        "ada@example.test",
                        JsonSerializer.SerializeToElement(new { })
                    )
                    {
                        Context = RowsFixture.A,
                    }
                );

            Assert.Equal(
                1,
                await host
                    .Services.GetRequiredService<
                        MailOutboxDispatcher<MailDispatchDb>
                    >()
                    .DispatchOnceAsync()
            );

            await using MailAppDb read = databases.CreateDbContext();
            MailOutboxRecord mail = await read.Set<MailOutboxRecord>()
                .SingleAsync();
            Assert.Equal(MailOutboxState.Failed, mail.State);
            Assert.False(mail.NotifyPending);
            Complaint complaint = await read.Set<Complaint>()
                .IgnoreQueryFilters([TenantRows.FilterName])
                .SingleAsync();
            Assert.Equal(RowsFixture.A, complaint.TenantId);
            AuditEntryRecord entry = await read.Set<AuditEntryRecord>()
                .SingleAsync();
            Assert.Equal("complaint", entry.EntityType);
            Assert.Contains(
                RowsFixture.A,
                entry.Payload,
                StringComparison.Ordinal
            );
        }
        finally
        {
            File.Delete(path);
        }
    }

    // The dispatcher has no tenant and saves after the observer returned, so
    // the observer saves inside the tenant, in the dispatcher's transaction.
    private sealed class ComplaintObserver(
        ITenantScope tenants,
        IAuditScope audit
    ) : IMailOutboxObserver
    {
        public Task OnFailedAsync(
            MailOutboxOutcome outcome,
            DbContext context,
            CancellationToken cancellationToken
        ) =>
            tenants.RunAsync(
                outcome.Context!,
                async token =>
                {
                    using IDisposable actor = audit.RunAs(
                        new AuditActor("mail", AuditActorKind.User)
                    );
                    context.Add(new Complaint { Reason = outcome.Reason });
                    await context.SaveChangesAsync(token);
                },
                cancellationToken
            );

        public Task OnUnknownOutcomeAsync(
            MailOutboxOutcome outcome,
            DbContext context,
            CancellationToken cancellationToken
        ) => OnFailedAsync(outcome, context, cancellationToken);
    }

    private sealed class RefusingTransport : IMailTransport
    {
        public Task<MailSubmission> SubmitAsync(
            OutgoingMail message,
            CancellationToken cancellationToken = default
        ) =>
            throw new MailSubmissionException(
                MailFailure.Unavailable,
                statusCode: 503
            );
    }

    private sealed class FixedRenderer : IMailOutboxRenderer
    {
        public Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new MailOutboxRendering(
                    new LocalizedMail("en", null, "Hello", "Hello", null),
                    []
                )
            );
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

    [AuditedRecord]
    private sealed class Complaint
    {
        public Guid Id { get; set; } = Guid.NewGuid();

        public string TenantId { get; set; } = "";

        public string Reason { get; set; } = "";

        public Guid Version { get; set; } = Guid.NewGuid();
    }

    private class MailAppDb : DbContext
    {
        public MailAppDb(DbContextOptions<MailAppDb> options)
            : base(options) { }

        protected MailAppDb(DbContextOptions options)
            : base(options) { }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliAuditTables();
            modelBuilder.ApplyConfiguration(new MailOutboxConfiguration());
            modelBuilder.ApplyConfiguration(
                new MailOutboxMarkerConfiguration()
            );
            modelBuilder.ApplyConfiguration(new MailDeliveryLogConfiguration());
            modelBuilder.Entity<Complaint>(complaint =>
            {
                complaint.IsTenantOwned(this, row => row.TenantId);
                complaint.Property(row => row.Version).IsConcurrencyToken();
                complaint.IsAuditedRecord(options =>
                    options.EntityType("complaint")
                );
            });
        }
    }

    private sealed class MailDispatchDb(
        DbContextOptions<MailDispatchDb> options
    ) : MailAppDb(options);
}
