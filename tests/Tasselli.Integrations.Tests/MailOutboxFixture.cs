using System.Collections.Concurrent;
using System.Text.Json;
using Fabricators.Application.Mailing;
using Fabricators.Application.Security.Secrets;
using Fabricators.Infrastructure.Mailing;
using Fabricators.Mailing;
using Fabricators.Security.DataProtection;
using Fabricators.Templating.Scriban;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Integrations.Tests;

internal sealed class MailOutboxContext(
    DbContextOptions<MailOutboxContext> options,
    string modelKey = "",
    Action<EntityTypeBuilder<MailOutboxRecord>>? outbox = null,
    Action<EntityTypeBuilder<MailOutboxMarkerRecord>>? markers = null
) : DbContext(options)
{
    public string ModelKey { get; } = modelKey;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(new MailTemplateConfiguration());
        modelBuilder.ApplyConfiguration(
            new MailOutboxConfiguration(customize: outbox)
        );
        modelBuilder.ApplyConfiguration(
            new MailOutboxMarkerConfiguration(customize: markers)
        );
        modelBuilder.ApplyConfiguration(new MailDeliveryLogConfiguration());
        modelBuilder.ApplyConfiguration(new MailPreviewConfiguration());
        modelBuilder.Entity<OutboxNote>().ToTable("outbox_notes");
    }
}

// SQLite by default; PostgreSQL through FOUNDATION_TEST_POSTGRES.
internal sealed class MailOutboxFixture
    : IDbContextFactory<MailOutboxContext>,
        IAsyncDisposable
{
    public static readonly DateTimeOffset Start = new(
        2026,
        11,
        19,
        9,
        0,
        0,
        TimeSpan.Zero
    );

    private readonly DbContextOptions<MailOutboxContext> _options;
    private readonly Action<EntityTypeBuilder<MailOutboxRecord>>? _outbox;
    private readonly Action<
        EntityTypeBuilder<MailOutboxMarkerRecord>
    >? _markers;
    private readonly string _modelKey;

    public static IDataProtectionProvider Keys { get; } =
        new EphemeralDataProtectionProvider();

    public bool Postgres { get; }

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "foundation-mail-" + Guid.NewGuid().ToString("N") + ".db"
        );

    public TestClock Clock { get; } = new(Start);

    public MailOutboxFixture(
        bool postgres = false,
        Action<EntityTypeBuilder<MailOutboxRecord>>? outbox = null,
        Action<EntityTypeBuilder<MailOutboxMarkerRecord>>? markers = null,
        bool retryOnFailure = false,
        params IInterceptor[] interceptors
    )
    {
        Postgres = postgres;
        _outbox = outbox;
        _markers = markers;
        _modelKey =
            outbox is null && markers is null
                ? ""
                : Guid.NewGuid().ToString("N");
        var options = new DbContextOptionsBuilder<MailOutboxContext>();
        if (postgres)
        {
            var builder = new Npgsql.NpgsqlConnectionStringBuilder(
                Environment.GetEnvironmentVariable("FOUNDATION_TEST_POSTGRES")
                    ?? throw new InvalidOperationException(
                        "A disposable PostgreSQL test server is required."
                    )
            )
            {
                Database = "foundation_mail_" + Guid.NewGuid().ToString("N"),
                IncludeErrorDetail = false,
            };
            options.UseNpgsql(builder.ConnectionString, npgsql =>
            {
                if (retryOnFailure)
                {
                    npgsql.EnableRetryOnFailure(3);
                }
            });
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        }
        _options = options
            .AddInterceptors(interceptors)
            .ReplaceService<
                Microsoft.EntityFrameworkCore.Infrastructure.IModelCacheKeyFactory,
                CustomizedModelKey
            >()
            .Options;
    }

    public MailOutboxContext CreateDbContext() =>
        new(_options, _modelKey, _outbox, _markers);

    public async Task InitializeAsync()
    {
        await using MailOutboxContext context = CreateDbContext();
        await context.Database.EnsureCreatedAsync();
    }

    public async Task SeedTemplatesAsync()
    {
        await using MailOutboxContext context = CreateDbContext();
        var store = new EfMailTemplateStore<MailOutboxContext>(this);
        foreach (
            (string key, MailTemplateContent content) in new[]
            {
                (
                    "welcome",
                    new MailTemplateContent(
                        "Welcome {{ Name }}",
                        "Hello {{ Name }}",
                        "<p>Hello {{ html.escape Name }}</p>"
                    )
                    {
                        HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
                    }
                ),
                (
                    "reset",
                    new MailTemplateContent(
                        "Reset for {{ Name }}",
                        null,
                        "<p>Hi {{ html.escape Name }}</p><p><a href=\"{{ ResetUrl }}\">Reset</a> code {{ html.escape Code }}</p><p>{{ html.escape Note }}</p>"
                    )
                    {
                        HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
                    }
                ),
            }
        )
        {
            await store.SaveAsync(
                "qa",
                key,
                "en",
                content,
                null,
                Start,
                default
            );
        }
    }

    public ServiceProvider Services(
        RecordingTransport transport,
        Action<MailOutboxOptions>? configure = null,
        Action<IServiceCollection>? extra = null,
        Action<MailPreviewOptions>? previews = null,
        IBinarySecretProtector? protector = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<IDbContextFactory<MailOutboxContext>>(this);
        services.AddFoundationMailTemplates(options =>
        {
            options.Locales.Add("en");
            options.Locales.Add("it");
            options.DefaultLocale = "en";
        });
        services.AddFoundationMailTemplateStore<MailOutboxContext>();
        services.AddSingleton<IMailTextDeriver, HtmlMailTextDeriver>();
        services.AddSingleton(
            protector ?? new DataProtectionSecretProtector(Keys)
        );
        services.AddSingleton<IMailTransport>(transport);
        services.AddFoundationMailOutbox<MailOutboxContext>(
            options =>
            {
                options.MessageIdDomain = "mail.test";
                options.DefaultFrom = "noreply@app.test";
                configure?.Invoke(options);
            },
            previews
        );
        services.AddFoundationMailOutboxDispatcher<MailOutboxContext>();
        extra?.Invoke(services);
        return services.BuildServiceProvider(validateScopes: true);
    }

    public static MailOutboxItem Item(
        string recipient = "ada@example.test",
        string key = "welcome",
        object? model = null
    ) =>
        new(
            "qa",
            key,
            recipient,
            JsonSerializer.SerializeToElement(model ?? new { Name = "Ada" })
        );

    public async ValueTask DisposeAsync()
    {
        if (Postgres)
        {
            await using MailOutboxContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        else if (File.Exists(Path))
        {
            File.Delete(Path);
        }
    }

    private sealed class CustomizedModelKey
        : Microsoft.EntityFrameworkCore.Infrastructure.IModelCacheKeyFactory
    {
        public object Create(DbContext context, bool designTime) =>
            context is MailOutboxContext mail
                ? (mail.GetType(), mail.ModelKey, designTime)
                : (context.GetType(), (object?)null, designTime);
    }
}

internal sealed class TestClock(DateTimeOffset start) : TimeProvider
{
    private long _ticks = start.UtcTicks;

    public override DateTimeOffset GetUtcNow() =>
        new(Interlocked.Read(ref _ticks), TimeSpan.Zero);

    public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
}

internal sealed class RecordingTransport : IMailTransport
{
    public ConcurrentQueue<OutgoingMail> Sent { get; } = new();

    public Func<
        OutgoingMail,
        CancellationToken,
        Task<MailSubmission>
    >? Behavior { get; set; }

    public int Count(string messageId) =>
        Sent.Count(mail => mail.MessageId == messageId);

    public async Task<MailSubmission> SubmitAsync(
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        Sent.Enqueue(message);
        return Behavior is null
            ? new(message.MessageId, DateTimeOffset.UnixEpoch)
            {
                Transport = "fake",
                ProviderMessageId = "provider-1",
            }
            : await Behavior(message, cancellationToken);
    }
}
