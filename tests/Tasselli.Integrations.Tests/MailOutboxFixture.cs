using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Mailing;
using Tasselli.Security.DataProtection;
using Tasselli.Templating.Scriban;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

internal sealed class MailOutboxContext(
    DbContextOptions<MailOutboxContext> options,
    string modelKey = "",
    Action<EntityTypeBuilder<MailOutboxRecord>>? outbox = null,
    Action<EntityTypeBuilder<MailOutboxMarkerRecord>>? markers = null,
    Action<EntityTypeBuilder<MailDeliveryLogRecord>>? log = null,
    bool traceId = false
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
        modelBuilder.ApplyConfiguration(
            new MailDeliveryLogConfiguration(customize: log)
        );
        modelBuilder.ApplyConfiguration(new MailPreviewConfiguration());
        // For the databases of the tenants behind the catalog router.
        modelBuilder.ApplyTasselliTenantIdentity();
        modelBuilder.Entity<OutboxNote>().ToTable("outbox_notes");
        if (traceId)
        {
            modelBuilder.ApplyTasselliMailTraceId();
        }
    }
}

// SQLite by default; PostgreSQL through TASSELLI_TEST_POSTGRES.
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
    private readonly string _logKey = Guid.NewGuid().ToString("N");

    public static IDataProtectionProvider Keys { get; } =
        new EphemeralDataProtectionProvider();

    public bool Postgres { get; }

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-mail-" + Guid.NewGuid().ToString("N") + ".db"
        );

    public TestClock Clock { get; } = new(Start);

    public Action<EntityTypeBuilder<MailDeliveryLogRecord>>? Log { get; init; }

    // The context makes the model call of the trace id.
    public bool TraceId { get; init; }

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
            TestServer.Use(options, "mail", retry: retryOnFailure, retries: 3);
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30",
                sqlite =>
                {
                    if (retryOnFailure)
                    {
                        sqlite.ExecutionStrategy(
                            dependencies => new RetryingStrategy(dependencies)
                        );
                    }
                }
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
        new(
            _options,
            Log is null && !TraceId ? _modelKey : _logKey,
            _outbox,
            _markers,
            Log,
            TraceId
        );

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
        services.AddTasselliMailTemplates(options =>
        {
            options.Locales.Add("en");
            options.Locales.Add("it");
            options.DefaultLocale = "en";
        });
        services.AddTasselliMailTemplateStore<MailOutboxContext>();
        services.AddSingleton<IMailTextDeriver, HtmlMailTextDeriver>();
        services.AddSingleton(
            protector ?? new DataProtectionSecretProtector(Keys)
        );
        services.AddSingleton<IMailTransport>(transport);
        services.AddTasselliMailOutbox<MailOutboxContext>(
            options =>
            {
                options.MessageIdDomain = "mail.test";
                options.DefaultFrom = "noreply@app.test";
                configure?.Invoke(options);
            },
            previews
        );
        services.AddTasselliMailOutboxDispatcher<MailOutboxContext>();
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

// The fixture's time, with timers that fire only when the test fires them, once
// each. A timer whose owner is done is passed over.
internal sealed class HeldTimers(TimeProvider time) : TimeProvider
{
    private readonly ConcurrentQueue<HeldTimer> _timers = new();

    public override DateTimeOffset GetUtcNow() => time.GetUtcNow();

    public override ITimer CreateTimer(
        TimerCallback callback,
        object? state,
        TimeSpan dueTime,
        TimeSpan period
    )
    {
        var timer = new HeldTimer(dueTime, () => callback(state));
        _timers.Enqueue(timer);
        return timer;
    }

    public async Task FireAsync(TimeSpan due) => (await TakeAsync(due))();

    // What fires the first timer of this length that still runs.
    public async Task<Action> TakeAsync(TimeSpan due)
    {
        for (int index = 0; index < 500; index++)
        {
            if (
                _timers.FirstOrDefault(timer =>
                    timer.Due == due && !timer.Disposed && !timer.Fired
                ) is
                { } held
            )
            {
                return held.Fire;
            }
            await Task.Delay(10);
        }
        throw new InvalidOperationException(
            "No timer of " + due + " was created."
        );
    }

    private sealed class HeldTimer(TimeSpan due, Action fire) : ITimer
    {
        private volatile bool _disposed;

        public TimeSpan Due => due;

        public bool Disposed => _disposed;

        public bool Fired { get; private set; }

        public void Fire()
        {
            Fired = true;
            fire();
        }

        public bool Change(TimeSpan dueTime, TimeSpan period) => true;

        public void Dispose() => _disposed = true;

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
