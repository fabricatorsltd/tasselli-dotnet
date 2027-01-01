using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Secrets;
using Tasselli.Integrations.Tests;
using Tasselli.Push.EntityFrameworkCore;
using Tasselli.Security.DataProtection;

namespace Tasselli.Push.Tests;

// The table of the host that says who a phone is.
internal sealed class HostDevice
{
    public required string Id { get; init; }

    public required string Owner { get; init; }
}

internal sealed class PhoneContext(DbContextOptions<PhoneContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliPushPhones();
        modelBuilder.Entity<HostDevice>(device =>
        {
            device.HasKey(row => row.Id);
            device.Property(row => row.Id).HasMaxLength(43);
            device
                .HasOne<PushPhoneRecord>()
                .WithOne()
                .HasForeignKey<HostDevice>(row => row.Id)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}

// A host with the phones on a SQLite file or on the test server, which pushes
// to the fake providers.
internal sealed class PhoneHost : IAsyncDisposable
{
    private readonly List<ServiceProvider> _providers = [];
    private PushHost _push = null!;
    private bool _server;
    private string _connection = "";
    private string? _file;

    private readonly IBinarySecretProtector _protector = NewProtector();

    public ServiceProvider Services => _providers[0];

    public PushClock Clock => _push.Clock;

    public LogSink Logs => _push.Logs;

    public FakeProviders Providers => _push.Providers;

    public IPushPhones Phones => Services.GetRequiredService<IPushPhones>();

    public IPushHandleSender Sender =>
        Services.GetRequiredService<IPushHandleSender>();

    public PushAppOptions App() => _push.App();

    public static DataProtectionSecretProtector NewProtector() =>
        new(new EphemeralDataProtectionProvider());

    public static string NewToken() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    public static PushTarget Apple(string token) =>
        PushTarget.ForApple(token, ApplePushEnvironment.Production);

    public static async Task<PhoneHost> StartAsync(
        bool server = false,
        Action<PushPhoneOptions>? configure = null
    )
    {
        var host = new PhoneHost
        {
            _push = await PushHost.StartAsync(),
            _server = server,
        };
        if (server)
        {
            host._connection = TestServer.ConnectionString(
                TestServer.NewDatabase("push")
            );
        }
        else
        {
            host._file = Path.Combine(
                Path.GetTempPath(),
                "tasselli-push-" + Guid.NewGuid().ToString("N") + ".db"
            );
            host._connection = "Data Source=" + host._file + ";Pooling=False";
        }
        host.Build(configure);
        await using PhoneContext context = host.Open();
        await context.Database.EnsureCreatedAsync();
        return host;
    }

    // Another process over the same database; the first one built is the host.
    public ServiceProvider Build(
        Action<PushPhoneOptions>? configure = null,
        IBinarySecretProtector? protector = null,
        Action<IServiceCollection>? extra = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging(logging =>
            logging.SetMinimumLevel(LogLevel.Trace).AddProvider(Logs)
        );
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton(protector ?? _protector);
        services.AddDbContext<PhoneContext>(options => Use(options));
        services.AddTasselliPush(options =>
        {
            options.Apps["main"] = _push.App();
            options.ConfigureHandler = Providers.Trust;
        });
        extra?.Invoke(services);
        services.AddTasselliPushPhones<PhoneContext>(configure);
        ServiceProvider provider = services.BuildServiceProvider();
        _providers.Add(provider);
        return provider;
    }

    public PhoneContext Open(
        bool retry = false,
        params IInterceptor[] interceptors
    )
    {
        var options = new DbContextOptionsBuilder<PhoneContext>();
        Use(options, retry);
        options.AddInterceptors(interceptors);
        return new(options.Options);
    }

    public async Task<string> AddAsync(PushTarget target)
    {
        await using PhoneContext context = Open();
        string id = Phones.Add(context, "main", target);
        context.Add(new HostDevice { Id = id, Owner = "someone" });
        await context.SaveChangesAsync();
        return id;
    }

    public async Task<PushHandleCreation> HandleAsync(string phoneId)
    {
        await using PhoneContext context = Open();
        return await Phones.CreateHandleAsync(context, phoneId);
    }

    // A phone with a handle, and the handle.
    public async Task<(string Id, string Handle, string Tag)> PhoneAsync(
        PushTarget target
    )
    {
        string id = await AddAsync(target);
        PushHandleCreation created = await HandleAsync(id);
        return (id, created.Handle!, created.Tag!);
    }

    public async Task<T> WithAsync<T>(Func<PhoneContext, Task<T>> work)
    {
        await using PhoneContext context = Open();
        return await work(context);
    }

    public Task<PushPhoneRecord?> FindAsync(string id) =>
        WithAsync(context =>
            context
                .Set<PushPhoneRecord>()
                .AsNoTracking()
                .SingleOrDefaultAsync(row => row.Id == id)
        );

    public PushHandleRequest Request(string handle, string? group = null) =>
        new()
        {
            Handle = handle,
            Group = group,
            ExpiresAt = Clock.Now.AddSeconds(60),
            Content = phone =>
                new()
                {
                    Payload = $$"""{"t":"{{phone.Tag}}"}""",
                    CollapseId = phone.Tag,
                },
        };

    public Task<PushHandleResult> SendAsync(
        string handle,
        string? group = null
    ) => Sender.SendAsync(Request(handle, group));

    public async ValueTask DisposeAsync()
    {
        if (_server)
        {
            await using PhoneContext context = Open();
            await context.Database.EnsureDeletedAsync();
        }
        foreach (ServiceProvider provider in _providers)
        {
            await provider.DisposeAsync();
        }
        await _push.DisposeAsync();
        if (_file is not null)
        {
            File.Delete(_file);
        }
    }

    private void Use(DbContextOptionsBuilder options, bool retry = false)
    {
        if (_server)
        {
            TestServer.UseConnection(options, _connection, retry);
            return;
        }
        options.UseSqlite(_connection, sqlite =>
        {
            if (retry)
            {
                sqlite.ExecutionStrategy(dependencies => new RetryingStrategy(
                    dependencies
                ));
            }
        });
    }
}
