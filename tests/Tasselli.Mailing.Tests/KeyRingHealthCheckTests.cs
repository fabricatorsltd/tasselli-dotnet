using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Internal;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

public sealed class KeyRingHealthCheckTests : IDisposable
{
    private readonly X509Certificate2 _certificate = Certificate();

    public void Dispose() => _certificate.Dispose();

    [Fact]
    public async Task ACurrentKeyIsHealthyAndTheCheckIsReady()
    {
        var store = new Store();
        await using ServiceProvider services = Services(store, _certificate);
        AddKey(services, days: 0, lifetime: 90);

        HealthReportEntry entry = await CheckAsync(services);

        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Equal(["ready"], entry.Tags);
    }

    [Fact]
    public async Task AnEmptyRingFailsAndStaysEmpty()
    {
        var store = new Store();
        await using ServiceProvider services = Services(store, _certificate);

        HealthReportEntry entry = await CheckAsync(services);

        Assert.Equal(HealthStatus.Unhealthy, entry.Status);
        Assert.Empty(store.Elements);
    }

    [Fact]
    public async Task ARevokedRingFails()
    {
        await using ServiceProvider services = Services(new(), _certificate);
        AddKey(services, days: 0, lifetime: 90);
        services
            .GetRequiredService<IKeyManager>()
            .RevokeAllKeys(DateTimeOffset.UtcNow.AddMinutes(1));

        HealthReportEntry entry = await CheckAsync(services);

        Assert.Equal(HealthStatus.Unhealthy, entry.Status);
    }

    [Theory]
    [InlineData(-90, 30)]
    [InlineData(1, 90)]
    public async Task ARingWithNoValidKeyNowOnlyDegrades(int days, int lifetime)
    {
        await using ServiceProvider services = Services(new(), _certificate);
        AddKey(services, days, lifetime);

        HealthReportEntry entry = await CheckAsync(services);

        Assert.Equal(HealthStatus.Degraded, entry.Status);
    }

    [Fact]
    public async Task AnotherCertificateFailsWhenTheCurrentKeyNeedsTheOldOne()
    {
        var store = new Store();
        await using (ServiceProvider first = Services(store, _certificate))
        {
            AddKey(first, days: -1, lifetime: 90);
        }
        using X509Certificate2 other = Certificate();
        await using ServiceProvider second = Services(store, other);

        HealthReportEntry entry = await CheckAsync(second);
        Assert.Equal(HealthStatus.Unhealthy, entry.Status);
        Assert.Equal("No valid key could be decrypted.", entry.Description);

        // The older key stays unreadable, but it is not the current one.
        AddKey(second, days: 0, lifetime: 90);
        Assert.Equal(HealthStatus.Healthy, (await CheckAsync(second)).Status);
    }

    [Fact]
    public async Task StorageThatFailsIsReportedWithoutItsMessage()
    {
        await using ServiceProvider services = Services(
            new Store { Fails = true },
            _certificate
        );

        HealthReportEntry entry = await CheckAsync(services);

        Assert.Equal(HealthStatus.Unhealthy, entry.Status);
        Assert.Contains(
            nameof(InvalidOperationException),
            entry.Description,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "secret",
            entry.Description,
            StringComparison.Ordinal
        );
        Assert.Null(entry.Exception);
    }

    [Fact]
    public async Task ANewKeyOnlyAnotherInstanceCanReadOnlyDegrades()
    {
        var store = new Store();
        await using ServiceProvider first = Services(store, _certificate);
        AddKey(first, days: -1, lifetime: 90);
        using X509Certificate2 other = Certificate();
        await using ServiceProvider second = Services(store, other);
        AddKey(second, days: 0, lifetime: 90);

        Assert.Equal(HealthStatus.Degraded, (await CheckAsync(first)).Status);
    }

    [Fact]
    public async Task StorageThatHangsEndsAtTheTimeoutAndIsReadOnce()
    {
        using var release = new ManualResetEventSlim();
        var store = new Store();
        await using ServiceProvider services = Services(
            store,
            _certificate,
            TimeSpan.FromMilliseconds(100)
        );
        AddKey(services, days: 0, lifetime: 90);
        store.Reads = 0;
        store.Release = release;

        HealthReportEntry first = await CheckAsync(services);
        HealthReportEntry second = await CheckAsync(services);
        int reads = store.Reads;
        release.Set();

        // The ring is valid, so only the timeout can make the check fail.
        Assert.Equal(HealthStatus.Unhealthy, first.Status);
        Assert.Equal(HealthStatus.Unhealthy, second.Status);
        Assert.InRange(reads, 0, 1);
    }

    private static void AddKey(ServiceProvider services, int days, int lifetime)
    {
        DateTimeOffset activation = DateTimeOffset.UtcNow.AddDays(days);
        services
            .GetRequiredService<IKeyManager>()
            .CreateNewKey(activation, activation.AddDays(lifetime));
    }

    private static async Task<HealthReportEntry> CheckAsync(
        ServiceProvider services
    ) =>
        (
            await services
                .GetRequiredService<HealthCheckService>()
                .CheckHealthAsync()
                .WaitAsync(TimeSpan.FromMinutes(2))
        ).Entries["tasselli-key-ring"];

    private static ServiceProvider Services(
        Store store,
        X509Certificate2 certificate,
        TimeSpan? timeout = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddTasselliDataProtection(
            new HostingEnvironment
            {
                EnvironmentName = Environments.Production,
            },
            options =>
            {
                options.ApplicationName = "health";
                options.KeyEncryptionCertificate = certificate;
            }
        );
        services.Configure<KeyManagementOptions>(options =>
            options.XmlRepository = store
        );
        services
            .AddHealthChecks()
            .AddTasselliKeyRing(timeout: timeout ?? TimeSpan.FromMinutes(1));
        return services.BuildServiceProvider(validateScopes: true);
    }

    private static X509Certificate2 Certificate()
    {
        using var key = RSA.Create(2048);
        return new CertificateRequest(
            "CN=health",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        ).CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
    }

    private sealed class Store : IXmlRepository
    {
        public List<XElement> Elements { get; } = [];

        public bool Fails { get; init; }

        public ManualResetEventSlim? Release { get; set; }

        public int Reads { get; set; }

        public IReadOnlyCollection<XElement> GetAllElements()
        {
            Reads++;
            Release?.Wait(TimeSpan.FromSeconds(20));
            return Fails
                ? throw new InvalidOperationException("secret")
                : [.. Elements];
        }

        public void StoreElement(XElement element, string friendlyName) =>
            Elements.Add(element);
    }
}
