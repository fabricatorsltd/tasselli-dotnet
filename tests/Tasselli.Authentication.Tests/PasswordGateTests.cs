using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Isopoh.Cryptography.Argon2;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// The default gate, its warning, the counter of unsupported hashes and what a
// login answers when the hasher faults (RFC 0016).
public sealed class PasswordGateTests
{
    private const long Mebibyte = 1024 * 1024;
    private const string CeilingDummy =
        "$argon2id$v=19$m=77824,t=2,p=1$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAA";

    [Theory]
    // The table of RFC 0016: a container of 256 MiB to 4 GiB, budget 75%.
    [InlineData(1, 64, 192, null)]
    [InlineData(2, 64, 384, null)]
    [InlineData(5, 64, 768, null)]
    [InlineData(20, 64, 3072, null)]
    [InlineData(1, 64, 768, CeilingDummy)]
    [InlineData(5, 64, 3072, CeilingDummy)]
    // The processors are the smaller number, from 1 to 64.
    [InlineData(4, 4, 3072, null)]
    [InlineData(64, 128, 1048576, null)]
    [InlineData(1, 0, 1048576, null)]
    // Never 0, and no budget leaves the processors.
    [InlineData(1, 8, 1, null)]
    [InlineData(8, 8, 0, null)]
    [InlineData(64, 128, 0, null)]
    // The edges of one slot: 152 MiB is an eighth of 19 MiB.
    [InlineData(1, 8, 303, null)]
    [InlineData(2, 8, 304, null)]
    public void TheDefaultIsWhatFitsUpToTheProcessors(
        int expected,
        int processors,
        long budgetMebibytes,
        string? dummyHash
    ) =>
        Assert.Equal(
            expected,
            PasswordGate.Default(
                processors,
                budgetMebibytes * Mebibyte,
                PasswordGate.Slot(dummyHash)
            )
        );

    [Theory]
    [InlineData(19456, null)]
    [InlineData(19456, "")]
    [InlineData(19456, "own:20")]
    [InlineData(19456, "own$m=77824,t=1")]
    [InlineData(19456, "$argon2id$v=19$m=4096,t=1,p=1$a$b")]
    [InlineData(19456, "$argon2id$v=19$m=x,t=1,p=1$a$b")]
    [InlineData(19456, "$argon2id$v=19$m=99999999999,t=1,p=1$a$b")]
    [InlineData(19456, "$argon2id")]
    [InlineData(77824, CeilingDummy)]
    [InlineData(65536, "$argon2i$v=19$m=65536,t=1,p=1$a$b")]
    // A host's own hasher can support more than the default one.
    [InlineData(4194304, "$argon2id$v=19$m=4194304,t=1,p=1$a$b")]
    public void ASlotIsTheMemoryOfTheDummyWhenThatIsLarger(
        long kibibytes,
        string? dummyHash
    ) => Assert.Equal(kibibytes * 1024, PasswordGate.Slot(dummyHash));

    [Fact]
    public void TheOptionFollowsTheDummyUntilTheHostSetsIt()
    {
        static int Expected(string? dummy) =>
            PasswordGate.Default(
                Environment.ProcessorCount,
                PasswordGate.Budget(),
                PasswordGate.Slot(dummy)
            );
        int usual = Expected(null);
        // Large enough to lower the default on any machine that runs this.
        const string Huge = "$argon2id$v=19$m=2147483647,t=1,p=1$a$b";
        Assert.Equal(1, Expected(Huge));

        var options = new PasswordCredentialOptions();
        Assert.Equal(Expected(null), options.MaximumConcurrentVerifications);
        options.DummyHash = Huge;
        Assert.Equal(1, options.MaximumConcurrentVerifications);

        options = new()
        {
            MaximumConcurrentVerifications = 7,
            DummyHash = Huge,
        };
        Assert.Equal(7, options.MaximumConcurrentVerifications);
        options = new()
        {
            DummyHash = Huge,
            MaximumConcurrentVerifications = 7,
        };
        Assert.Equal(7, options.MaximumConcurrentVerifications);

        // A host may set the very number the default has.
        options = new()
        {
            MaximumConcurrentVerifications = usual,
            DummyHash = Huge,
        };
        Assert.Equal(usual, options.MaximumConcurrentVerifications);
    }

    [Fact]
    public void NotSetSurvivesACopyAndConfigurationBinding()
    {
        const string Huge = "$argon2id$v=19$m=2147483647,t=1,p=1$a$b";
        var copy = new PasswordCredentialOptions();
        new PasswordCredentialOptions().CopyTo(copy);
        copy.DummyHash = Huge;
        Assert.Equal(1, copy.MaximumConcurrentVerifications);
        new PasswordCredentialOptions
        {
            MaximumConcurrentVerifications = 7,
        }.CopyTo(copy);
        Assert.Equal(7, copy.MaximumConcurrentVerifications);

        var bound = new PasswordCredentialOptions();
        Configuration(("MinimumLength", "15")).Bind(bound);
        Assert.Equal(15, bound.MinimumLength);
        bound.DummyHash = Huge;
        Assert.Equal(1, bound.MaximumConcurrentVerifications);
        Configuration(("MaximumConcurrentVerifications", "7")).Bind(bound);
        Assert.Equal(7, bound.MaximumConcurrentVerifications);

        // An invalid value is stored, so validation still refuses it.
        var zero = new PasswordCredentialOptions
        {
            MaximumConcurrentVerifications = 0,
        };
        Assert.False(zero.IsValid());
    }

    [Fact]
    public void AGateThatDoesNotFitIsLoggedOnceAtStart()
    {
        using var log = new WarningLog();
        // 768 MiB: 5 slots of 19 MiB.
        using ServiceProvider provider = Host(768, log, options =>
            options.MaximumConcurrentVerifications = 6
        );
        Assert.Empty(log.Warnings);

        provider.GetRequiredService<IStartupValidator>().Validate();

        (string category, string message) = Assert.Single(log.Warnings);
        Assert.Equal("Tasselli.Authentication.Passwords", category);
        Assert.Contains(
            "MaximumConcurrentVerifications is 6, but at 19 MiB each only 5 ",
            message,
            StringComparison.Ordinal
        );
        // Validated again, as for IOptionsSnapshot, and still one line.
        using IServiceScope scope = provider.CreateScope();
        Assert.Equal(
            6,
            scope
                .ServiceProvider.GetRequiredService<
                    IOptionsSnapshot<PasswordCredentialOptions>
                >()
                .Value.MaximumConcurrentVerifications
        );
        Assert.Single(log.Warnings);
    }

    [Fact]
    public void TheWarningCountsTheMemoryOfTheDummy()
    {
        string dummy = PasswordCredentialTests.Hash(
            "p",
            Argon2Type.HybridAddressing,
            memory: 77824,
            time: 1
        );
        using var log = new WarningLog();
        using ServiceProvider provider = Host(3072, log, options =>
        {
            options.DummyHash = dummy;
            options.MaximumConcurrentVerifications = 6;
        });

        provider.GetRequiredService<IStartupValidator>().Validate();

        Assert.Contains(
            "is 6, but at 76 MiB each only 5 ",
            Assert.Single(log.Warnings).Message,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    public void AMemoryTooSmallForOneCheckIsSaidWithoutAValueToSet(int slots)
    {
        using var log = new WarningLog();
        using ServiceProvider provider = Host(128, log, options =>
            options.MaximumConcurrentVerifications = slots
        );

        provider.GetRequiredService<IStartupValidator>().Validate();

        string message = Assert.Single(log.Warnings).Message;
        Assert.StartsWith(
            "One password check takes 19 MiB",
            message,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "MaximumConcurrentVerifications",
            message,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(768, 5)]
    // .NET reports no budget: nothing to compare with.
    [InlineData(0, 64)]
    public void AGateThatFitsLogsNothing(long budgetMebibytes, int slots)
    {
        using var log = new WarningLog();
        using ServiceProvider provider = Host(budgetMebibytes, log, options =>
            options.MaximumConcurrentVerifications = slots
        );

        provider.GetRequiredService<IStartupValidator>().Validate();

        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void AHostWithoutLoggingStarts()
    {
        using ServiceProvider provider = Host(128, null, options =>
            options.MaximumConcurrentVerifications = 64
        );
        Assert.Null(provider.GetService<ILoggerFactory>());

        provider.GetRequiredService<IStartupValidator>().Validate();
    }

    [Fact]
    public async Task OnlyAnUnsupportedStoredHashIsCounted()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        AuthenticationSubject carol = new(
            "cloud",
            TestUserIds.Of("user-carol")
        );
        f.Resolver.Add("carol@example.com", carol);
        f.Resolver.Add(
            "bob@example.com",
            new("cloud", TestUserIds.Of("user-bob"))
        );
        await f.PasswordStore.WriteAsync(
            new(
                carol,
                PasswordWriteKind.Set,
                "$argon2id$v=19$m=4096,t=1,p=1,data=YWQ$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAA",
                f.Clock.GetUtcNow()
            )
            {
                ActorKey = "test:seed",
            },
            default
        );
        using var counted = new UnsupportedHashes();

        await f.LoginAsync();
        await f.LoginAsync(password: "wrong password value");
        await f.LoginAsync("nobody@example.com");
        await f.LoginAsync("bob@example.com");
        Assert.Empty(counted.Measurements);

        int verifies = f.Hasher.Verifies;
        foreach (string password in new[] { "any", new string('x', 1025) })
        {
            Assert.Equal(
                new(PasswordLoginStatus.Failed),
                await f.LoginAsync("carol@example.com", password)
            );
        }

        // One dummy verification each, as before, and no tag.
        Assert.Equal(verifies + 2, f.Hasher.Verifies);
        Assert.All(f.Hasher.VerifiedHashes.Skip(verifies), hash =>
            Assert.Equal(PasswordFixture.DummyHash, hash)
        );
        Assert.Equal([(1L, 0), (1L, 0)], counted.Measurements);
    }

    [Fact]
    public async Task AFaultOfTheHasherIsNeverAWrongPasswordAndFreesTheGate()
    {
        await using var f = new PasswordFixture(configure: options =>
            options.MaximumConcurrentVerifications = 1
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        f.Hasher.OnVerify = () => throw new OutOfMemoryException("scripted");

        foreach (
            string login in new[] { "alice@example.com", "nobody@example.com" }
        )
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                await Assert.ThrowsAsync<OutOfMemoryException>(() =>
                    f.LoginAsync(login)
                );
            }
        }

        // A slot that was not released would answer Throttled.
        f.Hasher.OnVerify = null;
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync()).Status
        );
        Assert.Equal(
            0,
            await f.AuditCountAsync("Authentication.PasswordRejected")
        );
    }

    private static ServiceProvider Host(
        long budgetMebibytes,
        WarningLog? log,
        Action<PasswordCredentialOptions> configure
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordHasher>(new FastPasswordHasher());
        services.AddSingleton(
            new PasswordGateNotice(() => budgetMebibytes * Mebibyte)
        );
        if (log is not null)
        {
            services.AddLogging(logging => logging.AddProvider(log));
        }
        services.AddTasselliPasswords(configure);
        return services.BuildServiceProvider();
    }

    private static IConfiguration Configuration(
        params (string Key, string Value)[] values
    ) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(
                values.ToDictionary(
                    item => item.Key,
                    item => (string?)item.Value
                )
            )
            .Build();

    private sealed class WarningLog : ILoggerProvider
    {
        public ConcurrentQueue<(
            string Category,
            string Message
        )> Warnings { get; } = new();

        public ILogger CreateLogger(string categoryName) =>
            new Logger(this, categoryName);

        public void Dispose() { }

        private sealed class Logger(WarningLog owner, string category) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) =>
                logLevel == LogLevel.Warning;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter
            ) =>
                owner.Warnings.Enqueue((category, formatter(state, exception)));
        }
    }

    // Other test classes run at the same time on the same static meter, so
    // only the measurements of this flow count.
    private sealed class UnsupportedHashes : IDisposable
    {
        private static readonly AsyncLocal<UnsupportedHashes?> Current = new();
        private readonly MeterListener _listener = new();

        public ConcurrentQueue<(long Value, int Tags)> Measurements { get; } =
            new();

        public UnsupportedHashes()
        {
            Current.Value = this;
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Authentication"
                    && instrument.Name
                        == "tasselli.password_login.unsupported_hashes"
                )
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (_, value, tags, _) =>
                {
                    if (Current.Value == this)
                    {
                        Measurements.Enqueue((value, tags.Length));
                    }
                }
            );
            _listener.Start();
        }

        public void Dispose() => _listener.Dispose();
    }
}
