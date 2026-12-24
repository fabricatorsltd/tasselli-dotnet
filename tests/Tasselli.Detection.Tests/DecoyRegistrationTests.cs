using System.Collections.Immutable;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Detection;
using Tasselli.Detection.Decoys;
using Tasselli.Detection.Drill;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Registry;
using Tasselli.Detection.Signals;

namespace Tasselli.Integrations.Tests;

// AddTasselliDecoys: what it registers, the registration gates and the
// start gates.
[Collection(DecoyRegistryCollection.Name)]
public sealed class DecoyRegistrationTests
{
    private static readonly string Recipient = ECDiffieHellman
        .Create(ECCurve.NamedCurves.nistP256)
        .ExportSubjectPublicKeyInfoPem();

    private static readonly ImmutableArray<(
        string Name,
        string Expected
    )> Expected =
    [
        ("short key", DetectionErrors.KeyMissing),
        ("short retired key", DetectionErrors.KeyMissing),
        ("no recipient", "Invalid decoy options: EscrowRecipients"),
        (
            "private key recipient",
            "Invalid decoy options: every EscrowRecipients"
        ),
        ("bad recipient", "Invalid decoy options: every EscrowRecipients"),
        ("no actor key", "Invalid decoy options: ProvisioningActorKey"),
        ("bad actor key", "Invalid decoy options: ProvisioningActorKey"),
        (
            "second factor",
            "Invalid decoy options: EnrollSecondFactor is reserved"
        ),
        ("crackable", DetectionErrors.NodesNotConfirmed),
        ("tenant domain", DetectionErrors.NodesNotConfirmed),
        ("placement size", "Invalid decoy options: MaxPerPlacement"),
        ("global size", "Invalid decoy options: MaxGlobalExclusion"),
        ("refresh", "Invalid decoy options: RefreshInterval"),
        ("spread", "Invalid decoy options: ProvisionSpread"),
    ];

    private static readonly Dictionary<string, Action<DecoyOptions>> Breaks =
        new()
        {
            ["short key"] = options => options.Key = [.. new byte[31]],
            ["short retired key"] = options =>
                options.RetiredKeys = [
                    [.. new byte[16]],
                ],
            ["no recipient"] = options => options.EscrowRecipients = [],
            ["private key recipient"] = options =>
            {
                using var key = ECDiffieHellman.Create(
                    ECCurve.NamedCurves.nistP256
                );
                options.EscrowRecipients = [key.ExportPkcs8PrivateKeyPem()];
            },
            ["bad recipient"] = options =>
                options.EscrowRecipients = ["not a key"],
            ["no actor key"] = options => options.ProvisioningActorKey = "",
            ["bad actor key"] = options =>
                options.ProvisioningActorKey = "svc provisioning",
            ["second factor"] = options => options.EnrollSecondFactor = true,
            ["crackable"] = options => options.Crackable = true,
            ["tenant domain"] = options =>
                options.DomainMode = DecoyDomainMode.TenantDomain,
            ["placement size"] = options => options.MaxPerPlacement = 65,
            ["global size"] = options => options.MaxGlobalExclusion = 1501,
            ["refresh"] = options => options.RefreshInterval = TimeSpan.Zero,
            ["spread"] = options =>
                options.ProvisionSpread = TimeSpan.FromDays(-1),
        };

    [Fact]
    public async Task RegistersOneCatalogForBothServiceTypesAndTheObserver()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();

        Assert.Same(
            host.Catalog,
            host.Services.GetRequiredService<IDecoyCatalog>()
        );
        Assert.Same(
            host.Provisioner,
            host.Services.GetRequiredService<IDecoyProvisioner>()
        );
        Assert.Single(
            host.Services.GetServices<IAuthenticationAttemptObserver>(),
            observer => observer is DecoyAttemptObserver
        );
        Assert.Equal(
            typeof(DecoyHostContext),
            DetectionState(host).IdentityContext
        );
        AssertStartOrder(host);
    }

    [Fact]
    public async Task TheObserverMapsAMatchOfTheRealCatalogToASignal()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry entry = await host.CreateAccountAsync("tenant-a");
        IAuthenticationAttemptObserver observer = host
            .Services.GetServices<IAuthenticationAttemptObserver>()
            .Single();

        observer.OnAttempt(
            new(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.Rejected,
                host.Clock.GetUtcNow()
            )
            {
                Decoy = true,
                DecoyEntryId = entry.Id,
                NetworkPartition = "198.51.100.0/24",
            }
        );

        SecuritySignal signal = Assert.Single(host.Signals.Signals);
        Assert.Equal(SecurityRules.DecoyLoginAttempt, signal.Rule);
        Assert.Equal("tenant-a", signal.PlacementKey);
        Assert.Equal(
            AuthenticationRules.SubjectKey(new("cloud", entry.UserId!.Value)),
            signal.SubjectKey
        );
    }

    [Fact]
    public async Task APasswordAttemptSignalCarriesTheAuditAccountKey()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        DecoyEntry entry = await host.CreateAccountAsync("tenant-a");
        host.Resolver.Add(entry.Login!, new("cloud", entry.UserId!.Value));
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();

        PasswordLoginResult result = await scope
            .ServiceProvider.GetRequiredService<PasswordCredentialService>()
            .VerifyLoginAsync(
                new(
                    entry.Login!,
                    "not the password",
                    PasswordFixture.NewClient()
                )
                {
                    NetworkPartition = PasswordFixture.Network,
                }
            );

        Assert.Equal(PasswordLoginStatus.Failed, result.Status);
        SecuritySignal signal = Assert.Single(host.Signals.Signals);
        Assert.Equal(SecurityRules.DecoyLoginAttempt, signal.Rule);
        Assert.Equal(
            Assert
                .Single(
                    await host.AuditAsync("Authentication.PasswordRejected")
                )
                .AccountKey,
            signal.SubjectKey
        );
    }

    [Fact]
    public void NeedsSecurityAlertsRegisteredFirst()
    {
        var services = new ServiceCollection();

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                services.AddTasselliDecoys<DecoyHostContext>(Valid)
            );

        Assert.Contains("AddTasselliSecurityAlerts", error.Message);
    }

    [Theory]
    [MemberData(nameof(RefusedOptions))]
    public void RefusesOptionsAtRegistration(string name, string expected)
    {
        ServiceCollection services = Marked();

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                services.AddTasselliDecoys<DecoyHostContext>(options =>
                {
                    Valid(options);
                    Breaks[name](options);
                })
            );

        Assert.StartsWith(expected, error.Message);
    }

    [Fact]
    public void AcceptsEverySizeAndIntervalAtItsExactBound()
    {
        var tick = TimeSpan.FromTicks(1);
        Action<DecoyOptions>[] accepted =
        [
            options => options.MaxPerPlacement = 1,
            options => options.MaxPerPlacement = 64,
            options => options.MaxGlobalExclusion = 1,
            options => options.MaxGlobalExclusion = 1500,
            options => options.RefreshInterval = TimeSpan.FromSeconds(1),
            options => options.RefreshInterval = TimeSpan.FromHours(1),
            options => options.ProvisionSpread = TimeSpan.Zero,
            options => options.ProvisionSpread = TimeSpan.FromDays(365),
        ];
        Action<DecoyOptions>[] refused =
        [
            options => options.MaxPerPlacement = 0,
            options => options.MaxGlobalExclusion = 0,
            options => options.RefreshInterval = TimeSpan.FromSeconds(1) - tick,
            options => options.RefreshInterval = TimeSpan.FromHours(1) + tick,
            options => options.ProvisionSpread = -tick,
            options => options.ProvisionSpread = TimeSpan.FromDays(365) + tick,
        ];

        foreach (Action<DecoyOptions> configure in accepted)
        {
            var options = new DecoyOptions();
            Valid(options);
            configure(options);
            Assert.Null(DecoyOptionsValidation.Check(options));
        }
        foreach (Action<DecoyOptions> configure in refused)
        {
            var options = new DecoyOptions();
            Valid(options);
            configure(options);
            Assert.StartsWith(
                "Invalid decoy options: ",
                DecoyOptionsValidation.Check(options)
            );
        }
    }

    [Fact]
    public void AcceptsCrackableAndTenantDomainOnceEveryNodeIsConfirmed()
    {
        ServiceCollection services = Marked();

        services.AddTasselliDecoys<DecoyHostContext>(options =>
        {
            Valid(options);
            options.Crackable = true;
            options.DomainMode = DecoyDomainMode.TenantDomain;
            options.AllNodesConfirmed = true;
        });

        Assert.Contains(services, d => d.ServiceType == typeof(DecoyCatalog));
    }

    [Fact]
    public void RefusesASecondRegistration()
    {
        ServiceCollection services = Marked();
        services.AddTasselliDecoys<DecoyHostContext>(Valid);

        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliDecoys<DecoyHostContext>(Valid)
        );
    }

    [Theory]
    [InlineData(typeof(IDecoyAccountWriter), "IDecoyAccountWriter")]
    [InlineData(typeof(IDecoyPersonaSource), "IDecoyPersonaSource")]
    public async Task StartNeedsTheProductPortsAndTheSignalWriter(
        Type port,
        string named
    )
    {
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                DecoyHost.StartAsync(more: services => services.RemoveAll(port))
            );

        Assert.Contains(named, error.Message);
    }

    [Fact]
    public async Task StartRefusesEmailLinkLoginWithoutPadding()
    {
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                DecoyHost.StartAsync(more: services =>
                    services.Configure<TasselliIdentityOptions>(options =>
                    {
                        options.LoginMethods |= LoginMethods.EmailLink;
                        options.EmailLink.MinimumDuration = TimeSpan.Zero;
                    })
                )
            );

        Assert.StartsWith(DetectionErrors.PaddingRequired, error.Message);
        await using DecoyHost padded = await DecoyHost.StartAsync(
            more: services =>
                services.Configure<TasselliIdentityOptions>(options =>
                    options.LoginMethods |= LoginMethods.EmailLink
                )
        );
    }

    [Fact]
    public async Task StartRefusesPasswordResetWithoutPadding()
    {
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                DecoyHost.StartAsync(more: services =>
                {
                    services.AddSingleton<IPasswordResetMailer>(new NoMailer());
                    services.AddSingleton<ISessionPrincipalSource>(
                        new SessionPrincipalSource(
                            new("cloud", TestUserIds.Of("staff-1"))
                        )
                    );
                    services.AddScoped<InteractiveSessionService>(_ =>
                        throw new InvalidOperationException("Not used.")
                    );
                    services.Configure<PasswordCredentialOptions>(options =>
                    {
                        options.ResetEnabled = true;
                        options.ResetMinimumDuration = TimeSpan.Zero;
                    });
                })
            );

        Assert.StartsWith(DetectionErrors.PaddingRequired, error.Message);
    }

    [Fact]
    public async Task StartNeedsTheRegistryTableInTheDetectionModel()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IDbContextFactory<NoRegistryContext>>(
            new NoRegistryContextFactory()
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        var startup = (IHostedService)
            ActivatorUtilities.CreateInstance(
                provider,
                typeof(DecoyStartup<,>).MakeGenericType(
                    typeof(NoRegistryContext),
                    typeof(NoRegistryContext)
                )
            );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                startup.StartAsync(default)
            );

        Assert.Contains("AddTasselliDecoyRegistryTable", error.Message);
    }

    [Fact]
    public async Task StartNeedsTheStrongAuthenticationAuthority()
    {
        var services = new ServiceCollection();
        services.AddOptions();
        services.AddSingleton<IDecoyAccountWriter>(
            new RecordingDecoyWriter([], TimeProvider.System)
        );
        services.AddSingleton<IDecoyPersonaSource>(new TestPersonaSource());
        services.AddSingleton<ISecuritySignalWriter>(
            new RecordingSignalWriter()
        );
        services.AddScoped<PasswordCredentialService>(_ =>
            throw new InvalidOperationException("Not used.")
        );
        services.AddScoped<PasswordPolicyChecker>(_ =>
            throw new InvalidOperationException("Not used.")
        );
        await using ServiceProvider provider = services.BuildServiceProvider();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                DecoyOptionsValidation.StartAsync(provider, default)
            );

        Assert.Contains("StrongAuthenticationOptions.Authority", error.Message);
    }

    [Fact]
    public async Task StartDrawsCrackableCandidatesAndRefusesWhenTooFewPass()
    {
        var refusing = new CountingCandidateCheck(accept: 9);
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                DecoyHost.StartAsync(Crackable, more: services =>
                    services.AddSingleton<IPasswordCandidateCheck>(refusing)
                )
            );
        var accepting = new CountingCandidateCheck(accept: 10);
        await using DecoyHost host = await DecoyHost.StartAsync(
            Crackable,
            more: services =>
                services.AddSingleton<IPasswordCandidateCheck>(accepting)
        );
        var lazyCheck = new CountingCandidateCheck(accept: 0);
        await using DecoyHost lazy = await DecoyHost.StartAsync(
            options =>
            {
                Crackable(options);
                options.ValidateCrackableAtStartup = false;
            },
            more: services =>
                services.AddSingleton<IPasswordCandidateCheck>(lazyCheck)
        );

        Assert.StartsWith(DetectionErrors.CrackableUnavailable, error.Message);
        Assert.Equal(DecoyOptionsValidation.CrackableDraws, refusing.Calls);
        Assert.Equal(DecoyOptionsValidation.CrackableDraws, accepting.Calls);
        Assert.Equal(0, lazyCheck.Calls);
    }

    [Fact]
    public async Task WarnsOnceWhenTheDetectionAndIdentityDatabasesAreTheSame()
    {
        await using DecoyHost shared = await DecoyHost.StartAsync();
        await using DecoyHost sameFile = await DecoyHost.StartAsync(
            shared: shared,
            identityPath: shared.Path
        );
        await using DecoyHost separate = await DecoyHost.StartAsync(
            shared: shared,
            identityPath: Path.Combine(
                Path.GetTempPath(),
                "identity-" + Guid.NewGuid() + ".db"
            )
        );

        Assert.Single(Warnings(shared));
        Assert.Single(Warnings(sameFile));
        Assert.Empty(Warnings(separate));
    }

    [Fact]
    public async Task NoWarningWhenTheIdentityContextCannotBeResolved()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();
        int before = Warnings(host).Length;
        var startup = new DecoyStartup<DecoyHostContext, UnregisteredContext>(
            host.Services,
            host.Services.GetRequiredService<
                ILogger<DecoyStartup<DecoyHostContext, UnregisteredContext>>
            >()
        );

        await startup.StartAsync(default);

        Assert.Equal(1, before);
        Assert.Equal(before, Warnings(host).Length);
    }

    public static TheoryData<string, string> RefusedOptions()
    {
        var data = new TheoryData<string, string>();
        foreach ((string name, string expected) in Expected)
        {
            data.Add(name, expected);
        }
        return data;
    }

    private static void Valid(DecoyOptions options)
    {
        options.Key = DetectionTestTime.Key(60);
        options.EscrowRecipients = [Recipient];
        options.ProvisioningActorKey = "svc:provisioning";
    }

    private static void Crackable(DecoyOptions options)
    {
        options.Crackable = true;
        options.AllNodesConfirmed = true;
    }

    private static ServiceCollection Marked()
    {
        var services = new ServiceCollection();
        DetectionRegistrationState.For(services).DetectionContext =
            typeof(DecoyHostContext);
        return services;
    }

    private static DetectionRegistrationState DetectionState(DecoyHost host) =>
        host.Services.GetRequiredService<DetectionRegistrationState>();

    // The gates run before the registry's first load, the job last.
    private static void AssertStartOrder(DecoyHost host)
    {
        Type[] order =
        [
            .. host
                .Services.GetServices<IHostedService>()
                .Select(service => service.GetType()),
        ];
        int startup = Array.FindIndex(order, type =>
            type.Name == "DecoyStartup`2"
        );
        int refresher = Array.IndexOf(order, typeof(DecoyRegistryRefresher));
        int job = Array.IndexOf(order, typeof(DecoyProvisioningJob));
        Assert.True(startup >= 0 && startup < refresher && refresher < job);
        Assert.Contains(order, type => type.Name == "DecoySweep`1");
    }

    private static (LogLevel, string, string)[] Warnings(DecoyHost host) =>
        [
            .. host.Logs.Entries.Where(entry =>
                entry.Level == LogLevel.Warning
                && entry.Category.Contains(
                    "DecoyStartup",
                    StringComparison.Ordinal
                )
            ),
        ];

    // An identity context nothing registers.
    private sealed class UnregisteredContext(
        DbContextOptions<UnregisteredContext> options
    ) : DbContext(options);

    private sealed class NoMailer : IPasswordResetMailer
    {
        public Task SendAsync(
            PasswordResetLink link,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }

    // Accepts the first accept candidates, then refuses.
    private sealed class CountingCandidateCheck(int accept)
        : IPasswordCandidateCheck
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<bool> IsAcceptableAsync(
            string candidate,
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(Interlocked.Increment(ref _calls) <= accept);
    }
}

// The rule and severity of every attempt method and outcome (design 5.3,
// plan item 5, WP-5 review M-2), and the observer's request-path contract.
public sealed class DecoyAttemptObserverTests
{
    private static readonly AuthenticationSubject Subject = new(
        "cloud",
        TestUserIds.Of("decoy-1")
    );

    private static readonly DecoyEntry Entry = new(
        Guid.NewGuid(),
        DecoyKind.Account,
        "tenant-a",
        1,
        DetectionTestTime.Start
    )
    {
        UserId = TestUserIds.Of("decoy-1"),
        Login = "anna.rossi12@decoys.example.test",
    };

    public static TheoryData<
        AuthenticationAttemptMethod,
        AuthenticationAttemptOutcome,
        bool,
        bool,
        string,
        SecuritySeverity
    > Cases()
    {
        var data =
            new TheoryData<
                AuthenticationAttemptMethod,
                AuthenticationAttemptOutcome,
                bool,
                bool,
                string,
                SecuritySeverity
            >();
        foreach (
            AuthenticationAttemptMethod method in Enum.GetValues<AuthenticationAttemptMethod>()
        )
        {
            foreach (
                AuthenticationAttemptOutcome outcome in Enum.GetValues<AuthenticationAttemptOutcome>()
            )
            {
                foreach (bool subject in new[] { true, false })
                {
                    foreach (bool matched in new[] { false, true })
                    {
                        (string rule, SecuritySeverity severity) = Expected(
                            method,
                            outcome,
                            subject,
                            matched
                        );
                        data.Add(
                            method,
                            outcome,
                            subject,
                            matched,
                            rule,
                            severity
                        );
                    }
                }
            }
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void MapsEveryMethodAndOutcome(
        AuthenticationAttemptMethod method,
        AuthenticationAttemptOutcome outcome,
        bool withSubject,
        bool secretMatched,
        string rule,
        SecuritySeverity severity
    )
    {
        var writer = new RecordingSignalWriter();

        Observer(writer)
            .OnAttempt(
                new(method, outcome, DetectionTestTime.Start)
                {
                    Subject = withSubject ? Subject : null,
                    Decoy = true,
                    DecoyEntryId = Entry.Id,
                    SecretMatched = secretMatched,
                }
            );

        SecuritySignal signal = Assert.Single(writer.Signals);
        Assert.Equal(rule, signal.Rule);
        Assert.Equal(severity, signal.Severity);
    }

    [Fact]
    public void TheSignalCarriesThePlacementSubjectSourceAndActorButNoDetail()
    {
        var writer = new RecordingSignalWriter();
        DecoyAttemptObserver observer = Observer(writer, drill: true);

        observer.OnAttempt(
            new(
                AuthenticationAttemptMethod.StaffReset,
                AuthenticationAttemptOutcome.Requested,
                DetectionTestTime.Start
            )
            {
                Subject = Subject,
                Decoy = true,
                DecoyEntryId = Entry.Id,
                NetworkPartition = "198.51.100.7",
                ActorKey = "staff:7",
            }
        );
        observer.OnAttempt(
            new(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.Rejected,
                DetectionTestTime.Start.AddMinutes(1)
            )
            {
                Decoy = true,
                DecoyEntryId = Entry.Id,
            }
        );

        SecuritySignal[] signals = [.. writer.Signals];
        Assert.Equal(2, signals.Length);
        string key = AuthenticationRules.SubjectKey(Subject);
        Assert.All(signals, signal =>
        {
            Assert.Equal("tenant-a", signal.PlacementKey);
            Assert.Equal(key, signal.SubjectKey);
            Assert.Equal(Entry.Id, signal.DecoyEntryId);
            Assert.False(signal.Drill);
            Assert.Null(signal.Detail);
            Assert.Null(signal.DrillRunId);
            Assert.Equal(4, signal.Id.Version);
        });
        Assert.Equal(DetectionTestTime.Start, signals[0].OccurredAt);
        Assert.Equal("198.51.100.7", signals[0].SourcePartition);
        Assert.Equal("staff:7", signals[0].ActorKey);
        Assert.Null(signals[1].SourcePartition);
        Assert.Null(signals[1].ActorKey);
        Assert.NotEqual(signals[0].Id, signals[1].Id);
    }

    [Fact]
    public void TheSubjectKeyIsTheAccountKeyUnderTheStrongAuthority()
    {
        var writer = new RecordingSignalWriter();

        Observer(writer)
            .OnAttempt(
                new(
                    AuthenticationAttemptMethod.SessionStart,
                    AuthenticationAttemptOutcome.Rejected,
                    DetectionTestTime.Start
                )
                {
                    Subject = new("sessions", TestUserIds.Of("decoy-1")),
                    Decoy = true,
                    DecoyEntryId = Entry.Id,
                }
            );

        Assert.Equal(
            AuthenticationRules.SubjectKey(
                new("cloud", TestUserIds.Of("decoy-1"))
            ),
            Assert.Single(writer.Signals).SubjectKey
        );
    }

    [Theory]
    [InlineData(128, true)]
    [InlineData(129, false)]
    public void AnAuthorityOfAtMost128CharactersKeysTheSubject(
        int length,
        bool keyed
    )
    {
        var writer = new RecordingSignalWriter();
        string authority = new('a', length);

        new DecoyAttemptObserver(
            writer,
            id => id == Entry.Id ? Entry : null,
            () => authority
        ).OnAttempt(
            new(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.Rejected,
                DetectionTestTime.Start
            )
            {
                Decoy = true,
                DecoyEntryId = Entry.Id,
            }
        );

        Assert.Equal(
            keyed
                ? AuthenticationRules.SubjectKey(
                    new(authority, TestUserIds.Of("decoy-1"))
                )
                : null,
            Assert.Single(writer.Signals).SubjectKey
        );
    }

    [Fact]
    public void AnEntryRetiredBeforeTheReportStillRaisesTheSignal()
    {
        var writer = new RecordingSignalWriter();

        new DecoyAttemptObserver(writer, _ => null, () => "cloud").OnAttempt(
            new(
                AuthenticationAttemptMethod.ApiCredential,
                AuthenticationAttemptOutcome.ProofVerified,
                DetectionTestTime.Start
            )
            {
                Decoy = true,
                DecoyEntryId = Guid.NewGuid(),
                SecretMatched = true,
            }
        );

        SecuritySignal signal = Assert.Single(writer.Signals);
        Assert.Equal(SecuritySeverity.Critical, signal.Severity);
        Assert.Null(signal.PlacementKey);
        Assert.Null(signal.SubjectKey);
    }

    [Fact]
    public void TheQueuedSignalIsTheBuiltOneWithItsIdGivenAtTheDrain()
    {
        var recording = new RecordingSignalWriter();
        SecuritySignalWriter queue = Queue();
        AuthenticationAttempt[] attempts =
        [
            new(
                AuthenticationAttemptMethod.SessionStart,
                AuthenticationAttemptOutcome.Rejected,
                DetectionTestTime.Start
            )
            {
                Subject = new("sessions", TestUserIds.Of("decoy-1")),
                Decoy = true,
                DecoyEntryId = Entry.Id,
                NetworkPartition = "net:a",
                ActorKey = "staff:7",
            },
            new(
                AuthenticationAttemptMethod.ExternalProvider,
                AuthenticationAttemptOutcome.Rejected,
                DetectionTestTime.Start
            )
            {
                Subject = new("oidc", TestUserIds.Of("someone")),
                Decoy = true,
                DecoyEntryId = Guid.NewGuid(),
            },
            new(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.Rejected,
                DetectionTestTime.Start
            )
            {
                Subject = new("oidc", Guid.Empty),
                Decoy = true,
                DecoyEntryId = Guid.NewGuid(),
            },
        ];

        foreach (AuthenticationAttempt attempt in attempts)
        {
            Observer(recording).OnAttempt(attempt);
            Observer(queue).OnAttempt(attempt);
        }
        List<SecuritySignal> drained = [];
        Assert.Equal(3, queue.Drain(drained, 10));

        SecuritySignal[] built = [.. recording.Signals];
        Assert.Equal(3, built.Length);
        foreach (SecuritySignal expected in built)
        {
            SecuritySignal actual = drained.Single(signal =>
                signal.Rule == expected.Rule
                && signal.SubjectKey == expected.SubjectKey
            );
            Assert.Equal(4, actual.Id.Version);
            Assert.Equal(expected with { Id = actual.Id }, actual);
        }
        Assert.Equal(
            AuthenticationRules.SubjectKey(
                new("cloud", TestUserIds.Of("decoy-1"))
            ),
            built[0].SubjectKey
        );
        Assert.Equal(
            AuthenticationRules.SubjectKey(
                new("oidc", TestUserIds.Of("someone"))
            ),
            built[1].SubjectKey
        );
        Assert.Null(built[2].SubjectKey);
        Assert.Equal(0, queue.Pending);
    }

    [Fact]
    public async Task AQueuedSignalGetsTheDrillRunOfItsReportNotOfItsDrain()
    {
        SecuritySignalWriter queue = Queue();
        var drill = new DrillSignalWriter(queue);
        DecoyAttemptObserver observer = new(
            drill,
            id => id == Entry.Id ? Entry : null,
            () => "cloud"
        );
        var attempt = new AuthenticationAttempt(
            AuthenticationAttemptMethod.Password,
            AuthenticationAttemptOutcome.Rejected,
            DetectionTestTime.Start
        )
        {
            Decoy = true,
            DecoyEntryId = Entry.Id,
        };
        var run = Guid.NewGuid();

        observer.OnAttempt(attempt);
        using (DrillRunScope.Begin(run))
        {
            await Task.Yield();
            observer.OnAttempt(attempt);
        }
        List<SecuritySignal> drained = [];
        using (DrillRunScope.Begin(Guid.NewGuid()))
        {
            queue.Drain(drained, 10);
        }

        Assert.Equal(2, drained.Count);
        Assert.False(drained[0].Drill);
        Assert.Null(drained[0].DrillRunId);
        Assert.True(drained[1].Drill);
        Assert.Equal(run, drained[1].DrillRunId);
    }

    // A planted secret can be presented without end, so its signal is raised
    // once per decoy, result, client network and hour.
    [Fact]
    public void AnApiCredentialSignalsOncePerDecoyResultNetworkAndHour()
    {
        var writer = new RecordingSignalWriter();
        DecoyAttemptObserver observer = Observer(writer);

        for (int index = 0; index < 20; index++)
        {
            observer.OnAttempt(Credential("ip:198.51.100.7"));
        }
        Assert.Equal(
            SecuritySeverity.High,
            Assert.Single(writer.Signals).Severity
        );

        // The planted secret after a wrong one, another decoy, another
        // network and a caller without an address.
        for (int index = 0; index < 2; index++)
        {
            observer.OnAttempt(Credential("ip:198.51.100.7", matched: true));
            observer.OnAttempt(
                Credential("ip:198.51.100.7", entry: Guid.NewGuid())
            );
            observer.OnAttempt(Credential("ip:198.51.100." + (8 + index)));
            observer.OnAttempt(Credential(null));
        }
        Assert.Equal(
            [
                SecuritySeverity.High,
                SecuritySeverity.Critical,
                SecuritySeverity.High,
                SecuritySeverity.High,
                SecuritySeverity.High,
                SecuritySeverity.High,
                SecuritySeverity.High,
            ],
            writer.Signals.Select(signal => signal.Severity)
        );

        observer.OnAttempt(
            Credential("ip:198.51.100.7", at: TimeSpan.FromHours(1))
        );
        Assert.Equal(8, writer.Signals.Count);
    }

    [Fact]
    public void EveryLoginAttemptOfADecoyStillSignals()
    {
        var writer = new RecordingSignalWriter();
        DecoyAttemptObserver observer = Observer(writer);
        var attempt = new AuthenticationAttempt(
            AuthenticationAttemptMethod.Password,
            AuthenticationAttemptOutcome.Rejected,
            DetectionTestTime.Start
        )
        {
            Decoy = true,
            DecoyEntryId = Entry.Id,
            NetworkPartition = "ip:198.51.100.7",
        };

        observer.OnAttempt(attempt);
        observer.OnAttempt(attempt);

        Assert.Equal(2, writer.Signals.Count);
    }

    [Fact]
    public void AnApiCredentialSignalAFullQueueRefusedIsRaisedByTheNextHit()
    {
        var writer = new RecordingSignalWriter { Full = true };
        DecoyAttemptObserver observer = Observer(writer);

        observer.OnAttempt(Credential("ip:198.51.100.7"));
        Assert.Empty(writer.Signals);
        writer.Full = false;
        observer.OnAttempt(Credential("ip:198.51.100.7"));
        observer.OnAttempt(Credential("ip:198.51.100.7"));

        Assert.Single(writer.Signals);
    }

    // Drill runs reuse their decoys: every run raises its signal, and none
    // hides a hit outside a run.
    [Fact]
    public void ADrillRunNeitherMeetsNorSpendsTheApiCredentialLimit()
    {
        var writer = new RecordingSignalWriter();
        DecoyAttemptObserver observer = Observer(new DrillSignalWriter(writer));

        for (int index = 0; index < 2; index++)
        {
            using (DrillRunScope.Begin(Guid.NewGuid()))
            {
                observer.OnAttempt(Credential("ip:198.51.100.7"));
            }
        }
        observer.OnAttempt(Credential("ip:198.51.100.7"));
        observer.OnAttempt(Credential("ip:198.51.100.7"));

        Assert.Equal(
            [true, true, false],
            writer.Signals.Select(signal => signal.Drill)
        );
    }

    [Fact]
    public void AQueuedSignalWithAnInvalidRuleLeavesTheQueueAndIsDropped()
    {
        SecuritySignalWriter queue = Queue();

        Assert.True(
            queue.TryWriteRaw(
                new RawSignal(
                    "Bad Rule",
                    SecuritySeverity.High,
                    DetectionTestTime.Start
                )
            )
        );
        Assert.False(
            queue.TryWriteRaw(
                new RawSignal(
                    SecurityRules.DecoyLoginAttempt,
                    (SecuritySeverity)99,
                    DetectionTestTime.Start
                )
            )
        );
        List<SecuritySignal> drained = [];

        Assert.Equal(1, queue.Drain(drained, 10));
        Assert.Empty(drained);
        Assert.Equal(0, queue.Pending);
    }

    [Fact]
    public void IgnoresAttemptsThatAreNotDecoyMatchesAndUnknownMethods()
    {
        var writer = new RecordingSignalWriter();
        DecoyAttemptObserver observer = Observer(writer);

        observer.OnAttempt(
            new(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.ProofVerified,
                DetectionTestTime.Start
            )
            {
                Subject = Subject,
            }
        );
        observer.OnAttempt(
            new(
                (AuthenticationAttemptMethod)99,
                AuthenticationAttemptOutcome.Rejected,
                DetectionTestTime.Start
            )
            {
                Decoy = true,
                DecoyEntryId = Entry.Id,
            }
        );

        Assert.Empty(writer.Signals);
    }

    [Fact]
    public void AFullQueueDropsAndCountsWithoutBlockingOrThrowing()
    {
        var writer = new RecordingSignalWriter { Full = true };
        DecoyAttemptObserver observer = Observer(writer);

        observer.OnAttempt(
            new(
                AuthenticationAttemptMethod.SessionStart,
                AuthenticationAttemptOutcome.ProofVerified,
                DetectionTestTime.Start
            )
            {
                Subject = Subject,
                Decoy = true,
                DecoyEntryId = Entry.Id,
            }
        );

        Assert.Empty(writer.Signals);
        Assert.Equal(1, writer.Dropped);
    }

    [Fact]
    public void NeverThrowsIntoTheLoginPath()
    {
        var observer = new DecoyAttemptObserver(
            new ThrowingWriter(),
            _ => throw new InvalidOperationException("Catalog failure."),
            () => throw new InvalidOperationException("Options failure.")
        );

        observer.OnAttempt(
            new(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.Rejected,
                DetectionTestTime.Start
            )
            {
                Decoy = true,
                DecoyEntryId = Entry.Id,
            }
        );
        new DecoyAttemptObserver(
            new ThrowingWriter(),
            _ => Entry,
            () => "cloud"
        ).OnAttempt(
            new(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.Rejected,
                DetectionTestTime.Start
            )
            {
                Subject = new("cloud", Guid.Empty),
                Decoy = true,
                DecoyEntryId = Entry.Id,
            }
        );
        Assert.Equal("[decoy attempt observer]", observer.ToString());
    }

    // The spec table, written out rather than computed by the observer.
    private static (string, SecuritySeverity) Expected(
        AuthenticationAttemptMethod method,
        AuthenticationAttemptOutcome outcome,
        bool subject,
        bool matched
    )
    {
        bool verified = outcome == AuthenticationAttemptOutcome.ProofVerified;
        return method switch
        {
            AuthenticationAttemptMethod.Password => verified
                ? ("decoy.login.verified", SecuritySeverity.Critical)
                : ("decoy.login.attempt", SecuritySeverity.High),
            AuthenticationAttemptMethod.SecondFactor => (
                "decoy.second-factor.attempt",
                SecuritySeverity.Critical
            ),
            AuthenticationAttemptMethod.EmailLinkRequest => (
                "decoy.email-link.request",
                SecuritySeverity.High
            ),
            AuthenticationAttemptMethod.EmailLinkComplete => (
                "decoy.email-link.redeemed",
                SecuritySeverity.Critical
            ),
            AuthenticationAttemptMethod.ResetRequest => (
                "decoy.reset.request",
                SecuritySeverity.High
            ),
            AuthenticationAttemptMethod.StaffReset => (
                "decoy.staff.reset",
                SecuritySeverity.High
            ),
            AuthenticationAttemptMethod.Impersonation => (
                "decoy.staff.impersonation",
                SecuritySeverity.High
            ),
            AuthenticationAttemptMethod.ExternalProvider => subject
                ? ("decoy.oidc.resolved", SecuritySeverity.High)
                : ("decoy.oidc.email", SecuritySeverity.Medium),
            AuthenticationAttemptMethod.Passkey => (
                "decoy.passkey.resolved",
                SecuritySeverity.Critical
            ),
            AuthenticationAttemptMethod.ApiCredential => matched
                ? ("decoy.credential.presented", SecuritySeverity.Critical)
                : ("decoy.credential.presented", SecuritySeverity.High),
            AuthenticationAttemptMethod.SessionStart => verified
                ? ("decoy.session.refused", SecuritySeverity.Critical)
                : ("decoy.session.probe", SecuritySeverity.High),
            AuthenticationAttemptMethod.ResetComplete => (
                "decoy.reset.redeemed",
                SecuritySeverity.Critical
            ),
            _ => throw new ArgumentOutOfRangeException(nameof(method)),
        };
    }

    private static AuthenticationAttempt Credential(
        string? network,
        bool matched = false,
        Guid? entry = null,
        TimeSpan at = default
    ) =>
        new(
            AuthenticationAttemptMethod.ApiCredential,
            matched
                ? AuthenticationAttemptOutcome.ProofVerified
                : AuthenticationAttemptOutcome.Rejected,
            DetectionTestTime.Start + at
        )
        {
            Decoy = true,
            DecoyEntryId = entry ?? Entry.Id,
            SecretMatched = matched,
            NetworkPartition = network,
        };

    private static DecoyAttemptObserver Observer(
        ISecuritySignalWriter writer,
        bool drill = false
    ) =>
        new(
            writer,
            id => id == Entry.Id ? Entry with { Drill = drill } : null,
            () => "cloud"
        );

    private static SecuritySignalWriter Queue() =>
        new(
            Microsoft.Extensions.Options.Options.Create(
                new DetectionOptions { Key = DetectionTestTime.Key(20) }
            )
        );

    private sealed class ThrowingWriter : ISecuritySignalWriter
    {
        public bool TryWrite(SecuritySignal signal) =>
            throw new InvalidOperationException("Writer failure.");
    }
}

// A detection context whose model lacks the registry table.
internal sealed class NoRegistryContext(
    DbContextOptions<NoRegistryContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
}

internal sealed class NoRegistryContextFactory
    : IDbContextFactory<NoRegistryContext>
{
    public NoRegistryContext CreateDbContext() =>
        new(
            new DbContextOptionsBuilder<NoRegistryContext>()
                .UseSqlite("Data Source=:memory:")
                .Options
        );
}
