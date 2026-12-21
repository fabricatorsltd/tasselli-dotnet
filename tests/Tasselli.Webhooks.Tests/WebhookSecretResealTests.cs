using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Security.DataProtection;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookSecretResealTests
{
    [Fact]
    public Task ARotationDuringTheResealKeepsItsSecretAndTheExpiryItSet() =>
        RotationRaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerARotationDuringTheResealKeepsItsSecretAndTheExpiryItSet() =>
        RotationRaceAsync(true);

    [Fact]
    public Task AnExpiryDuringTheResealStays() => ExpiryRaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAnExpiryDuringTheResealStays() => ExpiryRaceAsync(true);

    [Fact]
    public Task ADeleteDuringTheResealBringsNothingBack() =>
        DeleteRaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerADeleteDuringTheResealBringsNothingBack() =>
        DeleteRaceAsync(true);

    [Fact]
    public Task ASecondResealDuringTheFirstIsNotOverwritten() =>
        ResealRaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerASecondResealDuringTheFirstIsNotOverwritten() =>
        ResealRaceAsync(true);

    [Fact]
    public Task ParallelSecretChangesAndResealsAllHold() =>
        ParallelAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerParallelSecretChangesAndResealsAllHold() =>
        ParallelAsync(true);

    [Fact]
    public async Task TheSignatureIsTheSameAndTheOldKeyIsNoLongerNeeded()
    {
        var keys = new KeyedProtector();
        await using WebhookStoreFixture fixture = await FixtureAsync(keys);
        (WebhookSubscription subscription, _) = await CreateAsync(fixture);
        await RotateAsync(fixture, subscription.Id);
        await fixture.PublishAsync();
        await fixture.PassAsync();

        keys.Current = "new";
        WebhookSecretReseal done = await ResealAsync(fixture);
        keys.Readable = ["new"];
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        await Service(fixture).RedeliverAsync("tenant", delivery.Id, default);
        await fixture.PassAsync();

        Assert.Equal(new WebhookSecretReseal(2, 0), done);
        // The clock stands still, so id, timestamp and body are the same.
        string[] signatures =
        [
            .. fixture.Receiver.Requests.Select(request =>
                request.Headers["webhook-signature"]
            ),
        ];
        Assert.Equal(2, signatures.Length);
        Assert.Equal(2, signatures[0].Split(' ').Length);
        Assert.Equal(signatures[0], signatures[1]);
    }

    [Fact]
    public async Task ASecretThatDoesNotOpenIsLeftAndCountedAndTheOthersGoOn()
    {
        var keys = new KeyedProtector { Current = "lost" };
        await using WebhookStoreFixture fixture = await FixtureAsync(keys);
        (WebhookSubscription first, _) = await CreateAsync(fixture);
        keys.Current = "old";
        await RotateAsync(fixture, first.Id);
        (WebhookSubscription second, _) = await CreateAsync(fixture);
        (WebhookSubscription third, _) = await CreateAsync(fixture);
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSecretRecord>()
                .Where(row => row.SubscriptionId == third.Id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Protected, "")
                );
        }
        Dictionary<Guid, string> before = await SealedAsync(fixture);

        keys.Current = "new";
        keys.Readable = ["old", "new"];
        WebhookSecretReseal done = await ResealAsync(fixture);

        Assert.Equal(new WebhookSecretReseal(2, 2), done);
        Dictionary<Guid, string> after = await SealedAsync(fixture);
        Assert.Equal(before.Keys.Order(), after.Keys.Order());
        foreach ((Guid id, string value) in before)
        {
            if (value.StartsWith("old:", StringComparison.Ordinal))
            {
                Assert.StartsWith("new:", after[id], StringComparison.Ordinal);
            }
            else
            {
                Assert.Equal(value, after[id]);
            }
        }
        Assert.NotEqual(first.Id, second.Id);
    }

    [Fact]
    public async Task AFailureOfTheProtectorFailsTheCallAndTheNextOneFinishes()
    {
        var keys = new KeyedProtector();
        await using WebhookStoreFixture fixture = await FixtureAsync(keys);
        for (int count = 0; count < 3; count++)
        {
            await CreateAsync(fixture);
        }
        keys.Current = "new";
        keys.FailAfter = 2;

        await Assert.ThrowsAsync<TimeoutException>(() => ResealAsync(fixture));

        Dictionary<Guid, string> half = await SealedAsync(fixture);
        Assert.Equal(2, half.Values.Count(IsNew));

        keys.FailAfter = null;
        Assert.Equal(new WebhookSecretReseal(3, 0), await ResealAsync(fixture));
        Assert.All((await SealedAsync(fixture)).Values, value =>
            Assert.True(IsNew(value))
        );
    }

    // Data Protection wraps the failure of its key store in a
    // CryptographicException, the type of a value that does not open.
    [Fact]
    public async Task AnUnreachableKeyStoreIsNotAnUnreadableSecret()
    {
        var store = new KeyStore();
        var protector = new Replaceable(DataProtection(store));
        await using WebhookStoreFixture fixture = await FixtureAsync(protector);
        await CreateAsync(fixture);
        Dictionary<Guid, string> before = await SealedAsync(fixture);

        protector.Inner = DataProtection(store);
        store.Down = true;
        CryptographicException error =
            await Assert.ThrowsAsync<CryptographicException>(() =>
                ResealAsync(fixture)
            );
        Assert.IsType<TransientDbException>(error.GetBaseException());
        Assert.Equal(before, await SealedAsync(fixture));

        store.Down = false;
        protector.Inner = DataProtection(store);
        Assert.Equal(new WebhookSecretReseal(1, 0), await ResealAsync(fixture));
        Assert.NotEqual(before, await SealedAsync(fixture));
    }

    [Fact]
    public async Task EveryDamagedDataProtectionValueCountsAsUnreadable()
    {
        await using WebhookStoreFixture fixture = await FixtureAsync(
            new Replaceable(DataProtection(new KeyStore()))
        );
        await CreateAsync(fixture);
        (Guid id, string value) = Assert.Single(await SealedAsync(fixture));
        string[] damaged =
        [
            .. Enumerable.Range(0, value.Length).Select(size => value[..size]),
            "not base64 !",
            value + "AAAA",
            value[..^8] + "AAAAAAAA",
            // Sealed under a key this ring does not hold.
            DataProtection(new KeyStore())
                .Protect(new SecretProtectionScope("webhooks", ["x"]), "x"),
        ];
        foreach (string item in damaged)
        {
            await using (
                WebhookStoreFixture.WebhookContext context = fixture.Open()
            )
            {
                await context
                    .Set<WebhookSecretRecord>()
                    .ExecuteUpdateAsync(update =>
                        update.SetProperty(row => row.Protected, item)
                    );
            }
            Assert.Equal(
                new WebhookSecretReseal(0, 1),
                await ResealAsync(fixture)
            );
            Assert.Equal(item, (await SealedAsync(fixture))[id]);
        }
    }

    [Fact]
    public async Task OtherScopesAreUntouchedAndEachDatabaseKeepsItsOwnBinding()
    {
        var keys = new KeyedProtector();
        await using WebhookStoreFixture fixture = await FixtureAsync(
            keys,
            databases: 2
        );
        await CreateAsync(fixture);
        await CreateAsync(fixture, "other");
        await CreateAsync(fixture, "b/one");
        keys.Current = "new";

        Assert.Equal(new WebhookSecretReseal(1, 0), await ResealAsync(fixture));
        Assert.Equal(1, (await SealedAsync(fixture)).Values.Count(IsNew));
        Assert.Equal(
            1,
            (await SealedAsync(fixture, "tenant")).Values.Count(IsNew)
        );
        Assert.Equal(
            0,
            (await SealedAsync(fixture, database: 1)).Values.Count(IsNew)
        );

        // The double binds the database index, as the real protector does.
        Assert.Equal(
            new WebhookSecretReseal(1, 0),
            await ResealAsync(fixture, "b/one")
        );
        Assert.Equal(
            1,
            (await SealedAsync(fixture, database: 1)).Values.Count(IsNew)
        );
        Assert.Equal(1, (await SealedAsync(fixture)).Values.Count(IsNew));

        Assert.Equal(
            new WebhookSecretReseal(0, 0),
            await ResealAsync(fixture, "empty")
        );
        foreach (string unknown in new[] { "missing/x", "" })
        {
            WebhookException error = await Assert.ThrowsAsync<WebhookException>(
                () =>
                    ResealAsync(fixture, unknown)
            );
            Assert.Equal(WebhookErrors.NotFound, error.Code);
        }
    }

    [Fact]
    public async Task AnExpiredSecretIsLeftAndADisabledSubscriptionIsNot()
    {
        var keys = new KeyedProtector();
        await using WebhookStoreFixture fixture = await FixtureAsync(keys);
        (WebhookSubscription subscription, WebhookSecretIssued expired) =
            await CreateAsync(fixture);
        await RotateAsync(fixture, subscription.Id, TimeSpan.Zero);
        WebhookSubscription disabled = await Service(fixture)
            .SetEnabledAsync(
                "tenant",
                subscription.Id,
                false,
                subscription.Version,
                default
            );
        keys.Current = "new";

        Assert.Equal(new WebhookSecretReseal(1, 0), await ResealAsync(fixture));
        Dictionary<Guid, string> after = await SealedAsync(fixture);
        Assert.Equal(2, after.Count);
        Assert.False(IsNew(after[expired.SecretId]));
        Assert.Equal(1, after.Values.Count(IsNew));
        // Nothing a caller reads changed.
        Assert.Equal(
            disabled.Version,
            (await fixture.SubscriptionAsync(subscription.Id)).Version
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailedCommitRunsTheSubscriptionAgainAndCountsItOnce(
        bool afterCommit
    )
    {
        var keys = new KeyedProtector();
        var commit = new FailingCommit();
        await using WebhookStoreFixture fixture = await FixtureAsync(
            keys,
            interceptors: [commit],
            retry: true
        );
        await CreateAsync(fixture);
        await CreateAsync(fixture);
        keys.Current = "new";
        commit.Arm(afterCommit: afterCommit);

        Assert.Equal(new WebhookSecretReseal(2, 0), await ResealAsync(fixture));

        Assert.False(commit.Armed);
        Assert.All((await SealedAsync(fixture)).Values, value =>
            Assert.True(IsNew(value))
        );
    }

    [Fact]
    public async Task EachChangedSubscriptionIsAuditedWithCountsInItsTransaction()
    {
        var keys = new KeyedProtector();
        var trail = new Trail();
        await using WebhookStoreFixture fixture = await FixtureAsync(
            keys,
            services => services.AddSingleton<IAuditTrail>(trail)
        );
        (WebhookSubscription changed, _) = await CreateAsync(fixture);
        keys.Current = "lost";
        await RotateAsync(fixture, changed.Id);
        await CreateAsync(fixture);
        keys.Readable = ["old", "new"];
        keys.Current = "new";
        Dictionary<Guid, string> before = await SealedAsync(fixture);

        // A refused entry, such as one with no actor, keeps the old value.
        trail.Drafts.Clear();
        trail.Refuse = true;
        await Assert.ThrowsAsync<AuditException>(() => ResealAsync(fixture));
        Assert.Equal(before, await SealedAsync(fixture));

        trail.Refuse = false;
        Assert.Equal(new WebhookSecretReseal(1, 2), await ResealAsync(fixture));
        // The subscription with nothing resealed changed nothing.
        AuditEntryDraft draft = Assert.Single(trail.Drafts);
        Assert.Equal("webhooks.secrets-resealed", draft.Reason?.Code);
        Assert.Equal(changed.Id.ToString("D"), draft.EntityKey);
        Assert.Equal(AuditAction.Modified, draft.Action);
        Assert.Equal(
            ["resealed=1", "unreadable=1"],
            draft.Changes.Select(change => change.Name + "=" + change.NewValue)
        );
    }

    [Fact]
    public async Task NoSecretOrSealedValueReachesTheOutput()
    {
        var keys = new KeyedProtector { Current = "lost" };
        var trail = new Trail();
        using var logs = new Logs();
        await using WebhookStoreFixture fixture = await FixtureAsync(
            keys,
            services =>
            {
                services.AddSingleton<IAuditTrail>(trail);
                services.AddSingleton<ILoggerProvider>(logs);
            }
        );
        (WebhookSubscription subscription, WebhookSecretIssued first) =
            await CreateAsync(fixture);
        keys.Current = "old";
        WebhookSecretIssued second = await RotateAsync(
            fixture,
            subscription.Id
        );
        string[] sealedBefore = [.. (await SealedAsync(fixture)).Values];
        keys.Current = "new";
        keys.Readable = ["old", "new"];

        WebhookSecretReseal done = await ResealAsync(fixture);
        keys.FailAfter = 0;
        Exception failure = await Assert.ThrowsAsync<TimeoutException>(() =>
            ResealAsync(fixture)
        );

        Assert.Equal(new WebhookSecretReseal(1, 1), done);
        Assert.Contains(logs.Lines, line =>
            line.Contains(
                first.SecretId.ToString("D"),
                StringComparison.Ordinal
            )
        );
        string output = string.Join(
            '\n',
            [
                done.ToString(),
                failure.ToString(),
                .. logs.Lines,
                .. trail.Drafts.SelectMany(draft =>
                    draft
                        .Changes.Select(change =>
                            change.Name + change.OldValue + change.NewValue
                        )
                        .Append(draft.EntityKey + draft.Reason)
                ),
            ]
        );
        string[] hidden =
        [
            first.Secret,
            second.Secret,
            .. sealedBefore,
            .. (await SealedAsync(fixture)).Values,
            // The message of the double's refusal names its key.
            "key lost",
        ];
        Assert.All(hidden, value =>
            Assert.DoesNotContain(value, output, StringComparison.Ordinal)
        );
    }

    private static async Task RotationRaceAsync(bool server)
    {
        var keys = new KeyedProtector();
        await using WebhookStoreFixture fixture = await FixtureAsync(
            keys,
            server: server
        );
        (WebhookSubscription subscription, WebhookSecretIssued first) =
            await CreateAsync(fixture);
        WebhookSecretIssued? second = null;
        keys.Current = "new";
        keys.OnProtect = async () =>
            second = await RotateAsync(fixture, subscription.Id);

        Assert.Equal(new WebhookSecretReseal(1, 0), await ResealAsync(fixture));

        WebhookSecretRecord[] rows = await RowsAsync(fixture);
        Assert.Equal(2, rows.Length);
        Assert.All(rows, row => Assert.True(IsNew(row.Protected)));
        Assert.Equal(
            fixture.Clock.GetUtcNow().AddHours(24).UtcTicks,
            rows.Single(row => row.Id == first.SecretId).ExpiresUtcTicks
        );
        Assert.Null(
            rows.Single(row => row.Id == second!.SecretId).ExpiresUtcTicks
        );
        Assert.Equal(first.Secret, Open(fixture, rows, first.SecretId));
        Assert.Equal(second!.Secret, Open(fixture, rows, second.SecretId));
    }

    private static async Task ExpiryRaceAsync(bool server)
    {
        var keys = new KeyedProtector();
        await using WebhookStoreFixture fixture = await FixtureAsync(
            keys,
            server: server
        );
        (WebhookSubscription subscription, WebhookSecretIssued first) =
            await CreateAsync(fixture);
        await RotateAsync(fixture, subscription.Id);
        keys.Current = "new";
        keys.OnProtect = () =>
            Service(fixture)
                .ExpireSecretAsync(
                    "tenant",
                    subscription.Id,
                    first.SecretId,
                    default
                );

        await ResealAsync(fixture);

        WebhookSecretRecord[] rows = await RowsAsync(fixture);
        Assert.Equal(2, rows.Length);
        Assert.Equal(
            fixture.Clock.GetUtcNow().UtcTicks,
            rows.Single(row => row.Id == first.SecretId).ExpiresUtcTicks
        );
        Assert.True(
            IsNew(rows.Single(row => row.Id != first.SecretId).Protected)
        );
    }

    private static async Task DeleteRaceAsync(bool server)
    {
        var keys = new KeyedProtector();
        await using WebhookStoreFixture fixture = await FixtureAsync(
            keys,
            server: server
        );
        (WebhookSubscription first, _) = await CreateAsync(fixture);
        (WebhookSubscription second, _) = await CreateAsync(fixture);
        keys.Current = "new";
        // The first subscription the reseal seals is the one deleted.
        keys.OnProtect = () =>
            Service(fixture)
                .DeleteAsync(
                    "tenant",
                    Guid.Parse(keys.LastScope!.Purposes[2]),
                    default
                );

        Assert.Equal(new WebhookSecretReseal(1, 0), await ResealAsync(fixture));

        WebhookSecretRecord row = Assert.Single(await RowsAsync(fixture));
        Assert.True(IsNew(row.Protected));
        Assert.Contains(row.SubscriptionId, new[] { first.Id, second.Id });
        Assert.Equal(
            row.SubscriptionId,
            Assert
                .Single(await Service(fixture).ListAsync("tenant", default))
                .Id
        );
    }

    private static async Task ResealRaceAsync(bool server)
    {
        var keys = new KeyedProtector();
        await using WebhookStoreFixture fixture = await FixtureAsync(
            keys,
            server: server
        );
        (_, WebhookSecretIssued first) = await CreateAsync(fixture);
        keys.Current = "new";
        WebhookSecretReseal? inner = null;
        Dictionary<Guid, string>? kept = null;
        keys.OnProtect = async () =>
        {
            inner = await ResealAsync(fixture);
            kept = await SealedAsync(fixture);
        };

        WebhookSecretReseal outer = await ResealAsync(fixture);

        Assert.Equal(new WebhookSecretReseal(1, 0), inner);
        Assert.Equal(new WebhookSecretReseal(0, 0), outer);
        Assert.Equal(kept, await SealedAsync(fixture));
        Assert.Equal(
            first.Secret,
            Open(fixture, await RowsAsync(fixture), first.SecretId)
        );
    }

    // Real concurrency: whatever order the locks give, every call succeeds and
    // every live secret opens with the new key and its own value.
    private static async Task ParallelAsync(bool server)
    {
        var keys = new KeyedProtector();
        await using WebhookStoreFixture fixture = await FixtureAsync(
            keys,
            server: server
        );
        for (int round = 0; round < 5; round++)
        {
            keys.Current = "old";
            (WebhookSubscription kept, WebhookSecretIssued first) =
                await CreateAsync(fixture);
            WebhookSecretIssued second = await RotateAsync(fixture, kept.Id);
            (WebhookSubscription deleted, _) = await CreateAsync(fixture);
            keys.Current = "new";

            Task<WebhookSecretIssued> rotation = Task.Run(() =>
                RotateAsync(fixture, kept.Id)
            );
            await Task.WhenAll(
                Task.Run(() => ResealAsync(fixture)),
                Task.Run(() => ResealAsync(fixture)),
                rotation,
                Task.Run(() =>
                    Service(fixture)
                        .ExpireSecretAsync(
                            "tenant",
                            kept.Id,
                            first.SecretId,
                            default
                        )
                ),
                Task.Run(() =>
                    Service(fixture).DeleteAsync("tenant", deleted.Id, default)
                )
            );

            WebhookSecretIssued third = await rotation;
            WebhookSecretRecord[] rows =
            [
                .. (await RowsAsync(fixture)).Where(row =>
                    row.SubscriptionId == kept.Id
                    || row.SubscriptionId == deleted.Id
                ),
            ];
            Assert.Equal(3, rows.Length);
            Assert.Equal(
                fixture.Clock.GetUtcNow().UtcTicks,
                rows.Single(row => row.Id == first.SecretId).ExpiresUtcTicks
            );
            foreach (WebhookSecretIssued live in new[] { second, third })
            {
                Assert.True(
                    IsNew(rows.Single(row => row.Id == live.SecretId).Protected)
                );
                Assert.Equal(live.Secret, Open(fixture, rows, live.SecretId));
            }
            await Service(fixture).DeleteAsync("tenant", kept.Id, default);
        }
    }

    private static bool IsNew(string value) =>
        value.StartsWith("new:", StringComparison.Ordinal);

    private static IWebhookSubscriptions Service(WebhookStoreFixture fixture) =>
        fixture.Services.GetRequiredService<IWebhookSubscriptions>();

    private static Task<WebhookSecretReseal> ResealAsync(
        WebhookStoreFixture fixture,
        string scope = "tenant"
    ) =>
        fixture
            .Services.GetRequiredService<IWebhookSecretResealer>()
            .ResealAsync(scope, default);

    private static Task<(
        WebhookSubscription Subscription,
        WebhookSecretIssued Secret
    )> CreateAsync(WebhookStoreFixture fixture, string scope = "tenant") =>
        Service(fixture)
            .CreateAsync(
                scope,
                new WebhookSubscriptionRequest(
                    new Uri(WebhookStoreFixture.DefaultUrl),
                    []
                )
                {
                    AllTypes = true,
                },
                default
            );

    private static Task<WebhookSecretIssued> RotateAsync(
        WebhookStoreFixture fixture,
        Guid id,
        TimeSpan? overlap = null
    ) => Service(fixture).RotateSecretAsync("tenant", id, overlap, default);

    private static Task<WebhookSecretRecord[]> RowsAsync(
        WebhookStoreFixture fixture,
        short database = 0
    ) =>
        fixture.ReadAsync(
            context =>
                context
                    .Set<WebhookSecretRecord>()
                    .AsNoTracking()
                    .ToArrayAsync(),
            database
        );

    private static async Task<Dictionary<Guid, string>> SealedAsync(
        WebhookStoreFixture fixture,
        string? scope = null,
        short database = 0
    ) =>
        (await RowsAsync(fixture, database))
            .Where(row => scope is null || row.Scope == scope)
            .OrderBy(row => row.Id)
            .ToDictionary(row => row.Id, row => row.Protected);

    private static string Open(
        WebhookStoreFixture fixture,
        WebhookSecretRecord[] rows,
        Guid id
    )
    {
        WebhookSecretRecord row = rows.Single(item => item.Id == id);
        return fixture.Runtime.Secrets.Unprotect(
            WebhookProtection.Secret(
                fixture.Runtime.Options.ProtectionAuthority,
                0,
                row.SubscriptionId,
                row.Id
            ),
            row.Protected
        );
    }

    private static Task<WebhookStoreFixture> FixtureAsync(
        ISecretProtector protector,
        Action<IServiceCollection>? extra = null,
        bool server = false,
        int databases = 1,
        IInterceptor[]? interceptors = null,
        bool retry = false
    ) =>
        WebhookStoreFixture.CreateAsync(
            server,
            databases,
            extra: services =>
            {
                services.AddSingleton(protector);
                extra?.Invoke(services);
            },
            interceptors: interceptors,
            retry: retry
        );

    private static DataProtectionSecretProtector DataProtection(KeyStore store)
    {
        var services = new ServiceCollection();
        services.AddDataProtection().SetApplicationName("reseal-tests");
        services.Configure<KeyManagementOptions>(options =>
            options.XmlRepository = store
        );
        return new(
            services
                .BuildServiceProvider()
                .GetRequiredService<IDataProtectionProvider>()
        );
    }

    // Seals with the current key and opens with the readable ones, each value
    // bound to its scope. OnProtect runs once, after the reseal read its rows
    // and before it writes any.
    private sealed class KeyedProtector : ISecretProtector
    {
        private Func<Task>? _onProtect;
        private int _sealed;

        public string Current { get; set; } = "old";

        public string[] Readable { get; set; } = ["old", "new", "lost"];

        // The seals that work from now on; null for every one.
        public int? FailAfter
        {
            get;
            set
            {
                field = value;
                _sealed = 0;
            }
        }

        public Func<Task>? OnProtect
        {
            set => _onProtect = value;
        }

        public SecretProtectionScope? LastScope { get; private set; }

        public string Protect(SecretProtectionScope scope, string plaintext)
        {
            if (_sealed++ >= FailAfter)
            {
                throw new TimeoutException("The key store did not answer.");
            }
            LastScope = scope;
            if (Interlocked.Exchange(ref _onProtect, null) is { } during)
            {
                Task.Run(during).GetAwaiter().GetResult();
            }
            return Current
                + ":"
                + Convert.ToBase64String(
                    Encoding.UTF8.GetBytes(
                        Bound(scope) + "\n" + Guid.NewGuid() + "\n" + plaintext
                    )
                );
        }

        public string Unprotect(SecretProtectionScope scope, string ciphertext)
        {
            string[] parts = ciphertext.Split(':');
            if (!Readable.Contains(parts[0]))
            {
                throw new CryptographicException("No key " + parts[0] + ".");
            }
            string[] lines = Encoding
                .UTF8.GetString(Convert.FromBase64String(parts[1]))
                .Split('\n');
            return lines[0] == Bound(scope)
                ? lines[2]
                : throw new CryptographicException("Another scope.");
        }

        private static string Bound(SecretProtectionScope scope) =>
            scope.Authority + "/" + string.Join('/', scope.Purposes);
    }

    private sealed class Replaceable(ISecretProtector inner) : ISecretProtector
    {
        public ISecretProtector Inner { get; set; } = inner;

        public string Protect(SecretProtectionScope scope, string plaintext) =>
            Inner.Protect(scope, plaintext);

        public string Unprotect(
            SecretProtectionScope scope,
            string ciphertext
        ) => Inner.Unprotect(scope, ciphertext);
    }

    private sealed class KeyStore : IXmlRepository
    {
        private readonly List<XElement> _elements = [];

        public bool Down { get; set; }

        public IReadOnlyCollection<XElement> GetAllElements() =>
            Down ? throw new TransientDbException() : [.. _elements];

        public void StoreElement(XElement element, string friendlyName) =>
            _elements.Add(element);
    }

    private sealed class Trail : IAuditTrail
    {
        public bool Refuse { get; set; }

        public List<AuditEntryDraft> Drafts { get; } = [];

        public ValueTask AppendAsync(
            DbContext context,
            AuditEntryDraft draft,
            CancellationToken cancellationToken
        )
        {
            if (Refuse)
            {
                throw new AuditException(AuditErrorCodes.ActorMissing);
            }
            Drafts.Add(draft);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class Logs : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Lines { get; } = new();

        public ILogger CreateLogger(string categoryName) => this;

        public void Dispose() { }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => Lines.Enqueue(formatter(state, exception) + exception);
    }
}
