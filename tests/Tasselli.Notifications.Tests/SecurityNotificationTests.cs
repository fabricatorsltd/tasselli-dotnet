using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

public sealed class SecurityNotificationTests
{
    private static readonly TenantDatabase Database = new(0);
    private static readonly DateTimeOffset At = new(
        2026,
        12,
        3,
        7,
        0,
        0,
        TimeSpan.Zero
    );

    // One row per event of the NT 9.3 table that a SecurityEvent reports.
    public static TheoryData<SecurityEventKind, string, bool> Events =>
        new()
        {
            {
                SecurityEventKind.PasswordChanged,
                SecurityNotificationTypes.PasswordChanged,
                false
            },
            {
                SecurityEventKind.PasswordSet,
                SecurityNotificationTypes.PasswordChanged,
                false
            },
            {
                SecurityEventKind.PasswordReset,
                SecurityNotificationTypes.PasswordReset,
                false
            },
            {
                SecurityEventKind.PasswordResetIssued,
                SecurityNotificationTypes.PasswordResetIssued,
                false
            },
            {
                SecurityEventKind.FactorEnrolled,
                SecurityNotificationTypes.FactorAdded,
                true
            },
            {
                SecurityEventKind.FactorRemoved,
                SecurityNotificationTypes.FactorRemoved,
                true
            },
            {
                SecurityEventKind.RecoveryCodesRegenerated,
                SecurityNotificationTypes.RecoveryCodesRegenerated,
                false
            },
            {
                SecurityEventKind.FactorsReset,
                SecurityNotificationTypes.FactorsReset,
                false
            },
            {
                SecurityEventKind.LoginProviderUnlinked,
                SecurityNotificationTypes.LoginProviderUnlinked,
                false
            },
        };

    [Theory]
    [MemberData(nameof(Events))]
    public async Task EachSecurityEventPublishesItsMandatoryType(
        SecurityEventKind kind,
        string type,
        bool method
    )
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        fixture.Directory.Locales[Subject(1)] = "it";

        await Observer(fixture)
            .OnEventAsync(
                new(kind, Subject(1), At)
                {
                    Method = StrongAuthenticationMethods.Totp,
                },
                default
            );

        NotificationRecord row = Assert.Single(
            await Rows<NotificationRecord>(fixture)
        );
        Assert.Equal(type, row.Type);
        Assert.Equal(NotificationKeys.AccountScope, row.Scope);
        Assert.Equal(SecurityNotificationTypes.AppId, row.PublisherApp);
        Assert.Equal(InboxAudienceKind.Subject, row.AudienceKind);
        Assert.Equal(NotificationSubjects.Key(Subject(1)), row.AudienceKey);
        Assert.True(row.Mandatory);
        Assert.Null(row.ActorKey);
        Assert.Equal(method ? """{"method":2}""" : null, row.Params);
        Assert.Equal(
            [
                NotificationDeliveryChannel.Realtime,
                NotificationDeliveryChannel.Mail,
            ],
            (await Rows<NotificationDeliveryRecord>(fixture))
                .Select(delivery => delivery.Channel)
                .Order()
        );
        NotificationTextRecord[] texts = await Rows<NotificationTextRecord>(
            fixture
        );
        Assert.Equal(["en", "it"], texts.Select(text => text.Locale).Order());
        Assert.All(texts, text =>
            Assert.Equal(
                SecurityNotificationCatalog.Revision,
                text.CatalogRevision
            )
        );
        if (method)
        {
            Assert.Contains(
                "app di autenticazione",
                texts.Single(text => text.Locale == "it").Text,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task SignedInIsPublishedFromTheLoginHookInAppOnlyByDefault()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();

        await Hook(fixture).OnLoginAsync(Login(Guid.NewGuid()), default);

        NotificationRecord row = Assert.Single(
            await Rows<NotificationRecord>(fixture)
        );
        Assert.Equal(SecurityNotificationTypes.SignedIn, row.Type);
        Assert.True(row.Mandatory);
        Assert.Equal("""{"method":2}""", row.Params);
        Assert.Equal(
            NotificationDeliveryChannel.Realtime,
            Assert
                .Single(await Rows<NotificationDeliveryRecord>(fixture))
                .Channel
        );
        Assert.Equal(
            "New sign-in to your account",
            Assert.Single(await Rows<NotificationTextRecord>(fixture)).Title
        );
        Assert.Contains(
            "with a passkey.",
            Assert.Single(await Rows<NotificationTextRecord>(fixture)).Text,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheProductChoosesTheMailChannels()
    {
        await using NotificationStoreFixture withMail = await SecureAsync(
            options => options.SignedInMail = true
        );
        await Hook(withMail).OnLoginAsync(Login(Guid.NewGuid()), default);
        Assert.Equal(
            2,
            (await Rows<NotificationDeliveryRecord>(withMail)).Length
        );

        await using NotificationStoreFixture withoutMail = await SecureAsync(
            options => options.Mail = false
        );
        await Observer(withoutMail)
            .OnEventAsync(
                new(SecurityEventKind.PasswordChanged, Subject(1), At),
                default
            );
        Assert.Equal(
            NotificationDeliveryChannel.Realtime,
            Assert
                .Single(await Rows<NotificationDeliveryRecord>(withoutMail))
                .Channel
        );
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliSecurityNotifications(options =>
            {
                options.Mail = false;
                options.SignedInMail = true;
            })
        );
    }

    [Fact]
    public async Task EventsOutsideTheTableAndImpersonationLoginsPublishNothing()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        foreach (
            SecurityEventKind kind in new[]
            {
                SecurityEventKind.PasswordImportedReplace,
                SecurityEventKind.SessionAssuranceRaised,
                SecurityEventKind.ImpersonationStarted,
                SecurityEventKind.ImpersonationEnded,
            }
        )
        {
            await Observer(fixture)
                .OnEventAsync(new(kind, Subject(1), At), default);
        }
        await Hook(fixture)
            .OnLoginAsync(
                Login(Guid.NewGuid()) with
                {
                    Actor = Subject(9),
                },
                default
            );

        Assert.Empty(await Rows<NotificationRecord>(fixture));
    }

    [Fact]
    public Task AReplayedHookOrEventIsADuplicate() =>
        ReplayAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AReplayedHookOrEventIsADuplicateOnTheTestServer() =>
        ReplayAsync(server: true);

    [Fact]
    public async Task ALoginReplayedThroughTheSessionServiceNotifiesOnce()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        await using var sessions = new SessionFixture();
        await sessions.InitializeAsync();
        var flow = new LoginFlowScope();
        var service = new InteractiveSessionService(
            sessions.Base.Store,
            sessions.Principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            sessions.Base.Clock,
            fixture.Services.GetServices<IPostLoginHook>(),
            flow
        );
        SessionClient client = sessions.NewClient();
        AuthenticationTicket proof = await sessions.ProofAsync(client);
        string requestId = InteractiveSessionService.NewRequestId();
        flow.Set(LoginMethods.Password);

        SessionGrant first = await service.LoginWithInformationAsync(
            sessions.Base.Subject,
            proof.Token,
            requestId,
            client,
            null
        );
        SessionGrant replay = await service.LoginWithInformationAsync(
            sessions.Base.Subject,
            proof.Token,
            requestId,
            client,
            null
        );

        Assert.True(replay.Replayed);
        NotificationRecord row = Assert.Single(
            await Rows<NotificationRecord>(fixture)
        );
        Assert.Equal(SecurityNotificationTypes.SignedIn, row.Type);
        Assert.Equal(
            "session:" + first.Session.Id.ToString("N"),
            row.SourceKey
        );
        Assert.Equal(
            NotificationSubjects.Key(sessions.Base.Subject),
            row.AudienceKey
        );
        Assert.Equal("""{"method":1}""", row.Params);
    }

    [Fact]
    public async Task ACancelledRequestTokenStillPublishes()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        using var request = new CancellationTokenSource();
        await request.CancelAsync();

        await Hook(fixture).OnLoginAsync(Login(Guid.NewGuid()), request.Token);
        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.FactorsReset, Subject(1), At),
                request.Token
            );

        Assert.Equal(2, (await Rows<NotificationRecord>(fixture)).Length);
    }

    [Fact]
    public async Task ASlowStoreIsCutAtTheBudget()
    {
        Assert.Equal(
            TimeSpan.FromSeconds(2),
            new SecurityNotificationOptions().PublishTimeout
        );
        var slow = new SlowDirectory();
        await using NotificationStoreFixture fixture = await SecureAsync(
            // Long enough for a loaded machine to reach the directory first.
            options => options.PublishTimeout = TimeSpan.FromSeconds(2),
            services => services.AddSingleton<IInboxRecipientDirectory>(slow)
        );
        var watch = Stopwatch.StartNew();

        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.PasswordChanged, Subject(1), At),
                default
            );

        watch.Stop();
        // The directory ignores its token and holds for 30 seconds; the
        // event returns at the budget and nothing is stored.
        Assert.True(slow.Entered.IsSet);
        Assert.True(
            watch.Elapsed < TimeSpan.FromSeconds(10),
            watch.Elapsed.ToString()
        );
        Assert.Empty(await Rows<NotificationRecord>(fixture));
        slow.Release.Set();
    }

    [Fact]
    public async Task AStoreThatBlocksItsThreadCannotHoldTheLogin()
    {
        var blocking = new BlockingDirectory();
        await using NotificationStoreFixture fixture = await SecureAsync(
            options => options.PublishTimeout = TimeSpan.FromMilliseconds(200),
            services =>
                services.AddSingleton<IInboxRecipientDirectory>(blocking)
        );
        var watch = Stopwatch.StartNew();

        // The directory sleeps on the thread that calls it, before any await.
        await Hook(fixture).OnLoginAsync(Login(Guid.NewGuid()), default);

        watch.Stop();
        Assert.True(
            watch.Elapsed < TimeSpan.FromSeconds(3),
            watch.Elapsed.ToString()
        );
        Assert.True(blocking.Entered.Wait(TimeSpan.FromSeconds(10)));
        Assert.Empty(await Rows<NotificationRecord>(fixture));
    }

    [Fact]
    public Task TheSnapshotAddressIsMailedAfterAnAddressChangeAndClearedWhenDone() =>
        SnapshotAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheSnapshotAddressIsMailedAfterAnAddressChangeAndClearedWhenDoneOnTheTestServer() =>
        SnapshotAsync(server: true);

    [Fact]
    public async Task TheSnapshotAddressIsClearedWhenTheDeliveryFails()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        fixture.Directory.Addresses[Subject(1)] = "old@example.com";
        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.PasswordReset, Subject(1), At),
                default
            );
        Assert.Equal(
            "old@example.com",
            (await MailDelivery(fixture)).SnapshotAddress
        );
        await using (DbContext context = fixture.Open(0))
        {
            await context
                .Set<NotificationDeliveryRecord>()
                .Where(row => row.Channel == NotificationDeliveryChannel.Mail)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Attempts, 6)
                );
        }

        await Dispatcher(fixture).FanOutAsync(Database, default);

        NotificationDeliveryRecord delivery = await MailDelivery(fixture);
        Assert.Equal(NotificationDeliveryState.Failed, delivery.State);
        Assert.Null(delivery.SnapshotAddress);
        Assert.Empty(fixture.Outbox.Items);
    }

    [Fact]
    public async Task ASecurityNoticeWithoutASnapshotAddressIsNotMailed()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.PasswordChanged, Subject(1), At),
                default
            );
        Assert.Null((await MailDelivery(fixture)).SnapshotAddress);
        // An address that appears after the publication is not used.
        fixture.Directory.Addresses[Subject(1)] = "later@example.com";

        await DrainAsync(Dispatcher(fixture));

        Assert.Empty(fixture.Outbox.Items);
        Assert.Equal(
            NotificationRecipientState.Skipped,
            Assert
                .Single(await Rows<NotificationRecipientRecord>(fixture))
                .State
        );
        Assert.Equal(
            NotificationDeliveryState.Done,
            (await MailDelivery(fixture)).State
        );
    }

    [Fact]
    public async Task ProductTypesStoreNoSnapshotAddress()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";

        await fixture.PublishAsync(Publication("a/1", "s-1"));

        Assert.Null((await MailDelivery(fixture)).SnapshotAddress);
    }

    [Fact]
    public async Task ImpersonationTypesAreOffByDefault()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        NotificationTypeRegistry registry =
            fixture.Services.GetRequiredService<NotificationTypeRegistry>();

        Assert.Null(
            registry.Find(SecurityNotificationTypes.ImpersonationStarted)
        );
        Assert.Null(
            registry.Find(SecurityNotificationTypes.ImpersonationEnded)
        );
        Assert.False(new SecurityNotificationOptions().ImpersonationNotices);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ImpersonationTypesAreSentWhenEnabledAndMutable(bool catalog) =>
        ImpersonationAsync(server: false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ImpersonationTypesAreSentWhenEnabledAndMutableOnTheTestServer() =>
        ImpersonationAsync(server: true);

    [Fact]
    public async Task SecurityTextsAreReadWithANullTenantEvenWithATenantOverride()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        string title = SecurityNotificationTypes.TitleKey(
            SecurityNotificationTypes.PasswordChanged
        );
        fixture.CatalogTenants[NotificationKeys.AccountScope] = "acme";
        fixture.Catalog.Set(
            "acme",
            "en",
            new() { [title] = "Tenant text" },
            SecurityNotificationTypes.AppId
        );

        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.PasswordChanged, Subject(1), At),
                default
            );

        Assert.Equal(
            "Your password was changed",
            Assert.Single(await Rows<NotificationTextRecord>(fixture)).Title
        );
    }

    [Fact]
    public async Task TheOperatorBaseCatalogOverridesThePackagedTexts()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        string title = SecurityNotificationTypes.TitleKey(
            SecurityNotificationTypes.PasswordChanged
        );
        fixture.Catalog.Set(
            null,
            "en",
            new() { [title] = "Operator text" },
            SecurityNotificationTypes.AppId
        );

        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.PasswordChanged, Subject(1), At),
                default
            );

        NotificationTextRecord text = Assert.Single(
            await Rows<NotificationTextRecord>(fixture)
        );
        Assert.Equal("Operator text", text.Title);
        // The keys the operator left out keep the packaged pattern.
        Assert.StartsWith(
            "The password of your account",
            text.Text,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task APackagedTextAnswersDuringACatalogOutage()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        fixture.Catalog.Failing = true;

        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.FactorsReset, Subject(1), At),
                default
            );

        Assert.Equal(
            "Your sign-in methods were reset",
            Assert.Single(await Rows<NotificationTextRecord>(fixture)).Title
        );
    }

    [Fact]
    public async Task AHangingCatalogSourceDoesNotSpendThePublishBudget()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        fixture.Catalog.Hanging = true;
        int before = fixture.Catalog.Reads;
        var watch = Stopwatch.StartNew();

        // CatalogTimeout and PublishTimeout are both 2 seconds: waiting for
        // the source would drop the notice.
        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.FactorsReset, Subject(1), At),
                default
            );
        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.PasswordReset, Subject(1), At),
                default
            );

        watch.Stop();
        Assert.True(
            watch.Elapsed < TimeSpan.FromSeconds(2),
            watch.Elapsed.ToString()
        );
        Assert.Equal(
            ["Your password was reset", "Your sign-in methods were reset"],
            (await Rows<NotificationTextRecord>(fixture))
                .Select(text => text.Title)
                .Order(StringComparer.Ordinal)
        );
        // One read is in flight; the second notice did not start or wait on another.
        Assert.Equal(1, fixture.Catalog.Reads - before);
    }

    [Fact]
    public async Task AShortBudgetWithASlowCatalogSourceStillPublishesThePackagedText()
    {
        await using NotificationStoreFixture fixture = await SecureAsync(
            options => options.PublishTimeout = TimeSpan.FromSeconds(4)
        );
        // The source outlasts the whole budget; the catalog waits a quarter of it.
        fixture.Catalog.DelayedApp = SecurityNotificationTypes.AppId;
        fixture.Catalog.Delay = TimeSpan.FromSeconds(8);

        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.FactorsReset, Subject(1), At),
                default
            );

        Assert.Equal(
            "Your sign-in methods were reset",
            Assert.Single(await Rows<NotificationTextRecord>(fixture)).Title
        );
    }

    [Fact]
    public async Task StartChecksTheOperatorOverrideEvenFromASlowSource()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Catalog.Set(
            null,
            "en",
            new()
            {
                [
                    SecurityNotificationTypes.TitleKey(
                        SecurityNotificationTypes.PasswordChanged
                    )
                ] = "Broken {",
            },
            SecurityNotificationTypes.AppId
        );
        fixture.Catalog.DelayedApp = SecurityNotificationTypes.AppId;
        fixture.Catalog.Delay = TimeSpan.FromMilliseconds(1500);
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        // One locale, so no later check finds the override by chance.
        fixture.AddServices(builder.Services, options =>
            options.Locales = ["en"]
        );
        builder.Services.AddTasselliSecurityNotifications();
        using IHost host = builder.Build();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        Assert.Contains(
            SecurityNotificationTypes.PasswordChanged,
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task PublicationsBeyondThePendingCapAreDropped()
    {
        var gated = new GatedDirectory();
        await using NotificationStoreFixture fixture = await SecureAsync(
            options => options.PublishTimeout = TimeSpan.FromMilliseconds(100),
            services => services.AddSingleton<IInboxRecipientDirectory>(gated)
        );
        ISecurityEventObserver observer = Observer(fixture);

        int saturated = 0;
        using MeterListener listener = SaturationListener(() =>
            Interlocked.Increment(ref saturated)
        );

        // Every publication is abandoned at the budget while its store
        // still holds; the one beyond the cap never reaches the store.
        await Task.WhenAll(
            Enumerable
                .Range(0, SecurityNotificationPublisher.MaximumPending + 1)
                .Select(index =>
                    observer.OnEventAsync(
                        new(
                            SecurityEventKind.PasswordChanged,
                            Subject(1),
                            At.AddTicks(index)
                        ),
                        default
                    )
                )
        );
        // The publications run off the calling thread, so the last ones may
        // reach the store after their callers returned: wait for them.
        var reaching = Stopwatch.StartNew();
        while (
            gated.Calls < SecurityNotificationPublisher.MaximumPending
            && reaching.Elapsed < TimeSpan.FromSeconds(30)
        )
        {
            await Task.Delay(10);
        }
        Assert.Equal(SecurityNotificationPublisher.MaximumPending, gated.Calls);
        Assert.Equal(1, Volatile.Read(ref saturated));

        // Abandoned at the budget, they still hold their slots: one more is
        // dropped and never reaches the store.
        await observer.OnEventAsync(
            new(SecurityEventKind.RecoveryCodesRegenerated, Subject(1), At),
            default
        );
        Assert.Equal(SecurityNotificationPublisher.MaximumPending, gated.Calls);
        Assert.Equal(2, Volatile.Read(ref saturated));

        gated.Open();
        var watch = Stopwatch.StartNew();
        while (
            !(await Rows<NotificationRecord>(fixture)).Any(row =>
                row.Type == SecurityNotificationTypes.FactorsReset
            )
            && watch.Elapsed < TimeSpan.FromSeconds(10)
        )
        {
            await observer.OnEventAsync(
                new(SecurityEventKind.FactorsReset, Subject(1), At),
                default
            );
        }
        // The slots come back once the stores return; the abandoned
        // publications may store too, the dropped one never does.
        NotificationRecord[] stored = await Rows<NotificationRecord>(fixture);
        Assert.Contains(stored, row =>
            row.Type == SecurityNotificationTypes.FactorsReset
        );
        Assert.DoesNotContain(stored, row =>
            row.Type == SecurityNotificationTypes.RecoveryCodesRegenerated
        );
    }

    [Fact]
    public async Task MandatorySecurityMailCarriesNoUnsubscribeHeader()
    {
        await using NotificationStoreFixture fixture = await SecureAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.PasswordChanged, Subject(1), At),
                default
            );

        await DrainAsync(Dispatcher(fixture));

        MailOutboxItem item = Assert.Single(fixture.Outbox.Items);
        Assert.Null(item.ListUnsubscribe);
        Assert.Equal(
            NotificationMailTemplates.NotificationKey,
            item.TemplateKey
        );
    }

    [Fact]
    public async Task TheHostStartsWithThePackagedCatalogAndOneSharedPublisher()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.ConfigureContainer(
            new DefaultServiceProviderFactory(
                new ServiceProviderOptions
                {
                    ValidateOnBuild = true,
                    ValidateScopes = true,
                }
            )
        );
        fixture.AddServices(builder.Services);
        builder.Services.AddTasselliSecurityNotifications(options =>
            options.ImpersonationNotices = true
        );
        using IHost host = builder.Build();

        await host.StartAsync();
        try
        {
            Assert.Same(
                Assert.Single(host.Services.GetServices<IPostLoginHook>()),
                Assert.Single(
                    host.Services.GetServices<ISecurityEventObserver>()
                )
            );
        }
        finally
        {
            await host.StopAsync();
        }
        Assert.Throws<InvalidOperationException>(() =>
            builder.Services.AddTasselliSecurityNotifications()
        );
    }

    [Fact]
    public async Task StartFailsWithoutTheNotificationStore()
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddLogging();
        builder.Services.AddTasselliSecurityNotifications();
        using IHost host = builder.Build();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.StartAsync()
        );
    }

    private static async Task ReplayAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await SecureAsync(
            server: server
        );
        PostLoginContext login = Login(Guid.NewGuid());
        var changed = new SecurityEvent(
            SecurityEventKind.PasswordChanged,
            Subject(1),
            At
        );

        await Hook(fixture).OnLoginAsync(login, default);
        await Hook(fixture).OnLoginAsync(login, default);
        await Observer(fixture).OnEventAsync(changed, default);
        await Observer(fixture).OnEventAsync(changed, default);
        // Another instant is another event.
        await Observer(fixture)
            .OnEventAsync(
                changed with
                {
                    OccurredAt = At.AddTicks(1),
                },
                default
            );

        NotificationRecord[] rows = await Rows<NotificationRecord>(fixture);
        Assert.Equal(3, rows.Length);
        Assert.Single(rows, row =>
            row.SourceKey == "session:" + login.Session.Id.ToString("N")
        );
    }

    private static async Task SnapshotAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await SecureAsync(
            server: server
        );
        fixture.Directory.Addresses[Subject(1)] = "old@example.com";
        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.FactorRemoved, Subject(1), At)
                {
                    Method = StrongAuthenticationMethods.Passkey,
                },
                default
            );
        Assert.Equal(
            "old@example.com",
            (await MailDelivery(fixture)).SnapshotAddress
        );
        fixture.Directory.Addresses[Subject(1)] = "new@example.com";

        await DrainAsync(Dispatcher(fixture));

        MailOutboxItem item = Assert.Single(fixture.Outbox.Items);
        Assert.Equal("old@example.com", item.Recipient);
        NotificationDeliveryRecord delivery = await MailDelivery(fixture);
        Assert.Equal(NotificationDeliveryState.Done, delivery.State);
        Assert.Null(delivery.SnapshotAddress);
    }

    private static async Task ImpersonationAsync(
        bool server,
        bool catalog = false
    )
    {
        await using NotificationStoreFixture fixture = await SecureAsync(
            options => options.ImpersonationNotices = true,
            server: server,
            tenants: true,
            catalog: catalog
        );
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );

        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.ImpersonationStarted, Subject(1), At)
                {
                    Actor = Subject(9),
                },
                default
            );
        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.ImpersonationEnded, Subject(1), At)
                {
                    Actor = Subject(9),
                },
                default
            );
        // Two staff sessions ended by one cascade at the same instant.
        await Observer(fixture)
            .OnEventAsync(
                new(SecurityEventKind.ImpersonationEnded, Subject(1), At)
                {
                    Actor = Subject(8),
                },
                default
            );

        NotificationRecord[] rows = await Rows<NotificationRecord>(fixture);
        Assert.Equal(3, rows.Length);
        Assert.All(rows, row => Assert.False(row.Mandatory));
        Assert.Equal(
            NotificationDeliveryChannel.Realtime,
            Assert
                .Single(
                    (
                        await Rows<NotificationDeliveryRecord>(fixture)
                    ).DistinctBy(delivery => delivery.Channel)
                )
                .Channel
        );
        Assert.Equal(
            3,
            (await fixture.Inbox.ListAsync(reader, "a/1", null, 50))
                .Items
                .Length
        );

        InboxPreferences preferences = await fixture.Inbox.PreferencesAsync(
            reader,
            "a/1"
        );
        InboxTypePreference started = Assert.Single(preferences.Types, type =>
            type.Type == SecurityNotificationTypes.ImpersonationStarted
        );
        Assert.False(started.Mandatory);
        Assert.Equal(InboxSetting.On, started.InApp);
        Assert.DoesNotContain(preferences.Types, type =>
            type.Type == SecurityNotificationTypes.PasswordChanged
        );

        await fixture.Inbox.SetPreferenceAsync(
            reader,
            "a/1",
            SecurityNotificationTypes.ImpersonationEnded,
            InboxChannel.InApp,
            InboxSetting.Off
        );

        InboxPage page = await fixture.Inbox.ListAsync(reader, "a/1", null, 50);
        Assert.Equal(
            SecurityNotificationTypes.ImpersonationStarted,
            Assert.Single(page.Items).Type
        );
        Assert.Equal(
            InboxSetting.Off,
            (await fixture.Inbox.PreferencesAsync(reader, "a/1"))
                .Types.Single(type =>
                    type.Type == SecurityNotificationTypes.ImpersonationEnded
                )
                .InApp
        );
        // The setting lives in the account store, so another scope in
        // another database hides the notice too.
        ClaimsPrincipal elsewhere = fixture.Access.Reader(
            "ada",
            "b/1",
            Subject(1)
        );
        Assert.Single(
            (await fixture.Inbox.ListAsync(elsewhere, "b/1", null, 50)).Items
        );
        Assert.Equal(
            1,
            await fixture.CountAsync<NotificationPreferenceRecord>(0)
        );
        // The mandatory security types are not listed, so they cannot be set.
        NotificationException refused =
            await Assert.ThrowsAsync<NotificationException>(() =>
                fixture.Inbox.SetPreferenceAsync(
                    reader,
                    "a/1",
                    SecurityNotificationTypes.SignedIn,
                    InboxChannel.InApp,
                    InboxSetting.Off
                )
            );
        Assert.Equal(NotificationErrors.NotFound, refused.Code);
    }

    private static Task<NotificationStoreFixture> SecureAsync(
        Action<SecurityNotificationOptions>? configure = null,
        Action<IServiceCollection>? extra = null,
        bool server = false,
        bool tenants = false,
        bool catalog = false
    ) =>
        CreateAsync(
            server,
            tenants,
            extra: services =>
            {
                services.AddTasselliSecurityNotifications(configure);
                extra?.Invoke(services);
            },
            catalog: catalog
        );

    private static IPostLoginHook Hook(NotificationStoreFixture fixture) =>
        Assert.Single(fixture.Services.GetServices<IPostLoginHook>());

    private static ISecurityEventObserver Observer(
        NotificationStoreFixture fixture
    ) => Assert.Single(fixture.Services.GetServices<ISecurityEventObserver>());

    private static PostLoginContext Login(Guid session) =>
        new(
            new SessionState(
                session,
                "test-product",
                SessionProfile.Browser,
                "client",
                "binding",
                new SessionAuthentication(
                    Subject(1),
                    StrongAuthenticationMethods.Passkey,
                    AuthenticationAssurance.PhishingResistant,
                    At,
                    1,
                    1
                ),
                At,
                At.AddDays(30),
                At.AddDays(30),
                null
            ),
            LoginMethods.Passkey
        );

    private static async Task<T[]> Rows<T>(NotificationStoreFixture fixture)
        where T : class
    {
        await using DbContext context = fixture.Open(0);
        return await context.Set<T>().AsNoTracking().ToArrayAsync();
    }

    private static async Task<NotificationDeliveryRecord> MailDelivery(
        NotificationStoreFixture fixture
    ) =>
        Assert.Single(await Rows<NotificationDeliveryRecord>(fixture), row =>
            row.Channel == NotificationDeliveryChannel.Mail
        );

    private static NotificationDispatcher Dispatcher(
        NotificationStoreFixture fixture
    ) => fixture.Services.GetRequiredService<NotificationDispatcher>();

    private static async Task DrainAsync(NotificationDispatcher dispatcher)
    {
        for (int round = 0; round < 100; round++)
        {
            if (!await dispatcher.PassAsync(Database, default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The dispatcher never went idle.");
    }

    // Counts the security notifications dropped because every slot was taken.
    private static MeterListener SaturationListener(Action dropped)
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meter) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Notifications"
                    && instrument.Name
                        == "tasselli.notifications.security.failed"
                )
                {
                    meter.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (_, _, tags, _) =>
            {
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    if (tag.Key == "error" && Equals(tag.Value, "Saturated"))
                    {
                        dropped();
                    }
                }
            }
        );
        listener.Start();
        return listener;
    }

    // Holds every call, ignoring its token, until opened.
    private sealed class GatedDirectory : IInboxRecipientDirectory
    {
        private readonly TaskCompletionSource _gate = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public void Open() => _gate.TrySetResult();

        public async ValueTask<IReadOnlyList<InboxRecipient>> ResolveAsync(
            string scope,
            IReadOnlyList<AuthenticationSubject> subjects,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _calls);
            await _gate.Task.WaitAsync(
                TimeSpan.FromSeconds(30),
                CancellationToken.None
            );
            return [];
        }
    }

    // Blocks the calling thread for 5 seconds, ignoring its token.
    private sealed class BlockingDirectory : IInboxRecipientDirectory
    {
        public ManualResetEventSlim Entered { get; } = new();

        public ValueTask<IReadOnlyList<InboxRecipient>> ResolveAsync(
            string scope,
            IReadOnlyList<AuthenticationSubject> subjects,
            CancellationToken cancellationToken
        )
        {
            Entered.Set();
            Thread.Sleep(TimeSpan.FromSeconds(5));
            return ValueTask.FromResult<IReadOnlyList<InboxRecipient>>([]);
        }
    }

    // Holds every call for 30 seconds or until released, ignoring its token.
    private sealed class SlowDirectory : IInboxRecipientDirectory
    {
        public ManualResetEventSlim Entered { get; } = new();

        public ManualResetEventSlim Release { get; } = new();

        public async ValueTask<IReadOnlyList<InboxRecipient>> ResolveAsync(
            string scope,
            IReadOnlyList<AuthenticationSubject> subjects,
            CancellationToken cancellationToken
        )
        {
            Entered.Set();
            await Task.Run(() => Release.Wait(TimeSpan.FromSeconds(30)));
            return [];
        }
    }
}
