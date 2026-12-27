using System.Collections.Immutable;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The notification stage of the subject erasure (NT 4.3) on the account
// database (0) and two tenant databases (1 and 2), run through the eraser:
// a failing database leaves the run Incomplete and a rerun with the same
// ErasureId finishes it, a rerun of a finished erasure changes nothing,
// notifications the subject wrote or is mentioned in are redacted and
// kept, and a decoy run writes nothing. The rows are written through the
// notification writer and inbox, so the erasure's account key is checked
// against the key the store writes.
public sealed class NotificationErasureTests
{
    private const string Scope = "a/1";
    private const string OtherScope = "b/1";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task AFailingDatabaseLeavesTheRunIncompleteAndARerunFinishesItOnSqlite(
        bool catalog
    ) => FailingAsync(server: false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AFailingDatabaseLeavesTheRunIncompleteAndARerunFinishesItOnTheTestServer() =>
        FailingAsync(server: true);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AFailingDatabaseOfTheCatalogLeavesTheRunIncompleteOnTheTestServer() =>
        FailingAsync(server: true, catalog: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task WrittenAndMentioningNotificationsAreRedactedAndKeptOnSqlite(
        bool catalog
    ) => RedactionAsync(server: false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task WrittenAndMentioningNotificationsAreRedactedAndKeptOnTheTestServer() =>
        RedactionAsync(server: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARerunWithTheSameErasureIdChangesNothingMore(bool catalog)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        await h.SeedAsync();
        await SeedAsync(fixture, h.A, h.B);
        var id = Guid.NewGuid();
        EfNotificationErasure store = Store(fixture.Router);

        SubjectErasureReport first = await h.Eraser(stores: [store])
            .EraseAsync(Request(h) with { ErasureId = id }, default);
        string after = await SnapshotAsync(fixture);
        SubjectErasureReport second = await h.Eraser(stores: [store])
            .EraseAsync(Request(h) with { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Completed, first.Status);
        Assert.True(Notifications(first).Sum(report => report.Deleted) > 0);
        Assert.Equal(SubjectErasureStatus.Completed, second.Status);
        Assert.False(second.EventWritten);
        Assert.All(Notifications(second), report =>
        {
            Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
            Assert.Equal(0, report.Deleted + report.Redacted);
        });
        Assert.Equal(after, await SnapshotAsync(fixture));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ADecoyRunReadsEveryDatabaseAndWritesNothing(bool catalog)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        await h.SeedAsync();
        await SeedAsync(fixture, h.A, h.B);
        var decoys = new FakeDecoyCatalog();
        decoys.AddAccount(h.A, "decoy-a@example.invalid");
        var router = new FakeTenantRouter(fixture.Router);
        string before = await SnapshotAsync(fixture);

        SubjectErasureReport decoy = await h.Eraser(
                catalog: decoys,
                signals: new RecordingSignalWriter(),
                stores: [Store(router)]
            )
            .EraseAsync(
                Request(h) with
                {
                    Logins = ["decoy-a@example.invalid"],
                    ActorKeys = ["staff-ada"],
                    PreviewTexts = ["Ada"],
                },
                default
            );

        Assert.Equal(before, await SnapshotAsync(fixture));
        // Both passes open every database.
        Assert.Equal(new short[] { 0, 1, 2, 0, 1, 2 }, router.Opened);
        var empty = new AuthenticationSubject("cloud", TestUserIds.Of("empty"));
        SubjectErasureReport real = await h.Eraser(
                catalog: decoys,
                signals: new RecordingSignalWriter(),
                stores: [Store(fixture.Router)]
            )
            .EraseAsync(new(empty, "staff-1"), default);
        Assert.Equal(SubjectErasureStatus.Completed, decoy.Status);
        Assert.Equal(
            Notifications(real)
                .Select(report => (report.Store, report.Outcome)),
            Notifications(decoy)
                .Select(report => (report.Store, report.Outcome))
        );
        Assert.All(Notifications(decoy), report =>
            Assert.Equal(0, report.Deleted + report.Redacted)
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ErasingTheStaffAndTheTargetOfImpersonationNoticesOnSqlite(
        bool catalog
    ) => ImpersonationAsync(server: false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ErasingTheStaffAndTheTargetOfImpersonationNoticesOnTheTestServer() =>
        ImpersonationAsync(server: true);

    [Fact]
    public void ActorKeysCompareWithoutCaseAndAddressesAreReplaced()
    {
        Assert.True(EfNotificationErasure.Named("STAFF-ADA", ["staff-ada"]));
        Assert.False(EfNotificationErasure.Named(null, ["staff-ada"]));
        Assert.False(EfNotificationErasure.Named("staff-bob", ["staff-ada"]));
        Assert.Equal(
            "Mail erased@erased.invalid.",
            EfNotificationErasure.Redact(
                "Mail Ada@Example.com.",
                [],
                ["ada@example.com"],
                1000
            )
        );
    }

    // A product participant (stage 400) publishes to the subject during the
    // run: the second notification pass after the identity stage removes
    // it, and its count joins the first pass's entry.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheSecondPassRemovesNotificationsWrittenByALaterStage(
        bool catalog
    )
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        await h.SeedAsync();
        await SeedAsync(fixture, h.A, h.B);
        var late = new LatePublisher(fixture, h.A);

        SubjectErasureReport report = await h.Eraser(
                stores: [Store(fixture.Router)],
                participants: [late]
            )
            .EraseAsync(Request(h), default);

        Assert.Equal(1, late.Calls);
        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Equal(
            ["notifications:0", "notifications:1", "notifications:2"],
            Notifications(report).Select(item => item.Store)
        );
        string key = AuthenticationRules.SubjectKey(h.A);
        foreach (short index in new short[] { 0, 1, 2 })
        {
            Assert.Equal(0, await AddressedAsync(fixture, index, key));
        }
    }

    // The redaction save of a batch fails (a SQLite trigger refuses the
    // text update): the author and the mention stay, so the rerun finds
    // the rows and finishes them.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailedRedactionSaveKeepsTheHandlesForTheRerun(
        bool catalog
    )
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        await h.SeedAsync();
        Seeded seeded = await SeedAsync(fixture, h.A, h.B);
        string key = AuthenticationRules.SubjectKey(h.A);
        await using (DbContext context = fixture.Open(1))
        {
            await context.Database.ExecuteSqlRawAsync(
                "CREATE TRIGGER refuse_texts BEFORE UPDATE ON notification_texts BEGIN SELECT RAISE(ABORT, 'outage'); END;"
            );
        }
        var id = Guid.NewGuid();
        SubjectErasureRequest request = Request(h) with
        {
            ErasureId = id,
            PreviewTexts = ["Ada"],
        };

        SubjectErasureReport first = await h.Eraser(
                stores: [Store(fixture.Router)]
            )
            .EraseAsync(request, default);

        Assert.Equal(SubjectErasureStatus.Incomplete, first.Status);
        Assert.Equal(
            SubjectErasureOutcome.Failed,
            Notifications(first)[1].Outcome
        );
        // The subject's own notifications went before the failing save.
        Assert.Equal(0, await AddressedAsync(fixture, 1, key));
        await using (DbContext context = fixture.Open(1))
        {
            Assert.Equal(
                key,
                (
                    await context
                        .Set<NotificationRecord>()
                        .AsNoTracking()
                        .SingleAsync(row => row.Id == seeded.Written)
                ).ActorKey
            );
            Assert.Equal(
                1,
                await context
                    .Set<NotificationMentionRecord>()
                    .CountAsync(row =>
                        row.NotificationId == seeded.Mentioning
                        && row.SubjectKey == key
                    )
            );
            await context.Database.ExecuteSqlRawAsync(
                "DROP TRIGGER refuse_texts;"
            );
        }

        SubjectErasureReport retry = await h.Eraser(
                stores: [Store(fixture.Router)]
            )
            .EraseAsync(request, default);

        Assert.Equal(SubjectErasureStatus.Completed, retry.Status);
        Assert.Equal(2, Notifications(retry)[1].Redacted);
        Assert.Equal(0, await OwnRowsAsync(fixture, 1, key));
        await using (DbContext context = fixture.Open(1))
        {
            Assert.Null(
                (
                    await context
                        .Set<NotificationRecord>()
                        .AsNoTracking()
                        .SingleAsync(row => row.Id == seeded.Written)
                ).ActorKey
            );
        }
    }

    // The formatter stores a parameter without the characters nobody sees,
    // and cuts a long one.
    [Fact]
    public void ANameIsFoundInTheFormTheNotificationStoresIt()
    {
        string name = "\u0645\u06CC\u200C\u0631\u0627";
        string wide = new('n', 200);
        System.Text.RegularExpressions.Regex[] texts =
        [
            .. EfNotificationErasure
                .Stored([name, wide, "\u200C\u200Cab"])
                .Select(EfNotificationErasure.Word),
        ];

        // The last one keeps its own form only: two letters are too short.
        Assert.Equal(5, texts.Length);
        foreach (string written in new[] { name, wide })
        {
            string stored = InboxText.CleanValue(written);
            Assert.NotEqual(written, stored);
            Assert.DoesNotContain(
                stored,
                EfNotificationErasure.Redact(stored + " wrote", texts, [], 160),
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public void RedactionKeepsTheTextWithinItsColumn()
    {
        System.Text.RegularExpressions.Regex[] texts =
        [
            EfNotificationErasure.Word("Ada"),
        ];
        string title = string.Concat(Enumerable.Repeat("Ada ", 40));

        string redacted = EfNotificationErasure.Redact(title, texts, [], 160);

        Assert.Equal(160, redacted.Length);
        Assert.DoesNotContain("Ada", redacted, StringComparison.Ordinal);
        Assert.Equal(
            159,
            EfNotificationErasure
                .Redact(new string('x', 159) + "\U0001F600", [], [], 160)
                .Length
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EachDatabaseIsErasedInItsFrameASuspendedOneIncluded(
        bool catalog
    )
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        await h.SeedAsync();
        await SeedAsync(fixture, h.A, h.B);
        FakeTenantRouter router = fixture.Router;
        await fixture.SuspendAsync(2);
        await fixture.BreakAsync(1);
        router.Openings.Clear();

        SubjectErasureReport report = await h.Eraser(stores: [Store(router)])
            .EraseAsync(Request(h), default);

        Assert.Equal(
            [
                ("notifications:0", SubjectErasureOutcome.Done),
                ("notifications:1", SubjectErasureOutcome.Failed),
                ("notifications:2", SubjectErasureOutcome.Done),
            ],
            Notifications(report).Select(item => (item.Store, item.Outcome))
        );
        Assert.Equal<short>([0, 2], router.Opened.Distinct().Order());
        Assert.All(router.Openings, opening =>
            Assert.Equal(
                opening.Index == 0 ? null : opening.Index,
                opening.Frame
            )
        );
        string key = AuthenticationRules.SubjectKey(h.A);
        Assert.Equal(1, await AddressedAsync(fixture, 1, key));
        Assert.Equal(0, await AddressedAsync(fixture, 2, key));
    }

    [Fact]
    public async Task AnErasureDuringACatalogOutageFailsAndARerunFinishesIt()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: true
        );
        await h.SeedAsync();
        await SeedAsync(fixture, h.A, h.B);
        var id = Guid.NewGuid();
        string key = AuthenticationRules.SubjectKey(h.A);
        fixture.Tenancy!.Unreachable = true;

        SubjectErasureReport first = await h.Eraser(
                stores: [Store(fixture.Router)]
            )
            .EraseAsync(Request(h) with { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Incomplete, first.Status);
        Assert.Equal(1, await AddressedAsync(fixture, 1, key));

        fixture.Tenancy.Unreachable = false;
        SubjectErasureReport retry = await h.Eraser(
                stores: [Store(fixture.Router)]
            )
            .EraseAsync(Request(h) with { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Completed, retry.Status);
        foreach (short index in new short[] { 0, 1, 2 })
        {
            Assert.Equal(0, await AddressedAsync(fixture, index, key));
        }
    }

    private static async Task FailingAsync(bool server, bool catalog = false)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(server);
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true,
            catalog: catalog
        );
        await h.SeedAsync();
        await SeedAsync(fixture, h.A, h.B);
        var router = new FakeTenantRouter(fixture.Router);
        router.Broken.Add(1);
        var id = Guid.NewGuid();

        SubjectErasureReport first = await h.Eraser(stores: [Store(router)])
            .EraseAsync(Request(h) with { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Incomplete, first.Status);
        Assert.True(first.EventWritten);
        Assert.Equal(
            [
                ("notifications:0", SubjectErasureOutcome.Done),
                ("notifications:1", SubjectErasureOutcome.Failed),
                ("notifications:2", SubjectErasureOutcome.Done),
            ],
            Notifications(first)
                .Select(report => (report.Store, report.Outcome))
        );
        Assert.Equal(
            SubjectErasureErrors.ParticipantFailed,
            Notifications(first)[1].ErrorCode
        );
        string key = AuthenticationRules.SubjectKey(h.A);
        Assert.Equal(0, await AddressedAsync(fixture, 0, key));
        Assert.Equal(1, await AddressedAsync(fixture, 1, key));
        Assert.Equal(0, await AddressedAsync(fixture, 2, key));

        router.Broken.Clear();
        SubjectErasureReport retry = await h.Eraser(stores: [Store(router)])
            .EraseAsync(Request(h) with { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Completed, retry.Status);
        Assert.False(retry.EventWritten);
        Assert.True(Notifications(retry)[1].Deleted > 0);
        foreach (short index in new short[] { 0, 1, 2 })
        {
            Assert.Equal(0, await AddressedAsync(fixture, index, key));
            Assert.Equal(0, await OwnRowsAsync(fixture, index, key));
        }
        string other = AuthenticationRules.SubjectKey(h.B);
        Assert.Equal(4, await AddressedAsync(fixture, 1, other));
        Assert.True(await OwnRowsAsync(fixture, 1, other) > 0);
    }

    private static async Task RedactionAsync(bool server, bool catalog = false)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(server);
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true,
            catalog: catalog
        );
        await h.SeedAsync();
        Seeded seeded = await SeedAsync(fixture, h.A, h.B);
        string key = AuthenticationRules.SubjectKey(h.A);
        // A staff actor key of the subject, and a title at its 160
        // character limit that grows when each name is masked.
        string longTitle = string.Concat(Enumerable.Repeat("Ada ", 40));
        await using (DbContext context = fixture.Open(1))
        {
            NotificationRecord staff = await context
                .Set<NotificationRecord>()
                .SingleAsync(row => row.Id == seeded.Staff);
            staff.ActorKey = "Staff-Ada";
            NotificationTextRecord text = await context
                .Set<NotificationTextRecord>()
                .SingleAsync(row =>
                    row.NotificationId == seeded.Written && row.Locale == "en"
                );
            text.Title = longTitle;
            text.Text = "Write to ADA@EXAMPLE.COM today.";
            await context.SaveChangesAsync();
        }
        // A security notification to the other subject that names the
        // subject as staff in its source key (impersonation), and an address
        // snapshot of the subject on a delivery it does not own.
        InboxPublishResult impersonated = await fixture
            .Services.GetRequiredService<ITasselliInboxPublisher>()
            .PublishTasselliAndSaveAsync(
                Publication(
                    NotificationKeys.AccountScope,
                    "impersonation:" + key,
                    InboxAudience.ForSubject(h.B),
                    SecurityType
                ) with
                {
                    PublisherApp = "tasselli",
                    Params = default,
                },
                default
            );
        var snapshot = Guid.NewGuid();
        await using (DbContext context = fixture.Open(1))
        {
            context.Add(
                new NotificationDeliveryRecord
                {
                    Id = snapshot,
                    NotificationId = seeded.Group,
                    Channel = NotificationDeliveryChannel.Mail,
                    State = NotificationDeliveryState.Pending,
                    DueUtcTicks = fixture.Clock.GetUtcNow().UtcTicks,
                    SnapshotAddress = "ada@example.com",
                }
            );
            await context.SaveChangesAsync();
        }
        string group = await RowAsync(fixture, 1, seeded.Group);

        SubjectErasureReport report = await h.Eraser(
                stores: [Store(fixture.Router)]
            )
            .EraseAsync(
                Request(h) with
                {
                    ActorKeys = ["Staff-Ada"],
                    PreviewTexts = ["Ada"],
                    MailAddresses = ["ada@example.com"],
                },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Equal(4, Notifications(report)[1].Redacted);
        Assert.Equal(1, Notifications(report)[0].Redacted);
        await using (DbContext context = fixture.Open(0))
        {
            NotificationRecord row = await context
                .Set<NotificationRecord>()
                .AsNoTracking()
                .SingleAsync(item => item.Id == impersonated.NotificationId);
            Assert.DoesNotContain(key, row.SourceKey, StringComparison.Ordinal);
            Assert.StartsWith(
                "impersonation:erased-",
                row.SourceKey,
                StringComparison.Ordinal
            );
        }
        await using (DbContext context = fixture.Open(1))
        {
            Assert.Null(
                (
                    await context
                        .Set<NotificationDeliveryRecord>()
                        .AsNoTracking()
                        .SingleAsync(row => row.Id == snapshot)
                ).SnapshotAddress
            );
        }
        await using (DbContext context = fixture.Open(1))
        {
            foreach (
                Guid id in new[]
                {
                    seeded.Written,
                    seeded.Mentioning,
                    seeded.Staff,
                }
            )
            {
                NotificationRecord row = await context
                    .Set<NotificationRecord>()
                    .AsNoTracking()
                    .SingleAsync(item => item.Id == id);
                Assert.Null(row.ActorKey);
                Assert.Equal("{}", row.Params);
                NotificationTextRecord[] texts = await context
                    .Set<NotificationTextRecord>()
                    .AsNoTracking()
                    .Where(item => item.NotificationId == id)
                    .ToArrayAsync();
                Assert.NotEmpty(texts);
                Assert.All(texts, text =>
                {
                    Assert.DoesNotContain(
                        "Ada",
                        text.Title + text.Text,
                        StringComparison.Ordinal
                    );
                    Assert.Contains("[redacted]", text.Title + text.Text);
                });
            }
            NotificationTextRecord grown = await context
                .Set<NotificationTextRecord>()
                .AsNoTracking()
                .SingleAsync(row =>
                    row.NotificationId == seeded.Written && row.Locale == "en"
                );
            Assert.Equal(
                NotificationKeys.MaximumTitleLength,
                grown.Title.Length
            );
            Assert.Equal(
                0,
                await context
                    .Set<NotificationMentionRecord>()
                    .CountAsync(row => row.SubjectKey == key)
            );
            Assert.Equal(
                1,
                await context
                    .Set<NotificationMentionRecord>()
                    .CountAsync(row => row.NotificationId == seeded.Mentioning)
            );
        }
        // A group notification that names neither subject is untouched,
        // and the other subject keeps its rows.
        Assert.Equal(group, await RowAsync(fixture, 1, seeded.Group));
        await using (DbContext context = fixture.Open(1))
        {
            NotificationTextRecord written = await context
                .Set<NotificationTextRecord>()
                .AsNoTracking()
                .SingleAsync(row =>
                    row.NotificationId == seeded.Written && row.Locale == "en"
                );
            Assert.Equal("Write to erased@erased.invalid today.", written.Text);
            IQueryable<Guid> groupDeliveries = context
                .Set<NotificationDeliveryRecord>()
                .Where(row => row.NotificationId == seeded.Group)
                .Select(row => row.Id);
            Assert.Equal(
                [AuthenticationRules.SubjectKey(h.B)],
                await context
                    .Set<NotificationRecipientRecord>()
                    .Where(row => groupDeliveries.Contains(row.DeliveryId))
                    .Select(row => row.SubjectKey)
                    .ToArrayAsync()
            );
        }
        string other = AuthenticationRules.SubjectKey(h.B);
        Assert.Equal(4, await AddressedAsync(fixture, 1, other));
        Assert.True(await OwnRowsAsync(fixture, 1, other) > 0);
        Assert.Equal(0, await OwnRowsAsync(fixture, 1, key));
    }

    // Security notices published by the real publisher: impersonation of
    // the other subject by the subject (as a subject, and by its staff
    // actor key), and notices to the subject, one of them by the other
    // subject as staff, with a mail snapshot of the subject's address.
    // Erasing the staff member rewrites the staff part of the other
    // subject's source keys; erasing the target deletes its notices.
    private static async Task ImpersonationAsync(
        bool server,
        bool catalog = false
    )
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(server);
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true,
            catalog: catalog,
            extra: services =>
                services.AddTasselliSecurityNotifications(options =>
                    options.ImpersonationNotices = true
                )
        );
        await h.SeedAsync();
        fixture.Directory.Addresses[h.A] = "ada@example.com";
        ISecurityEventObserver observer = Assert.Single(
            fixture.Services.GetServices<ISecurityEventObserver>()
        );
        DateTimeOffset at = fixture.Clock.GetUtcNow();
        await observer.OnEventAsync(
            new(SecurityEventKind.ImpersonationStarted, h.B, at)
            {
                Actor = h.A,
            },
            default
        );
        await observer.OnEventAsync(
            new(SecurityEventKind.ImpersonationEnded, h.B, at)
            {
                ActorKey = "staff-ada",
            },
            default
        );
        await observer.OnEventAsync(
            new(SecurityEventKind.PasswordChanged, h.A, at),
            default
        );
        await observer.OnEventAsync(
            new(SecurityEventKind.ImpersonationStarted, h.A, at)
            {
                Actor = h.B,
            },
            default
        );
        string key = AuthenticationRules.SubjectKey(h.A);
        string other = AuthenticationRules.SubjectKey(h.B);
        string staff = EfNotificationErasure.Hash("staff-ada");
        NotificationRecord[] before = await AccountRowsAsync(fixture);
        Assert.Equal(4, before.Length);
        Assert.Equal(
            2,
            before.Count(row =>
                row.SourceKey.EndsWith(":" + key, StringComparison.Ordinal)
                || row.SourceKey.EndsWith(":" + staff, StringComparison.Ordinal)
            )
        );
        Assert.Contains(
            await Rows<NotificationDeliveryRecord>(fixture, 0),
            row => row.SnapshotAddress == "ada@example.com"
        );

        SubjectErasureReport staffReport = await h.Eraser(
                stores: [Store(fixture.Router)]
            )
            .EraseAsync(
                Request(h) with
                {
                    ActorKeys = ["staff-ada"],
                    MailAddresses = ["ada@example.com"],
                },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, staffReport.Status);
        Assert.Equal(2, Notifications(staffReport)[0].Redacted);
        Assert.Equal(0, await AddressedAsync(fixture, 0, key));
        NotificationRecord[] kept = await AccountRowsAsync(fixture);
        Assert.Equal(2, kept.Length);
        Assert.All(kept, row =>
        {
            Assert.DoesNotContain(key, row.SourceKey, StringComparison.Ordinal);
            Assert.DoesNotContain(
                staff,
                row.SourceKey,
                StringComparison.Ordinal
            );
            Assert.StartsWith(
                "Impersonation",
                row.SourceKey,
                StringComparison.Ordinal
            );
            Assert.Contains(
                ":" + other + ":",
                row.SourceKey,
                StringComparison.Ordinal
            );
            Assert.Contains(
                ":erased-",
                row.SourceKey,
                StringComparison.Ordinal
            );
        });
        Assert.DoesNotContain(
            await Rows<NotificationDeliveryRecord>(fixture, 0),
            row => row.SnapshotAddress == "ada@example.com"
        );

        // The target: its notices go, whoever was the staff member.
        SubjectErasureReport targetReport = await h.Eraser(
                stores: [Store(fixture.Router)]
            )
            .EraseAsync(new(h.B, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, targetReport.Status);
        Assert.Empty(await AccountRowsAsync(fixture));
        Assert.Empty(await Rows<NotificationDeliveryRecord>(fixture, 0));
        Assert.Empty(await Rows<NotificationTextRecord>(fixture, 0));
    }

    private static async Task<NotificationRecord[]> AccountRowsAsync(
        NotificationStoreFixture fixture
    ) =>
        [
            .. (await Rows<NotificationRecord>(fixture, 0)).Where(row =>
                row.Scope == NotificationKeys.AccountScope
            ),
        ];

    private static async Task<T[]> Rows<T>(
        NotificationStoreFixture fixture,
        short index
    )
        where T : class
    {
        await using DbContext context = fixture.Open(index);
        return await context.Set<T>().AsNoTracking().ToArrayAsync();
    }

    private static EfNotificationErasure Store(ITenantDatabaseRouter router) =>
        new(router, NullLogger<EfNotificationErasure>.Instance);

    private static SubjectErasureRequest Request(ErasureHarness h) =>
        new(h.A, "staff-1");

    private static SubjectErasureStoreReport[] Notifications(
        SubjectErasureReport report
    ) =>
        [
            .. report.Stores.Where(store =>
                store.Participant == EfNotificationErasure.Name
            ),
        ];

    // In every database: a notification to the subject (with a delivery, a
    // recipient row, a read and a read-all watermark) and one to the other
    // subject. In database 1 also: a notification to the other subject
    // written by the subject, one that mentions it, one a staff key wrote,
    // a group notification, preferences, digest settings, a digest and an
    // unsubscribe target of both subjects.
    private static async Task<Seeded> SeedAsync(
        NotificationStoreFixture fixture,
        AuthenticationSubject subject,
        AuthenticationSubject other
    )
    {
        ITasselliInboxPublisher tasselli =
            fixture.Services.GetRequiredService<ITasselliInboxPublisher>();
        foreach (AuthenticationSubject target in new[] { subject, other })
        {
            string suffix = target == subject ? "a" : "b";
            await fixture.PublishAsync(
                Publication(
                    Scope,
                    "own-" + suffix,
                    InboxAudience.ForSubject(target)
                )
            );
            await fixture.PublishAsync(
                Publication(
                    OtherScope,
                    "own-" + suffix,
                    InboxAudience.ForSubject(target)
                )
            );
            await tasselli.PublishTasselliAndSaveAsync(
                Publication(
                    NotificationKeys.AccountScope,
                    "own-" + suffix,
                    InboxAudience.ForSubject(target),
                    SecurityType
                ) with
                {
                    PublisherApp = "tasselli",
                    Params = default,
                },
                default
            );
        }
        InboxPublishResult written = await fixture.PublishAsync(
            Publication(Scope, "written", InboxAudience.ForSubject(other)) with
            {
                Actor = subject,
            }
        );
        InboxPublishResult mentioning = await fixture.PublishAsync(
            Publication(
                Scope,
                "mentioning",
                InboxAudience.ForSubject(other)
            ) with
            {
                Mentions = [subject, other],
            }
        );
        InboxPublishResult staff = await fixture.PublishAsync(
            Publication(Scope, "staff", InboxAudience.ForSubject(other))
        );
        InboxPublishResult group = await fixture.PublishAsync(
            Publication(Scope, "group", InboxAudience.ForGroup("team")) with
            {
                Mentions = [other],
            }
        );
        foreach (AuthenticationSubject target in new[] { subject, other })
        {
            string name = target == subject ? "ada" : "bob";
            foreach (string scope in new[] { Scope, OtherScope })
            {
                ClaimsPrincipal reader = fixture.Access.Reader(
                    name,
                    scope,
                    target
                );
                InboxPage page = await fixture.Inbox.ListAsync(
                    reader,
                    scope,
                    null,
                    50
                );
                await fixture.Inbox.MarkReadAsync(
                    reader,
                    scope,
                    page.Items[^1].Id
                );
                await fixture.Inbox.ReadAllAsync(reader, scope);
            }
            ClaimsPrincipal first = fixture.Access.Reader(name, Scope, target);
            await fixture.Inbox.SetPreferenceAsync(
                first,
                Scope,
                TicketType,
                InboxChannel.Mail,
                InboxSetting.Off
            );
            await fixture.Inbox.SetDigestAsync(
                first,
                Scope,
                new InboxDigestSettings(true, 9, 2)
            );
            await AddDeliveryRowsAsync(fixture, target);
        }
        return new(
            written.NotificationId,
            mentioning.NotificationId,
            staff.NotificationId,
            group.NotificationId
        );
    }

    // The rows the dispatcher, the digest and the unsubscribe targets write
    // for a subject, added by hand: a mail delivery with its recipient row
    // on every notification addressed to it, a recipient row on a delivery
    // of the group notification in database 1, and in databases 1 and 2 a
    // digest and an unsubscribe target.
    private static async Task AddDeliveryRowsAsync(
        NotificationStoreFixture fixture,
        AuthenticationSubject target
    )
    {
        string key = AuthenticationRules.SubjectKey(target);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        foreach (short index in new short[] { 0, 1, 2 })
        {
            await using DbContext context = fixture.Open(index);
            Guid[] ids = await context
                .Set<NotificationRecord>()
                .Where(row => row.AudienceKey == key)
                .Select(row => row.Id)
                .ToArrayAsync();
            foreach (Guid id in ids)
            {
                var delivery = Guid.NewGuid();
                context.Add(
                    new NotificationDeliveryRecord
                    {
                        Id = delivery,
                        NotificationId = id,
                        Channel = NotificationDeliveryChannel.Mail,
                        State = NotificationDeliveryState.Done,
                        DueUtcTicks = now,
                        SnapshotAddress =
                            index == 0 ? key[..8] + "@example.com" : null,
                    }
                );
                context.Add(
                    new NotificationRecipientRecord
                    {
                        Id = Guid.NewGuid(),
                        DeliveryId = delivery,
                        SubjectKey = key,
                        Mode = NotificationRecipientMode.Immediate,
                        State = NotificationRecipientState.Done,
                    }
                );
            }
            if (index == 1)
            {
                // A recipient row of the subject on a group delivery.
                Guid group = await context
                    .Set<NotificationRecord>()
                    .Where(row => row.AudienceKind == InboxAudienceKind.Group)
                    .Select(row => row.Id)
                    .SingleAsync();
                var delivery = Guid.NewGuid();
                context.Add(
                    new NotificationDeliveryRecord
                    {
                        Id = delivery,
                        NotificationId = group,
                        Channel = NotificationDeliveryChannel.Mail,
                        State = NotificationDeliveryState.Leased,
                        DueUtcTicks = now,
                    }
                );
                context.Add(
                    new NotificationRecipientRecord
                    {
                        Id = Guid.NewGuid(),
                        DeliveryId = delivery,
                        SubjectKey = key,
                        Mode = NotificationRecipientMode.Immediate,
                        State = NotificationRecipientState.Pending,
                    }
                );
            }
            if (index != 0)
            {
                string scope = index == 1 ? Scope : OtherScope;
                context.Add(
                    new NotificationDigestRecord
                    {
                        Id = Guid.NewGuid(),
                        SubjectKey = key,
                        Scope = scope,
                        PeriodKey = "2026-12-03",
                        DueUtcTicks = now,
                    }
                );
                context.Add(
                    new NotificationUnsubscribeTargetRecord
                    {
                        Id = Guid.NewGuid(),
                        SubjectKey = key,
                        Scope = scope,
                        Kind = NotificationUnsubscribeKind.Type,
                        Type = TicketType,
                        ExpiresUtcTicks = now + TimeSpan.FromDays(180).Ticks,
                    }
                );
            }
            await context.SaveChangesAsync();
        }
    }

    private static async Task<int> AddressedAsync(
        NotificationStoreFixture fixture,
        short index,
        string key
    )
    {
        await using DbContext context = fixture.Open(index);
        return await context
            .Set<NotificationRecord>()
            .CountAsync(row =>
                row.AudienceKind == InboxAudienceKind.Subject
                && row.AudienceKey == key
            );
    }

    // Every row that carries the subject key outside the notification.
    private static async Task<int> OwnRowsAsync(
        NotificationStoreFixture fixture,
        short index,
        string key
    )
    {
        await using DbContext context = fixture.Open(index);
        return await context
                .Set<NotificationReadRecord>()
                .CountAsync(row => row.SubjectKey == key)
            + await context
                .Set<NotificationReadMarkRecord>()
                .CountAsync(row => row.SubjectKey == key)
            + await context
                .Set<NotificationRecipientRecord>()
                .CountAsync(row => row.SubjectKey == key)
            + await context
                .Set<NotificationMentionRecord>()
                .CountAsync(row => row.SubjectKey == key)
            + await context
                .Set<NotificationDigestRecord>()
                .CountAsync(row => row.SubjectKey == key)
            + await context
                .Set<NotificationPreferenceRecord>()
                .CountAsync(row => row.SubjectKey == key)
            + await context
                .Set<NotificationDigestSettingRecord>()
                .CountAsync(row => row.SubjectKey == key)
            + await context
                .Set<NotificationUnsubscribeTargetRecord>()
                .CountAsync(row => row.SubjectKey == key);
    }

    private static async Task<string> RowAsync(
        NotificationStoreFixture fixture,
        short index,
        Guid id
    )
    {
        await using DbContext context = fixture.Open(index);
        return JsonSerializer.Serialize(
            new object[]
            {
                await context
                    .Set<NotificationRecord>()
                    .AsNoTracking()
                    .SingleAsync(row => row.Id == id),
                await context
                    .Set<NotificationTextRecord>()
                    .AsNoTracking()
                    .Where(row => row.NotificationId == id)
                    .OrderBy(row => row.Locale)
                    .ToArrayAsync(),
                await context
                    .Set<NotificationMentionRecord>()
                    .AsNoTracking()
                    .Where(row => row.NotificationId == id)
                    .OrderBy(row => row.SubjectKey)
                    .ToArrayAsync(),
            }
        );
    }

    // Every row of the eleven tables in every database, in a stable order.
    private static async Task<string> SnapshotAsync(
        NotificationStoreFixture fixture
    )
    {
        var rows = new List<string>();
        foreach (short index in new short[] { 0, 1, 2 })
        {
            await using DbContext context = fixture.Open(index);
            await AddAsync<NotificationRecord>(context, rows, index);
            await AddAsync<NotificationTextRecord>(context, rows, index);
            await AddAsync<NotificationMentionRecord>(context, rows, index);
            await AddAsync<NotificationReadRecord>(context, rows, index);
            await AddAsync<NotificationReadMarkRecord>(context, rows, index);
            await AddAsync<NotificationDeliveryRecord>(context, rows, index);
            await AddAsync<NotificationRecipientRecord>(context, rows, index);
            await AddAsync<NotificationDigestRecord>(context, rows, index);
            await AddAsync<NotificationPreferenceRecord>(context, rows, index);
            await AddAsync<NotificationDigestSettingRecord>(
                context,
                rows,
                index
            );
            await AddAsync<NotificationUnsubscribeTargetRecord>(
                context,
                rows,
                index
            );
        }
        rows.Sort(StringComparer.Ordinal);
        return string.Join("\n", rows);
    }

    private static async Task AddAsync<T>(
        DbContext context,
        List<string> rows,
        short index
    )
        where T : class
    {
        foreach (T row in await context.Set<T>().AsNoTracking().ToArrayAsync())
        {
            rows.Add(index + typeof(T).Name + JsonSerializer.Serialize(row));
        }
    }

    // Publishes a notification to the subject the first time it runs.
    private sealed class LatePublisher(
        NotificationStoreFixture fixture,
        AuthenticationSubject subject
    ) : ISubjectErasureParticipant
    {
        public int Calls { get; private set; }

        public string Name => "product.late";

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public ImmutableArray<string> Stores => ["late"];

        public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            await fixture.PublishAsync(
                Publication(Scope, "late", InboxAudience.ForSubject(subject))
            );
            return [new(Name, "late", SubjectErasureOutcome.Done)];
        }
    }

    private sealed record Seeded(
        Guid Written,
        Guid Mentioning,
        Guid Staff,
        Guid Group
    );
}
