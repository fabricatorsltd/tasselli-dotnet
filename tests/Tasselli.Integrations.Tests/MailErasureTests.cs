using System.Collections.Immutable;
using System.Data.Common;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// The mail stage of the subject erasure (design 3.4, 10.2 to 10.4; tests 7,
// 14, 15, 17, 18 and 21). A is the erased subject, B and C other
// recipients. Synthetic data only.
public sealed class MailErasureTests
{
    private const string AddressA = "o'ada@example.invalid";
    private const string AddressB = "bea@example.invalid";
    private const string AddressC = "cy@example.invalid";
    private const string Plain = "ada@example.invalid";
    private const string Old = "old-ada@example.invalid";
    private const string Name = "Lovelace";

    private static readonly AuthenticationSubject A = new(
        "cloud",
        TestUserIds.Of("user-1")
    );

    private static readonly AuthenticationSubject B = new(
        "cloud",
        TestUserIds.Of("user-2")
    );

    [Fact]
    public Task EveryOutboxStateIsHandledAndOtherRowsStay() => States(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresEveryOutboxStateIsHandledAndOtherRowsStay() =>
        States(true);

    [Fact]
    public Task TheSubjectLeavesOtherRecipientsCopyLists() => Copies(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheSubjectLeavesOtherRecipientsCopyLists() =>
        Copies(true);

    [Fact]
    public Task ALeaseOrAPurgeBetweenReadAndWriteWins() => Races(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresALeaseOrAPurgeBetweenReadAndWriteWins() => Races(true);

    // G-6: mail keyed to the subject is erased though the request names no
    // spelling, with its log and preview, and a rerun finds nothing more.
    [Fact]
    public Task KeyedMailIsErasedThoughItsSpellingIsUnknown() =>
        KeyedMail(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresKeyedMailIsErasedThoughItsSpellingIsUnknown() =>
        KeyedMail(true);

    // G-6: a spelling the subject used never reaches mail keyed to the
    // person who owns the address now; unkeyed rows keep the spelling match.
    [Fact]
    public Task MailOfAnotherSubjectAtAHistoricalSpellingIsProtected() =>
        Protected(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresMailOfAnotherSubjectAtAHistoricalSpellingIsProtected() =>
        Protected(true);

    // The dispatcher keeps the key through lease, submission and
    // completion, so sent mail is still found by it.
    [Fact]
    public Task DispatchedMailKeepsItsKey() => Dispatched(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresDispatchedMailKeepsItsKey() => Dispatched(true);

    // A decoy run reports exactly what a subject with the same key and
    // addresses reports when it has no rows: its own keyed and unkeyed rows,
    // in flight or with an unreadable preview, leave no count, and other
    // people's rows count the same.
    [Fact]
    public Task ADecoyRunReportsAsASubjectWithoutRows() => Decoy(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresADecoyRunReportsAsASubjectWithoutRows() => Decoy(true);

    [Fact]
    public async Task TheOutboxStoresTheSubjectsAccountKeyOnly()
    {
        await using var mail = new MailHarness(false);
        await mail.InitializeAsync();

        Guid keyed = await mail.EnqueueAsync(AddressA, subject: A);
        Guid plain = await mail.EnqueueAsync(AddressB);

        Assert.Equal(
            AuthenticationRules.SubjectKey(A),
            (await mail.RowAsync(keyed)).SubjectKey
        );
        Assert.Null((await mail.RowAsync(plain)).SubjectKey);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            mail.EnqueueAsync(AddressA, subject: new("cloud", Guid.Empty))
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            mail.EnqueueAsync(AddressA, subject: new(" ", A.UserId))
        );
    }

    // A host that ignores the column keeps the spelling match.
    [Fact]
    public async Task WithoutTheKeyColumnMailIsMatchedBySpelling()
    {
        await using var mail = new MailHarness(false, builder =>
            builder.Ignore(row => row.SubjectKey)
        );
        await mail.InitializeAsync();
        await mail.EnqueueAsync(AddressA, subject: B);
        await mail.EnqueueAsync(Old, subject: A);

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(AddressA));

        SubjectErasureStoreReport outbox = Store(report, "mail_outbox");
        Assert.Equal(1, outbox.Deleted);
        Assert.Equal(1, outbox.MatchedByText);
        Assert.Equal(0, outbox.MatchedBySubjectKey + outbox.Protected);
        Assert.Equal(1, await mail.CountAsync(Old));
    }

    // What stays of the subject's mail keeps no text the host or a template
    // wrote about it: a rerun changes nothing and other people's rows stay.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public Task KeptRowsHoldNoTextAboutTheSubject(bool keyed) =>
        Texts(false, keyed);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresKeptRowsHoldNoTextAboutTheSubject()
    {
        await Texts(true, true);
        await Texts(true, false);
    }

    // Without ItemId the item's own key finds its marker.
    [Fact]
    public Task AMarkerWithoutItsItemGoesWithTheKeyOfTheItem() =>
        KeyedMarkers(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAMarkerWithoutItsItemGoesWithTheKeyOfTheItem() =>
        KeyedMarkers(true);

    // A host may leave out the columns of texts it never sets.
    [Theory]
    [InlineData(nameof(MailOutboxRecord.CorrelationKey))]
    [InlineData(nameof(MailOutboxRecord.Context))]
    [InlineData(nameof(MailOutboxRecord.SupersedeKey))]
    [InlineData(nameof(MailOutboxRecord.DeduplicationKey))]
    public Task AnOutboxWithoutOneOfItsTextColumnsIsErased(string column) =>
        WithoutColumn(false, column);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresAnOutboxWithoutOneOfItsTextColumnsIsErased()
    {
        await WithoutColumn(true, nameof(MailOutboxRecord.CorrelationKey));
        await WithoutColumn(true, nameof(MailOutboxRecord.Context));
        await WithoutColumn(true, nameof(MailOutboxRecord.SupersedeKey));
        await WithoutColumn(true, nameof(MailOutboxRecord.DeduplicationKey));
    }

    // A log that maps neither key and has a short subject column.
    [Fact]
    public Task ANarrowDeliveryLogIsRedactedInItsOwnColumns() => Narrow(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresANarrowDeliveryLogIsRedactedInItsOwnColumns() =>
        Narrow(true);

    // Test 14: existing previews are anonymized in place, keep their expiry
    // and only the subject's own items are read.
    [Fact]
    public async Task PreviewsOfTheSubjectAreAnonymizedAndKept()
    {
        await using var mail = new MailHarness(false);
        await mail.InitializeAsync();
        Guid a = await mail.EnqueueAsync(AddressA);
        Guid b = await mail.EnqueueAsync(AddressB);
        await mail.SetStateAsync(a, MailOutboxState.Accepted);
        await mail.SetStateAsync(b, MailOutboxState.Accepted);
        await mail.AddPreviewAsync(
            a,
            new(
                "en",
                null,
                "For O'ADA@EXAMPLE.INVALID",
                "Dear Ada Lovelace, your address o'ada@example.invalid; Adam stays.",
                "<p>Dear Ada Lovelace, o&#39;ada@example.invalid</p>"
            )
        );
        var bPreview = new LocalizedMail(
            "en",
            null,
            "Ada in the subject",
            "Ada is a common word here.",
            "<p>Ada</p>"
        );
        await mail.AddPreviewAsync(b, bPreview);
        byte[] bBefore = await mail.PreviewCiphertextAsync(b);
        long expires = await mail.PreviewExpiryAsync(a);

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(
                mail.Scope(AddressA) with
                {
                    PreviewTexts = ["Ada Lovelace", "Ada"],
                }
            );

        Assert.Equal(1, Store(report, "mail_previews").Redacted);
        LocalizedMail anonymized = (await mail.PreviewAsync(a))!;
        string all =
            anonymized.Subject + anonymized.TextBody + anonymized.HtmlBody;
        Assert.DoesNotContain(
            "ada@example",
            all,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain(
            "ada&#39;",
            all,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain("Lovelace", all, StringComparison.Ordinal);
        Assert.Contains(
            "Adam stays",
            anonymized.TextBody,
            StringComparison.Ordinal
        );
        Assert.Contains(
            EfMailErasure<MailOutboxContext>.Placeholder,
            all,
            StringComparison.Ordinal
        );
        Assert.Equal(expires, await mail.PreviewExpiryAsync(a));
        Assert.Equal(bBefore, await mail.PreviewCiphertextAsync(b));
        Assert.Equal(bPreview, await mail.PreviewAsync(b));

        ImmutableArray<SubjectErasureStoreReport> again = await mail.EraseAsync(
            mail.Scope(AddressA) with
            {
                PreviewTexts = ["Ada Lovelace", "Ada"],
            }
        );
        Assert.All(again, store =>
            Assert.Equal(0, store.Redacted + store.Deleted)
        );
    }

    // A notification stores a name without the characters nobody sees, and its
    // mail shows that form.
    [Fact]
    public async Task ANameIsRedactedInTheFormANotificationMailShows()
    {
        await using var mail = new MailHarness(false);
        await mail.InitializeAsync();
        Guid id = await mail.EnqueueAsync(AddressA);
        await mail.SetStateAsync(id, MailOutboxState.Accepted);
        await mail.AddPreviewAsync(
            id,
            new("en", null, "News", "Dear Ada Lovelace", null)
        );

        await mail.EraseAsync(
            mail.Scope(AddressA) with
            {
                PreviewTexts = ["Ada\u202E Lovelace"],
            }
        );

        Assert.DoesNotContain(
            "Lovelace",
            (await mail.PreviewAsync(id))!.TextBody,
            StringComparison.Ordinal
        );
    }

    // Test 15: mail a product step enqueues during the run is removed by the
    // second mail pass after the identity stage.
    [Fact]
    public async Task MailEnqueuedDuringTheRunIsRemovedByTheSecondPass()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using var mail = new MailHarness(false);
        await mail.InitializeAsync();
        await mail.EnqueueAsync(AddressA);
        var late = new EnqueueingParticipant(mail);

        SubjectErasureReport report = await h.Eraser(
                stores: [mail.Store],
                participants: [late]
            )
            .EraseAsync(
                new(h.A, "staff-1") { MailAddresses = [AddressA] },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Equal(
            2,
            report.Stores.Single(store => store.Store == "mail_outbox").Deleted
        );
        Assert.Equal(0, await mail.CountAsync(AddressA));
    }

    // M-1: a preview that cannot be read keeps its outbox row and markers
    // findable by recipient, so the run is incomplete and a retry (and the
    // second mail pass) finds the preview again.
    [Fact]
    public Task AnUnreadablePreviewKeepsTheRunIncomplete() =>
        UnreadablePreview(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnUnreadablePreviewKeepsTheRunIncomplete() =>
        UnreadablePreview(true);

    // Two tenant contexts report the same store names; each keeps its own
    // entry and in-flight rows in one tenant leave the run incomplete.
    [Fact]
    public async Task TwoTenantMailStoresKeepTheirOwnReports()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using var first = new MailHarness(false);
        await using var second = new MailHarness(false);
        await first.InitializeAsync();
        await second.InitializeAsync();
        Guid leased = await first.EnqueueAsync(AddressA);
        await first.SetStateAsync(
            leased,
            MailOutboxState.Leased,
            keepPayload: true
        );
        await second.EnqueueAsync(AddressA);

        SubjectErasureReport report = await h.Eraser(
                stores: [first.Store, second.Store]
            )
            .EraseAsync(
                new(h.A, "staff-1") { MailAddresses = [AddressA] },
                default
            );

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        SubjectErasureStoreReport[] outboxes =
        [
            .. report.Stores.Where(store => store.Store == "mail_outbox"),
        ];
        Assert.Equal(2, outboxes.Length);
        Assert.Equal(1, outboxes[0].Pending);
        Assert.Equal(0, outboxes[0].Deleted);
        Assert.Equal(0, outboxes[1].Pending);
        Assert.Equal(1, outboxes[1].Deleted);
    }

    // H-1: forms the composer's parser reads as the subject's address but
    // System.Net.Mail rejects or reads differently are removed too, and
    // other people's look-alike addresses stay.
    [Theory]
    [InlineData("ada@example.invalid.")]
    [InlineData("<ada@example.invalid")]
    [InlineData("ada@example.invalid>")]
    [InlineData("Ada <ada@example .invalid>")]
    [InlineData(" ADA@EXAMPLE.INVALID ")]
    [InlineData("\"ada\"@example.invalid")]
    [InlineData("ada(c)@example.invalid")]
    public Task ParserDisagreementsStillRemoveTheSubject(string entry) =>
        Disagreements(false, entry);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresParserDisagreementsStillRemoveTheSubject()
    {
        await Disagreements(true, "ada@example.invalid.");
        await Disagreements(true, "Ada <ada@example .invalid>");
    }

    // An entry no parser reads that still carries the subject's local part
    // keeps the run from ending Completed.
    [Fact]
    public async Task AnUnreadableEntryThatMayBeTheSubjectIsNotReportedDone()
    {
        await using var mail = new MailHarness(false);
        await mail.InitializeAsync();
        await mail.EnqueueAsync(AddressB, cc: ["ada (at) example.invalid"]);

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(Plain));

        Assert.Equal(1, Store(report, "mail_outbox").Unreadable);
    }

    private static async Task States(bool postgres)
    {
        await using var mail = new MailHarness(postgres);
        await mail.InitializeAsync();
        Guid pending = await mail.EnqueueAsync(AddressA);
        Guid failed = await mail.EnqueueAsync(AddressA);
        Guid accepted = await mail.EnqueueAsync(AddressA);
        Guid unknown = await mail.EnqueueAsync(AddressA);
        Guid retried = await mail.EnqueueAsync(AddressA);
        Guid leased = await mail.EnqueueAsync(AddressA);
        Guid other = await mail.EnqueueAsync(AddressB);
        await mail.SetStateAsync(
            failed,
            MailOutboxState.Failed,
            lastError: "550 5.1.1 <o'ada@example.invalid> unknown"
        );
        await mail.SetStateAsync(
            accepted,
            MailOutboxState.Accepted,
            lastError: "Ada Lovelace <o'ada@exam"
        );
        long unknownCompleted = await mail.SetStateAsync(
            unknown,
            MailOutboxState.UnknownOutcome,
            keepPayload: true
        );
        await mail.SetStateAsync(
            retried,
            MailOutboxState.Pending,
            keepPayload: true,
            unknownAttempts: 1
        );
        await mail.SetStateAsync(
            leased,
            MailOutboxState.Leased,
            keepPayload: true
        );
        await mail.SetStateAsync(
            other,
            MailOutboxState.Failed,
            lastError: "550 bea"
        );
        await mail.AddLogAsync(
            accepted,
            AddressA,
            "rejected o'ada@example.invalid",
            "5.1.1"
        );
        await mail.AddLogAsync(accepted, AddressA, null, null);
        await mail.AddLogAsync(other, AddressB, "550 bea", "5.1.1");
        await mail.AddMarkersAsync("marker-a", "marker-b");
        await mail.AddItemMarkerAsync("item-a", pending);
        await mail.AddItemMarkerAsync("item-b", other);
        string others = await mail.RowsAsync(AddressB);
        var erasureId = Guid.NewGuid();
        string token = "erased:" + erasureId.ToString("D");

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(
                mail.Scope(AddressA, erasureId) with
                {
                    MailMarkerKeys = ["marker-a"],
                }
            );

        SubjectErasureStoreReport outbox = Store(report, "mail_outbox");
        Assert.Equal(2, outbox.Deleted);
        Assert.Equal(3, outbox.Redacted);
        Assert.Equal(1, outbox.Pending);
        Assert.Equal(2, Store(report, "mail_outbox_markers").Deleted);
        Assert.Equal(2, Store(report, "mail_delivery_log").Redacted);
        await using (MailOutboxContext context = mail.Fixture.CreateDbContext())
        {
            Dictionary<Guid, MailOutboxRecord> rows = await context
                .Set<MailOutboxRecord>()
                .AsNoTracking()
                .ToDictionaryAsync(row => row.Id);
            Assert.False(rows.ContainsKey(pending));
            Assert.False(rows.ContainsKey(failed));
            MailOutboxRecord sent = rows[accepted];
            Assert.Equal(
                EfMailErasure<MailOutboxContext>.Placeholder,
                sent.Recipient
            );
            Assert.Equal(token, sent.LastError);
            Assert.Equal(MailOutboxState.Accepted, sent.State);
            MailOutboxRecord possibly = rows[unknown];
            Assert.Equal(MailOutboxState.UnknownOutcome, possibly.State);
            Assert.Equal(unknownCompleted, possibly.CompletedUtcTicks);
            Assert.Null(possibly.Payload);
            Assert.Null(possibly.RenderedPayload);
            Assert.Null(possibly.LastError);
            MailOutboxRecord cancelled = rows[retried];
            Assert.Equal(MailOutboxState.Cancelled, cancelled.State);
            Assert.NotNull(cancelled.CompletedUtcTicks);
            Assert.Null(cancelled.Payload);
            Assert.Equal(
                EfMailErasure<MailOutboxContext>.Placeholder,
                cancelled.Recipient
            );
            Assert.Equal(AddressA, rows[leased].Recipient);
            Assert.NotNull(rows[leased].Payload);
            MailDeliveryLogRecord[] log = await context
                .Set<MailDeliveryLogRecord>()
                .AsNoTracking()
                .Where(row => row.OutboxItemId == accepted)
                .ToArrayAsync();
            Assert.All(log, row =>
            {
                Assert.Equal(
                    EfMailErasure<MailOutboxContext>.Placeholder,
                    row.Recipient
                );
                Assert.Equal(MailFailure.Rejected, row.Failure);
                Assert.Equal(550, row.StatusCode);
            });
            Assert.Single(log, row =>
                row.Error == token && row.ProviderErrorCode == token
            );
            Assert.Single(log, row =>
                row.Error is null && row.ProviderErrorCode is null
            );
            Assert.Equal(
                ["item-b", "marker-b"],
                await context
                    .Set<MailOutboxMarkerRecord>()
                    .OrderBy(row => row.Key)
                    .Select(row => row.Key)
                    .ToArrayAsync()
            );
        }
        Assert.Equal(
            MailRequeueResult.PayloadPurged,
            await mail.Outbox.RequeueUnknownAsync(unknown)
        );
        Assert.Equal(others, await mail.RowsAsync(AddressB));

        // After the lease ends a retry handles the row; then nothing is left.
        await mail.SetStateAsync(
            leased,
            MailOutboxState.Pending,
            keepPayload: true
        );
        ImmutableArray<SubjectErasureStoreReport> retry = await mail.EraseAsync(
            mail.Scope(AddressA, erasureId)
        );
        Assert.Equal(1, Store(retry, "mail_outbox").Deleted);
        Assert.Equal(0, Store(retry, "mail_outbox").Pending);
        ImmutableArray<SubjectErasureStoreReport> again = await mail.EraseAsync(
            mail.Scope(AddressA, erasureId)
        );
        Assert.All(again, store =>
            Assert.Equal(0, store.Deleted + store.Redacted + store.Pending)
        );
        Assert.Equal(others, await mail.RowsAsync(AddressB));
    }

    private static async Task Copies(bool postgres)
    {
        await using var mail = new MailHarness(postgres);
        await mail.InitializeAsync();
        string cName = "C Name <" + AddressC + ">";
        Guid pending = await mail.EnqueueAsync(
            AddressB,
            cc:
            [
                "A Name <" + AddressA + ">",
                AddressA.ToUpperInvariant(),
                cName,
            ],
            bcc: [AddressA],
            replyTo: [AddressA]
        );
        Guid unknown = await mail.EnqueueAsync(AddressB, cc: [AddressA]);
        Guid leased = await mail.EnqueueAsync(AddressB, cc: [AddressA]);
        await mail.SetStateAsync(
            unknown,
            MailOutboxState.UnknownOutcome,
            keepPayload: true
        );
        await mail.SetStateAsync(
            leased,
            MailOutboxState.Leased,
            keepPayload: true
        );
        MailOutboxRecord before = await mail.RowAsync(pending);

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(AddressA));

        Assert.Equal(2, Store(report, "mail_outbox").Redacted);
        Assert.Equal(1, Store(report, "mail_outbox").Pending);
        MailOutboxRecord after = await mail.RowAsync(pending);
        Assert.Equal(before.State, after.State);
        Assert.Equal(before.DueUtcTicks, after.DueUtcTicks);
        Assert.Equal(before.Recipient, after.Recipient);
        Assert.Equal(before.RenderedPayload, after.RenderedPayload);
        MailOutboxEnvelope.ModelContent model = mail.Model(after);
        Assert.Equal(new[] { cName }, model.Cc.ToArray());
        Assert.Empty(model.Bcc);
        Assert.Empty(model.ReplyTo);
        // The model of another person's mail is not cleaned (R-14); the
        // copy lists are.
        string lists = string.Join(
            ",",
            [.. model.Cc, .. model.Bcc, .. model.ReplyTo]
        );
        Assert.DoesNotContain(
            "ada@",
            lists,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain("A Name", lists, StringComparison.Ordinal);
        Assert.NotNull((await mail.RowAsync(leased)).Payload);
        Assert.Contains(AddressA, mail.Model(await mail.RowAsync(leased)).Cc);

        // The remaining recipients still get the mail.
        await mail.SetStateAsync(leased, MailOutboxState.Cancelled);
        Assert.Equal(1, await mail.DispatchAsync());
        OutgoingMail sent = Assert.Single(mail.Transport.Sent);
        Assert.Equal(new[] { AddressB }, sent.To.ToArray());
        Assert.Equal(new[] { cName }, sent.Cc.ToArray());
        Assert.Empty(sent.Bcc);
        Assert.Equal(
            MailRequeueResult.Requeued,
            await mail.Outbox.RequeueUnknownAsync(unknown)
        );
        Assert.Equal(1, await mail.DispatchAsync());
        Assert.Empty(mail.Transport.Sent.Last().Cc);
    }

    private static async Task Races(bool postgres)
    {
        var race = new RacingUpdate();
        await using var mail = new MailHarness(postgres, race);
        await mail.InitializeAsync();
        Guid pending = await mail.EnqueueAsync(AddressB, cc: [AddressA]);
        Guid unknown = await mail.EnqueueAsync(AddressB, cc: [AddressA]);
        await mail.SetStateAsync(
            unknown,
            MailOutboxState.UnknownOutcome,
            keepPayload: true
        );
        Guid rewritten = await mail.EnqueueAsync(AddressB, cc: [AddressA]);
        byte[] replacement = [1, 2, 3];
        MailOutboxRecord original = await mail.RowAsync(pending);

        // A dispatcher leases the row between the read and the write, a
        // purge drops a payload and another writer replaces one.
        race.Before = async () =>
        {
            await using MailOutboxContext context =
                mail.Fixture.CreateDbContext();
            await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == pending)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.State, MailOutboxState.Leased)
                        .SetProperty(
                            row => row.Attempts,
                            row => row.Attempts + 1
                        )
                );
            await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == unknown)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Payload, (byte[]?)null)
                );
            await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == rewritten)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Payload, replacement)
                );
        };

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(AddressA));

        Assert.True(race.Fired);
        Assert.Equal(0, Store(report, "mail_outbox").Redacted);
        Assert.Equal(3, Store(report, "mail_outbox").Pending);
        Assert.Equal(original.Payload, (await mail.RowAsync(pending)).Payload);
        Assert.Equal(replacement, (await mail.RowAsync(rewritten)).Payload);
        Assert.Null((await mail.RowAsync(unknown)).Payload);
        Assert.Equal(
            MailRequeueResult.PayloadPurged,
            await mail.Outbox.RequeueUnknownAsync(unknown)
        );
    }

    private static async Task Disagreements(bool postgres, string entry)
    {
        await using var mail = new MailHarness(postgres);
        await mail.InitializeAsync();
        string[] subject = [entry];
        string[] others =
        [
            "adam@example.invalid",
            "bada@example.invalid",
            "ada@example.invalid.com",
        ];
        Guid row = await mail.EnqueueAsync(
            AddressB,
            cc: [.. subject, .. others]
        );

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(Plain));

        Assert.Equal(1, Store(report, "mail_outbox").Redacted);
        Assert.Equal(0, Store(report, "mail_outbox").Unreadable);
        Assert.Equal(others, mail.Model(await mail.RowAsync(row)).Cc.ToArray());
        Assert.Equal(1, await mail.DispatchAsync());
        Assert.Equal(others, Assert.Single(mail.Transport.Sent).Cc.ToArray());
    }

    private static async Task UnreadablePreview(bool postgres)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            postgres
        );
        await using var mail = new MailHarness(postgres);
        await mail.InitializeAsync();
        Guid item = await mail.EnqueueAsync(AddressA);
        await mail.SetStateAsync(item, MailOutboxState.Accepted);
        await mail.AddPreviewAsync(
            item,
            new("en", null, "For Ada", "Dear Ada", null)
        );
        await mail.CorruptPreviewAsync(item);
        await mail.AddItemMarkerAsync("dedupe-a", item);
        // A possibly sent row with a preview (the accept lost its lease):
        // it keeps only its recipient and can never be sent again.
        Guid unknown = await mail.EnqueueAsync(AddressA);
        await mail.SetStateAsync(
            unknown,
            MailOutboxState.UnknownOutcome,
            lastError: "smtp said o'ada@example.invalid",
            keepPayload: true
        );
        await mail.AddPreviewAsync(
            unknown,
            new("en", null, "For Ada", "Dear Ada", null)
        );
        await mail.CorruptPreviewAsync(unknown);

        var tokens = new List<string>();
        foreach (int run in new[] { 1, 2 })
        {
            var erasureId = Guid.NewGuid();
            tokens.Add("erased:" + erasureId.ToString("D"));
            SubjectErasureReport report = await h.Eraser(stores: [mail.Store])
                .EraseAsync(
                    new(h.A, "staff-" + run)
                    {
                        ErasureId = erasureId,
                        MailAddresses = [AddressA],
                    },
                    default
                );

            Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
            SubjectErasureStoreReport previews = report.Stores.Single(store =>
                store.Store == "mail_previews"
            );
            Assert.Equal(2, previews.Unreadable);
            Assert.Equal(2, await mail.CountAsync(AddressA));
            Assert.Equal(AddressA, (await mail.RowAsync(item)).Recipient);
            MailOutboxRecord held = await mail.RowAsync(unknown);
            Assert.Equal(AddressA, held.Recipient);
            Assert.Null(held.Payload);
            Assert.Null(held.RenderedPayload);
            // The error text is the token of one of the runs; the hex of a
            // random ErasureId can spell "ada", so no substring check.
            Assert.Contains(held.LastError, tokens);
        }
        Assert.Equal(
            MailRequeueResult.PayloadPurged,
            await mail.Outbox.RequeueUnknownAsync(unknown)
        );
    }

    private static SubjectErasureStoreReport Store(
        ImmutableArray<SubjectErasureStoreReport> report,
        string store
    ) => report.Single(item => item.Store == store);

    private static async Task KeyedMail(bool postgres)
    {
        await using var mail = new MailHarness(postgres);
        await mail.InitializeAsync();
        Guid sent = await mail.EnqueueAsync(Old, subject: A);
        Guid queued = await mail.EnqueueAsync(
            "OLD-ADA@example.invalid",
            subject: A
        );
        Guid stranger = await mail.EnqueueAsync(Old);
        await mail.SetStateAsync(sent, MailOutboxState.Accepted, "550 old-ada");
        await mail.AddLogAsync(sent, Old, "550 old-ada", "old-ada");
        await mail.AddPreviewAsync(
            sent,
            new(
                "en",
                null,
                "For old-ada@example.invalid",
                "Dear Old-Ada@Example.Invalid",
                null
            )
        );
        var id = Guid.NewGuid();

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(
                mail.Scope(AddressA, id) with
                {
                    MailAddresses = [],
                }
            );

        SubjectErasureStoreReport outbox = Store(report, "mail_outbox");
        Assert.Equal(1, outbox.Deleted);
        Assert.Equal(1, outbox.Redacted);
        Assert.Equal(2, outbox.MatchedBySubjectKey);
        Assert.Equal(
            0,
            outbox.MatchedByText + outbox.Protected + outbox.Pending
        );
        SubjectErasureStoreReport log = Store(report, "mail_delivery_log");
        Assert.Equal(1, log.Redacted);
        Assert.Equal(1, log.MatchedBySubjectKey);
        Assert.Equal(1, Store(report, "mail_previews").Redacted);
        MailOutboxRecord kept = await mail.RowAsync(sent);
        Assert.Equal(
            EfMailErasure<MailOutboxContext>.Placeholder,
            kept.Recipient
        );
        Assert.Null(kept.SubjectKey);
        Assert.Equal("erased:" + id.ToString("D"), kept.LastError);
        LocalizedMail preview = (await mail.PreviewAsync(sent))!;
        Assert.DoesNotContain(
            "old-ada@",
            preview.Subject + preview.TextBody,
            StringComparison.OrdinalIgnoreCase
        );
        string logged = await mail.RowsAsync(
            EfMailErasure<MailOutboxContext>.Placeholder
        );
        Assert.DoesNotContain(
            "old-ada",
            logged,
            StringComparison.OrdinalIgnoreCase
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            mail.RowAsync(queued)
        );
        // Unkeyed mail at the same spelling the request did not name stays.
        Assert.Equal(Old, (await mail.RowAsync(stranger)).Recipient);

        ImmutableArray<SubjectErasureStoreReport> again = await mail.EraseAsync(
            mail.Scope(AddressA, id) with
            {
                MailAddresses = [],
            }
        );
        Assert.All(again, store =>
            Assert.Equal(
                0,
                store.Deleted
                    + store.Redacted
                    + store.Pending
                    + store.Unreadable
            )
        );
    }

    private static async Task Texts(bool postgres, bool keyed)
    {
        await using var mail = new MailHarness(postgres);
        await mail.InitializeAsync();
        AuthenticationSubject? subject = keyed ? A : null;
        Guid accepted = await mail.EnqueueNamedAsync(AddressA, Name, subject);
        Guid unknown = await mail.EnqueueNamedAsync(AddressA, Name, subject);
        Guid retried = await mail.EnqueueNamedAsync(AddressA, Name, subject);
        Guid held = await mail.EnqueueNamedAsync(AddressA, Name, subject);
        Guid other = await mail.EnqueueNamedAsync(AddressB, "bea");
        await mail.SetStateAsync(accepted, MailOutboxState.Accepted);
        await mail.SetStateAsync(
            unknown,
            MailOutboxState.UnknownOutcome,
            keepPayload: true
        );
        await mail.SetStateAsync(
            retried,
            MailOutboxState.Pending,
            keepPayload: true,
            unknownAttempts: 1
        );
        await mail.SetStateAsync(held, MailOutboxState.Accepted);
        await mail.AddPreviewAsync(held, new("en", null, "Hi", "Hi", null));
        await mail.CorruptPreviewAsync(held);
        await mail.SetStateAsync(other, MailOutboxState.Accepted);
        await mail.AddLogAsync(
            accepted,
            AddressA,
            null,
            null,
            "Reset the password, " + Name,
            "signup:" + Name
        );
        await mail.AddLogAsync(accepted, AddressA, "RenderFailed", null, "");
        await mail.AddLogAsync(
            other,
            AddressB,
            null,
            null,
            "Welcome, bea",
            "signup:bea"
        );
        string others = await mail.RowsAsync(AddressB);
        var id = Guid.NewGuid();

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(AddressA, id));

        Assert.Equal(3, Store(report, "mail_outbox").Redacted);
        Assert.Equal(2, Store(report, "mail_delivery_log").Redacted);
        Assert.Equal(1, Store(report, "mail_previews").Unreadable);
        // The marker of the held row goes when a retry reads its preview.
        Assert.Equal(3, Store(report, "mail_outbox_markers").Deleted);
        await using (MailOutboxContext context = mail.Fixture.CreateDbContext())
        {
            Guid?[] marked = await context
                .Set<MailOutboxMarkerRecord>()
                .Select(marker => marker.ItemId)
                .ToArrayAsync();
            Assert.Equal(2, marked.Length);
            Assert.Contains(held, marked);
            Assert.Contains(other, marked);
        }
        string kept = await mail.RowsAsync(
            EfMailErasure<MailOutboxContext>.Placeholder
        );
        Assert.DoesNotContain(Name, kept, StringComparison.OrdinalIgnoreCase);
        string waiting = await mail.RowsAsync(AddressA);
        Assert.Contains(
            held.ToString("D"),
            waiting,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain(
            Name,
            waiting,
            StringComparison.OrdinalIgnoreCase
        );
        await using (MailOutboxContext context = mail.Fixture.CreateDbContext())
        {
            // A subject that was never rendered stays empty.
            Assert.Equal(
                ["", "erased:" + id.ToString("D")],
                await context
                    .Set<MailDeliveryLogRecord>()
                    .Where(row => row.OutboxItemId == accepted)
                    .Select(row => row.Subject)
                    .OrderBy(value => value)
                    .ToArrayAsync()
            );
        }
        Assert.Equal(others, await mail.RowsAsync(AddressB));

        ImmutableArray<SubjectErasureStoreReport> again = await mail.EraseAsync(
            mail.Scope(AddressA)
        );
        Assert.All(again, store =>
            Assert.Equal(0, store.Redacted + store.Deleted)
        );
        Assert.Equal(
            kept,
            await mail.RowsAsync(EfMailErasure<MailOutboxContext>.Placeholder)
        );
    }

    private static async Task KeyedMarkers(bool postgres)
    {
        await using var mail = new MailHarness(
            postgres,
            null,
            markers: marker => marker.Ignore(row => row.ItemId)
        );
        await mail.InitializeAsync();
        Guid sent = await mail.EnqueueNamedAsync(AddressA, Name);
        Guid held = await mail.EnqueueNamedAsync(AddressA, Name);
        await mail.EnqueueNamedAsync(AddressB, "bea");
        await mail.AddMarkersAsync("batch-1");
        await mail.SetStateAsync(sent, MailOutboxState.Accepted);
        await mail.SetStateAsync(held, MailOutboxState.Accepted);
        await mail.AddPreviewAsync(held, new("en", null, "Hi", "Hi", null));
        await mail.CorruptPreviewAsync(held);

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(AddressA));

        Assert.Equal(2, Store(report, "mail_outbox_markers").Deleted);
        await using MailOutboxContext context = mail.Fixture.CreateDbContext();
        string[] keys = await context
            .Set<MailOutboxMarkerRecord>()
            .Select(marker => marker.Key)
            .OrderBy(key => key)
            .ToArrayAsync();
        Assert.Equal(2, keys.Length);
        Assert.Equal("batch-1", keys[0]);
        Assert.StartsWith("once:bea", keys[1], StringComparison.Ordinal);
    }

    // The markers of this outbox have no item either, so nothing finds the one
    // of an erased item.
    private static async Task WithoutColumn(bool postgres, string column)
    {
        await using var mail = new MailHarness(
            postgres,
            outbox => outbox.Ignore(column),
            markers: marker => marker.Ignore(row => row.ItemId)
        );
        await mail.InitializeAsync();
        Guid sent = await mail.EnqueueAsync(AddressA);
        Guid unknown = await mail.EnqueueAsync(AddressA);
        await mail.SetStateAsync(sent, MailOutboxState.Accepted);
        await mail.SetStateAsync(unknown, MailOutboxState.UnknownOutcome);
        await using (MailOutboxContext context = mail.Fixture.CreateDbContext())
        {
            foreach (
                MailOutboxRecord row in await context
                    .Set<MailOutboxRecord>()
                    .ToArrayAsync()
            )
            {
                row.CorrelationKey = "signup:" + Name;
                row.Context = Name;
                row.SupersedeKey = "reset:" + Name;
                row.DeduplicationKey = "once:" + Name + row.Id;
            }
            await context.SaveChangesAsync();
        }
        Assert.Equal(3, Texts(await mail.RowAsync(sent)).Length);

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(AddressA));

        Assert.Equal(2, Store(report, "mail_outbox").Redacted);
        Assert.Equal(0, await mail.CountAsync(AddressA));
        Assert.Empty(Texts(await mail.RowAsync(sent)));
        Assert.Empty(Texts(await mail.RowAsync(unknown)));

        static string[] Texts(MailOutboxRecord row) =>
            [
                .. new[]
                {
                    row.CorrelationKey,
                    row.Context,
                    row.SupersedeKey,
                    row.DeduplicationKey,
                }.OfType<string>(),
            ];
    }

    private static async Task Narrow(bool postgres)
    {
        await using var mail = new MailHarness(postgres, null, log =>
        {
            log.Ignore(row => row.ProviderErrorCode);
            log.Ignore(row => row.CorrelationKey);
            log.Property(row => row.Subject).HasMaxLength(20);
        });
        await mail.InitializeAsync();
        Guid sent = await mail.EnqueueAsync(AddressA);
        await mail.SetStateAsync(sent, MailOutboxState.Accepted);
        await mail.AddLogAsync(sent, AddressA, null, null, "Welcome, " + Name);
        var id = Guid.NewGuid();

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(AddressA, id));

        Assert.Equal(1, Store(report, "mail_delivery_log").Redacted);
        await using MailOutboxContext context = mail.Fixture.CreateDbContext();
        Assert.Equal(
            ("erased:" + id.ToString("D"))[..20],
            (await context.Set<MailDeliveryLogRecord>().SingleAsync()).Subject
        );
    }

    private static async Task Dispatched(bool postgres)
    {
        await using var mail = new MailHarness(postgres);
        await mail.InitializeAsync();
        Guid sent = await mail.EnqueueAsync(Old, subject: A);

        Assert.Equal(1, await mail.DispatchAsync());

        MailOutboxRecord row = await mail.RowAsync(sent);
        Assert.Equal(MailOutboxState.Accepted, row.State);
        Assert.Equal(AuthenticationRules.SubjectKey(A), row.SubjectKey);
        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(
                mail.Scope(AddressA) with
                {
                    MailAddresses = [],
                }
            );
        SubjectErasureStoreReport outbox = Store(report, "mail_outbox");
        Assert.Equal(1, outbox.Redacted);
        Assert.Equal(1, outbox.MatchedBySubjectKey);
        Assert.Equal(
            EfMailErasure<MailOutboxContext>.Placeholder,
            (await mail.RowAsync(sent)).Recipient
        );
    }

    private static async Task Decoy(bool postgres)
    {
        await using var decoy = new MailHarness(postgres);
        await decoy.InitializeAsync();
        await using var empty = new MailHarness(postgres);
        await empty.InitializeAsync();
        foreach (MailHarness mail in new[] { decoy, empty })
        {
            await mail.EnqueueAsync(AddressA, subject: B);
            Guid copy = await mail.EnqueueAsync(AddressB, cc: [AddressA]);
            await mail.SetStateAsync(copy, MailOutboxState.Leased);
        }
        Guid keyedLeased = await decoy.EnqueueAsync(AddressA, subject: A);
        await decoy.SetStateAsync(keyedLeased, MailOutboxState.Leased);
        await decoy.EnqueueAsync(Old, subject: A);
        Guid leased = await decoy.EnqueueAsync(AddressA);
        await decoy.SetStateAsync(leased, MailOutboxState.Leased);
        Guid sent = await decoy.EnqueueAsync(AddressA);
        await decoy.SetStateAsync(sent, MailOutboxState.Accepted);
        await decoy.AddPreviewAsync(
            sent,
            new("en", null, "Hi", "Hi o'ada@example.invalid", null)
        );
        await decoy.CorruptPreviewAsync(sent);
        await decoy.AddLogAsync(keyedLeased, AddressA, "550", null);
        string before = await decoy.RowsAsync(AddressA);

        foreach (
            string[] addresses in new[] { Array.Empty<string>(), [AddressA] }
        )
        {
            ImmutableArray<SubjectErasureStoreReport> probe =
                await decoy.EraseAsync(
                    decoy.Scope(AddressA) with
                    {
                        Probe = true,
                        MailAddresses = [.. addresses],
                    }
                );
            ImmutableArray<SubjectErasureStoreReport> real =
                await empty.EraseAsync(
                    empty.Scope(AddressA) with
                    {
                        MailAddresses = [.. addresses],
                    }
                );

            Assert.Equal(
                JsonSerializer.Serialize(real),
                JsonSerializer.Serialize(probe)
            );
        }
        Assert.Equal(
            1,
            Store(
                await empty.EraseAsync(empty.Scope(AddressA)),
                "mail_outbox"
            ).Protected
        );
        Assert.Equal(before, await decoy.RowsAsync(AddressA));
        Assert.Equal(1, await decoy.CountAsync(Old));
    }

    private static async Task Protected(bool postgres)
    {
        await using var mail = new MailHarness(postgres);
        await mail.InitializeAsync();
        string keyB = AuthenticationRules.SubjectKey(B);
        Guid bSent = await mail.EnqueueAsync(AddressA, subject: B);
        Guid bQueued = await mail.EnqueueAsync(AddressA, subject: B);
        Guid legacy = await mail.EnqueueAsync(AddressA);
        Guid mine = await mail.EnqueueAsync(AddressA, subject: A);
        await mail.SetStateAsync(bSent, MailOutboxState.Accepted, "550 bea");
        await mail.SetStateAsync(legacy, MailOutboxState.Accepted);
        await mail.AddLogAsync(bSent, AddressA, "550 bea", null);
        await mail.AddLogAsync(legacy, AddressA, "550 ada", null);
        MailOutboxRecord sentBefore = await mail.RowAsync(bSent);
        MailOutboxRecord queuedBefore = await mail.RowAsync(bQueued);

        ImmutableArray<SubjectErasureStoreReport> report =
            await mail.EraseAsync(mail.Scope(AddressA));

        SubjectErasureStoreReport outbox = Store(report, "mail_outbox");
        Assert.Equal(2, outbox.Protected);
        Assert.Equal(1, outbox.MatchedBySubjectKey);
        Assert.Equal(1, outbox.MatchedByText);
        Assert.Equal(1, outbox.Deleted);
        Assert.Equal(1, outbox.Redacted);
        Assert.Equal(0, outbox.Pending);
        SubjectErasureStoreReport log = Store(report, "mail_delivery_log");
        Assert.Equal(1, log.Protected);
        Assert.Equal(1, log.Redacted);
        Assert.Equal(1, log.MatchedByText);
        Assert.Equal(
            JsonSerializer.Serialize(sentBefore),
            JsonSerializer.Serialize(await mail.RowAsync(bSent))
        );
        Assert.Equal(
            JsonSerializer.Serialize(queuedBefore),
            JsonSerializer.Serialize(await mail.RowAsync(bQueued))
        );
        Assert.Equal(keyB, (await mail.RowAsync(bQueued)).SubjectKey);
        Assert.Equal(
            EfMailErasure<MailOutboxContext>.Placeholder,
            (await mail.RowAsync(legacy)).Recipient
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            mail.RowAsync(mine)
        );
        string kept = await mail.RowsAsync(AddressA);
        Assert.Contains("550 bea", kept, StringComparison.Ordinal);
        Assert.DoesNotContain("550 ada", kept, StringComparison.Ordinal);
    }

    // Runs the racing write once, just before the first payload rewrite.
    private sealed class RacingUpdate : DbCommandInterceptor
    {
        public Func<Task>? Before { get; set; }

        public bool Fired { get; private set; }

        public override async ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                !Fired
                && Before is { } before
                && command.CommandText.Contains(
                    "UPDATE",
                    StringComparison.OrdinalIgnoreCase
                )
                && command.CommandText.Contains(
                    "Payload",
                    StringComparison.Ordinal
                )
            )
            {
                Fired = true;
                await before();
            }
            return result;
        }
    }

    private sealed class EnqueueingParticipant(MailHarness mail)
        : ISubjectErasureParticipant
    {
        public string Name => "product.late";

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public ImmutableArray<string> Stores => ["notifications"];

        public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        )
        {
            await mail.EnqueueAsync(AddressA);
            return [new(Name, "notifications", SubjectErasureOutcome.Done)];
        }
    }
}

internal sealed class MailHarness : IAsyncDisposable
{
    private readonly ServiceProvider _provider;

    public MailOutboxFixture Fixture { get; }

    public RecordingTransport Transport { get; } = new();

    public IOptions<MailOutboxOptions> Settings { get; }

    public IBinarySecretProtector Protector { get; }

    public EfMailErasure<MailOutboxContext> Store { get; }

    public IMailOutbox Outbox => _provider.GetRequiredService<IMailOutbox>();

    public MailHarness(bool postgres, params IInterceptor[] interceptors)
        : this(postgres, null, null, null, false, interceptors) { }

    public MailHarness(
        bool postgres,
        Action<EntityTypeBuilder<MailOutboxRecord>>? outbox,
        Action<EntityTypeBuilder<MailDeliveryLogRecord>>? log = null,
        Action<EntityTypeBuilder<MailOutboxMarkerRecord>>? markers = null,
        bool traceId = false,
        params IInterceptor[] interceptors
    )
    {
        Fixture = new MailOutboxFixture(
            postgres,
            outbox,
            markers,
            interceptors: interceptors
        )
        {
            Log = log,
            TraceId = traceId,
        };
        _provider = Fixture.Services(Transport);
        Settings = _provider.GetRequiredService<IOptions<MailOutboxOptions>>();
        Protector = _provider.GetRequiredService<IBinarySecretProtector>();
        Store = new EfMailErasure<MailOutboxContext>(
            Fixture,
            Settings,
            Protector,
            Fixture.Clock
        );
    }

    public async Task InitializeAsync()
    {
        await Fixture.InitializeAsync();
        await Fixture.SeedTemplatesAsync();
    }

    public SubjectErasureScope Scope(string address, Guid? erasureId = null) =>
        new(
            erasureId ?? Guid.NewGuid(),
            "cloud",
            TestUserIds.Of("user-1").ToString("D"),
            AuthenticationRules.SubjectKey(
                new("cloud", TestUserIds.Of("user-1"))
            ),
            Fixture.Clock.GetUtcNow()
        )
        {
            MailAddresses = [address],
        };

    public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureScope scope
    ) => Store.EraseAsync(scope, default);

    public async Task<Guid> EnqueueAsync(
        string recipient,
        ImmutableArray<string> cc = default,
        ImmutableArray<string> bcc = default,
        ImmutableArray<string> replyTo = default,
        AuthenticationSubject? subject = null
    ) =>
        (
            await Outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item(recipient) with
                {
                    Cc = cc.IsDefault ? [] : cc,
                    Bcc = bcc.IsDefault ? [] : bcc,
                    ReplyTo = replyTo.IsDefault ? [] : replyTo,
                    Subject = subject,
                }
            )
        ).ItemId;

    // An item whose keys and context name the recipient.
    public async Task<Guid> EnqueueNamedAsync(
        string recipient,
        string name,
        AuthenticationSubject? subject = null
    ) =>
        (
            await Outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item(recipient) with
                {
                    Subject = subject,
                    CorrelationKey = "signup:" + name,
                    Context = JsonSerializer.Serialize(new { name }),
                    SupersedeKey = "reset:" + name + Guid.NewGuid(),
                    DeduplicationKey = "once:" + name + Guid.NewGuid(),
                }
            )
        ).ItemId;

    public Task<int> DispatchAsync() =>
        _provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();

    // Moves a row as the dispatcher would; terminal states drop the
    // payloads unless keepPayload. Returns CompletedUtcTicks.
    public async Task<long> SetStateAsync(
        Guid id,
        MailOutboxState state,
        string? lastError = null,
        bool keepPayload = false,
        int unknownAttempts = 0
    )
    {
        long completed = Fixture.Clock.GetUtcNow().AddMinutes(-5).UtcTicks;
        bool terminal =
            state is not (MailOutboxState.Pending or MailOutboxState.Leased);
        await using MailOutboxContext context = Fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync(item => item.Id == id);
        row.State = state;
        row.LastError = lastError;
        row.LastFailure = lastError is null ? null : MailFailure.Rejected;
        row.LastStatusCode = lastError is null ? null : 550;
        row.UnknownAttempts = unknownAttempts;
        row.CompletedUtcTicks = terminal ? completed : null;
        if (state == MailOutboxState.Leased)
        {
            row.LeaseToken = Guid.NewGuid();
            row.LeaseExpiresUtcTicks = Fixture
                .Clock.GetUtcNow()
                .AddMinutes(5)
                .UtcTicks;
        }
        if (terminal && !keepPayload)
        {
            row.Payload = null;
            row.RenderedPayload = null;
        }
        await context.SaveChangesAsync();
        return completed;
    }

    public async Task AddLogAsync(
        Guid item,
        string recipient,
        string? error,
        string? provider,
        string subject = "Welcome",
        string? correlation = null
    )
    {
        await using MailOutboxContext context = Fixture.CreateDbContext();
        context.Add(
            new MailDeliveryLogRecord
            {
                Id = Guid.NewGuid(),
                Recipient = recipient,
                TemplateKey = "welcome",
                Locale = "en",
                Subject = subject,
                CorrelationKey = correlation,
                Status = MailDeliveryStatus.Failed,
                Error = error,
                ProviderErrorCode = provider,
                Failure = MailFailure.Rejected,
                StatusCode = 550,
                AttemptedUtcTicks = Fixture.Clock.GetUtcNow().UtcTicks,
                OutboxItemId = item,
            }
        );
        await context.SaveChangesAsync();
    }

    public async Task AddMarkersAsync(params string[] keys)
    {
        await using MailOutboxContext context = Fixture.CreateDbContext();
        foreach (string key in keys)
        {
            context.Add(new MailOutboxMarkerRecord { Key = key });
        }
        await context.SaveChangesAsync();
    }

    public async Task AddItemMarkerAsync(string key, Guid item)
    {
        await using MailOutboxContext context = Fixture.CreateDbContext();
        context.Add(new MailOutboxMarkerRecord { Key = key, ItemId = item });
        await context.SaveChangesAsync();
    }

    public async Task AddPreviewAsync(Guid item, LocalizedMail preview)
    {
        MailOutboxOptions settings = Settings.Value;
        await using MailOutboxContext context = Fixture.CreateDbContext();
        long now = Fixture.Clock.GetUtcNow().UtcTicks;
        context.Add(
            new MailPreviewRecord
            {
                ItemId = item,
                TemplateKey = "welcome",
                Locale = "en",
                CreatedUtcTicks = now,
                ExpiresUtcTicks = now + TimeSpan.FromDays(30).Ticks,
                Ciphertext = Protector.Protect(
                    MailOutboxEnvelope.PreviewScope(settings),
                    MailOutboxEnvelope.Rendered(item, new(preview, [])),
                    settings.MaximumPayloadBytes
                ),
            }
        );
        await context.SaveChangesAsync();
    }

    public async Task CorruptPreviewAsync(Guid item)
    {
        byte[] garbage = RandomNumberGenerator.GetBytes(64);
        await using MailOutboxContext context = Fixture.CreateDbContext();
        await context
            .Set<MailPreviewRecord>()
            .Where(row => row.ItemId == item)
            .ExecuteUpdateAsync(update =>
                update.SetProperty(row => row.Ciphertext, garbage)
            );
    }

    public async Task<LocalizedMail?> PreviewAsync(Guid item)
    {
        MailOutboxOptions settings = Settings.Value;
        byte[] ciphertext = await PreviewCiphertextAsync(item);
        return MailOutboxEnvelope
            .ReadRendered(
                item,
                Protector.Unprotect(
                    MailOutboxEnvelope.PreviewScope(settings),
                    ciphertext,
                    settings.MaximumPayloadBytes
                )
            )
            .Mail;
    }

    public async Task<byte[]> PreviewCiphertextAsync(Guid item)
    {
        await using MailOutboxContext context = Fixture.CreateDbContext();
        return await context
            .Set<MailPreviewRecord>()
            .Where(row => row.ItemId == item)
            .Select(row => row.Ciphertext)
            .SingleAsync();
    }

    public async Task<long> PreviewExpiryAsync(Guid item)
    {
        await using MailOutboxContext context = Fixture.CreateDbContext();
        return await context
            .Set<MailPreviewRecord>()
            .Where(row => row.ItemId == item)
            .Select(row => row.ExpiresUtcTicks)
            .SingleAsync();
    }

    public async Task<MailOutboxRecord> RowAsync(Guid id)
    {
        await using MailOutboxContext context = Fixture.CreateDbContext();
        return await context
            .Set<MailOutboxRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.Id == id);
    }

    public async Task<int> CountAsync(string recipient)
    {
        await using MailOutboxContext context = Fixture.CreateDbContext();
        return await context
            .Set<MailOutboxRecord>()
            .CountAsync(row => row.Recipient == recipient);
    }

    // Every outbox and log row of a recipient, serialized.
    public async Task<string> RowsAsync(string recipient)
    {
        await using MailOutboxContext context = Fixture.CreateDbContext();
        return JsonSerializer.Serialize(
            new object[]
            {
                await context
                    .Set<MailOutboxRecord>()
                    .AsNoTracking()
                    .Where(row => row.Recipient == recipient)
                    .OrderBy(row => row.Id)
                    .ToListAsync(),
                await context
                    .Set<MailDeliveryLogRecord>()
                    .AsNoTracking()
                    .Where(row => row.Recipient == recipient)
                    .OrderBy(row => row.Id)
                    .ToListAsync(),
            }
        );
    }

    public MailOutboxEnvelope.ModelContent Model(MailOutboxRecord row)
    {
        MailOutboxOptions settings = Settings.Value;
        return MailOutboxEnvelope.ReadModel(
            row.Id,
            Protector.Unprotect(
                MailOutboxEnvelope.ModelScope(settings),
                row.Payload!,
                settings.MaximumPayloadBytes
            ),
            row.Recipient,
            row.FromAddress,
            row.Sender
        );
    }

    public async ValueTask DisposeAsync()
    {
        await _provider.DisposeAsync();
        await Fixture.DisposeAsync();
    }
}
