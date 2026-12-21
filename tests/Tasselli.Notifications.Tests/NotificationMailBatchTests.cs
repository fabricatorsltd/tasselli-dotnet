using System.Data.Common;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Kernel.Common.Pagination;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The mail fan-out enqueues each 50-recipient chunk in one outbox
// transaction when the registered outbox is the EF one, and one by one
// otherwise.
public sealed class NotificationMailBatchTests
{
    private static readonly TenantDatabase Database = new(0);

    [Fact]
    public async Task AChunkIsOneOutboxTransactionAndTheMarksFollow()
    {
        await using NotificationStoreFixture fixture = await GroupAsync(
            120,
            real: true
        );
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        await using DbContext context = fixture.Open(0);
        MailOutboxRecord[] mails = await context
            .Set<MailOutboxRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        NotificationRecipientRecord[] recipients = await context
            .Set<NotificationRecipientRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        Assert.Equal(120, mails.Length);
        Assert.Equal(
            120,
            await context.Set<MailOutboxMarkerRecord>().CountAsync()
        );
        Assert.All(recipients, row =>
        {
            Assert.Equal(NotificationRecipientState.Done, row.State);
            Assert.Equal(
                row.MailItemId,
                mails
                    .Single(mail =>
                        mail.DeduplicationKey == "tn:" + row.Id.ToString("N")
                    )
                    .Id
            );
        });
        string[] texts = [.. fixture.Commands.Executed.Select(c => c.Text)];
        // The inserts stay one command each on SQLite; every other command
        // is the Done mark of a recipient or a per-chunk read. Before, each
        // recipient also cost a marker read.
        Assert.True(
            texts.Count(text =>
                !text.StartsWith("INSERT", StringComparison.Ordinal)
            )
                <= 120 + 40
        );
        Assert.True(
            texts.Count(text =>
                text.StartsWith("SELECT", StringComparison.Ordinal)
                && text.Contains(
                    "mail_outbox_markers",
                    StringComparison.Ordinal
                )
            ) <= 6
        );
    }

    [Fact]
    public async Task ACrashAfterTheEnqueueAndBeforeTheMarkIsRepairedByTheKey()
    {
        var crash = new CrashOnce();
        await using NotificationStoreFixture fixture = await GroupAsync(
            5,
            real: true,
            extra: services =>
                services.AddSingleton<IMailOutbox>(provider =>
                    crash.Wrap(
                        ActivatorUtilities.CreateInstance<
                            EfMailOutbox<TenantStoreContext>
                        >(provider)
                    )
                )
        );
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            dispatcher.FanOutAsync(Database, crash.Stopping.Token)
        );

        Assert.Equal(1, crash.Calls);
        Assert.Equal(5, await fixture.CountAsync<MailOutboxRecord>(0));
        Assert.DoesNotContain(await Recipients(fixture), row =>
            row.State == NotificationRecipientState.Done
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(3));

        await DrainAsync(fixture);

        Assert.Equal(5, await fixture.CountAsync<MailOutboxRecord>(0));
        await using DbContext context = fixture.Open(0);
        MailOutboxRecord[] mails = await context
            .Set<MailOutboxRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        NotificationRecipientRecord[] recipients = await Recipients(fixture);
        Assert.All(recipients, row =>
        {
            Assert.Equal(NotificationRecipientState.Done, row.State);
            Assert.Equal(
                row.MailItemId,
                mails
                    .Single(mail =>
                        mail.DeduplicationKey == "tn:" + row.Id.ToString("N")
                    )
                    .Id
            );
        });
    }

    [Fact]
    public async Task OneRefusedRecipientSkipsOnlyThatRecipient()
    {
        await using NotificationStoreFixture fixture = await GroupAsync(
            50,
            real: true,
            bad: [7]
        );

        await DrainAsync(fixture);

        NotificationRecipientRecord[] recipients = await Recipients(fixture);
        Assert.Equal(49, await fixture.CountAsync<MailOutboxRecord>(0));
        Assert.Equal(49, await fixture.CountAsync<MailOutboxMarkerRecord>(0));
        NotificationRecipientRecord skipped = Assert.Single(recipients, row =>
            row.State == NotificationRecipientState.Skipped
        );
        Assert.Equal(NotificationSubjects.Key(Subject(7)), skipped.SubjectKey);
        Assert.Null(skipped.MailItemId);
        Assert.Equal(
            49,
            recipients.Count(row =>
                row.State == NotificationRecipientState.Done
            )
        );
    }

    [Fact]
    public async Task ARefusedItemOfADirectBatchLeavesNothingAndTheOthersSave()
    {
        await using NotificationStoreFixture fixture = await GroupAsync(
            1,
            real: true
        );
        IBatchMailOutbox outbox = Batch(fixture);

        IReadOnlyList<MailEnqueueResult?> results =
            await outbox.EnqueueManyAndSaveAsync(
                [
                    Item("a@example.test", "k-1"),
                    Item("bad\u0001@x", "k-2"),
                    Item("c@example.test", "k-3"),
                ],
                default
            );

        Assert.NotNull(results[0]);
        Assert.Null(results[1]);
        Assert.NotNull(results[2]);
        Assert.Equal(2, await fixture.CountAsync<MailOutboxRecord>(0));
        Assert.Equal(2, await fixture.CountAsync<MailOutboxMarkerRecord>(0));
    }

    [Fact]
    public async Task ADuplicateKeyInAChunkAndAnExistingMarkerReturnTheFirstItem()
    {
        await using NotificationStoreFixture fixture = await GroupAsync(
            1,
            real: true
        );
        IBatchMailOutbox bulk = Batch(fixture);
        IMailOutbox single = fixture.Services.GetRequiredService<IMailOutbox>();
        MailEnqueueResult existing = await single.EnqueueAndSaveAsync(
            Item("old@example.test", "tn:old")
        );

        IReadOnlyList<MailEnqueueResult?> results =
            await bulk.EnqueueManyAndSaveAsync(
                [
                    Item("a@example.test", "tn:new"),
                    Item("b@example.test", "TN:NEW"),
                    Item("c@example.test", "tn:old"),
                ],
                default
            );

        Assert.False(results[0]!.Duplicate);
        Assert.True(results[1]!.Duplicate);
        Assert.Equal(results[0]!.ItemId, results[1]!.ItemId);
        Assert.True(results[2]!.Duplicate);
        Assert.Equal(existing.ItemId, results[2]!.ItemId);
        Assert.Equal(2, await fixture.CountAsync<MailOutboxRecord>(0));
        Assert.Equal(2, await fixture.CountAsync<MailOutboxMarkerRecord>(0));
    }

    [Fact]
    public async Task AConflictingBatchFallsBackToOneByOneWithoutLosingARecipient()
    {
        var crash = new CrashOnce { Conflict = true };
        await using NotificationStoreFixture fixture = await GroupAsync(
            60,
            real: true,
            extra: services =>
                services.AddSingleton<IMailOutbox>(provider =>
                    crash.Wrap(
                        ActivatorUtilities.CreateInstance<
                            EfMailOutbox<TenantStoreContext>
                        >(provider)
                    )
                )
        );

        await DrainAsync(fixture);

        Assert.True(crash.Calls >= 1);
        Assert.Equal(60, await fixture.CountAsync<MailOutboxRecord>(0));
        Assert.All(await Recipients(fixture), row =>
            Assert.Equal(NotificationRecipientState.Done, row.State)
        );
    }

    [Fact]
    public async Task ACustomOutboxIsCalledOncePerRecipientAndARefusalSkipsOnlyIt()
    {
        await using NotificationStoreFixture fixture = await GroupAsync(60);
        string refused =
            "a" + Subject(9).UserId.ToString("N")[..8] + "@example.com";
        fixture.Outbox.OnEnqueue = item =>
            item.Recipient == refused
                ? throw new ArgumentException("refused")
                : Task.CompletedTask;

        await DrainAsync(fixture);

        Assert.Equal(60, fixture.Outbox.Items.Count);
        NotificationRecipientRecord[] recipients = await Recipients(fixture);
        Assert.Single(recipients, row =>
            row.State == NotificationRecipientState.Skipped
        );
        Assert.Equal(
            59,
            recipients.Count(row =>
                row.State == NotificationRecipientState.Done
            )
        );
    }

    [Fact]
    public async Task ABatchThatCommittedButReportedAFailureIsMarkedByItsKeys()
    {
        var crash = new CrashOnce { LostCommit = true };
        await using NotificationStoreFixture fixture = await GroupAsync(
            5,
            real: true,
            extra: services =>
                services.AddSingleton<IMailOutbox>(provider =>
                    crash.Wrap(
                        ActivatorUtilities.CreateInstance<
                            EfMailOutbox<TenantStoreContext>
                        >(provider)
                    )
                )
        );

        await DrainAsync(fixture);

        Assert.Equal(5, await fixture.CountAsync<MailOutboxRecord>(0));
        Assert.All(await Recipients(fixture), row =>
            Assert.Equal(NotificationRecipientState.Done, row.State)
        );
    }

    [Fact]
    public async Task AnItemTheProtectorCannotWriteLetsTheOthersOfItsChunkOut()
    {
        var protector = new FailingProtector();
        await using NotificationStoreFixture fixture = await GroupAsync(
            5,
            real: true,
            extra: services =>
                services.AddSingleton<IBinarySecretProtector>(protector)
        );
        // The fifth item fails in the batch and again on its own.
        protector.Failing = call => call is 5 or 10;
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();

        await dispatcher.FanOutAsync(Database, default);

        Assert.Equal(4, await fixture.CountAsync<MailOutboxRecord>(0));
        Assert.Equal(
            4,
            (await Recipients(fixture)).Count(row =>
                row.State == NotificationRecipientState.Done
            )
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(3));
        await DrainAsync(fixture);
        Assert.Equal(5, await fixture.CountAsync<MailOutboxRecord>(0));
    }

    [Fact]
    public async Task TheFanOutAndItsBatchAddNoSavepointAndRestoreTheFlag()
    {
        await using NotificationStoreFixture fixture = await GroupAsync(
            3,
            real: true
        );
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.Equal(3, await fixture.CountAsync<MailOutboxRecord>(0));
        Assert.Equal(0, fixture.Commands.Savepoints);
        Assert.Contains((true, false), fixture.Commands.Flags);
        Assert.DoesNotContain((false, false), fixture.Commands.Flags);
    }

    [Fact]
    public async Task ASkipNeverOverwritesARecipientThatWasSentMeanwhile()
    {
        await using NotificationStoreFixture fixture = await GroupAsync(2);
        fixture.Directory.Addresses.TryRemove(Subject(2), out _);
        string key = NotificationSubjects.Key(Subject(2));
        var sent = Guid.NewGuid();
        fixture.Outbox.OnEnqueue = async _ =>
        {
            await using DbContext context = fixture.Open(0);
            Assert.Equal(
                1,
                await context
                    .Set<NotificationRecipientRecord>()
                    .Where(row => row.SubjectKey == key)
                    .ExecuteUpdateAsync(update =>
                        update
                            .SetProperty(
                                row => row.State,
                                NotificationRecipientState.Done
                            )
                            .SetProperty(row => row.MailItemId, sent)
                    )
            );
        };

        await DrainAsync(fixture);

        NotificationRecipientRecord other = Assert.Single(
            await Recipients(fixture),
            row => row.SubjectKey == key
        );
        Assert.Equal(NotificationRecipientState.Done, other.State);
        Assert.Equal(sent, other.MailItemId);
    }

    // Only a payload with attachments names its database.
    [Fact]
    public async Task ABatchWritesTheDatabaseIndexIntoThePayload()
    {
        await using NotificationStoreFixture fixture = await GroupAsync(
            1,
            real: true
        );
        MailOutboxItem item = Item("a@example.test", "k-1") with
        {
            Attachments =
            [
                MailAttachment.FromContent("a.csv", "text/csv", [1, 2, 3]),
            ],
        };

        await Batch(fixture).EnqueueManyAndSaveAsync([item], default);

        await using DbContext context = fixture.Open(0);
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        MailOutboxOptions options = fixture
            .Services.GetRequiredService<IOptions<MailOutboxOptions>>()
            .Value;
        MailOutboxEnvelope.ModelContent content = MailOutboxEnvelope.ReadModel(
            row.Id,
            fixture
                .Services.GetRequiredService<IBinarySecretProtector>()
                .Unprotect(
                    MailOutboxEnvelope.ModelScope(options),
                    row.Payload!,
                    options.MaximumPayloadBytes
                ),
            row.Recipient,
            row.FromAddress,
            row.Sender
        );
        Assert.True(content.Versioned);
        Assert.Equal((short)0, content.Database);
    }

    [Fact]
    public Task TwoDispatchersOnOneChunkAfterALeaseExpirySendEachMailOnceOnSqlite() =>
        TwoDispatchersOnOneChunkAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TwoDispatchersOnOneChunkAfterALeaseExpirySendEachMailOnceOnTheTestServer() =>
        TwoDispatchersOnOneChunkAsync(server: true);

    // Server only: SQLite locks the second writer out instead of answering a
    // unique violation.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ABatchThatLosesAMarkerRaceSettlesEachKeyOnTheTestServer()
    {
        await using NotificationStoreFixture fixture = await GroupAsync(
            5,
            real: true,
            server: true
        );
        IMailOutbox single = fixture.Services.GetRequiredService<IMailOutbox>();
        MailEnqueueResult? raced = null;
        int reads = 0;
        // Between the batch's marker read and its save, another enqueue
        // commits one of its keys.
        fixture.Commands.AfterReader = async command =>
        {
            if (
                command.CommandText.Contains(
                    "mail_outbox_markers",
                    StringComparison.Ordinal
                )
                && Interlocked.Increment(ref reads) == 1
            )
            {
                string key = command
                    .Parameters.Cast<DbParameter>()
                    .Select(parameter => parameter.Value)
                    .OfType<string>()
                    .First(value =>
                        value.StartsWith("tn:", StringComparison.Ordinal)
                    );
                raced = await single.EnqueueAndSaveAsync(
                    Item("race@example.test", key)
                );
            }
        };

        await DrainAsync(fixture);

        Assert.NotNull(raced);
        Assert.False(raced.Duplicate);
        // The unique violation really happened.
        Assert.NotEmpty(fixture.Commands.Errors);
        Assert.Equal(5, await fixture.CountAsync<MailOutboxRecord>(0));
        NotificationRecipientRecord[] recipients = await Recipients(fixture);
        Assert.All(recipients, row =>
            Assert.Equal(NotificationRecipientState.Done, row.State)
        );
        Assert.Single(recipients, row => row.MailItemId == raced.ItemId);
    }

    // Only the mail in flight can be sent twice when the writer ignores the
    // deduplication key and the node stops.
    [Fact]
    public async Task AHostWriterIsCalledAndMarkedOneRecipientAtATime()
    {
        HostWriter? writer = null;
        await using NotificationStoreFixture fixture = await GroupAsync(
            5,
            real: true,
            extra: services =>
                services.AddSingleton<IMailOutboxWriter>(provider =>
                    writer = new HostWriter(
                        ActivatorUtilities.CreateInstance<EfMailOutboxWriter>(
                            provider
                        )
                    )
                )
        );
        var done = new List<int>();
        fixture.Services.GetRequiredService<IMailOutbox>();
        writer!.OnEnqueue = async () =>
            done.Add(
                (await Recipients(fixture)).Count(row =>
                    row.State == NotificationRecipientState.Done
                )
            );

        await DrainAsync(fixture);

        Assert.Equal([0, 1, 2, 3, 4], done);
        Assert.Equal(5, await fixture.CountAsync<MailOutboxRecord>(0));
    }

    // The first dispatcher holds its chunk past the lease; the second claims
    // the delivery and enqueues the same chunk, on the server at the same time.
    private static async Task TwoDispatchersOnOneChunkAsync(bool server)
    {
        var slow = new CrashOnce();
        await using NotificationStoreFixture fixture = await GroupAsync(
            50,
            real: true,
            server: server,
            extra: services =>
                services.AddSingleton<IMailOutbox>(provider =>
                    slow.Wrap(
                        ActivatorUtilities.CreateInstance<
                            EfMailOutbox<TenantStoreContext>
                        >(provider)
                    )
                )
        );
        using IHost other = fixture.Build();
        NotificationDispatcher first =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        NotificationDispatcher second =
            other.Services.GetRequiredService<NotificationDispatcher>();
        Task<bool>? taken = null;
        slow.Before = async () =>
        {
            fixture.Clock.Advance(TimeSpan.FromMinutes(3));
            taken = Task.Run(() => second.FanOutAsync(Database, default));
            if (!server)
            {
                await taken;
            }
        };

        await first.FanOutAsync(Database, default);
        Assert.NotNull(taken);
        await taken;
        fixture.Clock.Advance(TimeSpan.FromMinutes(3));
        while (await second.FanOutAsync(Database, default)) { }

        await using DbContext context = fixture.Open(0);
        MailOutboxRecord[] mails = await context
            .Set<MailOutboxRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        Assert.Equal(50, mails.Length);
        Assert.All(await Recipients(fixture), row =>
        {
            Assert.Equal(NotificationRecipientState.Done, row.State);
            Assert.Equal(
                row.MailItemId,
                mails
                    .Single(mail =>
                        mail.DeduplicationKey == "tn:" + row.Id.ToString("N")
                    )
                    .Id
            );
        });
        Assert.Equal(
            NotificationDeliveryState.Done,
            (
                await context
                    .Set<NotificationDeliveryRecord>()
                    .SingleAsync(row =>
                        row.Channel == NotificationDeliveryChannel.Mail
                    )
            ).State
        );
    }

    private static async Task<NotificationStoreFixture> GroupAsync(
        int count,
        bool real = false,
        bool server = false,
        int[]? bad = null,
        Action<IServiceCollection>? extra = null
    )
    {
        NotificationStoreFixture fixture = await CreateAsync(
            server,
            realOutbox: real,
            extra: extra
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, count).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        for (int index = 0; index < members.Length; index++)
        {
            fixture.Directory.Addresses[members[index]] =
                bad?.Contains(index + 1) == true
                    ? "bad\u0001@example.com"
                    : "a"
                        + members[index].UserId.ToString("N")[..8]
                        + "@example.com";
        }
        await fixture.PublishAsync(
            Publication(
                "a/1",
                "s-1",
                InboxAudience.ForGroup("team"),
                type: MailType
            )
        );
        return fixture;
    }

    private static IBatchMailOutbox Batch(NotificationStoreFixture fixture) =>
        (IBatchMailOutbox)fixture.Services.GetRequiredService<IMailOutbox>();

    private static MailOutboxItem Item(string recipient, string key) =>
        new(
            NotificationMailTemplates.AppId,
            NotificationMailTemplates.NotificationKey,
            recipient,
            JsonSerializer.SerializeToElement(new { Title = "t" })
        )
        {
            DeduplicationKey = key,
        };

    private static async Task DrainAsync(NotificationStoreFixture fixture)
    {
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        for (int round = 0; round < 1000; round++)
        {
            if (!await dispatcher.PassAsync(Database, default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The dispatcher never went idle.");
    }

    private static async Task<NotificationRecipientRecord[]> Recipients(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationRecipientRecord>()
            .AsNoTracking()
            .ToArrayAsync();
    }

    private sealed class FailingProtector : IBinarySecretProtector
    {
        private readonly DataProtectionSecretProtector _inner = new(
            new EphemeralDataProtectionProvider()
        );
        private int _calls;

        public Func<int, bool> Failing { get; set; } = _ => false;

        public byte[] Protect(
            SecretProtectionScope scope,
            ReadOnlySpan<byte> plaintext,
            int maximumPlaintextBytes
        ) =>
            Failing(Interlocked.Increment(ref _calls))
                ? throw new InvalidOperationException("key ring")
                : _inner.Protect(scope, plaintext, maximumPlaintextBytes);

        public byte[] Unprotect(
            SecretProtectionScope scope,
            byte[] ciphertext,
            int maximumPlaintextBytes
        ) => _inner.Unprotect(scope, ciphertext, maximumPlaintextBytes);
    }

    private sealed class HostWriter(IMailOutboxWriter inner) : IMailOutboxWriter
    {
        public Func<Task>? OnEnqueue { get; set; }

        public async Task<MailOutboxEnqueueResult> EnqueueAsync(
            MailOutboxItem item,
            DbContext context,
            CancellationToken cancellationToken = default
        )
        {
            if (OnEnqueue is { } hook)
            {
                await hook();
            }
            return await inner.EnqueueAsync(item, context, cancellationToken);
        }

        public Task<bool> AddMarkerAsync(
            string key,
            DbContext context,
            CancellationToken cancellationToken = default
        ) => inner.AddMarkerAsync(key, context, cancellationToken);

        public Task<IReadOnlySet<string>> ExistingMarkersAsync(
            IReadOnlyList<string> keys,
            DbContext context,
            CancellationToken cancellationToken = default
        ) => inner.ExistingMarkersAsync(keys, context, cancellationToken);
    }

    // Lets the first batch commit and then stops the node before the mark; with
    // LostCommit only the acknowledgement of the commit is lost; with Conflict
    // it fails the batch with a DbUpdateException before
    // anything is written, as a lost marker race does.
    private sealed class CrashOnce
    {
        private readonly int[] _count = [0];

        public bool Conflict { get; init; }

        public bool LostCommit { get; init; }

        // When set, runs before the first batch, which then succeeds.
        public Func<Task>? Before { get; set; }

        public CancellationTokenSource Stopping { get; } = new();

        public int Calls => Volatile.Read(ref _count[0]);

        public IMailOutbox Wrap(IMailOutbox inner) => new Wrapper(this, inner);

        private sealed class Wrapper(CrashOnce owner, IMailOutbox inner)
            : IMailOutbox,
                IBatchMailOutbox
        {
            public bool Batches => ((IBatchMailOutbox)inner).Batches;

            public async Task<
                IReadOnlyList<MailEnqueueResult?>
            > EnqueueManyAndSaveAsync(
                IReadOnlyList<MailOutboxItem> items,
                CancellationToken cancellationToken
            )
            {
                bool first = Interlocked.Increment(ref owner._count[0]) == 1;
                if (first && owner.Before is { } before)
                {
                    first = false;
                    await before();
                }
                if (first && owner.Conflict)
                {
                    throw new DbUpdateException("conflict");
                }
                IReadOnlyList<MailEnqueueResult?> results = await (
                    (IBatchMailOutbox)inner
                ).EnqueueManyAndSaveAsync(items, cancellationToken);
                if (first)
                {
                    if (owner.LostCommit)
                    {
                        throw new InvalidOperationException("lost commit");
                    }
                    await owner.Stopping.CancelAsync();
                    throw new OperationCanceledException(owner.Stopping.Token);
                }
                return results;
            }

            public Task<MailEnqueueResult> EnqueueAndSaveAsync(
                MailOutboxItem item,
                CancellationToken cancellationToken = default
            ) => inner.EnqueueAndSaveAsync(item, cancellationToken);

            public Task<bool> CancelAsync(
                Guid id,
                CancellationToken cancellationToken = default
            ) => inner.CancelAsync(id, cancellationToken);

            public Task<MailRequeueResult> RequeueUnknownAsync(
                Guid id,
                CancellationToken cancellationToken = default
            ) => inner.RequeueUnknownAsync(id, cancellationToken);

            public Task<bool> AbandonUnknownAsync(
                Guid id,
                CancellationToken cancellationToken = default
            ) => inner.AbandonUnknownAsync(id, cancellationToken);

            public Task<OffsetPage<MailOutboxEntry>> QueryAsync(
                MailOutboxFilter filter,
                OffsetPaginationRequest page,
                CancellationToken cancellationToken = default
            ) => inner.QueryAsync(filter, page, cancellationToken);

            public Task<MailKeyRingProbe> ProbeKeyRingAsync(
                int sampleSize,
                CancellationToken cancellationToken = default
            ) => inner.ProbeKeyRingAsync(sampleSize, cancellationToken);
        }
    }
}
