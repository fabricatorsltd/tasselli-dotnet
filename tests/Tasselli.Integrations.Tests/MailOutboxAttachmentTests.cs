using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Kernel.Common.Pagination;
using Tasselli.Mailing.MailKit;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed class MailOutboxAttachmentTests
{
    private const string AddressA = "ada@example.test";
    private const string AddressB = "bob@example.test";
    private const string AddressC = "cy@example.test";

    [Fact]
    public Task SqliteMailGoesOutWithItsFilesByValueAndByReference() =>
        SendsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresMailGoesOutWithItsFilesByValueAndByReference() =>
        SendsAsync(true);

    [Fact]
    public Task SqliteEveryAttemptSendsThePinnedBytesOrNothing() =>
        PinnedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresEveryAttemptSendsThePinnedBytesOrNothing() =>
        PinnedAsync(true);

    [Fact]
    public Task SqliteAMissingFileIsRetriedOnceAndThenFails() =>
        MissingAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAMissingFileIsRetriedOnceAndThenFails() =>
        MissingAsync(true);

    [Fact]
    public Task SqliteTheOldNodeStatementsNeverTouchTheThreePrivateStates() =>
        MixedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheOldNodeStatementsNeverTouchTheThreePrivateStates() =>
        MixedAsync(true);

    [Fact]
    public Task SqliteRequeueKeepsTheStateOfTheEnvelopeVersion() =>
        RequeueAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRequeueKeepsTheStateOfTheEnvelopeVersion() =>
        RequeueAsync(true);

    [Fact]
    public Task SqliteTheErasureKeepsTheAttachmentsOfOtherRecipientsMail() =>
        ErasureAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheErasureKeepsTheAttachmentsOfOtherRecipientsMail() =>
        ErasureAsync(true);

    [Fact]
    public async Task TheWriterRefusesWhatThePolicyRefusesAndWhatDoesNotFit()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            options => options.MaximumPayloadBytes = 16 * 1024 * 1024,
            services =>
                services.Configure<MailAttachmentOptions>(options =>
                {
                    options.MaximumTotalBytes = 20 * 1024 * 1024;
                    options.MaximumInFlightBytes = 64 * 1024 * 1024;
                })
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailOutboxItem bad = MailOutboxFixture.Item() with
        {
            Attachments = [Csv("report.exe", 10)],
        };
        MailAttachmentException refused =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                outbox.EnqueueAndSaveAsync(bad)
            );
        Assert.Equal(MailAttachmentFailure.NotAllowed, refused.Failure);
        MailOutboxItem large = MailOutboxFixture.Item() with
        {
            Attachments = [Csv("big.csv", 9 * 1024 * 1024)],
        };
        MailAttachmentException tooLarge =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                outbox.EnqueueAndSaveAsync(large)
            );
        Assert.Equal(MailAttachmentFailure.TooLarge, tooLarge.Failure);
        MailOutboxItem referenced = MailOutboxFixture.Item() with
        {
            Attachments =
            [
                MailAttachment.FromReference(
                    "big.csv",
                    "text/csv",
                    Describe("r1", new byte[15 * 1024 * 1024])
                ),
            ],
        };
        Assert.False((await outbox.EnqueueAndSaveAsync(referenced)).Duplicate);
        MailOutboxItem forged = MailOutboxFixture.Item() with
        {
            Attachments =
            [
                MailAttachment.FromReference(
                    "a.csv",
                    "text/csv",
                    new("Bad Kind", "r", "1", 10, new('a', 64))
                ),
            ],
        };
        Assert.Equal(
            MailAttachmentFailure.NotAllowed,
            (
                await Assert.ThrowsAsync<MailAttachmentException>(() =>
                    outbox.EnqueueAndSaveAsync(forged)
                )
            ).Failure
        );
        await using MailOutboxContext check = fixture.CreateDbContext();
        Assert.Equal(1, await check.Set<MailOutboxRecord>().CountAsync());
    }

    [Fact]
    public async Task ADatabaseIndexIsWrittenAndCheckedWhenARouterIsRegistered()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var source = new Store();
        byte[] bytes = Bytes(64);
        source.Add("r1", bytes);
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
            {
                services.AddSingleton<IMailAttachmentSource>(source);
                services.AddSingleton<ITenantDatabaseRouter>(
                    new FakeRouter(0, 0)
                );
            }
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item() with
            {
                Attachments = [Reference("a.csv", "r1", bytes)],
            }
        );
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Single(transport.Sent);
        Assert.Equal((short)0, Assert.Single(source.Requests).DatabaseIndex);
    }

    [Fact]
    public async Task APayloadWrittenToAnotherDatabaseIsNeverSentOrResolved()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var source = new Store();
        byte[] bytes = Bytes(64);
        source.Add("r1", bytes);
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
            {
                services.AddSingleton<IMailAttachmentSource>(source);
                services.AddSingleton<ITenantDatabaseRouter>(
                    new FakeRouter(0, 5)
                );
            }
        );
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    Attachments = [Reference("a.csv", "r1", bytes)],
                }
            );
        await Dispatcher(provider).DispatchOnceAsync();
        Assert.Empty(transport.Sent);
        Assert.Empty(source.Requests);
        MailOutboxRecord row = await RowAsync(fixture, queued.ItemId);
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal("PayloadUnreadable", row.LastError);
    }

    [Fact]
    public async Task TheWriterRefusesAnAttachmentWhenTheRouterKnowsNoIndex()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            extra: services =>
                services.AddSingleton<ITenantDatabaseRouter>(
                    new FakeRouter(0, null)
                )
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    Attachments = [Csv("a.csv", 10)],
                }
            )
        );
        MailEnqueueResult plain = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item()
        );
        Assert.False(plain.Duplicate);
    }

    [Fact]
    public async Task ATamperedEnvelopeIsUnreadableAndNeverSent()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        IBinarySecretProtector protector =
            provider.GetRequiredService<IBinarySecretProtector>();
        MailOutboxOptions settings = provider
            .GetRequiredService<IOptions<MailOutboxOptions>>()
            .Value;
        SecretProtectionScope scope = MailOutboxEnvelope.ModelScope(settings);
        MailOutboxItem item = MailOutboxFixture.Item() with
        {
            Attachments = [Csv("a.csv", 40), Csv("b.csv", 30)],
        };
        Guid truncated = (await outbox.EnqueueAndSaveAsync(item)).ItemId;
        Guid forged = (await outbox.EnqueueAndSaveAsync(item)).ItemId;
        Guid first = (await outbox.EnqueueAndSaveAsync(item)).ItemId;
        Guid second = (await outbox.EnqueueAndSaveAsync(item)).ItemId;
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            byte[] Plain(MailOutboxRecord row) =>
                protector.Unprotect(
                    scope,
                    row.Payload!,
                    settings.MaximumPayloadBytes
                );
            byte[] Protect(byte[] plain) =>
                protector.Protect(scope, plain, settings.MaximumPayloadBytes);
            DbSet<MailOutboxRecord> set = context.Set<MailOutboxRecord>();
            MailOutboxRecord cut = await set.SingleAsync(row =>
                row.Id == truncated
            );
            cut.Payload = Protect(Plain(cut)[..^1]);
            MailOutboxRecord longer = await set.SingleAsync(row =>
                row.Id == forged
            );
            byte[] grown = [.. Plain(longer), 7];
            longer.Payload = Protect(grown);
            MailOutboxRecord a = await set.SingleAsync(row => row.Id == first);
            MailOutboxRecord b = await set.SingleAsync(row => row.Id == second);
            b.Payload = a.Payload;
            await context.SaveChangesAsync();
        }
        Assert.Equal(4, await Dispatcher(provider).DispatchOnceAsync());
        foreach (Guid id in new[] { truncated, forged, second })
        {
            MailOutboxRecord row = await RowAsync(fixture, id);
            Assert.Equal(MailOutboxState.Failed, row.State);
            Assert.Equal("PayloadUnreadable", row.LastError);
        }
        Assert.Equal(
            MailOutboxState.Accepted,
            (await RowAsync(fixture, first)).State
        );
        Assert.Single(transport.Sent);
    }

    [Fact]
    public async Task ABusyBudgetReleasesTheItemWithoutSpendingAnAttempt()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var source = new Store();
        byte[] whole = Bytes(1000);
        byte[] part = Bytes(600);
        source.Add("held", whole);
        source.Add("r1", part);
        var transport = new RecordingTransport();
        var clock = new HeldTimers(fixture.Clock);
        await using ServiceProvider provider = fixture.Services(
            transport,
            options =>
            {
                options.SubmitTimeout = TimeSpan.FromSeconds(5);
                options.MaxClockSkew = TimeSpan.Zero;
                options.Lease = TimeSpan.FromSeconds(20);
            },
            services =>
            {
                services.AddSingleton<TimeProvider>(clock);
                services.AddSingleton<IMailAttachmentSource>(source);
                services.Configure<MailAttachmentOptions>(options =>
                {
                    options.MaximumTotalBytes = 1000;
                    options.MaximumInFlightBytes = 1000;
                    options.SourceTimeout = TimeSpan.FromSeconds(1);
                });
            }
        );
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    Attachments = [Reference("a.csv", "r1", part)],
                }
            );
        using MailAttachmentResolution held =
            await MailAttachments.ResolveAsync(
                Mail(Reference("held.csv", "held", whole)),
                source,
                provider.GetRequiredService<MailAttachmentPolicy>(),
                null,
                CancellationToken.None
            );
        // The wait is half the lease; the test fires it instead of waiting.
        Task<int> dispatching = Dispatcher(provider).DispatchOnceAsync();
        await clock.FireAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(1, await dispatching);
        Assert.Empty(transport.Sent);
        MailOutboxRecord released = await RowAsync(fixture, queued.ItemId);
        Assert.Equal(OutboxStates.PendingWithAttachments, released.State);
        Assert.Equal(0, released.Attempts);
        Assert.Null(released.LeaseToken);
        Assert.True(
            released.DueUtcTicks
                >= fixture.Clock.GetUtcNow().UtcTicks
                    + TimeSpan.FromSeconds(5).Ticks
        );
        Assert.Equal(0, await Deliveries(fixture));
        held.Dispose();
        fixture.Clock.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Single(transport.Sent);
    }

    [Fact]
    public async Task TheBudgetIsReleasedOnEveryPathThatEndsASubmission()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var source = new Store();
        byte[] whole = Bytes(1000);
        source.Add("r1", whole);
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
            {
                services.AddSingleton<IMailAttachmentSource>(source);
                services.Configure<MailAttachmentOptions>(options =>
                {
                    options.MaximumTotalBytes = 1000;
                    options.MaximumInFlightBytes = 1000;
                    options.SourceTimeout = TimeSpan.FromSeconds(1);
                });
            }
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        Func<
            OutgoingMail,
            CancellationToken,
            Task<MailSubmission>
        >[] behaviors =
        [
            (mail, _) =>
                Task.FromResult(
                    new MailSubmission(mail.MessageId, DateTimeOffset.UnixEpoch)
                ),
            (_, _) =>
                Task.FromException<MailSubmission>(
                    new MailSubmissionException(MailFailure.Unavailable)
                ),
            (_, _) =>
                Task.FromException<MailSubmission>(
                    new MailSubmissionException(MailFailure.UnknownOutcome)
                ),
            (_, _) =>
                Task.FromException<MailSubmission>(
                    new InvalidOperationException()
                ),
            async (mail, token) =>
            {
                await using MailOutboxContext context =
                    fixture.CreateDbContext();
                await context
                    .Set<MailOutboxRecord>()
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                row => row.LeaseToken,
                                Guid.NewGuid()
                            ),
                        token
                    );
                return new MailSubmission(
                    mail.MessageId,
                    DateTimeOffset.UnixEpoch
                );
            },
        ];
        async Task EndsAsync(CancellationTokenSource? stopping)
        {
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    Attachments = [Reference("a.csv", "r1", whole)],
                }
            );
            Assert.Equal(
                1,
                await Dispatcher(provider)
                    .DispatchOnceAsync(stopping?.Token ?? default)
            );
            source.Open = null;
            await using MailOutboxContext cleanup = fixture.CreateDbContext();
            await cleanup.Set<MailOutboxRecord>().ExecuteDeleteAsync();
            await AssertBudgetFreeAsync(provider, source, whole);
        }
        foreach (
            Func<
                OutgoingMail,
                CancellationToken,
                Task<MailSubmission>
            > behavior in behaviors
        )
        {
            transport.Behavior = behavior;
            await EndsAsync(null);
        }
        Assert.Equal(behaviors.Length, transport.Sent.Count);
        transport.Behavior = null;
        source.Open = (_, _) => Task.FromResult<Stream?>(null);
        await EndsAsync(null);
        byte[] other = [.. whole];
        other[0] = (byte)'!';
        source.Open = (_, _) =>
            Task.FromResult<Stream?>(new MemoryStream(other));
        await EndsAsync(null);
        using (var stopping = new CancellationTokenSource())
        {
            source.Open = async (_, token) =>
            {
                await stopping.CancelAsync();
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return null;
            };
            await EndsAsync(stopping);
        }
        Assert.Equal(behaviors.Length, transport.Sent.Count);
        using (var stopping = new CancellationTokenSource())
        {
            transport.Behavior = async (mail, _) =>
            {
                await stopping.CancelAsync();
                return new MailSubmission(
                    mail.MessageId,
                    DateTimeOffset.UnixEpoch
                );
            };
            await EndsAsync(stopping);
        }
        Assert.Equal(behaviors.Length + 1, transport.Sent.Count);
    }

    [Fact]
    public void AnOutboxHostWithoutAttachmentsStartsWithASmallSmtpBudget()
    {
        var services = new ServiceCollection();
        services.AddTasselliMail(options =>
        {
            options.Host = "smtp.example.test";
            options.MaximumMimeBytes = 5_000_000;
        });
        services.AddTasselliMailOutbox<MailOutboxContext>(options =>
        {
            options.MessageIdDomain = "mail.test";
            options.DefaultFrom = "noreply@app.test";
        });
        using ServiceProvider provider = services.BuildServiceProvider();
        provider.GetRequiredService<IStartupValidator>().Validate();
        Assert.NotNull(
            provider.GetRequiredService<IOptions<MailAttachmentOptions>>().Value
        );
    }

    [Fact]
    public async Task ThePreviewHoldsNoAttachment()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            previews: options => options.Enabled = true
        );
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    Attachments = [Csv("payroll-ada.csv", 40)],
                }
            );
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        IMailPreviewReader reader =
            provider.GetRequiredService<IMailPreviewReader>();
        LocalizedMail? preview = await reader.ReadAsync(queued.ItemId);
        Assert.NotNull(preview);
        Assert.DoesNotContain(
            "payroll-ada",
            preview.Subject + preview.TextBody + preview.HtmlBody,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void TheEnvelopeRoundTripsMixedFormsAndStaysVersionOneWithoutFiles()
    {
        var id = Guid.NewGuid();
        MailAttachment reference = Reference("rows.csv", "r1", Bytes(30));
        MailOutboxItem item = MailOutboxFixture.Item() with
        {
            Attachments = [Csv("a.csv", 25), reference, Pdf("b.pdf", 40)],
        };
        byte[] versioned = MailOutboxEnvelope.Model(id, item, 3);
        Assert.Equal(2, versioned[0]);
        MailOutboxEnvelope.ModelContent read = MailOutboxEnvelope.ReadModel(
            id,
            versioned,
            item.Recipient,
            null,
            null
        );
        Assert.True(read.Versioned);
        Assert.Equal((short?)3, read.Database);
        Assert.Equal(
            ["a.csv", "rows.csv", "b.pdf"],
            [.. read.Attachments.Select(file => file.FileName)]
        );
        Assert.Equal(
            [.. item.Attachments[0].Content],
            [.. read.Attachments[0].Content]
        );
        Assert.Equal(reference.Reference, read.Attachments[1].Reference);
        Assert.Equal(
            [.. item.Attachments[2].Content],
            [.. read.Attachments[2].Content]
        );
        byte[] plain = MailOutboxEnvelope.Model(
            id,
            MailOutboxFixture.Item(),
            null
        );
        Assert.Equal(1, plain[0]);
        MailOutboxEnvelope.ModelContent old = MailOutboxEnvelope.ReadModel(
            id,
            plain,
            item.Recipient,
            null,
            null
        );
        Assert.False(old.Versioned);
        Assert.Empty(old.Attachments);
        Assert.Null(old.Database);
        byte[] withoutDatabase = MailOutboxEnvelope.Model(id, item, null);
        Assert.Null(
            MailOutboxEnvelope
                .ReadModel(id, withoutDatabase, item.Recipient, null, null)
                .Database
        );
    }

    [Fact]
    public async Task TheKeyRingProbeReadsVersionOneAndTwoPayloads()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item("bob@example.test") with
            {
                Attachments = [Csv("a.csv", 10)],
            }
        );
        MailKeyRingProbe probe = await outbox.ProbeKeyRingAsync(10);
        Assert.Equal(2, probe.Sampled);
        Assert.Equal(0, probe.Failed);
    }

    [Fact]
    public void TheLeaseMustCoverTheSourceCallsOfAWholeItem()
    {
        static MailOutboxOptions Options(TimeSpan lease) =>
            new()
            {
                MessageIdDomain = "mail.test",
                Lease = lease,
                SubmitTimeout = TimeSpan.FromSeconds(60),
                MaxClockSkew = TimeSpan.FromSeconds(30),
            };
        Assert.Equal(TimeSpan.FromMinutes(10), new MailOutboxOptions().Lease);
        Assert.True(Options(TimeSpan.FromSeconds(450)).IsValid());
        Assert.False(Options(TimeSpan.FromSeconds(449)).IsValid());
        Assert.True(
            Options(TimeSpan.FromSeconds(200)).IsValid(TimeSpan.FromSeconds(5))
        );
        Assert.False(
            Options(TimeSpan.FromSeconds(199)).IsValid(TimeSpan.FromSeconds(5))
        );
        Assert.False(
            Options(TimeSpan.FromMinutes(6)).IsValid(TimeSpan.FromSeconds(60))
        );
    }

    [Fact]
    public void TheClassifierFailsOrRetriesEachAttachmentOutcome()
    {
        var classifier = new DefaultMailFailureClassifier(
            new MailOutboxOptions()
        );
        MailFailureVerdict Verdict(
            MailAttachmentException error,
            int attempt = 1,
            MailFailureStage stage = MailFailureStage.Prepare
        ) =>
            classifier.Classify(
                new(
                    new MailOutboxEntry(
                        Guid.NewGuid(),
                        "qa",
                        "welcome",
                        AddressA,
                        null,
                        null,
                        "m@mail.test",
                        MailOutboxState.Leased,
                        attempt,
                        null,
                        null,
                        DateTimeOffset.UnixEpoch
                    ),
                    attempt,
                    stage,
                    error,
                    false
                )
            );
        var missing = new MailAttachmentException(
            MailAttachmentFailure.Missing
        );
        Assert.Equal(
            (MailRetryDecision.Retry, "AttachmentMissing"),
            (Verdict(missing).Decision, Verdict(missing).Reason)
        );
        Assert.Equal(MailRetryDecision.Fail, Verdict(missing, 2).Decision);
        Assert.Equal(
            MailRetryDecision.Fail,
            Verdict(
                new MailAttachmentException(MailAttachmentFailure.Missing)
                {
                    NoSource = true,
                }
            ).Decision
        );
        foreach (
            (
                MailAttachmentFailure failure,
                MailRetryDecision decision,
                string reason
            ) in new[]
            {
                (
                    MailAttachmentFailure.Mismatch,
                    MailRetryDecision.Fail,
                    "AttachmentMismatch"
                ),
                (
                    MailAttachmentFailure.TooLarge,
                    MailRetryDecision.Fail,
                    "AttachmentTooLarge"
                ),
                (
                    MailAttachmentFailure.NotAllowed,
                    MailRetryDecision.Fail,
                    "AttachmentNotAllowed"
                ),
                (
                    MailAttachmentFailure.Unavailable,
                    MailRetryDecision.Retry,
                    "AttachmentUnavailable"
                ),
            }
        )
        {
            MailFailureVerdict verdict = Verdict(new(failure), 4);
            Assert.Equal(decision, verdict.Decision);
            Assert.Equal(reason, verdict.Reason);
        }
    }

    [Fact]
    public void NoStoreSourceNamesAStatePublicValueOutsideTheStateHelper()
    {
        string directory = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(directory, "Tasselli.slnx")))
        {
            directory = Path.GetDirectoryName(directory)!;
        }
        string[] files = Directory.GetFiles(
            Path.Combine(
                directory,
                "src",
                "Tasselli.Infrastructure",
                "Mailing"
            ),
            "*.cs"
        );
        Assert.NotEmpty(files);
        string[] offenders =
        [
            .. files
                .Where(file => Path.GetFileName(file) != "OutboxStates.cs")
                .Where(file =>
                    System.Text.RegularExpressions.Regex.IsMatch(
                        File.ReadAllText(file),
                        @"MailOutboxState\s*\.\s*(Pending|Leased|Submitting)\b"
                            + @"|\bState\s*[!=]=\s*OutboxStates\s*\.\s*"
                            + @"(Pending|Leased|Submitting)\b",
                        System.Text.RegularExpressions.RegexOptions.None,
                        TimeSpan.FromSeconds(5)
                    )
                )
                .Select(Path.GetFileName)!,
        ];
        Assert.Empty(offenders);
    }

    [Fact]
    public void ThePrivateStatesMapBackToTheirPublicOnes()
    {
        Assert.Equal((MailOutboxState)8, OutboxStates.PendingWithAttachments);
        Assert.Equal((MailOutboxState)9, OutboxStates.LeasedWithAttachments);
        Assert.Equal(
            (MailOutboxState)10,
            OutboxStates.SubmittingWithAttachments
        );
        Assert.Equal(
            MailOutboxState.Pending,
            OutboxStates.Public((MailOutboxState)8)
        );
        Assert.Equal(
            MailOutboxState.Leased,
            OutboxStates.Public((MailOutboxState)9)
        );
        Assert.Equal(
            MailOutboxState.Submitting,
            OutboxStates.Public((MailOutboxState)10)
        );
        Assert.Equal(
            MailOutboxState.Accepted,
            OutboxStates.Public(MailOutboxState.Accepted)
        );
    }

    private static async Task SendsAsync(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var source = new Store();
        byte[] csv = Encoding.UTF8.GetBytes("a,b\n1,2\n");
        source.Add("r-csv", csv);
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailAttachmentSource>(source)
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailAttachment inline = Pdf("statement.pdf", 120);
        MailEnqueueResult queued = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item() with
            {
                Attachments = [inline, Reference("rows.csv", "r-csv", csv)],
            }
        );
        MailOutboxRecord row = await RowAsync(fixture, queued.ItemId);
        Assert.Equal(OutboxStates.PendingWithAttachments, row.State);
        var page = (OffsetPaginationRequest)
            PaginationParser.Parse(new(Page: 1, PageSize: 5)).Value;
        MailOutboxEntry entry = Assert.Single(
            (
                await outbox.QueryAsync(
                    new() { State = MailOutboxState.Pending },
                    page
                )
            ).Items
        );
        Assert.Equal(MailOutboxState.Pending, entry.State);
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        OutgoingMail sent = Assert.Single(transport.Sent);
        Assert.Equal(2, sent.Attachments.Length);
        Assert.Equal([.. inline.Content], [.. sent.Attachments[0].Content]);
        Assert.Equal(csv, sent.Attachments[1].Content.ToArray());
        Assert.All(sent.Attachments, file => Assert.Null(file.Reference));
        MailAttachmentRequest request = Assert.Single(source.Requests);
        Assert.Null(request.DatabaseIndex);
        Assert.Equal(queued.ItemId, request.OutboxItemId);
        Assert.Equal("qa", request.AppId);
        MailOutboxRecord done = await RowAsync(fixture, queued.ItemId);
        Assert.Equal(MailOutboxState.Accepted, done.State);
        Assert.Null(done.Payload);
        Assert.Equal(1, await Deliveries(fixture));
    }

    private static async Task PinnedAsync(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var source = new Store();
        byte[] pinned = Bytes(200);
        source.Add("r1", pinned);
        var transport = new RecordingTransport();
        int attempts = 0;
        transport.Behavior = (mail, _) =>
            ++attempts == 1
                ? Task.FromException<MailSubmission>(
                    new MailSubmissionException(MailFailure.Unavailable)
                )
                : Task.FromResult(
                    new MailSubmission(mail.MessageId, DateTimeOffset.UnixEpoch)
                );
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailAttachmentSource>(source)
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult retried = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item() with
            {
                Attachments = [Reference("a.csv", "r1", pinned)],
            }
        );
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        fixture.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Equal(2, transport.Sent.Count);
        Assert.All(transport.Sent, mail =>
            Assert.Equal(pinned, mail.Attachments[0].Content.ToArray())
        );
        Assert.Equal(2, source.Requests.Count);
        Assert.Equal(
            MailOutboxState.Accepted,
            (await RowAsync(fixture, retried.ItemId)).State
        );
        // The revision changed after enqueue: the item fails with no send.
        source.Add("r1", [.. Bytes(200).Select(value => (byte)(value ^ 1))]);
        transport.Behavior = null;
        MailEnqueueResult changed = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item("bob@example.test") with
            {
                Attachments = [Reference("a.csv", "r1", pinned)],
            }
        );
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Equal(2, transport.Sent.Count);
        MailOutboxRecord failed = await RowAsync(fixture, changed.ItemId);
        Assert.Equal(MailOutboxState.Failed, failed.State);
        Assert.Equal("AttachmentMismatch", failed.LastError);
        Assert.Null(failed.Payload);
    }

    private static async Task MissingAsync(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var source = new Store();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailAttachmentSource>(source)
        );
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    Attachments = [Reference("a.csv", "gone", Bytes(50))],
                }
            );
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        MailOutboxRecord first = await RowAsync(fixture, queued.ItemId);
        Assert.Equal(OutboxStates.PendingWithAttachments, first.State);
        Assert.Equal("AttachmentMissing", first.LastError);
        Assert.Equal(1, first.Attempts);
        fixture.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        MailOutboxRecord second = await RowAsync(fixture, queued.ItemId);
        Assert.Equal(MailOutboxState.Failed, second.State);
        Assert.Equal("AttachmentMissing", second.LastError);
        Assert.Equal(2, second.Attempts);
        Assert.Empty(transport.Sent);

        // No source at all fails at once.
        var plain = new RecordingTransport();
        await using ServiceProvider without = fixture.Services(plain);
        MailEnqueueResult none = await without
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item("bob@example.test") with
                {
                    Attachments = [Reference("a.csv", "gone", Bytes(50))],
                }
            );
        Assert.Equal(1, await Dispatcher(without).DispatchOnceAsync());
        MailOutboxRecord immediate = await RowAsync(fixture, none.ItemId);
        Assert.Equal(MailOutboxState.Failed, immediate.State);
        Assert.Equal(1, immediate.Attempts);
    }

    // The statements below are the 0.34.0 claim and sweep over the public
    // states, as the previous dispatcher runs them.
    private static async Task MixedAsync(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            options => options.ResendUnknownOutcome = true
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        long past = fixture.Clock.GetUtcNow().UtcTicks - 1;
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        var ids = new List<Guid>();
        foreach (
            MailOutboxState state in new[]
            {
                (MailOutboxState)8,
                (MailOutboxState)9,
                (MailOutboxState)10,
            }
        )
        {
            Guid id = (
                await outbox.EnqueueAndSaveAsync(
                    MailOutboxFixture.Item(
                        "u" + (int)state + "@example.test"
                    ) with
                    {
                        Attachments = [Csv("a.csv", 20)],
                    }
                )
            ).ItemId;
            ids.Add(id);
            (int claimed, int swept) = await OldNodeAsync(
                fixture,
                id,
                state,
                past,
                now
            );
            Assert.Equal(0, claimed);
            Assert.Equal(0, swept);
            Assert.Equal(state, (await RowAsync(fixture, id)).State);
        }
        // QueryAsync names them Pending, Leased and Submitting.
        var page = (OffsetPaginationRequest)
            PaginationParser.Parse(new(Page: 1, PageSize: 10)).Value;
        MailOutboxEntry[] entries =
        [
            .. (await outbox.QueryAsync(new(), page)).Items,
        ];
        Assert.Equal(
            [
                MailOutboxState.Pending,
                MailOutboxState.Leased,
                MailOutboxState.Submitting,
            ],
            [
                .. ids.Select(id =>
                        entries.Single(entry => entry.Id == id).State
                    )
                    .Order(),
            ]
        );
        // A 0.35.0 dispatcher claims the expired claim, resends the expired
        // submission and sends the queued one, each keeping its private state.
        Assert.Equal(2, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Equal(
            OutboxStates.PendingWithAttachments,
            (await RowAsync(fixture, ids[2])).State
        );
        fixture.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Equal(3, transport.Sent.Count);
        foreach (Guid id in ids)
        {
            Assert.Equal(
                MailOutboxState.Accepted,
                (await RowAsync(fixture, id)).State
            );
        }
    }

    private static async Task<(int Claimed, int Swept)> OldNodeAsync(
        MailOutboxFixture fixture,
        Guid id,
        MailOutboxState raw,
        long past,
        long now
    )
    {
        await using MailOutboxContext context = fixture.CreateDbContext();
        await context
            .Set<MailOutboxRecord>()
            .Where(row => row.Id == id)
            .ExecuteUpdateAsync(update =>
                update
                    .SetProperty(row => row.State, raw)
                    .SetProperty(row => row.Attempts, 1)
                    .SetProperty(row => row.LeaseToken, Guid.NewGuid())
                    .SetProperty(row => row.LeaseExpiresUtcTicks, past)
                    .SetProperty(row => row.DueUtcTicks, past)
            );
        int claimed = await context
            .Set<MailOutboxRecord>()
            .Where(row =>
                row.Id == id
                && (
                    row.State == MailOutboxState.Pending
                        && row.DueUtcTicks <= now
                    || row.State == MailOutboxState.Leased
                        && row.LeaseExpiresUtcTicks <= now
                )
            )
            .ExecuteUpdateAsync(update =>
                update.SetProperty(row => row.State, MailOutboxState.Leased)
            );
        int swept = await context
            .Set<MailOutboxRecord>()
            .Where(row =>
                row.Id == id
                && row.State == MailOutboxState.Submitting
                && row.LeaseExpiresUtcTicks <= now
            )
            .ExecuteUpdateAsync(update =>
                update.SetProperty(
                    row => row.State,
                    MailOutboxState.UnknownOutcome
                )
            );
        return (claimed, swept);
    }

    private static async Task RequeueAsync(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        Guid withFiles = (
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    Attachments = [Csv("a.csv", 10)],
                }
            )
        ).ItemId;
        Guid plain = (
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item("bob@example.test")
            )
        ).ItemId;
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            await context
                .Set<MailOutboxRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            MailOutboxState.UnknownOutcome
                        )
                        .SetProperty(row => row.CompletedUtcTicks, 1L)
                );
        }
        Assert.Equal(
            MailRequeueResult.Requeued,
            await outbox.RequeueUnknownAsync(withFiles)
        );
        Assert.Equal(
            MailRequeueResult.Requeued,
            await outbox.RequeueUnknownAsync(plain)
        );
        Assert.Equal(
            OutboxStates.PendingWithAttachments,
            (await RowAsync(fixture, withFiles)).State
        );
        Assert.Equal(
            MailOutboxState.Pending,
            (await RowAsync(fixture, plain)).State
        );
        Assert.True(await outbox.CancelAsync(withFiles));
        Assert.Equal(
            MailOutboxState.Cancelled,
            (await RowAsync(fixture, withFiles)).State
        );
    }

    private static async Task ErasureAsync(bool postgres)
    {
        await using var mail = new MailHarness(postgres);
        await mail.InitializeAsync();
        MailAttachment file = Pdf("statement.pdf", 90);
        MailAttachment reference = Reference("rows.csv", "r1", Bytes(30));
        Guid kept = (
            await mail.Outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item(AddressB) with
                {
                    Cc = [AddressA, AddressC],
                    Attachments = [file, reference],
                }
            )
        ).ItemId;
        await mail.Outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item(AddressC) with
            {
                Cc = [AddressA],
                Attachments = [file],
            }
        );
        Guid own = (
            await mail.Outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item(AddressA) with
                {
                    Attachments = [file],
                }
            )
        ).ItemId;
        await mail.EraseAsync(mail.Scope(AddressA));
        MailOutboxRecord after = await mail.RowAsync(kept);
        Assert.Equal(OutboxStates.PendingWithAttachments, after.State);
        MailOutboxEnvelope.ModelContent model = mail.Model(after);
        Assert.Equal([AddressC], [.. model.Cc]);
        Assert.True(model.Versioned);
        Assert.Null(model.Database);
        Assert.Equal(2, model.Attachments.Length);
        Assert.Equal(file.FileName, model.Attachments[0].FileName);
        Assert.Equal([.. file.Content], [.. model.Attachments[0].Content]);
        Assert.Equal(reference.Reference, model.Attachments[1].Reference);
        await using MailOutboxContext check = mail.Fixture.CreateDbContext();
        Assert.Null(
            await check
                .Set<MailOutboxRecord>()
                .FirstOrDefaultAsync(row => row.Id == own)
        );
        Assert.Equal(2, await mail.DispatchAsync());
        OutgoingMail sent = Assert.Single(mail.Transport.Sent);
        Assert.Empty(sent.Cc);
        Assert.Equal([.. file.Content], [.. sent.Attachments[0].Content]);
    }

    private static async Task AssertBudgetFreeAsync(
        ServiceProvider provider,
        Store source,
        byte[] whole
    )
    {
        using MailAttachmentResolution free =
            await MailAttachments.ResolveAsync(
                Mail(Reference("x.csv", "r1", whole)),
                source,
                provider.GetRequiredService<MailAttachmentPolicy>(),
                null,
                new MailAttachmentResolveContext
                {
                    ReleaseAfter = TimeSpan.FromMilliseconds(300),
                },
                CancellationToken.None
            );
        Assert.Single(free.Mail.Attachments);
    }

    private static async Task<int> Deliveries(MailOutboxFixture fixture)
    {
        await using MailOutboxContext context = fixture.CreateDbContext();
        return await context.Set<MailDeliveryLogRecord>().CountAsync();
    }

    private static async Task<MailOutboxRecord> RowAsync(
        MailOutboxFixture fixture,
        Guid id
    )
    {
        await using MailOutboxContext context = fixture.CreateDbContext();
        return await context
            .Set<MailOutboxRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.Id == id);
    }

    private static MailOutboxDispatcher<MailOutboxContext> Dispatcher(
        ServiceProvider provider
    ) => provider.GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>();

    private static OutgoingMail Mail(params MailAttachment[] attachments) =>
        new(
            "attach@mail.test",
            "noreply@app.test",
            [AddressB],
            "Subject",
            "Body"
        )
        {
            Attachments = [.. attachments],
        };

    private static MailAttachmentReference Describe(string id, byte[] bytes) =>
        new(
            "report.csv",
            id,
            "1",
            bytes.Length,
            Convert.ToHexStringLower(SHA256.HashData(bytes))
        );

    private static MailAttachment Reference(
        string name,
        string id,
        byte[] bytes
    ) => MailAttachment.FromReference(name, "text/csv", Describe(id, bytes));

    private static MailAttachment Csv(string name, int size) =>
        MailAttachment.FromContent(name, "text/csv", [.. Bytes(size)]);

    private static MailAttachment Pdf(string name, int size) =>
        MailAttachment.FromContent(
            name,
            "application/pdf",
            [.. "%PDF-1.7\n"u8, .. Bytes(size - 9)]
        );

    private static byte[] Bytes(int length) =>
        [
            .. Enumerable
                .Range(0, length)
                .Select(index => (byte)('a' + index % 26)),
        ];

    private sealed class Store : IMailAttachmentSource
    {
        private readonly Dictionary<string, byte[]> _store = [];

        public ConcurrentQueue<MailAttachmentRequest> Requests { get; } = new();

        public Func<
            MailAttachmentRequest,
            CancellationToken,
            Task<Stream?>
        >? Open { get; set; }

        public void Add(string id, byte[] bytes) => _store[id] = bytes;

        public Task<Stream?> OpenAsync(
            MailAttachmentRequest request,
            CancellationToken cancellationToken
        )
        {
            Requests.Enqueue(request);
            if (Open is not null)
            {
                return Open(request, cancellationToken);
            }
            return Task.FromResult<Stream?>(
                _store.TryGetValue(
                    request.Reference.RecordId,
                    out byte[]? bytes
                )
                    ? new MemoryStream(bytes)
                    : null
            );
        }
    }

    // The fixture's time, with timers that fire only when the test fires them.
    private sealed class HeldTimers(TimeProvider time) : TimeProvider
    {
        private readonly ConcurrentQueue<(TimeSpan Due, Action Fire)> _timers =
            new();

        public override DateTimeOffset GetUtcNow() => time.GetUtcNow();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            _timers.Enqueue((dueTime, () => callback(state)));
            return new HeldTimer();
        }

        public async Task FireAsync(TimeSpan due)
        {
            for (int index = 0; index < 500; index++)
            {
                foreach ((TimeSpan delay, Action fire) in _timers)
                {
                    if (delay == due)
                    {
                        fire();
                        return;
                    }
                }
                await Task.Delay(10);
            }
            Assert.Fail("No timer of " + due + " was created.");
        }

        private sealed class HeldTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;

            public void Dispose() { }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class FakeRouter(short account, short? written)
        : ITenantDatabaseRouter
    {
        public TenantDatabase AccountDatabase { get; } = new(account);

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<TenantDatabase?>(AccountDatabase);

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<TenantDatabase?>(
                index == account ? AccountDatabase : null
            );

        public async IAsyncEnumerable<TenantDatabase> AllAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken
        )
        {
            await Task.CompletedTask;
            yield return AccountDatabase;
        }

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(written);

        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
