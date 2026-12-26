using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

// The HttpClient activities are process-wide: a host with Tasselli
// observability running in parallel strips url.full from every one of them,
// so the suite that reads those tags runs alone.
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class GraphHttpTelemetryCollection
{
    public const string Name = "Graph HTTP telemetry";
}

[Collection(GraphHttpTelemetryCollection.Name)]
public sealed class GraphLargeMailTests
{
    private const string Bearer = "Bearer runtime-token-canary";
    private const long Ceiling = 4_000_000;

    [Fact]
    public async Task MailThatFitsTheRequestGoesThroughSendMailEvenWhenLargeMessagesIsOn()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        (MailAuthority authority, GraphMailTransport transport) = Transport(
            server,
            Ceiling
        );
        using (transport)
        {
            await transport.SubmitAsync(
                authority.Connection,
                Mail(LargeGraphServer.Pdf("a.pdf", 100_000))
            );
            Assert.Equal("sendMail", server.Steps);
            await transport.SubmitAsync(authority.Connection, Mail(Large()));
        }
        Assert.StartsWith(
            "sendMail,list drafts,lookup sent,create draft,create session,",
            server.Steps
        );
        Assert.EndsWith("upload,send", server.Steps);
    }

    [Fact]
    public async Task WithoutLargeMessagesAnOverlongMailFailsWithTheProviderRequestLimit()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        (MailAuthority authority, GraphMailTransport transport) = Transport(
            server,
            200_000,
            large: false
        );
        using (transport)
        {
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    transport.SubmitAsync(
                        authority.Connection,
                        Mail(LargeGraphServer.Pdf("a.pdf", 300_000))
                    )
                );
            Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
            Assert.Equal(
                MailSizeLimitKind.ProviderRequest,
                error.SizeViolation?.Kind
            );
        }
        Assert.Empty(server.Calls);
        Assert.Null(authority.RequestedAudience);
    }

    [Fact]
    public async Task TheWholeMimeStillHasToFitTheMimeBudgetBeforeAnyTokenOrRequest()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        (MailAuthority authority, GraphMailTransport transport) = Transport(
            server,
            Ceiling,
            mimeBytes: 300_000
        );
        using (transport)
        {
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    transport.SubmitAsync(
                        authority.Connection,
                        Mail(LargeGraphServer.Pdf("a.pdf", 700_000))
                    )
                );
            Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
            Assert.Equal(MailSizeLimitKind.HostMime, error.SizeViolation?.Kind);
        }
        Assert.Empty(server.Calls);
        Assert.Null(authority.RequestedAudience);
    }

    [Fact]
    public async Task SmallestFilesStayInTheDraftAndTheRestAreAddedDirectly()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        MailAttachment first = LargeGraphServer.Pdf("a.pdf", 1_500_000);
        MailAttachment second = LargeGraphServer.Pdf("b.pdf", 1_510_000);
        MailSubmission receipt = await SendAsync(
            server,
            Ceiling,
            Mail(second, first)
        );
        Assert.Equal(
            "list drafts,lookup sent,create draft,add attachment,send",
            server.Steps
        );
        using var wire = new MemoryStream(
            Convert.FromBase64String(server.DraftMime!)
        );
        using MimeMessage draft = await MimeMessage.LoadAsync(wire);
        Assert.Equal(
            ["a.pdf"],
            draft.Attachments.Select(part => part.ContentDisposition?.FileName)
        );
        GraphCall added = server.Calls.Single(call =>
            call.Step == "add attachment"
        );
        using var json = JsonDocument.Parse(added.Body);
        Assert.Equal(
            "#microsoft.graph.fileAttachment",
            json.RootElement.GetProperty("@odata.type").GetString()
        );
        Assert.Equal("b.pdf", json.RootElement.GetProperty("name").GetString());
        Assert.Equal(
            "application/pdf",
            json.RootElement.GetProperty("contentType").GetString()
        );
        Assert.Equal(
            ImmutableCollectionsMarshal.AsArray(second.Content),
            json.RootElement.GetProperty("contentBytes").GetBytesFromBase64()
        );
        Assert.Null(receipt.ProviderMessageId);
        Assert.Equal(
            Guid.Parse(LargeGraphServer.SendRequestId),
            receipt.ProviderRequestId
        );
        Assert.Equal(MailTransportNames.Graph, receipt.Transport);
        Assert.All(server.Calls, call =>
            Assert.Equal(Bearer, call.Authorization)
        );
    }

    [Fact]
    public async Task DraftDirectAndUploadedFilesMixAndTheUploadCarriesNoAuthorization()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        MailAttachment large = Large();
        await SendAsync(server, Ceiling, Mail(large, Small(), Medium()));
        Assert.Equal(
            "list drafts,lookup sent,create draft,add attachment,"
                + "create session,"
                + string.Concat(Enumerable.Repeat("upload,", 10))
                + "send",
            server.Steps
        );
        GraphCall session = server.Calls.Single(call =>
            call.Step == "create session"
        );
        using var json = JsonDocument.Parse(session.Body);
        JsonElement item = json.RootElement.GetProperty("AttachmentItem");
        Assert.Equal("file", item.GetProperty("attachmentType").GetString());
        Assert.Equal("l.pdf", item.GetProperty("name").GetString());
        Assert.Equal(3_200_000, item.GetProperty("size").GetInt64());
        Assert.Equal(
            Enumerable
                .Range(0, 10)
                .Select(index =>
                    $"bytes {index * 327_680}-"
                    + $"{Math.Min((index + 1) * 327_680, 3_200_000) - 1}"
                    + "/3200000"
                ),
            server
                .Calls.Where(call => call.Step == "upload")
                .Select(call => call.ContentRange)
        );
        Assert.Equal(
            ImmutableCollectionsMarshal.AsArray(large.Content),
            Assert.Single(server.Uploaded)
        );
        Assert.All(server.Calls, call =>
            Assert.Equal(
                call.Step == "upload" ? "" : Bearer,
                call.Authorization
            )
        );
    }

    [Theory]
    [InlineData(3_276_800, 10)]
    [InlineData(3_276_801, 11)]
    [InlineData(3_604_480, 11)]
    [InlineData(3_604_481, 12)]
    public async Task ChunksAreOrderedRangesOfTheConfiguredSize(
        int size,
        int chunks
    )
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        MailAttachment file = LargeGraphServer.Pdf("c.pdf", size);
        await SendAsync(server, Ceiling, Mail(file));
        Assert.Equal(chunks, server.Calls.Count(call => call.Step == "upload"));
        Assert.Equal(
            ImmutableCollectionsMarshal.AsArray(file.Content),
            Assert.Single(server.Uploaded)
        );
    }

    [Fact]
    public void UploadChunkSizeIsAMultipleOfThe320KiBUnitUpToFourMegabytes()
    {
        Assert.True(new GraphMailOptions().IsValid());
        Assert.Equal(3_932_160, new GraphMailOptions().UploadChunkBytes);
        Assert.False(new GraphMailOptions().LargeMessages);
        foreach (int valid in new[] { 327_680, 655_360, 3_932_160 })
        {
            Assert.True(
                new GraphMailOptions { UploadChunkBytes = valid }.IsValid()
            );
        }
        foreach (int invalid in new[] { 0, -327_680, 327_681, 4_259_840 })
        {
            Assert.False(
                new GraphMailOptions { UploadChunkBytes = invalid }.IsValid()
            );
        }
        Assert.True(new GraphMailOptions { LargeMessages = true }.IsValid());
        Assert.True(
            new GraphMailOptions { MaximumRequestBytes = 200_000 }.IsValid()
        );
        Assert.False(
            new GraphMailOptions
            {
                LargeMessages = true,
                MaximumRequestBytes = 3_999_999,
            }.IsValid()
        );
    }

    [Theory]
    [InlineData(3_000_000)]
    [InlineData(3 * 1024 * 1024 - 1)]
    public async Task AFileJustUnderThreeMiBIsUploadedWhenGraphTakesIt(int size)
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        await SendAsync(
            server,
            Ceiling,
            Mail(LargeGraphServer.Pdf("a.pdf", size))
        );
        Assert.StartsWith(
            "list drafts,lookup sent,create draft,create session,upload,",
            server.Steps
        );
        Assert.EndsWith("upload,send", server.Steps);
        Assert.Equal(size, Assert.Single(server.Uploaded).Length);
    }

    [Fact]
    public async Task AFileJustUnderThreeMiBThatGraphRefusesIsTooLargeAndTheDraftRemoved()
    {
        const string code = "ErrorAttachmentSizeShouldNotBeLessThanMinimumSize";
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.Override = call =>
            call.Step == "create session"
                ? new(400, $$$"""{"error":{"code":"{{{code}}}"}}""")
                : null;
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                SendAsync(
                    server,
                    Ceiling,
                    Mail(LargeGraphServer.Pdf("a.pdf", 3_000_000))
                )
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(
            MailSizeLimitKind.ProviderRequest,
            error.SizeViolation?.Kind
        );
        Assert.Equal(Ceiling, error.SizeViolation?.MaximumBytes);
        Assert.True(error.SizeViolation?.ObservedMinimumBytes > Ceiling);
        Assert.Equal(400, error.StatusCode);
        Assert.Equal(code, error.ProviderErrorCode);
        Assert.Equal(
            "list drafts,lookup sent,create draft,create session,delete draft",
            server.Steps
        );
    }

    [Fact]
    public async Task EveryGraphRequestAsksForItsOwnToken()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        (MailAuthority authority, GraphMailTransport transport) = Transport(
            server,
            Ceiling
        );
        int tokens = 0;
        authority.OnToken = () => tokens++;
        using (transport)
        {
            await transport.SubmitAsync(
                authority.Connection,
                Mail(Small(), Medium())
            );
        }
        Assert.Equal(
            "list drafts,lookup sent,create draft,add attachment,send",
            server.Steps
        );
        Assert.Equal(5, tokens);
    }

    [Fact]
    public async Task DraftsOfEarlierAttemptsAreDeletedBeforeANewDraftIsMade()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.Leftovers.AddRange(["old-1", "old-2"]);
        await SendAsync(
            server,
            Ceiling,
            Mail(LargeGraphServer.Pdf("a.pdf", 3_200_000))
        );
        Assert.StartsWith(
            "list drafts,delete draft,delete draft,lookup sent,create draft",
            server.Steps
        );
        GraphCall list = server.Calls.First();
        Assert.Contains("$filter=internetMessageId%20eq%20", list.Query);
        Assert.Contains("&$top=5", list.Query);
        Assert.Empty(server.Leftovers);
    }

    [Fact]
    public async Task ADraftThatIsAlreadyGoneDoesNotStopTheAttempt()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.Leftovers.Add("old-1");
        server.Override = call =>
            call.Step == "delete draft"
            && call.Path.EndsWith("/old-1", StringComparison.Ordinal)
                ? new(404)
                : null;
        await SendAsync(
            server,
            Ceiling,
            Mail(LargeGraphServer.Pdf("a.pdf", 3_200_000))
        );
        Assert.Contains("send", server.Steps);
    }

    [Fact]
    public async Task OnlyADraftThatWasDeletedIsCounted()
    {
        long deleted = 0;
        using var meters = new MeterListener();
        meters.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Name == "tasselli.mail.graph.drafts_deleted")
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meters.SetMeasurementEventCallback<long>(
            (_, value, _, _) => Interlocked.Add(ref deleted, value)
        );
        meters.Start();
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.Leftovers.AddRange(["old-1", "old-2"]);
        server.Override = call =>
            call.Step == "delete draft"
            && call.Path.EndsWith("/old-1", StringComparison.Ordinal)
                ? new(404)
                : null;
        await SendAsync(
            server,
            Ceiling,
            Mail(LargeGraphServer.Pdf("a.pdf", 3_200_000))
        );
        Assert.Equal(1, Interlocked.Read(ref deleted));
    }

    [Fact]
    public async Task AMailFoundInSentItemsIsAcceptedWithoutSendingAgain()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.Leftovers.Add("orphan");
        server.InSentItems = true;
        MailSubmission receipt = await SendAsync(
            server,
            Ceiling,
            Mail(LargeGraphServer.Pdf("a.pdf", 3_200_000))
        );
        Assert.Equal("list drafts,delete draft,lookup sent", server.Steps);
        Assert.Null(receipt.ProviderMessageId);
        Assert.Equal(
            Guid.Parse(LargeGraphServer.LookupRequestId),
            receipt.ProviderRequestId
        );
        Assert.Equal("large@example.test", receipt.MessageId);
    }

    [Theory]
    [InlineData("list drafts", 401, MailFailure.AuthenticationRequired, false)]
    [InlineData("list drafts", 403, MailFailure.AccessDenied, false)]
    [InlineData("list drafts", 408, MailFailure.Unavailable, false)]
    [InlineData("list drafts", 500, MailFailure.Unavailable, false)]
    [InlineData("list drafts", 302, MailFailure.Unavailable, false)]
    [InlineData("lookup sent", 400, MailFailure.Rejected, false)]
    [InlineData("create draft", 413, MailFailure.MessageTooLarge, false)]
    [InlineData("create draft", 502, MailFailure.Unavailable, false)]
    [InlineData("add attachment", 400, MailFailure.Rejected, true)]
    [InlineData("add attachment", 429, MailFailure.Throttled, true)]
    [InlineData("add attachment", 408, MailFailure.Unavailable, true)]
    [InlineData("add attachment", 504, MailFailure.Unavailable, true)]
    [InlineData("create session", 302, MailFailure.Unavailable, true)]
    [InlineData("create session", 403, MailFailure.AccessDenied, true)]
    [InlineData("upload", 500, MailFailure.Unavailable, true)]
    [InlineData("upload", 400, MailFailure.Rejected, true)]
    [InlineData("send", 400, MailFailure.Rejected, true)]
    [InlineData("send", 401, MailFailure.AuthenticationRequired, true)]
    [InlineData("send", 500, MailFailure.UnknownOutcome, false)]
    [InlineData("send", 503, MailFailure.Unavailable, true)]
    public async Task EveryStepMapsItsFailureAndRemovesTheDraft(
        string step,
        int status,
        MailFailure expected,
        bool draftDeleted
    )
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.Override = call =>
            call.Step == step
                ? new(
                    status,
                    status >= 400 ? """{"error":{"code":"ErrorCode"}}""" : null
                )
                {
                    Location = status is >= 300 and < 400 ? "/elsewhere" : null,
                }
                : null;
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                SendAsync(server, Ceiling, Mail(Medium(), Small(), Large()))
            );
        Assert.Equal(expected, error.Failure);
        Assert.Equal(MailTransportNames.Graph, error.Transport);
        Assert.Equal(status, error.StatusCode);
        Assert.Equal(
            status is >= 400 and < 500 && status != 408 ? "ErrorCode" : null,
            error.ProviderErrorCode
        );
        if (status == 429)
        {
            Assert.Equal(TimeSpan.FromSeconds(30), error.RetryAfter);
        }
        Assert.Equal(
            draftDeleted,
            server.Calls.Any(call => call.Step == "delete draft")
        );
        Assert.Equal(
            step == "send",
            server.Calls.Any(call => call.Step == "send")
        );
        Assert.Equal(
            step == "upload",
            server.Calls.Any(call => call.Step == "cancel session")
        );
        Assert.DoesNotContain(server.Calls, call => call.Path == "/elsewhere");
        Assert.DoesNotContain("ErrorCode", error.Message);
    }

    [Theory]
    [InlineData("add attachment", true, MailFailure.Unavailable, true)]
    [InlineData("create draft", false, MailFailure.Unavailable, false)]
    [InlineData("upload", true, MailFailure.Unavailable, true)]
    [InlineData("send", true, MailFailure.UnknownOutcome, false)]
    [InlineData("send", false, MailFailure.UnknownOutcome, false)]
    public async Task ATimeoutOrLostConnectionIsUnavailableBeforeSendAndUnknownAtSend(
        string step,
        bool hold,
        MailFailure expected,
        bool draftDeleted
    )
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.Override = call =>
            call.Step == step
                ? new GraphReply(500) { Hold = hold, Abort = !hold }
                : null;
        MailSubmissionException error = await HeldUntilCancelledAsync(
            server,
            hold
        );
        Assert.Equal(expected, error.Failure);
        Assert.Equal(
            hold ? MailTransportCause.Timeout : null,
            error.Diagnostics?.Cause
        );
        Assert.Equal(
            draftDeleted,
            server.Calls.Any(call => call.Step == "delete draft")
        );
    }

    [Theory]
    [InlineData("create draft", true)]
    [InlineData("create draft", false)]
    [InlineData("create session", true)]
    [InlineData("create session", false)]
    public async Task ABodyCutOffAfterTheCreatedStatusIsUnavailableAndNotAVerdict(
        string step,
        bool hold
    )
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.Override = call =>
            call.Step == step
                ? new GraphReply(201)
                {
                    Truncated = true,
                    Hold = hold,
                    Abort = !hold,
                }
                : null;
        MailSubmissionException error = await HeldUntilCancelledAsync(
            server,
            hold
        );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(
            hold ? MailTransportCause.Timeout : null,
            error.Diagnostics?.Cause
        );
        Assert.Null(error.ProviderErrorCode);
        Assert.DoesNotContain(server.Calls, call => call.Step == "send");
        Assert.Equal(
            step == "create session",
            server.Calls.Any(call => call.Step == "delete draft")
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AConnectionRefusedDuringTheUploadsIsNotSentAndTheDraftRemoved(
        bool fails
    )
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        (MailAuthority authority, GraphMailTransport transport) = Transport(
            server,
            Ceiling
        );
        server.Override = call =>
        {
            if (call.Step == "upload")
            {
                authority.Active = fails;
                authority.OnHost = fails
                    ? _ => throw new InvalidOperationException()
                    : null;
            }
            return null;
        };
        using (transport)
        {
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    transport.SubmitAsync(
                        authority.Connection,
                        Mail(Medium(), Small(), Large())
                    )
                );
            Assert.Equal(MailFailure.Unavailable, error.Failure);
        }
        Assert.Equal(2, authority.Rechecks);
        Assert.DoesNotContain(server.Calls, call => call.Step == "send");
        Assert.Contains(server.Calls, call => call.Step == "delete draft");
    }

    [Fact]
    public async Task ACancellationBeforeTheSendIsUnavailableAndAtTheSendUnknown()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        (MailAuthority authority, GraphMailTransport transport) = Transport(
            server,
            Ceiling
        );
        using (transport)
        {
            using var before = new CancellationTokenSource();
            server.Override = call =>
            {
                if (call.Step == "create draft")
                {
                    before.Cancel();
                }
                return null;
            };
            MailSubmissionException early =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    transport.SubmitAsync(
                        authority.Connection,
                        Mail(Medium(), Small()),
                        before.Token
                    )
                );
            Assert.Equal(MailFailure.Unavailable, early.Failure);
            Assert.DoesNotContain(server.Calls, call => call.Step == "send");

            using var during = new CancellationTokenSource();
            server.Override = call =>
            {
                if (call.Step != "send")
                {
                    return null;
                }
                during.Cancel();
                return new GraphReply(202) { Hold = true };
            };
            MailSubmissionException late =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    transport.SubmitAsync(
                        authority.Connection,
                        Mail(Medium(), Small()),
                        during.Token
                    )
                );
            Assert.Equal(MailFailure.UnknownOutcome, late.Failure);
        }
        Assert.Equal("send", server.Calls.Last().Step);
    }

    [Theory]
    [InlineData(true, "<other@example.test>")]
    [InlineData(false, null)]
    public async Task AnotherMessageIdOrANonDraftIsRejectedWithItsFixedCodeAndTheDraftRemoved(
        bool isDraft,
        string? messageId
    )
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.IsDraft = isDraft;
        server.InternetMessageId = messageId;
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                SendAsync(server, Ceiling, Mail(Medium(), Small()))
            );
        Assert.Equal(MailFailure.Rejected, error.Failure);
        Assert.Equal("DraftMessageIdMismatch", error.ProviderErrorCode);
        Assert.Equal(
            "list drafts,lookup sent,create draft,delete draft",
            server.Steps
        );
        Assert.Equal(
            MailRetryDecision.Fail,
            new DefaultMailFailureClassifier(new MailOutboxOptions())
                .Classify(Context(error))
                .Decision
        );
    }

    [Theory]
    [InlineData("https://evil.example/upload/session-1?token=t")]
    [InlineData("https://outlook.office.com.evil.example/upload/s?token=t")]
    [InlineData("https://user:pw@outlook.office.com/upload/s?token=t")]
    [InlineData("http://outlook.office.com/upload/s?token=t")]
    [InlineData("https://outlook.office365.com.evil.example/upload/s?token=t")]
    [InlineData("https://evil-outlook.office365.com/upload/s?token=t")]
    [InlineData("https://user:pw@outlook.office365.com/upload/s?token=t")]
    [InlineData("http://outlook.office365.com/upload/s?token=t")]
    [InlineData("https://outlook.office365.com:8443/upload/s?token=t")]
    [InlineData("https://outlook.office365.com./upload/s?token=t")]
    [InlineData("http://127.0.0.1:1/upload/session-1?token=t")]
    [InlineData("http://user:pw@{0}/upload/session-1?token=t")]
    [InlineData("https://{0}/upload/session-1?token=t")]
    [InlineData("ftp://{0}/upload/session-1")]
    [InlineData("/upload/session-1?token=t")]
    public async Task AnUploadUrlOutsideTheUploadHostIsRefusedBeforeAnyBytesAreSent(
        string address
    )
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.UploadUrl = _ => string.Format(null, address, server.Authority);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                SendAsync(server, Ceiling, Mail(Large()))
            );
        Assert.Equal(MailFailure.Rejected, error.Failure);
        Assert.Equal("UploadUrlRefused", error.ProviderErrorCode);
        Assert.DoesNotContain(server.Calls, call =>
            call.Step is "upload" or "send"
        );
        Assert.Contains(server.Calls, call => call.Step == "delete draft");
        Assert.DoesNotContain("token", error.ToString());
    }

    [Theory]
    [InlineData("https://outlook.office.com/upload/s?token=t", true)]
    [InlineData("https://outlook.office365.com/upload/s?token=t", true)]
    [InlineData("https://OUTLOOK.Office365.com:443/api/v2.0/s?token=t", true)]
    [InlineData("https://outlook.office365.com.evil.example/s?token=t", false)]
    [InlineData("https://evil-outlook.office365.com/s?token=t", false)]
    [InlineData("https://office365.com/s?token=t", false)]
    [InlineData("https://user:pw@outlook.office365.com/s?token=t", false)]
    [InlineData("https://user@outlook.office365.com/s?token=t", false)]
    [InlineData("http://outlook.office365.com/s?token=t", false)]
    [InlineData("http://outlook.office365.com:443/s?token=t", false)]
    [InlineData("https://outlook.office365.com:8443/s?token=t", false)]
    [InlineData("https://outlook.office365.com./s?token=t", false)]
    [InlineData("https://outlook.office365.com/s?token=t#f", false)]
    [InlineData("https://xn--outlk-qxea.office365.com/s?token=t", false)]
    [InlineData("https://outl\u043e\u043ek.office365.com/s?token=t", false)]
    public void OnlyTheGraphUploadHostsOverHttpsAreAccepted(
        string address,
        bool accepted
    ) =>
        Assert.Equal(
            accepted,
            GraphLargeMail.IsGraphUploadUrl(new Uri(address))
        );

    [Fact]
    public async Task ARedirectFromTheUploadHostIsNotFollowedAndTheSessionIsDeleted()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        server.Override = call =>
            call.Step == "upload"
                ? new GraphReply(307) { Location = "/elsewhere" }
                : null;
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                SendAsync(server, Ceiling, Mail(Large()))
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(
            "list drafts,lookup sent,create draft,create session,upload,"
                + "cancel session,delete draft",
            server.Steps
        );
        Assert.Equal(
            "",
            server
                .Calls.Single(call => call.Step == "cancel session")
                .Authorization
        );
    }

    [Fact]
    public async Task ARevokedConnectionStopsTheFlowBeforeItsFirstRequest()
    {
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        (MailAuthority authority, GraphMailTransport transport) = Transport(
            server,
            Ceiling
        );
        using (transport)
        {
            authority.Active = false;
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    transport.SubmitAsync(authority.Connection, Mail(Large()))
                );
            Assert.Equal(MailFailure.Unavailable, error.Failure);
        }
        Assert.Empty(server.Calls);
        Assert.Equal(1, authority.Rechecks);
    }

    [Fact]
    public async Task TheUploadSessionTokenNeverReachesAnActivityTagOrMetricTag()
    {
        var tags = new List<string>();
        var urls = new List<string>();
        var methods = new List<string>();
        // HttpClient activities are process-wide and another host's enricher
        // may drop url.full, so only this flow's trace counts and the checks
        // do not depend on which tags survive.
        using var flow = new ActivitySource("Tasselli.Tests.GraphUpload");
        ActivityTraceId trace = default;
        using var activities = new ActivityListener
        {
            ShouldListenTo = source =>
                source.Name
                    is "System.Net.Http"
                        or "Tasselli.Tests.GraphUpload",
            Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                if (
                    activity.Source.Name != "System.Net.Http"
                    || activity.TraceId != trace
                )
                {
                    return;
                }
                lock (tags)
                {
                    methods.Add(
                        activity.GetTagItem("http.request.method") as string
                            ?? ""
                    );
                    foreach (
                        KeyValuePair<string, object?> tag in activity.TagObjects
                    )
                    {
                        string value = Convert.ToString(
                            tag.Value,
                            System.Globalization.CultureInfo.InvariantCulture
                        ) ?? "";
                        tags.Add(value);
                        if (tag.Key == "url.full")
                        {
                            urls.Add(value);
                        }
                    }
                }
            },
        };
        ActivitySource.AddActivityListener(activities);
        using var meters = new MeterListener();
        meters.InstrumentPublished = (instrument, listener) =>
        {
            if (
                instrument.Meter.Name.StartsWith(
                    "System.Net.Http",
                    StringComparison.Ordinal
                )
            )
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        void Record<T>(
            Instrument _,
            T __,
            ReadOnlySpan<KeyValuePair<string, object?>> measurementTags,
            object? ___
        )
            where T : struct
        {
            lock (tags)
            {
                foreach (KeyValuePair<string, object?> tag in measurementTags)
                {
                    tags.Add(
                        Convert.ToString(
                            tag.Value,
                            System.Globalization.CultureInfo.InvariantCulture
                        ) ?? ""
                    );
                }
            }
        }
        meters.SetMeasurementEventCallback<double>(Record);
        meters.SetMeasurementEventCallback<long>(Record);
        meters.SetMeasurementEventCallback<int>(Record);
        meters.Start();
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        using (Activity parent = flow.StartActivity("send")!)
        {
            trace = parent.TraceId;
            await SendAsync(server, Ceiling, Mail(Large()));
        }
        lock (tags)
        {
            // The upload PUT carries the token in its query; without it the
            // checks below would prove nothing.
            Assert.Contains("PUT", methods);
            Assert.DoesNotContain(tags, tag =>
                tag.Contains(
                    LargeGraphServer.SessionToken,
                    StringComparison.Ordinal
                )
            );
            Assert.All(urls, url =>
                Assert.True(
                    !url.Contains('?', StringComparison.Ordinal)
                        || url.EndsWith("?*", StringComparison.Ordinal),
                    url
                )
            );
        }
    }

    [Fact]
    public async Task TheAppOnlySenderRunsTheSameFlow()
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using LargeGraphServer server =
            await LargeGraphServer.StartAsync();
        using var source = new GraphApplicationTokenSource(
            tokens.Options(),
            TimeProvider.System
        );
        var options = new GraphSystemMailOptions
        {
            MailboxId = "noreply@mail.example.com",
            Application = tokens.Options(),
        };
        options.AllowedSenders.Add("sender@example.test");
        options.Graph.ServiceRoot = server.Root;
        options.Graph.AllowUnencryptedLoopback = true;
        options.Graph.UploadChunkBytes = 327_680;
        options.Graph.LargeMessages = true;
        using var transport = new GraphSystemMailTransport(
            Options.Create(options),
            source,
            TimeProvider.System
        );
        MailSubmission receipt = await transport.SubmitAsync(Mail(Large()));
        Assert.EndsWith(
            "create session,"
                + string.Concat(Enumerable.Repeat("upload,", 10))
                + "send",
            server.Steps
        );
        Assert.Null(receipt.ProviderMessageId);
    }

    private static async Task<MailSubmission> SendAsync(
        LargeGraphServer server,
        long requestBytes,
        OutgoingMail mail,
        int timeoutMilliseconds = 10000,
        CancellationToken cancellationToken = default
    )
    {
        (MailAuthority authority, GraphMailTransport transport) = Transport(
            server,
            requestBytes,
            timeoutMilliseconds: timeoutMilliseconds
        );
        using (transport)
        {
            return await transport.SubmitAsync(
                authority.Connection,
                mail,
                cancellationToken
            );
        }
    }

    // The caller's cancellation once the server holds a reply, in place of a
    // short timeout that a loaded machine could reach at an earlier step;
    // every step maps a timeout and a cancellation to the same outcome.
    private static async Task<MailSubmissionException> HeldUntilCancelledAsync(
        LargeGraphServer server,
        bool hold
    )
    {
        using var stop = new CancellationTokenSource();
        Task<MailSubmission> submission = SendAsync(
            server,
            Ceiling,
            Mail(Medium(), Small(), Large()),
            cancellationToken: stop.Token
        );
        if (hold)
        {
            await Task.WhenAny(server.Held.Task, submission);
            await stop.CancelAsync();
        }
        return await Assert.ThrowsAsync<MailSubmissionException>(() =>
            submission
        );
    }

    private static (MailAuthority, GraphMailTransport) Transport(
        LargeGraphServer server,
        long requestBytes,
        bool large = true,
        long mimeBytes = MailSizeLimit.DefaultMaximumMimeBytes,
        int timeoutMilliseconds = 10000
    )
    {
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            Authentication = MailAuthentication.ApplicationOAuth,
        };
        return (
            authority,
            new GraphMailTransport(
                Options.Create(
                    new GraphMailOptions
                    {
                        ServiceRoot = server.Root,
                        AllowUnencryptedLoopback = true,
                        MaximumRequestBytes = requestBytes,
                        MaximumMimeBytes = mimeBytes,
                        TimeoutMilliseconds = timeoutMilliseconds,
                        LargeMessages = large,
                        UploadChunkBytes = 327_680,
                    }
                ),
                authority,
                authority,
                TimeProvider.System
            )
        );
    }

    private static MailAttachment Small() =>
        LargeGraphServer.Pdf("s.pdf", 1_000_000);

    private static MailAttachment Medium() =>
        LargeGraphServer.Pdf("d.pdf", 1_500_000);

    // Above the 3 MiB minimum of an upload session: ten 320 KiB chunks.
    private static MailAttachment Large() =>
        LargeGraphServer.Pdf("l.pdf", 3_200_000);

    private static OutgoingMail Mail(params MailAttachment[] files) =>
        new(
            "large@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Subject",
            "Plain body"
        )
        {
            Attachments = [.. files],
        };

    private static MailFailureContext Context(Exception error) =>
        new(
            new MailOutboxEntry(
                Guid.NewGuid(),
                "qa",
                "welcome",
                "recipient@example.test",
                null,
                null,
                "m@mail.test",
                MailOutboxState.Submitting,
                1,
                null,
                null,
                DateTimeOffset.UnixEpoch
            ),
            1,
            MailFailureStage.Submit,
            error,
            true
        );
}
