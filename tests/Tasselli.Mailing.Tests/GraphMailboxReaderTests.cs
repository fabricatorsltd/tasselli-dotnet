using System.Collections.Immutable;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

/// <summary>What the Graph reader does beyond the suite every reader passes.</summary>
public sealed class GraphMailboxReaderTests : IAsyncLifetime
{
    private static readonly DateTimeOffset Now = new(
        2026,
        12,
        1,
        10,
        30,
        0,
        TimeSpan.Zero
    );

    private readonly List<ServiceProvider> _providers = [];
    private GraphMailboxServer _server = null!;
    private MailboxTestAuthority _authority = null!;
    private IMailboxReader _reader = null!;
    private string _inbox = null!;
    private string _other = null!;

    public async Task InitializeAsync()
    {
        _server = await GraphMailboxServer.StartAsync();
        _inbox = _server.Nest("Inbox", null);
        _other = _server.Nest("Other", null);
        _authority = new(
            _server.Connection with
            {
                Capabilities = MailCapability.Read | MailCapability.ListFolders,
                DatabaseIndex = 3,
                ReadableFolders = [_inbox],
            }
        );
        _reader = Facade(_server.CreateReader(_authority));
    }

    public async Task DisposeAsync()
    {
        foreach (ServiceProvider provider in _providers)
        {
            await provider.DisposeAsync();
        }
        Assert.Equal(0, _server.OpenConnections);
        Assert.All(_server.Calls, call =>
            Assert.Contains("ImmutableId", call.Prefer)
        );
        await _server.DisposeAsync();
    }

    [Theory]
    [InlineData("@odata.nextLink", "skip")]
    [InlineData("@odata.deltaLink", "delta")]
    public async Task ALinkToAnotherHostGivesItsTokenOnly(
        string link,
        string kind
    )
    {
        await using GraphMailboxServer elsewhere =
            await GraphMailboxServer.StartAsync();
        _server.Override = call =>
            call.IsDelta && call.Query.ContainsKey("changeType")
                ? GraphReadReply.Ok(
                    new JsonObject
                    {
                        ["value"] = new JsonArray(),
                        [link] = elsewhere.Link(
                            "mailFolders/other/messages/delta",
                            kind,
                            "a+b/c=%&d"
                        ),
                    }
                )
                : null;
        MailboxReadPage first = await ReadAsync(null);
        _server.Calls.Clear();

        await ReadAsync(first.Next);

        GraphReadCall next = Assert.Single(_server.Calls);
        Assert.Equal("a+b/c=%&d", next.Query[$"${kind}token"]);
        Assert.Single(next.Query);
        Assert.Contains(_inbox, next.Path);
        Assert.Equal(0, elsewhere.Requests);
    }

    [Theory]
    [InlineData(410, "resyncRequired")]
    [InlineData(400, "syncStateNotFound")]
    [InlineData(400, "BadRequest")]
    public async Task AClientErrorRestartsOnASavedTokenOnly(
        int status,
        string code
    )
    {
        MailboxReadCursor cursor = (await ReadAsync(null)).Next!;
        _server.Override = call =>
            call.IsDelta ? GraphReadReply.Error(status, code) : null;

        MailboxReadPage page = await ReadAsync(cursor);
        Assert.Equal(MailboxRestart.CursorExpired, page.Restart);
        MailboxReadException error = await FailsAsync(
            MailFailure.Rejected,
            () => ReadAsync(null)
        );
        Assert.Equal(status, error.StatusCode);
        Assert.Equal(code, error.ProviderErrorCode);
        Assert.DoesNotContain("CANARY", error.ToString());
    }

    [Theory]
    [InlineData(401, MailFailure.AuthenticationRequired)]
    [InlineData(403, MailFailure.AccessDenied)]
    [InlineData(408, MailFailure.Unavailable)]
    [InlineData(429, MailFailure.Throttled)]
    [InlineData(500, MailFailure.Unavailable)]
    [InlineData(503, MailFailure.Unavailable)]
    public async Task SignInRightsAndWaitingKeepTheSavedToken(
        int status,
        MailFailure failure
    )
    {
        MailboxReadCursor cursor = (await ReadAsync(null)).Next!;
        _server.Override = _ => GraphReadReply.Error(status, "Code");

        MailboxReadException error = await FailsAsync(failure, () =>
            ReadAsync(cursor)
        );

        Assert.Equal(
            status == 429 ? TimeSpan.FromSeconds(30) : null,
            error.RetryAfter
        );
    }

    [Fact]
    public async Task ARefusedTokenIsGivenBack()
    {
        var tokens = new RefusingTokens(_authority);
        IMailboxReader reader = Facade(
            _server.CreateReader(_authority, tokens)
        );
        _server.Override = _ =>
            GraphReadReply.Error(401, "InvalidAuthenticationToken");

        await FailsAsync(MailFailure.AuthenticationRequired, () =>
            reader.ReadAsync(new("fixture", 3, _inbox))
        );

        Assert.Equal(GraphMailboxServer.Token, tokens.Refused?.Reveal());
    }

    [Theory]
    [InlineData("1.delta.")]
    [InlineData("1.other.token")]
    [InlineData("2.skip.token")]
    [InlineData("garbage")]
    public async Task AnUnreadableSavedStateRestarts(string position)
    {
        MailboxReadCursor cursor = (await ReadAsync(null)).Next!;
        int requests = _server.Requests;

        MailboxReadPage page = await ReadAsync(
            cursor with
            {
                State = "1||" + position,
            }
        );

        Assert.Equal(MailboxRestart.CursorExpired, page.Restart);
        Assert.Equal(requests, _server.Requests);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("https://graph.microsoft.com/v1.0/users/a/messages/delta")]
    [InlineData("https://graph.microsoft.com/v1.0/x?$skiptoken=")]
    [InlineData(
        "https://graph.microsoft.com/v1.0/x?$skiptoken=a&$deltatoken=b"
    )]
    [InlineData("?$skiptoken=a")]
    public async Task APageWithoutAUsableLinkIsAFailure(string? link)
    {
        _server.Override = call =>
            call.IsDelta
                ? GraphReadReply.Ok(
                    new JsonObject
                    {
                        ["value"] = new JsonArray(),
                        ["@odata.nextLink"] = link,
                    }
                )
                : null;

        await FailsAsync(MailFailure.Unavailable, () => ReadAsync(null));
    }

    [Fact]
    public async Task OnlyAnEntryWithNoFieldOfTheListIsLeftOut()
    {
        const string page = """
            {"value":[
              {"id":"AAMkRemoved=","@removed":{"reason":"deleted"}},
              {"id":"AAMkChanged=","isRead":true},
              {"id":"AAMkNoSender=","subject":null},
              {"id":"AAMkBadSender=","from":7,"receivedDateTime":"2026-12-01T10:30:00Z"},
              {"id":"AAMkBadDate=","receivedDateTime":"yesterday"},
              {"id":"AAMkHalf=","subject":"\ud800"},
              {"id":"\ud800","subject":"a"},
              {"subject":"no id"},
              4
            ],"@odata.deltaLink":"https://graph.microsoft.com/v1.0/x?$deltatoken=t"}
            """;
        _server.Override = call => call.IsDelta ? new(200, page) : null;

        ImmutableArray<MailboxMessage> messages = (
            await ReadAsync(null)
        ).Messages;

        Assert.Equal(
            ["AAMkNoSender=", "AAMkBadSender=", "AAMkBadDate=", "AAMkHalf="],
            messages.Select(message => message.Key.ItemId)
        );
        Assert.Equal(
            [false, true, true, true],
            messages.Select(message => message.Unreadable)
        );
        Assert.Equal(Now, messages[1].ReceivedAt);
        Assert.All(messages, message => Assert.Null(message.Subject));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AListThatIsTooLargeOrBrokenIsAskedForOneByOne(bool large)
    {
        _server.Add(_inbox, new("one@example.test", Now));
        MailboxReadCursor cursor = (await ReadAsync(null)).Next!;
        _server.Override = call =>
            call.IsDelta
            && call.Prefer.EndsWith("=50", StringComparison.Ordinal)
                ? new(
                    200,
                    large
                        ? $"{{\"value\":\"{new string('a', 9_000_000)}\"}}"
                        : "{"
                )
                : null;
        _server.Calls.Clear();

        MailboxReadPage page = await ReadAsync(cursor);

        Assert.NotEmpty(page.Messages);
        GraphReadCall[] calls = [.. _server.Calls];
        Assert.Equal(2, calls.Length);
        Assert.Equal(calls[0].Target, calls[1].Target);
        Assert.EndsWith("odata.maxpagesize=1", calls[1].Prefer);

        _server.Override = _ => new(200, "{");
        await FailsAsync(MailFailure.Unavailable, () => ReadAsync(cursor));
    }

    [Theory]
    [InlineData("inbox", MailFailure.InvalidConfiguration)]
    [InlineData("AAMkNoSuchFolder=", MailFailure.InvalidConfiguration)]
    [InlineData("..", MailFailure.InvalidConfiguration)]
    [InlineData(".", MailFailure.InvalidConfiguration)]
    public async Task AFolderHasToBeNamedByItsOwnId(
        string folder,
        MailFailure failure
    )
    {
        _authority.Connection = _authority.Connection with
        {
            ReadableFolders = [MailConnection.EveryFolder],
        };

        await FailsAsync(failure, () =>
            _reader.ReadAsync(new("fixture", 3, folder))
        );

        Assert.DoesNotContain(_server.Calls, call => call.IsDelta);
    }

    [Theory]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("a.b")]
    [InlineData("a?b")]
    public async Task AnIdOfAnotherFormFindsNothing(string id)
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Calls.Clear();
        MailboxItemKey other = key with { ItemId = id };

        Assert.Null(await ContentAsync(other));
        Assert.Null(await OriginalAsync(other));
        Assert.Null(await AttachmentAsync(other, "AAMkAttachment="));
        Assert.Null(await AttachmentAsync(key, id));
        Assert.Empty(_server.Calls);
    }

    [Fact]
    public async Task AnIdWithSlashAndPlusStaysOnePartOfThePath()
    {
        GraphStored message = new(new("odd@example.test", Now), _inbox, "a+/=");
        _server.Messages.Add(message);
        MailboxItemKey key = (await DeliverAsync()) with
        {
            ItemId = message.Id,
        };
        _server.Calls.Clear();

        Assert.NotNull(await ContentAsync(key));

        Assert.StartsWith(
            "/v1.0/users/mailbox%40example.test/messages/a%2B%2F%3D?",
            _server.Calls.First().Target
        );
    }

    [Fact]
    public async Task AMessageInAFolderThatIsNotAllowedGivesNoByte()
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Messages.Single().FolderId = _other;
        _server.Calls.Clear();

        Assert.Null(await ContentAsync(key));
        Assert.Null(await AttachmentAsync(key, "AAMkAttachment="));
        Assert.Null(await OriginalAsync(key));

        Assert.DoesNotContain(_server.Calls, call => call.Last == "$value");
        Assert.DoesNotContain(_server.Calls, call =>
            call.Last == "attachments"
        );
    }

    [Fact]
    public async Task TheFolderIsAskedRightBeforeTheBytes()
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Calls.Clear();

        await using MailboxDownload? file = await AttachmentAsync(
            key,
            "AAMkAttachment="
        );

        GraphReadCall[] calls = [.. _server.Calls];
        Assert.Equal(3, calls.Length);
        Assert.Equal("parentFolderId", calls[1].Query["$select"]);
        Assert.Equal("$value", calls[2].Last);
    }

    [Theory]
    [InlineData("fileAttachment", null, MailboxAttachmentKind.File)]
    [InlineData("itemAttachment", "message", MailboxAttachmentKind.Message)]
    [InlineData(
        "itemAttachment",
        "eventMessageRequest",
        MailboxAttachmentKind.Message
    )]
    [InlineData("itemAttachment", "event", MailboxAttachmentKind.Item)]
    [InlineData("itemAttachment", "contact", MailboxAttachmentKind.Item)]
    [InlineData("referenceAttachment", null, MailboxAttachmentKind.Link)]
    public async Task EachKindOfAttachment(
        string type,
        string? item,
        MailboxAttachmentKind kind
    )
    {
        MailboxItemKey key = await DeliverAsync();
        GraphStored message = _server.Messages.Single();
        message.Files.Clear();
        message.Files.Add(
            new()
            {
                Id = "AAMkFile=",
                Type = "#microsoft.graph." + type,
                ItemType = item is null ? null : "#microsoft.graph." + item,
            }
        );

        MailboxAttachment attachment = Assert.Single(
            (await ContentAsync(key))!.Attachments
        );
        Assert.Equal(kind, attachment.Kind);
        _server.Calls.Clear();
        await using MailboxDownload? download = await AttachmentAsync(
            key,
            attachment.Id
        );
        Assert.Equal(kind == MailboxAttachmentKind.Link, download is null);
        Assert.Equal(
            kind != MailboxAttachmentKind.Link,
            _server.Calls.Any(call => call.Last == "$value")
        );
    }

    [Fact]
    public async Task TheListOfAttachmentsAsksForNoContent()
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Calls.Clear();

        await ContentAsync(key);

        GraphReadCall list = _server.Calls.Last();
        Assert.Equal(
            "id,name,contentType,size,isInline,microsoft.graph.fileAttachment/contentId",
            list.Query["$select"]
        );
        Assert.Equal(
            "microsoft.graph.itemAttachment/item($select=id)",
            list.Query["$expand"]
        );
    }

    [Fact]
    public async Task MoreThanTwoHundredAttachmentsAreCut()
    {
        MailboxItemKey key = await DeliverAsync();
        GraphStored message = _server.Messages.Single();
        message.Files.Clear();
        message.Files.AddRange(
            Enumerable
                .Range(0, 201)
                .Select(index => new GraphFile { Id = $"AAMkFile{index}=" })
        );

        MailboxContent content = (await ContentAsync(key))!;

        Assert.Equal(200, content.Attachments.Length);
        Assert.True(content.AttachmentsTruncated);
        Assert.False(content.Incomplete);
    }

    [Fact]
    public async Task PagesOfAttachmentsAreFollowedOnTheSamePath()
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = call =>
            call.Last != "attachments"
                ? null
                : GraphReadReply.Ok(
                    call.Query.ContainsKey("$skiptoken")
                        ? new JsonObject
                        {
                            ["value"] = new JsonArray(
                                GraphMailboxServer.Describe(
                                    new() { Id = "AAMkSecond=" }
                                )
                            ),
                        }
                        : new JsonObject
                        {
                            ["value"] = new JsonArray(
                                GraphMailboxServer.Describe(
                                    new() { Id = "AAMkFirst=" }
                                )
                            ),
                            ["@odata.nextLink"] =
                                "https://elsewhere.invalid/x?$skiptoken=1",
                        }
                );

        MailboxContent content = (await ContentAsync(key))!;

        Assert.Equal(
            ["AAMkFirst=", "AAMkSecond="],
            content.Attachments.Select(file => file.Id)
        );
        Assert.False(content.AttachmentsTruncated);
    }

    [Theory]
    [InlineData(200, "{")]
    [InlineData(200, "{\"value\":7}")]
    [InlineData(400, """{"error":{"code":"ErrorInvalidRequest"}}""")]
    [InlineData(500, "")]
    public async Task AListOfAttachmentsThatCannotBeReadLeavesTheRest(
        int status,
        string body
    )
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = call =>
            call.Last == "attachments" ? new(status, body) : null;

        MailboxContent content = (await ContentAsync(key))!;

        Assert.True(content.Incomplete);
        Assert.Empty(content.Attachments);
        Assert.NotNull(content.Text);
    }

    [Theory]
    [InlineData(429, MailFailure.Throttled)]
    [InlineData(403, MailFailure.AccessDenied)]
    [InlineData(503, MailFailure.Unavailable)]
    public async Task ARefusalOfTheAttachmentsFailsTheCall(
        int status,
        MailFailure failure
    )
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = call =>
            call.Last == "attachments"
                ? GraphReadReply.Error(status, "Code")
                : null;

        await FailsAsync(failure, () => ContentAsync(key));
    }

    [Fact]
    public async Task ADeclaredSizeThatLiesStopsNothing()
    {
        MailboxItemKey key = await DeliverAsync();
        MailboxAttachment file = Assert.Single(
            (await ContentAsync(key))!.Attachments
        );
        int real = "attachment bytes".Length;
        Assert.True(file.Size > real);

        await using MailboxDownload? download =
            await _reader.OpenAttachmentAsync("fixture", 3, key, file.Id, real);

        using var text = new StreamReader(download!.Content, Encoding.UTF8);
        Assert.Equal("attachment bytes", await text.ReadToEndAsync());
    }

    [Fact]
    public async Task ADownloadCutByTheServerFails()
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = call =>
            call.Last == "$value" ? new(200, "part") { Abort = true } : null;

        await FailsAsync(MailFailure.Unavailable, async () =>
        {
            await using MailboxDownload? download = await OriginalAsync(key);
            await download!.Content.CopyToAsync(Stream.Null);
        });
    }

    [Fact]
    public async Task ABodyOverTheLimitIsLeftOut()
    {
        MailboxItemKey key = await DeliverAsync(new string('a', 9_000_000));
        _server.Calls.Clear();

        MailboxContent content = (await ContentAsync(key))!;

        Assert.True(content.Incomplete);
        Assert.Null(content.Text);
        Assert.Null(content.Html);
        Assert.Null(content.Headers.IsAutomatic);
        Assert.Single(content.To);
        Assert.Single(content.Attachments);
        GraphReadCall[] calls = [.. _server.Calls];
        Assert.Equal(3, calls.Length);
        Assert.DoesNotContain("body", calls[1].Query["$select"]);
        Assert.DoesNotContain("Headers", calls[1].Query["$select"]);
    }

    [Theory]
    [InlineData("{")]
    [InlineData("[]")]
    public async Task AMessageThatStaysBrokenIsEmptyAndIncomplete(string body)
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = call =>
            call.Path[^2] == "messages" ? new(200, body) : null;
        _server.Calls.Clear();

        MailboxContent content = (await ContentAsync(key))!;

        Assert.True(content.Incomplete);
        Assert.Null(content.Text);
        Assert.Empty(content.Attachments);
        Assert.Equal(2, _server.Calls.Count);
    }

    [Fact]
    public async Task APartThatCannotBeReadLeavesTheOthers()
    {
        MailboxItemKey key = await DeliverAsync();
        string body = $$$"""
            {"parentFolderId":"{{{_inbox}}}",
             "toRecipients":[{"emailAddress":{"address":"a@example.test"}},9],
             "ccRecipients":7,
             "body":{"contentType":"text","content":"\ud800"},
             "internetMessageHeaders":[{"name":"Subject","value":"\ud800"}]}
            """;
        _server.Override = call =>
            call.Path[^2] == "messages" ? new(200, body) : null;

        MailboxContent content = (await ContentAsync(key))!;

        Assert.True(content.Incomplete);
        Assert.Null(content.Text);
        Assert.Equal("a@example.test", Assert.Single(content.To).Address);
        Assert.Empty(content.Cc);
        Assert.Null(content.Headers.IsAutomatic);
        Assert.Single(content.Attachments);
    }

    [Fact]
    public async Task ABrokenNameDoesNotHideItsFile()
    {
        MailboxItemKey key = await DeliverAsync();
        const string list = """
            {"value":[{"@odata.type":"#microsoft.graph.fileAttachment",
              "id":"AAMkFile=","name":"\ud800","size":"many","isInline":1}]}
            """;
        _server.Override = call =>
            call.Last == "attachments" ? new(200, list) : null;

        MailboxContent content = (await ContentAsync(key))!;

        MailboxAttachment file = Assert.Single(content.Attachments);
        Assert.Equal("AAMkFile=", file.Id);
        Assert.Equal(MailboxAttachmentKind.File, file.Kind);
        Assert.Null(file.Name);
        Assert.Null(file.Size);
        Assert.False(file.IsInline);
        Assert.True(content.Incomplete);
    }

    [Fact]
    public async Task ABrokenHeaderLeavesTheOnesAfterIt()
    {
        MailboxItemKey key = await DeliverAsync();
        string body = $$$"""
            {"parentFolderId":"{{{_inbox}}}",
             "internetMessageHeaders":[
               {"name":"Subject","value":"\ud800"},
               {"name":"Auto-Submitted","value":"auto-replied"},
               {"name":"In-Reply-To","value":"<sent@example.test>"}]}
            """;
        _server.Override = call =>
            call.Path[^2] == "messages" ? new(200, body) : null;

        MailboxContent content = (await ContentAsync(key))!;

        Assert.True(content.Headers.IsAutomatic);
        Assert.Equal(
            "sent@example.test",
            Assert.Single(content.Headers.InReplyTo)
        );
        Assert.True(content.Incomplete);
    }

    [Theory]
    [InlineData("html", "<p>Body</p>")]
    [InlineData("text", "a < b")]
    public async Task ABodyKeepsItsFormat(string type, string text)
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = call =>
            call.Path[^2] == "messages"
                ? GraphReadReply.Ok(
                    new JsonObject
                    {
                        ["parentFolderId"] = _inbox,
                        ["body"] = new JsonObject
                        {
                            ["contentType"] = type,
                            ["content"] = text,
                        },
                    }
                )
                : null;
        _server.Calls.Clear();

        MailboxContent content = (await ContentAsync(key))!;

        Assert.Equal(
            text,
            (type == "html" ? content.Html : content.Text)!.Content
        );
        Assert.Null(type == "html" ? content.Text : content.Html);
        // Without missing headers, as of a draft, nothing is known.
        Assert.Null(content.Headers.IsAutomatic);
        Assert.False(content.Incomplete);
        // A preference for the body would make Graph convert it.
        Assert.All(_server.Calls, call =>
            Assert.DoesNotContain("body-content-type", call.Prefer)
        );
    }

    [Theory]
    [InlineData(404, "ErrorInvalidUser")]
    [InlineData(400, "BadRequest")]
    public async Task AnotherClientErrorOfAMessageIsNotAMissingOne(
        int status,
        string code
    )
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = _ => GraphReadReply.Error(status, code);

        await FailsAsync(MailFailure.Rejected, () => ContentAsync(key));
        await FailsAsync(MailFailure.Rejected, () => OriginalAsync(key));
    }

    [Theory]
    [InlineData(500, "ErrorInternalServerError")]
    [InlineData(400, "ErrorCorruptData")]
    public async Task AMessageThatFailsWithItsBodyComesWithoutIt(
        int status,
        string code
    )
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = call =>
            IsWhole(call) ? GraphReadReply.Error(status, code) : null;

        MailboxContent content = (await ContentAsync(key))!;

        Assert.True(content.Incomplete);
        Assert.Null(content.Text);
        Assert.Single(content.To);
        Assert.Single(content.Attachments);
        Assert.Equal(2, _server.Calls.Count(IsWhole));
    }

    [Fact]
    public async Task AFailureThatPassesLeavesNoTrace()
    {
        MailboxItemKey key = await DeliverAsync();
        int failures = 0;
        _server.Override = call =>
            (IsWhole(call) || call.Last == "attachments") && failures++ % 2 == 0
                ? GraphReadReply.Error(500, "Code")
                : null;

        MailboxContent content = (await ContentAsync(key))!;

        Assert.Equal(4, failures);
        Assert.False(content.Incomplete);
        Assert.NotNull(content.Text);
        Assert.Single(content.Attachments);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(400)]
    public async Task AMessageThatAlwaysFailsIsEmptyWhileItsFolderAnswers(
        int status
    )
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = call =>
            call.Path.Contains("messages")
                ? GraphReadReply.Error(status, "Code")
                : null;

        MailboxContent content = (await ContentAsync(key))!;

        Assert.True(content.Incomplete);
        Assert.Null(content.Headers.IsAutomatic);
        Assert.Contains(_server.Calls, call => call.Last == _inbox);
    }

    [Fact]
    public async Task AServerThatFailsForTheFolderTooFailsTheCall()
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = _ => GraphReadReply.Error(500, "Code");

        await FailsAsync(MailFailure.Unavailable, () => ContentAsync(key));
    }

    [Fact]
    public async Task APageThatFailsIsAskedForOneByOne()
    {
        _server.Add(_inbox, new("one@example.test", Now));
        _server.Override = call =>
            call.IsDelta
            && !call.Prefer.EndsWith("maxpagesize=1", StringComparison.Ordinal)
                ? GraphReadReply.Error(500, "Code")
                : null;

        MailboxReadPage first = await ReadAsync(null);
        MailboxReadPage second = await ReadAsync(first.Next);

        Assert.NotEmpty(first.Messages.Concat(second.Messages));
    }

    [Fact]
    public async Task AMissingMailboxKeepsTheSavedToken()
    {
        MailboxReadCursor cursor = (await ReadAsync(null)).Next!;
        _server.Override = _ => GraphReadReply.Error(404, "ErrorInvalidUser");

        await FailsAsync(MailFailure.Rejected, () => ReadAsync(cursor));
    }

    [Fact]
    public async Task AListedIdThatCannotBeOpenedFailsThePage()
    {
        _server.Override = call =>
            call.IsDelta
                ? GraphReadReply.Ok(
                    new JsonObject
                    {
                        ["value"] = new JsonArray(
                            new JsonObject
                            {
                                ["id"] = "AAMk.odd",
                                ["subject"] = "Subject",
                            }
                        ),
                        ["@odata.deltaLink"] = _server.Link("x", "delta", "1"),
                    }
                )
                : null;

        await FailsAsync(MailFailure.Unavailable, () => ReadAsync(null));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ASlowServerGivesWhatArrivedInTime(bool body)
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = call =>
            (body ? IsWhole(call) : call.Last == "attachments")
                ? new(200, "") { Hang = true }
                : null;
        IMailboxReader reader = Facade(
            _server.CreateReader(
                _authority,
                _authority,
                body
                    ? new(
                        TimeSpan.FromMilliseconds(200),
                        TimeSpan.FromSeconds(25)
                    )
                    : new(TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(1))
            )
        );

        MailboxContent content = (
            await reader.GetContentAsync("fixture", 3, key)
        )!;

        Assert.True(content.Incomplete);
        Assert.Single(content.To);
        Assert.Equal(body, content.Text is null);
        Assert.Equal(body, content.Attachments.Length == 1);
    }

    [Theory]
    [InlineData(200)]
    [InlineData(400)]
    public async Task ACallerWhoCancelsGetsTheCancellation(int status)
    {
        MailboxItemKey key = await DeliverAsync();
        using var caller = new CancellationTokenSource();
        _server.Override = call =>
        {
            if (call.Last != "attachments")
            {
                return null;
            }
            caller.CancelAfter(TimeSpan.FromMilliseconds(100));
            return new(status, "") { Hang = true };
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _reader.GetContentAsync("fixture", 3, key, caller.Token)
        );
    }

    [Fact]
    public async Task AMalformedIdTheServerNamesIsMissing()
    {
        MailboxItemKey key = await DeliverAsync();
        _server.Override = _ =>
            GraphReadReply.Error(400, "ErrorInvalidIdMalformed");

        Assert.Null(await ContentAsync(key));
        Assert.Null(await OriginalAsync(key));
    }

    [Fact]
    public async Task FoldersInsideOthersAreListedWithTheirPath()
    {
        string nested = _server.Nest("2026", _inbox);
        _server.Nest("Invoices", nested);

        ImmutableArray<MailboxFolder> folders = await _reader.ListFoldersAsync(
            "fixture",
            3
        );

        Assert.Equal(
            ["Inbox", "Inbox/2026", "Inbox/2026/Invoices", "Other"],
            folders.Select(folder => folder.Name).Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public async Task ARedirectIsNotFollowed()
    {
        await using GraphMailboxServer elsewhere =
            await GraphMailboxServer.StartAsync();
        _server.Override = _ =>
            new(302, "") { Location = elsewhere.Root + "x" };
        IMailboxReader reader = Registered(options =>
        {
            options.ServiceRoot = _server.Root;
            options.AllowUnencryptedLoopback = true;
        });

        await FailsAsync(MailFailure.InvalidConfiguration, () =>
            reader.ReadAsync(new("fixture", 3, _inbox))
        );

        Assert.Equal(1, _server.Requests);
        Assert.Equal(0, elsewhere.Requests);
    }

    [Fact]
    public async Task TheRegisteredReaderNeedsNoMailTransport()
    {
        _server.Add(_inbox, new("one@example.test", Now));
        IMailboxReader reader = Registered(options =>
        {
            options.ServiceRoot = _server.Root;
            options.AllowUnencryptedLoopback = true;
        });

        MailboxReadPage first = await reader.ReadAsync(
            new("fixture", 3, _inbox)
        );
        MailboxReadPage second = await reader.ReadAsync(
            new("fixture", 3, _inbox, first.Next)
        );

        Assert.NotEmpty(second.Messages);
    }

    [Theory]
    [InlineData("https://graph.microsoft.com/v1.0/", false, true)]
    [InlineData("https://graph.microsoft.com/beta/", false, false)]
    [InlineData("https://graph.example.test/v1.0/", false, false)]
    [InlineData("http://127.0.0.1:1/v1.0/", false, false)]
    [InlineData("http://127.0.0.1:1/v1.0/", true, true)]
    [InlineData("http://192.0.2.1/v1.0/", true, false)]
    public void TheRootIsCheckedAtStart(string root, bool loopback, bool valid)
    {
        // The start check builds the reader, which needs the host's services.
        using ServiceProvider services = new ServiceCollection()
            .AddSingleton<IMailConnectionAuthority>(_authority)
            .AddSingleton<IMailAccessTokenSource>(_authority)
            .AddTasselliGraphMailboxReader(options =>
            {
                options.ServiceRoot = new(root);
                options.AllowUnencryptedLoopback = loopback;
            })
            .BuildServiceProvider();
        IStartupValidator start =
            services.GetRequiredService<IStartupValidator>();

        if (valid)
        {
            start.Validate();
        }
        else
        {
            Assert.Contains(
                "Invalid Microsoft Graph mailbox reader",
                Assert.ThrowsAny<Exception>(start.Validate).Message,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task AConsentWithoutReadingFailsBeforeATokenAndARequest()
    {
        MailboxItemKey key = await DeliverAsync();
        var tokens = new LimitedTokens(_authority) { Answer = false };
        _reader = Facade(_server.CreateReader(_authority, tokens));
        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () => ReadAsync(null),
                () => ContentAsync(key),
                () => AttachmentAsync(key, "AAMkAttachment="),
                () => OriginalAsync(key),
                () => _reader.ListFoldersAsync("fixture", 3),
            }
        )
        {
            await FailsAsync(MailFailure.AuthenticationRequired, call);
        }
        Assert.Equal(
            [
                MailCapability.Read,
                MailCapability.Read,
                MailCapability.Read,
                MailCapability.Read,
                MailCapability.ListFolders,
            ],
            tokens.Asked
        );
        Assert.Equal(0, _authority.Credentials);
        Assert.Equal(0, _server.Requests);

        tokens.Answer = true;
        Assert.NotNull(await ContentAsync(key));
        Assert.Equal(1, _authority.Credentials);
    }

    private static async Task<MailboxReadException> FailsAsync(
        MailFailure failure,
        Func<Task> call
    )
    {
        MailboxReadException error =
            await Assert.ThrowsAsync<MailboxReadException>(call);
        Assert.Equal(failure, error.Failure);
        return error;
    }

    private static bool IsWhole(GraphReadCall call) =>
        call.Query.TryGetValue("$select", out string? fields)
        && fields.Contains(",body,", StringComparison.Ordinal);

    private IMailboxReader Facade(IMailboxProviderReader reader) =>
        Build(new ServiceCollection().AddSingleton(reader));

    private IMailboxReader Registered(
        Action<GraphMailboxReaderOptions> configure
    ) =>
        Build(
            new ServiceCollection()
                .AddSingleton<IMailAccessTokenSource>(_authority)
                .AddTasselliGraphMailboxReader(configure)
        );

    private IMailboxReader Build(IServiceCollection services)
    {
        ServiceProvider provider = services
            .AddSingleton<IMailConnectionAuthority>(_authority)
            .AddTasselliMailboxReader()
            .BuildServiceProvider();
        _providers.Add(provider);
        return provider.GetRequiredService<IMailboxReader>();
    }

    private async Task<MailboxItemKey> DeliverAsync(string text = "Body")
    {
        GraphStored message = _server.Add(
            _inbox,
            new("key@example.test", Now, text)
        );
        return new(
            MailProvider.MicrosoftGraph,
            _authority.Connection.MailboxId,
            _inbox,
            message.Id,
            null,
            null
        );
    }

    private Task<MailboxReadPage> ReadAsync(MailboxReadCursor? cursor) =>
        _reader.ReadAsync(new("fixture", 3, _inbox, cursor));

    private Task<MailboxContent?> ContentAsync(MailboxItemKey key) =>
        _reader.GetContentAsync("fixture", 3, key);

    private Task<MailboxDownload?> AttachmentAsync(
        MailboxItemKey key,
        string id
    ) => _reader.OpenAttachmentAsync("fixture", 3, key, id, 10_000);

    private Task<MailboxDownload?> OriginalAsync(MailboxItemKey key) =>
        _reader.OpenOriginalAsync("fixture", 3, key, 10_000);

    private sealed class LimitedTokens(IMailAccessTokenSource tokens)
        : IMailAccessTokenSource
    {
        public bool? Answer { get; set; }
        public List<MailCapability> Asked { get; } = [];

        public Task<MailAccessToken> GetAsync(
            MailConnection connection,
            MailTokenAudience audience,
            CancellationToken cancellationToken
        ) => tokens.GetAsync(connection, audience, cancellationToken);

        public Task<bool?> AllowsAsync(
            MailConnection connection,
            MailCapability capability,
            CancellationToken cancellationToken
        )
        {
            Asked.Add(capability);
            return Task.FromResult(Answer);
        }
    }

    private sealed class RefusingTokens(IMailAccessTokenSource tokens)
        : IMailAccessTokenSource,
            IRefusedTokenSource
    {
        public MailAccessToken? Refused { get; private set; }

        public Task<MailAccessToken> GetAsync(
            MailConnection connection,
            MailTokenAudience audience,
            CancellationToken cancellationToken
        ) => tokens.GetAsync(connection, audience, cancellationToken);

        public void Invalidate(MailAccessToken token) => Refused = token;
    }
}
