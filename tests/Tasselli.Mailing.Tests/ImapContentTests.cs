using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

/// <summary>One message of an IMAP server: its bodies, its files and its original, honest and not.</summary>
public sealed class ImapContentTests
{
    private const string Plain =
        "To: a@example.test\nAuto-Submitted: no\nContent-Type: text/plain\n\nbody";

    [Fact]
    public async Task EveryPartIsABodyOrAnAttachment()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(
            """
            To: =?windows-1252?Q?L=92ufficio?= <a@example.test>, b@example.test
            Cc: group: c@example.test;
            Reply-To: d@example.test
            In-Reply-To: <parent@example.test>
            Return-Path: <>
            Content-Type: multipart/mixed; boundary=one

            --one
            Content-Type: multipart/alternative; boundary=two

            --two
            Content-Type: text/plain; charset=windows-1252
            Content-Transfer-Encoding: quoted-printable

            L=92offerta =80
            --two
            Content-Type: text/html; charset=x-unknown
            Content-Transfer-Encoding: base64

            PHA+Y2Fmw6g8L3A+/w==
            --two--
            --one
            Content-Type: text/plain

            A second text
            --one
            Content-Type: message/rfc822

            Subject: inner
            Content-Type: multipart/mixed; boundary=three

            --three
            Content-Type: text/plain

            inner text
            --three--
            --one
            Content-Type: application/pdf; name="..\\..\\fattura.pdf"
            Content-Transfer-Encoding: base64
            Content-Disposition: attachment
            Content-ID: <file@example.test>

            AAEC
            --one--
            """
        );
        MailboxItemKey key = await mailbox.KeyAsync(1);
        MailboxContent content = (await mailbox.ContentAsync(key))!;

        Assert.False(content.Incomplete);
        Assert.Equal(
            [("L\u2019ufficio", "a@example.test"), (null, "b@example.test")],
            content.To.Select(line => (line.Name, line.Address))
        );
        Assert.Equal(
            [(null, "c@example.test")],
            content.Cc.Select(line => (line.Name, line.Address))
        );
        Assert.Equal(
            [(null, "d@example.test")],
            content.ReplyTo.Select(line => (line.Name, line.Address))
        );
        Assert.Equal("parent@example.test", content.Headers.InReplyTo.Single());
        Assert.True(content.Headers.IsAutomatic);
        Assert.Equal("L\u2019offerta \u20AC", content.Text!.Content.TrimEnd());
        Assert.Equal("<p>caf\u00E8</p>\uFFFD", content.Html!.Content);
        Assert.Equal(
            [
                ("2", MailboxAttachmentKind.File, null, "text/plain"),
                ("3", MailboxAttachmentKind.Message, null, "message/rfc822"),
                (
                    "4",
                    MailboxAttachmentKind.File,
                    "fattura.pdf",
                    "application/pdf"
                ),
            ],
            content.Attachments.Select(file =>
                (file.Id, file.Kind, file.Name, file.MediaType!)
            )
        );
        Assert.Equal("file@example.test", content.Attachments[2].ContentId);
        Assert.False(content.Attachments[2].IsInline);

        Assert.Equal(
            [0, 1, 2],
            await ImapFixture.BytesAsync(
                await mailbox.AttachmentAsync(key, "4")
            )
        );
        Assert.StartsWith(
            "Subject: inner",
            Encoding.UTF8.GetString(
                await ImapFixture.BytesAsync(
                    await mailbox.AttachmentAsync(key, "3")
                )
            ),
            StringComparison.Ordinal
        );
        // A body and a part inside the inner message are no attachments.
        Assert.Null(await mailbox.AttachmentAsync(key, "1.1"));
        Assert.Null(await mailbox.AttachmentAsync(key, "3.1"));
    }

    [Fact]
    public async Task TheOnlyPartOfAMessageIsAskedForByItsNumber()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(Plain);
        MailboxItemKey key = await mailbox.KeyAsync(1);
        MailboxContent content = (await mailbox.ContentAsync(key))!;
        Assert.Equal("body", content.Text!.Content);
        Assert.False(content.Headers.IsAutomatic);
        Assert.Empty(content.Attachments);
        Assert.DoesNotContain(mailbox.Server.Commands, command =>
            command.Contains("PEEK[]", StringComparison.Ordinal)
        );
    }

    [Theory]
    [InlineData("1] UID STORE 1 +FLAGS (\\Seen")]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("1.")]
    [InlineData(".1")]
    [InlineData("01")]
    [InlineData("1.0")]
    [InlineData("TEXT")]
    [InlineData("1.MIME")]
    [InlineData("\u0661")]
    [InlineData("1\n")]
    [InlineData("1]\r\nA9 STORE 1 +FLAGS (\\Seen)\r\n")]
    public async Task AnAttachmentIdThatIsNoPartNumberSendsNothing(string id)
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(Plain);
        MailboxItemKey key = await mailbox.KeyAsync(1);
        int connections = mailbox.Server.Connections;
        // The reader itself: the caller refuses some of them before it.
        Assert.Null(
            await mailbox.ProviderReader.OpenAttachmentAsync(
                mailbox.Authority.Connection,
                key,
                id,
                100,
                CancellationToken.None
            )
        );
        Assert.Equal(connections, mailbox.Server.Connections);
    }

    [Theory]
    [InlineData("x")]
    [InlineData("0")]
    [InlineData("1:*")]
    [InlineData("4294967297")]
    public async Task AKeyWithoutAUidFindsNothing(string id)
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(Plain);
        MailboxItemKey key = await mailbox.KeyAsync(1);
        Assert.Null(await mailbox.ContentAsync(key with { ItemId = id }));
        Assert.Null(await mailbox.ContentAsync(key with { Epoch = "8" }));
        Assert.Null(await mailbox.OriginalAsync(key with { Epoch = null }));
    }

    [Fact]
    public async Task ABodyIsDecodedAcrossRangesAndReadNoFurtherThanItsLimit()
    {
        await using var mailbox = new ImapFixture();
        // Two bytes for each character, so that a range ends inside one.
        string text = "x" + new string('\u00E8', 1_500_000);
        mailbox.Server.Deliver(
            "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: base64\n\n"
                + Convert.ToBase64String(
                    Encoding.UTF8.GetBytes(text),
                    Base64FormattingOptions.InsertLineBreaks
                )
        );
        MailboxItemKey key = await mailbox.KeyAsync(1);
        MailboxContent content = (await mailbox.ContentAsync(key))!;
        Assert.Equal(text[..MailboxBody.MaximumLength], content.Text!.Content);
        Assert.True(content.Text.Truncated);
        // Cut on purpose, which is not a part that could not be read.
        Assert.False(content.Incomplete);
        // 4 MB of base64, of which 2.7 hold the first million characters.
        Assert.Equal(11, Ranges(mailbox, "[1]"));
    }

    [Fact]
    public async Task ABodyThatNeverBecomesTextIsGivenUp()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(Plain);
        MailboxItemKey key = await mailbox.KeyAsync(1);
        // Line ends of quoted-printable that the text does not have, for ever.
        string nothing = string.Concat(Enumerable.Repeat("=\n", 131_072));
        mailbox.Server.On = async exchange =>
        {
            string command = exchange.Command;
            int start = command.IndexOf("[1]<", StringComparison.Ordinal) + 4;
            if (start < 4)
            {
                return await AnswerStructureAsync(
                    exchange,
                    "(\"TEXT\" \"PLAIN\" NIL NIL NIL \"QUOTED-PRINTABLE\" 10 1)"
                );
            }
            string offset = command[start..command.IndexOf('.', start)];
            await exchange.CompleteAsync(
                $"* 1 FETCH (UID 1 BODY[1]<{offset}> {{262144}}\r\n{nothing})\r\n"
            );
            return true;
        };
        MailboxContent content = (await mailbox.ContentAsync(key))!;
        Assert.Empty(content.Text!.Content);
        Assert.True(content.Text.Truncated);
        Assert.InRange(Ranges(mailbox, "[1]"), 60, 63);
    }

    [Fact]
    public async Task ALargeFileAndTheOriginalAreExact()
    {
        await using var mailbox = new ImapFixture();
        byte[] file = RandomNumberGenerator.GetBytes(700_000);
        ScriptedMessage message = mailbox.Server.Deliver(
            "Content-Type: application/pdf\nContent-Transfer-Encoding: base64\n\n"
                + Convert.ToBase64String(
                    file,
                    Base64FormattingOptions.InsertLineBreaks
                )
                + "\n"
        );
        MailboxItemKey key = await mailbox.KeyAsync(1);
        Assert.Equal(
            file,
            await ImapFixture.BytesAsync(
                await mailbox.AttachmentAsync(key, "1")
            )
        );
        Assert.Equal(
            message.Bytes,
            await ImapFixture.BytesAsync(await mailbox.OriginalAsync(key))
        );

        // A server may give less than it was asked for.
        mailbox.Server.On = async exchange =>
        {
            if (
                !exchange.Command.Contains("PEEK[1]<", StringComparison.Ordinal)
            )
            {
                return false;
            }
            await exchange.CompleteAsync(
                $"* 1 FETCH ({ScriptedImapServer.Items(message, exchange.Command.Replace(".262144>", ".100000>", StringComparison.Ordinal))})\r\n"
            );
            return true;
        };
        Assert.Equal(
            file,
            await ImapFixture.BytesAsync(
                await mailbox.AttachmentAsync(key, "1")
            )
        );
    }

    [Theory]
    [InlineData("BODY[HEADER]<0> {2147483648}\r\n")]
    [InlineData("BODY[HEADER]<0> {262145}\r\n")]
    [InlineData("BODY[HEADER]<7> {10}\r\n")]
    public async Task ARangeNobodyAskedForIsRefusedBeforeItsBytes(string answer)
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(Plain);
        MailboxItemKey key = await mailbox.KeyAsync(1);
        mailbox.Server.On = async exchange =>
        {
            if (
                !exchange.Command.Contains("[HEADER]", StringComparison.Ordinal)
            )
            {
                return false;
            }
            // The client leaves without another byte of the server.
            await exchange.SendAsync($"* 1 FETCH (UID 1 {answer}");
            await exchange.FallSilentAsync();
            return true;
        };
        MailboxContent content = (await mailbox.ContentAsync(key))!;
        // The rest of the message is read on a new connection.
        Assert.True(content.Incomplete);
        Assert.Null(content.Headers.IsAutomatic);
        Assert.Equal("body", content.Text!.Content);
        Assert.Equal(3, mailbox.Server.Connections);
    }

    [Theory]
    [InlineData(29, true)]
    [InlineData(30, false)]
    [InlineData(5000, false)]
    [InlineData(17_000, false)]
    public async Task NestedPartsAreReadToTheirLimit(int levels, bool complete)
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(Plain);
        MailboxItemKey key = await mailbox.KeyAsync(1);
        mailbox.Server.On = exchange =>
            AnswerStructureAsync(
                exchange,
                new string('(', levels)
                    + Leaf("PLAIN")
                    + string.Concat(Enumerable.Repeat(" \"MIXED\")", levels))
            );
        MailboxContent content = (await mailbox.ContentAsync(key))!;
        Assert.Equal(
            complete ? 1 : 0,
            Ranges(
                mailbox,
                "[" + string.Join('.', Enumerable.Repeat("1", levels)) + "]"
            )
        );
        Assert.False(content.Headers.IsAutomatic);
        // So many parentheses are not read at all, and cost the connection.
        bool refused = levels > 16_384;
        Assert.Equal(!complete && !refused, content.AttachmentsTruncated);
        Assert.Equal(refused ? 3 : 2, mailbox.Server.Connections);
    }

    [Fact]
    public async Task ThousandsOfPartsAreCut()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(Plain);
        MailboxItemKey key = await mailbox.KeyAsync(1);
        mailbox.Server.On = exchange =>
            AnswerStructureAsync(
                exchange,
                $"({string.Concat(Enumerable.Repeat("(\"A\" \"B\" NIL NIL NIL NIL 1)", 5000))} \"MIXED\")"
            );
        MailboxContent content = (await mailbox.ContentAsync(key))!;
        Assert.Equal(
            MailboxAttachment.MaximumCount,
            content.Attachments.Length
        );
        Assert.True(content.AttachmentsTruncated);
        Assert.True(content.Incomplete);
    }

    [Theory]
    [InlineData("answer")]
    [InlineData("silent")]
    [InlineData("other")]
    [InlineData("nothing")]
    public async Task AMessageWithoutAStructureIsIncompleteAndNoFailure(
        string how
    )
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(Plain);
        MailboxItemKey key = await mailbox.KeyAsync(1);
        mailbox.Server.On = async exchange =>
        {
            if (!IsStructure(exchange))
            {
                return false;
            }
            switch (how)
            {
                case "silent":
                    await exchange.SendAsync("* 1 FETCH (UID 1 BODYSTRUCTURE ");
                    await exchange.FallSilentAsync();
                    break;
                case "other":
                    await exchange.CompleteAsync(
                        $"* 1 FETCH (UID 2 BODYSTRUCTURE {Leaf("PLAIN")})\r\n"
                    );
                    break;
                case "nothing":
                    await exchange.CompleteAsync();
                    break;
                default:
                    await exchange.CompleteAsync(
                        "* 1 FETCH (UID 1 BODYSTRUCTURE server-text-canary)\r\n"
                    );
                    break;
            }
            return true;
        };
        MailboxContent content = (
            await mailbox.WaitOutAsync(
                mailbox.ContentAsync(key),
                ImapTimeouts.Default.Stall
            )
        )!;
        Assert.True(content.Incomplete);
        Assert.Null(content.Text);
        Assert.Equal("a@example.test", content.To.Single().Address);
        Assert.False(content.Headers.IsAutomatic);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2.5)]
    public async Task AMessageThatStopsEveryAnswerIsIncompleteAndNoFailure(
        double signIn
    )
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(
            "Content-Type: multipart/alternative; boundary=x\n\n--x\nContent-Type: text/plain\n\na\n--x\nContent-Type: text/html\n\nb\n--x--\n"
        );
        MailboxItemKey key = await mailbox.KeyAsync(1);
        mailbox.Server.On = async exchange =>
        {
            if (exchange.Verb == "AUTHENTICATE")
            {
                mailbox.Clock.Advance(TimeSpan.FromSeconds(signIn));
            }
            if (
                IsStructure(exchange)
                || exchange.Command.Contains("PEEK[", StringComparison.Ordinal)
            )
            {
                await exchange.FallSilentAsync();
            }
            return false;
        };
        MailboxContent content = (
            await mailbox.WaitOutAsync(
                mailbox.ContentAsync(key),
                ImapTimeouts.Default.Stall
            )
        )!;
        Assert.True(content.Incomplete);
        Assert.Null(content.Text);
        Assert.Null(content.Html);
    }

    [Fact]
    public async Task ABodyThatStopsInTheMiddleIsReturnedAsFarAsItCame()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(
            "Content-Type: text/plain\n\n" + new string('x', 600_000)
        );
        MailboxItemKey key = await mailbox.KeyAsync(1);
        mailbox.Server.On = async exchange =>
        {
            if (exchange.Command.Contains("<262144.", StringComparison.Ordinal))
            {
                await exchange.FallSilentAsync();
            }
            return false;
        };
        MailboxContent content = (
            await mailbox.WaitOutAsync(
                mailbox.ContentAsync(key),
                ImapTimeouts.Default.Stall
            )
        )!;
        Assert.Equal(new string('x', 262_144), content.Text!.Content);
        Assert.True(content.Text.Truncated);
        Assert.True(content.Incomplete);
    }

    [Theory]
    [InlineData(600_000, 12, 1, 262_144, 262_144, null)]
    [InlineData(12, 600_000, 2, 0, 12, null)]
    [InlineData(12, 600_000, 2, 262_144, 12, 262_144)]
    [InlineData(600_000, 12, 1, 0, null, null)]
    public async Task ASlowLineGivesTheBodiesThatCameInTime(
        int text,
        int html,
        int slowPart,
        int slowFrom,
        int? textRead,
        int? htmlRead
    )
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(
            "Content-Type: multipart/alternative; boundary=x\n\n--x\nContent-Type: text/plain\n\n"
                + new string('a', text)
                + "\n--x\nContent-Type: text/html\n\n"
                + new string('b', html)
                + "\n--x--\n"
        );
        MailboxItemKey key = await mailbox.KeyAsync(1);
        var slow = new TaskCompletionSource<ImapExchange>();
        mailbox.Server.On = async exchange =>
        {
            if (
                exchange.Command.Contains(
                    $"PEEK[{slowPart}]<{slowFrom}.",
                    StringComparison.Ordinal
                )
            )
            {
                slow.SetResult(exchange);
                await exchange.FallSilentAsync();
            }
            return false;
        };
        Task<MailboxContent?> call = mailbox.ContentAsync(key);
        ImapExchange exchange = await slow.Task;
        await mailbox.SendAfterAsync(
            TimeSpan.FromSeconds(1),
            exchange,
            $"* 1 FETCH (UID 1 BODY[{slowPart}]<{slowFrom}> {{262144}}\r\n"
        );
        await mailbox.TrickleAsync(
            exchange,
            "x",
            ImapTimeouts.Default.Hard - TimeSpan.FromSeconds(1)
        );
        if (textRead is null)
        {
            // Nothing came, and the next time it may.
            await ImapFixture.FailsAsync(
                MailFailure.Unavailable,
                MailTransportCause.Timeout,
                () => call
            );
            return;
        }
        MailboxContent content = (await call)!;
        Assert.Equal(textRead, content.Text!.Content.Length);
        Assert.Equal(htmlRead, content.Html?.Content.Length);
        Assert.True(content.Incomplete);
        Assert.False(content.AttachmentsTruncated);
    }

    [Fact]
    public async Task AServerThatEncryptsEveryLineAloneIsRead()
    {
        await using var mailbox = new ImapFixture();
        byte[] file = RandomNumberGenerator.GetBytes(300_000);
        ScriptedMessage message = mailbox.Server.Deliver(
            "Content-Type: application/pdf\nContent-Transfer-Encoding: base64\n\n"
                + Convert.ToBase64String(
                    file,
                    Base64FormattingOptions.InsertLineBreaks
                )
        );
        MailboxItemKey key = await mailbox.KeyAsync(1);
        mailbox.Server.On = async exchange =>
        {
            if (
                !exchange.Command.Contains("PEEK[1]<", StringComparison.Ordinal)
            )
            {
                return false;
            }
            string answer =
                $"* 1 FETCH ({ScriptedImapServer.Items(message, exchange.Command)})\r\n";
            foreach (char[] line in answer.Chunk(78))
            {
                await exchange.SendAsync(new string(line));
            }
            await exchange.CompleteAsync();
            return true;
        };
        Assert.Equal(
            file,
            await ImapFixture.BytesAsync(
                await mailbox.AttachmentAsync(key, "1")
            )
        );
    }

    [Theory]
    [InlineData("Auto-Submitted: auto-replied\r\nSubject: a\r\n\r\n", true)]
    [InlineData("Subject: a\r\n\r\n", false)]
    [InlineData("Subject: a\n\n", false)]
    [InlineData("\r\n", null)]
    [InlineData("Subject: a\r\n", null)]
    [InlineData("Subject: a\r\nAuto-Sub", null)]
    [InlineData("", null)]
    public async Task HeadersWithoutTheirEndLeaveTheAnswerUnknown(
        string header,
        bool? automatic
    )
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(Plain);
        MailboxItemKey key = await mailbox.KeyAsync(1);
        mailbox.Server.On = async exchange =>
        {
            if (
                !exchange.Command.Contains("[HEADER]", StringComparison.Ordinal)
            )
            {
                return false;
            }
            await exchange.CompleteAsync(
                $"* 1 FETCH (UID 1 BODY[HEADER]<0> {{{header.Length}}}\r\n{header})\r\n"
            );
            return true;
        };
        MailboxContent content = (await mailbox.ContentAsync(key))!;
        Assert.Equal(automatic, content.Headers.IsAutomatic);
        Assert.Equal(automatic is null, content.Incomplete);
        Assert.Equal("body", content.Text!.Content);
    }

    [Fact]
    public async Task AHeaderPastTheLimitLeavesTheAnswerUnknown()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(
            "To: a@example.test\nAuto-Submitted: no\n"
                + string.Concat(
                    Enumerable.Repeat("X-Long: 0123456789\n", 20_000)
                )
                + "Content-Type: text/plain\n\nbody"
        );
        // One field alone may be longer than MailKit reads by default.
        mailbox.Server.Deliver(
            "To: a@example.test\nAuto-Submitted: no\nReferences:"
                + string.Concat(
                    Enumerable.Repeat(" <reference@example.test>\n", 3000)
                )
                + "Content-Type: text/plain\n\nbody"
        );
        MailboxContent cut = (
            await mailbox.ContentAsync(await mailbox.KeyAsync(1))
        )!;
        Assert.True(cut.Incomplete);
        Assert.Null(cut.Headers.IsAutomatic);
        Assert.Equal("a@example.test", cut.To.Single().Address);
        MailboxContent whole = (
            await mailbox.ContentAsync(await mailbox.KeyAsync(2))
        )!;
        Assert.False(whole.Incomplete);
        Assert.Equal(100, whole.Headers.References.Length);
    }

    [Theory]
    [InlineData("nothing")]
    [InlineData("closed")]
    [InlineData("offset")]
    public async Task ADownloadThatBreaksFailsAndDoesNotEnd(string how)
    {
        await using var mailbox = new ImapFixture();
        ScriptedMessage message = mailbox.Server.Deliver(
            "Content-Type: application/pdf\n\n" + new string('x', 600_000)
        );
        MailboxItemKey key = await mailbox.KeyAsync(1);
        mailbox.Server.On = async exchange =>
        {
            if (
                !exchange.Command.Contains("<262144.", StringComparison.Ordinal)
            )
            {
                return false;
            }
            switch (how)
            {
                case "closed":
                    await exchange.SendAsync(
                        "* 1 FETCH (UID 1 BODY[1]<262144> {262144}\r\nxxx"
                    );
                    throw new IOException();
                case "offset":
                    // The first range again.
                    await exchange.CompleteAsync(
                        $"* 1 FETCH ({ScriptedImapServer.Items(message, "BODY.PEEK[1]<0.262144>")})\r\n"
                    );
                    break;
                default:
                    await exchange.CompleteAsync();
                    break;
            }
            return true;
        };
        await using MailboxDownload file = (
            await mailbox.AttachmentAsync(key, "1")
        )!;
        await ImapFixture.FailsAsync(
            MailFailure.Unavailable,
            MailTransportCause.Protocol,
            () => file.Content.CopyToAsync(Stream.Null)
        );
        await Assert.ThrowsAsync<MailboxReadException>(() =>
            file.Content.ReadAsync(new byte[1]).AsTask()
        );
    }

    [Fact]
    public async Task ADownloadReportsTheBytesThatArriveInsideOneRead()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver(
            "Content-Type: application/pdf\n\n" + new string('x', 600_000)
        );
        MailboxItemKey key = await mailbox.KeyAsync(1);
        MailboxProviderItem<MailboxDownload>? item =
            await mailbox.ProviderReader.OpenAttachmentAsync(
                mailbox.Authority.Connection,
                key,
                "1",
                10_000_000,
                CancellationToken.None
            );
        await using MailboxDownload file = item!.Value;
        byte[] buffer = new byte[ImapSession.RangeBytes];
        await file.Content.ReadExactlyAsync(buffer);
        int arrivals = 0;
        ((Tasselli.Mailing.IMailboxDownloadActivity)file.Content).Received =
            () => arrivals++;
        Assert.True(await file.Content.ReadAsync(buffer) > 0);
        Assert.True(arrivals > 1);
    }

    private static string Leaf(string subtype) =>
        $"(\"TEXT\" \"{subtype}\" NIL NIL NIL \"7BIT\" 10 1)";

    private static bool IsStructure(ImapExchange exchange) =>
        exchange.Command.Contains("BODYSTRUCTURE", StringComparison.Ordinal);

    private static async Task<bool> AnswerStructureAsync(
        ImapExchange exchange,
        string structure
    )
    {
        if (!IsStructure(exchange))
        {
            return false;
        }
        await exchange.CompleteAsync(
            $"* 1 FETCH (UID 1 BODYSTRUCTURE {structure})\r\n"
        );
        return true;
    }

    private static int Ranges(ImapFixture mailbox, string section) =>
        mailbox.Server.Commands.Count(command =>
            command.Contains("PEEK" + section + "<", StringComparison.Ordinal)
        );
}
