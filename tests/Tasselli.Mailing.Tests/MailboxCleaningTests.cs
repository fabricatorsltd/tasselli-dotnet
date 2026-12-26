using System.Collections.Immutable;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;

namespace Tasselli.Integrations.Tests;

public sealed class MailboxCleaningTests
{
    private static readonly MailboxContent Empty = new(
        default,
        default,
        default,
        null,
        null,
        default,
        false,
        new(default, default, null, null, null, null),
        false
    );

    [Theory]
    [InlineData("report.pdf", "report.pdf")]
    [InlineData("../../etc/passwd", "passwd")]
    [InlineData("C:\\Users\\a\\report.pdf", "report.pdf")]
    [InlineData("a/b\\c.txt", "c.txt")]
    // A direction override that shows "exe.pdf" as the end of the name.
    [InlineData("invoice\u202Efdp.exe", "invoicefdp.exe")]
    [InlineData("\u200Ea\u2066b\u061C.txt\u2069", "ab.txt")]
    [InlineData("a\r\nb\0\u0085.txt", "ab.txt")]
    // Removed characters cannot hide a separator or the parent folder.
    [InlineData(".\u202E.", null)]
    [InlineData("folder/", null)]
    [InlineData("  ", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    [InlineData("fatt\u00F9ra \u05D0.pdf", "fatt\u00F9ra \u05D0.pdf")]
    public async Task ANameLosesWhatCouldMislead(string? name, string? clean)
    {
        MailboxContent content = await CleanAsync(
            Empty with
            {
                Attachments = [File(name)],
            }
        );
        Assert.Equal(clean, content.Attachments[0].Name);
    }

    [Fact]
    public async Task ALongNameKeepsItsExtension()
    {
        MailboxContent content = await CleanAsync(
            Empty with
            {
                Attachments =
                [
                    File("invoice.pdf" + new string(' ', 300) + ".exe"),
                    File(new string('a', 300)),
                    File("a." + new string('b', 300)),
                    // A pair of surrogates at the cut.
                    File(new string('a', 254) + "\U0001F4C4" + "bbb"),
                ],
            }
        );
        Assert.Equal(
            [255, 255, 255, 254],
            content.Attachments.Select(file => file.Name!.Length)
        );
        Assert.EndsWith(
            ".exe",
            content.Attachments[0].Name,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ABodyIsCutAtItsLimitAndSaysSo()
    {
        string full = new('a', MailboxBody.MaximumLength);
        MailboxContent content = await CleanAsync(
            Empty with
            {
                Text = new(full, false),
                Html = new(full + "b", false),
            }
        );
        Assert.Equal(new(full, false), content.Text);
        Assert.Equal(new(full, true), content.Html);
        // The reader may have cut it already, and a character stays whole.
        content = await CleanAsync(
            Empty with
            {
                Text = new("short", true),
                Html = new(full[1..] + "\U0001F4C4", false),
            }
        );
        Assert.Equal(new("short", true), content.Text);
        Assert.Equal(new(full[1..], true), content.Html);
        // What a database refuses would stop the import at this message.
        content = await CleanAsync(
            Empty with
            {
                Text = new("a\0b\uD83Dc\U0001F4C4\r\n", false),
            }
        );
        Assert.Equal("a\uFFFDb\uFFFDc\U0001F4C4\r\n", content.Text!.Content);
    }

    [Fact]
    public async Task AttachmentsPastTheLimitAreLeftOutAndCounted()
    {
        ImmutableArray<MailboxAttachment> files =
        [
            .. Enumerable.Repeat(File("a.txt"), 201),
        ];
        MailboxContent content = await CleanAsync(
            Empty with
            {
                Attachments = files,
            }
        );
        Assert.Equal(200, content.Attachments.Length);
        Assert.True(content.AttachmentsTruncated);
        content = await CleanAsync(Empty with { Attachments = files[1..] });
        Assert.Equal(200, content.Attachments.Length);
        Assert.False(content.AttachmentsTruncated);
    }

    [Fact]
    public async Task ReplyHeadersAndRecipientsAreBounded()
    {
        string longText = new('a', 2000);
        MailboxContent content = await CleanAsync(
            Empty with
            {
                To = [new("A\r\nBcc: b", "a@example.test"), new(" ", longText)],
                Attachments =
                [
                    new("1", default, null, null, -1, "<cid@a>", true),
                ],
                Headers = new(
                    ["<a@b>"],
                    [
                        .. Enumerable.Range(0, 150).Select(id => $"{id}@b"),
                        longText,
                    ],
                    longText,
                    longText,
                    "<>",
                    true
                ),
            }
        );
        Assert.Equal(
            [new("A  Bcc: b", "a@example.test"), new(null, "")],
            content.To.ToArray()
        );
        Assert.True(content.Cc.IsEmpty);
        Assert.Equal("cid@a", content.Attachments[0].ContentId);
        Assert.Null(content.Attachments[0].Size);
        Assert.Equal("a@b", Assert.Single(content.Headers.InReplyTo));
        Assert.Equal(100, content.Headers.References.Length);
        Assert.Equal("149@b", content.Headers.References[^1]);
        Assert.Equal(998, content.Headers.AutoSubmitted!.Length);
        Assert.Equal(998, content.Headers.ListId!.Length);
        Assert.Equal("<>", content.Headers.ReturnPath);
        Assert.True(content.Headers.IsAutomatic);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("<a@b>", "a@b")]
    [InlineData(" a@b\r\n", "a@b")]
    [InlineData("<>", null)]
    [InlineData("<a", "<a")]
    public async Task ALineOfTheListIsCleaned(string? id, string? clean)
    {
        MailboxReadPage page = await new StubMailboxReader
        {
            Page = (_, _) =>
                Task.FromResult(
                    new MailboxProviderPage(
                        [
                            new(
                                StubMailboxReader.Key,
                                id,
                                "Re:\r\n\u0007" + new string('a', 10_240),
                                new("\0", "a@example.test"),
                                null,
                                null,
                                false
                            ),
                        ],
                        "position",
                        false
                    )
                ),
        }
            .Reader()
            .ReadAsync(new("fixture", null, "INBOX"));
        MailboxMessage message = Assert.Single(page.Messages);
        Assert.Equal(clean, message.InternetMessageId);
        Assert.Equal(998, message.Subject!.Length);
        Assert.StartsWith("Re:  a", message.Subject, StringComparison.Ordinal);
        Assert.Equal(new(null, "a@example.test"), message.From);
    }

    [Theory]
    [InlineData("Auto-Submitted: auto-replied", true)]
    [InlineData("auto-submitted: AUTO-GENERATED; owner=a", true)]
    [InlineData("Auto-Submitted: no", false)]
    [InlineData("Auto-Submitted: No (a person); x=y", false)]
    [InlineData("Auto-Submitted: ", true)]
    [InlineData("Return-Path: <>", true)]
    [InlineData("Return-Path: ", true)]
    [InlineData("Return-Path: < > (none)", true)]
    [InlineData("Return-Path: <a@example.test>", false)]
    [InlineData(
        "Content-Type: multipart/report; report-type=\"delivery-status\"; boundary=a",
        true
    )]
    [InlineData(
        "Content-Type: multipart/report; report-type=disposition-notification",
        false
    )]
    [InlineData("Content-Type: ;;;", false)]
    [InlineData("Subject: Out of office", false)]
    public void AnAutomaticMessageIsRecognized(string header, bool automatic)
    {
        KeyValuePair<string, string> field = Field(header);
        Assert.Equal(automatic, MailboxHeaders.Read([field]).IsAutomatic);
        // Cut headers still prove that it is automatic, never that it is not.
        Assert.Equal(
            automatic ? true : null,
            MailboxHeaders.Read([field], false).IsAutomatic
        );
        Assert.Null(MailboxHeaders.Read([]).IsAutomatic);
    }

    [Fact]
    public void HeadersPastTheirLimitAreNotRead()
    {
        KeyValuePair<string, string>[] headers =
        [
            Field("Subject: " + new string('a', MailboxHeaders.MaximumBytes)),
            Field("Auto-Submitted: auto-replied"),
        ];
        MailboxReplyHeaders read = MailboxHeaders.Read(headers);
        Assert.Null(read.AutoSubmitted);
        Assert.Null(read.IsAutomatic);
        Assert.True(MailboxHeaders.Read(headers.Reverse()).IsAutomatic);
    }

    [Fact]
    public void TheIdsOfAConversationAreKeptInOrder()
    {
        MailboxReplyHeaders headers = MailboxHeaders.Read([
            Field("In-Reply-To: <c@d>"),
            Field(
                "References: "
                    + string.Join(
                        "\r\n ",
                        Enumerable.Range(0, 101).Select(id => $"<{id}@b>")
                    )
            ),
            Field("List-Id: A list <list.example.test>"),
            Field("Return-Path: <first@example.test>"),
            Field("Return-Path: <second@example.test>"),
        ]);
        Assert.Equal("c@d", Assert.Single(headers.InReplyTo));
        Assert.Equal(100, headers.References.Length);
        Assert.Equal("1@b", headers.References[0]);
        Assert.Equal("100@b", headers.References[^1]);
        Assert.Equal("A list <list.example.test>", headers.ListId);
        Assert.Equal("<first@example.test>", headers.ReturnPath);
        Assert.Null(headers.AutoSubmitted);
        Assert.Null(MailboxHeaders.Read([Field("Subject: a")]).ReturnPath);
    }

    private static MailboxAttachment File(string? name) =>
        new("1", MailboxAttachmentKind.File, name, null, null, null, false);

    private static KeyValuePair<string, string> Field(string header)
    {
        string[] parts = header.Split(':', 2);
        return new(parts[0], parts[1]);
    }

    private static async Task<MailboxContent> CleanAsync(
        MailboxContent content
    ) =>
        (
            await new StubMailboxReader { Content = content }
                .Reader()
                .GetContentAsync("fixture", null, StubMailboxReader.Key)
        )!;
}
