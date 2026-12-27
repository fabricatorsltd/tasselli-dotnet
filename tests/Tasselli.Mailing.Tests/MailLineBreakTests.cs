using System.Text;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;

namespace Tasselli.Integrations.Tests;

public sealed class MailLineBreakTests
{
    private static readonly byte[] Png =
    [
        0x89,
        0x50,
        0x4E,
        0x47,
        0x0D,
        0x0A,
        0x1A,
        0x0A,
        0x0D,
        0x31,
    ];

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EveryLineBreakOfABodyIsSentAsCrLf(bool image)
    {
        byte[] file = "a\rb\nc\r\nd"u8.ToArray();
        using MimeMessage mime = MailMessageComposer.Create(
            new(
                "lines@example.test",
                "sender@example.test",
                ["recipient@example.test"],
                "Subject",
                "one\r.\rtwo\n.\nthree\r\n\r\nfour\n\r.",
                "<p>one\rtwo\nthree</p>" + (image ? "<img src=cid:logo>" : "")
            )
            {
                InlineImages = image
                    ? [new("logo", "image/png", [.. Png])]
                    : [],
                Attachments =
                [
                    MailAttachment.FromContent("a.csv", "text/csv", [.. file]),
                ],
            }
        );
        using var wire = new MemoryStream();
        FormatOptions format = FormatOptions.Default.Clone();
        format.NewLineFormat = NewLineFormat.Dos;
        await mime.WriteToAsync(format, wire);
        string text = Encoding.ASCII.GetString(wire.ToArray());
        string rest = text.Replace("\r\n", "", StringComparison.Ordinal);
        Assert.DoesNotContain('\r', rest);
        Assert.DoesNotContain('\n', rest);
        Assert.Contains(
            "one\r\n.\r\ntwo\r\n.\r\nthree\r\n\r\nfour\r\n\r\n.",
            text,
            StringComparison.Ordinal
        );

        wire.Position = 0;
        using MimeMessage read = await MimeMessage.LoadAsync(wire);
        Assert.Equal(file, Content(Assert.Single(read.Attachments)));
        if (image)
        {
            Assert.Equal(
                Png,
                Content(
                    Assert.Single(read.BodyParts, part =>
                        part.ContentId == "logo"
                    )
                )
            );
        }
    }

    private static byte[] Content(MimeEntity part)
    {
        using var bytes = new MemoryStream();
        Assert
            .IsType<MimePart>(part, exactMatch: false)
            .Content!.DecodeTo(bytes);
        return bytes.ToArray();
    }
}
