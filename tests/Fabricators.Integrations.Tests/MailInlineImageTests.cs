using System.Collections.Immutable;
using System.Text;
using Fabricators.Application.Mailing;
using Fabricators.Mailing;
using Fabricators.Mailing.MailKit;
using Fabricators.Mailing.MicrosoftGraph;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Fabricators.Integrations.Tests;

public sealed class MailInlineImageTests
{
    private static readonly ImmutableArray<byte> Png =
    [
        0x89,
        0x50,
        0x4E,
        0x47,
        0x0D,
        0x0A,
        0x1A,
        0x0A,
        .. new byte[3000],
    ];
    private static readonly ImmutableArray<byte> Gif =
    [
        .. "GIF89a"u8,
        .. new byte[6000],
    ];

    [Fact]
    public async Task ImagesAreRelatedInlinePartsInsideTheAlternative()
    {
        using MimeMessage mime = MailMessageComposer.Create(Message());
        MultipartAlternative alternative = Assert.IsType<MultipartAlternative>(
            mime.Body
        );
        Assert.Equal(2, alternative.Count);
        Assert.Equal(
            "text/plain",
            Assert.IsType<TextPart>(alternative[0]).ContentType.MimeType
        );
        MultipartRelated related = Assert.IsType<MultipartRelated>(
            alternative[1]
        );
        Assert.Equal(3, related.Count);
        Assert.Equal("text/html", related.ContentType.Parameters["type"]);
        Assert.Equal(
            "text/html",
            Assert.IsType<TextPart>(related.Root).ContentType.MimeType
        );
        MimePart logo = Assert.IsType<MimePart>(related[1]);
        MimePart banner = Assert.IsType<MimePart>(related[2]);
        Assert.Equal("logo", logo.ContentId);
        Assert.Equal("image/png", logo.ContentType.MimeType);
        Assert.Equal("logo.png", logo.ContentDisposition?.FileName);
        Assert.Equal("banner@mail.example.com", banner.ContentId);
        Assert.Equal("image/gif", banner.ContentType.MimeType);
        Assert.Null(banner.ContentDisposition?.FileName);
        foreach (MimePart part in new[] { logo, banner })
        {
            Assert.Equal(
                ContentDisposition.Inline,
                part.ContentDisposition?.Disposition
            );
            Assert.Equal(ContentEncoding.Base64, part.ContentTransferEncoding);
        }
        using var wire = new MemoryStream();
        await mime.WriteToAsync(wire);
        string text = Encoding.ASCII.GetString(wire.ToArray());
        Assert.Contains("Content-Id: <logo>", text, StringComparison.Ordinal);
        Assert.Contains(
            "Content-Id: <banner@mail.example.com>",
            text,
            StringComparison.Ordinal
        );
        wire.Position = 0;
        using MimeMessage loaded = await MimeMessage.LoadAsync(wire);
        Assert.Equal([.. Png], Content(loaded, "logo"));
        Assert.Equal([.. Gif], Content(loaded, "banner@mail.example.com"));
        Assert.Equal("Plain", loaded.TextBody?.TrimEnd());
    }

    [Fact]
    public void MailWithoutImagesKeepsItsPreviousStructure()
    {
        using MimeMessage mime = MailMessageComposer.Create(
            Message() with
            {
                InlineImages = [],
            }
        );
        MultipartAlternative alternative = Assert.IsType<MultipartAlternative>(
            mime.Body
        );
        Assert.All(alternative, part => Assert.IsType<TextPart>(part));
    }

    [Theory]
    [InlineData("crlf")]
    [InlineData("lf")]
    [InlineData("angle")]
    [InlineData("space")]
    [InlineData("percent")]
    [InlineData("long")]
    [InlineData("duplicate")]
    [InlineData("svg")]
    [InlineData("uppercase-type")]
    [InlineData("magic")]
    [InlineData("count")]
    [InlineData("part-size")]
    [InlineData("total-size")]
    [InlineData("empty")]
    [InlineData("unreferenced")]
    [InlineData("prefix")]
    [InlineData("no-html")]
    [InlineData("embedded")]
    [InlineData("case-reference")]
    [InlineData("two-at")]
    [InlineData("double-dot")]
    [InlineData("dot-at")]
    [InlineData("at-dot")]
    [InlineData("leading-dot")]
    [InlineData("trailing-dot")]
    [InlineData("file-name")]
    [InlineData("default")]
    [InlineData("null")]
    public void InvalidImagesAreRejectedBeforeComposition(string invalid)
    {
        OutgoingMail message = Invalid(invalid);
        ArgumentException error = Assert.ThrowsAny<ArgumentException>(() =>
            MailMessageComposer.Create(message).Dispose()
        );
        Assert.Equal(
            invalid is "count" or "no-html" or "default"
                ? "Mail exceeds its submission bounds."
                : "Invalid inline image.",
            error.Message
        );
    }

    [Fact]
    public void LimitsAreInclusive()
    {
        ImmutableArray<byte> part =
        [
            .. Png,
            .. new byte[MailInlineImage.MaximumContentBytes - Png.Length],
        ];
        MailInlineImage logo = Message().InlineImages[0];
        foreach (
            (int count, ImmutableArray<byte> content) in new[]
            {
                (MailInlineImage.MaximumCount, Png),
                (
                    MailInlineImage.MaximumTotalContentBytes
                        / MailInlineImage.MaximumContentBytes,
                    part
                ),
            }
        )
        {
            using MimeMessage mime = MailMessageComposer.Create(
                Message() with
                {
                    HtmlBody = string.Concat(
                        Enumerable
                            .Range(0, count)
                            .Select(index => $"<img src=\"cid:i{index}\">")
                    ),
                    InlineImages =
                    [
                        .. Enumerable
                            .Range(0, count)
                            .Select(index =>
                                logo with
                                {
                                    ContentId = $"i{index}",
                                    Content = content,
                                }
                            ),
                    ],
                }
            );
            Assert.Equal(
                count,
                mime.BodyParts.Count(part =>
                    part.ContentType.MediaType == "image"
                )
            );
        }
    }

    [Fact]
    public async Task ImagesCountTowardTheMimeBudgetBeforeTokensOrHttp()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using var transport = new GraphMailTransport(
            Options.Create(
                new GraphMailOptions
                {
                    ServiceRoot = server.Root,
                    AllowUnencryptedLoopback = true,
                    MaximumMimeBytes = 1_000_000,
                }
            ),
            authority,
            authority,
            TimeProvider.System
        );
        ImmutableArray<byte> large =
        [
            .. Png,
            .. new byte[MailInlineImage.MaximumContentBytes - Png.Length],
        ];
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    authority.Connection,
                    Message("sender@example.test") with
                    {
                        InlineImages = [new("logo", "image/png", large)],
                        HtmlBody = "<img src=\"cid:logo\">",
                    }
                )
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(MailSizeLimitKind.HostMime, error.SizeViolation?.Kind);
        Assert.Null(authority.RequestedAudience);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task GraphCarriesInlineParts()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using GraphMailTransport transport = server.Transport(authority);
        await transport.SubmitAsync(
            authority.Connection,
            Message("sender@example.test")
        );
        using var bytes = new MemoryStream(
            Convert.FromBase64String(Assert.Single(server.Requests).Mime)
        );
        using MimeMessage mime = await MimeMessage.LoadAsync(bytes);
        Assert.Equal([.. Png], Content(mime, "logo"));
        Assert.Equal([.. Gif], Content(mime, "banner@mail.example.com"));
        Assert.Contains("cid:logo", mime.HtmlBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SmtpCarriesInlineParts()
    {
        await using var server = new MailTests.SmtpFixture(false);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var transport = new SmtpMailTransport(
            Options.Create(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = server.Port,
                    Security = SmtpSecurity.UnencryptedLoopback,
                }
            ),
            TimeProvider.System
        );
        await transport.SubmitAsync(Message(), stop.Token);
        string accepted = await server.Body.Task.WaitAsync(stop.Token);
        using var bytes = new MemoryStream(Encoding.ASCII.GetBytes(accepted));
        using MimeMessage mime = await MimeMessage.LoadAsync(bytes, stop.Token);
        Assert.Equal([.. Png], Content(mime, "logo"));
        Assert.Equal([.. Gif], Content(mime, "banner@mail.example.com"));
        await server.Completion.WaitAsync(stop.Token);
    }

    [Fact]
    public void InlineStateIsRedacted()
    {
        OutgoingMail message = Message();
        Assert.Equal("[outgoing mail]", message.ToString());
        Assert.Equal("[inline image]", message.InlineImages[0].ToString());
    }

    private static byte[] Content(MimeMessage message, string contentId)
    {
        MimePart part = message
            .BodyParts.OfType<MimePart>()
            .Single(part => part.ContentId == contentId);
        Assert.Equal(
            ContentDisposition.Inline,
            part.ContentDisposition?.Disposition
        );
        using var content = new MemoryStream();
        part.Content!.DecodeTo(content);
        return content.ToArray();
    }

    private static OutgoingMail Message(string from = "sender@example.test") =>
        new(
            "inline@example.test",
            from,
            ["recipient@example.test"],
            "Inline",
            "Plain",
            "<img src=\"cid:logo\"><img src=\"CID:banner@mail.example.com\">"
        )
        {
            InlineImages =
            [
                new("logo", "image/png", Png) { FileName = "logo.png" },
                new("banner@mail.example.com", "image/gif", Gif),
            ],
        };

    private static OutgoingMail Invalid(string invalid)
    {
        OutgoingMail valid = Message();
        MailInlineImage logo = valid.InlineImages[0];
        string html = valid.HtmlBody!;
        ImmutableArray<byte> part =
        [
            .. Png,
            .. new byte[MailInlineImage.MaximumContentBytes - Png.Length],
        ];
        return invalid switch
        {
            "crlf" => One(logo with { ContentId = "lo\r\ngo" }, "cid:lo\r\ngo"),
            "lf" => One(logo with { ContentId = "lo\ngo" }, "cid:lo\ngo"),
            "angle" => One(logo with { ContentId = "<logo>" }, "cid:<logo>"),
            "space" => One(logo with { ContentId = "lo go" }, "cid:lo go"),
            "percent" => One(
                logo with
                {
                    ContentId = "lo%20go",
                },
                "cid:lo%20go"
            ),
            "long" => One(
                logo with
                {
                    ContentId = new(
                        'a',
                        MailInlineImage.MaximumContentIdLength + 1
                    ),
                },
                "cid:"
                    + new string(
                        'a',
                        MailInlineImage.MaximumContentIdLength + 1
                    )
            ),
            "duplicate" => valid with
            {
                InlineImages = [logo, logo with { ContentId = "LOGO" }],
            },
            "svg" => One(logo with { MediaType = "image/svg+xml" }, html),
            "uppercase-type" => One(
                logo with
                {
                    MediaType = "IMAGE/PNG",
                },
                html
            ),
            "magic" => One(logo with { MediaType = "image/jpeg" }, html),
            "count" => valid with
            {
                HtmlBody = string.Concat(
                    Enumerable.Range(0, 11).Select(index => $"cid:i{index} ")
                ),
                InlineImages =
                [
                    .. Enumerable
                        .Range(0, 11)
                        .Select(index => logo with { ContentId = $"i{index}" }),
                ],
            },
            "part-size" => One(logo with { Content = [.. part, 0] }, html),
            "total-size" => valid with
            {
                HtmlBody = string.Concat(
                    Enumerable.Range(0, 5).Select(index => $"cid:i{index} ")
                ),
                InlineImages =
                [
                    .. Enumerable
                        .Range(0, 5)
                        .Select(index =>
                            logo with
                            {
                                ContentId = $"i{index}",
                                Content = part,
                            }
                        ),
                ],
            },
            "empty" => One(logo with { Content = [] }, html),
            "unreferenced" => One(logo, "<p>No image</p>"),
            "prefix" => One(logo, "<img src=\"cid:logo2\">"),
            "embedded" => One(logo, "<img data-xcid:logo>"),
            "case-reference" => One(logo, "<img src=\"cid:LOGO\">"),
            "two-at" => Id(logo, "a@b@c"),
            "double-dot" => Id(logo, "a..b"),
            "dot-at" => Id(logo, "a.@b"),
            "at-dot" => Id(logo, "a@.b"),
            "leading-dot" => Id(logo, ".logo"),
            "trailing-dot" => Id(logo, "logo."),
            "no-html" => valid with { HtmlBody = null },
            "file-name" => One(logo with { FileName = "../logo.png" }, html),
            "default" => valid with { InlineImages = default },
            "null" => valid with { InlineImages = [null!] },
            _ => throw new ArgumentOutOfRangeException(nameof(invalid)),
        };

        OutgoingMail Id(MailInlineImage image, string id) =>
            One(image with { ContentId = id }, "<img src=\"cid:" + id + "\">");

        OutgoingMail One(MailInlineImage image, string body) =>
            valid with
            {
                HtmlBody = body,
                InlineImages = [image],
            };
    }
}
