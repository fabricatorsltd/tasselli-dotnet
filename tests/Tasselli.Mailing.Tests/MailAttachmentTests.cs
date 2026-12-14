using System.Collections.Immutable;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.Google;
using Tasselli.Mailing.MailKit;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed partial class MailAttachmentTests
{
    private static readonly MailAttachmentPolicy Policy =
        MailAttachmentPolicy.Default;

    [Fact]
    public void FactoriesSetExactlyOneFormAndRedactTheirText()
    {
        var reference = new MailAttachmentReference(
            "report.pdf",
            "R-1",
            "3",
            1000,
            new('a', 64)
        );
        MailAttachment byValue = Csv("rows.csv");
        var byReference = MailAttachment.FromReference(
            "rows.pdf",
            "application/pdf",
            reference
        );
        Assert.False(byValue.Content.IsDefault);
        Assert.Null(byValue.Reference);
        Assert.Equal(byValue.Content.Length, byValue.Length);
        Assert.True(byReference.Content.IsDefault);
        Assert.Same(reference, byReference.Reference);
        Assert.Equal(1000, byReference.Length);
        Assert.Equal("[mail attachment]", byValue.ToString());
        Assert.Equal("[mail attachment reference]", reference.ToString());
        Assert.Throws<ArgumentException>(() =>
            MailAttachment.FromContent("a.csv", "text/csv", default)
        );
        Assert.Throws<ArgumentNullException>(() =>
            MailAttachment.FromReference("a.csv", "text/csv", null!)
        );
    }

    [Fact]
    public void FromContentWrapsTheCallersArrayWithoutACopy()
    {
        ImmutableArray<byte> bytes = [.. "a,b\n"u8];
        var attachment = MailAttachment.FromContent("a.csv", "text/csv", bytes);
        Assert.True(bytes.SequenceEqual(attachment.Content));
        Assert.Same(
            System.Runtime.InteropServices.ImmutableCollectionsMarshal.AsArray(
                bytes
            ),
            System.Runtime.InteropServices.ImmutableCollectionsMarshal.AsArray(
                attachment.Content
            )
        );
    }

    [Fact]
    public async Task AttachmentsFollowTodaysTreeInsideMultipartMixed()
    {
        using MimeMessage textOnly = MailMessageComposer.Create(
            Message() with
            {
                Attachments = [Pdf("a.pdf"), Csv("b.csv")],
            }
        );
        Multipart mixed = Assert.IsType<Multipart>(textOnly.Body);
        Assert.Equal("multipart/mixed", mixed.ContentType.MimeType);
        Assert.Equal(3, mixed.Count);
        Assert.IsType<TextPart>(mixed[0]);
        using MimeMessage both = MailMessageComposer.Create(
            Message() with
            {
                HtmlBody = "<p>Hi</p>",
                Attachments = [Pdf("a.pdf")],
            }
        );
        mixed = Assert.IsType<Multipart>(both.Body);
        Assert.IsType<MultipartAlternative>(mixed[0]);
        Assert.Equal(2, mixed.Count);
        using MimeMessage images = MailMessageComposer.Create(
            Message() with
            {
                HtmlBody = "<p><img src=\"cid:logo\"></p>",
                InlineImages = [Png("logo")],
                Attachments = [Pdf("a.pdf"), Csv("b.csv")],
            }
        );
        mixed = Assert.IsType<Multipart>(images.Body);
        MultipartAlternative alternative = Assert.IsType<MultipartAlternative>(
            mixed[0]
        );
        Assert.IsType<MultipartRelated>(alternative[1]);
        Assert.Equal(["a.pdf", "b.csv"], FileNames(mixed));
        await Task.CompletedTask;
    }

    [Fact]
    public void MailWithoutAttachmentsKeepsItsPreviousTree()
    {
        using MimeMessage plain = MailMessageComposer.Create(Message());
        Assert.IsType<TextPart>(plain.Body);
        using MimeMessage alternative = MailMessageComposer.Create(
            Message() with
            {
                HtmlBody = "<p>Hi</p>",
                Attachments = [],
            }
        );
        Assert.IsType<MultipartAlternative>(alternative.Body);
    }

    [Fact]
    public async Task PartsAreBase64AttachmentsWithOnlyTheFixedHeaders()
    {
        using MimeMessage mime = MailMessageComposer.Create(
            Message() with
            {
                Attachments =
                [
                    Pdf("statement.pdf"),
                    Csv("rows.csv"),
                    Xml("data.xml"),
                    Attachment(
                        "pic.png",
                        "image/png",
                        [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1]
                    ),
                ],
            }
        );
        Multipart mixed = Assert.IsType<Multipart>(mime.Body);
        foreach (MimePart part in mixed.Skip(1).Cast<MimePart>())
        {
            Assert.Equal(ContentEncoding.Base64, part.ContentTransferEncoding);
            Assert.Equal(
                ContentDisposition.Attachment,
                part.ContentDisposition?.Disposition
            );
            Assert.Null(part.ContentId);
            Assert.Equal(
                [
                    "Content-Disposition",
                    "Content-Transfer-Encoding",
                    "Content-Type",
                ],
                [.. part.Headers.Select(header => header.Field).Order()]
            );
            Assert.Equal(
                part.ContentType.MediaType == "text" ? "utf-8" : null,
                part.ContentType.Charset
            );
            Assert.Equal(
                ["name"],
                [
                    .. part
                        .ContentType.Parameters.Select(p => p.Name)
                        .Except(["charset"]),
                ]
            );
        }
        using var wire = new MemoryStream();
        await mime.WriteToAsync(wire);
        wire.Position = 0;
        using MimeMessage loaded = await MimeMessage.LoadAsync(wire);
        Multipart again = Assert.IsType<Multipart>(loaded.Body);
        Assert.Equal(
            [.. Pdf("x.pdf").Content],
            Bytes(Assert.IsType<MimePart>(again[1], exactMatch: false))
        );
        Assert.Equal(
            "text/csv",
            Assert
                .IsType<MimePart>(again[2], exactMatch: false)
                .ContentType.MimeType
        );
        Assert.Equal(
            "utf-8",
            Assert
                .IsType<MimePart>(again[2], exactMatch: false)
                .ContentType.Charset
        );
    }

    [Fact]
    public async Task NonAsciiNamesUseRfc2231AndAsciiNamesAreQuoted()
    {
        using MimeMessage mime = MailMessageComposer.Create(
            Message() with
            {
                Attachments =
                [
                    Pdf("statement 1.pdf"),
                    Pdf(Accents("R{E9}sum{E9}.pdf")),
                    Pdf(Accents("e{301}.pdf")),
                    Pdf(Accents("{5831}{544A}.pdf")),
                ],
            }
        );
        using var wire = new MemoryStream();
        await mime.WriteToAsync(wire);
        string text = Encoding.ASCII.GetString(wire.ToArray());
        Assert.Contains(
            "filename=\"statement 1.pdf\"",
            text,
            StringComparison.Ordinal
        );
        // MimeKit picks the charset: iso-8859-1 for Latin-1, otherwise UTF-8.
        Assert.Contains(
            "filename*=iso-8859-1''R%E9sum%E9.pdf",
            text,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "; name*=iso-8859-1''R%E9sum%E9.pdf",
            text,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "filename*=utf-8''%E5%A0%B1%E5%91%8A.pdf",
            text,
            StringComparison.Ordinal
        );
        wire.Position = 0;
        using MimeMessage loaded = await MimeMessage.LoadAsync(wire);
        Assert.Equal(
            [
                "statement 1.pdf",
                Accents("R{E9}sum{E9}.pdf"),
                Accents("{E9}.pdf"),
                Accents("{5831}{544A}.pdf"),
            ],
            FileNames(Assert.IsType<Multipart>(loaded.Body))
        );
    }

    [Fact]
    public void FileNameRulesAcceptOrdinaryNamesAndRefuseTheRest()
    {
        string[] valid =
        [
            "report.pdf",
            "Rapporto 2026.PDF",
            "COM10.pdf",
            "CONSOLE.pdf",
            "COMMA.pdf",
            "a.b.pdf",
            new string('a', 116) + ".pdf",
        ];
        foreach (string name in valid)
        {
            Assert.True(Valid(Pdf(name)), name);
        }
        string[] invalid =
        [
            "",
            ".pdf",
            " report.pdf",
            "report.exe",
            "report.pdf.exe",
            "report",
            "a/b.pdf",
            "a\\b.pdf",
            "a:b.pdf",
            "a*b.pdf",
            "a?b.pdf",
            "a\"b.pdf",
            "a<b.pdf",
            "a>b.pdf",
            "a|b.pdf",
            Accents("report{202E}fdp.pdf"),
            Accents("re{200B}port.pdf"),
            Accents("a{7}.pdf"),
            Accents("a{2028}.pdf"),
            Accents("a{2029}.pdf"),
            Accents("a{E000}.pdf"),
            Accents("a{D800}.pdf"),
            Accents("a{DC00}.pdf"),
            Accents("a{D800}b{DC00}.pdf"),
            Accents("a{FDD0}.pdf"),
            Accents("a{FDEF}.pdf"),
            Accents("a{FFFE}.pdf"),
            Accents("a{FFFF}.pdf"),
            "a\U0001FFFF.pdf",
            "a\U0010FFFE.pdf",
            "CON.pdf",
            "con.pdf",
            "Prn.pdf",
            "AUX.pdf",
            "NUL.tar.pdf",
            "CONIN$.pdf",
            "conout$.pdf",
            "COM0.pdf",
            "COM1.pdf",
            "LPT9.pdf",
            "lpt3.pdf",
            Accents("COM{B9}.pdf"),
            Accents("LPT{B2}.pdf"),
            Accents("COM{B3}.pdf"),
            new string('a', 117) + ".pdf",
        ];
        foreach (string name in invalid)
        {
            Assert.False(Valid(Pdf(name)), name);
        }
    }

    [Fact]
    public void AValidSurrogatePairIsAccepted()
    {
        Assert.True(Valid(Pdf("a\U0001F600.pdf")));
    }

    [Fact]
    public void NamesAreUniqueIgnoringCaseAfterNormalization()
    {
        Assert.False(Valid(Pdf("a.pdf"), Pdf("A.PDF")));
        Assert.False(
            Valid(Pdf(Accents("{E9}.pdf")), Pdf(Accents("e{301}.pdf")))
        );
        Assert.True(Valid(Pdf("a.pdf"), Pdf("b.pdf")));
    }

    [Fact]
    public void MediaTypesAreAllowlistedAndBoundToTheirExtensions()
    {
        Assert.True(Valid(Csv("a.csv")));
        Assert.True(Valid(Attachment("a.xml", "application/xml", "<a/>"u8)));
        Assert.True(Valid(Attachment("a.xml", "text/xml", "<a/>"u8)));
        Assert.True(Valid(Attachment("a.txt", "TEXT/PLAIN", "x"u8)));
        Assert.True(
            Valid(Attachment("a.jpeg", "image/jpeg", [0xFF, 0xD8, 0xFF, 1]))
        );
        Assert.False(
            Valid(Attachment("a.csv", "text/csv; charset=latin1", "x"u8))
        );
        Assert.False(Valid(Attachment("a.html", "text/html", "x"u8)));
        Assert.False(Valid(Attachment("a.svg", "image/svg+xml", "x"u8)));
        Assert.False(
            Valid(Attachment("a.bin", "application/octet-stream", "x"u8))
        );
        Assert.False(Valid(Attachment("a.pdf", "text/csv", "x"u8)));
        Assert.False(Valid(Attachment("a.csv", "", "x"u8)));
    }

    [Fact]
    public void FormatChecksCatchMislabelledFiles()
    {
        Assert.False(
            Valid(Attachment("a.pdf", "application/pdf", "not a pdf"u8))
        );
        Assert.False(
            Valid(Attachment("a.png", "image/png", [0xFF, 0xD8, 0xFF]))
        );
        Assert.False(Valid(Attachment("a.jpg", "image/jpeg", [0x89, 0x50])));
        Assert.True(
            Valid(
                Attachment(
                    "a.png",
                    "image/png",
                    [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1]
                )
            )
        );
    }

    [Fact]
    public void CountAndByteBoundsAreChecked()
    {
        MailAttachment[] ten =
        [
            .. Enumerable.Range(0, 10).Select(i => Csv($"f{i}.csv")),
        ];
        Assert.True(Valid(ten));
        Assert.False(Valid([.. ten, Csv("extra.csv")]));
        Assert.False(Valid(Attachment("a.csv", "text/csv", [])));
        byte[] half = new byte[3 * 1024 * 1024];
        Assert.True(
            Valid(
                Attachment("a.csv", "text/csv", half),
                Attachment("b.csv", "text/csv", half)
            )
        );
        Assert.False(
            Valid(
                Attachment("a.csv", "text/csv", half),
                Attachment("b.csv", "text/csv", new byte[3 * 1024 * 1024 + 1])
            )
        );
        Assert.False(Policy.TryValidate(default, false, out _));
    }

    [Fact]
    public void ComposerRefusesReferencesDefaultArraysAndBadShapes()
    {
        var reference = MailAttachment.FromReference(
            "a.pdf",
            "application/pdf",
            new("report.pdf", "R-1", "1", 10, new('a', 64))
        );
        Assert.Throws<ArgumentException>(() =>
            MailMessageComposer.Create(
                Message() with
                {
                    Attachments = [reference],
                }
            )
        );
        Assert.Throws<ArgumentException>(() =>
            MailMessageComposer.Create(Message() with { Attachments = default })
        );
        Assert.Throws<ArgumentException>(() =>
            MailMessageComposer.Create(
                Message() with
                {
                    Attachments = [Csv("a.exe")],
                }
            )
        );
        Assert.Throws<ArgumentException>(() =>
            MailMessageComposer.Create(Message() with { Attachments = [null!] })
        );
    }

    [Fact]
    public void PolicyAcceptsReferencesOnlyWhenAskedAndChecksTheirFields()
    {
        static MailAttachment Ref(MailAttachmentReference value) =>
            MailAttachment.FromReference("a.pdf", "application/pdf", value);
        var good = new MailAttachmentReference(
            "report.pdf",
            "R-1:2",
            "3",
            10,
            new('a', 64)
        );
        Assert.True(Policy.TryValidate([Ref(good)], true, out _));
        Assert.False(Policy.TryValidate([Ref(good)], false, out _));
        MailAttachmentReference[] bad =
        [
            good with
            {
                Kind = "Report",
            },
            good with
            {
                Kind = "",
            },
            good with
            {
                Kind = new('a', 65),
            },
            good with
            {
                RecordId = "a b",
            },
            good with
            {
                RecordId = new('a', 129),
            },
            good with
            {
                Revision = "",
            },
            good with
            {
                Revision = new('a', 65),
            },
            good with
            {
                Length = 0,
            },
            good with
            {
                Length = MailAttachment.MaximumContentBytes + 1,
            },
            good with
            {
                Length = Policy.MaximumTotalBytes + 1,
            },
            good with
            {
                Sha256 = new('A', 64),
            },
            good with
            {
                Sha256 = new('a', 63),
            },
            good with
            {
                Sha256 = new('g', 64),
            },
        ];
        foreach (MailAttachmentReference value in bad)
        {
            Assert.False(Policy.TryValidate([Ref(value)], true, out _));
        }
    }

    [Fact]
    public void OptionsValidateBoundsAndAdditionalTypes()
    {
        Assert.True(new MailAttachmentOptions().IsValid());
        Assert.False(
            new MailAttachmentOptions { MaximumTotalBytes = 0 }.IsValid()
        );
        Assert.False(
            new MailAttachmentOptions
            {
                MaximumTotalBytes = 150_000_001,
            }.IsValid()
        );
        Assert.False(
            new MailAttachmentOptions
            {
                MaximumTotalBytes = 10,
                MaximumInFlightBytes = 9,
            }.IsValid()
        );
        Assert.False(
            new MailAttachmentOptions
            {
                MaximumInFlightBytes = 4L * 1024 * 1024 * 1024 + 1,
            }.IsValid()
        );
        Assert.True(
            new MailAttachmentOptions
            {
                MaximumInFlightBytes = 4L * 1024 * 1024 * 1024,
            }.IsValid()
        );
        Assert.False(
            new MailAttachmentOptions
            {
                SourceTimeout = TimeSpan.FromMilliseconds(999),
            }.IsValid()
        );
        Assert.False(
            new MailAttachmentOptions
            {
                SourceTimeout = TimeSpan.FromMinutes(5.1),
            }.IsValid()
        );
        Assert.True(Added("application/zip", ".zip").IsValid());
        Assert.False(Added("application/zip").IsValid());
        Assert.False(Added("application/zip", "zip").IsValid());
        Assert.False(Added("application/zip; charset=utf-8", ".zip").IsValid());
        Assert.False(Added("zip", ".zip").IsValid());
        foreach (
            string refused in new[]
            {
                "text/html",
                "TEXT/HTML",
                "application/xhtml+xml",
                "image/svg+xml",
                "application/javascript",
                "text/javascript",
                "message/rfc822",
                "multipart/mixed",
                "application/octet-stream",
            }
        )
        {
            Assert.False(Added(refused, ".x").IsValid(), refused);
        }
    }

    [Fact]
    public void AddedTypesJoinTheAllowlistAndNeverGainAFormatCheck()
    {
        var options = new MailAttachmentOptions();
        options.AdditionalMediaTypes["application/zip"] = [".zip"];
        options.AdditionalMediaTypes["image/jpeg"] = [".jfif"];
        var policy = MailAttachmentPolicy.From(options);
        Assert.True(
            policy.TryValidate(
                [Attachment("a.zip", "application/zip", "PK"u8)],
                false,
                out _
            )
        );
        Assert.True(
            policy.TryValidate(
                [Attachment("a.jfif", "image/jpeg", [0xFF, 0xD8, 0xFF])],
                false,
                out _
            )
        );
        Assert.False(
            policy.TryValidate(
                [Attachment("a.jfif", "image/jpeg", [1, 2])],
                false,
                out _
            )
        );
        Assert.False(Valid(Attachment("a.zip", "application/zip", "PK"u8)));
        Assert.Throws<ArgumentException>(() =>
            MailAttachmentPolicy.From(
                new MailAttachmentOptions { MaximumTotalBytes = 0 }
            )
        );
    }

    [Fact]
    public void EncodedSizeNeverUndercountsBase64WithCrlfLines()
    {
        foreach (
            long raw in new long[] { 0, 1, 2, 3, 57, 58, 1000, 6 * 1024 * 1024 }
        )
        {
            long base64 = 4 * ((raw + 2) / 3);
            long lines = (base64 + 75) / 76;
            Assert.True(
                MailAttachmentPolicy.EncodedSize(raw) >= base64 + 2 * lines - 2
            );
        }
        Assert.Equal(0, MailAttachmentPolicy.EncodedSize(0));
    }

    [Fact]
    public void StartFailsWhenTheTotalCannotFitAnyRegisteredTransportBudget()
    {
        ServiceProvider Build(Action<SmtpOptions> smtp, long total)
        {
            var services = new ServiceCollection();
            services.AddTasselliMail(smtp);
            services.AddTasselliMailAttachments(options =>
                options.MaximumTotalBytes = total
            );
            return services.BuildServiceProvider();
        }
        void Small(SmtpOptions options)
        {
            options.Host = "smtp.example.test";
            options.MaximumMimeBytes = 8_000_000;
        }
        // 6 MiB of files is about 8.6 MB of MIME.
        using ServiceProvider fits = Build(Small, 5 * 1024 * 1024);
        Assert.NotNull(
            fits.GetRequiredService<IOptions<MailAttachmentOptions>>().Value
        );
        using ServiceProvider tooBig = Build(Small, 6 * 1024 * 1024);
        Assert.Throws<OptionsValidationException>(() =>
            tooBig.GetRequiredService<IOptions<MailAttachmentOptions>>().Value
        );
        var services = new ServiceCollection();
        services.AddTasselliMailAttachments(options =>
            options.MaximumTotalBytes = 0
        );
        using ServiceProvider invalid = services.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            invalid.GetRequiredService<IOptions<MailAttachmentOptions>>().Value
        );
    }

    [Fact]
    public void AHostWithoutAttachmentsStartsWithASmallTransportBudget()
    {
        var services = new ServiceCollection();
        services.AddTasselliMail(options =>
        {
            options.Host = "smtp.example.test";
            options.MaximumMimeBytes = 5_000_000;
        });
        services.AddOptions<MailAttachmentOptions>();
        using ServiceProvider provider = services.BuildServiceProvider();
        provider.GetRequiredService<IStartupValidator>().Validate();
        Assert.NotNull(
            provider.GetRequiredService<IOptions<MailAttachmentOptions>>().Value
        );
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(-1, false)]
    public async Task GraphAcceptsTheExactMimeSizeAndRefusesOneByteLess(
        int delta,
        bool accepted
    )
    {
        OutgoingMail mail = Message() with
        {
            Attachments = [Pdf("a.pdf", 100_000)],
        };
        long size = await MimeSize(mail, bcc: true);
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using var transport = new GraphMailTransport(
            Options.Create(
                new GraphMailOptions
                {
                    ServiceRoot = server.Root,
                    AllowUnencryptedLoopback = true,
                    MaximumMimeBytes = size + delta,
                }
            ),
            authority,
            authority,
            TimeProvider.System
        );
        if (accepted)
        {
            await transport.SubmitAsync(authority.Connection, mail);
            Assert.Single(server.Requests);
            return;
        }
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, mail)
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(MailSizeLimitKind.HostMime, error.SizeViolation?.Kind);
        Assert.Null(authority.RequestedAudience);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task GraphRequestCeilingRefusesBase64MailBeforeAnyTokenRequest()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using var transport = new GraphMailTransport(
            Options.Create(
                new GraphMailOptions
                {
                    ServiceRoot = server.Root,
                    AllowUnencryptedLoopback = true,
                }
            ),
            authority,
            authority,
            TimeProvider.System
        );
        // 3 MB raw is about 4.1 MB as MIME and 5.5 MB as the base64 request.
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    authority.Connection,
                    Message() with
                    {
                        Attachments = [Pdf("a.pdf", 3_000_000)],
                    }
                )
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(
            MailSizeLimitKind.ProviderRequest,
            error.SizeViolation?.Kind
        );
        Assert.Null(authority.RequestedAudience);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task GraphSendsTheAttachmentInsideTheBase64Mime()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using GraphMailTransport transport = server.Transport(authority);
        await transport.SubmitAsync(
            authority.Connection,
            Message() with
            {
                Attachments = [Pdf("a.pdf", 50_000)],
            }
        );
        (
            string Path,
            string Authorization,
            string ContentType,
            string Mime
        ) request = Assert.Single(server.Requests);
        using var stream = new MemoryStream(
            Convert.FromBase64String(request.Mime)
        );
        using MimeMessage mime = await MimeMessage.LoadAsync(stream);
        Multipart mixed = Assert.IsType<Multipart>(mime.Body);
        Assert.Equal(
            50_000,
            Bytes(Assert.IsType<MimePart>(mixed[1], exactMatch: false)).Length
        );
    }

    [Fact]
    public async Task SmtpSizeFailureStopsBeforeTheEnvelope()
    {
        await using var server = new MailTests.SmtpFixture(false);
        var transport = new SmtpMailTransport(
            Options.Create(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = server.Port,
                    Security = SmtpSecurity.UnencryptedLoopback,
                    MaximumMimeBytes = 100_000,
                }
            ),
            TimeProvider.System
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    Message() with
                    {
                        Attachments = [Pdf("a.pdf", 100_000)],
                    }
                )
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(MailSizeLimitKind.HostMime, error.SizeViolation?.Kind);
        Assert.DoesNotContain(server.Commands, command =>
            command.StartsWith("MAIL ", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task SmtpDeliversTheAttachmentIntactAndHonoursTheServerSize()
    {
        await using var server = new MailTests.SmtpFixture(
            false,
            maximumSize: 2_000_000
        );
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
        await transport.SubmitAsync(
            Message() with
            {
                Attachments = [Csv("rows.csv", 20_000), Pdf("a.pdf", 30_000)],
            }
        );
        string body = await server.Body.Task;
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(body));
        using MimeMessage mime = await MimeMessage.LoadAsync(stream);
        Multipart mixed = Assert.IsType<Multipart>(mime.Body);
        Assert.Equal(
            20_000,
            Bytes(Assert.IsType<MimePart>(mixed[1], exactMatch: false)).Length
        );
        Assert.Equal(
            30_000,
            Bytes(Assert.IsType<MimePart>(mixed[2], exactMatch: false)).Length
        );
        await using var small = new MailTests.SmtpFixture(
            false,
            maximumSize: 10_000
        );
        var limited = new SmtpMailTransport(
            Options.Create(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = small.Port,
                    Security = SmtpSecurity.UnencryptedLoopback,
                }
            ),
            TimeProvider.System
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                limited.SubmitAsync(
                    Message() with
                    {
                        Attachments = [Pdf("a.pdf", 30_000)],
                    }
                )
            );
        Assert.Equal(MailSizeLimitKind.ProviderMime, error.SizeViolation?.Kind);
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(-1, false)]
    public async Task GmailAcceptsTheExactMimeSizeAndRefusesOneByteLess(
        int delta,
        bool accepted
    )
    {
        OutgoingMail mail = Message() with
        {
            Attachments = [Pdf("a.pdf", 100_000)],
        };
        long size = await MimeSize(mail, bcc: true);
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        var options = new GoogleSystemMailOptions
        {
            MailboxId = GoogleServer.Mailbox,
            ServiceAccount = server.ServiceAccount(),
        };
        options.AllowedSenders.Add("sender@example.test");
        options.Gmail.ServiceRoot = server.Root;
        options.Gmail.AllowUnencryptedLoopback = true;
        options.Gmail.MaximumMimeBytes = size + delta;
        using var transport = new GoogleSystemMailTransport(
            Options.Create(options),
            source,
            TimeProvider.System
        );
        if (accepted)
        {
            await transport.SubmitAsync(mail);
            Assert.Single(server.Uploads);
            return;
        }
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(mail)
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(MailSizeLimitKind.HostMime, error.SizeViolation?.Kind);
        Assert.Empty(server.TokenRequests);
        Assert.Empty(server.Uploads);
    }

    [Fact]
    public async Task AnAdapterWithoutASourceRefusesAReferenceBeforeAnyNetworkCall()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using GraphMailTransport transport = server.Transport(authority);
        await Assert.ThrowsAsync<MailAttachmentException>(() =>
            transport.SubmitAsync(
                authority.Connection,
                Message() with
                {
                    Attachments =
                    [
                        MailAttachment.FromReference(
                            "a.pdf",
                            "application/pdf",
                            new("report.pdf", "R-1", "1", 10, new('a', 64))
                        ),
                    ],
                }
            )
        );
        Assert.Null(authority.RequestedAudience);
        Assert.Empty(server.Requests);
    }

    private static async Task<long> MimeSize(OutgoingMail mail, bool bcc)
    {
        using MimeMessage mime = MailMessageComposer.Create(mail);
        FormatOptions format = FormatOptions.Default.Clone();
        format.NewLineFormat = NewLineFormat.Dos;
        if (bcc)
        {
            format.HiddenHeaders.Remove(HeaderId.Bcc);
        }
        return await MailMimeSize.MeasureAsync(
            mime,
            format,
            new(long.MaxValue / 2)
        );
    }

    private static MailAttachmentOptions Added(
        string type,
        params string[] extensions
    )
    {
        var options = new MailAttachmentOptions();
        options.AdditionalMediaTypes[type] = extensions;
        return options;
    }

    // "{E9}" stands for U+00E9; the sources stay ASCII.
    private static string Accents(string template) =>
        MyRegex()
            .Replace(template, match =>
            {
                int codePoint = Convert.ToInt32(match.Groups[1].Value, 16);
                return codePoint is >= 0xD800 and <= 0xDFFF
                    ? ((char)codePoint).ToString()
                    : char.ConvertFromUtf32(codePoint);
            });

    private static bool Valid(params MailAttachment[] attachments) =>
        Policy.TryValidate([.. attachments], false, out _);

    private static string[] FileNames(Multipart mixed) =>
        [
            .. mixed
                .OfType<MimePart>()
                .Where(part => part.IsAttachment)
                .Select(part => part.FileName!),
        ];

    private static byte[] Bytes(MimePart part)
    {
        using var buffer = new MemoryStream();
        part.Content!.DecodeTo(buffer);
        return buffer.ToArray();
    }

    private static MailAttachment Attachment(
        string name,
        string type,
        ReadOnlySpan<byte> content
    ) => MailAttachment.FromContent(name, type, [.. content]);

    private static MailAttachment Pdf(string name, int size = 64) =>
        MailAttachment.FromContent(
            name,
            "application/pdf",
            [.. "%PDF-1.7\n"u8, .. new byte[size - 9]]
        );

    private static MailAttachment Csv(string name, int size = 16) =>
        MailAttachment.FromContent(
            name,
            "text/csv",
            [.. Encoding.UTF8.GetBytes(new string('a', size))]
        );

    private static MailAttachment Xml(string name) =>
        Attachment(
            name,
            "application/xml",
            [.. Encoding.UTF8.GetBytes(Accents("<a>{E8}</a>"))]
        );

    private static MailInlineImage Png(string id) =>
        new(
            id,
            "image/png",
            [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, .. new byte[50]]
        );

    private static OutgoingMail Message() =>
        new(
            "attach@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Subject",
            "Body"
        );

    [System.Text.RegularExpressions.GeneratedRegex("\\{([0-9A-F]+)\\}")]
    private static partial System.Text.RegularExpressions.Regex MyRegex();
}
