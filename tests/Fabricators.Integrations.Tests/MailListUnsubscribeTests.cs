using System.Text;
using Fabricators.Application.Mailing;
using Fabricators.Mailing;
using Fabricators.Mailing.MailKit;
using Fabricators.Mailing.MicrosoftGraph;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Fabricators.Integrations.Tests;

public sealed class MailListUnsubscribeTests
{
    private static readonly Uri Url = new(
        "https://example.test/unsubscribe?token=abc"
    );

    [Fact]
    public async Task UrlOnlyIsWrittenWithoutPost()
    {
        string wire = await WireAsync(Message(new MailListUnsubscribe(Url)));
        Assert.Contains(
            "\r\nList-Unsubscribe: <https://example.test/unsubscribe?token=abc>\r\n",
            wire,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "List-Unsubscribe-Post",
            wire,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task UrlAndMailToAreWrittenInOrder()
    {
        string wire = await WireAsync(
            Message(
                new MailListUnsubscribe(Url)
                {
                    MailTo = "unsubscribe+list@example.test",
                }
            )
        );
        Assert.Contains(
            "\r\nList-Unsubscribe: <https://example.test/unsubscribe?token=abc>, "
                + "<mailto:unsubscribe+list@example.test>\r\n",
            wire,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task OneClickAddsThePostHeader()
    {
        string wire = await WireAsync(
            Message(new MailListUnsubscribe(Url) { OneClick = true })
        );
        Assert.Contains(
            "\r\nList-Unsubscribe: <https://example.test/unsubscribe?token=abc>\r\n",
            wire,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            wire,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task LongestValuesStayOnOneUnencodedLine()
    {
        string path = new(
            'a',
            MailListUnsubscribe.MaximumUrlLength
                - "https://example.test/".Length
        );
        string local = new('b', 64);
        string mailTo =
            local
            + "@"
            + new string('c', MailListUnsubscribe.MaximumMailToLength - 70)
            + ".test";
        Assert.Equal(MailListUnsubscribe.MaximumMailToLength, mailTo.Length);
        string url = "https://example.test/" + path;
        string wire = await WireAsync(
            Message(
                new MailListUnsubscribe(new Uri(url))
                {
                    MailTo = mailTo,
                    OneClick = true,
                }
            )
        );
        string line =
            "List-Unsubscribe: <" + url + ">, <mailto:" + mailTo + ">";
        Assert.Contains("\r\n" + line + "\r\n", wire, StringComparison.Ordinal);
        Assert.True(line.Length <= 998);
        Assert.DoesNotContain("=?", wire, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NoHeadersWithoutListUnsubscribe()
    {
        string wire = await WireAsync(Message(null));
        Assert.DoesNotContain(
            "List-Unsubscribe",
            wire,
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Theory]
    [InlineData("null-url")]
    [InlineData("relative")]
    [InlineData("http")]
    [InlineData("mailto-url")]
    [InlineData("userinfo")]
    [InlineData("comma")]
    [InlineData("unicode-host")]
    [InlineData("long-url")]
    [InlineData("long-mailto")]
    [InlineData("display-name")]
    [InlineData("angle")]
    [InlineData("query")]
    [InlineData("percent")]
    [InlineData("space")]
    [InlineData("crlf")]
    [InlineData("unicode-mailto")]
    [InlineData("no-at")]
    [InlineData("two-at")]
    public void InvalidValuesAreRejected(string invalid)
    {
        var valid = new MailListUnsubscribe(Url);
        MailListUnsubscribe unsubscribe = invalid switch
        {
            "null-url" => new(null!),
            "relative" => new(new Uri("/unsubscribe", UriKind.Relative)),
            "http" => new(new Uri("http://example.test/unsubscribe")),
            "mailto-url" => new(new Uri("mailto:unsubscribe@example.test")),
            "userinfo" => new(new Uri("https://user:secret@example.test/u")),
            "comma" => new(new Uri("https://example.test/u?a,b")),
            "unicode-host" => new(new Uri("https://exämple.test/u")),
            "long-url" => new(
                new Uri(
                    "https://example.test/"
                        + new string(
                            'a',
                            MailListUnsubscribe.MaximumUrlLength
                                - "https://example.test/".Length
                                + 1
                        )
                )
            ),
            "long-mailto" => valid with
            {
                MailTo =
                    new string('b', 64)
                    + "@"
                    + new string(
                        'c',
                        MailListUnsubscribe.MaximumMailToLength - 69
                    )
                    + ".test",
            },
            "display-name" => valid with
            {
                MailTo = "List <unsubscribe@example.test>",
            },
            "angle" => valid with { MailTo = "<unsubscribe@example.test>" },
            "query" => valid with
            {
                MailTo = "unsubscribe@example.test?subject=stop",
            },
            "percent" => valid with { MailTo = "un%40sub@example.test" },
            "space" => valid with { MailTo = "unsubscribe @example.test" },
            "crlf" => valid with
            {
                MailTo = "unsubscribe@example.test\r\nX: y",
            },
            "unicode-mailto" => valid with
            {
                MailTo = "ünsubscribe@example.test",
            },
            "no-at" => valid with { MailTo = "unsubscribe" },
            "two-at" => valid with { MailTo = "a@b@example.test" },
            _ => throw new ArgumentOutOfRangeException(nameof(invalid)),
        };
        ArgumentException error = Assert.ThrowsAny<ArgumentException>(() =>
            MailMessageComposer.Create(Message(unsubscribe)).Dispose()
        );
        Assert.Equal("Invalid list unsubscribe.", error.Message);
    }

    [Fact]
    public async Task GraphSendsTheHeaders()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using GraphMailTransport transport = server.Transport(authority);
        await transport.SubmitAsync(authority.Connection, OneClickMessage());
        AssertOneClick(
            Encoding.ASCII.GetString(
                Convert.FromBase64String(Assert.Single(server.Requests).Mime)
            )
        );
    }

    [Fact]
    public async Task SmtpSendsTheHeaders()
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
        await transport.SubmitAsync(OneClickMessage(), stop.Token);
        // The fixture rebuilds DATA line by line with the platform newline.
        AssertOneClick(
            (await server.Body.Task.WaitAsync(stop.Token)).ReplaceLineEndings(
                "\r\n"
            )
        );
        await server.Completion.WaitAsync(stop.Token);
    }

    [Fact]
    public void StateIsRedacted()
    {
        Assert.Equal(
            "[list unsubscribe]",
            new MailListUnsubscribe(Url)
            {
                MailTo = "unsubscribe@example.test",
            }.ToString()
        );
    }

    internal static void AssertOneClick(string wire)
    {
        Assert.Contains(
            "\r\nList-Unsubscribe: <https://example.test/unsubscribe?token=abc>, "
                + "<mailto:unsubscribe@example.test>\r\n",
            wire,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            wire,
            StringComparison.Ordinal
        );
    }

    internal static MailListUnsubscribe OneClick() =>
        new(Url) { MailTo = "unsubscribe@example.test", OneClick = true };

    private static OutgoingMail OneClickMessage() => Message(OneClick());

    private static async Task<string> WireAsync(OutgoingMail message)
    {
        using MimeMessage mime = MailMessageComposer.Create(message);
        using var wire = new MemoryStream();
        FormatOptions options = FormatOptions.Default.Clone();
        options.NewLineFormat = NewLineFormat.Dos;
        await mime.WriteToAsync(options, wire);
        return Encoding.ASCII.GetString(wire.ToArray());
    }

    private static OutgoingMail Message(MailListUnsubscribe? unsubscribe) =>
        new(
            "unsubscribe@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Newsletter",
            "Plain"
        )
        {
            ListUnsubscribe = unsubscribe,
        };
}
