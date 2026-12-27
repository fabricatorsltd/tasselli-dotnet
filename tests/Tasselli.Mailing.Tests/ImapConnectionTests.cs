using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

/// <summary>How the IMAP reader connects and signs in, and what it refuses before the password is sent.</summary>
public sealed class ImapConnectionTests
{
    [Theory]
    [InlineData(ImapSecurity.Tls, 993)]
    [InlineData(ImapSecurity.StartTls, 143)]
    public void ThePortFollowsTheEncryptionUnlessItIsSet(
        ImapSecurity security,
        int expected
    )
    {
        ImapConnectionSettings settings = new("imap.example.com")
        {
            Security = security,
        };
        Assert.Equal(expected, settings.Port);
        Assert.Equal(1143, (settings with { Port = 1143 }).Port);
    }

    [Fact]
    public async Task StartTlsEncryptsBeforeThePassword()
    {
        await using var mailbox = new ImapFixture(tls: false);
        mailbox.Server.Capabilities += " STARTTLS";
        mailbox.Server.Deliver("Subject: a\n\nbody");

        Assert.Single((await mailbox.ReadAsync()).Messages);
        string[] commands = Verbs(mailbox);
        Assert.True(
            Array.IndexOf(commands, "STARTTLS")
                < Array.IndexOf(commands, "AUTHENTICATE")
        );
    }

    [Fact]
    public async Task AServerWithoutStartTlsGetsNoPassword()
    {
        await using var mailbox = new ImapFixture(tls: false);
        await ImapFixture.FailsAsync(
            MailFailure.InvalidConfiguration,
            MailTransportCause.Configuration,
            () => mailbox.ReadAsync()
        );
        Assert.Equal(["CAPABILITY"], Verbs(mailbox));
        Assert.Empty(mailbox.Server.Passwords);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACertificateThatIsNotValidEndsTheConnection(bool name)
    {
        await using var mailbox = new ImapFixture();
        Action<ImapMailboxReaderOptions> configure = mailbox.Configure;
        if (name)
        {
            // The certificate is for localhost.
            mailbox.Settings = mailbox.Settings with { Host = "127.0.0.1" };
        }
        else
        {
            mailbox.Configure = options =>
            {
                configure(options);
                options.ChainPolicy =
                    new ImapMailboxReaderOptions().ChainPolicy;
            };
        }
        await ImapFixture.FailsAsync(
            MailFailure.Unavailable,
            MailTransportCause.Tls,
            () => mailbox.ReadAsync()
        );
        Assert.Equal(1, mailbox.Server.Connections);
        Assert.Empty(mailbox.Server.Commands);
    }

    [Fact]
    public async Task AServerThatSaysWeAreSignedInAlreadyIsRefused()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Greeting = "* PREAUTH server-text-canary\r\n";
        await ImapFixture.FailsAsync(
            MailFailure.Unavailable,
            MailTransportCause.Protocol,
            () => mailbox.ReadAsync()
        );
        Assert.Empty(mailbox.Server.Passwords);
        Assert.DoesNotContain("EXAMINE", Verbs(mailbox));
    }

    [Theory]
    [InlineData("AUTH=PLAIN AUTH=LOGIN AUTH=CRAM-MD5 SASL-IR", "AUTHENTICATE")]
    [InlineData("AUTH=PLAIN AUTH=LOGIN", "AUTHENTICATE")]
    [InlineData("", "LOGIN")]
    public async Task ARefusedPasswordIsSentOnce(
        string capabilities,
        string verb
    )
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Capabilities = "IMAP4rev1 " + capabilities;
        mailbox.Settings = mailbox.Settings with { Password = "wrong-canary" };
        if (verb == "LOGIN")
        {
            mailbox.Server.On = async exchange =>
            {
                if (exchange.Verb != "LOGIN")
                {
                    return false;
                }
                mailbox.Server.Passwords.Enqueue("wrong-canary");
                await exchange.SendAsync(
                    $"{exchange.Tag} NO {ImapFixture.Canary}\r\n"
                );
                return true;
            };
        }
        await ImapFixture.FailsAsync(
            MailFailure.AuthenticationRequired,
            MailTransportCause.Authentication,
            () => mailbox.ReadAsync()
        );
        Assert.Equal(["wrong-canary"], mailbox.Server.Passwords);
        Assert.Equal(verb, Verbs(mailbox)[^1]);
    }

    [Fact]
    public async Task OAuthSendsTheTokenAndNoPassword()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Capabilities = "IMAP4rev1 AUTH=XOAUTH2 SASL-IR";
        mailbox.Authority.Connection = mailbox.Authority.Connection with
        {
            Authentication = MailAuthentication.ApplicationOAuth,
        };
        // Both forms of sign-in at once are a mistake of the host.
        mailbox.Settings = mailbox.Settings with
        {
            OAuthUserName = ScriptedImapServer.UserName,
        };
        await ImapFixture.FailsAsync(
            MailFailure.InvalidConfiguration,
            MailTransportCause.Configuration,
            () => mailbox.ReadAsync()
        );

        mailbox.Settings = mailbox.Settings with
        {
            UserName = null,
            Password = null,
        };
        Assert.Empty((await mailbox.ReadAsync()).Messages);
        Assert.Contains(mailbox.Server.Commands, command =>
            command.Contains("AUTHENTICATE XOAUTH2", StringComparison.Ordinal)
        );
    }

    [Theory]
    [InlineData("[READ-WRITE] ")]
    [InlineData("")]
    public async Task AFolderTheServerDoesNotOpenReadOnlyIsNotRead(string code)
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.ExamineCode = code;
        mailbox.Server.Deliver("Subject: a\n\nbody");
        await ImapFixture.FailsAsync(
            MailFailure.Unavailable,
            MailTransportCause.Protocol,
            () => mailbox.ReadAsync()
        );
        Assert.Equal("EXAMINE", Verbs(mailbox)[^1]);
    }

    [Fact]
    public async Task AFolderThatIsNotThereIsAnInvalidConfiguration()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Authority.Connection = mailbox.Authority.Connection with
        {
            ReadableFolders = ["Gone"],
        };
        await ImapFixture.FailsAsync(
            MailFailure.InvalidConfiguration,
            MailTransportCause.Configuration,
            () => mailbox.Reader.ReadAsync(new("fixture", null, "Gone"))
        );
    }

    [Fact]
    public async Task WithoutARuleOnlyPublicAddressesAreReached()
    {
        await using var mailbox = new ImapFixture();
        Action<ImapMailboxReaderOptions> configure = mailbox.Configure;
        mailbox.Configure = options =>
        {
            configure(options);
            options.AllowAddress = null;
            // One public address does not make up for the other.
            options.Resolve = (_, _) =>
                Task.FromResult<IPAddress[]>([
                    IPAddress.Parse("8.8.8.8"),
                    IPAddress.Loopback,
                ]);
        };
        await ImapFixture.FailsAsync(
            MailFailure.InvalidConfiguration,
            MailTransportCause.Configuration,
            () => mailbox.ReadAsync()
        );
        Assert.Equal(0, mailbox.Server.Connections);
    }

    [Fact]
    public async Task TheAddressThatWasCheckedIsTheOneThatIsUsed()
    {
        await using var mailbox = new ImapFixture();
        Action<ImapMailboxReaderOptions> configure = mailbox.Configure;
        int resolutions = 0;
        mailbox.Configure = options =>
        {
            configure(options);
            // The answer changes after the first question.
            options.Resolve = (_, _) =>
                Task.FromResult<IPAddress[]>([
                    ++resolutions == 1
                        ? IPAddress.Loopback
                        : IPAddress.Parse("10.0.0.1"),
                ]);
        };
        Assert.Empty((await mailbox.ReadAsync()).Messages);
        Assert.Equal(1, resolutions);
        Assert.Equal(1, mailbox.Server.Connections);
    }

    [Fact]
    public async Task ASettingOutsideTheRulesOpensNoConnection()
    {
        await using var mailbox = new ImapFixture();
        ImapConnectionSettings good = mailbox.Settings;
        foreach (
            ImapConnectionSettings bad in new[]
            {
                good with
                {
                    Port = 25,
                },
                good with
                {
                    Host = "localhost/x",
                },
                good with
                {
                    Host = "user@localhost",
                },
                good with
                {
                    Host = "",
                },
                good with
                {
                    Host = "fe80::1%lo0",
                },
                good with
                {
                    Security = ImapSecurity.UnencryptedLoopback,
                },
                good with
                {
                    Security = (ImapSecurity)9,
                },
                good with
                {
                    UserName = null,
                },
                good with
                {
                    UserName = "a\r\nb",
                },
                good with
                {
                    Password = "",
                },
                good with
                {
                    OAuthUserName = "a",
                },
            }
        )
        {
            mailbox.Settings = bad;
            await ImapFixture.FailsAsync(
                MailFailure.InvalidConfiguration,
                MailTransportCause.Configuration,
                () => mailbox.ReadAsync()
            );
        }
        Assert.Equal(0, mailbox.Server.Connections);
    }

    [Fact]
    public async Task PlainTextGoesToLoopbackOnlyAndOnlyWhenTheHostSaysSo()
    {
        await using var mailbox = new ImapFixture(tls: false);
        Action<ImapMailboxReaderOptions> configure = mailbox.Configure;
        var address = IPAddress.Parse("10.0.0.1");
        mailbox.Configure = options =>
        {
            configure(options);
            options.AllowUnencryptedLoopback = true;
            options.AllowAddress = _ => true;
            options.Resolve = (_, _) => Task.FromResult<IPAddress[]>([address]);
        };
        mailbox.Settings = mailbox.Settings with
        {
            Security = ImapSecurity.UnencryptedLoopback,
        };
        await ImapFixture.FailsAsync(
            MailFailure.InvalidConfiguration,
            MailTransportCause.Configuration,
            () => mailbox.ReadAsync()
        );
        address = IPAddress.Loopback;
        Assert.Empty((await mailbox.ReadAsync()).Messages);
    }

    [Theory]
    [InlineData("Mail.Example.Test.", "mail.example.test")]
    [InlineData("m\u00FCnchen.example.test", "xn--mnchen-3ya.example.test")]
    [InlineData("[2001:DB8::1]", "2001:db8::1")]
    [InlineData("192.0.2.1", "192.0.2.1")]
    [InlineData("[192.0.2.1]", null)]
    [InlineData("mail.example.test:993", null)]
    [InlineData("mail example", null)]
    [InlineData(null, null)]
    public void AHostHasOneForm(string? host, string? expected) =>
        Assert.Equal(expected, ImapConnectionAccess.Host(host));

    [Fact]
    public async Task AnotherAccountChangesThePositionAndRefusesTheKey()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver("Subject: a\n\nbody");
        MailboxReadPage page = await mailbox.ReadAsync();
        MailboxItemKey key = page.Messages[0].Key;

        // The same account in another form, and with another password.
        mailbox.Settings = mailbox.Settings with { Host = "LOCALHOST" };
        Assert.Null((await mailbox.ReadAsync(page.Next)).Restart);
        Assert.NotNull(await mailbox.ContentAsync(key));

        int connections = mailbox.Server.Connections;
        mailbox.Settings = mailbox.Settings with
        {
            UserName = "another@example.test",
        };
        Assert.Equal(
            MailboxRestart.AccountChanged,
            (await mailbox.ReadAsync(page.Next)).Restart
        );
        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () => mailbox.ContentAsync(key),
                () => mailbox.AttachmentAsync(key, "1"),
                () => mailbox.OriginalAsync(key),
            }
        )
        {
            await ImapFixture.FailsAsync(
                MailFailure.InvalidConfiguration,
                null,
                call
            );
        }
        Assert.Equal(connections, mailbox.Server.Connections);
    }

    [Theory]
    [InlineData("CONNECT")]
    [InlineData("CAPABILITY")]
    [InlineData("AUTHENTICATE")]
    [InlineData("LIST")]
    [InlineData("EXAMINE")]
    [InlineData("FETCH")]
    [InlineData("UID")]
    public async Task ASilentServerEndsTheCallInTime(string verb)
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver("Subject: a\n\nbody");
        async Task<bool> Silent(ImapExchange exchange)
        {
            if (exchange.Verb == verb)
            {
                await exchange.FallSilentAsync();
            }
            return false;
        }
        mailbox.Server.OnConnect = Silent;
        mailbox.Server.On = Silent;
        await ImapFixture.FailsAsync(
            MailFailure.Unavailable,
            MailTransportCause.Timeout,
            () =>
                mailbox.WaitOutAsync(
                    mailbox.ReadAsync(),
                    ImapTimeouts.Default.Hard
                )
        );
        Assert.Equal(1, mailbox.Server.Connections);
    }

    [Theory]
    [InlineData("greeting")]
    [InlineData("answer")]
    [InlineData("handshake")]
    public async Task ASilentServerAroundTheEncryptionEndsTheCallInTime(
        string phase
    )
    {
        await using var mailbox = new ImapFixture(tls: phase == "greeting");
        mailbox.Server.Capabilities += " STARTTLS";
        if (phase == "greeting")
        {
            mailbox.Server.Greeting = string.Empty;
        }
        mailbox.Server.On = async exchange =>
        {
            if (exchange.Verb != "STARTTLS")
            {
                return false;
            }
            if (phase == "handshake")
            {
                await exchange.CompleteAsync();
            }
            await exchange.FallSilentAsync();
            return true;
        };
        await ImapFixture.FailsAsync(
            MailFailure.Unavailable,
            MailTransportCause.Timeout,
            () =>
                mailbox.WaitOutAsync(
                    mailbox.ReadAsync(),
                    ImapTimeouts.Default.Hard
                )
        );
        Assert.Empty(mailbox.Server.Passwords);
    }

    [Fact]
    public async Task AServerThatDoesNotSayGoodbyeKeepsNobodyWaiting()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver("Subject: a\n\nbody");
        mailbox.Server.On = async exchange =>
        {
            if (exchange.Verb == "LOGOUT")
            {
                await exchange.FallSilentAsync();
            }
            return false;
        };
        MailboxReadPage page = await mailbox.WaitOutAsync(
            mailbox.ReadAsync(),
            ImapTimeouts.Default.Goodbye
        );
        Assert.Single(page.Messages);
    }

    [Theory]
    [InlineData("CONNECT", "* OK ")]
    [InlineData("CAPABILITY", "* CAPABILITY ")]
    [InlineData("AUTHENTICATE", "* OK [ALERT] ")]
    [InlineData("LIST", "* LIST () \"/\" \"")]
    [InlineData("EXAMINE", "* FLAGS (")]
    [InlineData("FETCH", "* 1 FETCH (UID ")]
    [InlineData("UID", "* SEARCH ")]
    public async Task AnAnswerWithoutAnEndIsCut(string verb, string start)
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver("Subject: a\n\nbody");
        if (verb == "CONNECT")
        {
            mailbox.Server.Greeting = start + new string('x', 2_000_000);
        }
        mailbox.Server.On = async exchange =>
        {
            if (exchange.Verb == verb)
            {
                await exchange.SendAsync(start);
                await exchange.FloodAsync("1");
            }
            return false;
        };
        await ImapFixture.FailsAsync(
            MailFailure.Unavailable,
            MailTransportCause.Protocol,
            () => mailbox.ReadAsync()
        );
    }

    [Fact]
    public async Task EveryFolderThatCanBeReadIsListedOnce()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.On = async exchange =>
        {
            switch (exchange.Command)
            {
                case "NAMESPACE":
                    await exchange.CompleteAsync(
                        "* NAMESPACE ((\"INBOX.\" \".\")) NIL ((\"Shared.\" \".\"))\r\n"
                    );
                    return true;
                case "LIST \"\" \"INBOX.*\"":
                case "LIST \"\" INBOX.*":
                    await exchange.CompleteAsync(
                        "* LIST () \".\" INBOX.Fatture\r\n"
                            + "* LIST () \".\" INBOX.Fatture\r\n"
                            + "* LIST () \".\" \"INBOX.Citt&AOA-\"\r\n"
                            + "* LIST (\\Noselect) \".\" INBOX.Parent\r\n"
                    );
                    return true;
                case "LIST \"\" \"Shared.*\"":
                case "LIST \"\" Shared.*":
                    await exchange.CompleteAsync(
                        "* LIST () \".\" Shared.Info\r\n"
                    );
                    return true;
                default:
                    return false;
            }
        };
        Assert.Equal(
            ["INBOX", "INBOX.Citt\u00E0", "INBOX.Fatture", "Shared.Info"],
            (await mailbox.Reader.ListFoldersAsync("fixture", null))
                .Select(folder => folder.Id)
                .Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public async Task ASecondDownloadWaitsAndTheImportGoesOn()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver("Subject: a\n\nbody");
        MailboxItemKey key = await mailbox.KeyAsync(1);
        await using MailboxDownload first = (await mailbox.OriginalAsync(key))!;
        int credentials = mailbox.Authority.Credentials;

        Task<MailboxDownload?> late = mailbox.OriginalAsync(key);
        Assert.False(late.IsCompleted);
        mailbox.Clock.Advance(ImapTimeouts.Default.Hard);
        await ImapFixture.FailsAsync(
            MailFailure.Unavailable,
            MailTransportCause.Timeout,
            () => late
        );

        Task<MailboxDownload?> second = mailbox.OriginalAsync(key);
        Assert.False(second.IsCompleted);
        // The password is fetched when there is a place, not before.
        Assert.Equal(credentials, mailbox.Authority.Credentials);
        // Neither the open download nor the one that waits holds this back.
        Assert.Single((await mailbox.ReadAsync()).Messages);
        Assert.NotNull(await mailbox.ContentAsync(key));
        Assert.False(second.IsCompleted);
        await first.DisposeAsync();
        await first.DisposeAsync();
        await (await second)!.DisposeAsync();

        // Another database has places of its own.
        MailConnection connection = mailbox.Authority.Connection;
        await using MailboxDownload again = (await mailbox.OriginalAsync(key))!;
        mailbox.Authority.Connection = connection with { DatabaseIndex = 2 };
        Assert.Single(
            (
                await mailbox.Reader.ReadAsync(
                    new("fixture", 2, ImapFixture.Folder)
                )
            ).Messages
        );
    }

    [Fact]
    public async Task AForgottenDownloadGivesItsPlaceBackWhenItsTimeIsOver()
    {
        await using var mailbox = new ImapFixture();
        mailbox.Server.Deliver("Subject: a\n\nbody");
        MailboxItemKey key = await mailbox.KeyAsync(1);
        await using MailboxDownload first = (await mailbox.OriginalAsync(key))!;
        mailbox.Clock.Advance(TimeSpan.FromMinutes(10));
        await using MailboxDownload second = (
            await mailbox.OriginalAsync(key)
        )!;
        await second.DisposeAsync();
        await mailbox.Server.DrainAsync();
        Assert.Equal(0, mailbox.Places.Count);
        Assert.Equal(0, mailbox.Server.OpenConnections);
    }

    [Fact]
    public void AnInvalidPortFailsAtStart()
    {
        using ServiceProvider provider = new ServiceCollection()
            .AddTasselliImapMailboxReader<NoSource>(options =>
                options.AdditionalPorts = [70_000]
            )
            .BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            provider
                .GetRequiredService<IOptions<ImapMailboxReaderOptions>>()
                .Value
        );
    }

    private static string[] Verbs(ImapFixture mailbox) =>
        [.. mailbox.Server.Commands.Select(command => command.Split(' ')[1])];

    private sealed class NoSource : IImapConnectionSettingsSource
    {
        public Task<ImapConnectionSettings> ResolveAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
