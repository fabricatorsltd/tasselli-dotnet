using System.Data.Common;
using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using MailKit;
using MailKit.Net.Imap;
using MailKit.Search;
using MailKit.Security;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

/// <summary>The suite against the IMAP reader and the honest scripted server, over TLS.</summary>
public sealed class ImapMailboxReaderContractTests : MailboxReaderContractTests
{
    protected override Task<MailboxReaderHarness> CreateHarnessAsync() =>
        Task.FromResult<MailboxReaderHarness>(new ScriptedImapMailbox());
}

/// <summary>
/// The same suite against the server TASSELLI_TEST_IMAP names, such as
/// Host=mail.example.test;Port=993;UserName=a;Password=b. Security is Tls,
/// StartTls or UnencryptedLoopback, and Root a PEM file to trust in place of
/// the roots of the system. The account needs the right to create folders.
/// </summary>
[Trait("Category", "Imap")]
public sealed class RealImapMailboxReaderTests
{
    public static TheoryData<string> Tests =>
        [
            .. typeof(MailboxReaderContractTests)
                .GetMethods()
                .Where(method => method.IsDefined(typeof(FactAttribute), false))
                .Select(method => method.Name),
        ];

    // xUnit cannot skip the inherited tests of one class, so each of them runs
    // from here on a class xUnit does not see.
    [ImapTheory]
    [MemberData(nameof(Tests))]
    public async Task TheSuitePasses(string test)
    {
        var suite = new Suite();
        await suite.InitializeAsync();
        try
        {
            await (Task)
                typeof(MailboxReaderContractTests)
                    .GetMethod(test)!
                    .Invoke(suite, null)!;
        }
        finally
        {
            await suite.DisposeAsync();
        }
    }

    private sealed class Suite : MailboxReaderContractTests
    {
        protected override async Task<MailboxReaderHarness> CreateHarnessAsync() =>
            await RealImapMailbox.ConnectAsync();
    }
}

internal sealed class ImapTheoryAttribute : TheoryAttribute
{
    public ImapTheoryAttribute()
    {
        if (RealImapMailbox.Server is null)
        {
            Skip = "Set TASSELLI_TEST_IMAP to a disposable IMAP server.";
        }
    }
}

/// <summary>A reader over settings that count as a credential, for both servers.</summary>
internal abstract class ImapMailboxHarness : MailboxReaderHarness
{
    private readonly ImapConnectionPlaces _places = new();
    private int _requests;

    public override MailConnection Connection { get; } =
        new(
            "fixture",
            1,
            MailProvider.Imap,
            MailboxOwnership.Service,
            MailAuthentication.Password,
            "mailbox@example.test",
            MailCapability.None,
            []
        );
    public override MailboxRestart LostPosition =>
        MailboxRestart.FolderReplaced;
    public override int Requests => _requests;
    public override int OpenConnections => _places.Count;

    protected abstract ImapConnectionSettings Settings { get; }

    public override IMailboxProviderReader CreateReader(
        MailboxTestAuthority authority
    )
    {
        ImapMailboxReaderOptions options = Options();
        // Asked once for every connection, right before it.
        options.Resolve = (host, token) =>
        {
            _requests++;
            return Dns.GetHostAddressesAsync(host, token);
        };
        return new ImapMailboxReader(
            new Source(this, authority),
            authority,
            _places,
            Microsoft.Extensions.Options.Options.Create(options),
            TimeProvider.System
        );
    }

    protected abstract ImapMailboxReaderOptions Options();

    protected static MimeMessage Mime(TestMail mail)
    {
        var message = new MimeMessage
        {
            MessageId = mail.MessageId,
            Subject = "Subject",
            Date = mail.ReceivedAt,
        };
        message.From.Add(new MailboxAddress("Sender", "sender@example.test"));
        message.To.Add(new MailboxAddress(null, "mailbox@example.test"));
        message.Body = new BodyBuilder
        {
            TextBody = mail.Text,
            Attachments =
            {
                {
                    "file.txt",
                    Encoding.UTF8.GetBytes(mail.Attachment),
                    new ContentType("text", "plain")
                },
            },
        }.ToMessageBody();
        return message;
    }

    private sealed class Source(
        ImapMailboxHarness harness,
        MailboxTestAuthority authority
    ) : IImapConnectionSettingsSource
    {
        public Task<ImapConnectionSettings> ResolveAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        )
        {
            authority.TakeCredential();
            return Task.FromResult(harness.Settings);
        }
    }
}

internal sealed class ScriptedImapMailbox : ImapMailboxHarness
{
    private readonly ScriptedImapServer _server = new();

    public override int OpenConnections =>
        base.OpenConnections + _server.OpenConnections;

    protected override ImapConnectionSettings Settings =>
        new("localhost")
        {
            Port = _server.Port,
            UserName = ScriptedImapServer.UserName,
            Password = ScriptedImapServer.Password,
        };

    public override async ValueTask DisposeAsync()
    {
        await _server.DisposeAsync();
        await base.DisposeAsync();
    }

    protected override ImapMailboxReaderOptions Options() =>
        new()
        {
            AdditionalPorts = [_server.Port],
            AllowAddress = IPAddress.IsLoopback,
            ChainPolicy = ScriptedImapServer.ChainPolicy,
        };

    protected override Task<string> AddFolderCoreAsync(string name)
    {
        string id = name == "Inbox" ? "INBOX" : name;
        _server.Folders[id] = new();
        return Task.FromResult(id);
    }

    protected override async Task DeliverCoreAsync(
        string folderId,
        TestMail mail
    )
    {
        using MimeMessage message = Mime(mail);
        using var bytes = new MemoryStream();
        await message.WriteToAsync(
            new FormatOptions { NewLineFormat = NewLineFormat.Dos },
            bytes
        );
        _server.Folders[folderId].Add(bytes.ToArray(), mail.ReceivedAt);
    }

    protected override Task MoveCoreAsync(string messageId, string folderId)
    {
        ScriptedMessage message = Take(messageId);
        _server.Folders[folderId].Add(message.Bytes, message.ReceivedAt);
        return Task.CompletedTask;
    }

    protected override Task DeleteCoreAsync(string messageId)
    {
        Take(messageId);
        return Task.CompletedTask;
    }

    protected override Task LosePositionCoreAsync(string folderId)
    {
        _server.Folders[folderId].Epoch++;
        return Task.CompletedTask;
    }

    protected override async Task<string> SnapshotAsync()
    {
        await _server.DrainAsync();
        Assert.DoesNotContain(_server.Commands, command =>
            command.Contains("SELECT", StringComparison.Ordinal)
            || command.Contains("STORE", StringComparison.Ordinal)
        );
        return string.Join(
            '\n',
            _server.Folders.SelectMany(folder =>
                folder.Value.Messages.Select(message =>
                    $"{folder.Key} {folder.Value.Epoch} {message.Uid} {message.Seen}"
                )
            )
        );
    }

    private ScriptedMessage Take(string messageId)
    {
        foreach (ScriptedFolder folder in _server.Folders.Values)
        {
            ScriptedMessage? message = folder.Messages.Find(message =>
                Encoding
                    .Latin1.GetString(message.Bytes)
                    .Contains($"<{messageId}>", StringComparison.Ordinal)
            );
            if (message is not null)
            {
                folder.Messages.Remove(message);
                return message;
            }
        }
        throw new InvalidOperationException("No such message.");
    }
}

/// <summary>Folders of its own on a real server, changed through a second connection.</summary>
internal sealed class RealImapMailbox : ImapMailboxHarness
{
    private readonly string _prefix =
        "tasselli-" + Guid.NewGuid().ToString("N");
    private readonly ImapClient _client = new();
    private readonly List<IMailFolder> _folders = [];

    public static DbConnectionStringBuilder? Server =>
        Environment.GetEnvironmentVariable("TASSELLI_TEST_IMAP")
            is { Length: > 0 } text
            ? new() { ConnectionString = text }
            : null;

    protected override ImapConnectionSettings Settings { get; } =
        new((string)Server!["Host"])
        {
            Port = int.Parse(
                Text("Port") ?? "993",
                CultureInfo.InvariantCulture
            ),
            Security = Enum.Parse<ImapSecurity>(Text("Security") ?? "Tls"),
            UserName = Text("UserName"),
            Password = Text("Password"),
        };

    private RealImapMailbox() { }

    public static async Task<RealImapMailbox> ConnectAsync()
    {
        var mailbox = new RealImapMailbox();
        ImapConnectionSettings settings = mailbox.Settings;
        // The connection under test checks the certificate.
        mailbox._client.ServerCertificateValidationCallback = static (
            _,
            certificate,
            _,
            _
        ) => certificate is not null;
        await mailbox._client.ConnectAsync(
            settings.Host,
            settings.Port,
            settings.Security switch
            {
                ImapSecurity.Tls => SecureSocketOptions.SslOnConnect,
                ImapSecurity.StartTls => SecureSocketOptions.StartTls,
                _ => SecureSocketOptions.None,
            }
        );
        await mailbox._client.AuthenticateAsync(
            settings.UserName!,
            settings.Password!
        );
        return mailbox;
    }

    public override async ValueTask DisposeAsync()
    {
        foreach (IMailFolder folder in _folders)
        {
            if (folder.IsOpen)
            {
                await folder.CloseAsync();
            }
            await folder.DeleteAsync();
        }
        await _client.DisconnectAsync(true);
        _client.Dispose();
        await base.DisposeAsync();
    }

    protected override ImapMailboxReaderOptions Options()
    {
        var options = new ImapMailboxReaderOptions
        {
            AdditionalPorts = [Settings.Port],
            AllowAddress = _ => true,
            AllowUnencryptedLoopback = true,
        };
        if (Text("Root") is { } root)
        {
            Func<X509ChainPolicy> strict = options.ChainPolicy;
            options.ChainPolicy = () =>
            {
                X509ChainPolicy policy = strict();
                policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                policy.CustomTrustStore.ImportFromPemFile(root);
                return policy;
            };
        }
        return options;
    }

    protected override async Task<string> AddFolderCoreAsync(string name)
    {
        IMailFolder root = _client.GetFolder(_client.PersonalNamespaces[0]);
        IMailFolder folder = (
            await root.CreateAsync($"{_prefix}-{name}", true)
        )!;
        _folders.Add(folder);
        return folder.FullName;
    }

    protected override async Task DeliverCoreAsync(
        string folderId,
        TestMail mail
    )
    {
        using MimeMessage message = Mime(mail);
        await Folder(folderId)
            .AppendAsync(message, MessageFlags.None, mail.ReceivedAt);
    }

    protected override Task MoveCoreAsync(string messageId, string folderId) =>
        ChangeAsync(messageId, async (folder, uid) =>
        {
            await folder.CopyToAsync(uid, Folder(folderId));
            await RemoveAsync(folder, uid);
        });

    protected override Task DeleteCoreAsync(string messageId) =>
        ChangeAsync(messageId, RemoveAsync);

    // A folder made again under the same name has another UIDVALIDITY.
    protected override async Task LosePositionCoreAsync(string folderId)
    {
        IMailFolder folder = Folder(folderId);
        IMailFolder parent = folder.ParentFolder!;
        List<(MimeMessage Message, DateTimeOffset ReceivedAt)> messages = [];
        await folder.OpenAsync(FolderAccess.ReadOnly);
        foreach (
            IMessageSummary summary in await folder.FetchAsync(
                0,
                -1,
                MessageSummaryItems.UniqueId | MessageSummaryItems.InternalDate
            )
        )
        {
            messages.Add(
                (
                    await folder.GetMessageAsync(summary.UniqueId),
                    summary.InternalDate!.Value
                )
            );
        }
        await folder.CloseAsync();
        await folder.DeleteAsync();
        _folders.Remove(folder);
        folder = (await parent.CreateAsync(folder.Name, true))!;
        _folders.Add(folder);
        foreach ((MimeMessage message, DateTimeOffset receivedAt) in messages)
        {
            await folder.AppendAsync(message, MessageFlags.None, receivedAt);
            message.Dispose();
        }
    }

    protected override async Task<string> SnapshotAsync()
    {
        var text = new StringBuilder();
        foreach (IMailFolder folder in _folders)
        {
            await folder.OpenAsync(FolderAccess.ReadOnly);
            text.Append(
                CultureInfo.InvariantCulture,
                $"{folder.FullName} {folder.UidValidity}\n"
            );
            foreach (
                IMessageSummary message in await folder.FetchAsync(
                    0,
                    -1,
                    MessageSummaryItems.UniqueId | MessageSummaryItems.Flags
                )
            )
            {
                // Recent belongs to the session that asks.
                text.Append(
                    CultureInfo.InvariantCulture,
                    $"{message.UniqueId.Id} {message.Flags & ~MessageFlags.Recent}\n"
                );
            }
            await folder.CloseAsync();
        }
        return text.ToString();
    }

    private static string? Text(string name) =>
        Server!.TryGetValue(name, out object? value) ? (string)value : null;

    private static async Task RemoveAsync(IMailFolder folder, UniqueId uid)
    {
        await folder.AddFlagsAsync(uid, MessageFlags.Deleted, true);
        await folder.ExpungeAsync();
    }

    private IMailFolder Folder(string id) =>
        _folders.Single(folder => folder.FullName == id);

    private async Task ChangeAsync(
        string messageId,
        Func<IMailFolder, UniqueId, Task> change
    )
    {
        foreach (IMailFolder folder in _folders)
        {
            await folder.OpenAsync(FolderAccess.ReadWrite);
            IList<UniqueId> found = await folder.SearchAsync(
                SearchQuery.HeaderContains("Message-ID", messageId)
            );
            if (found.Count == 1)
            {
                await change(folder, found[0]);
                await folder.CloseAsync();
                return;
            }
            await folder.CloseAsync();
        }
        throw new InvalidOperationException("No such message.");
    }
}
