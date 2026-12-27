using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

/// <summary>
/// The IMAP reader as a host registers it, against one scripted server. Its
/// timers move only with Clock, so a test that hangs has lost a limit.
/// </summary>
internal sealed class ImapFixture : IAsyncDisposable
{
    public const string Folder = "INBOX";

    // Text a server puts into its answers and no failure may repeat.
    public const string Canary = "server-text-canary";

    private readonly Lazy<ServiceProvider> _services;
    private readonly Lazy<IServiceScope> _scope;

    public ScriptedImapServer Server { get; }
    public StepClock Clock { get; } = new();
    public MailboxTestAuthority Authority { get; }
    public ImapConnectionSettings Settings { get; set; }

    // What the source of the host does with the settings before it returns them.
    public Func<
        ImapConnectionSettings,
        ImapConnectionSettings
    >? Open { get; set; }
    public Action<ImapMailboxReaderOptions> Configure { get; set; }

    public ImapConnectionPlaces Places =>
        _services.Value.GetRequiredService<ImapConnectionPlaces>();

    public IMailboxReader Reader => Service<IMailboxReader>();

    public IMailboxProviderReader ProviderReader =>
        Service<IMailboxProviderReader>();

    public ImapFixture(bool tls = true)
    {
        Server = new(tls);
        Settings = new("localhost")
        {
            Port = Server.Port,
            Security = tls ? ImapSecurity.Tls : ImapSecurity.StartTls,
            UserName = ScriptedImapServer.UserName,
            Password = ScriptedImapServer.Password,
        };
        Authority = new(
            new(
                "fixture",
                1,
                MailProvider.Imap,
                MailboxOwnership.Service,
                MailAuthentication.Password,
                "mailbox@example.test",
                MailCapability.Read | MailCapability.ListFolders,
                []
            )
            {
                ReadableFolders = [Folder],
            }
        );
        Configure = options =>
        {
            options.AdditionalPorts = [Server.Port];
            options.AllowAddress = IPAddress.IsLoopback;
            options.ChainPolicy = ScriptedImapServer.ChainPolicy;
        };
        _services = new(() =>
            new ServiceCollection()
                .AddSingleton(this)
                .AddSingleton<TimeProvider>(Clock)
                .AddSingleton<IMailConnectionAuthority>(Authority)
                .AddSingleton<IMailAccessTokenSource>(Authority)
                .AddTasselliImapMailboxReader<Source>(options =>
                    Configure(options)
                )
                .BuildServiceProvider(validateScopes: true)
        );
        _scope = new(() => _services.Value.CreateScope());
    }

    public Task<MailboxReadPage> ReadAsync(
        MailboxReadCursor? cursor = null,
        int pageSize = 50,
        DateTimeOffset? since = null
    ) =>
        Reader.ReadAsync(
            new("fixture", null, Folder, cursor, pageSize)
            {
                ReceivedSince = since,
            }
        );

    /// <summary>Every message until the round ends, with the number of pages.</summary>
    public async Task<(List<MailboxMessage> Messages, int Pages)> RoundAsync(
        int pageSize = 50
    )
    {
        List<MailboxMessage> messages = [];
        MailboxReadCursor? cursor = null;
        for (int pages = 1; ; pages++)
        {
            Assert.True(pages < 50, "The round does not end.");
            MailboxReadPage page = await ReadAsync(cursor, pageSize);
            messages.AddRange(page.Messages);
            if (!page.HasMore)
            {
                return (messages, pages);
            }
            cursor = page.Next;
        }
    }

    public async Task<MailboxItemKey> KeyAsync(uint uid)
    {
        (List<MailboxMessage> messages, _) = await RoundAsync();
        return messages.Single(message => message.Key.ItemId == $"{uid}").Key;
    }

    public Task<MailboxContent?> ContentAsync(MailboxItemKey key) =>
        Reader.GetContentAsync("fixture", null, key);

    public Task<MailboxDownload?> AttachmentAsync(
        MailboxItemKey key,
        string id,
        long maximumBytes = 10_000_000
    ) => Reader.OpenAttachmentAsync("fixture", null, key, id, maximumBytes);

    public Task<MailboxDownload?> OriginalAsync(
        MailboxItemKey key,
        long maximumBytes = 10_000_000
    ) => Reader.OpenOriginalAsync("fixture", null, key, maximumBytes);

    public static async Task<byte[]> BytesAsync(MailboxDownload? download)
    {
        await using MailboxDownload file = Assert.IsType<MailboxDownload>(
            download
        );
        using var bytes = new MemoryStream();
        await file.Content.CopyToAsync(bytes);
        return bytes.ToArray();
    }

    /// <summary>The failure of a call, which holds nothing of the server and nothing of MailKit.</summary>
    public static async Task<MailboxReadException> FailsAsync(
        MailFailure failure,
        MailTransportCause? cause,
        Func<Task> call
    )
    {
        MailboxReadException error =
            await Assert.ThrowsAsync<MailboxReadException>(call);
        Assert.Equal(failure, error.Failure);
        Assert.Equal(cause, error.Diagnostics?.Cause);
        Assert.Null(error.InnerException);
        string text = error.ToString();
        Assert.DoesNotContain("canary", text, StringComparison.Ordinal);
        Assert.DoesNotContain("example.test", text, StringComparison.Ordinal);
        Assert.DoesNotContain("localhost", text, StringComparison.Ordinal);
        return error;
    }

    /// <summary>Moves the clock whenever the server has gone silent, until the call ends.</summary>
    public async Task<T> WaitOutAsync<T>(Task<T> call, TimeSpan step)
    {
        using var ended = new CancellationTokenSource();
        while (true)
        {
            Task silent = Server.Silent.WaitAsync(ended.Token);
            if (
                await Task.WhenAny(call, silent)
                    .WaitAsync(TimeSpan.FromSeconds(30)) == call
            )
            {
                // Otherwise it takes the next signal of the server.
                await ended.CancelAsync();
                return await call;
            }
            Clock.Advance(step);
        }
    }

    /// <summary>
    /// Lets the time pass, sends the text and waits until the reader has it,
    /// which begins its time without a byte again.
    /// </summary>
    public async Task SendAfterAsync(
        TimeSpan pause,
        ImapExchange exchange,
        string text
    )
    {
        Clock.Advance(pause);
        int restarts = Clock.Restarts;
        await exchange.SendAsync(text);
        long started = TimeProvider.System.GetTimestamp();
        while (Clock.Restarts == restarts)
        {
            Assert.True(
                TimeProvider.System.GetElapsedTime(started)
                    < TimeSpan.FromSeconds(30),
                "The reader did not take the text."
            );
            await Task.Delay(1);
        }
    }

    /// <summary>Sends the text again and again, too often for a silent server, until the time is over.</summary>
    public async Task TrickleAsync(
        ImapExchange exchange,
        string text,
        TimeSpan time
    )
    {
        var pause = TimeSpan.FromSeconds(4);
        for (; time > pause; time -= pause)
        {
            await SendAfterAsync(pause, exchange, text);
        }
        Clock.Advance(time);
    }

    public async ValueTask DisposeAsync()
    {
        if (_services.IsValueCreated)
        {
            Assert.Equal(0, Places.Count);
            if (_scope.IsValueCreated)
            {
                _scope.Value.Dispose();
            }
            await _services.Value.DisposeAsync();
        }
        await Server.DrainAsync();
        Assert.Equal(0, Server.OpenConnections);
        await Server.DisposeAsync();
    }

    private T Service<T>()
        where T : notnull =>
        _scope.Value.ServiceProvider.GetRequiredService<T>();

    private sealed class Source(ImapFixture fixture)
        : IImapConnectionSettingsSource
    {
        public Task<ImapConnectionSettings> ResolveAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        )
        {
            fixture.Authority.TakeCredential();
            return Task.FromResult(
                fixture.Open?.Invoke(fixture.Settings) ?? fixture.Settings
            );
        }
    }
}
