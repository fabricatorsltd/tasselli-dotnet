using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using MailKit;
using MailKit.Search;
using MailKit.Security;
using Tasselli.Application.Mailing;
using Tasselli.Kernel.Net;

namespace Tasselli.Mailing.MailKit;

/// <summary>
/// One connection to an IMAP server and the only code that talks to MailKit.
/// Every command has a limit of bytes, and its failure is a read failure
/// without a word of the server; the connection is closed then and never used
/// again.
/// </summary>
internal sealed class ImapSession : IAsyncDisposable
{
    /// <summary>The most bytes asked for in one command.</summary>
    public const int RangeBytes = 256 * 1024;

    // Under TLS the bytes counted are the encrypted ones. A server that
    // encrypts every line of base64 alone sends about a third more than the
    // text.
    private const int RangeOverhead = 256 * 1024;
    private const int CommandBytes = 256 * 1024;
    private const int ShortCommandBytes = 64 * 1024;

    // A server could name any number of them, each one more command.
    private const int MaximumNamespaces = 10;

    private static readonly FetchRequest ListRequest = new(
        MessageSummaryItems.UniqueId
            | MessageSummaryItems.InternalDate
            | MessageSummaryItems.Size,
        // Almost every message has a date, and one without any of these
        // fields looks like one that could not be read.
        ["Subject", "From", "Message-ID", "Content-Type", "Date"]
    );

    private readonly ImapLimits _limits = new();
    private readonly LimitedImapClient _client;
    private readonly ImapTimeouts _timeouts;
    private readonly TimeProvider _clock;
    private IMailFolder? _folder;
    private bool _dropped;

    /// <summary>Called whenever bytes of the server arrive.</summary>
    public Action? Received
    {
        get => _limits.Received;
        set => _limits.Received = value;
    }

    /// <summary>The server sent more than a limit allows, which a second attempt does not change.</summary>
    public bool PassedLimit => _limits.Exceeded;

    /// <summary>The UIDVALIDITY of the open folder.</summary>
    public uint Epoch { get; private set; }

    private ImapSession(ImapMailboxReaderOptions options, TimeProvider clock)
    {
        _client = new(_limits, options.ChainPolicy);
        _timeouts = options.Timeouts;
        _clock = clock;
    }

    public static async Task<ImapSession> ConnectAsync(
        ResolvedImapConnection connection,
        ImapMailboxReaderOptions options,
        TimeProvider clock,
        CancellationToken cancellationToken
    )
    {
        var session = new ImapSession(options, clock);
        try
        {
            await session.OpenAsync(connection, options, cancellationToken);
            return session;
        }
        catch
        {
            session.Drop();
            throw;
        }
    }

    public Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
        CancellationToken cancellationToken
    ) =>
        RunAsync(
            async token =>
            {
                // The folders of a namespace do not include INBOX when that
                // is its prefix.
                List<IMailFolder> folders = [_client.Inbox!];
                foreach (
                    FolderNamespace space in _client
                        .PersonalNamespaces.Concat(_client.SharedNamespaces)
                        .Concat(_client.OtherNamespaces)
                        .DistinctBy(space => space.Path)
                        .Take(MaximumNamespaces)
                )
                {
                    folders.AddRange(
                        await _client.GetFoldersAsync(
                            space,
                            cancellationToken: token
                        )
                    );
                }
                return folders
                    .Where(folder =>
                        (
                            folder.Attributes
                            & (
                                FolderAttributes.NoSelect
                                | FolderAttributes.NonExistent
                            )
                        ) == 0
                    )
                    .DistinctBy(folder => folder.FullName)
                    .Select(folder => new MailboxFolder(
                        folder.FullName,
                        folder.FullName
                    ))
                    .ToImmutableArray();
            },
            CommandBytes,
            cancellationToken
        );

    /// <summary>Opens the folder so that the server itself refuses any change.</summary>
    public async Task OpenFolderAsync(
        string folderId,
        CancellationToken cancellationToken
    )
    {
        IMailFolder folder = await RunAsync(
            async token =>
            {
                IMailFolder found = await _client.GetFolderAsync(
                    folderId,
                    token
                );
                await found.OpenAsync(FolderAccess.ReadOnly, token);
                return found;
            },
            CommandBytes,
            cancellationToken
        );
        if (
            folder.Access != FolderAccess.ReadOnly
            || folder.UidValidity == 0
            || folder.Count < 0
        )
        {
            Drop();
            throw ImapFailures.Protocol();
        }
        _folder = folder;
        Epoch = folder.UidValidity;
    }

    /// <summary>
    /// The highest UID in the folder, 0 for an empty one. It is asked for,
    /// because UIDNEXT is optional and only a prediction.
    /// </summary>
    public async Task<uint> LastUidAsync(CancellationToken cancellationToken)
    {
        IMailFolder folder = _folder!;
        if (folder.Count == 0)
        {
            return 0;
        }
        IList<IMessageSummary> answer = await RunInFolderAsync(
            token =>
                folder.FetchAsync(
                    folder.Count - 1,
                    -1,
                    MessageSummaryItems.UniqueId,
                    token
                ),
            cancellationToken
        );
        uint last = answer
            .Select(message => message.UniqueId.Id)
            .DefaultIfEmpty()
            .Max();
        if (last == 0 && folder.Count > 0)
        {
            Drop();
            throw ImapFailures.Protocol();
        }
        return last;
    }

    /// <summary>
    /// The lowest UIDs between first and last, both included, in ascending
    /// order and at most count of them. since leaves out messages received
    /// more than two days before it.
    /// </summary>
    public async Task<List<uint>> SearchAsync(
        uint first,
        uint last,
        DateTimeOffset? since,
        int count,
        CancellationToken cancellationToken
    )
    {
        SearchQuery query = SearchQuery.Uids(
            new UniqueIdRange(new UniqueId(first), new UniqueId(last))
        );
        // The search compares days of an unknown time zone.
        if (since is { Year: > 1970 } bound)
        {
            query = query.And(
                SearchQuery.DeliveredAfter(bound.UtcDateTime.AddDays(-2))
            );
        }
        IList<UniqueId> answer = await RunInFolderAsync(
            token => _folder!.SearchAsync(query, token),
            cancellationToken
        );
        return Lowest(answer.ToString()!, first, last, count);
    }

    /// <summary>The UIDs among these that are still in the folder.</summary>
    public async Task<HashSet<uint>> RemainingAsync(
        IReadOnlyCollection<uint> uids,
        CancellationToken cancellationToken
    )
    {
        IList<UniqueId> answer = await RunInFolderAsync(
            token => _folder!.SearchAsync(SearchQuery.Uids(Set(uids)), token),
            cancellationToken
        );
        return [.. uids.Where(uid => answer.Contains(new UniqueId(uid)))];
    }

    /// <summary>
    /// Asks for the list fields of these UIDs and adds each complete answer to
    /// messages, also when the command then fails.
    /// </summary>
    public async Task ListAsync(
        IReadOnlyCollection<uint> uids,
        Dictionary<uint, IMessageSummary> messages,
        CancellationToken cancellationToken
    )
    {
        IMailFolder folder = _folder!;
        List<IMessageSummary> answers = [];
        void Keep(object? sender, MessageSummaryFetchedEventArgs answer) =>
            answers.Add(answer.Message);
        folder.MessageSummaryFetched += Keep;
        try
        {
            await RunInFolderAsync(
                token => folder.FetchAsync(Set(uids), ListRequest, token),
                cancellationToken,
                _timeouts.Stall
            );
        }
        finally
        {
            folder.MessageSummaryFetched -= Keep;
            // One message can take several answers, and a server can add any
            // other message to them.
            foreach (IMessageSummary answer in answers)
            {
                if (
                    answer.Headers is not null
                    && uids.Contains(answer.UniqueId.Id)
                )
                {
                    messages.TryAdd(answer.UniqueId.Id, answer);
                }
            }
        }
    }

    /// <summary>The structure of one message; null when the server gave none.</summary>
    public async Task<BodyPart?> StructureAsync(
        uint uid,
        CancellationToken cancellationToken
    )
    {
        IList<IMessageSummary> answer = await RunInFolderAsync(
            token =>
                _folder!.FetchAsync(
                    Set([uid]),
                    MessageSummaryItems.UniqueId
                        | MessageSummaryItems.BodyStructure,
                    token
                ),
            cancellationToken,
            _timeouts.Stall
        );
        return answer
            .FirstOrDefault(message => message.UniqueId.Id == uid)
            ?.Body;
    }

    /// <summary>
    /// At most RangeBytes of a section, or of the whole message for null, as
    /// the server stores them; null when it gave none. section must be a
    /// literal or a checked part number: MailKit writes it into the command as
    /// it is. stall is the time without a byte.
    /// </summary>
    public Task<byte[]?> RangeAsync(
        uint uid,
        string? section,
        long offset,
        TimeSpan? stall,
        CancellationToken cancellationToken
    ) =>
        RunInFolderAsync<byte[]?>(
            async token =>
            {
                try
                {
                    var id = new UniqueId(Epoch, uid);
                    await using Stream stream = section is null
                        ? await _folder!.GetStreamAsync(
                            id,
                            offset,
                            RangeBytes,
                            token
                        )
                        : await _folder!.GetStreamAsync(
                            id,
                            section,
                            offset,
                            RangeBytes,
                            token
                        );
                    byte[] bytes = new byte[stream.Length];
                    await stream.ReadExactlyAsync(bytes, token);
                    return bytes;
                }
                catch (MessageNotFoundException)
                {
                    return null;
                }
            },
            cancellationToken,
            stall,
            offset
        );

    /// <summary>Says goodbye when the connection still works, and waits only a moment for the answer.</summary>
    public async ValueTask DisposeAsync()
    {
        if (_dropped)
        {
            return;
        }
        using var moment = new CancellationTokenSource(
            _timeouts.Goodbye,
            _clock
        );
        try
        {
            Received = null;
            _limits.Begin(ShortCommandBytes);
            await _client.DisconnectAsync(true, moment.Token);
        }
        catch (Exception)
        {
            // Everything was read already.
        }
        Drop();
    }

    /// <summary>
    /// The lowest UIDs of a set as MailKit writes it, such as 9:7,3,8:*. An
    /// extended search may list them in any order (RFC 4731) and more than
    /// once, and a few characters can stand for every possible UID, so the
    /// ranges are cut to the window before they are walked.
    /// </summary>
    private static List<uint> Lowest(
        string set,
        uint first,
        uint last,
        int count
    )
    {
        List<(long Low, long High)> ranges = [];
        foreach (
            string range in set.Split(
                ',',
                StringSplitOptions.RemoveEmptyEntries
            )
        )
        {
            long[] ends =
            [
                .. range
                    .Split(':')
                    .Select(end =>
                        end == "*"
                            ? uint.MaxValue
                            : long.Parse(end, CultureInfo.InvariantCulture)
                    ),
            ];
            long low = Math.Max(first, ends.Min());
            long high = Math.Min(last, ends.Max());
            if (low <= high)
            {
                ranges.Add((low, high));
            }
        }
        ranges.Sort();
        List<uint> found = [];
        long next = first;
        foreach ((long low, long high) in ranges)
        {
            next = Math.Max(next, low);
            while (next <= high && found.Count < count)
            {
                found.Add((uint)next++);
            }
        }
        return found;
    }

    private static UniqueIdSet Set(IEnumerable<uint> uids) =>
        new(uids.Select(uid => new UniqueId(uid)), SortOrder.Ascending);

    private async Task OpenAsync(
        ResolvedImapConnection connection,
        ImapMailboxReaderOptions options,
        CancellationToken cancellationToken
    )
    {
        bool encrypted =
            connection.Security != ImapSecurity.UnencryptedLoopback;
        var rule = new MailAddressRule(
            encrypted
                ? options.AllowAddress
                    ?? GuardedHttpClientFactory.IsPublicAddress
                : IPAddress.IsLoopback,
            options.Resolve
        );
        await RunAsync(
            async token =>
            {
                Socket socket = await rule.OpenAsync(
                    connection.Host,
                    connection.Port,
                    (int)_timeouts.Connect.TotalMilliseconds,
                    token
                );
                var stream = new LimitedImapStream(
                    new NetworkStream(socket, ownsSocket: true),
                    _limits
                );
                try
                {
                    // Never one of the options that may go on in plain text.
                    await _client.ConnectAsync(
                        stream,
                        connection.Host,
                        connection.Port,
                        connection.Security switch
                        {
                            ImapSecurity.Tls =>
                                SecureSocketOptions.SslOnConnect,
                            ImapSecurity.StartTls =>
                                SecureSocketOptions.StartTls,
                            _ => SecureSocketOptions.None,
                        },
                        token
                    );
                }
                catch (NotSupportedException)
                {
                    // No STARTTLS.
                    await stream.DisposeAsync();
                    throw new MailboxReadException(
                        MailFailure.InvalidConfiguration
                    )
                    {
                        Diagnostics = new(MailTransportCause.Configuration),
                    };
                }
                catch
                {
                    await stream.DisposeAsync();
                    throw;
                }
                return true;
            },
            ShortCommandBytes,
            cancellationToken
        );
        // A server that says who we are before the password was sent may show
        // the mailbox of anyone.
        if (_client.IsAuthenticated)
        {
            throw ImapFailures.Protocol();
        }
        // MailKit also asks for the namespaces and the special folders here.
        await RunAsync(
            async token =>
            {
                await SignInAsync(connection, token);
                return true;
            },
            CommandBytes,
            cancellationToken
        );
    }

    // One mechanism, once: MailKit alone would send a refused password again
    // under every other mechanism, which can lock the account.
    private Task SignInAsync(
        ResolvedImapConnection connection,
        CancellationToken cancellationToken
    )
    {
        HashSet<string> offered = _client.AuthenticationMechanisms;
        if (connection.AccessToken is { } token)
        {
            return _client.AuthenticateAsync(
                !offered.Contains("XOAUTH2") && offered.Contains("OAUTHBEARER")
                    ? new SaslMechanismOAuthBearer(
                        connection.UserName,
                        token.Reveal()
                    )
                    : new SaslMechanismOAuth2(
                        connection.UserName,
                        token.Reveal()
                    ),
                cancellationToken
            );
        }
        if (offered.Contains("PLAIN"))
        {
            return _client.AuthenticateAsync(
                new SaslMechanismPlain(
                    connection.UserName,
                    connection.Password!
                ),
                cancellationToken
            );
        }
        if (offered.Contains("LOGIN"))
        {
            return _client.AuthenticateAsync(
                new SaslMechanismLogin(
                    connection.UserName,
                    connection.Password!
                ),
                cancellationToken
            );
        }
        // Without a mechanism MailKit sends the LOGIN command.
        offered.Clear();
        return _client.AuthenticateAsync(
            connection.UserName,
            connection.Password!,
            cancellationToken
        );
    }

    private async Task<T> RunInFolderAsync<T>(
        Func<CancellationToken, Task<T>> command,
        CancellationToken cancellationToken,
        TimeSpan? stall = null,
        long? offset = null
    )
    {
        T result = await RunAsync(
            command,
            offset is null ? CommandBytes : RangeBytes + RangeOverhead,
            cancellationToken,
            stall,
            offset
        );
        // A server may number the folder again at any time, and the UIDs of
        // the answer could then be of either numbering.
        if (_folder!.UidValidity != Epoch)
        {
            Drop();
            throw new ImapFolderReplacedException();
        }
        return result;
    }

    private async Task<T> RunAsync<T>(
        Func<CancellationToken, Task<T>> command,
        long bytes,
        CancellationToken cancellationToken,
        TimeSpan? stall = null,
        long? offset = null
    )
    {
        if (_dropped)
        {
            throw ImapFailures.Protocol();
        }
        _limits.Begin(bytes, offset is { } start ? (start, RangeBytes) : null);
        using CancellationTokenSource? silence = stall is { } time
            ? new CancellationTokenSource(time, _clock)
            : null;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            silence?.Token ?? CancellationToken.None
        );
        Action? received = Received;
        if (silence is not null)
        {
            Received = () => silence.CancelAfter(stall!.Value);
        }
        try
        {
            return await command(linked.Token);
        }
        catch (Exception error)
        {
            Drop();
            // Our own tokens first: MailKit reports them in several ways.
            cancellationToken.ThrowIfCancellationRequested();
            throw silence is { IsCancellationRequested: true }
                ? ImapFailures.Timeout()
            : PassedLimit ? ImapFailures.Protocol()
            : ImapFailures.From(error);
        }
        finally
        {
            Received = received;
        }
    }

    private void Drop()
    {
        if (!_dropped)
        {
            _dropped = true;
            _client.Dispose();
        }
    }
}

/// <summary>
/// The times of one call, inside the 30 seconds of the caller. A message that
/// makes the server silent takes Stall and a new connection twice in the list,
/// which leaves more than 5 seconds for each of the three sign-ins, and three
/// times with its content, which leaves 3 seconds for each of the four.
/// </summary>
/// <param name="Connect">The resolution of the host, the address rule and the connection.</param>
/// <param name="Stall">A command about messages without a byte of the server.</param>
/// <param name="Soft">No new work begins after it when something is done, which is returned.</param>
/// <param name="Hard">The whole call but its goodbye.</param>
/// <param name="Goodbye">The answer to LOGOUT.</param>
internal sealed record ImapTimeouts(
    TimeSpan Connect,
    TimeSpan Stall,
    TimeSpan Soft,
    TimeSpan Hard,
    TimeSpan Goodbye
)
{
    public static readonly ImapTimeouts Default = new(
        TimeSpan.FromSeconds(10),
        TimeSpan.FromSeconds(5),
        TimeSpan.FromSeconds(22),
        TimeSpan.FromSeconds(27),
        TimeSpan.FromSeconds(1)
    );
}
