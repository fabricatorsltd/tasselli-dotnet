using System.Collections.Immutable;
using System.Globalization;
using MailKit;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

/// <summary>
/// Reads the folders of an IMAP server. Everything the server sends is
/// hostile: ImapSession limits it, and this class keeps only what was asked
/// for.
/// </summary>
internal sealed class ImapMailboxReader(
    IImapConnectionSettingsSource settings,
    IMailConnectionAuthority authority,
    ImapConnectionPlaces places,
    IOptions<ImapMailboxReaderOptions> options,
    TimeProvider clock,
    IMailAccessTokenSource? tokens = null
) : IMailboxProviderReader
{
    // One command of the list, small enough for its limit of bytes.
    private const int ListedAtOnce = 50;

    // The first window of UIDs, and the largest one whose honest answer always
    // fits the limit of a command: 11 characters for each UID.
    private const long FirstWindow = 1000;
    private const long SafeWindow = 16_384;
    private const int WindowGrowth = 8;

    private readonly ImapMailboxReaderOptions _options = options.Value;
    private readonly ImapConnectionAccess _access = new(
        settings,
        authority,
        clock,
        tokens,
        options.Value
    );

    public MailProvider Provider => MailProvider.Imap;

    public Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    ) =>
        CallAsync(
            async token =>
            {
                using IDisposable place = await places.TakeAsync(
                    connection.Id,
                    connection.DatabaseIndex,
                    download: false,
                    token
                );
                ResolvedImapConnection profile = await _access.ResolveAsync(
                    connection,
                    MailCapability.ListFolders,
                    token
                );
                await using ImapSession session =
                    await ImapSession.ConnectAsync(
                        profile,
                        _options,
                        clock,
                        token
                    );
                return await session.ListFoldersAsync(token);
            },
            cancellationToken
        );

    public Task<MailboxProviderPage> ReadAsync(
        MailConnection connection,
        MailboxProviderRequest request,
        CancellationToken cancellationToken
    )
    {
        ImapPosition? saved = request.State is null
            ? null
            : ImapPosition.Parse(request.State);
        long started = clock.GetTimestamp();
        return CallAsync(
            async token =>
            {
                (ImapMailbox mailbox, string account) = await PrepareAsync(
                    connection,
                    request.FolderId,
                    download: false,
                    token
                );
                await using ImapMailbox _ = mailbox;
                if (saved is not null && saved.Account != account)
                {
                    return Restart(MailboxRestart.AccountChanged);
                }
                try
                {
                    await mailbox.OpenAsync(token);
                    if (saved is not null && saved.Epoch != mailbox.Epoch)
                    {
                        return Restart(MailboxRestart.FolderReplaced);
                    }
                    return await PageAsync(
                        mailbox,
                        new Page(connection, request, account, mailbox.Epoch),
                        saved,
                        started,
                        token,
                        cancellationToken
                    );
                }
                catch (ImapFolderReplacedException)
                {
                    // Without a position there is nothing to restart, and the
                    // next call begins in the new numbering.
                    return saved is null
                        ? throw ImapFailures.Protocol()
                        : Restart(MailboxRestart.FolderReplaced);
                }
            },
            cancellationToken
        );
    }

    public Task<MailboxProviderItem<MailboxContent>?> GetContentAsync(
        MailConnection connection,
        MailboxItemKey key,
        CancellationToken cancellationToken
    )
    {
        long started = clock.GetTimestamp();
        return CallAsync(
            token =>
                WithMessageAsync(
                    connection,
                    key,
                    download: false,
                    async (mailbox, uid) =>
                    {
                        await using ImapMailbox _ = mailbox;
                        MailboxContent content = await ContentAsync(
                            mailbox,
                            uid,
                            started,
                            token,
                            cancellationToken
                        );
                        return new MailboxProviderItem<MailboxContent>(
                            content,
                            key.FolderId
                        );
                    },
                    token
                ),
            cancellationToken
        );
    }

    public Task<MailboxProviderItem<MailboxDownload>?> OpenAttachmentAsync(
        MailConnection connection,
        MailboxItemKey key,
        string attachmentId,
        long maximumBytes,
        CancellationToken cancellationToken
    ) =>
        !ImapStructure.IsNumber(attachmentId)
            ? Task.FromResult<MailboxProviderItem<MailboxDownload>?>(null)
            : CallAsync(
                token =>
                    WithMessageAsync(
                        connection,
                        key,
                        download: true,
                        async (mailbox, uid) =>
                        {
                            BodyPart root =
                                await mailbox.Session.StructureAsync(uid, token)
                                ?? throw ImapFailures.Protocol();
                            ImapPart? part = ImapStructure
                                .Read(root)
                                .Files.FirstOrDefault(file =>
                                    file.Number == attachmentId
                                );
                            return part is null
                                ? null
                                : await DownloadAsync(
                                    mailbox,
                                    key,
                                    uid,
                                    part.Number,
                                    new(
                                        part.Body.ContentTransferEncoding,
                                        part.Body.Octets
                                    ),
                                    maximumBytes,
                                    token
                                );
                        },
                        token
                    ),
                cancellationToken
            );

    public Task<MailboxProviderItem<MailboxDownload>?> OpenOriginalAsync(
        MailConnection connection,
        MailboxItemKey key,
        long maximumBytes,
        CancellationToken cancellationToken
    ) =>
        CallAsync(
            token =>
                WithMessageAsync(
                    connection,
                    key,
                    download: true,
                    (mailbox, uid) =>
                        DownloadAsync(
                            mailbox,
                            key,
                            uid,
                            null,
                            // Only an empty range is the end of it.
                            new(null, long.MaxValue),
                            maximumBytes,
                            token
                        ),
                    token
                ),
            cancellationToken
        );

    private static MailboxProviderPage Restart(MailboxRestart reason) =>
        new([], null, false) { Restart = reason };

    // Ends before the caller's own deadline, so that a page can still return
    // what it has.
    private async Task<T> CallAsync<T>(
        Func<CancellationToken, Task<T>> call,
        CancellationToken cancellationToken
    )
    {
        using var deadline = new CancellationTokenSource(
            _options.Timeouts.Hard,
            clock
        );
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            deadline.Token
        );
        try
        {
            return await call(linked.Token);
        }
        catch (OperationCanceledException)
            when (deadline.IsCancellationRequested
                && !cancellationToken.IsCancellationRequested
            )
        {
            throw ImapFailures.Timeout();
        }
    }

    private bool IsLate(long started) =>
        clock.GetElapsedTime(started) >= _options.Timeouts.Soft;

    /// <summary>
    /// A folder that is not open yet. The place comes first: the authority's
    /// answer would be old after a wait for one.
    /// </summary>
    private async Task<(ImapMailbox Mailbox, string Account)> PrepareAsync(
        MailConnection connection,
        string folderId,
        bool download,
        CancellationToken cancellationToken
    )
    {
#pragma warning disable CA2000 // The mailbox owns the place.
        IDisposable place = await places.TakeAsync(
            connection.Id,
            connection.DatabaseIndex,
            download,
            cancellationToken
        );
#pragma warning restore CA2000
        try
        {
            ResolvedImapConnection profile = await _access.ResolveAsync(
                connection,
                MailCapability.Read,
                cancellationToken
            );
            bool first = true;
            return (
                new(
                    place,
                    async token =>
                    {
                        if (!first)
                        {
                            await authority.EnsureCurrentAsync(
                                connection,
                                MailCapability.Read,
                                token
                            );
                        }
                        first = false;
                        return await ImapSession.ConnectAsync(
                            profile,
                            _options,
                            clock,
                            token
                        );
                    },
                    folderId
                ),
                profile.Account
            );
        }
        catch
        {
            place.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Runs with the message of the key, or gives null when it is gone. The
    /// server is asked for the message alone first, so that what fails later
    /// is never taken for a message that is gone. The result owns the mailbox
    /// unless it is null.
    /// </summary>
    private async Task<T?> WithMessageAsync<T>(
        MailConnection connection,
        MailboxItemKey key,
        bool download,
        Func<ImapMailbox, uint, Task<T?>> run,
        CancellationToken cancellationToken
    )
        where T : class
    {
        (ImapMailbox mailbox, string account) = await PrepareAsync(
            connection,
            key.FolderId,
            download,
            cancellationToken
        );
        T? result = null;
        try
        {
            if (key.Account != account)
            {
                throw new MailboxReadException(
                    MailFailure.InvalidConfiguration
                );
            }
            if (ImapPosition.Number(key.ItemId) is { } uid and > 0)
            {
                await mailbox.OpenAsync(cancellationToken);
                if (
                    ImapPosition.Number(key.Epoch) == mailbox.Epoch
                    && await mailbox.Session.RemainingAsync(
                        [uid],
                        cancellationToken
                    )
                        is { Count: 1 }
                )
                {
                    result = await run(mailbox, uid);
                }
            }
        }
        catch (ImapFolderReplacedException)
        {
            // The next read reports it.
        }
        finally
        {
            if (result is null)
            {
                await mailbox.DisposeAsync();
            }
        }
        return result;
    }

    private async Task<MailboxProviderPage> PageAsync(
        ImapMailbox mailbox,
        Page page,
        ImapPosition? saved,
        long started,
        CancellationToken deadline,
        CancellationToken cancellationToken
    )
    {
        uint start = saved?.Done ?? 0;
        uint last = saved?.Last ?? 0;
        if (start == last)
        {
            // A new round, up to the last message there is now.
            last = Math.Max(
                start,
                await mailbox.Session.LastUidAsync(deadline)
            );
        }
        page.Start = page.Done = start;
        long window = FirstWindow;
        long widest = uint.MaxValue;
        try
        {
            // A call that began late goes on while it has nothing to show: it
            // moves the position or fails, and never asks for the same again.
            while (
                page.Done < last
                && page.Messages.Count < page.Request.PageSize
                && (page.Done == start || !IsLate(started))
            )
            {
                uint first = page.Done + 1;
                uint end = (uint)Math.Min(last, first + window - 1);
                int room = page.Request.PageSize - page.Messages.Count;
                List<uint> found;
                try
                {
                    found = await mailbox.Session.SearchAsync(
                        first,
                        end,
                        page.Request.ReceivedSince,
                        room + 1,
                        deadline
                    );
                }
                catch (MailboxReadException)
                    when (mailbox.Session.PassedLimit && window > SafeWindow)
                {
                    // Many messages after a large gap.
                    await mailbox.ReconnectAsync(deadline);
                    window = FirstWindow;
                    widest = SafeWindow;
                    continue;
                }
                if (found.Count > room)
                {
                    found.RemoveAt(room);
                    end = found[^1];
                }
                else if (found.Count == 0)
                {
                    window = Math.Min(widest, window * WindowGrowth);
                }
                foreach (uint[] uids in found.Chunk(ListedAtOnce))
                {
                    if (
                        !await ListAsync(mailbox, page, uids, started, deadline)
                    )
                    {
                        return page.ToPage(last);
                    }
                }
                page.Done = end;
            }
        }
        catch (Exception error)
            when (error is MailboxReadException or OperationCanceledException
                && page.Done > start
                && !cancellationToken.IsCancellationRequested
            )
        {
            // The next call goes on from here, and reports what is still
            // wrong then.
        }
        return page.ToPage(last);
    }

    /// <summary>
    /// Adds these messages to the page. When the command breaks, the ones that
    /// had arrived stay and the others are asked for alone. False when the page
    /// has to end before all of them were done.
    /// </summary>
    private async Task<bool> ListAsync(
        ImapMailbox mailbox,
        Page page,
        uint[] uids,
        long started,
        CancellationToken cancellationToken
    )
    {
        Dictionary<uint, IMessageSummary> listed = [];
        HashSet<uint> withheld = [];
        bool broken = false;
        try
        {
            await mailbox.Session.ListAsync(uids, listed, cancellationToken);
            withheld = await WithheldAsync(
                mailbox,
                uids,
                listed,
                cancellationToken
            );
        }
        catch (MailboxReadException)
            when (!cancellationToken.IsCancellationRequested)
        {
            page.AddFirst(uids, listed);
            await mailbox.ReconnectAsync(cancellationToken);
            broken = true;
        }
        catch (Exception) when (cancellationToken.IsCancellationRequested)
        {
            page.AddFirst(uids, listed);
            throw;
        }
        // The command that broke was an attempt for the first message it did
        // not bring.
        int attempts = 1;
        foreach (uint uid in uids.Where(uid => uid > page.Done))
        {
            if (listed.TryGetValue(uid, out IMessageSummary? message))
            {
                page.Add(uid, message);
            }
            else if (broken)
            {
                if (
                    page.Done > page.Start
                    && (
                        mailbox.Reconnections
                            >= ImapMailbox.MaximumReconnections
                        || IsLate(started)
                    )
                )
                {
                    return false;
                }
                await ListAloneAsync(
                    mailbox,
                    page,
                    uid,
                    attempts,
                    cancellationToken
                );
                attempts = 2;
            }
            else if (withheld.Contains(uid))
            {
                page.Add(uid, null);
            }
            page.Done = uid;
        }
        return true;
    }

    private static async Task ListAloneAsync(
        ImapMailbox mailbox,
        Page page,
        uint uid,
        int attempts,
        CancellationToken cancellationToken
    )
    {
        Dictionary<uint, IMessageSummary> listed = [];
        (bool answered, HashSet<uint>? withheld) = await mailbox.TryAsync(
            async session =>
            {
                await session.ListAsync([uid], listed, cancellationToken);
                return await WithheldAsync(
                    mailbox,
                    [uid],
                    listed,
                    cancellationToken
                );
            },
            attempts,
            cancellationToken
        );
        if (listed.TryGetValue(uid, out IMessageSummary? message))
        {
            page.Add(uid, message);
        }
        else if (!answered || withheld!.Contains(uid))
        {
            page.Add(uid, null);
        }
    }

    /// <summary>
    /// The messages the server left out of the list although they are still
    /// there. One that was deleted in the meantime is not among them.
    /// </summary>
    private static async Task<HashSet<uint>> WithheldAsync(
        ImapMailbox mailbox,
        uint[] uids,
        Dictionary<uint, IMessageSummary> listed,
        CancellationToken cancellationToken
    )
    {
        uint[] missing = [.. uids.Where(uid => !listed.ContainsKey(uid))];
        return missing.Length == 0
            ? []
            : await mailbox.Session.RemainingAsync(missing, cancellationToken);
    }

    // After one question without an answer the others get a single attempt,
    // and a message that broke so many connections is not asked about again.
    // Its answers would take longer than the call has, at every import.
    private static Task<(bool Answered, T? Answer)> AskAsync<T>(
        ImapMailbox mailbox,
        Func<ImapSession, Task<T>> question,
        CancellationToken cancellationToken
    ) =>
        mailbox.Reconnections >= ImapMailbox.MaximumReconnections
            ? Task.FromResult<(bool, T?)>((false, default))
            : mailbox.TryAsync(
                question,
                mailbox.GaveUp ? 1 : 2,
                cancellationToken
            );

    private async Task<MailboxContent> ContentAsync(
        ImapMailbox mailbox,
        uint uid,
        long started,
        CancellationToken deadline,
        CancellationToken cancellationToken
    )
    {
        // The headers first: they can be read of almost any message.
        (_, byte[]? bytes) = await AskAsync(
            mailbox,
            session =>
                session.RangeAsync(
                    uid,
                    "HEADER",
                    0,
                    _options.Timeouts.Stall,
                    deadline
                ),
            deadline
        );
        HeaderList? headers = bytes is null
            ? null
            : await ImapHeaders.ParseAsync(bytes, deadline);
        bool whole = headers is not null && ImapHeaders.IsWhole(bytes);
        (_, BodyPart? root) = await AskAsync(
            mailbox,
            session => session.StructureAsync(uid, deadline),
            deadline
        );
        ImapStructure? parts = root is null ? null : ImapStructure.Read(root);
        MailboxBody? text = await BodyAsync(parts?.Text, null);
        MailboxBody? html = await BodyAsync(parts?.Html, text);
        headers ??= [];
        return new(
            ImapHeaders.Addresses(headers, HeaderId.To),
            ImapHeaders.Addresses(headers, HeaderId.Cc),
            ImapHeaders.Addresses(headers, HeaderId.ReplyTo),
            text,
            html,
            parts is null
                ? []
                : [.. parts.Files.Select(ImapStructure.Describe)],
            parts is { Complete: false },
            MailboxHeaders.Read(
                headers.Select(header =>
                    KeyValuePair.Create(header.Field, header.Value)
                ),
                whole
            ),
            !whole || parts is not { Complete: true }
        );

        async Task<MailboxBody?> BodyAsync(ImapPart? part, MailboxBody? other)
        {
            if (part is null)
            {
                return null;
            }
            (MailboxBody? body, bool complete) = await ReadBodyAsync(
                mailbox,
                uid,
                part,
                other is not null,
                started,
                deadline,
                cancellationToken
            );
            whole &= complete;
            return body;
        }
    }

    /// <summary>
    /// A decoded body, read no further than its limit. When the rest cannot be
    /// read, or not in time, what came is returned as cut and not complete. A
    /// deadline before its first byte is a failure of the call, unless another
    /// body was read.
    /// </summary>
    private async Task<(MailboxBody? Body, bool Complete)> ReadBodyAsync(
        ImapMailbox mailbox,
        uint uid,
        ImapPart part,
        bool other,
        long started,
        CancellationToken deadline,
        CancellationToken cancellationToken
    )
    {
        var section = new ImapSection(
            part.Body.ContentTransferEncoding,
            part.Body.Octets
        );
        var text = new ImapBodyText(part.Body.ContentType.Charset);
        while (!section.Ended && !text.IsFull(section))
        {
            byte[]? range = null;
            cancellationToken.ThrowIfCancellationRequested();
            // The other body can have used up the time, and the connection.
            if (
                section.Offset == 0
                    ? !other || !deadline.IsCancellationRequested
                    : !IsLate(started)
            )
            {
                try
                {
                    (_, range) = await AskAsync(
                        mailbox,
                        session =>
                            session.RangeAsync(
                                uid,
                                part.Number,
                                section.Offset,
                                _options.Timeouts.Stall,
                                deadline
                            ),
                        deadline
                    );
                }
                catch (OperationCanceledException)
                    when ((other || section.Offset > 0)
                        && !cancellationToken.IsCancellationRequested
                    )
                {
                    // A large body on a slow line, which would not come any
                    // faster the next time.
                }
            }
            if (range is null)
            {
                return (
                    section.Offset == 0 ? null : text.ToBody(complete: false),
                    false
                );
            }
            text.Append(section.Take(range).Span, section.Ended);
        }
        return (text.ToBody(section.Ended), true);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The download owns the stream and the caller disposes it."
    )]
    private static async Task<MailboxProviderItem<MailboxDownload>?> DownloadAsync(
        ImapMailbox mailbox,
        MailboxItemKey key,
        uint uid,
        string? number,
        ImapSection section,
        long maximumBytes,
        CancellationToken cancellationToken
    )
    {
        var stream = new ImapDownloadStream(
            mailbox,
            uid,
            number,
            section,
            maximumBytes
        );
        // The first bytes now, so that a server without them fails the call
        // and not the first read.
        await stream.BeginAsync(cancellationToken);
        return new(new(stream), key.FolderId);
    }

    /// <summary>The page while it is filled.</summary>
    private sealed class Page(
        MailConnection connection,
        MailboxProviderRequest request,
        string account,
        uint epoch
    )
    {
        // The first year of a mail server. MailKit gives the year 1 for a
        // date it cannot read.
        private const int FirstYear = 1970;

        private readonly string _epoch = Text(epoch);

        public MailboxProviderRequest Request => request;
        public List<MailboxMessage> Messages { get; } = [];

        /// <summary>The highest UID that was done before this call.</summary>
        public uint Start { get; set; }

        /// <summary>The highest UID that is done.</summary>
        public uint Done { get; set; }

        public void Add(uint uid, IMessageSummary? message)
        {
            var key = new MailboxItemKey(
                MailProvider.Imap,
                connection.MailboxId,
                request.FolderId,
                Text(uid),
                _epoch,
                account
            );
            DateTimeOffset? receivedAt = message?.InternalDate
                is { Year: >= FirstYear } received
                ? received
                : null;
            // MailKit gives no header at all when one of them is too long.
            if (message?.Headers is not { Count: > 0 } headers)
            {
                Messages.Add(
                    new(key, null, null, null, receivedAt, null, true)
                );
                return;
            }
            string? id = headers[HeaderId.MessageId];
            Messages.Add(
                new(
                    key,
                    id is null
                        ? null
                        : MailboxText.MessageIds(id).FirstOrDefault() ?? id,
                    ImapHeaders.Text(headers, HeaderId.Subject),
                    ImapHeaders
                        .Addresses(headers, HeaderId.From)
                        .FirstOrDefault(),
                    receivedAt,
                    ImapHeaders.HasAttachments(headers),
                    false
                )
            );
        }

        /// <summary>
        /// Takes the messages before the first one that is missing. They are
        /// done whatever happens to the connection next, or a slow server
        /// would be asked for them again at every call.
        /// </summary>
        public void AddFirst(
            uint[] uids,
            Dictionary<uint, IMessageSummary> listed
        )
        {
            foreach (uint uid in uids.TakeWhile(listed.ContainsKey))
            {
                Add(uid, listed[uid]);
                Done = uid;
            }
        }

        public MailboxProviderPage ToPage(uint last) =>
            new(
                [.. Messages],
                new ImapPosition(account, epoch, Done, last).Write(),
                Done < last
            );

        private static string Text(uint number) =>
            number.ToString(CultureInfo.InvariantCulture);
    }
}
