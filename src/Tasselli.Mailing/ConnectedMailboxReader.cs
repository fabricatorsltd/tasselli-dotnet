using System.Collections.Immutable;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>
/// Resolves the connection, applies every rule that does not depend on the
/// provider and hands over to its reader. What the reader returns is checked,
/// bounded and cleaned before the host sees it.
/// </summary>
internal sealed class ConnectedMailboxReader(
    IMailConnectionAuthority authority,
    IEnumerable<IMailboxProviderReader> readers,
    TimeProvider clock
) : IMailboxReader
{
    private readonly Dictionary<MailProvider, IMailboxProviderReader> _readers =
        readers.ToDictionary(reader => reader.Provider);

    public MailboxTimeouts Timeouts { get; init; } = MailboxTimeouts.Default;

    public async Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    ) =>
        await CallAsync<ImmutableArray<MailboxFolder>>(
            connectionId,
            databaseIndex,
            MailCapability.ListFolders,
            async (reader, connection, token) =>
            {
                ImmutableArray<MailboxFolder> folders =
                    await reader.ListFoldersAsync(connection, token);
                // An id with a control character could be EveryFolder, and
                // who chooses that folder would allow all of them.
                return folders.IsDefault
                    ? []
                    :
                    [
                        .. folders
                            .Where(folder => MailboxText.IsId(folder.Id))
                            .Select(folder =>
                                folder with
                                {
                                    Name = MailboxText.Line(folder.Name)!,
                                }
                            ),
                    ];
            },
            cancellationToken
        );

    public async Task<MailboxReadPage> ReadAsync(
        MailboxReadRequest request,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        if (
            request.PageSize is < 1 or > MailboxReadRequest.MaximumPageSize
            || !MailboxText.IsId(request.FolderId)
            || request is { Cursor: not null, ReceivedSince: not null }
        )
        {
            throw new ArgumentException("Invalid mailbox read request.");
        }
        return await CallAsync(
            request.ConnectionId,
            request.DatabaseIndex,
            MailCapability.Read,
            async (reader, connection, token) =>
            {
                MailboxReadState? saved = Position(request, connection);
                RequireFolder(connection, request.FolderId);
                DateTimeOffset? since = saved?.ReceivedSince
                    ?? request.ReceivedSince;
                MailboxProviderPage page = await reader.ReadAsync(
                    connection,
                    new(
                        request.FolderId,
                        saved?.Position,
                        since,
                        request.PageSize
                    ),
                    token
                );
                return Page(request, connection, since, page);
            },
            cancellationToken
        );
    }

    public async Task<MailboxContent?> GetContentAsync(
        string connectionId,
        short? databaseIndex,
        MailboxItemKey key,
        CancellationToken cancellationToken = default
    )
    {
        RequireShape(key);
        return await CallAsync(
            connectionId,
            databaseIndex,
            MailCapability.Read,
            async (reader, connection, token) =>
            {
                RequireKey(connection, key);
                MailboxProviderItem<MailboxContent>? item =
                    await reader.GetContentAsync(connection, key, token);
                return
                    item is not null
                    && MailboxAccess.MayRead(connection, item.FolderId)
                    ? MailboxCleaning.Clean(item.Value)
                    : null;
            },
            cancellationToken
        );
    }

    public async Task<MailboxDownload?> OpenAttachmentAsync(
        string connectionId,
        short? databaseIndex,
        MailboxItemKey key,
        string attachmentId,
        long maximumBytes,
        CancellationToken cancellationToken = default
    )
    {
        if (!MailboxText.IsId(attachmentId))
        {
            throw new ArgumentException("Invalid mailbox attachment id.");
        }
        return await OpenAsync(
            connectionId,
            databaseIndex,
            key,
            maximumBytes,
            (reader, connection, token) =>
                reader.OpenAttachmentAsync(
                    connection,
                    key,
                    attachmentId,
                    maximumBytes,
                    token
                ),
            cancellationToken
        );
    }

    public async Task<MailboxDownload?> OpenOriginalAsync(
        string connectionId,
        short? databaseIndex,
        MailboxItemKey key,
        long maximumBytes,
        CancellationToken cancellationToken = default
    ) =>
        await OpenAsync(
            connectionId,
            databaseIndex,
            key,
            maximumBytes,
            (reader, connection, token) =>
                reader.OpenOriginalAsync(connection, key, maximumBytes, token),
            cancellationToken
        );

    private async Task<MailboxDownload?> OpenAsync(
        string connectionId,
        short? databaseIndex,
        MailboxItemKey key,
        long maximumBytes,
        Func<
            IMailboxProviderReader,
            MailConnection,
            CancellationToken,
            Task<MailboxProviderItem<MailboxDownload>?>
        > open,
        CancellationToken cancellationToken
    )
    {
        RequireShape(key);
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumBytes, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            maximumBytes,
            MailboxDownload.MaximumBytes
        );
        return await CallAsync(
            connectionId,
            databaseIndex,
            MailCapability.Read,
            async (reader, connection, token) =>
            {
                RequireKey(connection, key);
                MailboxProviderItem<MailboxDownload>? item = await open(
                    reader,
                    connection,
                    token
                );
                if (item is null)
                {
                    return null;
                }
                if (!MailboxAccess.MayRead(connection, item.FolderId))
                {
                    await item.Value.DisposeAsync();
                    return null;
                }
                return new MailboxDownload(
                    new MailboxDownloadStream(
                        item.Value,
                        connection.Provider,
                        maximumBytes,
                        Timeouts,
                        clock
                    )
                );
            },
            cancellationToken
        );
    }

    private async Task<T> CallAsync<T>(
        string connectionId,
        short? databaseIndex,
        MailCapability capability,
        Func<
            IMailboxProviderReader,
            MailConnection,
            CancellationToken,
            Task<T>
        > call,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionId);
        if (connectionId.Length > 200 || connectionId.Any(char.IsControl))
        {
            throw new ArgumentException("Invalid connection selector.");
        }
        cancellationToken.ThrowIfCancellationRequested();
        MailProvider? provider = null;
        using var deadline = new CancellationTokenSource(Timeouts.Call, clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            deadline.Token
        );
        try
        {
            MailConnection connection = await ResolveAsync(
                connectionId,
                databaseIndex,
                capability,
                linked.Token
            );
            provider = connection.Provider;
            MailboxTelemetry.Called(connection.Provider);
            MailMessageComposer.RequireConnectionSnapshot(
                connection,
                connection.Provider,
                capability
            );
            if (!MailboxText.IsId(connection.MailboxId))
            {
                throw new MailboxReadException(
                    MailFailure.InvalidConfiguration
                );
            }
            return _readers.TryGetValue(
                connection.Provider,
                out IMailboxProviderReader? reader
            )
                ? await call(reader, connection, linked.Token)
                : throw new MailboxReadException(MailFailure.Unavailable);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
            when (MailboxFailures.From(error) is { } failure)
        {
            if (provider is { } known)
            {
                MailboxTelemetry.Failed(known, failure.Failure);
            }
            if (ReferenceEquals(error, failure))
            {
                throw;
            }
            throw failure;
        }
    }

    private async Task<MailConnection> ResolveAsync(
        string connectionId,
        short? databaseIndex,
        MailCapability capability,
        CancellationToken cancellationToken
    )
    {
        MailConnection? connection = await authority.ResolveAsync(
            connectionId,
            databaseIndex,
            capability,
            cancellationToken
        );
        if (connection is null || connection.Id != connectionId)
        {
            throw new MailboxReadException(MailFailure.Unavailable);
        }
        // The authority answered, but from another database: a host bug, not
        // an unknown id.
        return connection.DatabaseIndex == databaseIndex
            ? connection
            : throw new MailboxReadException(MailFailure.InvalidConfiguration);
    }

    private static MailboxReadState? Position(
        MailboxReadRequest request,
        MailConnection connection
    )
    {
        if (request.Cursor is not { } cursor)
        {
            return null;
        }
        // The whole scope is compared, so that a new part of it cannot be
        // forgotten here.
        return cursor == Cursor(request, connection, cursor.State)
            ? MailboxReadState.Parse(cursor.State)
            : throw new MailboxReadException(MailFailure.InvalidConfiguration);
    }

    private static MailboxReadCursor Cursor(
        MailboxReadRequest request,
        MailConnection connection,
        string state
    ) =>
        new(
            connection.Id,
            connection.DatabaseIndex,
            connection.Provider,
            connection.MailboxId,
            request.FolderId,
            state
        );

    private static MailboxReadPage Page(
        MailboxReadRequest request,
        MailConnection connection,
        DateTimeOffset? since,
        MailboxProviderPage page
    )
    {
        if (page.Restart is { } restart && request.Cursor is not null)
        {
            return new([], null, false) { Restart = restart };
        }
        if (
            page.Restart is not null
            || string.IsNullOrEmpty(page.State)
            || page.Messages.IsDefault
            || page.Messages.Any(message =>
                !IsOf(connection, message.Key)
                || message.Key.FolderId != request.FolderId
            )
        )
        {
            // A bug of the reader, which waiting does not fix.
            throw new MailboxReadException(MailFailure.InvalidConfiguration);
        }
        ImmutableArray<MailboxMessage> messages =
        [
            .. page
                .Messages
                // A message without a time stays: leaving it out would lose it.
                .Where(message =>
                    since is null
                    || message.ReceivedAt is null
                    || message.ReceivedAt >= since
                )
                .DistinctBy(message => message.Key.Identity)
                .Select(MailboxCleaning.Clean),
        ];
        // The bound belongs to the first round only.
        var state = new MailboxReadState(
            page.HasMore ? since : null,
            page.State
        );
        MailboxReadCursor next = Cursor(request, connection, state.Write());
        MailboxTelemetry.Listed(connection.Provider, messages.Length);
        return new(messages, next, page.HasMore);
    }

    private static void RequireShape(MailboxItemKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (
            !MailboxText.IsId(key.MailboxId)
            || !MailboxText.IsId(key.FolderId)
            || !MailboxText.IsId(key.ItemId)
            || key.Epoch is not null && !MailboxText.IsId(key.Epoch)
            || key.Account is not null && !MailboxText.IsId(key.Account)
        )
        {
            throw new ArgumentException("Invalid mailbox item key.");
        }
    }

    private static void RequireKey(
        MailConnection connection,
        MailboxItemKey key
    )
    {
        if (!IsOf(connection, key))
        {
            throw new MailboxReadException(MailFailure.InvalidConfiguration);
        }
        RequireFolder(connection, key.FolderId);
    }

    private static bool IsOf(MailConnection connection, MailboxItemKey key) =>
        key.Provider == connection.Provider
        && key.MailboxId == connection.MailboxId;

    private static void RequireFolder(
        MailConnection connection,
        string folderId
    )
    {
        if (!MailboxAccess.MayRead(connection, folderId))
        {
            throw new MailboxReadException(MailFailure.AccessDenied);
        }
    }
}
