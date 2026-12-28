using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>
/// Reads the folders of a Microsoft 365 mailbox through Graph. Every request
/// is a GET, so nothing in the mailbox changes.
/// </summary>
internal sealed class GraphMailboxReader(
    GraphMailboxClient client,
    IMailConnectionAuthority authority,
    IMailAccessTokenSource tokens,
    TimeProvider clock
) : IMailboxProviderReader
{
    // Bounds on what a server can make one call do.
    private const int MaximumFolderPages = 100;
    private const int MaximumFolderDepth = 32;
    private const int FoldersAtOnce = 200;

    public MailProvider Provider => MailProvider.MicrosoftGraph;

    public GraphMailboxTimes Times { get; init; } = GraphMailboxTimes.Default;

    public async Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        Session session = await OpenSessionAsync(
            connection,
            MailCapability.ListFolders,
            cancellationToken
        );
        Dictionary<string, (string Name, string? Parent)> folders = [];
        string path = "mailFolders/delta?$select=id,displayName,parentFolderId";
        for (int page = 0; page < MaximumFolderPages; page++)
        {
            using JsonDocument answer = await session.JsonAsync(
                path,
                FoldersAtOnce,
                cancellationToken
            ) ?? throw Protocol();
            foreach (JsonElement folder in Values(answer))
            {
                if (
                    folder.ValueKind == JsonValueKind.Object
                    && !folder.TryGetProperty("@removed", out _)
                    && GraphMailboxJson.TextOrNull(folder, "id") is { } id
                )
                {
                    folders[id] = (
                        GraphMailboxJson.TextOrNull(folder, "displayName")
                            ?? id,
                        GraphMailboxJson.TextOrNull(folder, "parentFolderId")
                    );
                }
            }
            (GraphMailboxPosition next, bool more) = Link(answer);
            if (!more)
            {
                return
                [
                    .. folders.Keys.Select(id => new MailboxFolder(
                        id,
                        FullName(folders, id)
                    )),
                ];
            }
            path = "mailFolders/delta?" + next.Query;
        }
        throw Protocol();
    }

    public async Task<MailboxProviderPage> ReadAsync(
        MailConnection connection,
        MailboxProviderRequest request,
        CancellationToken cancellationToken
    )
    {
        GraphMailboxPosition? saved = null;
        if (request.State is not null)
        {
            saved = GraphMailboxPosition.Parse(request.State);
            if (saved is null)
            {
                return Expired();
            }
        }
        if (!IsPathId(request.FolderId))
        {
            throw new MailboxReadException(MailFailure.InvalidConfiguration);
        }
        Session session = await OpenSessionAsync(
            connection,
            MailCapability.Read,
            cancellationToken
        );
        string folder = "mailFolders/" + Uri.EscapeDataString(request.FolderId);
        if (saved is null)
        {
            await RequireOwnIdAsync(
                session,
                folder,
                request.FolderId,
                cancellationToken
            );
        }
        string path =
            folder
            + "/messages/delta?"
            + (
                saved?.Query
                ?? "changeType=created&$select=" + GraphMailboxJson.Select
            );
        try
        {
            using JsonDocument answer = await PageAsync(
                session,
                path,
                request.PageSize,
                cancellationToken
            );
            ImmutableArray<MailboxMessage> messages =
            [
                .. Values(answer)
                    .Select(entry =>
                        GraphMailboxJson.Entry(
                            entry,
                            connection,
                            request.FolderId
                        )
                    )
                    .OfType<MailboxMessage>(),
            ];
            // Such a message could never be opened and would look deleted.
            if (messages.Any(message => !IsPathId(message.Key.ItemId)))
            {
                throw Protocol();
            }
            (GraphMailboxPosition next, bool more) = Link(answer);
            return new(messages, next.Write(), more);
        }
        catch (MailSubmissionException error)
            when (saved is not null && IsClientError(error))
        {
            return Expired();
        }
    }

    public async Task<MailboxProviderItem<MailboxContent>?> GetContentAsync(
        MailConnection connection,
        MailboxItemKey key,
        CancellationToken cancellationToken
    )
    {
        if (!IsPathId(key.ItemId))
        {
            return null;
        }
        long started = clock.GetTimestamp();
        Session session = await OpenSessionAsync(
            connection,
            MailCapability.Read,
            cancellationToken
        );
        string message = MessagePath(key.ItemId);
        JsonDocument? answer;
        bool reduced;
        try
        {
            (answer, reduced) = await MessageAsync(
                session,
                message,
                key.FolderId,
                Times.Message - clock.GetElapsedTime(started),
                cancellationToken
            );
        }
        catch (MailSubmissionException error) when (IsMissing(error))
        {
            return null;
        }
        using (answer)
        {
            // Without its folder nothing of the message can be returned.
            if (
                answer is null
                || GraphMailboxJson.TextOrNull(
                    answer.RootElement,
                    "parentFolderId"
                )
                    is not { } folderId
            )
            {
                return new(Nothing(), key.FolderId);
            }
            if (!MailboxAccess.MayRead(connection, folderId))
            {
                return null;
            }
            JsonElement root = answer.RootElement;
            bool incomplete = reduced;
            GraphMailboxJson.Body(
                root,
                out MailboxBody? text,
                out MailboxBody? html,
                ref incomplete
            );
            var content = new MailboxContent(
                GraphMailboxJson.Lines(root, "toRecipients", ref incomplete),
                GraphMailboxJson.Lines(root, "ccRecipients", ref incomplete),
                GraphMailboxJson.Lines(root, "replyTo", ref incomplete),
                text,
                html,
                [],
                false,
                GraphMailboxJson.Headers(root, !reduced, ref incomplete),
                incomplete
            );
            return new(
                await WithAttachmentsAsync(
                    session,
                    message,
                    content,
                    Times.Files - clock.GetElapsedTime(started),
                    cancellationToken
                ),
                folderId
            );
        }
    }

    public async Task<MailboxProviderItem<MailboxDownload>?> OpenAttachmentAsync(
        MailConnection connection,
        MailboxItemKey key,
        string attachmentId,
        long maximumBytes,
        CancellationToken cancellationToken
    )
    {
        if (!IsPathId(key.ItemId) || !IsPathId(attachmentId))
        {
            return null;
        }
        Session session = await OpenSessionAsync(
            connection,
            MailCapability.Read,
            cancellationToken
        );
        string message = MessagePath(key.ItemId);
        string attachment =
            message + "/attachments/" + Uri.EscapeDataString(attachmentId);
        try
        {
            // Without a selection the answer would hold the file itself.
            using JsonDocument answer = await session.JsonAsync(
                attachment + "?$select=id",
                null,
                cancellationToken
            ) ?? throw Protocol();
            string type = GraphMailboxJson.TextOrNull(
                answer.RootElement,
                "@odata.type"
            ) ?? throw Protocol();
            // A link has no bytes here, and its address stays on the server.
            return type == "#microsoft.graph.referenceAttachment"
                ? null
                : await DownloadAsync(
                    session,
                    connection,
                    message,
                    attachment + "/$value",
                    cancellationToken
                );
        }
        catch (MailSubmissionException error) when (IsMissing(error))
        {
            return null;
        }
    }

    public async Task<MailboxProviderItem<MailboxDownload>?> OpenOriginalAsync(
        MailConnection connection,
        MailboxItemKey key,
        long maximumBytes,
        CancellationToken cancellationToken
    )
    {
        if (!IsPathId(key.ItemId))
        {
            return null;
        }
        Session session = await OpenSessionAsync(
            connection,
            MailCapability.Read,
            cancellationToken
        );
        string message = MessagePath(key.ItemId);
        try
        {
            return await DownloadAsync(
                session,
                connection,
                message,
                message + "/$value",
                cancellationToken
            );
        }
        catch (MailSubmissionException error) when (IsMissing(error))
        {
            return null;
        }
    }

    private async Task<Session> OpenSessionAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    )
    {
        if (
            connection.Authentication
                is not (
                    MailAuthentication.DelegatedOAuth
                    or MailAuthentication.ApplicationOAuth
                )
            || !GraphSendMail.IsMailboxId(connection.MailboxId)
        )
        {
            throw new MailboxReadException(MailFailure.InvalidConfiguration);
        }
        MailAccessToken token = await MailboxAccess.AuthorizeAsync(
            authority,
            connection,
            Provider,
            capability,
            async cancellation =>
            {
                // Not one that ended: sending goes on, and a person who
                // connects the mailbox again can add reading.
                if (
                    await tokens.AllowsAsync(
                        connection,
                        capability,
                        cancellation
                    ) == false
                )
                {
                    throw new MailboxReadException(
                        MailFailure.AuthenticationRequired
                    );
                }
                MailAccessToken access = await tokens.GetAsync(
                    connection,
                    MailTokenAudience.MicrosoftGraph,
                    cancellation
                );
                // The consent can have changed since the question above.
                MailMessageComposer.RequireConsent(access, capability);
                MailMessageComposer.RequireToken(
                    access,
                    connection,
                    MailTokenAudience.MicrosoftGraph,
                    clock.GetUtcNow()
                );
                return access;
            },
            cancellationToken
        );
        return new(
            client,
            tokens,
            clock,
            token,
            "users/" + Uri.EscapeDataString(connection.MailboxId) + "/"
        );
    }

    // A well-known name such as inbox answers like the folder, but no message
    // would name it as its parent, and every one would look moved away.
    private static async Task RequireOwnIdAsync(
        Session session,
        string folder,
        string folderId,
        CancellationToken cancellationToken
    )
    {
        try
        {
            using JsonDocument answer = await session.JsonAsync(
                folder + "?$select=id",
                null,
                cancellationToken
            ) ?? throw Protocol();
            if (
                GraphMailboxJson.TextOrNull(answer.RootElement, "id")
                != folderId
            )
            {
                throw new MailboxReadException(
                    MailFailure.InvalidConfiguration
                );
            }
        }
        catch (MailSubmissionException error) when (IsMissing(error))
        {
            throw new MailboxReadException(MailFailure.InvalidConfiguration);
        }
    }

    // A smaller page is a new request with the same token. One entry at a
    // time, the folder moves on past what did not fit or failed at once.
    private static async Task<JsonDocument> PageAsync(
        Session session,
        string path,
        int pageSize,
        CancellationToken cancellationToken
    )
    {
        try
        {
            if (
                await session.JsonAsync(path, pageSize, cancellationToken) is
                { } page
            )
            {
                return page;
            }
        }
        catch (MailSubmissionException error)
            when (error.StatusCode >= 500 && IsAboutItem(error)) { }
        return await session.JsonAsync(path, 1, cancellationToken)
            ?? throw Protocol();
    }

    /// <summary>
    /// The message, or without its body and headers when those are too large,
    /// too slow or fail twice. Null when it fails without them too, while the
    /// server still answers for its folder: then it is the message.
    /// </summary>
    private static async Task<(
        JsonDocument? Answer,
        bool Reduced
    )> MessageAsync(
        Session session,
        string message,
        string folderId,
        TimeSpan time,
        CancellationToken cancellationToken
    )
    {
        const string fields =
            "?$select=parentFolderId,toRecipients,ccRecipients,replyTo";
        using (CancellationTokenSource limit = Within(time, cancellationToken))
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    JsonDocument? whole = await session.JsonAsync(
                        message + fields + ",body,internetMessageHeaders",
                        null,
                        limit.Token
                    );
                    if (whole is not null)
                    {
                        return (whole, false);
                    }
                    break;
                }
                catch (MailSubmissionException error) when (IsAboutItem(error))
                { }
                catch (OperationCanceledException)
                    when (!cancellationToken.IsCancellationRequested)
                {
                    break;
                }
            }
        }
        try
        {
            return (
                await session.JsonAsync(
                    message + fields,
                    null,
                    cancellationToken
                ),
                true
            );
        }
        catch (MailSubmissionException error) when (IsAboutItem(error))
        {
            using JsonDocument? folder = await session.JsonAsync(
                "mailFolders/" + Uri.EscapeDataString(folderId) + "?$select=id",
                null,
                cancellationToken
            );
            return (null, true);
        }
    }

    private static async Task<MailboxContent> WithAttachmentsAsync(
        Session session,
        string message,
        MailboxContent content,
        TimeSpan time,
        CancellationToken cancellationToken
    )
    {
        using CancellationTokenSource limit = Within(time, cancellationToken);
        const string query =
            "$select=id,name,contentType,size,isInline,microsoft.graph.fileAttachment/contentId"
            + "&$expand=microsoft.graph.itemAttachment/item($select=id)";
        List<MailboxAttachment> attachments = [];
        bool truncated = false;
        bool incomplete = content.Incomplete;
        string? next = query;
        int seen = 0;
        try
        {
            while (next is not null)
            {
                using JsonDocument? answer = await TwiceAsync(
                    session,
                    message + "/attachments?" + next,
                    limit.Token
                );
                if (
                    answer is null
                    || GraphMailboxJson.Member(answer.RootElement, "value")
                        is not { ValueKind: JsonValueKind.Array } values
                )
                {
                    incomplete = true;
                    break;
                }
                seen += values.GetArrayLength();
                foreach (JsonElement entry in values.EnumerateArray())
                {
                    if (
                        GraphMailboxJson.Attachment(entry, ref incomplete) is
                        { } attachment
                    )
                    {
                        attachments.Add(attachment);
                    }
                }
                next = null;
                if (
                    !answer.RootElement.TryGetProperty("@odata.nextLink", out _)
                )
                {
                    break;
                }
                // Only the query of the link is used, on the same path. A page
                // that brought nothing ends the list.
                if (
                    values.GetArrayLength() > 0
                    && seen <= MailboxAttachment.MaximumCount
                    && Uri.TryCreate(
                        GraphMailboxJson.TextOrNull(
                            answer.RootElement,
                            "@odata.nextLink"
                        ),
                        UriKind.Absolute,
                        out Uri? link
                    )
                    && link.Query.Length is > 1 and <= 32_000
                )
                {
                    next = link.Query[1..];
                }
                else
                {
                    truncated = true;
                }
            }
        }
        // Throttling or a refusal must not leave a message stored without its
        // files for good.
        catch (MailSubmissionException error)
            when (IsAboutItem(error) || IsMissing(error))
        {
            incomplete = true;
        }
        // The body has arrived, and a slow line is no faster the next time.
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            incomplete = true;
        }
        return content with
        {
            Attachments = [.. attachments.Take(MailboxAttachment.MaximumCount)],
            AttachmentsTruncated =
                truncated || attachments.Count > MailboxAttachment.MaximumCount,
            Incomplete = incomplete,
        };
    }

    private static async Task<JsonDocument?> TwiceAsync(
        Session session,
        string path,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await session.JsonAsync(path, null, cancellationToken);
        }
        catch (MailSubmissionException error) when (IsAboutItem(error))
        {
            return await session.JsonAsync(path, null, cancellationToken);
        }
    }

    private static CancellationTokenSource Within(
        TimeSpan time,
        CancellationToken cancellationToken
    )
    {
        var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limit.CancelAfter(time > TimeSpan.Zero ? time : TimeSpan.Zero);
        return limit;
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The download owns the response and the caller disposes it."
    )]
    private static async Task<MailboxProviderItem<MailboxDownload>?> DownloadAsync(
        Session session,
        MailConnection connection,
        string message,
        string bytes,
        CancellationToken cancellationToken
    )
    {
        // Right before the bytes: a folder in the path would protect nothing.
        using JsonDocument answer = await session.JsonAsync(
            message + "?$select=parentFolderId",
            null,
            cancellationToken
        ) ?? throw Protocol();
        string folderId = GraphMailboxJson.TextOrNull(
            answer.RootElement,
            "parentFolderId"
        ) ?? throw Protocol();
        if (!MailboxAccess.MayRead(connection, folderId))
        {
            return null;
        }
        HttpResponseMessage response = await session.GetAsync(
            bytes,
            null,
            cancellationToken
        );
        try
        {
            Stream content = await response.Content.ReadAsStreamAsync(
                cancellationToken
            );
            return new(new(content, new ResponseOwner(response)), folderId);
        }
        catch
        {
            response.Dispose();
            throw;
        }
    }

    private static string MessagePath(string itemId) =>
        "messages/" + Uri.EscapeDataString(itemId);

    // The characters of a Graph id. Points are not among them, so no id can
    // step out of its place in a path.
    private static bool IsPathId(string id) =>
        id.Length is > 0 and <= MailboxText.MaximumIdLength
        && id.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '-' or '_' or '=' or '+' or '/'
        );

    private static MailboxProviderPage Expired() =>
        new([], null, false) { Restart = MailboxRestart.CursorExpired };

    private static MailboxContent Nothing() =>
        new(
            [],
            [],
            [],
            null,
            null,
            [],
            false,
            MailboxHeaders.Read([], complete: false),
            true
        );

    private static MailboxReadException Protocol() =>
        new(MailFailure.Unavailable)
        {
            Diagnostics = new(MailTransportCause.Protocol),
        };

    // A message or folder that is not there; any other 404 is a failure.
    private static bool IsMissing(MailSubmissionException error) =>
        (error.StatusCode, error.ProviderErrorCode)
            is
                (404, "ErrorItemNotFound")
                or
                (400, "ErrorInvalidIdMalformed");

    // Not one about sign-in, rights, waiting or the mailbox itself.
    private static bool IsClientError(MailSubmissionException error) =>
        error.StatusCode is >= 400 and < 500 and not (401 or 403 or 408 or 429)
        && error.ProviderErrorCode != "ErrorInvalidUser";

    // An answer that one broken message can cause, for ever.
    private static bool IsAboutItem(MailSubmissionException error) =>
        !IsMissing(error)
        && (IsClientError(error) || error.StatusCode is >= 500 and not 503);

    private static JsonElement[] Values(JsonDocument answer) =>
        GraphMailboxJson.Member(answer.RootElement, "value")
            is { ValueKind: JsonValueKind.Array } values
            ? [.. values.EnumerateArray()]
            : throw Protocol();

    // A page without either link would lose the position, so it is a failure.
    private static (GraphMailboxPosition Position, bool More) Link(
        JsonDocument answer
    )
    {
        bool more =
            GraphMailboxJson.TextOrNull(answer.RootElement, "@odata.nextLink")
            is not null;
        return (
            GraphMailboxPosition.FromLink(
                GraphMailboxJson.TextOrNull(
                    answer.RootElement,
                    more ? "@odata.nextLink" : "@odata.deltaLink"
                )
            ) ?? throw Protocol(),
            more
        );
    }

    private static string FullName(
        Dictionary<string, (string Name, string? Parent)> folders,
        string id
    )
    {
        List<string> names = [];
        string? current = id;
        // The top folders name a parent that is not listed.
        while (
            current is not null
            && names.Count < MaximumFolderDepth
            && folders.TryGetValue(
                current,
                out (string Name, string? Parent) folder
            )
        )
        {
            names.Add(folder.Name);
            current = folder.Parent;
        }
        names.Reverse();
        return string.Join('/', names);
    }

    /// <summary>The requests of one call: one token, one mailbox.</summary>
    private sealed class Session(
        GraphMailboxClient client,
        IMailAccessTokenSource tokens,
        TimeProvider clock,
        MailAccessToken token,
        string mailbox
    )
    {
        /// <summary>A successful answer; anything else throws.</summary>
        public async Task<HttpResponseMessage> GetAsync(
            string path,
            int? pageSize,
            CancellationToken cancellationToken
        )
        {
            HttpResponseMessage response = await client.GetAsync(
                mailbox + path,
                token.Reveal(),
                pageSize,
                cancellationToken
            );
            if (response.StatusCode == System.Net.HttpStatusCode.OK)
            {
                return response;
            }
            using (response)
            {
                MailSubmissionException failure =
                    await GraphSendMail.FailureAsync(
                        response,
                        clock,
                        cancellationToken
                    );
                // Reading the error ends quietly when the call is over.
                cancellationToken.ThrowIfCancellationRequested();
                if (
                    failure.Failure == MailFailure.AuthenticationRequired
                    && tokens is IRefusedTokenSource source
                )
                {
                    source.Invalidate(token);
                }
                throw failure;
            }
        }

        public async Task<JsonDocument?> JsonAsync(
            string path,
            int? pageSize,
            CancellationToken cancellationToken
        )
        {
            using HttpResponseMessage response = await GetAsync(
                path,
                pageSize,
                cancellationToken
            );
            return await GraphMailboxClient.ReadJsonAsync(
                response,
                cancellationToken
            );
        }
    }

    private sealed class ResponseOwner(HttpResponseMessage response)
        : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
        {
            response.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

/// <summary>
/// How long after the start of a call the whole message and the list of its
/// files may still arrive. Both end before the call does, so that what is there
/// can be returned.
/// </summary>
internal sealed record GraphMailboxTimes(TimeSpan Message, TimeSpan Files)
{
    public static readonly GraphMailboxTimes Default = new(
        TimeSpan.FromSeconds(15),
        TimeSpan.FromSeconds(25)
    );
}
