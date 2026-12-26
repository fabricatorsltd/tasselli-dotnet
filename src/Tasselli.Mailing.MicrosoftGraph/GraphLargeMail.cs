using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>
/// The large-mail settings an adapter snapshots from GraphMailOptions.
/// </summary>
internal sealed record GraphLargeMessages(int UploadChunkBytes);

/// <summary>
/// The draft, upload and send flow for a mail whose base64 MIME exceeds the
/// request ceiling. Everything before the send call is retryable: nothing
/// leaves the mailbox until the last step, so a cancellation, a timeout or a
/// lost connection before it is Unavailable and only the send call itself can
/// end in UnknownOutcome. Every request asks authorize for its token.
/// </summary>
internal sealed class GraphLargeMail(
    HttpClient http,
    Uri root,
    string mailboxId,
    OutgoingMail message,
    long maximumRequestBytes,
    MailAttachmentPolicy policy,
    GraphLargeMessages settings,
    TimeProvider clock,
    Func<CancellationToken, Task<string>> authorize,
    Func<CancellationToken, Task> admit
)
{
    private const int ResponseLimit = 16 * 1024 * 1024;
    private const string ProviderCodeMismatch = "DraftMessageIdMismatch";
    private const string ProviderCodeUploadUrl = "UploadUrlRefused";

    // Graph takes a file below about 3 MB only in a direct request.
    private const string ProviderCodeTooSmall =
        "ErrorAttachmentSizeShouldNotBeLessThanMinimumSize";

    private readonly string _messages =
        "users/" + Uri.EscapeDataString(mailboxId) + "/messages";
    private readonly string _folders =
        "users/" + Uri.EscapeDataString(mailboxId) + "/mailFolders/";
    private string _outcome = "Sent";
    private SortedSet<int>? _inDraft;
    private Uri? _session;

    public async Task<MailSubmission> SubmitAsync(
        CancellationToken cancellationToken
    )
    {
        try
        {
            MailSubmission sent = await SubmitCoreAsync(cancellationToken);
            GraphMailTelemetry.LargeMessages.Add(
                1,
                new KeyValuePair<string, object?>("outcome", _outcome)
            );
            return sent;
        }
        catch
        {
            GraphMailTelemetry.LargeMessages.Add(
                1,
                new KeyValuePair<string, object?>("outcome", "Failed")
            );
            throw;
        }
    }

    // Graph's upload hosts over https on the default port. Uri lowercases the
    // host, so a trailing dot, a suffix or an IDN lookalike does not match.
    internal static bool IsGraphUploadUrl(Uri uri) =>
        uri.UserInfo.Length == 0
        && uri.Fragment.Length == 0
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.Host is "outlook.office.com" or "outlook.office365.com"
        && uri.IsDefaultPort;

    private async Task<MailSubmission> SubmitCoreAsync(
        CancellationToken cancellationToken
    )
    {
        string draft;
        HttpRequestMessage send;
        try
        {
            await admit(cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            string internetMessageId = "<" + message.MessageId + ">";
            string filter =
                "$filter="
                + Uri.EscapeDataString(
                    "internetMessageId eq '"
                        + internetMessageId.Replace(
                            "'",
                            "''",
                            StringComparison.Ordinal
                        )
                        + "'"
                )
                + "&$select=id&$top=";
            MailSubmission? sent = await FindEarlierAttemptAsync(
                filter,
                cancellationToken
            );
            if (sent is not null)
            {
                _outcome = "AlreadySent";
                return sent;
            }
            draft = await CreateDraftAsync(
                internetMessageId,
                cancellationToken
            );
            try
            {
                await AddFilesAsync(draft, cancellationToken);
                // The uploads can take long: admit the connection again.
                await admit(cancellationToken);
                // A fresh token right before the only step that sends.
                send = await AuthorizedAsync(
                    HttpMethod.Post,
                    _messages + "/" + Uri.EscapeDataString(draft) + "/send",
                    cancellationToken
                );
            }
            catch
            {
                await CleanUpAsync(draft);
                throw;
            }
        }
        catch (OperationCanceledException error)
        {
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = GraphSendMail.TimedOut(error),
            };
        }
        using (send)
        {
            return await SendAsync(draft, send, cancellationToken);
        }
    }

    // Step 1: remove the drafts an earlier attempt left, then look for the
    // mail in Sent Items. A miss proves nothing: Exchange copies
    // asynchronously.
    private async Task<MailSubmission?> FindEarlierAttemptAsync(
        string filter,
        CancellationToken cancellationToken
    )
    {
        using (
            HttpRequestMessage request = await AuthorizedAsync(
                HttpMethod.Get,
                _folders + "drafts/messages?" + filter + "5",
                cancellationToken
            )
        )
        {
            using HttpResponseMessage list = await SendEarlyAsync(
                request,
                cancellationToken
            );
            foreach (string id in await ReadIdsAsync(list, cancellationToken))
            {
                await DeleteLeftoverAsync(id, cancellationToken);
            }
        }
        using HttpRequestMessage sentRequest = await AuthorizedAsync(
            HttpMethod.Get,
            _folders + "sentitems/messages?" + filter + "1",
            cancellationToken
        );
        using HttpResponseMessage lookup = await SendEarlyAsync(
            sentRequest,
            cancellationToken
        );
        return (await ReadIdsAsync(lookup, cancellationToken)).Count > 0
            ? GraphSendMail.Accepted(lookup, message.MessageId, clock)
            : null;
    }

    private async Task DeleteLeftoverAsync(
        string id,
        CancellationToken cancellationToken
    )
    {
        using HttpRequestMessage request = await AuthorizedAsync(
            HttpMethod.Delete,
            _messages + "/" + Uri.EscapeDataString(id),
            cancellationToken
        );
        using HttpResponseMessage response = await SendEarlyAsync(
            request,
            cancellationToken,
            HttpStatusCode.OK,
            HttpStatusCode.NoContent,
            HttpStatusCode.NotFound
        );
        if (
            response.StatusCode is HttpStatusCode.OK or HttpStatusCode.NoContent
        )
        {
            GraphMailTelemetry.DraftsDeleted.Add(1);
        }
    }

    // Step 2: a MIME draft that holds as many files as fit one request.
    private async Task<string> CreateDraftAsync(
        string internetMessageId,
        CancellationToken cancellationToken
    )
    {
        ImmutableArray<MailAttachment> files = message.Attachments;
        int[] order =
        [
            .. Enumerable.Range(0, files.Length).OrderBy(i => files[i].Length),
        ];
        var included = new SortedSet<int>();
        _inDraft = included;
        FormatOptions format = FormatOptions.Default.Clone();
        format.NewLineFormat = NewLineFormat.Dos;
        format.HiddenHeaders.Remove(HeaderId.Bcc);
        (MimeMessage Mime, long Bytes)? fitting = null;
        try
        {
            foreach (int index in order)
            {
                included.Add(index);
                (MimeMessage Mime, long Bytes)? candidate =
                    await TryMeasureAsync(included, format, cancellationToken);
                if (candidate is null)
                {
                    included.Remove(index);
                    break;
                }
                fitting?.Mime.Dispose();
                fitting = candidate;
            }
            fitting ??= await TryMeasureAsync(
                included,
                format,
                cancellationToken
            ) ?? throw await TooLargeAsync(format, cancellationToken);
            (MimeMessage mime, long bytes) = fitting.Value;
            using HttpRequestMessage request = await AuthorizedAsync(
                HttpMethod.Post,
                _messages,
                cancellationToken
            );
            request.Content = await GraphMimeContent.CreateAsync(
                mime,
                format,
                bytes,
                cancellationToken
            );
            using HttpResponseMessage response = await SendEarlyAsync(
                request,
                cancellationToken,
                HttpStatusCode.Created
            );
            return await CheckDraftAsync(
                response,
                internetMessageId,
                cancellationToken
            );
        }
        finally
        {
            fitting?.Mime.Dispose();
        }
    }

    // The message with these files and its size, or null when it does not fit
    // one request. Only measured here: the one that is sent is written once.
    private async Task<(MimeMessage Mime, long Bytes)?> TryMeasureAsync(
        SortedSet<int> included,
        FormatOptions format,
        CancellationToken cancellationToken
    )
    {
        MimeMessage mime = MailMessageComposer.Create(
            message with
            {
                Attachments = [.. included.Select(i => message.Attachments[i])],
            },
            policy
        );
        // The largest MIME whose base64 still fits one request.
        long raw = Math.Max(1, maximumRequestBytes / 4 * 3);
        try
        {
            return (
                mime,
                await MailMimeSize.MeasureAsync(
                    mime,
                    format,
                    new(raw, MailSizeLimitKind.ProviderRequest),
                    cancellationToken
                )
            );
        }
        catch (MailSubmissionException error)
            when (error.Failure == MailFailure.MessageTooLarge)
        {
            mime.Dispose();
            return null;
        }
        catch
        {
            mime.Dispose();
            throw;
        }
    }

    // The body alone does not fit one request: report its measured size.
    private async Task<MailSubmissionException> TooLargeAsync(
        FormatOptions format,
        CancellationToken cancellationToken
    )
    {
        using MimeMessage mime = MailMessageComposer.Create(
            message with
            {
                Attachments = [],
            },
            policy
        );
        long raw = await MailMimeSize.MeasureAsync(
            mime,
            format,
            new(long.MaxValue, MailSizeLimitKind.ProviderRequest),
            cancellationToken
        );
        return new MailSubmissionException(MailFailure.MessageTooLarge)
        {
            SizeViolation = new(
                MailSizeLimitKind.ProviderRequest,
                maximumRequestBytes,
                GraphMimeContent.EncodedBytes(raw)
            ),
        };
    }

    private async Task<string> CheckDraftAsync(
        HttpResponseMessage response,
        string internetMessageId,
        CancellationToken cancellationToken
    )
    {
        string? id = null;
        bool valid = false;
        if (await ReadJsonAsync(response, cancellationToken) is { } json)
        {
            using (json)
            {
                JsonElement root = json.RootElement;
                id =
                    root.ValueKind == JsonValueKind.Object
                    && root.TryGetProperty("id", out JsonElement idElement)
                    && idElement.ValueKind == JsonValueKind.String
                    && IsId(idElement.GetString())
                        ? idElement.GetString()
                        : null;
                valid =
                    root.ValueKind == JsonValueKind.Object
                    && root.TryGetProperty("isDraft", out JsonElement draft)
                    && draft.ValueKind == JsonValueKind.True
                    && root.TryGetProperty(
                        "internetMessageId",
                        out JsonElement mid
                    )
                    && mid.ValueKind == JsonValueKind.String
                    && string.Equals(
                        mid.GetString(),
                        internetMessageId,
                        StringComparison.Ordinal
                    );
            }
        }
        if (id is not null && valid)
        {
            return id;
        }
        if (id is not null)
        {
            await CleanUpAsync(id);
        }
        throw new MailSubmissionException(MailFailure.Rejected)
        {
            ProviderErrorCode = ProviderCodeMismatch,
        };
    }

    // Step 3: what did not fit the draft goes up one file at a time, smallest
    // first, directly or through an upload session.
    private async Task AddFilesAsync(
        string draft,
        CancellationToken cancellationToken
    )
    {
        ImmutableArray<string> names = FileNames();
        foreach (int index in Remaining())
        {
            MailAttachment file = message.Attachments[index];
            string type = ContentType(file);
            if (DirectRequestBytes(file, names[index]) <= maximumRequestBytes)
            {
                await AddDirectAsync(
                    draft,
                    file,
                    names[index],
                    type,
                    cancellationToken
                );
            }
            else
            {
                await UploadAsync(
                    draft,
                    file,
                    names[index],
                    type,
                    cancellationToken
                );
            }
        }
    }

    private async Task AddDirectAsync(
        string draft,
        MailAttachment file,
        string name,
        string type,
        CancellationToken cancellationToken
    )
    {
        using var body = new MemoryStream();
        await using (var json = new Utf8JsonWriter(body))
        {
            json.WriteStartObject();
            json.WriteString("@odata.type", "#microsoft.graph.fileAttachment");
            json.WriteString("name", name);
            json.WriteString("contentType", type);
            json.WriteBase64String("contentBytes", Bytes(file));
            json.WriteEndObject();
        }
        using HttpRequestMessage request = await AuthorizedAsync(
            HttpMethod.Post,
            _messages + "/" + Uri.EscapeDataString(draft) + "/attachments",
            cancellationToken
        );
        request.Content = Json(body);
        using HttpResponseMessage response = await SendEarlyAsync(
            request,
            cancellationToken,
            HttpStatusCode.Created
        );
    }

    private async Task UploadAsync(
        string draft,
        MailAttachment file,
        string name,
        string type,
        CancellationToken cancellationToken
    )
    {
        using var body = new MemoryStream();
        await using (var json = new Utf8JsonWriter(body))
        {
            json.WriteStartObject();
            json.WriteStartObject("AttachmentItem");
            json.WriteString("attachmentType", "file");
            json.WriteString("name", name);
            json.WriteNumber("size", file.Length);
            json.WriteString("contentType", type);
            json.WriteEndObject();
            json.WriteEndObject();
        }
        using HttpRequestMessage create = await AuthorizedAsync(
            HttpMethod.Post,
            _messages
                + "/"
                + Uri.EscapeDataString(draft)
                + "/attachments/createUploadSession",
            cancellationToken
        );
        create.Content = Json(body);
        using HttpResponseMessage created = await CreateSessionAsync(
            create,
            file,
            name,
            cancellationToken
        );
        Uri session = await ReadUploadUrlAsync(created, cancellationToken)
            ?? throw new MailSubmissionException(MailFailure.Rejected)
            {
                ProviderErrorCode = ProviderCodeUploadUrl,
            };
        _session = session;
        byte[] bytes = Bytes(file);
        int chunk = settings.UploadChunkBytes;
        for (long start = 0; start < bytes.Length; start += chunk)
        {
            int length = (int)Math.Min(chunk, bytes.Length - start);
            bool last = start + length == bytes.Length;
            // The URL carries its own credential: no Authorization header.
            using var put = new HttpRequestMessage(HttpMethod.Put, session)
            {
                Content = new ReadOnlyMemoryContent(
                    bytes.AsMemory((int)start, length)
                ),
            };
            put.Content.Headers.ContentType = new("application/octet-stream");
            put.Content.Headers.ContentRange = new(
                start,
                start + length - 1,
                bytes.Length
            );
            using HttpResponseMessage response = await SendEarlyAsync(
                put,
                cancellationToken,
                last ? HttpStatusCode.Created : HttpStatusCode.OK
            );
        }
        _session = null;
    }

    // A file just under the minimum of an upload session may fit no direct
    // request either: then the mail is too large, by the size of that request.
    private async Task<HttpResponseMessage> CreateSessionAsync(
        HttpRequestMessage request,
        MailAttachment file,
        string name,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await SendEarlyAsync(
                request,
                cancellationToken,
                HttpStatusCode.Created
            );
        }
        catch (MailSubmissionException error)
            when (error.ProviderErrorCode == ProviderCodeTooSmall)
        {
            throw new MailSubmissionException(
                MailFailure.MessageTooLarge,
                statusCode: error.StatusCode
            )
            {
                ProviderErrorCode = error.ProviderErrorCode,
                SizeViolation = new(
                    MailSizeLimitKind.ProviderRequest,
                    maximumRequestBytes,
                    DirectRequestBytes(file, name)
                ),
            };
        }
    }

    // Step 4: the only call after which the mail may have left.
    private async Task<MailSubmission> SendAsync(
        string draft,
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        HttpResponseMessage response = await GraphSendMail.SendFinalAsync(
            http,
            request,
            cancellationToken
        );
        using (response)
        {
            if (response.StatusCode == HttpStatusCode.Accepted)
            {
                return GraphSendMail.Accepted(
                    response,
                    message.MessageId,
                    clock
                );
            }
            MailSubmissionException error = await GraphSendMail.FailureAsync(
                response,
                clock,
                cancellationToken
            );
            // After an unknown outcome the draft may be the sent mail's
            // source; a retry finds it by its internetMessageId.
            if (error.Failure != MailFailure.UnknownOutcome)
            {
                await CleanUpAsync(draft);
            }
            throw error;
        }
    }

    private async Task<HttpRequestMessage> AuthorizedAsync(
        HttpMethod method,
        string relative,
        CancellationToken cancellationToken
    )
    {
        string bearer = await authorize(cancellationToken);
        var request = new HttpRequestMessage(method, new Uri(root, relative));
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            bearer
        );
        return request;
    }

    // A request before the send call. Whatever goes wrong, nothing was sent,
    // so a timeout, a lost connection, a redirect and a 5xx are Unavailable.
    // Dispose of the request after the response; the caller owns the response.
    private async Task<HttpResponseMessage> SendEarlyAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken,
        params HttpStatusCode[] accepted
    )
    {
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken
            );
        }
        catch (Exception error)
            when (error is HttpRequestException or OperationCanceledException)
        {
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = GraphSendMail.TimedOut(error),
            };
        }
        if (
            accepted.Length == 0
                ? response.IsSuccessStatusCode
                : accepted.Contains(response.StatusCode)
        )
        {
            return response;
        }
        using (response)
        {
            throw await EarlyFailureAsync(response, cancellationToken);
        }
    }

    private async Task<MailSubmissionException> EarlyFailureAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        int status = (int)response.StatusCode;
        return status is >= 400 and < 500 and not 408
            ? await GraphSendMail.FailureAsync(
                response,
                clock,
                cancellationToken
            )
            : new MailSubmissionException(
                MailFailure.Unavailable,
                GraphSendMail.RetryAfter(response, clock),
                status
            );
    }

    // A failed delete before the send is not an error: the next attempt
    // lists the drafts again.
    private async Task CleanUpAsync(string draft)
    {
        using var window = new CancellationTokenSource(
            TimeSpan.FromSeconds(10)
        );
        try
        {
            if (_session is { } session)
            {
                using var cancel = new HttpRequestMessage(
                    HttpMethod.Delete,
                    session
                );
                using HttpResponseMessage ignored = await http.SendAsync(
                    cancel,
                    HttpCompletionOption.ResponseHeadersRead,
                    window.Token
                );
            }
            using HttpRequestMessage request = await AuthorizedAsync(
                HttpMethod.Delete,
                _messages + "/" + Uri.EscapeDataString(draft),
                window.Token
            );
            using HttpResponseMessage response = await http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                window.Token
            );
            if (response.IsSuccessStatusCode)
            {
                GraphMailTelemetry.DraftsDeleted.Add(1);
            }
        }
        catch (Exception)
        {
            // Best effort: never replaces the failure that led here.
        }
        finally
        {
            _session = null;
        }
    }

    private async Task<List<string>> ReadIdsAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        using JsonDocument json = await ReadJsonAsync(
            response,
            cancellationToken
        ) ?? throw new MailSubmissionException(MailFailure.Unavailable);
        var ids = new List<string>();
        if (
            json.RootElement.ValueKind != JsonValueKind.Object
            || !json.RootElement.TryGetProperty("value", out JsonElement list)
            || list.ValueKind != JsonValueKind.Array
        )
        {
            throw new MailSubmissionException(MailFailure.Unavailable);
        }
        foreach (JsonElement item in list.EnumerateArray())
        {
            if (
                item.ValueKind != JsonValueKind.Object
                || !item.TryGetProperty("id", out JsonElement id)
                || id.ValueKind != JsonValueKind.String
                || !IsId(id.GetString())
            )
            {
                throw new MailSubmissionException(MailFailure.Unavailable);
            }
            ids.Add(id.GetString()!);
        }
        return ids;
    }

    private async Task<Uri?> ReadUploadUrlAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        using JsonDocument? json = await ReadJsonAsync(
            response,
            cancellationToken
        );
        return
            json is { RootElement: { ValueKind: JsonValueKind.Object } element }
            && element.TryGetProperty("uploadUrl", out JsonElement url)
            && url.ValueKind == JsonValueKind.String
            && url.GetString() is { Length: > 0 and <= 8192 } text
            && Uri.TryCreate(text, UriKind.Absolute, out Uri? uri)
            && IsUploadUrl(uri)
            ? uri
            : null;
    }

    // Pre-authenticated, so it is pinned: Graph's upload hosts over https, or
    // the configured loopback root for a test server. Never logged or stored.
    private bool IsUploadUrl(Uri uri) =>
        root.Scheme == Uri.UriSchemeHttps
            ? IsGraphUploadUrl(uri)
            : uri.UserInfo.Length == 0
                && uri.Fragment.Length == 0
                && uri.Scheme == Uri.UriSchemeHttp
                && root.Scheme == Uri.UriSchemeHttp
                && uri.Host == root.Host
                && uri.Port == root.Port;

    // HttpClient.Timeout ends at the headers, so the body read has its own.
    private async Task<JsonDocument?> ReadJsonAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limit.CancelAfter(http.Timeout);
        try
        {
            await using Stream body = await response.Content.ReadAsStreamAsync(
                limit.Token
            );
            using var buffer = new MemoryStream();
            byte[] chunk = new byte[16 * 1024];
            int read;
            while ((read = await body.ReadAsync(chunk, limit.Token)) > 0)
            {
                if (buffer.Length + read > ResponseLimit)
                {
                    return null;
                }
                await buffer.WriteAsync(chunk.AsMemory(0, read), limit.Token);
            }
            return JsonDocument.Parse(
                buffer.GetBuffer().AsMemory(0, (int)buffer.Length),
                new JsonDocumentOptions { MaxDepth = 16 }
            );
        }
        catch (JsonException)
        {
            return null;
        }
        catch (Exception error)
            when (error
                    is HttpRequestException
                        or IOException
                        or OperationCanceledException
            )
        {
            // The body did not arrive whole: no verdict on it.
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = GraphSendMail.TimedOut(error),
            };
        }
    }

    private static bool IsId(string? id) =>
        id is { Length: > 0 and <= 1024 } && !id.Any(char.IsControl);

    private IEnumerable<int> Remaining() =>
        Enumerable
            .Range(0, message.Attachments.Length)
            .Where(index => !(_inDraft?.Contains(index) ?? false))
            .OrderBy(index => message.Attachments[index].Length);

    private ImmutableArray<string> FileNames() =>
        policy.TryValidate(
            message.Attachments,
            false,
            out ImmutableArray<string> names
        )
            ? names
            : throw new ArgumentException("Invalid mail attachment.");

    // The size of a direct fileAttachment request for this file.
    private static long DirectRequestBytes(MailAttachment file, string name) =>
        checked(4 * ((file.Length + 2) / 3)) + 1024 + name.Length * 6L;

    private static byte[] Bytes(MailAttachment file) =>
        ImmutableCollectionsMarshal.AsArray(file.Content)!;

    private static string ContentType(MailAttachment file)
    {
        string type = string.Create(
            file.MediaType.Length,
            file.MediaType,
            static (span, value) => Ascii.ToLower(value, span, out _)
        );
        return type.StartsWith("text/", StringComparison.Ordinal)
            ? type + "; charset=utf-8"
            : type;
    }

    private static ByteArrayContent Json(MemoryStream body)
    {
        var content = new ByteArrayContent(body.ToArray());
        content.Headers.ContentType = new("application/json");
        return content;
    }
}
