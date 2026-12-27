using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.Google;

/// <summary>Raw MIME media upload to Gmail messages.send; callers own sender admission.</summary>
internal static class GmailSend
{
    public static SocketsHttpHandler Handler { get; } =
        new()
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };

    public static bool IsMailbox(string? mailbox) =>
        !string.IsNullOrWhiteSpace(mailbox)
        && mailbox.Length <= 320
        && mailbox.Count(character => character == '@') == 1
        && mailbox[0] != '@'
        && mailbox[^1] != '@'
        && mailbox.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '@' or '.' or '-' or '_' or '+'
        )
        && MailboxAddress.TryParse(mailbox, out MailboxAddress? address)
        && address.Route.Count == 0
        && address.Address == mailbox;

    public static async Task<MailSubmission> SubmitAsync(
        HttpClient http,
        Uri root,
        string mailbox,
        OutgoingMail message,
        MailSizeLimit mimeLimit,
        MailAttachmentPolicy policy,
        IMailAttachmentSource? attachmentSource,
        short? databaseIndex,
        TimeProvider clock,
        Func<CancellationToken, Task<string>> authorize,
        Func<CancellationToken, Task>? admit,
        CancellationToken cancellationToken
    )
    {
        using MailAttachmentResolution attachments = await MailRefusal.RunAsync(
            message,
            () =>
                MailTransportAttachments.ResolveAsync(
                    message,
                    attachmentSource,
                    policy,
                    databaseIndex,
                    cancellationToken
                )
        );
        using MimeMessage mime = MailRefusal.Run(message, () =>
            MailMessageComposer.Create(attachments.Mail, policy)
        );
        FormatOptions format = FormatOptions.Default.Clone();
        format.NewLineFormat = NewLineFormat.Dos;
        // Gmail delivers to the Bcc header recipients.
        format.HiddenHeaders.Remove(HeaderId.Bcc);
        long mimeBytes = await MailMimeSize.MeasureAsync(
            mime,
            format,
            mimeLimit,
            cancellationToken
        );
        string bearer = await authorize(cancellationToken);
        using var wire = new MemoryStream(checked((int)mimeBytes));
        await mime.WriteToAsync(format, wire, cancellationToken);
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri(
                root,
                "upload/gmail/v1/users/"
                    + Uri.EscapeDataString(mailbox)
                    + "/messages/send?uploadType=media"
            )
        );
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            bearer
        );
        request.Content = new ByteArrayContent(
            wire.GetBuffer(),
            0,
            (int)wire.Length
        );
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(
            "message/rfc822"
        );
        if (admit is not null)
        {
            await admit(cancellationToken);
        }
        cancellationToken.ThrowIfCancellationRequested();
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken
            );
        }
        catch (HttpRequestException error)
            when (error.HttpRequestError
                    is HttpRequestError.NameResolutionError
                        or HttpRequestError.SecureConnectionError
            )
        {
            // No request bytes can have reached Gmail.
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = new(
                    error.HttpRequestError
                    == HttpRequestError.SecureConnectionError
                        ? MailTransportCause.Tls
                        : MailTransportCause.Socket
                ),
            };
        }
        catch (Exception error)
            when (error is HttpRequestException or OperationCanceledException)
        {
            throw new MailSubmissionException(MailFailure.UnknownOutcome)
            {
                Diagnostics =
                    error is OperationCanceledException
                        ? new(MailTransportCause.Timeout)
                        : null,
            };
        }
        using (response)
        {
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw await FailureAsync(response, clock, cancellationToken);
            }
            // Gmail accepted the message; an unreadable body never turns that into a failure.
            using JsonDocument? body = await ReadJsonAsync(
                response,
                CancellationToken.None
            );
            return new MailSubmission(message.MessageId, clock.GetUtcNow())
            {
                Transport = MailTransportNames.Gmail,
                ProviderMessageId =
                    body?.RootElement
                        is { ValueKind: JsonValueKind.Object } sent
                    && sent.TryGetProperty("id", out JsonElement id)
                        ? Code(id)
                        : null,
            };
        }
    }

    public static TimeSpan? RetryAfter(
        HttpResponseMessage response,
        TimeProvider clock
    )
    {
        RetryConditionHeaderValue? retry = response.Headers.RetryAfter;
        TimeSpan? after = retry?.Delta
            ?? (retry?.Date is { } date ? date - clock.GetUtcNow() : null);
        return after is { } duration
            ? TimeSpan.FromSeconds(Math.Clamp(duration.TotalSeconds, 0, 86400))
            : null;
    }

    /// <summary>Reads an OAuth error string, or a Google API error reason or status, from a capped JSON body.</summary>
    public static async Task<string?> ReadErrorCodeAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        using JsonDocument? document = await ReadJsonAsync(
            response,
            cancellationToken
        );
        if (
            document?.RootElement
                is not { ValueKind: JsonValueKind.Object } root
            || !root.TryGetProperty("error", out JsonElement error)
        )
        {
            return null;
        }
        if (error.ValueKind != JsonValueKind.Object)
        {
            return Code(error);
        }
        if (
            error.TryGetProperty("errors", out JsonElement errors)
            && errors.ValueKind == JsonValueKind.Array
            && errors.GetArrayLength() > 0
            && errors[0].ValueKind == JsonValueKind.Object
            && errors[0].TryGetProperty("reason", out JsonElement reason)
            && Code(reason) is { } value
        )
        {
            return value;
        }
        return error.TryGetProperty("status", out JsonElement status)
            ? Code(status)
            : null;
    }

    /// <summary>Parses at most 16 KiB of JSON within two seconds; anything else yields null.</summary>
    public static async Task<JsonDocument?> ReadJsonAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        const int limit = 16 * 1024;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken
            );
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            await using Stream body = await response.Content.ReadAsStreamAsync(
                timeout.Token
            );
            byte[] buffer = new byte[limit + 1];
            int length = 0;
            int read;
            while (
                length < buffer.Length
                && (
                    read = await body.ReadAsync(
                        buffer.AsMemory(length),
                        timeout.Token
                    )
                ) > 0
            )
            {
                length += read;
            }
            return length > limit
                ? null
                : JsonDocument.Parse(
                    buffer.AsMemory(0, length),
                    new JsonDocumentOptions { MaxDepth = 8 }
                );
        }
        catch (Exception error)
            when (error
                    is JsonException
                        or HttpRequestException
                        or IOException
                        or OperationCanceledException
            )
        {
            return null;
        }
    }

    private static string? Code(JsonElement value) =>
        value.ValueKind == JsonValueKind.String
        && value.GetString() is { Length: > 0 and <= 64 } text
        && text.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '.' or '-' or '_'
        )
            ? text
            : null;

    private static async Task<MailSubmissionException> FailureAsync(
        HttpResponseMessage response,
        TimeProvider clock,
        CancellationToken cancellationToken
    )
    {
        int status = (int)response.StatusCode;
        string? code = status is >= 400 and < 500
            ? await ReadErrorCodeAsync(response, cancellationToken)
            : null;
        MailFailure failure = status switch
        {
            401 => MailFailure.AuthenticationRequired,
            // Gmail reports some quota exhaustion as 403.
            403
                when code
                    is "userRateLimitExceeded"
                        or "rateLimitExceeded"
                        or "dailyLimitExceeded" => MailFailure.Throttled,
            403 => MailFailure.AccessDenied,
            429 => MailFailure.Throttled,
            413 => MailFailure.MessageTooLarge,
            503 => MailFailure.Unavailable,
            >= 300 and < 400 => MailFailure.InvalidConfiguration,
            >= 400 and < 500 when status != 408 => MailFailure.Rejected,
            _ => MailFailure.UnknownOutcome,
        };
        return new(failure, RetryAfter(response, clock), status)
        {
            ProviderErrorCode = code,
        };
    }
}
