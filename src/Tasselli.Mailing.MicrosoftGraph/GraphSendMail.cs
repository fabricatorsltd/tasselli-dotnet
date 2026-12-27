using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>Shared MIME sendMail submission; callers own sender and authority admission.</summary>
internal static class GraphSendMail
{
    public static SocketsHttpHandler Handler { get; } =
        new()
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };

    public static bool IsMailboxId(string? mailboxId) =>
        !string.IsNullOrWhiteSpace(mailboxId)
        && mailboxId.Length <= 320
        && mailboxId is not ("." or "..")
        && mailboxId.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '@' or '.' or '-' or '_' or '+'
        );

    public static async Task<MailSubmission> SubmitAsync(
        HttpClient http,
        Uri root,
        string mailboxId,
        OutgoingMail message,
        MailSizeLimit mimeLimit,
        long maximumRequestBytes,
        MailAttachmentPolicy policy,
        IMailAttachmentSource? attachmentSource,
        short? databaseIndex,
        Func<CancellationToken, Task<GraphLargeMessages?>> allowLarge,
        TimeProvider clock,
        Func<CancellationToken, Task<string>> authorize,
        Func<CancellationToken, Task> admit,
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
        format.HiddenHeaders.Remove(HeaderId.Bcc);
        long mimeBytes = await MailMimeSize.MeasureAsync(
            mime,
            format,
            mimeLimit,
            cancellationToken
        );
        long requestBytes = GraphMimeContent.EncodedBytes(mimeBytes);
        if (
            requestBytes > maximumRequestBytes
            && await allowLarge(cancellationToken) is { } large
        )
        {
            return await new GraphLargeMail(
                http,
                root,
                mailboxId,
                attachments.Mail,
                maximumRequestBytes,
                policy,
                large,
                clock,
                authorize,
                admit
            ).SubmitAsync(cancellationToken);
        }
        MailMimeSize.RequireFits(
            requestBytes,
            new(maximumRequestBytes, MailSizeLimitKind.ProviderRequest)
        );
        string bearer = await authorize(cancellationToken);
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri(
                root,
                "users/" + Uri.EscapeDataString(mailboxId) + "/sendMail"
            )
        );
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            bearer
        );
        request.Content = await GraphMimeContent.CreateAsync(
            mime,
            format,
            mimeBytes,
            cancellationToken
        );
        await admit(cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        HttpResponseMessage response = await SendFinalAsync(
            http,
            request,
            cancellationToken
        );
        using (response)
        {
            if (response.StatusCode != HttpStatusCode.Accepted)
            {
                throw await FailureAsync(response, clock, cancellationToken);
            }
            return Accepted(response, message.MessageId, clock);
        }
    }

    /// <summary>
    /// Sends the request that hands the mail to Graph. A failure before any
    /// byte left is Unavailable; once it may have left, the outcome is unknown.
    /// </summary>
    public static async Task<HttpResponseMessage> SendFinalAsync(
        HttpClient http,
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await http.SendAsync(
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
            // No request bytes can have reached Graph.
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
                Diagnostics = TimedOut(error),
            };
        }
    }

    // The time ran out; a lost connection says nothing more.
    public static MailFailureDiagnostics? TimedOut(Exception error) =>
        error is OperationCanceledException
            ? new(MailTransportCause.Timeout)
            : null;

    public static MailSubmission Accepted(
        HttpResponseMessage response,
        string messageId,
        TimeProvider clock
    ) =>
        new(messageId, clock.GetUtcNow())
        {
            ProviderRequestId = RequestId(response),
            Transport = MailTransportNames.Graph,
        };

    public static Guid? RequestId(HttpResponseMessage response) =>
        response.Headers.TryGetValues(
            "request-id",
            out IEnumerable<string>? values
        ) && Guid.TryParse(values.FirstOrDefault(), out Guid parsed)
            ? parsed
            : null;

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

    /// <summary>Reads error.code or an OAuth error string from a capped JSON body; discards the rest.</summary>
    public static async Task<string?> ReadErrorCodeAsync(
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
            if (length > limit)
            {
                return null;
            }
            using var document = JsonDocument.Parse(
                buffer.AsMemory(0, length),
                new JsonDocumentOptions { MaxDepth = 8 }
            );
            JsonElement code = document.RootElement;
            if (
                code.ValueKind != JsonValueKind.Object
                || !code.TryGetProperty("error", out code)
            )
            {
                return null;
            }
            if (code.ValueKind == JsonValueKind.Object)
            {
                code.TryGetProperty("code", out code);
            }
            return
                code.ValueKind == JsonValueKind.String
                && code.GetString() is { Length: > 0 and <= 64 } value
                && value.All(character =>
                    char.IsAsciiLetterOrDigit(character)
                    || character is '.' or '-' or '_'
                )
                ? value
                : null;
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

    public static async Task<MailSubmissionException> FailureAsync(
        HttpResponseMessage response,
        TimeProvider clock,
        CancellationToken cancellationToken
    )
    {
        int status = (int)response.StatusCode;
        MailFailure failure = status switch
        {
            401 => MailFailure.AuthenticationRequired,
            403 => MailFailure.AccessDenied,
            429 => MailFailure.Throttled,
            413 => MailFailure.MessageTooLarge,
            503 => MailFailure.Unavailable,
            >= 300 and < 400 => MailFailure.InvalidConfiguration,
            >= 400 and < 500 when status != 408 => MailFailure.Rejected,
            _ => MailFailure.UnknownOutcome,
        };
        string? code = status is >= 400 and < 500
            ? await ReadErrorCodeAsync(response, cancellationToken)
            : null;
        return new(failure, RetryAfter(response, clock), status)
        {
            ProviderErrorCode = code,
        };
    }
}
