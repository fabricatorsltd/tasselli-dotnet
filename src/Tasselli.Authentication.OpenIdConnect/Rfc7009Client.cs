using System.Text.Json;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

// The RFC 7009 request and the mapping of its answer to an outcome. The
// client is already pinned to the one endpoint and refuses redirects and
// bodies over 1 MiB (ExternalHttpClientFactory). The body is read for the
// error member only, and neither it nor an exception text ever leaves here.
internal static class Rfc7009Client
{
    private static readonly TimeSpan MaximumRetryAfter = TimeSpan.FromDays(1);

    internal static async Task<ProviderTokenRevocationResult> RevokeAsync(
        HttpClient client,
        Uri endpoint,
        ProviderTokenRevocationRequest request,
        ExternalClientAuthentication authentication,
        bool sendHint,
        string? secret,
        TimeProvider clock,
        CancellationToken cancellationToken
    )
    {
        var form = new List<KeyValuePair<string, string>>
        {
            new("token", request.RevealToken()),
        };
        if (sendHint)
        {
            form.Add(
                new(
                    "token_type_hint",
                    request.Type == ProviderTokenType.RefreshToken
                        ? "refresh_token"
                        : "access_token"
                )
            );
        }
        if (authentication != ExternalClientAuthentication.None)
        {
            form.Add(new("client_id", request.OAuthClientId));
            form.Add(
                new(
                    "client_secret",
                    secret
                        ?? throw new InvalidOperationException(
                            "A revocation that authenticates needs a secret."
                        )
                )
            );
        }
        try
        {
            using var message = new HttpRequestMessage(
                HttpMethod.Post,
                endpoint
            )
            {
                Content = new FormUrlEncodedContent(form),
            };
            using HttpResponseMessage response = await client.SendAsync(
                message,
                cancellationToken
            );
            return await MapAsync(response, clock, cancellationToken);
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            // A timeout (TaskCanceledException without our token), a network
            // failure, a refused redirect, an oversized body: retry later.
            return new(ProviderTokenRevocationOutcome.Unavailable);
        }
    }

    internal static string? ErrorCode(string? value) =>
        value is { Length: > 0 and <= 64 }
        && value.All(c =>
            c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '.' or '-'
        )
            ? value
            : null;

    internal static TimeSpan? Clamp(TimeSpan? value) =>
        value is { } delay && delay > TimeSpan.Zero
            ? delay > MaximumRetryAfter
                ? MaximumRetryAfter
                : delay
            : null;

    internal static TimeSpan? RetryAfter(
        HttpResponseMessage response,
        TimeProvider clock
    ) =>
        Clamp(
            response.Headers.RetryAfter switch
            {
                { Delta: { } delta } => delta,
                { Date: { } date } => date - clock.GetUtcNow(),
                _ => null,
            }
        );

    private static async Task<ProviderTokenRevocationResult> MapAsync(
        HttpResponseMessage response,
        TimeProvider clock,
        CancellationToken cancellationToken
    )
    {
        int status = (int)response.StatusCode;
        if (status is >= 200 and < 300)
        {
            return new(ProviderTokenRevocationOutcome.Revoked);
        }
        if (status is 429 or 503)
        {
            return new(ProviderTokenRevocationOutcome.Unavailable)
            {
                RetryAfter = RetryAfter(response, clock),
            };
        }
        if (status >= 500)
        {
            return new(ProviderTokenRevocationOutcome.Unavailable);
        }
        string? error = status is 400 or 401
            ? await ReadErrorAsync(response, cancellationToken)
            : null;
        return status == 400 && error == "invalid_token"
            ? new(ProviderTokenRevocationOutcome.AlreadyInvalid)
            {
                ProviderError = error,
            }
            : new(ProviderTokenRevocationOutcome.Rejected)
            {
                ProviderError = error,
            };
    }

    // The error member of a JSON object body, when it is a plain OAuth error
    // code; never the description.
    private static async Task<string?> ReadErrorAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        byte[] body = await response.Content.ReadAsByteArrayAsync(
            cancellationToken
        );
        try
        {
            using var document = JsonDocument.Parse(
                body,
                new JsonDocumentOptions { MaxDepth = 16 }
            );
            return
                document.RootElement is { ValueKind: JsonValueKind.Object } root
                && root.TryGetProperty("error", out JsonElement value)
                && value.ValueKind == JsonValueKind.String
                ? ErrorCode(value.GetString())
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
