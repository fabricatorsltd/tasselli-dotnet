using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;
using Tasselli.Application.Idempotency;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Tasselli.Kernel.Security;

namespace Tasselli.Authentication.AspNetCore;

// Who asks: Text is unique for each caller, SubjectKey the account key of a
// person.
internal sealed record IdempotencyCaller(string Text, string? SubjectKey)
{
    public override string ToString() => "[idempotency caller]";

    // From the identity the endpoint authorized, not from whatever a cookie
    // next to an API key authenticated. A request with a session and a key is
    // a caller of its own. Null when nobody is known.
    internal static IdempotencyCaller? Of(
        HttpContext http,
        TasselliIdempotencyOptions options
    )
    {
        var text = new StringBuilder();
        string? subject = null;
        if (
            http.Features.Get<SessionHttpIdentityFeature>() is { } feature
            && (
                http.User.Identities.Any(identity =>
                    identity.IsAuthenticated
                    && identity.AuthenticationType
                        == InteractiveSessionDefaults.Scheme
                )
                // The confirmation authenticates the session by itself.
                || http.Features.Get<IActionConfirmationFeature>() is not null
            )
        )
        {
            SessionState session = feature.Identity.Session;
            subject = AuthenticationRules.SubjectKey(
                session.Authentication.Subject
            );
            text.Append("session:").Append(subject);
            if (session.Actor is { } actor)
            {
                text.Append(":by:")
                    .Append(AuthenticationRules.SubjectKey(actor.Subject));
            }
        }
        foreach (
            string consumer in http
                .User.Identities.Where(identity => identity.IsAuthenticated)
                .SelectMany(identity =>
                    identity.FindAll(TasselliClaimTypes.ConsumerId)
                )
                .Select(claim => claim.Value)
                .Where(value => !string.IsNullOrWhiteSpace(value))
        )
        {
            text.Append("consumer:")
                .Append(consumer.Length.ToString(CultureInfo.InvariantCulture))
                .Append(':')
                .Append(consumer);
        }
        if (
            text.Length == 0
            && options.Caller?.Invoke(http) is { Length: > 0 } own
        )
        {
            text.Append("host:").Append(own);
        }
        return text.Length == 0 ? null : new(text.ToString(), subject);
    }
}

// The endpoint filter: finds who asks and claims the key. It runs after the
// authorization of the endpoint, its tenant, its assurance, the confirmation
// of an action and the filters added before it, so all of them decide again on
// a repeat. What the handler checks by itself, such as the tenant it enters
// with RunInTasselliTenantAsync, does not.
internal static class IdempotencyFilter
{
    internal const string Header = "Idempotency-Key";
    internal const string LoggerName = "Tasselli.Idempotency";

    internal static async ValueTask<object?> InvokeAsync(
        EndpointFilterInvocationContext context,
        EndpointFilterDelegate next,
        IdempotencyMetadata metadata
    )
    {
        HttpContext http = context.HttpContext;
        StringValues keys = http.Request.Headers[Header];
        if (keys.Count == 0)
        {
            return metadata.Required
                ? new IdempotencyDenial(
                    Error.Failure(
                        IdempotencyErrors.KeyRequired,
                        "This request needs an Idempotency-Key header."
                    ),
                    StatusCodes.Status400BadRequest,
                    metadata.Operation
                )
                : await next(context);
        }
        if (http.Features.Get<IdempotencyRecorder>() is not { } recorder)
        {
            if (IsKey(keys))
            {
                // The form failed the check of its token.
                return Results.BadRequest();
            }
            return new IdempotencyDenial(
                Error.Failure(
                    IdempotencyErrors.InvalidKey,
                    "Send one Idempotency-Key of 16 to 128 characters from A-Z, a-z, 0-9, '_' and '-'."
                ),
                StatusCodes.Status400BadRequest,
                metadata.Operation
            );
        }
        IServiceProvider services = http.RequestServices;
        TasselliIdempotencyOptions options = services
            .GetRequiredService<IOptions<TasselliIdempotencyOptions>>()
            .Value;
        if (IdempotencyCaller.Of(http, options) is not { } caller)
        {
            return http.User.Identities.Any(identity =>
                identity.IsAuthenticated
            )
                ? throw new InvalidOperationException(
                    "An Idempotency-Key needs a caller, and this identity is neither a Tasselli session nor an API key consumer. Set TasselliIdempotencyOptions.Caller."
                )
                : new IdempotencyDenial(
                    Error.Unauthorized(
                        "Authentication.Unauthorized",
                        "An Idempotency-Key needs an authenticated caller."
                    ),
                    StatusCodes.Status401Unauthorized,
                    metadata.Operation
                );
        }
        string? tenant = services.GetService<ITenantScope>()?.Current;
        // The selected context counts also where the endpoint does not run in
        // it: the handler may read it.
        string? selected = http
            .Features.Get<SessionHttpIdentityFeature>()
            ?.Identity.Session.ContextId;
        string key = keys[0]!;
        var request = new IdempotencyRequest(
            Hash([
                "tasselli.idempotency.v1",
                tenant,
                selected,
                options.Partition?.Invoke(http),
                caller.Text,
                metadata.Operation,
                key,
            ]),
            Fingerprint(http.Request, key, recorder.BodyHash),
            metadata.Operation
        )
        {
            TenantId = tenant,
            SubjectKey = caller.SubjectKey,
        };
        IdempotencyClaim claim;
        try
        {
            claim = await recorder.ClaimAsync(
                services.GetRequiredService<IIdempotencyStore>(),
                request,
                options.Lease,
                http.RequestAborted
            );
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !http.RequestAborted.IsCancellationRequested
            )
        {
            // Never run unrecorded.
            services
                .GetRequiredService<ILoggerFactory>()
                .CreateLogger(LoggerName)
                .LogError(
                    "The Idempotency-Key of operation {Operation} could not be claimed: {ErrorType}.",
                    metadata.Operation,
                    error.GetType().Name
                );
            return new IdempotencyDenial(
                Error.Failure(
                    IdempotencyErrors.Unavailable,
                    "The request was not run; repeat it with the same key."
                ),
                StatusCodes.Status503ServiceUnavailable,
                metadata.Operation
            );
        }
        switch (claim.Outcome)
        {
            case IdempotencyOutcome.Claimed:
                http.Features.Set<IIdempotencyFeature>(
                    new IdempotencyFeature(
                        metadata.Operation,
                        request.KeyHash,
                        recorder
                    )
                );
                object? result = await next(context);
                recorder.Returned = true;
                return result;
            case IdempotencyOutcome.InProgress:
                return InProgress(metadata);
            case IdempotencyOutcome.Mismatch:
                return new IdempotencyDenial(
                    Error.Failure(
                        IdempotencyErrors.KeyReused,
                        "The key belongs to another request; send this one with a new key."
                    ),
                    StatusCodes.Status422UnprocessableEntity,
                    metadata.Operation
                );
            default:
                // The operation does not run, so nobody else spends the ticket
                // that confirmed this repeat. A refusal goes to the
                // confirmation, which answers it.
                if (
                    http.Features.Get<ITasselliActionTicketFeature>() is
                    { } ticket
                )
                {
                    await ticket.ConsumeAsync(http.RequestAborted);
                }
                return IdempotencyResponse.Read(claim.Response) is { } recorded
                    ? recorded
                    : NotRecorded(metadata);
        }
    }

    // One key of 16 to 128 of [A-Za-z0-9_-], the operation key of a
    // confirmation: one header serves both.
    internal static bool IsKey(StringValues values) =>
        values.Count == 1
        && values[0] is { Length: >= 16 and <= 128 } key
        && key.All(item =>
            char.IsAsciiLetterOrDigit(item) || item is '_' or '-'
        );

    // Each part with its length first, and none apart from an empty one, so no
    // two lists share an input.
    internal static void Append(IncrementalHash hash, string? part)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(part ?? "");
        Span<byte> length = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(
            length,
            part is null ? -1 : bytes.Length
        );
        hash.AppendData(length);
        hash.AppendData(bytes);
    }

    internal static IdempotencyDenial InProgress(
        IdempotencyMetadata metadata
    ) =>
        new(
            Error.Conflict(
                IdempotencyErrors.InProgress,
                "The first request with this key is running; repeat it later with the same key."
            ),
            StatusCodes.Status409Conflict,
            metadata.Operation
        );

    internal static IdempotencyDenial NotRecorded(
        IdempotencyMetadata metadata
    ) =>
        new(
            Error.Conflict(
                IdempotencyErrors.ResponseNotRecorded,
                "The request with this key succeeded, and its response was not recorded."
            ),
            StatusCodes.Status409Conflict,
            metadata.Operation
        );

    // What makes two requests the same one. The path is not part of the key:
    // a key used again for another resource is refused, not run.
    private static string Fingerprint(
        HttpRequest request,
        string key,
        ReadOnlySpan<byte> bodyHash
    )
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (
            string? part in new[]
            {
                key,
                request.Method,
                request.PathBase.Value + request.Path.Value,
                request.QueryString.Value,
                request.ContentType,
                request.Headers[HeaderNames.IfMatch].ToString(),
            }
        )
        {
            Append(hash, part);
        }
        hash.AppendData(bodyHash);
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    private static string Hash(ReadOnlySpan<string?> parts)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (string? part in parts)
        {
            Append(hash, part);
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    private sealed record IdempotencyFeature(
        string Operation,
        string Id,
        IdempotencyRecorder Recorder
    ) : IIdempotencyFeature
    {
        public void Forget() => Recorder.Forgotten = true;

        public override string ToString() => "[idempotency feature]";
    }
}

// A refusal of the filter, in the envelope and never cached. The two that a
// repeat can change ask to wait. Its code goes to the log: the status alone
// does not tell a reused key from another refusal of the endpoint.
internal sealed class IdempotencyDenial(
    Error error,
    int status,
    string operation
) : IResult, IStatusCodeHttpResult
{
    private const string RetrySeconds = "5";

    public int? StatusCode => status;

    public Task ExecuteAsync(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        if (
            error.Code
            is IdempotencyErrors.InProgress
                or IdempotencyErrors.Unavailable
        )
        {
            httpContext.Response.Headers.RetryAfter = RetrySeconds;
        }
        ILogger logger = httpContext
            .RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger(IdempotencyFilter.LoggerName);
        if (logger.IsEnabled(LogLevel.Information))
        {
            logger.LogInformation(
                "Operation {Operation} was refused with {ErrorCode}.",
                operation,
                error.Code
            );
        }
        return TasselliDenials.WriteAsync(httpContext, error, status);
    }
}
