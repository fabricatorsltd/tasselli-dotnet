using System.Globalization;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;
using Tasselli.Kernel.Common;
using Tasselli.Kernel.Security;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>
/// Authenticates a request by a shared secret carried in a header (default
/// <c>X-Api-Key</c>). A missing or empty header yields no result, so other schemes
/// can still run and a required-scheme endpoint challenges with 401; a present but
/// unrecognised key fails. The built-in match compares the presented key against
/// <see cref="ApiKeyAuthenticationOptions.Keys"/> in constant time
/// (<see cref="ApiKeyMatcher"/>); a caller wanting a dynamic lookup sets
/// <see cref="ApiKeyAuthenticationOptions.Validator"/> instead. A registered
/// <see cref="IApiKeyResolver"/> replaces both for every scheme, and a scheme
/// that still sets one of them is refused.
/// </summary>
public sealed partial class ApiKeyAuthenticationHandler
    : AuthenticationHandler<ApiKeyAuthenticationOptions>
{
    private static readonly JsonSerializerOptions DefaultSerializerOptions =
        new(JsonSerializerDefaults.Web);
    private readonly IApiKeyResolver? _resolver;
    private ApiKeyUnavailableResult? _unavailable;

    internal bool HasResolver => _resolver is not null;

    // An API key scheme of this request is unavailable and a scheme challenged
    // earlier, that one or another, already wrote the answer.
    private bool UnavailableAnswerStarted =>
        Response.HasStarted
        && Context.Features.Get<ApiKeyUnavailableResult>() is not null;

    /// <summary>Constructs the handler. Called by the authentication framework.</summary>
    public ApiKeyAuthenticationHandler(
        IOptionsMonitor<ApiKeyAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder
    )
        : base(options, logger, encoder) { }

    /// <summary>
    /// Constructs the handler with the preferred identity-aware resolver. The
    /// original constructor remains available for direct construction and for
    /// consumers that still use <see cref="ApiKeyAuthenticationOptions.Keys"/>.
    /// The resolver answers for every scheme, so authentication throws for a
    /// scheme that also sets Keys or a Validator.
    /// </summary>
    public ApiKeyAuthenticationHandler(
        IOptionsMonitor<ApiKeyAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        IApiKeyResolver resolver
    )
        : base(options, logger, encoder)
    {
        _resolver = resolver;
    }

    /// <inheritdoc />
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // ApiKeyResolverValidation refuses this at start for AddApiKey; it does
        // not see options that change later or a scheme added with AddScheme.
        if (
            HasResolver
            && ApiKeyResolverValidation.Conflict(Scheme.Name, Options)
                is { } conflict
        )
        {
            throw new InvalidOperationException(conflict);
        }

        if (
            !Request.Headers.TryGetValue(
                Options.HeaderName,
                out StringValues presented
            )
            || StringValues.IsNullOrEmpty(presented)
            || presented.Count == 1 && string.IsNullOrEmpty(presented[0])
        )
        {
            return AuthenticateResult.NoResult();
        }

        if (
            presented.Count != 1
            || presented[0]!.Length > Options.MaximumKeyLength
        )
        {
            return AuthenticateResult.Fail("Invalid API key.");
        }

        string key = presented[0]!;

        ClaimsPrincipal? principal = ResolvePrincipal(
            key,
            out DateTimeOffset? expiresAt
        );

        ApiKeyAdmission admission = principal is null
            ? ApiKeyAdmission.Refused
            : await AdmissionAsync(principal);

        if (admission.RetryAfterSeconds is { } retryAfterSeconds)
        {
            _unavailable = new ApiKeyUnavailableResult(retryAfterSeconds);
            Context.Features.Set(_unavailable);
            return _unavailable;
        }

        if (principal is null || !admission.IsAdmitted)
        {
            return AuthenticateResult.Fail("Invalid API key.");
        }

        RevocableCredentialMark.Set(Context, Scheme.Name, principal, expiresAt);
        AuthenticationTicket ticket = new(
            principal,
            new AuthenticationProperties { ExpiresUtc = expiresAt },
            Scheme.Name
        );
        return AuthenticateResult.Success(ticket);
    }

    /// <inheritdoc />
    protected override Task HandleChallengeAsync(
        AuthenticationProperties properties
    ) =>
        UnavailableAnswerStarted ? Task.CompletedTask
        : _unavailable is { } unavailable
            ? WriteUnavailableAsync(unavailable.Error)
        : WriteChallengeAsync();

    // A forbid with an unavailable check: another scheme authenticated the
    // request, and the key may have granted what it lacks.
    /// <inheritdoc />
    protected override Task HandleForbiddenAsync(
        AuthenticationProperties properties
    ) =>
        UnavailableAnswerStarted ? Task.CompletedTask
        : _unavailable is { } unavailable
            ? WriteUnavailableAsync(unavailable.Error)
        : WriteEnvelopeAsync(
            Error.Forbidden(
                "Authorization.Forbidden",
                "The API key does not grant the required scope."
            ),
            StatusCodes.Status403Forbidden
        );

    private async ValueTask<ApiKeyAdmission> AdmissionAsync(
        ClaimsPrincipal principal
    )
    {
        if (Options.EvaluateAdmissionAsync is not { } evaluate)
        {
            return await AdmittedAsync(principal)
                ? ApiKeyAdmission.Admitted
                : ApiKeyAdmission.Refused;
        }
        CancellationToken cancellationToken = Context.RequestAborted;
        try
        {
            return await evaluate(Context, principal, cancellationToken);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            LogAdmissionUnavailable(Logger, error.GetType().FullName);
            return ApiKeyAdmission.Unavailable();
        }
    }

    // The host's admission check after a match; false or an exception refuses
    // with the same failure as an unknown key.
    private async ValueTask<bool> AdmittedAsync(ClaimsPrincipal principal)
    {
        if (Options.AdmitAsync is not { } admit)
        {
            return true;
        }
        CancellationToken cancellationToken = Context.RequestAborted;
        try
        {
            return await admit(Context, principal, cancellationToken);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            LogAdmissionFailed(Logger, error.GetType().FullName);
            return false;
        }
    }

    // The exception message may carry what the hook read; log its type only.
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The API key admission hook threw {ExceptionType}; the request is refused."
    )]
    private static partial void LogAdmissionFailed(
        ILogger logger,
        string? exceptionType
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The API key admission check threw {ExceptionType}; the request is answered as unavailable."
    )]
    private static partial void LogAdmissionUnavailable(
        ILogger logger,
        string? exceptionType
    );

    private ClaimsPrincipal? ResolvePrincipal(
        string key,
        out DateTimeOffset? expiresAt
    )
    {
        expiresAt = null;
        if (_resolver is not null)
        {
            ApiKeyIdentity? identity = _resolver.Resolve(key);
            expiresAt = identity?.ExpiresAt;
            return identity is null ? null : PrincipalFrom(identity);
        }

        if (Options.Validator is not null)
        {
            return Options.Validator(key);
        }

        return ApiKeyMatcher.Matches(key, Options.Keys)
            ? DefaultPrincipal()
            : null;
    }

    private ClaimsPrincipal PrincipalFrom(ApiKeyIdentity apiKeyIdentity)
    {
        List<Claim> claims =
        [
            new(TasselliClaimTypes.ConsumerId, apiKeyIdentity.ConsumerId),
            new(
                TasselliClaimTypes.ConsumerName,
                apiKeyIdentity.ConsumerName
            ),
            new(TasselliClaimTypes.KeyId, apiKeyIdentity.KeyId),
        ];
        claims.AddRange(
            apiKeyIdentity.Scopes.Select(static scope => new Claim(
                TasselliClaimTypes.Scope,
                scope
            ))
        );

        return new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
    }

    private async Task WriteEnvelopeAsync(Error error, int statusCode)
    {
        Response.StatusCode = statusCode;
        Response.ContentType = "application/json; charset=utf-8";

        JsonSerializerOptions serializerOptions = Context
            .RequestServices.GetService<IOptions<JsonOptions>>()
            ?.Value.SerializerOptions
            ?? DefaultSerializerOptions;
        ResultEnvelope<object> envelope = new(false, null, error)
        {
            TraceId = TasselliTraceId.Get(Context),
        };
        await JsonSerializer.SerializeAsync(
            Response.Body,
            envelope,
            serializerOptions,
            Context.RequestAborted
        );
    }

    private Task WriteUnavailableAsync(RetryAfterError error)
    {
        // A scheme challenged earlier may have asked for other credentials.
        Response.Headers.Remove(HeaderNames.WWWAuthenticate);
        Response.Headers.CacheControl = "no-store";
        Response.Headers.RetryAfter = error.RetryAfterSeconds.ToString(
            CultureInfo.InvariantCulture
        );
        return WriteEnvelopeAsync(
            error,
            StatusCodes.Status503ServiceUnavailable
        );
    }

    private Task WriteChallengeAsync()
    {
        Response.Headers.WWWAuthenticate = Scheme.Name;
        return WriteEnvelopeAsync(
            Error.Unauthorized(
                "Authentication.Unauthorized",
                "A valid API key is required."
            ),
            StatusCodes.Status401Unauthorized
        );
    }

    private ClaimsPrincipal DefaultPrincipal()
    {
        ClaimsIdentity identity = new(Scheme.Name);
        return new ClaimsPrincipal(identity);
    }
}
