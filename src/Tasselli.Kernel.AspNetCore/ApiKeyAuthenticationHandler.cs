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
/// <see cref="ApiKeyAuthenticationOptions.Validator"/> instead.
/// </summary>
public sealed partial class ApiKeyAuthenticationHandler
    : AuthenticationHandler<ApiKeyAuthenticationOptions>
{
    private static readonly JsonSerializerOptions DefaultSerializerOptions =
        new(JsonSerializerDefaults.Web);
    private readonly IApiKeyResolver? _resolver;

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

        ClaimsPrincipal? principal = ResolvePrincipal(key);

        if (principal is null || !await AdmittedAsync(principal))
        {
            return AuthenticateResult.Fail("Invalid API key.");
        }

        AuthenticationTicket ticket = new(principal, Scheme.Name);
        return AuthenticateResult.Success(ticket);
    }

    /// <inheritdoc />
    protected override Task HandleChallengeAsync(
        AuthenticationProperties properties
    ) => WriteChallengeAsync();

    /// <inheritdoc />
    protected override Task HandleForbiddenAsync(
        AuthenticationProperties properties
    ) =>
        WriteEnvelopeAsync(
            Error.Forbidden(
                "Authorization.Forbidden",
                "The API key does not grant the required scope."
            ),
            StatusCodes.Status403Forbidden
        );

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

    private ClaimsPrincipal? ResolvePrincipal(string key)
    {
        if (_resolver is not null)
        {
            ApiKeyIdentity? identity = _resolver.Resolve(key);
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
