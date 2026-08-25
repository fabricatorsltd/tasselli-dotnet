using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>
/// Authenticates a request by a shared secret carried in a header (default
/// <c>X-Api-Key</c>). A missing or empty header yields no result, so other schemes
/// can still run and a required-scheme endpoint challenges with 401; a present but
/// unrecognised key fails. The built-in match compares the presented key against
/// <see cref="ApiKeyAuthenticationOptions.Keys"/> in constant time
/// (<see cref="ApiKeyMatcher"/>); a caller wanting a dynamic lookup sets
/// <see cref="ApiKeyAuthenticationOptions.Validator"/> instead.
/// </summary>
public sealed class ApiKeyAuthenticationHandler : AuthenticationHandler<ApiKeyAuthenticationOptions>
{
    /// <summary>Constructs the handler. Called by the authentication framework.</summary>
    public ApiKeyAuthenticationHandler(
        IOptionsMonitor<ApiKeyAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : base(options, logger, encoder)
    {
    }

    /// <inheritdoc />
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(Options.HeaderName, out StringValues presented)
            || StringValues.IsNullOrEmpty(presented))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        string key = presented.ToString();

        ClaimsPrincipal? principal = Options.Validator is not null
            ? Options.Validator(key)
            : ApiKeyMatcher.Matches(key, Options.Keys) ? DefaultPrincipal() : null;

        if (principal is null)
        {
            return Task.FromResult(AuthenticateResult.Fail("Invalid API key."));
        }

        AuthenticationTicket ticket = new(principal, Scheme.Name);
        return Task.FromResult(AuthenticateResult.Success(ticket));
    }

    private ClaimsPrincipal DefaultPrincipal()
    {
        ClaimsIdentity identity = new(Scheme.Name);
        return new ClaimsPrincipal(identity);
    }
}
