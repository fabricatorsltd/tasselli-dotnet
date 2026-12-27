using System.Collections.Immutable;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

public sealed partial class ExternalLoginBridge
{
    private const string TestProperty = "tasselli.external.test";
    private const string TestCookie = CookiePrefix + "test";

    /// <summary>
    /// Starts a test sign-in. Sets cookies and writes no response body; the caller admits the
    /// administrator first and sends the browser to AuthorizationUrl.
    /// </summary>
    public async Task<ExternalLoginTestStart> BeginTestAsync(
        HttpContext http,
        ExternalLoginTestRequest request
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(request);
        Uri origin = RequireBegin(http);
        ExternalLoginRules.ValidateKey(request.Key);
        if (
            !ExternalLoginRules.Text(request.Owner, 128)
            || !ExternalLoginRules.LocalPath(request.ReturnPath)
        )
        {
            throw ExternalLoginRules.Rejected();
        }

        DateTimeOffset now = _clock.GetUtcNow().ToUniversalTime();
        Secure(http);
        http.Response.Cookies.Delete(TestCookie, TestCookieOptions(now));
        ExternalProviderDefinition? found = await _source.GetAsync(
            request.Key,
            http.RequestAborted
        );
        string browser = ExternalLoginRules.Secret();
        var test = new ExternalLoginTestRun(
            request.Key,
            found?.Key == request.Key ? found.Revision ?? "" : "",
            new(
                ExternalLoginRules.Secret(),
                ExternalLoginRules.Hash(browser),
                request.Owner,
                request.ReturnPath
            )
        );
        try
        {
            test.Step = ExternalLoginTestFailure.Configuration;
            (
                ExternalProviderDefinition definition,
                ExternalProviderDriver driver,
                ExternalProviderBinding binding
            ) = Admit(found, request.Key, allowDisabled: true);
            test.Step = ExternalLoginTestFailure.Other;
            var properties = new AuthenticationProperties
            {
                IssuedUtc = now,
                ExpiresUtc = now + ExternalLoginRules.Lifetime,
            };
            properties.Items[OriginProperty] = origin.AbsoluteUri;
            properties.Items[BindingProperty] = JsonSerializer.Serialize(
                binding
            );
            properties.Items[TestProperty] = JsonSerializer.Serialize(
                test.State
            );
            IAuthenticationHandler handler = await HandlerAsync(
                http,
                definition,
                driver,
                binding,
                test
            );
            int status = http.Response.StatusCode;
            await handler.ChallengeAsync(properties);
            string location = http.Response.Headers.Location.ToString();
            http.Response.Headers.Remove("Location");
            http.Response.StatusCode = status;
            var authorization = new Uri(location);
            http.Response.Cookies.Append(
                CookiePrefix + test.State.FlowId,
                browser,
                Cookie(now + ExternalLoginRules.Lifetime)
            );
            return new(authorization, null);
        }
        catch (Exception) when (!http.RequestAborted.IsCancellationRequested)
        {
            return new(null, new(test.Key, test.Revision, now, test.Step));
        }
    }

    /// <summary>
    /// The last test in this browser, when this owner made it for this provider at most five
    /// minutes ago; null otherwise.
    /// </summary>
    public ExternalLoginTest? ReadTest(
        HttpContext http,
        ExternalProviderKey key,
        string owner
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(owner);
        DateTimeOffset now = _clock.GetUtcNow().ToUniversalTime();
        // Another node may have written the result, with a clock slightly ahead.
        if (
            !http.Request.Cookies.TryGetValue(TestCookie, out string? encoded)
            || _host.TestResult.Unprotect(encoded) is not { } result
            || result.GetString("owner") != TestOwner(owner, key)
            || result.IssuedUtc is not { } finished
            || finished > now + ExternalLoginRules.ClockSkew
            || now - finished > ExternalLoginRules.Lifetime
        )
        {
            return null;
        }

        ExternalLoginTestFailure? failure =
            result.GetString("failure") is not { } reason ? null
            : Enum.TryParse(reason, out ExternalLoginTestFailure known) ? known
            : ExternalLoginTestFailure.Other;
        return new(key, result.GetString("revision") ?? "", finished, failure)
        {
            ProviderError = result.GetString("error"),
            Email = result.GetString("email"),
            EmailVerified = result.GetString("verified") is not null,
            DisplayName = result.GetString("name"),
            Methods = result.GetString("methods") is { } methods
                ? [.. methods.Split('\n')]
                : [],
        };
    }

    // The test a callback belongs to, null for a sign-in. Without the browser
    // that began it the callback is refused and writes no result.
    private static ExternalLoginTestRun? OpenTest(
        HttpContext http,
        AuthenticationProperties properties,
        ExternalProviderBinding binding
    )
    {
        if (!properties.Items.TryGetValue(TestProperty, out string? encoded))
        {
            return null;
        }

        ExternalLoginTestState state =
            JsonSerializer.Deserialize<ExternalLoginTestState>(encoded!)
            ?? throw ExternalLoginRules.Rejected();
        if (
            properties.Items.ContainsKey(IntentProperty)
            || !ExternalLoginRules.IsSecret(state.FlowId)
            || !http.Request.Cookies.TryGetValue(
                CookiePrefix + state.FlowId,
                out string? browser
            )
            || !ExternalLoginRules.IsSecret(browser)
            || ExternalLoginRules.Hash(browser!) != state.BrowserHash
        )
        {
            throw ExternalLoginRules.Rejected();
        }

        return new(binding.Key, binding.Revision, state);
    }

    private async Task CompleteTestAsync(
        TicketReceivedContext ticket,
        ExternalLoginTestRun test,
        ExternalProviderBinding binding
    )
    {
        HttpContext http = ticket.HttpContext;
        (
            ExternalProviderDefinition _,
            ExternalProviderDriver _,
            ExternalProviderBinding? current
        ) = await ResolveAsync(http, binding.Key, test);
        if (current != binding)
        {
            throw ExternalLoginRules.Rejected();
        }

        test.Step = ExternalLoginTestFailure.Other;
        ExternalLoginIdentity identity = test.Identity
            ?? throw ExternalLoginRules.Rejected();
        string? email = Fits(identity.Email, 320) ? identity.Email : null;
        FinishTest(
            http,
            test,
            new(
                test.Key,
                test.Revision,
                _clock.GetUtcNow().ToUniversalTime(),
                null
            )
            {
                Email = email,
                EmailVerified = email is not null && identity.EmailVerified,
                DisplayName = identity.DisplayName,
                Methods = test.Methods,
            }
        );
        ticket.HandleResponse();
    }

    // Called with the exception of a handler, which carries the error code of the
    // provider, or with null for every other failure.
    private Task FailTestAsync(
        HttpContext http,
        ExternalLoginTestRun test,
        Exception? error
    )
    {
        (ExternalLoginTestFailure failure, string? code) = Reason(test, error);
        if (!http.RequestAborted.IsCancellationRequested)
        {
            try
            {
                FinishTest(
                    http,
                    test,
                    new(
                        test.Key,
                        test.Revision,
                        _clock.GetUtcNow().ToUniversalTime(),
                        failure
                    )
                    {
                        ProviderError = IsErrorCode(code) ? code : null,
                    }
                );
                return Task.CompletedTask;
            }
            catch (Exception) when (!http.Response.HasStarted)
            {
                // Without a sealed result the test ends in the generic refusal.
            }
        }
        return OidcLoginBridge.FailAsync(http);
    }

    // The step a request ended at, or what the error code of the provider says
    // about it.
    private static (ExternalLoginTestFailure Failure, string? Code) Reason(
        ExternalLoginRun run,
        Exception? error
    )
    {
        string? code = run.Step
            is ExternalLoginTestFailure.Other
                or ExternalLoginTestFailure.Exchange
            ? error?.Data["error"] as string
            : null;
        return (run.Step, code) switch
        {
            (ExternalLoginTestFailure.Other, { Length: > 0 }) => (
                ExternalLoginTestFailure.Refused,
                code
            ),
            (ExternalLoginTestFailure.Exchange, "invalid_client") => (
                ExternalLoginTestFailure.Credentials,
                code
            ),
            _ => (run.Step, code),
        };
    }

    private void FinishTest(
        HttpContext http,
        ExternalLoginTestRun test,
        ExternalLoginTest result
    )
    {
        var properties = new AuthenticationProperties
        {
            IssuedUtc = result.FinishedAt,
        };
        properties.SetString("owner", TestOwner(test.State.Owner, result.Key));
        properties.SetString("revision", result.Revision);
        properties.SetString("failure", result.Failure?.ToString());
        properties.SetString("error", result.ProviderError);
        properties.SetString("email", result.Email);
        properties.SetString("verified", result.EmailVerified ? "1" : null);
        properties.SetString("name", Cut(result.DisplayName, 256));
        properties.SetString(
            "methods",
            result.Methods.IsEmpty ? null : string.Join('\n', result.Methods)
        );
        string encoded = _host.TestResult.Protect(properties);
        http.Response.Redirect(
            OidcReturnPaths.ToLocation(test.State.ReturnPath)
        );
        http.Response.Cookies.Delete(
            CookiePrefix + test.State.FlowId,
            Cookie(result.FinishedAt)
        );
        http.Response.Cookies.Append(
            TestCookie,
            encoded,
            TestCookieOptions(result.FinishedAt + ExternalLoginRules.Lifetime)
        );
    }

    // The JSON array keeps the owner apart from the ids whatever they contain.
    private static string TestOwner(string owner, ExternalProviderKey key) =>
        ExternalLoginRules.Hash(
            JsonSerializer.Serialize(
                new[] { owner, key.TenantId, key.ProviderId }
            )
        );

    private static ImmutableArray<string> ReadMethods(
        ClaimsPrincipal principal
    ) =>
        [
            .. principal
                .FindAll("amr")
                .Where(claim =>
                    claim.ValueType == ClaimValueTypes.String
                    && ExternalLoginRules.Text(claim.Value, 32)
                    && Fits(claim.Value, 32)
                )
                .Select(claim => claim.Value)
                .Take(8),
        ];

    private static bool IsErrorCode(string? value) =>
        value is { Length: > 0 and <= 64 }
        && value.All(c =>
            char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.'
        );

    private static bool Fits(string? value, int maximum) =>
        value is not null && Encoding.UTF8.GetByteCount(value) <= maximum;

    // At most this many UTF-8 bytes, in whole characters.
    private static string? Cut(string? value, int maximum)
    {
        if (value is null)
        {
            return null;
        }

        byte[] bytes = Encoding.UTF8.GetBytes(value);
        int length = Math.Min(bytes.Length, maximum);
        while (length < bytes.Length && (bytes[length] & 0xC0) == 0x80)
        {
            length--;
        }

        return Encoding.UTF8.GetString(bytes, 0, length);
    }

    private static CookieOptions TestCookieOptions(DateTimeOffset expires)
    {
        CookieOptions options = Cookie(expires);
        options.SameSite = SameSiteMode.Lax;
        return options;
    }
}
