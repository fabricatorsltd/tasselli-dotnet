using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

// The native half of the capture: the authorization code of a platform SDK
// is redeemed at the provider's pinned token endpoint after the product's
// completion returned. Nothing here can fail a login; every outcome is
// counted by code, and no token, code or secret leaves this file except to
// the sinks.
internal static partial class ProviderTokenCapture
{
    private const int MaximumCode = 4096;
    private static readonly TimeSpan RedemptionBudget = TimeSpan.FromSeconds(
        10
    );

    // Call after the completion returned for the native login. Throws only
    // when RequestAborted fired, as the bridge does today.
    internal static async Task RedeemAsync(
        HttpContext http,
        TimeProvider clock,
        OidcProvider provider,
        OidcNativeClient client,
        OidcNativeTokenExchange exchange,
        ClaimsPrincipal validated,
        OidcExternalIdentity identity,
        OidcLoginContext context
    )
    {
        if (
            provider.TokenRetention == ProviderTokenRetention.None
            || client.CodeRedemptionClientId is not { } clientId
            || context.Purpose == OidcLoginPurpose.Reauthenticate
            || exchange.AuthorizationCode is not { } code
        )
        {
            return;
        }
        if (
            !validated
                .FindAll("aud")
                .Any(claim =>
                    string.Equals(
                        claim.Value,
                        clientId,
                        StringComparison.Ordinal
                    )
                )
        )
        {
            // A configuration gap, not an attack.
            Finish(http, provider.Id, "audience-missing");
            return;
        }
        if (code.Length is 0 or > MaximumCode || code.Any(char.IsControl))
        {
            // The code is auxiliary: the login goes on.
            Finish(http, provider.Id, "invalid");
            return;
        }
        Redeemed redeemed;
        try
        {
            using var timeout = new CancellationTokenSource(
                RedemptionBudget,
                clock
            );
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(
                http.RequestAborted,
                timeout.Token
            );
            redeemed = await RedeemCodeAsync(
                http,
                provider,
                client,
                clientId,
                code,
                exchange.Nonce,
                identity,
                linked.Token
            );
        }
        catch (OperationCanceledException)
            when (http.RequestAborted.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            // Our own budget, a network failure or anything unexpected.
            redeemed = new("unavailable", null);
        }
        if (redeemed.Outcome is { } outcome)
        {
            Finish(http, provider.Id, outcome);
            return;
        }
        await FinishAsync(
            http,
            clock,
            provider.TokenRetention,
            ProviderAccountKey.Of(identity),
            context,
            redeemed.Tokens,
            ProviderTokenOrigin.NativeCode
        );
    }

    private static void Finish(
        HttpContext http,
        string providerId,
        string outcome
    )
    {
        Count(ProviderTokenOrigin.NativeCode, outcome);
        Log(http, providerId, outcome);
    }

    private static async Task<Redeemed> RedeemCodeAsync(
        HttpContext http,
        OidcProvider provider,
        OidcNativeClient client,
        string clientId,
        string code,
        string nonce,
        OidcExternalIdentity identity,
        CancellationToken cancellationToken
    )
    {
        // Only Apple and Google start with a CodeRedemptionClientId; their
        // token endpoints are constants, discovery is never read. Neither
        // takes a redirect_uri for a native code. Any other profile sends
        // nothing and asks for no secret.
        Uri? endpoint = provider.Profile switch
        {
            OidcProviderProfile.Google => FixedRevocationTransport.GoogleToken,
            OidcProviderProfile.Apple => FixedRevocationTransport.AppleToken,
            _ => null,
        };
        if (endpoint is null)
        {
            return new("unavailable", null);
        }
        string secret;
        try
        {
            secret = await ProviderTokenRevocation.FixedSecretAsync(
                http.RequestServices.GetService<IOidcClientSecretSource>(),
                provider.Id,
                provider.ClientId,
                clientId,
                cancellationToken
            );
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return new("secret-unavailable", null);
        }
        string body;
        try
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Post,
                endpoint
            )
            {
                Content = new FormUrlEncodedContent([
                    new("grant_type", "authorization_code"),
                    new("code", code),
                    new("client_id", clientId),
                    new("client_secret", secret),
                ]),
            };
            using HttpResponseMessage response = await http
                .RequestServices.GetRequiredService<FixedRevocationTransport>()
                .Client(endpoint)
                .SendAsync(request, cancellationToken);
            int status = (int)response.StatusCode;
            if (status is 429 or >= 500)
            {
                return new("unavailable", null);
            }
            if (status is < 200 or >= 300)
            {
                // invalid_grant for a reused or unknown code, or a client
                // the provider refuses: the description is never read.
                return new("rejected", null);
            }
            body = await response.Content.ReadAsStringAsync(cancellationToken);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return new("unavailable", null);
        }
        if (
            !TryRead(
                body,
                clientId,
                provider,
                out string? idToken,
                out CapturedTokens? tokens
            )
        )
        {
            return new("invalid", null);
        }
        if (idToken is null)
        {
            return new("no-id-token", null);
        }
        ClaimsPrincipal principal;
        string issuer;
        try
        {
            (principal, issuer) = await http
                .RequestServices.GetRequiredService<OidcNativeTokenValidator>()
                .ValidateRedeemedAsync(
                    provider,
                    clientId,
                    idToken,
                    OidcLoginBridge.ProviderNonce(nonce, client.NonceMode),
                    // Apple repeats the nonce of the authorization request;
                    // Google drops it from a native code's ID token.
                    provider.Profile == OidcProviderProfile.Apple,
                    cancellationToken
                );
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return new("invalid", null);
        }
        Claim[] subjects = [.. principal.FindAll("sub")];
        if (subjects.Length != 1)
        {
            return new("invalid", null);
        }
        if (provider.Profile == OidcProviderProfile.Google)
        {
            issuer = OidcIssuers.Canonical(issuer);
        }
        if (
            !string.Equals(issuer, identity.Issuer, StringComparison.Ordinal)
            || !string.Equals(
                subjects[0].Value,
                identity.Subject,
                StringComparison.Ordinal
            )
        )
        {
            Signal(http, provider.Id);
            return new("mismatch", null);
        }
        return new(null, tokens);
    }

    // The members of a token response that the capture reads; false when the
    // body is no JSON object. A missing id_token is a null idToken.
    private static bool TryRead(
        string body,
        string clientId,
        OidcProvider provider,
        out string? idToken,
        out CapturedTokens? tokens
    )
    {
        idToken = null;
        tokens = null;
        try
        {
            using var document = JsonDocument.Parse(body);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }
            idToken = Member(root, "id_token");
            tokens = new CapturedTokens(
                clientId,
                Member(root, "refresh_token"),
                Member(root, "access_token"),
                Member(root, "expires_in"),
                Member(root, "scope"),
                provider.Scopes
            );
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // A string member, or a number written as text (expires_in); anything
    // else reads as absent.
    private static string? Member(JsonElement root, string name) =>
        root.TryGetProperty(name, out JsonElement value)
            ? value.ValueKind switch
            {
                JsonValueKind.String => value.GetString(),
                JsonValueKind.Number => value.GetRawText(),
                _ => null,
            }
            : null;

    // A code redeemed to another account's ID token: High, for each one.
    private static void Signal(HttpContext http, string providerId)
    {
        if (
            http.RequestServices.GetService<ISecuritySignalWriter>()
            is not { } writer
        )
        {
            return;
        }
        try
        {
            writer.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    SecurityRules.ProviderTokenSubjectMismatch,
                    SecuritySeverity.High,
                    (
                        http.RequestServices.GetService<TimeProvider>()
                        ?? TimeProvider.System
                    ).GetUtcNow()
                )
                {
                    Detail = "provider=" + providerId,
                }
            );
        }
        catch (Exception)
        {
            // A broken writer never changes the outcome.
        }
    }

    // Either an outcome that ended the capture, or the tokens to deliver.
    private readonly record struct Redeemed(
        string? Outcome,
        CapturedTokens? Tokens
    );
}
