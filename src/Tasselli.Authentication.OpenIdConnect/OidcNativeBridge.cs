using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

public sealed partial class OidcLoginBridge
{
    /// <summary>
    /// Product POST after CSRF/native admission. clientBinding is a product-owned
    /// random per-client login secret, recovered by the BFF, never a body UserId.
    /// Persist it across BFF instances and bind linking to the current session.
    /// </summary>
    public async Task<OidcNativeChallenge> BeginNativeAsync(
        HttpContext http,
        OidcProvider provider,
        string clientId,
        OidcLoginContext context,
        string clientBinding
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        OidcNativeClient client = RequireNativeRequest(
            http,
            provider,
            clientId,
            clientBinding
        );
        ValidateContext(context);
        await OidcImpersonation.RefuseLinkAsync(http, context);
        if (context.Purpose == OidcLoginPurpose.Reauthenticate)
        {
            await AuthorizeReauthenticationAsync(http, provider, context);
        }
        DateTimeOffset now = clock.GetUtcNow().ToUniversalTime();
        var challenge = new OidcNativeChallenge(
            RandomSecret(),
            RandomSecret(),
            now + Lifetime
        );
        await intents.CreateAsync(
            new(
                challenge.Id,
                provider.Id,
                NativeBinding(client, challenge.Nonce, clientBinding),
                context,
                now,
                challenge.ExpiresAt
            ),
            http.RequestAborted
        );
        return challenge;
    }

    /// <summary>
    /// Validates an SDK ID token and consumes its challenge exactly once before
    /// the same product completion/reauthentication as the redirect flow. Does
    /// not set cookies or redirect: the authenticated BFF owns local completion.
    /// Errors contain no provider artifacts; cancellation propagates.
    /// </summary>
    public async Task CompleteNativeAsync(
        HttpContext http,
        OidcProvider provider,
        string clientId,
        OidcNativeTokenExchange exchange,
        string clientBinding
    )
    {
        ArgumentNullException.ThrowIfNull(exchange);
        OidcNativeClient client = RequireNativeRequest(
            http,
            provider,
            clientId,
            clientBinding
        );
        if (
            !Secret(exchange.ChallengeId ?? "")
            || !Secret(exchange.Nonce ?? "")
            || !Text(exchange.IdToken, 16_384)
        )
        {
            throw Rejected();
        }
        System.Security.Claims.ClaimsPrincipal validated;
        OidcExternalIdentity identity;
        OidcLoginContext context;
        try
        {
            OidcNativeTokenValidator validator =
                http.RequestServices.GetRequiredService<OidcNativeTokenValidator>();
            (System.Security.Claims.ClaimsPrincipal Principal, string Issuer) =
                await validator.ValidateAsync(
                    provider,
                    client,
                    exchange,
                    http.RequestAborted
                );
            validated = Principal;
            identity = ReadIdentity(Principal, Issuer, provider);
            string binding = NativeBinding(
                client,
                exchange.Nonce!,
                clientBinding
            );
            DateTimeOffset now = clock.GetUtcNow().ToUniversalTime();
            OidcLoginIntent intent = await ConsumeAsync(
                exchange.ChallengeId!,
                provider.Id,
                binding,
                now,
                http.RequestAborted
            ) ?? throw Rejected();
            if (
                intent.Id != exchange.ChallengeId
                || intent.ProviderId != provider.Id
                || intent.BrowserBindingHash != binding
                || intent.CreatedAt.Offset != TimeSpan.Zero
                || intent.ExpiresAt.Offset != TimeSpan.Zero
                || intent.CreatedAt > now + ExternalLoginRules.ClockSkew
                || intent.ExpiresAt <= now
                || intent.ExpiresAt <= intent.CreatedAt
                || intent.ExpiresAt - intent.CreatedAt > Lifetime
            )
            {
                throw Rejected();
            }
            ValidateContext(intent.Context);
            context = intent.Context;
            http.RequestAborted.ThrowIfCancellationRequested();
            if (intent.Context.Purpose == OidcLoginPurpose.Reauthenticate)
            {
                await CompleteReauthenticationAsync(
                    http,
                    provider,
                    intent,
                    identity
                );
            }
            else
            {
                await completion.CompleteAsync(
                    new(intent, identity),
                    http.RequestAborted
                );
            }
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !http.RequestAborted.IsCancellationRequested
            )
        {
            // IdentityModel and product exceptions can contain tokens/PII.
            throw Rejected();
        }
        // Outside the catch: a redemption never fails a completed login.
        await ProviderTokenCapture.RedeemAsync(
            http,
            clock,
            provider,
            client,
            exchange,
            validated,
            identity,
            context
        );
    }

    internal static string ProviderNonce(string nonce, OidcNonceMode mode) =>
        mode == OidcNonceMode.Raw
            ? nonce
            : Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(nonce))
            );

    private static OidcNativeClient RequireNativeRequest(
        HttpContext http,
        OidcProvider provider,
        string clientId,
        string clientBinding
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(provider);
        provider.Validate();
        SecureResponse(http);
        http.RequestAborted.ThrowIfCancellationRequested();
        if (
            !http.Request.IsHttps
            || !HttpMethods.IsPost(http.Request.Method)
            || !http.Request.HasJsonContentType()
            || http.Request.ContentLength > 32_768
            || !Text(clientBinding, 256)
            || clientBinding.Length < 43
        )
        {
            throw Rejected();
        }
        return provider.NativeClients.SingleOrDefault(client =>
            client.Id == clientId
        ) ?? throw Rejected();
    }

    private static string NativeBinding(
        OidcNativeClient client,
        string nonce,
        string binding
    ) =>
        Hash(
            JsonSerializer.Serialize(
                new
                {
                    // Frozen pre-rename value: stored and in-flight data use it.
                    flow = "foundation.oidc.native.v1",
                    client.Id,
                    client.NonceMode,
                    client.ValidAudiences,
                    client.ValidAuthorizedParties,
                    nonce = Hash(nonce),
                    binding = Hash(binding),
                }
            )
        );
}
