using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

public sealed class NativePasskeyVerifier(
    IStrongAuthenticationStore store,
    IOptions<NativePasskeyOptions> options,
    IHttpContextAccessor http,
    IServiceProvider services
) : IPasskeyVerifier
{
    public async Task<PasskeyOptions> CreateRegistrationAsync(
        AuthenticationAccount account,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var readStore = new PasskeyReadStore(
            store,
            account.Subject.Authority,
            account
        );
        using UserManager<PasskeyUser> manager = Manager(readStore);
        PasskeyHandler<PasskeyUser> handler = Handler(manager);
        AccountDisplayNames? names = await AccountDisplayText.DescribeAsync(
            services.GetService<IAccountDisplayNameSource>(),
            account,
            cancellationToken
        );
        PasskeyCreationOptionsResult result =
            await handler.MakeCreationOptionsAsync(
                new PasskeyUserEntity
                {
                    Id = AuthenticationRules.SubjectKey(account.Subject),
                    Name = AccountDisplayText.Clean(names?.Name)
                        ?? AuthenticationRules.UserId(account.Subject.UserId),
                    DisplayName = AccountDisplayText.Clean(names?.DisplayName)
                        ?? "Account",
                },
                Context()
            );
        return new(
            WithRelyingPartyName(result.CreationOptionsJson),
            result.AttestationState ?? throw Invalid()
        );
    }

    public async Task<PasskeyCredential> VerifyRegistrationAsync(
        AuthenticationAccount account,
        string state,
        string credentialJson,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var readStore = new PasskeyReadStore(
            store,
            account.Subject.Authority,
            account
        );
        using UserManager<PasskeyUser> manager = Manager(readStore);
        PasskeyAttestationResult result = await Handler(manager)
            .PerformAttestationAsync(
                new PasskeyAttestationContext
                {
                    HttpContext = Context(),
                    CredentialJson = credentialJson,
                    AttestationState = state,
                }
            );
        if (
            !result.Succeeded
            || result.UserEntity.Id
                != AuthenticationRules.SubjectKey(account.Subject)
        )
        {
            throw Invalid();
        }
        cancellationToken.ThrowIfCancellationRequested();
        return FromNative(result.Passkey);
    }

    public async Task<PasskeyOptions> CreateAssertionAsync(
        string authority,
        AuthenticationAccount? account,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var readStore = new PasskeyReadStore(store, authority, account);
        using UserManager<PasskeyUser> manager = Manager(readStore);
        PasskeyRequestOptionsResult result = await Handler(manager)
            .MakeRequestOptionsAsync(
                account is null ? null : new PasskeyUser(account),
                Context()
            );
        return new(
            result.RequestOptionsJson,
            result.AssertionState ?? throw Invalid()
        );
    }

    public async Task<VerifiedPasskey> VerifyAssertionAsync(
        string authority,
        AuthenticationAccount? account,
        string state,
        string credentialJson,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        // The untrusted credential ID only selects a candidate. The native
        // verifier must still bind its user handle and verify the full proof.
        AuthenticationAccount candidate = account
            ?? await AssertionCandidateAsync(
                authority,
                credentialJson,
                cancellationToken
            );
        using var readStore = new PasskeyReadStore(store, authority, candidate);
        using UserManager<PasskeyUser> manager = Manager(readStore);
        PasskeyAssertionResult<PasskeyUser> result = await Handler(manager)
            .PerformAssertionAsync(
                new PasskeyAssertionContext
                {
                    HttpContext = Context(),
                    CredentialJson = credentialJson,
                    AssertionState = state,
                }
            );
        if (
            !result.Succeeded
            || account is not null
                && account.Subject != result.User.Account.Subject
            || result.User.Account.Subject.Authority != authority
        )
        {
            throw Invalid();
        }
        cancellationToken.ThrowIfCancellationRequested();
        return new(result.User.Account, FromNative(result.Passkey));
    }

    // The native handler names the relying party after its RP ID. rp.name is
    // display text only: it is neither in clientDataJSON nor in the RP ID hash,
    // so replacing it leaves attestation verification unchanged.
    private string WithRelyingPartyName(string creationOptionsJson)
    {
        string? name = AccountDisplayText.Clean(options.Value.RelyingPartyName);
        if (name is null)
        {
            return creationOptionsJson;
        }
        if (
            JsonNode.Parse(creationOptionsJson) is not JsonObject root
            || root["rp"] is not JsonObject relyingParty
        )
        {
            throw new InvalidOperationException(
                "The WebAuthn creation options carry no relying party."
            );
        }
        relyingParty["name"] = name;
        return root.ToJsonString();
    }

    private HttpContext Context() =>
        http.HttpContext
        ?? throw new InvalidOperationException(
            "A trusted HTTP context is required for WebAuthn."
        );

    private async Task<AuthenticationAccount> AssertionCandidateAsync(
        string authority,
        string credentialJson,
        CancellationToken cancellationToken
    )
    {
        if (
            string.IsNullOrWhiteSpace(credentialJson)
            || credentialJson.Length > 65536
        )
        {
            throw Invalid();
        }
        string id;
        try
        {
            using var document = JsonDocument.Parse(
                credentialJson,
                new JsonDocumentOptions { MaxDepth = 16 }
            );
            if (
                document.RootElement.ValueKind != JsonValueKind.Object
                || !document.RootElement.TryGetProperty(
                    "id",
                    out JsonElement value
                )
                || value.ValueKind != JsonValueKind.String
            )
            {
                throw Invalid();
            }
            id = value.GetString()!;
        }
        catch (JsonException)
        {
            throw Invalid();
        }
        if (id.Length is < 1 or > 2048)
        {
            throw Invalid();
        }
        return await store.FindByPasskeyAsync(authority, id, cancellationToken)
            ?? throw Invalid();
    }

    private PasskeyHandler<PasskeyUser> Handler(
        UserManager<PasskeyUser> manager
    )
    {
        NativePasskeyOptions configured = options.Value;
        if (!configured.IsValid())
        {
            throw new OptionsValidationException(
                nameof(NativePasskeyOptions),
                typeof(NativePasskeyOptions),
                ["Invalid WebAuthn origin configuration."]
            );
        }
        string[] origins =
        [
            .. configured.Origins.Select(value =>
                new Uri(value).GetLeftPart(UriPartial.Authority)
            ),
        ];
        SessionHttpTransport? sessionTransport =
            services.GetService<SessionHttpTransport>();
        return new(
            manager,
            Options.Create(
                new IdentityPasskeyOptions
                {
                    ServerDomain = configured.RelyingPartyId,
                    ChallengeSize = 32,
                    UserVerificationRequirement = "required",
                    ResidentKeyRequirement = "preferred",
                    AttestationConveyancePreference = "none",
                    ValidateOrigin = context =>
                        ValueTask.FromResult(
                            !context.CrossOrigin
                                && context.TopOrigin is null
                                && (
                                    sessionTransport is null
                                        ? origins.Contains(
                                            context.Origin,
                                            StringComparer.Ordinal
                                        )
                                        : sessionTransport.IsPasskeyOriginAllowed(
                                            context.HttpContext,
                                            context.Origin,
                                            origins
                                        )
                                            || configured.BrowserAndroidOrigins.Contains(
                                                context.Origin,
                                                StringComparer.Ordinal
                                            )
                                                && sessionTransport.IsBrowserSession(
                                                    context.HttpContext
                                                )
                                )
                        ),
                }
            )
        );
    }

    private UserManager<PasskeyUser> Manager(
        IUserStore<PasskeyUser> readStore
    ) =>
        new(
            readStore,
            Options.Create(new IdentityOptions()),
            new PasswordHasher<PasskeyUser>(),
            [],
            [],
            new UpperInvariantLookupNormalizer(),
            new IdentityErrorDescriber(),
            services,
            NullLogger<UserManager<PasskeyUser>>.Instance
        );

    private static PasskeyCredential FromNative(UserPasskeyInfo value) =>
        new(
            WebEncoders.Base64UrlEncode(value.CredentialId),
            value.Name ?? "Passkey",
            Convert.ToBase64String(value.PublicKey),
            value.CreatedAt,
            value.SignCount,
            [.. value.Transports ?? []],
            value.IsUserVerified,
            value.IsBackupEligible,
            value.IsBackedUp,
            Convert.ToBase64String(value.AttestationObject),
            Convert.ToBase64String(value.ClientDataJson)
        );

    private static UserPasskeyInfo ToNative(PasskeyCredential value) =>
        new(
            WebEncoders.Base64UrlDecode(value.Id),
            Convert.FromBase64String(value.PublicKey),
            value.CreatedAt,
            value.SignCount,
            [.. value.Transports],
            value.IsUserVerified,
            value.IsBackupEligible,
            value.IsBackedUp,
            Convert.FromBase64String(value.AttestationObject),
            Convert.FromBase64String(value.ClientDataJson)
        )
        {
            Name = value.Name,
        };

    private static StrongAuthenticationException Invalid() =>
        new("Authentication.InvalidProof");

    internal sealed record PasskeyUser(AuthenticationAccount Account);

    private sealed class PasskeyReadStore(
        IStrongAuthenticationStore accounts,
        string authority,
        AuthenticationAccount? snapshot
    ) : IUserStore<PasskeyUser>, IUserPasskeyStore<PasskeyUser>
    {
        public Task<string> GetUserIdAsync(
            PasskeyUser user,
            CancellationToken token
        ) =>
            Task.FromResult(
                AuthenticationRules.SubjectKey(user.Account.Subject)
            );

        public Task<string?> GetUserNameAsync(
            PasskeyUser user,
            CancellationToken token
        ) =>
            Task.FromResult<string?>(
                AuthenticationRules.UserId(user.Account.Subject.UserId)
            );

        public Task<string?> GetNormalizedUserNameAsync(
            PasskeyUser user,
            CancellationToken token
        ) => GetUserNameAsync(user, token);

        public Task<IList<UserPasskeyInfo>> GetPasskeysAsync(
            PasskeyUser user,
            CancellationToken token
        ) =>
            Task.FromResult<IList<UserPasskeyInfo>>([
                .. user.Account.Passkeys.Select(ToNative),
            ]);

        public async Task<PasskeyUser?> FindByPasskeyIdAsync(
            byte[] credentialId,
            CancellationToken token
        )
        {
            AuthenticationAccount? account = await accounts.FindByPasskeyAsync(
                authority,
                WebEncoders.Base64UrlEncode(credentialId),
                token
            );
            return account is null ? null : new PasskeyUser(account);
        }

        public Task<UserPasskeyInfo?> FindPasskeyAsync(
            PasskeyUser user,
            byte[] credentialId,
            CancellationToken token
        )
        {
            string id = WebEncoders.Base64UrlEncode(credentialId);
            PasskeyCredential? credential =
                user.Account.Passkeys.FirstOrDefault(value => value.Id == id);
            return Task.FromResult(
                credential is null ? null : ToNative(credential)
            );
        }

        public Task SetUserNameAsync(
            PasskeyUser user,
            string? name,
            CancellationToken token
        ) => throw ReadOnly();

        public Task SetNormalizedUserNameAsync(
            PasskeyUser user,
            string? name,
            CancellationToken token
        ) => throw ReadOnly();

        public Task<IdentityResult> CreateAsync(
            PasskeyUser user,
            CancellationToken token
        ) => throw ReadOnly();

        public Task<IdentityResult> UpdateAsync(
            PasskeyUser user,
            CancellationToken token
        ) => throw ReadOnly();

        public Task<IdentityResult> DeleteAsync(
            PasskeyUser user,
            CancellationToken token
        ) => throw ReadOnly();

        public Task<PasskeyUser?> FindByIdAsync(
            string id,
            CancellationToken token
        ) =>
            Task.FromResult(
                snapshot is not null
                && AuthenticationRules.SubjectKey(snapshot.Subject) == id
                    ? new PasskeyUser(snapshot)
                    : null
            );

        public Task<PasskeyUser?> FindByNameAsync(
            string name,
            CancellationToken token
        ) => throw ReadOnly();

        public Task AddOrUpdatePasskeyAsync(
            PasskeyUser user,
            UserPasskeyInfo passkey,
            CancellationToken token
        ) => throw ReadOnly();

        public Task RemovePasskeyAsync(
            PasskeyUser user,
            byte[] id,
            CancellationToken token
        ) => throw ReadOnly();

        public void Dispose() { }

        private static NotSupportedException ReadOnly() =>
            new(
                "Passkey writes belong to the authentication transaction store."
            );
    }
}
