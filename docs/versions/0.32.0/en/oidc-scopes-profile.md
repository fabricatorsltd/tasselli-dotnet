# OIDC scopes and optional profile data

Available since **0.20.0**, not included in 0.19.0. Configure provider consent
without replacing the protocol handler or changing existing consumers implicitly.

## Configure exact scopes

Since **0.31.0**, `OidcProvider.Scopes` defaults to `["openid", "email", "profile"]`
for Google and Microsoft, which send the `name` claim (and Google the `picture`
claim) only when `profile` is requested, and to `["openid", "email"]` for Apple. Apple has no
`profile` scope: its name arrives only in the unsigned first-login `user` form
field, which Tasselli ignores. Before 0.31.0 every provider defaulted to
`["openid", "email"]`. The default follows the profile passed to the
constructor; changing `Profile` later with a `with` expression keeps the
earlier default.

An explicit list replaces that default; Tasselli never appends hidden scopes.
To keep the Google or Microsoft consent screen without the profile request, as
before 0.31.0:

```csharp
services.AddTasselliOidc(new OidcProvider(
    "google",
    OidcProviderProfile.Google,
    configuredClientId,
    new Uri("https://login.example.test"))
{
    Scopes = ["openid", "email"],
});
```

The same setting applies to Google, Apple and Microsoft, and to web login,
linking and reauthentication. Choose scope values supported by the provider and
registered application; a Google example is not an Apple consent configuration.
Native SDKs acquire their own tokens: configure their consent request separately.
The backend's audience, issuer, signature, nonce and intent checks remain required.

Lists must contain `openid`, have 1-64 distinct case-sensitive OAuth scope tokens,
and use at most 256 characters per token and 8,192 characters including separators.
Empty/default arrays, null items, duplicates, whitespace, quotes, backslashes,
non-ASCII characters and control characters fail registration. Tasselli does
not maintain a provider-specific allowlist for consumer scopes.

## Read optional profile claims

`OidcExternalIdentity.DisplayName` and `PictureUrl` carry optional `name` and
`picture` claims from the validated ID token in both web and native completion.
An absent claim produces null. Profile availability depends on the provider,
consent and the actual token; requesting a scope does not guarantee a claim.
Tasselli does not call UserInfo, Microsoft Graph or an image endpoint.
Apple's unsigned first-login `user` payload remains excluded.

Names must be nonempty string claims of at most 512 characters with no control
characters. Picture claims must be strings of at most 2,048 characters containing
an absolute HTTPS URI without user information. Duplicate, invalid or non-string
materialized claims reject authentication before consuming the intent or
completing login. These checks apply after the official handler normalizes JSON
claims: a single-string array can become one string claim, while an empty array
can become an absent claim. They do not enforce raw JSON scalar syntax.

Treat this data as presentation hints, not verified legal names, account keys or
authorization. Keep external keys based on the validated issuer and subject.
Escape names when rendering. If a product downloads or proxies pictures, it must
apply its own outbound destination, size, media-type and privacy restrictions;
a signed image URL does not authorize server-side access to that destination.
Provider tokens remain excluded from completion, responses and diagnostic strings.

## Read optional email claims

From **0.21.2**, `OidcExternalIdentity.EmailDomainOwnerVerified` carries the
signed `xms_edov` claim and `IsPrivateEmail` carries the signed `is_private_email`
claim, in both web and native completion. Tasselli reads both from the
validated ID token whichever provider signed it. An absent claim produces null.

Microsoft emits `xms_edov` only when the app registration enables it as an
optional ID token claim together with `email`; Tasselli cannot make Microsoft
send it. Apple sets `is_private_email` to true for a private relay address.

Each claim may occur at most once, as a JSON boolean or the lowercase string `true` or
`false`. Any other value or a duplicate rejects authentication before consuming
the intent or completing login. As with profile claims, these checks apply after
the official handler normalizes JSON claims, not to raw JSON scalar syntax.
Neither claim changes `EmailVerified`, which still reflects only `email_verified`.
Both are provider data, not account authority. Each value is meaningful only for
the issuer that defines it: Microsoft for `xms_edov`, Apple for `is_private_email`.
Any other issuer can send the same claim names, so check `Issuer` or `ProviderId`
before using a value. The product decides whether and how to use them.

The scope grammar follows [OAuth 2.0 section 3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3);
profile names follow [OpenID Connect standard claims](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims).
