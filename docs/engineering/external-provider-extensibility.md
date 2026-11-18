# Extensible external login providers

Status: supplied in Foundation 0.21.0. Version 0.20.0 adds configurable
scopes and optional signed profile claims to the existing Google, Apple and
Microsoft profiles; it does not yet register arbitrary OAuth/OIDC platforms.

See the [integration guide](../content/runtime-external-login.md) and
[Italian guide](../translations/it/runtime-external-login.md). The 0.20.0 package behavior is unchanged. Consumers upgrade explicitly and
retain ownership of runtime configuration persistence and final admission.

## Confirmed product requirement

Consumers must add providers without updating Foundation for each platform.
Support both trusted host startup registration and runtime configuration per
tenant. Consumers own configuration persistence, management authorization,
secret storage and UI. Tenant configuration must not load executable plugins;
runtime definitions can select only drivers registered by the trusted host.

## Separate the protocols

Provide a generic OIDC driver using the maintained ASP.NET Core handler,
discovery, explicit issuer/audience/algorithm policies and stable `sub` binding.
Keep Google/Apple/Microsoft as convenience presets, not a closed provider list.
LinkedIn's sign-in product exposes OIDC and can use the same generic path.

Provide an OAuth 2.0 code-flow driver for services such as GitHub and Discord.
The host supplies exact approved authorization/token/self-profile endpoints,
role-specific origins, scopes, client-authentication/PKCE policy
and a typed identity reader. Common profile formats can use bounded declarative
field mapping; extra API requests and provider-specific semantics belong in a
small consumer plugin, not a script or growing enum inside Foundation.

OAuth-only identity comes from an authenticated provider API after the server's
own correlated code exchange. It must not be represented as a signed OIDC claim
or fresh provider `auth_time`. Do not accept arbitrary client-supplied access
tokens as a generic native-login shortcut. Preserve explicit native OIDC exchange
separately and use the system-browser/BFF code path where supported for OAuth.

## Preserve the existing admission boundary

Both drivers must reuse bounded, durable one-use intents, current product
admission, explicit account linking and BFF completion. Stable external keys
include protocol, trusted driver/identity authority, tenant/provider/client
namespace and stable subject/API user ID,
never a display username or matching email address. Email verification and
reauthentication capabilities require explicit provider evidence; refreshing
an OAuth token or forcing account selection is not fresh authentication.

Tokens stay server-side. Login consent does not establish a durable mailbox or
CRM grant. Such connections retain their separate purpose-bound authorization,
protected storage and disconnect lifecycle.

## Runtime configuration and acceptance

Resolve an immutable configuration snapshot bound to the admitted tenant,
provider, client namespace and revision. Bind the login intent to that snapshot
and recheck current enablement, ownership and revision at completion. Reject a
changed/disabled configuration instead of silently completing against different
endpoints or credentials. Isolate named options, discovery/key caches and
secret resolution across tenants and revisions. Credential rotation needs an
explicit compatibility policy, never an implicit cross-revision fallback.

Only authorized administration may supply endpoints. Apply the host's explicit
outbound-network policy, HTTPS/redirect restrictions and bounded response/time
budgets; browser input must not choose token/UserInfo/discovery destinations.
Keep public BFF origin/callback configuration trusted and independent of that
input. Prove both startup and runtime registration, tenant/revision isolation,
reload/disable races, callback replay, SSRF rejection, provider-specific profile
mapping and unavailable reauthentication through controlled protocol fixtures.

Primary references: [GitHub OAuth](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps),
[Discord OAuth](https://docs.discord.com/developers/topics/oauth2) and
[LinkedIn OIDC](https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/sign-in-with-linkedin-v2).
