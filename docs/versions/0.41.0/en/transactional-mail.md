# Send transactional mail from Microsoft 365 or Google Workspace

This guide is for the operator who sets up password resets, invitations and
other transactional mail for a Tasselli host. It explains why relayed mail
fails authentication, prepares DNS, and configures one of the two app-only
senders:

- `AddTasselliGraphSystemMail` in `Tasselli.Mailing.MicrosoftGraph`, which
  sends through Microsoft Graph `sendMail` from one Microsoft 365 mailbox;
- `AddTasselliGoogleSystemMail` in `Tasselli.Mailing.Google`, which sends
  through the Gmail API from one Google Workspace mailbox.

Each sender registers the host's
`IMailTransport` in place of SMTP from `AddTasselliMail`; register only one,
because a second registration of any of the three throws at startup. The Tasselli contract for the Graph
sender is in [connected mail](/tasselli-dotnet/0.41.0/en/connected-mail#app-only-microsoft-graph-sender).
Tasselli does not run any of the tenant steps below or check that they were
done.

## Why relayed mail lands in junk

A common first setup sends from the application to an on-premises SMTP server,
which relays to a Microsoft 365 inbound connector, or sends to
`smtp-relay.gmail.com` authenticated only by IP address. The message carries a
`From` address in your domain, but the receiving server sees a connection and a
message that your domain's records do not vouch for. Open the headers of a
message that landed in junk and look for a line like this:

```text
ARC-Authentication-Results: i=1; mx.example.net;
       spf=softfail smtp.mailfrom=example.com;
       dkim=none;
       dmarc=fail header.from=example.com
```

`ARC-Authentication-Results` records the authentication results that an
ARC-participating server saw when the message arrived, and `i=1` is the first
set in the chain ([RFC 8617](https://datatracker.ietf.org/doc/html/rfc8617),
sections 4.1.1 and 4.2.1). So these are the results at the first hop that
checked the message, before any later forwarding:

- `spf=softfail`: the server that connected is not listed in the SPF record of
  the envelope sender domain, and the record ends in `~all`. Relaying breaks SPF
  because the relaying server is not authorized for the sending domain
  ([Microsoft: email authentication](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-about)).
- `dkim=none`: the message reached that hop with no DKIM signature.
- `dmarc=fail`: DMARC needs SPF or DKIM to pass for a domain aligned with the
  `From` domain. Neither did. Microsoft's DMARC guide lists this exact case,
  "Service not included in SPF and not DKIM-signing"
  ([Microsoft: DMARC](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dmarc-configure)).

A later server can add its own ARC set, but it cannot turn this `fail` into a
pass. A receiver may accept results from an ARC sealer it trusts, and the sealed
results here already say `fail`.

### Why adding the backend IP to SPF is the wrong fix

Microsoft documents this for its IP-based relay connector, where the static IP
must be added to SPF
([Microsoft: relay from a device or application](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/how-to-set-up-a-multifunction-device-or-application-to-send-email-using-microsoft-365-or-office-365)).
It can make SPF pass on that path, but it is a poor fix for application mail:

- it authorizes everything that can send from that IP to use your whole domain,
  not just this application;
- it works only for a static, unshared public IP: Microsoft does not allow
  dynamic IPs for the connector or relaying from a third-party hosted service
  such as Azure, so container hosts and cloud egress usually do not qualify;
- the message is still unsigned, so DMARC rests on SPF alone, and SPF breaks
  again as soon as the message is forwarded;
- the relay stays one more server to run, patch and monitor.

### Why sending from inside the tenant fixes it

With Graph `sendMail` or the Gmail API, the provider creates the message in the
sender's mailbox and sends it from its own outbound servers. Those servers are
covered by the provider's SPF include, and the provider signs the message with
your domain's DKIM key once DKIM is enabled. SPF and DKIM then both pass for your
domain, so DMARC passes. No relay, connector or static IP is involved, and the
application authenticates with OAuth instead of an SMTP password.

## Prepare DNS

Do this before the first send. Each step can take hours to take effect.

### SPF

Publish one SPF TXT record at the domain apex. A domain may have only one.

| Provider | Record |
| --- | --- |
| Microsoft 365 only | `v=spf1 include:spf.protection.outlook.com -all` |
| Google Workspace only | `v=spf1 include:_spf.google.com ~all` |

Microsoft recommends `-all`; Google recommends `~all`. If the domain also uses
other services, add their includes to the same record and stay within 10 DNS
lookups: `include`, `a`, `mx`, `exists` and `redirect` count, `ip4` and `ip6` do
not. Microsoft advises sending from a subdomain for services you do not control
([Microsoft: SPF](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-spf-configure),
[Google: SPF](https://knowledge.workspace.google.com/admin/security/set-up-spf)).

### DKIM for Microsoft 365

Microsoft 365 uses two CNAME records, `selector1._domainkey` and
`selector2._domainkey`. Their targets depend on the tenant and on when the domain
was added (the target format changed in May 2025), so read them from Exchange
Online PowerShell instead of composing them:

```powershell
Connect-ExchangeOnline
Get-DkimSigningConfig -Identity example.com | Format-List Name,Enabled,Status,Selector1CNAME,Selector2CNAME
```

If the domain has no signing configuration yet, create one with
`New-DkimSigningConfig -DomainName example.com -Enabled $false -KeySize 2048`;
the key size defaults to 1024. Publish both CNAME records, then enable signing in
the Microsoft Defender portal under **Email & collaboration** > **Policies &
rules** > **Threat policies** > **Email authentication settings** > **DKIM**, or
with `Set-DkimSigningConfig -Identity example.com -Enabled $true`
([Microsoft: DKIM](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure)).

### DKIM for Google Workspace

In the Google Admin console, go to **Menu** > **Apps** > **Google Workspace** >
**Gmail** > **Authenticate email**:

1. Select the domain in **Selected domain** and click **Generate New Record**.
2. Choose a **2048** bit key, keep the default prefix selector `google`, and click
   **Generate**. Use 1024 only if your DNS host does not support 2048-bit keys.
3. Publish the TXT record at `google._domainkey` with the generated
   `v=DKIM1; k=rsa; p=...` value. Do not click **Start authentication** yet.
4. Once the record resolves, return to the page and click **Start
   authentication**. The status changes to "Authenticating email with DKIM".

DKIM can take up to 48 hours to start working, and you cannot check it by sending
a message to yourself
([Google: DKIM](https://knowledge.workspace.google.com/admin/security/set-up-dkim)).

### DMARC

Publish a TXT record at `_dmarc.example.com`. Start in monitoring mode and
collect aggregate reports:

```text
v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com
```

Google asks you to wait 48 hours after setting up SPF and DKIM. Both providers
describe the same rollout
([Google: DMARC rollout](https://knowledge.workspace.google.com/admin/security/recommended-dmarc-rollout),
[Microsoft: DMARC](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dmarc-configure)):

1. Keep `p=none` for at least a week and read the reports. Every legitimate
   source should show SPF or DKIM passing for your domain.
2. Move to `p=quarantine` with a small `pct`, for example `pct=10`, then raise
   `pct` step by step to 100.
3. Move to `p=reject`, again starting with a low `pct` if you prefer.

Gmail does not support `ruf`, and Microsoft 365 sends only aggregate `rua`
reports. When the `rua` address is in another domain, that domain must publish a
`example.com._report._dmarc` TXT record.

### Read the headers

- In Gmail on the web, open the message, click **More** next to **Reply**, then
  **Show original**
  ([Google: view headers](https://support.google.com/mail/answer/29436)).
- In classic Outlook, open the message and use **File** > **Properties** >
  **Internet headers**. Paste the headers into the
  [Message Header Analyzer](https://mha.azurewebsites.net/) for a readable view
  ([Microsoft: message headers](https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo)).

A message sent through the tenant shows `spf=pass`, `dkim=pass header.d=example.com`
and `dmarc=pass header.from=example.com` in `Authentication-Results`. Microsoft
adds `compauth=pass`.

## Microsoft 365 step by step

### Choose an authorization mode

The Graph sender works the same way in both modes: it requests an app-only token
and calls `sendMail` for its bound `MailboxId`. The difference is how far the
tenant lets that app reach.

- **Mode A, restricted (recommended).** Exchange RBAC for Applications assigns
  the `Application Mail.Send` role over a management scope or an administrative
  unit that contains only the sender mailbox.
- **Mode B, tenant-wide.** The Microsoft Graph `Mail.Send` application permission
  with admin consent. The app can then send as any mailbox in the tenant, and the
  only limits are Tasselli's bound `MailboxId` and `AllowedSenders`, which
  protect against mistakes in the host, not against a stolen credential.

| | Mode A, restricted | Mode B, tenant-wide |
| --- | --- | --- |
| Scope | Mailboxes in the management scope or administrative unit | Every mailbox in the tenant |
| Setup effort | Entra app plus Exchange Online PowerShell, as Organization Management or Exchange Administrator | Entra admin center only; admin consent needs at least a Privileged Role Administrator |
| Blast radius if the certificate leaks | Mail sent as the scoped mailbox | Mail sent as any user in the tenant, outside Tasselli's checks |
| Propagation time | 30 minutes to 2 hours of Exchange caching | Microsoft documents no delay; confirm with a test send |

Mode B is acceptable when the tenant is dedicated to the application's mail and
holds no other users' mailboxes, or for a quick start in a test tenant that you
plan to move to Mode A. In a tenant with real users, use Mode A. Do not combine
the modes: permissions from Entra and from RBAC for Applications add up, so an
Entra `Mail.Send` grant removes the scoping of Mode A
([Microsoft: RBAC for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)).

### Register the application

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), browse to
   **Entra ID** > **App registrations** and select **New registration**.
2. Name it, choose the single-tenant option and register it.
3. Record the **Application (client) ID** and your directory (tenant) ID
   ([Microsoft: register an application](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app)).

In Mode A, do **not** add the Microsoft Graph `Mail.Send` application permission
under **API permissions**, and remove it if it is already granted. Entra and
Exchange permissions are combined, so a tenant-wide Entra grant removes the
mailbox scoping
([Microsoft: RBAC for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)).

### Create and upload the certificate

Use an RSA certificate of at least 2048 bits; Entra ID supports only RSA. On
Windows, Microsoft's example creates one with PowerShell
([Microsoft: self-signed certificate](https://learn.microsoft.com/en-us/entra/identity-platform/howto-create-self-signed-certificate)):

```powershell
$certname = "example-system-mail"
$cert = New-SelfSignedCertificate -Subject "CN=$certname" -CertStoreLocation "Cert:\CurrentUser\My" -KeyExportPolicy Exportable -KeySpec Signature -KeyLength 2048 -KeyAlgorithm RSA -HashAlgorithm SHA256
Export-Certificate -Cert $cert -FilePath ".\$certname.cer"
$mypwd = Read-Host -AsSecureString -Prompt "PFX password"
Export-PfxCertificate -Cert $cert -FilePath ".\$certname.pfx" -Password $mypwd
```

On Linux or macOS, OpenSSL produces the same pair
([OpenSSL req](https://docs.openssl.org/3.0/man1/openssl-req/),
[OpenSSL pkcs12](https://docs.openssl.org/3.0/man1/openssl-pkcs12/)):

```bash
openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
  -subj "/CN=example-system-mail" -keyout system-mail.key -out system-mail.crt
openssl pkcs12 -export -inkey system-mail.key -in system-mail.crt -out system-mail.pfx
```

In the app registration, open **Certificates & secrets** > **Certificates** >
**Upload certificate** and upload only the public part (`.cer`, `.crt` or `.pem`)
([Microsoft: certificate credentials](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials)).
Keep the `.pfx` and its password in your secret store and delete the private key
files from the workstation. A self-signed certificate created this way is valid
for one year.

### Mode A restrict the app with RBAC for Applications

Use Exchange RBAC for Applications. You need the Organization Management role
group or the Exchange Administrator role. Take both IDs from **Enterprise
applications** in Entra, not from **App registrations**: `<client-id>` is the
application ID and `<service-principal-object-id>` is the enterprise
application's object ID.

```powershell
Connect-ExchangeOnline
New-ServicePrincipal -AppId <client-id> -ObjectId <service-principal-object-id> -DisplayName "Example system mail"
New-ManagementScope -Name "Example noreply" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'noreply@example.com'"
New-ManagementRoleAssignment -App <client-id> -Role "Application Mail.Send" -CustomResourceScope "Example noreply"
Test-ServicePrincipalAuthorization -Identity <client-id> -Resource noreply@example.com
```

`Test-ServicePrincipalAuthorization` should report `InScope` as `True` for the
mailbox, and `False` for any other mailbox you test. It ignores permissions
granted in Entra, so it cannot reveal a leftover Entra `Mail.Send` grant: check
**API permissions** yourself. Exchange caches role assignments for 30 minutes to
2 hours, while the test cmdlet bypasses that cache, so sending can fail with
`AccessDenied` for a while after the test passes. An administrative unit is an
alternative scope, through `-RecipientAdministrativeUnitScope`
([Microsoft: RBAC for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac),
[New-ManagementRoleAssignment](https://learn.microsoft.com/en-us/powershell/module/exchange/new-managementroleassignment),
[Test-ServicePrincipalAuthorization](https://learn.microsoft.com/en-us/powershell/module/exchange/test-serviceprincipalauthorization)).

### Mode B grant tenant-wide Mail.Send

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), browse to
   **Entra ID** > **App registrations** and select the application.
2. Select **API permissions** > **Add a permission** > **Microsoft Graph** >
   **Application permissions**.
3. Under **Select permissions**, select `Mail.Send`, then **Add permissions**.
4. Select **Grant admin consent for** your tenant and confirm. This needs at
   least the Privileged Role Administrator role
   ([Microsoft: application permissions](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-access-web-apis),
   [Microsoft: update permissions](https://learn.microsoft.com/en-us/entra/identity-platform/howto-update-permissions)).

`Mail.Send` as an application permission lets the app send mail as any user
without a signed-in user. Treat the certificate as a credential for every mailbox
in the tenant: keep it in a secret store, rotate it, and restrict who can read it.

### Legacy Application Access Policy

An Application Access Policy is the legacy way to restrict Mode B: it constrains
only permissions granted in Entra. Microsoft has replaced it with RBAC for
Applications and asks you not to create new policies
([New-ApplicationAccessPolicy](https://learn.microsoft.com/en-us/powershell/module/exchange/new-applicationaccesspolicy),
[Microsoft: RBAC for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)).
If a tenant still uses one, keep the Entra `Mail.Send` grant with admin consent
and restrict it to the members of a mail-enabled security group that contains
only the sender mailbox:

```powershell
New-ApplicationAccessPolicy -AppId <client-id> -PolicyScopeGroupId noreply-senders@example.com -AccessRight RestrictAccess -Description "Example system mail"
Test-ApplicationAccessPolicy -AppId <client-id> -Identity noreply@example.com
```

### Move from Mode B to Mode A

Microsoft's migration guidance adds the scoped RBAC assignment first and removes
the Entra consent last, so sending continues throughout
([Microsoft: RBAC for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)):

1. Create the service principal, the management scope and the role assignment as
   in [Mode A](/tasselli-dotnet/0.41.0/en/transactional-mail#mode-a-restrict-the-app-with-rbac-for-applications),
   and check the mailbox with `Test-ServicePrincipalAuthorization`.
2. Wait at least 2 hours, so the Exchange cache serves the new assignment.
3. In **API permissions**, select the `Mail.Send` permission, choose **Revoke
   admin consent**, then remove the permission
   ([Microsoft: update permissions](https://learn.microsoft.com/en-us/entra/identity-platform/howto-update-permissions)).
4. If an Application Access Policy restricted Mode B, find it with
   `Get-ApplicationAccessPolicy` and remove it with
   [`Remove-ApplicationAccessPolicy`](https://learn.microsoft.com/en-us/powershell/module/exchange/remove-applicationaccesspolicy);
   the removal can take up to 30 minutes to apply.
5. Restart the host. An access token issued before the revocation still carries
   `Mail.Send` until it expires, and Tasselli reuses its cached token until
   shortly before expiry.
6. Send a test message, and confirm that **API permissions** no longer lists
   `Mail.Send` and that `Test-ServicePrincipalAuthorization` reports `InScope` as
   `False` for another mailbox.

Tasselli needs no configuration change for either mode.

### Configure Tasselli for Microsoft 365

The configuration is the same in both modes. Load the certificate from your secret store and register the sender. The token
source keeps this certificate object, so do not dispose it while the host runs.

```csharp
X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(
    Convert.FromBase64String(builder.Configuration["Mail:CertificatePfx"]!),
    builder.Configuration["Mail:CertificatePassword"]);
builder.Services.AddTasselliGraphSystemMail(options =>
{
    options.MailboxId = "noreply@example.com";
    options.AllowedSenders.Add("noreply@example.com");
    options.Application.TenantId = "example.com";
    options.Application.ClientId = "<client-id>";
    options.Application.ClientCertificate = certificate;
});
```

`AllowedSenders` lists the mailbox's primary address and any aliases you send
from. `TenantId` is the directory GUID or a verified domain. The options are
validated on start, and the certificate must be able to sign. The token cache,
retry and outcome rules are in
[connected mail](/tasselli-dotnet/0.41.0/en/connected-mail#token-cache-and-outcomes).

## Google Workspace step by step

### Create a project and enable the Gmail API

1. In the Google Cloud console, go to **Menu** > **IAM & Admin** > **Create a
   Project**, enter a project name and click **Create**. The project ID cannot be
   changed later
   ([Google: create a project](https://developers.google.com/workspace/guides/create-project)).
2. Go to **Menu** > **APIs & Services** > **Library**, open the Gmail API and click
   **Enable**, or run `gcloud services enable gmail.googleapis.com`
   ([Google: enable APIs](https://developers.google.com/workspace/guides/enable-apis)).

Use a project dedicated to this sender, so its keys and audit logs are not shared
with other workloads.

### Create the service account and key

1. Go to **Menu** > **IAM & Admin** > **Service Accounts** and click **Create
   service account**. The service account ID cannot be changed later.
2. Open the service account, then **Keys** > **Add key** > **Create new key** >
   **JSON** > **Create**. The browser downloads the key file
   ([Google: create credentials](https://developers.google.com/workspace/guides/create-credentials)).
3. On the service account details, expand **Advanced settings** and note the
   numeric **Client ID** for domain-wide delegation.

If key creation fails with "Key creation is not allowed on this service account",
the organization policy `iam.disableServiceAccountKeyCreation` is enforced. It is
enforced by default for organizations created on or after May 3, 2024. An
organization policy administrator can exempt this one project
([Google: restricting service accounts](https://docs.cloud.google.com/resource-manager/docs/organization-policy/restricting-service-accounts),
[Google: create and delete keys](https://docs.cloud.google.com/iam/docs/keys-create-delete)).

Google recommends avoiding keys for domain-wide delegation: a workload with an
attached service account or Workload Identity Federation can sign the assertion
with the IAM Credentials `signJwt` API instead
([Google: managing service account keys](https://docs.cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys)).
Tasselli signs the assertion locally and needs the private key, so keyless
signing is not supported by this sender.

### Authorize domain-wide delegation

A super administrator does this in the Google Admin console:

1. Go to **Menu** > **Security** > **Access and data control** > **API controls**
   and click **Manage Domain Wide Delegation**.
2. Click **Add new** and enter the numeric **Client ID** of the service account.
   Entering the service account email instead causes `unauthorized_client`.
3. In **OAuth Scopes**, enter only
   `https://www.googleapis.com/auth/gmail.send`, then click **Authorize**.

Changes usually apply within minutes and can take up to 24 hours
([Google: domain-wide delegation](https://knowledge.workspace.google.com/admin/apps/control-api-access-with-domain-wide-delegation),
[Google: service accounts](https://developers.google.com/identity/protocols/oauth2/service-account)).
Delegation authorizes the client for users across the domain, not for one
mailbox: the Admin console has no per-user restriction. Tasselli always asks
for the configured mailbox, but anyone holding the key can request tokens for
other users with the same scope.

### Prepare the sender mailbox and aliases

Use a licensed Google Workspace user, for example `noreply@example.com`, as the
sender. To send from another address, add it as an alias or a **Send mail as**
address of that user first; Gmail requires aliases to exist before they are used,
and an alias that needs verification stays pending until it is verified
([Gmail API: aliases](https://developers.google.com/workspace/gmail/api/guides/alias_and_signature_settings),
[Gmail Help: send from a different address](https://support.google.com/mail/answer/22370)).
List the primary address and those aliases in `AllowedSenders`. Tasselli checks
`From` against that list only; it does not ask Google which aliases exist, so check
the `From` of a delivered test message.

Turn on DKIM for the domain as described in [Prepare DNS](/tasselli-dotnet/0.41.0/en/transactional-mail#dkim-for-google-workspace).

### Configure Tasselli for Google Workspace

Read the JSON key from your secret store and pass its text to the sender.
Tasselli never reads the file itself.

```csharp
builder.Services.AddTasselliGoogleSystemMail(options =>
{
    options.MailboxId = "noreply@example.com";
    options.AllowedSenders.Add("noreply@example.com");
    options.ServiceAccount.UseServiceAccountKey(
        builder.Configuration["Mail:GoogleServiceAccountKey"]!);
});
```

`UseServiceAccountKey` requires `type` to be `service_account` and copies
`client_email`, `private_key` and `private_key_id`. You can set `ClientEmail`,
`PrivateKeyPem` and `PrivateKeyId` directly instead. The key must be an
unencrypted RSA key of at least 2048 bits; `token_uri` in the file is ignored.

The token source sends an RFC 7523 JWT bearer grant to
`https://oauth2.googleapis.com/token`: an RS256 assertion with `kid` set to the
key ID, `iss` set to the client email, `sub` set to `MailboxId`, `scope` set to
`gmail.send` only, `aud` set to the token URL and `exp` one hour after `iat`. It
caches the token with the same single-flight refresh, fallback and Retry-After
rules as the Graph sender. The transport posts the CRLF MIME message as
`message/rfc822` to
`https://gmail.googleapis.com/upload/gmail/v1/users/{MailboxId}/messages/send?uploadType=media`.
Both hosts are fixed. The message must fit both `Gmail.MaximumMimeBytes`
(10 MiB by default) and the documented Gmail upload limit of 35 MiB
(36,700,160 bytes); `Gmail.TimeoutMilliseconds` defaults to 30 seconds and
accepts up to 120 seconds, so raise it if large messages upload slowly.
Bcc addresses are sent in the MIME `Bcc` header, which Gmail uses to deliver to
those recipients
([Gmail API: messages.send](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/send)).
On success, `MailSubmission.ProviderMessageId` carries the Gmail message `id`
when the response contains one.

| Token endpoint result | `MailFailure` |
| --- | --- |
| `invalid_grant`, `unauthorized_client`, `access_denied`, other 4xx | `InvalidConfiguration` |
| `invalid_client` | `AuthenticationRequired` |
| 429 | `Throttled`, with `RetryAfter` |
| 408, 5xx, network failure or timeout | `Unavailable`, with `RetryAfter` when sent |

| Gmail result | `MailFailure` |
| --- | --- |
| 200 | accepted, `MailSubmission` |
| 401 | `AuthenticationRequired`; the cached token is dropped |
| 403 with reason `userRateLimitExceeded`, `rateLimitExceeded` or `dailyLimitExceeded` | `Throttled`, with `RetryAfter` when sent |
| other 403 | `AccessDenied` |
| 413 | `MessageTooLarge` |
| 429 | `Throttled`, with `RetryAfter` |
| other 4xx except 408 | `Rejected` |
| 503 | `Unavailable`, with `RetryAfter` |
| name resolution or TLS handshake failure | `Unavailable` |
| 408, 500, 504, other 5xx, connection failure or timeout | `UnknownOutcome` |
| 3xx redirect, never followed | `InvalidConfiguration` |
| other 2xx | `UnknownOutcome` |

For 4xx results, `ProviderErrorCode` carries the OAuth `error`, or the Gmail
`error.errors[0].reason` and otherwise `error.status`, kept only when it is 1 to
64 ASCII letters, digits, `.`, `-` or `_`. Gmail also reports some quota limits as
403 with the reasons `userRateLimitExceeded`, `rateLimitExceeded` or
`dailyLimitExceeded`; Tasselli maps these to `Throttled` and keeps the reason,
so wait before retrying instead of treating them as a permission problem
([Gmail API: errors](https://developers.google.com/workspace/gmail/api/guides/handle-errors)).

### Gmail API or SMTP relay

The Google Workspace SMTP relay, `smtp-relay.gmail.com`, works with the existing
SMTP transport from `AddTasselliMail`. It is configured in the Admin console
under **Menu** > **Apps** > **Google Workspace** > **Gmail** > **Routing** >
**SMTP relay service**, where you choose the allowed senders, whether to accept
mail only from specified IP addresses and/or require SMTP authentication, and
whether to require TLS
([Google: SMTP relay](https://knowledge.workspace.google.com/admin/gmail/advanced/route-outgoing-smtp-relay-messages-through-google)).

| Choose | When |
| --- | --- |
| Gmail API | The host has no static egress IP, you want OAuth instead of an SMTP credential, and one mailbox sends everything |
| SMTP relay | You already run SMTP sending, need several sender addresses across the domain, or need the relay's higher limits |

Gmail limits a user to 2,000 messages a day, while the relay allows up to 10,000
recipients per user a day
([Google: sending limits](https://knowledge.workspace.google.com/admin/gmail/gmail-sending-limits-in-google-workspace),
[Google: send from a printer, scanner or app](https://knowledge.workspace.google.com/admin/gmail/send-email-from-a-printer-scanner-or-app)).
A relay that accepts mail by IP address only is the setup from the first section:
check the delivered headers for `dkim=pass` and `dmarc=pass` before you rely on it.

## Send files

A system mail can carry up to 10 attachments, by value or by
reference to a record revision your product stores (see
[attachments](/tasselli-dotnet/0.41.0/en/connected-mail#attachments) for the allowlist, the file name
rules and the limits). Attachments are part of the MIME, so they count toward
the sender's MIME budget: `MaximumMimeBytes` is 10 MiB for SMTP, Gmail and Graph
by default, which holds about 7.3 MiB of raw files, and the default
`MailAttachmentOptions.MaximumTotalBytes` is 6 MiB. Raise both together, and
`AddTasselliMailAttachments` fails the start when the files cannot fit the budget.

Sending a document is also a trust decision. Tasselli sends the bytes your product
produced and never sanitizes them: a CSV cell that starts with `=`, `+`, `-` or
`@` runs as a formula in the recipient's spreadsheet, an XML file opened in a
browser can run script through a stylesheet, and a PDF can carry JavaScript.
Escape or strip them when you generate the file.

### Large files from Microsoft 365

Graph accepts at most 4,000,000 bytes in one `sendMail` request, about 2.1 MiB of
raw content. For larger mail, opt in to the draft flow, which creates the mail as
a draft in the sender mailbox, uploads the files and sends the draft:

```csharp
builder.Services.AddTasselliGraphSystemMail(options =>
{
    // MailboxId, AllowedSenders and Application as above
    options.Graph.LargeMessages = true;
    options.Graph.MaximumMimeBytes = 60L * 1024 * 1024;
});
```

The flow needs `Mail.ReadWrite` in addition to `Mail.Send`, and an application
permission with that name covers every mailbox in the directory unless you scope
it. Do it in Mode A: add a second role assignment over the same management scope
and do not add `Mail.ReadWrite` in Entra, because Entra and RBAC grants add up.

```powershell
New-ManagementRoleAssignment -App <client-id> -Role "Application Mail.ReadWrite" -CustomResourceScope "Example noreply"
Test-ServicePrincipalAuthorization -Identity <client-id> -Resource noreply@example.com
```

In Mode B a tenant-wide `Mail.ReadWrite` lets a leaked certificate read and
change any mailbox, which is a much larger exposure than `Mail.Send`. If you
must stay in Mode B, restrict the grant with an Application Access Policy and move
to Mode A first. The draft shows in the sender's Drafts folder for the seconds
the upload takes. The retry rules, the outcome table and how to find a leftover
draft are in [large mail over Graph](/tasselli-dotnet/0.41.0/en/connected-mail#large-mail-over-microsoft-graph).

## Add a List-Unsubscribe header

Mail that a recipient can opt out of, such as a newsletter or a digest, can carry
the `List-Unsubscribe` header from RFC 2369 and the one-click
`List-Unsubscribe-Post` header from RFC 8058. Set `ListUnsubscribe` on the
`OutgoingMail`:

```csharp
var mail = new OutgoingMail(messageId, from, [to], subject, text, html)
{
    ListUnsubscribe = new MailListUnsubscribe(
        new Uri("https://app.example.com/unsubscribe/abc123")
    )
    {
        MailTo = "unsubscribe@example.com",
        OneClick = true,
    },
};
```

Tasselli writes the headers on one line for SMTP, Microsoft Graph and Gmail:

```text
List-Unsubscribe: <https://app.example.com/unsubscribe/abc123>, <mailto:unsubscribe@example.com>
List-Unsubscribe-Post: List-Unsubscribe=One-Click
```

- `Url` must be an absolute `https` URL without user info. Its `AbsoluteUri` is
  what Tasselli writes; it must be printable ASCII without `<`, `>` or `,`, and
  at most `MailListUnsubscribe.MaximumUrlLength` (512) characters.
- `MailTo` is optional. It is a bare address such as `unsubscribe@example.com`,
  made of ASCII letters, digits, `.`, `-`, `_`, `+` and one `@`, at most
  `MailListUnsubscribe.MaximumMailToLength` (320) characters. A display name or a
  `?subject=` query is rejected.
- Without `OneClick` only `List-Unsubscribe` is written.
- An invalid value throws `ArgumentException("Invalid list unsubscribe.")` when
  the message is composed, before anything is sent.

With `OneClick`, the mailbox provider sends `POST` to the URL with the body
`List-Unsubscribe=One-Click`. The endpoint must accept that request without
cookies, a session or any other authentication, so the URL itself must identify
the recipient and the list, for example with an opaque token. It must also be
idempotent: a repeated POST succeeds and changes nothing more.

Gmail and Yahoo count one-click unsubscribe for their bulk-sender rules only when
a DKIM signature covers both headers. The sending provider (Microsoft 365, Google
Workspace or your SMTP relay) signs the message, not Tasselli, so Tasselli
cannot guarantee it. Check the `h=` tag of the delivered `DKIM-Signature` header:
it should list `List-Unsubscribe` and `List-Unsubscribe-Post`.

### List-Unsubscribe through Microsoft 365

A live Microsoft Graph test on 2026-11-19 showed what Exchange Online does with
these headers:

- `List-Unsubscribe` arrives, refolded onto several lines.
- `List-Unsubscribe-Post` is dropped.
- Exchange Online signs a fixed list of headers (`From`, `Date`, `Subject`,
  `Message-ID`, `Content-Type`, `MIME-Version` and
  `X-MS-Exchange-SenderADCheck`) that you cannot configure, and the list covers
  neither header
  ([Microsoft: DKIM](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure)).

So RFC 8058 one-click unsubscribe is not available from Microsoft 365, while
the `https` and `mailto` links in `List-Unsubscribe` still work. SMTP
submission through Exchange Online is expected to behave the same way; it was
not tested. The Gmail API path was not verified. Gmail requires one-click
unsubscribe only from senders of more than 5,000 marketing or subscribed
messages a day; transactional mail is excluded.

## Verify delivery

1. Send a test message from the host to a Gmail address and to an Outlook.com
   address that you control.
2. Open the headers as described in [Read the headers](/tasselli-dotnet/0.41.0/en/transactional-mail#read-the-headers).
   `Authentication-Results` should show `spf=pass`, `dkim=pass` with
   `header.d=` your domain and `dmarc=pass`. Outlook.com also shows
   `compauth=pass`.
3. If the message passed through a forwarder, read the
   `ARC-Authentication-Results` with `i=1`: it shows the results at the first
   ARC hop and should also pass.
4. Check that `From` is the address you sent and that Bcc recipients are not
   visible to the other recipients.

Common failures and what they usually mean:

| Result | Likely cause |
| --- | --- |
| `AccessDenied` before any network call | `From` is not in `AllowedSenders` |
| Graph `AccessDenied` with `ErrorAccessDenied` | Mode A: the RBAC assignment has not propagated yet, or the scope does not include the mailbox. Mode B: admin consent for `Mail.Send` is missing, or an Application Access Policy excludes the mailbox |
| Graph token `AuthenticationRequired` with `invalid_client` | The certificate is not uploaded to the app, has expired, or a different one is loaded |
| Graph token `InvalidConfiguration` with `unauthorized_client` | The client ID is not registered in this tenant |
| Google token `InvalidConfiguration` with `unauthorized_client` | Delegation is not authorized for this client ID, or it was entered as an email |
| Google token `InvalidConfiguration` with `access_denied` | The `gmail.send` scope is missing from the delegation |
| Google token `InvalidConfiguration` with `invalid_grant` | The mailbox user does not exist, the host clock is wrong, or the key was deleted or disabled |
| Gmail `Throttled`, with a 429 or a 403 rate-limit reason | A sending or API quota is exhausted; wait for `RetryAfter` |
| `MessageTooLarge` | The MIME message exceeds the host budget or the provider limit |
| `MessageTooLarge` for a mail with files over Graph | The mail exceeds the 4,000,000-byte request and `LargeMessages` is off, or the mailbox was [connected for small messages only](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#large-and-small-messages), whatever that option says, or Graph refused an upload session for a file just under 3 MiB, which does not fit a direct request |
| Graph `AccessDenied` on a large mail only | `Mail.ReadWrite` is missing or does not cover the mailbox; `Mail.Send` alone cannot create the draft |
| `UnknownOutcome` | The provider may have accepted the message; reconcile before sending again |

Nothing is retried automatically. A message delivered to junk with all three
results passing is a reputation or content problem, not an authentication one.

## Security notes

- Keep the sender to one mailbox. On Microsoft 365, Mode A enforces it in the
  tenant; in Mode B only Tasselli's `MailboxId` and `AllowedSenders` do, so a
  leaked certificate can send as anyone until you revoke it.
  On Google Workspace, delegation cannot be limited to one user, so grant only
  `gmail.send`, use a dedicated project and protect the key as tightly as an
  administrator credential.
- Rotate credentials before they expire. For Microsoft 365, upload the new
  certificate next to the old one, deploy it, then remove the old one. For Google,
  create a new key, deploy it, then delete the old key. Both token sources load
  the credential once, so the host must restart to use a new certificate or key.
- Keep secrets out of configuration files and source control. Load the PFX, its
  password and the JSON key from a secret store or protected environment
  variables. Tasselli redacts the options, tokens and token sources in
  `ToString` and never includes secrets, assertions or provider bodies in
  exceptions.
- Keep `Mail.ReadWrite` scoped to the sender mailbox if you enable large mail on
  Microsoft 365. Unscoped, it reads and writes every mailbox in the tenant.
- Remove the old relay connector or SMTP credentials once the new sender works.
