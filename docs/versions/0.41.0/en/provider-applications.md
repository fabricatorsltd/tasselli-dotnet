# Create the applications at Google and Microsoft

People can sign in with Google or Microsoft, or connect their mailbox or calendars, only
after you register an application at the provider. This page lists every step in the two consoles.
The names of the menus are those of December 2026.

## Decide which applications you need

Each row is one application, with its own client id and secret:

| Use | Google Cloud | Microsoft Entra ID |
| --- | --- | --- |
| Sign-in | One project, one web client | One app registration |
| [Mailboxes connected by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes) | **Another project**, with the Gmail API | **Another app registration** |
| [Calendars connected by consent](/tasselli-dotnet/0.41.0/en/connecting-calendars) | **A third project**, with the Google Calendar API | **A third app registration** |

Keep them apart. Disconnecting a mailbox or calendars at Google ends every consent of that
account for the whole project, the one of the sign-in included. The start also fails when a
mailbox or calendar provider has the client id of a fixed sign-in provider, or a calendar
provider the client id of a mailbox provider of the same process.

Use other applications for your test environment, so that a test secret never opens
production. A sender without a person, such as a `noreply` address, needs the steps of
[transactional mail](/tasselli-dotnet/0.41.0/en/transactional-mail) instead.

## Find the return address

Both consoles ask for the return address (redirect URI). It has to match character by
character: scheme, host, port, upper and lower case, and the final slash.

| Provider in Tasselli | Path |
| --- | --- |
| Fixed sign-in provider, `AddTasselliOidc` | `/auth/oidc/callback/{provider id}` |
| Mailbox provider, `AddTasselliMailboxProviders` | `/auth/oidc/callback/{provider id}` |
| Calendar provider, `AddTasselliCalendarProviders` | `/auth/oidc/callback/{provider id}` |
| [Runtime provider](/tasselli-dotnet/0.41.0/en/runtime-external-login) with an address of its own | The one of [`CallbackPathFor`](/tasselli-dotnet/0.41.0/en/runtime-external-login#show-the-address-to-register) |
| Runtime provider without it | `/auth/external/callback` |

Every provider needs an id of its own, for example `google` for the sign-in,
`google-mail` for the mailboxes and `google-calendar` for the calendars: the start fails
when a mailbox or calendar provider has the id of another one.

Put your public origin in front, and the public path of the BFF when there is one:
`https://app.example.com/api/auth/oidc/callback/google`. On your own machine use
`https://localhost:7443/...` with the port of your host. Both providers accept
`localhost`; Tasselli wants `https` there too, so trust the certificate once with
`dotnet dev-certs https --trust`.

## Google Cloud

You need an account that may create projects. Repeat the steps for each project.

### Create the project

1. Open [New project](https://console.cloud.google.com/projectcreate). Choose a name and
   the organization that owns it, then **Create**.
2. For the project of the mailboxes only, open the
   [Gmail API](https://console.cloud.google.com/apis/library/gmail.googleapis.com) and
   press **Enable**. Check that the right project is selected at the top of the page.
3. For the project of the calendars only, enable the
   [Google Calendar API](https://console.cloud.google.com/apis/library/calendar-json.googleapis.com)
   in the same way.

### Fill in the consent screen

1. Open the [Google Auth Platform](https://console.cloud.google.com/auth/overview) and
   press **Get started**.
2. **App information**: the name that people read on the consent page, and a support
   address.
3. **Audience**: see the table below.
4. **Contact information**: where Google writes to you.
5. Read and accept the user data policy, then create the configuration.

| Audience | Who can use it | What to know |
| --- | --- | --- |
| **Internal** | Accounts of the Workspace organization that owns the project | No review by Google. Any other account gets `org_internal` |
| **External**, Testing | Up to 100 accounts that you list as test users | A consent with `gmail.send` or the calendar scopes ends after seven days |
| **External**, In production | Any Google account | `gmail.send` and `calendar.events.readonly` need [verification](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#register-at-google) |

An external application starts in Testing. Open **Audience**: under **Test users** add the
accounts that may try it, and press **Publish app** when it is ready for everyone.

For an external application in production, open **Branding** and add your domain and the
links to the home page, the privacy policy and the terms.

### Choose the scopes

Open [Data Access](https://console.cloud.google.com/auth/scopes), press **Add or remove
scopes**, select them or paste them under **Manually add scopes**, press **Update**, then
**Save**.

| Use | Scopes |
| --- | --- |
| Sign-in | `openid`, `https://www.googleapis.com/auth/userinfo.email`, `https://www.googleapis.com/auth/userinfo.profile` |
| Mailboxes | `openid`, `https://www.googleapis.com/auth/userinfo.email`, `https://www.googleapis.com/auth/gmail.send` |
| Calendars | `openid`, `https://www.googleapis.com/auth/userinfo.email`, `https://www.googleapis.com/auth/calendar.events.readonly`, `https://www.googleapis.com/auth/calendar.calendarlist.readonly` |
| Calendars, to publish | `openid`, `https://www.googleapis.com/auth/userinfo.email`, `https://www.googleapis.com/auth/calendar.app.created`; with reading, add it to the row above |

The first two of Google's long names are what Tasselli asks for as `email` and `profile`.

### Create the client

1. Open [Clients](https://console.cloud.google.com/auth/clients) and press **Create
   client**.
2. Application type: **Web application**. Leave **Authorized JavaScript origins** empty.
3. Under **Authorized redirect URIs** add the return address, then **Create**.
4. Copy the client id and the secret now. Google shows the secret only once; a lost one
   is replaced with **Add secret** on the page of the client.

A change to a client can take from five minutes to a few hours. Google deletes a client
that nobody used for six months.

### Allow it in Google Workspace

A Workspace administrator can limit which applications reach Gmail. People then read
`admin_policy_enforced`, and the administrator has to trust your client id in the Google
Admin console. The account also needs Gmail: in an organization that has its mail
elsewhere, the consent succeeds and every send fails with HTTP 400.

The same control can limit which applications reach Calendar. Ask the administrator to
trust the client id of your calendar provider.

## Microsoft Entra ID

You need the role **Application Developer** at least when your directory does not let
people register applications. Repeat the steps for each application.

### Register the application

1. In the [Microsoft Entra admin center](https://entra.microsoft.com) open **Entra ID** >
   **App registrations** > **New registration**.
2. Choose a name; people read it on the consent page.
3. Choose the supported account types:

   | Choice | Use it for | What you give to Tasselli |
   | --- | --- | --- |
   | Single tenant | Your own organization | Your directory id |
   | Multiple Entra ID tenants | People of other organizations too | `organizations` |

   Personal Microsoft accounts do not work for mailboxes or calendars. A fixed sign-in provider can
   also take `common` or `consumers`, with the choices that include personal accounts;
   see [provider profiles](/tasselli-dotnet/0.41.0/en/oidc-login#provider-profiles).
4. Press **Register**. From **Overview** copy the **Application (client) ID** and the
   **Directory (tenant) ID**.

### Add the return address

Open **Authentication** > **Add Redirect URI**, choose the platform **Web**, paste the
address and press **Configure**. With another platform, such as **Single-page
application**, the exchange of the code fails. Leave the implicit grant off.

### Create the secret

Open **Certificates & secrets** > **Client secrets** > **New client secret**, choose the
expiry and press **Add**. Copy the **Value** at once: Microsoft never shows it again. The
**Secret ID** beside it is not the secret.

A secret lasts 24 months at most. Write down when it expires: on that day every sign-in
and every renewal stops. Create the new one before, put it in your configuration, then
delete the old one. For a runtime provider the new secret goes in under a new `Revision`,
and the definition takes that revision.

### Add the permissions

Open **API permissions** > **Add a permission** > **Microsoft Graph** > **Delegated
permissions**:

| Use | Permissions |
| --- | --- |
| Sign-in | `openid`, `email`, `profile` |
| Mailboxes | `openid`, `profile`, `offline_access`, `User.Read`, `Mail.Send`, `Mail.ReadWrite` |
| Mailboxes, to read them too | Also `Mail.Read` |
| [Shared mailboxes](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#connect-a-shared-mailbox) | Also `Mail.Send.Shared`, and as needed `Mail.ReadWrite.Shared` and `Mail.Read.Shared` |
| Calendars | `openid`, `profile`, `offline_access`, `User.Read`, `Calendars.Read` |
| Calendars, to publish | `openid`, `profile`, `offline_access`, `User.Read`, `Calendars.ReadWrite` |

Choose **Delegated**, not **Application**: `Mail.Send` as an application permission can
send from every mailbox of the directory. For a shared mailbox without a person, limit
the application to it with
[RBAC for Applications](/tasselli-dotnet/0.41.0/en/transactional-mail#mode-a-restrict-the-app-with-rbac-for-applications).
`Mail.ReadWrite` is for messages with more than about 2 MB of files; see
[what the others have to do](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#register-at-microsoft).
For `Calendars.Read` and `Calendars.ReadWrite`, an administrator has to approve with the
recommended settings of Microsoft: see [calendars](/tasselli-dotnet/0.41.0/en/connecting-calendars#register-at-microsoft).

### Approve it

The directory decides who may agree. Where people may not, they read "Approval required",
also for a sign-in that asks only for `openid`, `email` and `profile`.

- **For everyone in your directory:** an administrator opens **API permissions** and
  presses **Grant admin consent**. People see no consent page any more.
- **For everyone in the directory of a customer:** their administrator cannot see your app
  registration. Send them
  `https://login.microsoftonline.com/{their directory id}/adminconsent?client_id={client id}`.
- **For one person, as in a test:** the page approves for the whole directory, so use
  Microsoft Graph. In PowerShell, after `Connect-AzAccount` with an administrator:

```powershell
$graph = 'https://graph.microsoft.com/v1.0'
function Get-Id($path) { ((Invoke-AzRestMethod -Uri "$graph/$path").Content | ConvertFrom-Json).id }
$body = @{
    clientId    = Get-Id "servicePrincipals(appId='<client-id>')"
    resourceId  = Get-Id "servicePrincipals(appId='00000003-0000-0000-c000-000000000000')"
    consentType = 'Principal'
    principalId = Get-Id 'users/person@example.com'
    scope       = 'openid email profile'
} | ConvertTo-Json
Invoke-AzRestMethod -Method POST -Uri "$graph/oauth2PermissionGrants" -Payload $body
```

The answer has to show `StatusCode` 201: the command reports a refusal only there. It
works once the application is known in that directory, as it is in the one that owns it.
For mailboxes or calendars, list the permissions of the table above in `scope`. `servicePrincipals`
finds the application under **Enterprise applications** of the
directory; `00000003-0000-0000-c000-000000000000` is Microsoft Graph.

## Give the values to your host

| Value | Where it goes |
| --- | --- |
| Client id | `OidcProvider`, or `ExternalProviderDefinition` for a runtime provider |
| Directory id | The last argument of `OidcProvider`. For a runtime provider the issuer is `https://login.microsoftonline.com/{directory id}/v2.0`; for Google it is `https://accounts.google.com` |
| Secret, fixed, mailbox and calendar providers | `ClientSecrets:{provider id}` in the section of `AddTasselliOidcClientSecrets` |
| Secret, runtime providers | [An entry of `AddTasselliExternalProviderSecrets`](/tasselli-dotnet/0.41.0/en/runtime-external-login#read-the-client-secrets-from-configuration) |

Keep the secrets in a secret store. On your own machine use `dotnet user-secrets`: it
keeps them outside the repository, but in plain text.

For a runtime provider, run the
[connection test](/tasselli-dotnet/0.41.0/en/runtime-external-login#test-a-provider-before-you-enable-it) before
you enable it. For the others, sign in once or connect one account.

## When the provider shows an error

These errors stay on the page of the provider and never reach your application:

| Error | Meaning | What to do |
| --- | --- | --- |
| Google `redirect_uri_mismatch`, Microsoft `AADSTS50011` | The return address is not registered as it was sent | Copy it from the error page into the console |
| Google `invalid_client` | The client id is wrong, or the client was deleted | Copy the client id again |
| Google `org_internal` | The audience is Internal and the account is from outside | Use an account of the organization, or change the audience |
| Google `admin_policy_enforced` | The Workspace administrator blocks the application or a scope | Ask them to trust the client id |
| Microsoft `AADSTS700016` | The application does not exist in that directory | Check the client id and the directory id |
| Microsoft `AADSTS50020` | The account is not in the directory of a single-tenant application | Use an account of the directory |
| Microsoft `AADSTS90094` or "Approval required" | An administrator has to approve | See [Approve it](/tasselli-dotnet/0.41.0/en/provider-applications#approve-it) |

A wrong or expired secret shows up later, when your host exchanges the code. The provider
answers `invalid_client`, and the connection test reports `Credentials`. At Microsoft the
cause is often the Secret ID in place of the Value. Tasselli does not pass on the text of
the provider: the exact code, `AADSTS7000215` for a wrong secret or `AADSTS7000222` for an
expired one, is in the **Sign-in logs** of Microsoft Entra.

## Remove an application

- **Google:** shut the project down under **IAM & Admin** > **Settings**, **Shut down**.
  Google deletes it after 30 days.
- **Microsoft:** delete the app registration. It can be restored for 30 days.
