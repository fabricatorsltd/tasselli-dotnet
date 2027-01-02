# Package map

The .NET packages of Tasselli, what each one does, what protects it and which others it uses.
To pick the packages for a task, start from [Choose packages by responsibility](/tasselli-dotnet/0.41.0/en/packages).

## The path of a request

1. **Browser.** With the default settings it never receives the tokens of the backend.
2. **BFF.** The [SvelteKit packages](https://docs.fabricators.dev/tasselli-sveltekit/)
   forward only the routes you list and write the headers again from zero.
3. **.NET host.** With `UseBffClientIp` a shared secret proves the client address that
   the BFF forwards. It does not close the host to other callers. You turn on the general
   checks, such as [request protection](/tasselli-dotnet/0.41.0/en/request-security).
4. **Web packages.** They check the session, the permission and the tenant on the routes
   that need them.
5. **Database and outgoing calls.** With the tenant packages, data stays apart by tenant.
   Webhooks and IMAP pass a filter on private addresses. For SMTP you set it.

## The packages

Names omit the `Tasselli.` prefix. Web packages map routes, Core packages hold rules and
contracts, Database packages store data. A rate limit that you name on a route works only
with `app.UseRateLimiter()` in the host.

:::map

### Sign-in

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Authentication.AspNetCore` | Web | Sign-in, sessions, password reset, API keys and confirmation of actions. | Anonymous sign-in routes check the data that ties the request to its client, the token route the credentials of the client. Public data, such as keys and the password policy, is open. Sign-in does not start without its attempt limiter. | `Authentication`, `Kernel.AspNetCore` |
| `Authentication.OpenIdConnect` | Web | Return from the sign-in providers, and mailboxes and calendars connected by consent. | Providers added by your customers pass the filter on private addresses, unless you open private networks. The ones you configure do not: you choose them. | `Application` |
| `Authentication` | Core | Rules of sign-in, passwords and second factors. | No route of its own. | `Application` |
| `Authentication.EntityFrameworkCore` | Database | Sessions, factors, credentials and access rules in the database. | No route of its own. | `Auditing`, `Authentication` |

### Detection

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Detection.AspNetCore` | Web | Decoy routes and the route of the security drill. | The drill route needs a signed token and maps only in test environments: elsewhere the start fails. | `Detection`, `Kernel.AspNetCore` |
| `Detection` | Core | Signals of an attack, and decoys. | Optional: without it the other packages work and send no signals. | `Application`, `Authentication` |
| `Detection.EntityFrameworkCore` | Database | Stores the signals and sends the alerts. | No route of its own. | `Authentication.EntityFrameworkCore`, `Detection` |

### Audit

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Auditing.AspNetCore` | Web | Reads, verifies and exports the audit trail. | Every route needs a permission. Exporting, starting a verification and revealing protected values also need a confirmed identity. The routes do not map until you set both. | `Auditing`, `Kernel.AspNetCore` |
| `Auditing` | Core | Format and signature of the trail. | Protected values have an encryption of their own. | `Application` |
| `Auditing.EntityFrameworkCore` | Database | Writes the trail together with the data. | Webhooks, workflows, the tenant catalog and recovery write to it when you register it. | `Auditing`, `Tenancy.EntityFrameworkCore` |

### Tenants

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Tenancy.EntityFrameworkCore` | Database | Picks the right database for each tenant. | The packages that store data by tenant go through it. | `Application` |
| `Tenancy.Catalog.EntityFrameworkCore` | Database | List of the tenants and of their connections. | Connections are encrypted, each one bound to its tenant. | `Application`, `Auditing.EntityFrameworkCore`, `Tenancy.EntityFrameworkCore` |
| `Tenancy.Rows.EntityFrameworkCore` | Database | Keeps tenants apart by row in one database. | `SaveChanges` refuses a row of another tenant. The guide lists [what stays open](/tasselli-dotnet/0.41.0/en/tenant-isolation#what-stays-open). | `Application` |

### Recovery

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Recovery` | Core | Steps after the restore of a backup. | No network route. | `Application` |
| `Recovery.EntityFrameworkCore` | Database | Runs the steps in the database. | No network route. | `Application`, `Auditing.EntityFrameworkCore`, `Recovery`, `Tenancy.EntityFrameworkCore` |

### Notifications, presence, search

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Notifications.AspNetCore` | Web | Notification routes and hub, and the unsubscribe link. | You name a policy and a rate limit for the routes, a policy only for the hub. The unsubscribe link is anonymous and signed. | `Application`, `Kernel.AspNetCore`, `Realtime.SignalR` |
| `Presence.AspNetCore` | Web | Who is on a document, in real time. | You name a policy and a rate limit for the routes, a policy only for the hub. Only Tasselli sessions are accepted. | `Application`, `Kernel.AspNetCore`, `Realtime.SignalR` |
| `Search.AspNetCore` | Web | Search and usage memory. | You name a policy and a rate limit when you map the routes. Only full Tasselli sessions are accepted. | `Application`, `Kernel.AspNetCore` |
| `Realtime.SignalR` | Web | Connections in real time. | A policy is required. Connections of a Tasselli session close when the session ends. | `Application` |
| `Infrastructure` | Database | Mail outbox, notifications, presence, search, API keys, repeated requests and consents of mailboxes and calendars in the database. | No route of its own. | `Application`, `Caching.FusionCache`, `Kernel`, `Tenancy.EntityFrameworkCore` |

### Workflows

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Workflows.AspNetCore` | Web | Routes of the workflow editor. | You name a policy and a rate limit when you map the routes, and your code decides who may draw. | `Kernel.AspNetCore`, `Workflows` |
| `Workflows` | Core | Definitions, rules and conditions. | No route of its own. | `Application` |
| `Workflows.EntityFrameworkCore` | Database | Runs the moves and their effects. | A drawn workflow can send notifications, mail and webhooks only in its own tenant and only of the types you declare. | `Auditing.EntityFrameworkCore`, `Infrastructure`, `Tenancy.EntityFrameworkCore`, `Webhooks.EntityFrameworkCore`, `Workflows` |

### Webhooks

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Webhooks.AspNetCore` | Web | Management and reception of webhooks. | You name a policy and a rate limit when you map the routes. Reception requires a valid signature. | `Kernel.AspNetCore`, `Webhooks` |
| `Webhooks` | Core | Signature and delivery. | Every delivery passes the filter on private addresses, unless you open private networks. | `Application` |
| `Webhooks.EntityFrameworkCore` | Database | Queue and secrets of the webhooks. | Every secret is encrypted and bound to its subscription. | `Auditing.EntityFrameworkCore`, `Tenancy.EntityFrameworkCore`, `Webhooks` |

### Mail

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Mailing` | Core | Contracts to send and read mail. | No route of its own. | `Application` |
| `Mailing.MailKit` | Core | Sends with SMTP and reads with IMAP. | IMAP reaches only public addresses, unless you change its rule. For SMTP servers chosen by your customers, [set the rule yourself](/tasselli-dotnet/0.41.0/en/connected-mail#smtp-servers-that-customers-name). | `Application`, `Mailing` |
| `Mailing.Google` | Core | Sends with Gmail. | Calls only the official addresses of Google, or a local one in tests. | `Mailing` |
| `Mailing.MicrosoftGraph` | Core | Sends and reads with Microsoft 365. | Calls only the official addresses of Microsoft, or a local one in tests. | `Mailing` |

### Calendars

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Calendars` | Core | Checks who may read or publish, then does it. | No route of its own. A calendar that you did not allow is not read, and it writes only to the calendar it created. | `Application` |
| `Calendars.Google` | Core | Reads Google Calendar, and writes into a calendar of its own. | Calls only the official address of Google. | `Calendars` |
| `Calendars.MicrosoftGraph` | Core | Reads the calendars of Microsoft 365, and writes into one of its own. | Calls only the official address of Microsoft. | `Calendars` |

### Push

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Push.AspNetCore` | Web | A page to try a push by hand. | Maps nothing outside Development, and answers only a browser on the same computer. | `Push`, `Push.EntityFrameworkCore` |
| `Push.EntityFrameworkCore` | Database | Keeps phones behind opaque handles, with sending limits. | Targets are sealed to their phone; only the hash of a handle is stored. | `Application`, `Push` |
| `Push` | Core | Sends a push to one phone through Apple or Google, or to one browser. | No route of its own. Targets and keys stay out of logs and traces. For a browser it calls public addresses only. | `Kernel` |

### Agents (MCP)

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Mcp.AspNetCore` | Web | Entry point for agents. | A policy is required and every call authenticates again. You add the rate limit, as the guide shows. | `Mcp` |
| `Mcp` | Core | Catalog of the tools. | No route of its own. | `Mcp.Contracts` |
| `Mcp.Contracts` | Core | Contracts to write a tool. | No route of its own. | - |

### Observability and documents

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Observability.AspNetCore` | Web | Traces of the requests. | Leaves out full addresses and parameters, so codes in links stay out of the traces. | `Kernel.AspNetCore`, `Observability` |
| `OpenApi` | Web | OpenAPI document and its page. | Outside development it publishes nothing unless you ask. | - |
| `Observability` | Core | Logs and metrics. | Leaves out path and parameters of outgoing calls. `RedactOutboundHttpDestinations` also hides the host. | - |
| `Documentation` | Core | Compiler of the guides. | No route of its own. | - |
| `Observability.EntityFrameworkCore` | Database | Timing of the database. | No route of its own. | `Observability` |

### Secrets

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Security.DataProtection` | Core | Encryption of the secrets. | Every use has its own purpose: a secret copied elsewhere does not open. | `Application` |
| `Security.DataProtection.EntityFrameworkCore` | Database | Stores the keys. | No route of its own. | `Security.DataProtection` |

### Foundation

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Kernel.AspNetCore` | Web | Client address, permissions, API keys and errors. | When nothing decides on a permission, the answer is no. | `Kernel` |
| `Application` | Core | Contracts shared by the other packages. | Contracts only. | `Kernel` |
| `Kernel` | Core | Base types and the guarded HTTP client. | Holds the filter on private addresses that webhooks, IMAP and the providers of your customers use. | - |

### Helpers

| Package | Layer | What it does | What protects it | Uses |
| --- | --- | --- | --- | --- |
| `Caching.FusionCache` | Core | Cache. | No route of its own. | `Application` |
| `Templating.Scriban` | Core | Text templates. | No route of its own. | `Application` |
| `Scheduling.Cronos` | Core | Cron times. | No route of its own. | `Application` |
| `Validation` | Core | Checks of the input. | No route of its own. | `Application` |

:::

The map leaves out what does not ship inside a product: the command line tools,
`Tasselli.Testing`, `Tasselli.Authoring` and its analyzers.
