# Creare le applicazioni presso Google e Microsoft

Le persone possono accedere con Google o Microsoft, o collegare la casella o i calendari,
solo dopo che hai registrato un'applicazione presso il provider. Questa pagina elenca tutti i
passaggi nelle due console. I nomi dei menu sono quelli inglesi di dicembre 2026.

## Decidere quali applicazioni servono

Ogni riga è un'applicazione, con un client id e un segreto suoi:

| Uso | Google Cloud | Microsoft Entra ID |
| --- | --- | --- |
| Accesso | Un progetto, un client web | Una registrazione |
| [Caselle collegate con il consenso](/tasselli-dotnet/0.41.0/en/connecting-mailboxes) | **Un altro progetto**, con la Gmail API | **Un'altra registrazione** |
| [Calendari collegati con il consenso](/tasselli-dotnet/0.41.0/en/connecting-calendars) | **Un terzo progetto**, con la Google Calendar API | **Una terza registrazione** |

Tienile separate. Scollegare una casella o i calendari presso Google chiude ogni consenso
di quell'account per tutto il progetto, compreso quello dell'accesso. Inoltre l'avvio
fallisce quando un provider di caselle o di calendari ha il client id di un provider di
accesso fisso, o un provider di calendari il client id di un provider di caselle dello
stesso processo.

Usa altre applicazioni per l'ambiente di prova, così un segreto di prova non apre mai la
produzione. Per un mittente senza una persona, come un indirizzo `noreply`, servono
invece i passaggi della [posta transazionale](/tasselli-dotnet/0.41.0/en/transactional-mail).

## Trovare l'indirizzo di ritorno

Tutte e due le console chiedono l'indirizzo di ritorno (redirect URI). Deve coincidere
carattere per carattere: schema, host, porta, maiuscole e minuscole, barra finale.

| Provider in Tasselli | Percorso |
| --- | --- |
| Provider di accesso fisso, `AddTasselliOidc` | `/auth/oidc/callback/{id del provider}` |
| Provider di caselle, `AddTasselliMailboxProviders` | `/auth/oidc/callback/{id del provider}` |
| Provider di calendari, `AddTasselliCalendarProviders` | `/auth/oidc/callback/{id del provider}` |
| [Provider a runtime](/tasselli-dotnet/0.41.0/en/runtime-external-login) con un indirizzo proprio | Quello di [`CallbackPathFor`](/tasselli-dotnet/0.41.0/en/runtime-external-login#show-the-address-to-register) |
| Provider a runtime senza | `/auth/external/callback` |

Ogni provider ha bisogno di un id suo, per esempio `google` per l'accesso, `google-mail`
per le caselle e `google-calendar` per i calendari: l'avvio fallisce quando un provider di
caselle o di calendari ha l'id di un altro.

Metti davanti la tua origine pubblica e, se c'è, il percorso pubblico del BFF:
`https://app.example.com/api/auth/oidc/callback/google`. Sul tuo computer usa
`https://localhost:7443/...` con la porta del tuo host. I due provider accettano
`localhost`; anche lì Tasselli vuole `https`, quindi rendi attendibile il certificato una
volta con `dotnet dev-certs https --trust`.

## Google Cloud

Serve un account che possa creare progetti. Ripeti i passaggi per ogni progetto.

### Creare il progetto

1. Apri [New project](https://console.cloud.google.com/projectcreate). Scegli un nome e
   l'organizzazione proprietaria, poi **Create**.
2. Solo per il progetto delle caselle, apri la
   [Gmail API](https://console.cloud.google.com/apis/library/gmail.googleapis.com) e
   premi **Enable**. Controlla in alto che sia selezionato il progetto giusto.
3. Solo per il progetto dei calendari, abilita allo stesso modo la
   [Google Calendar API](https://console.cloud.google.com/apis/library/calendar-json.googleapis.com).

### Compilare la schermata di consenso

1. Apri [Google Auth Platform](https://console.cloud.google.com/auth/overview) e premi
   **Get started**.
2. **App information**: il nome che le persone leggono nella pagina di consenso e un
   indirizzo di assistenza.
3. **Audience**: vedi la tabella sotto.
4. **Contact information**: dove Google ti scrive.
5. Leggi e accetta la policy sui dati degli utenti, poi crea la configurazione.

| Audience | Chi può usarla | Da sapere |
| --- | --- | --- |
| **Internal** | Gli account dell'organizzazione Workspace proprietaria del progetto | Nessuna verifica di Google. Ogni altro account riceve `org_internal` |
| **External**, Testing | Fino a 100 account che elenchi come test user | Un consenso con `gmail.send` o con gli scope dei calendari finisce dopo sette giorni |
| **External**, In production | Qualsiasi account Google | `gmail.send` e `calendar.events.readonly` richiedono la [verifica](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#register-at-google) |

Un'applicazione esterna parte in Testing. Apri **Audience**: in **Test users** aggiungi gli
account che possono provarla, e premi **Publish app** quando è pronta per tutti.

Per un'applicazione esterna in produzione apri **Branding** e aggiungi il tuo dominio e i
link alla home page, all'informativa sulla privacy e ai termini.

### Scegliere gli scope

Apri [Data Access](https://console.cloud.google.com/auth/scopes), premi **Add or remove
scopes**, selezionali o incollali in **Manually add scopes**, premi **Update** e poi
**Save**.

| Uso | Scope |
| --- | --- |
| Accesso | `openid`, `https://www.googleapis.com/auth/userinfo.email`, `https://www.googleapis.com/auth/userinfo.profile` |
| Caselle | `openid`, `https://www.googleapis.com/auth/userinfo.email`, `https://www.googleapis.com/auth/gmail.send` |
| Calendari | `openid`, `https://www.googleapis.com/auth/userinfo.email`, `https://www.googleapis.com/auth/calendar.events.readonly`, `https://www.googleapis.com/auth/calendar.calendarlist.readonly` |
| Calendari, per pubblicare | `openid`, `https://www.googleapis.com/auth/userinfo.email`, `https://www.googleapis.com/auth/calendar.app.created`; con la lettura, aggiungilo alla riga sopra |

I primi due nomi lunghi di Google sono ciò che Tasselli chiede come `email` e `profile`.

### Creare il client

1. Apri [Clients](https://console.cloud.google.com/auth/clients) e premi **Create
   client**.
2. Tipo di applicazione: **Web application**. Lascia vuoto **Authorized JavaScript
   origins**.
3. In **Authorized redirect URIs** aggiungi l'indirizzo di ritorno, poi **Create**.
4. Copia subito il client id e il segreto. Google mostra il segreto una volta sola; uno
   perso si sostituisce con **Add secret** nella pagina del client.

Una modifica a un client può richiedere da cinque minuti a qualche ora. Google elimina un
client che nessuno usa per sei mesi.

### Permetterla in Google Workspace

Un amministratore di Workspace può limitare le applicazioni che arrivano a Gmail. Le
persone allora leggono `admin_policy_enforced`, e l'amministratore deve rendere
attendibile il tuo client id nella console di amministrazione Google. All'account serve
anche Gmail: in un'organizzazione che ha la posta altrove il consenso riesce e ogni invio
fallisce con HTTP 400.

Lo stesso controllo può limitare le applicazioni che arrivano a Calendar. Chiedi
all'amministratore di rendere attendibile il client id del tuo provider di calendari.

## Microsoft Entra ID

Serve almeno il ruolo **Application Developer** quando la tua directory non lascia
registrare applicazioni alle persone. Ripeti i passaggi per ogni applicazione.

### Registrare l'applicazione

1. Nell'[interfaccia di amministrazione di Microsoft Entra](https://entra.microsoft.com)
   apri **Entra ID** > **App registrations** > **New registration**.
2. Scegli un nome; le persone lo leggono nella pagina di consenso.
3. Scegli i tipi di account supportati:

   | Scelta | A cosa serve | Cosa dai a Tasselli |
   | --- | --- | --- |
   | Single tenant | La tua organizzazione | L'id della tua directory |
   | Multiple Entra ID tenants | Anche le persone di altre organizzazioni | `organizations` |

   Gli account Microsoft personali non funzionano per caselle e calendari. Un provider di accesso
   fisso può accettare anche `common` o `consumers`, con le scelte che comprendono gli
   account personali; vedi [i profili dei provider](/tasselli-dotnet/0.41.0/en/oidc-login#provider-profiles).
4. Premi **Register**. Da **Overview** copia **Application (client) ID** e **Directory
   (tenant) ID**.

### Aggiungere l'indirizzo di ritorno

Apri **Authentication** > **Add Redirect URI**, scegli la piattaforma **Web**, incolla
l'indirizzo e premi **Configure**. Con un'altra piattaforma, come **Single-page
application**, lo scambio del codice fallisce. Lascia disattivato l'implicit grant.

### Creare il segreto

Apri **Certificates & secrets** > **Client secrets** > **New client secret**, scegli la
scadenza e premi **Add**. Copia subito il **Value**: Microsoft non lo mostra più. Il
**Secret ID** accanto non è il segreto.

Un segreto dura al massimo 24 mesi. Annota quando scade: quel giorno si fermano tutti gli
accessi e tutti i rinnovi. Crea prima quello nuovo, mettilo nella configurazione, poi
elimina il vecchio. Per un provider a runtime il segreto nuovo va inserito con una nuova
`Revision`, e la definizione prende quella revisione.

### Aggiungere i permessi

Apri **API permissions** > **Add a permission** > **Microsoft Graph** > **Delegated
permissions**:

| Uso | Permessi |
| --- | --- |
| Accesso | `openid`, `email`, `profile` |
| Caselle | `openid`, `profile`, `offline_access`, `User.Read`, `Mail.Send`, `Mail.ReadWrite` |
| Caselle, anche per leggerle | Anche `Mail.Read` |
| [Caselle condivise](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#connect-a-shared-mailbox) | Anche `Mail.Send.Shared`, e se servono `Mail.ReadWrite.Shared` e `Mail.Read.Shared` |
| Calendari | `openid`, `profile`, `offline_access`, `User.Read`, `Calendars.Read` |
| Calendari, per pubblicare | `openid`, `profile`, `offline_access`, `User.Read`, `Calendars.ReadWrite` |

Scegli **Delegated**, non **Application**: `Mail.Send` come permesso dell'applicazione può
inviare da ogni casella della directory. Per una casella condivisa senza una persona,
limita l'applicazione a quella con
[RBAC for Applications](/tasselli-dotnet/0.41.0/en/transactional-mail#mode-a-restrict-the-app-with-rbac-for-applications).
`Mail.ReadWrite` serve ai messaggi con più di circa 2 MB di file; vedi
[cosa devono fare gli altri](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#register-at-microsoft).
Per `Calendars.Read` e `Calendars.ReadWrite`, con le impostazioni consigliate da Microsoft
deve approvare un amministratore: vedi [i calendari](/tasselli-dotnet/0.41.0/en/connecting-calendars#register-at-microsoft).

### Approvarla

È la directory a decidere chi può accettare. Dove le persone non possono, leggono
"Approval required", anche per un accesso che chiede solo `openid`, `email` e `profile`.

- **Per tutti nella tua directory:** un amministratore apre **API permissions** e preme
  **Grant admin consent**. Le persone non vedono più la pagina di consenso.
- **Per tutti nella directory di un cliente:** il loro amministratore non vede la tua
  registrazione. Mandagli
  `https://login.microsoftonline.com/{id della loro directory}/adminconsent?client_id={client id}`.
- **Per una sola persona, come in una prova:** la pagina approva per tutta la directory,
  quindi usa Microsoft Graph. In PowerShell, dopo `Connect-AzAccount` con un
  amministratore:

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

La risposta deve mostrare `StatusCode` 201: il comando segnala un rifiuto solo lì. Funziona
quando l'applicazione è già nota in quella directory, come lo è in quella proprietaria.
Per caselle o calendari elenca in `scope` i permessi della tabella sopra. `servicePrincipals` trova
l'applicazione tra le **Enterprise applications** della directory;
`00000003-0000-0000-c000-000000000000` è Microsoft Graph.

## Dare i valori al tuo host

| Valore | Dove va |
| --- | --- |
| Client id | `OidcProvider`, o `ExternalProviderDefinition` per un provider a runtime |
| Id della directory | L'ultimo argomento di `OidcProvider`. Per un provider a runtime l'issuer è `https://login.microsoftonline.com/{id della directory}/v2.0`; per Google è `https://accounts.google.com` |
| Segreto, provider fissi, di caselle e di calendari | `ClientSecrets:{id del provider}` nella sezione di `AddTasselliOidcClientSecrets` |
| Segreto, provider a runtime | [Una voce di `AddTasselliExternalProviderSecrets`](/tasselli-dotnet/0.41.0/en/runtime-external-login#read-the-client-secrets-from-configuration) |

Tieni i segreti in un archivio dei segreti. Sul tuo computer usa `dotnet user-secrets`: li
tiene fuori dal repository, ma in chiaro.

Per un provider a runtime esegui la
[prova di connessione](/tasselli-dotnet/0.41.0/en/runtime-external-login#test-a-provider-before-you-enable-it)
prima di attivarlo. Per gli altri fai un accesso o collega un account.

## Quando il provider mostra un errore

Questi errori restano sulla pagina del provider e non arrivano mai alla tua applicazione:

| Errore | Significato | Cosa fare |
| --- | --- | --- |
| Google `redirect_uri_mismatch`, Microsoft `AADSTS50011` | L'indirizzo di ritorno non è registrato così come è stato inviato | Copialo dalla pagina di errore nella console |
| Google `invalid_client` | Il client id è sbagliato, o il client è stato eliminato | Copia di nuovo il client id |
| Google `org_internal` | L'audience è Internal e l'account è esterno | Usa un account dell'organizzazione, o cambia l'audience |
| Google `admin_policy_enforced` | L'amministratore di Workspace blocca l'applicazione o uno scope | Chiedigli di rendere attendibile il client id |
| Microsoft `AADSTS700016` | L'applicazione non esiste in quella directory | Controlla il client id e l'id della directory |
| Microsoft `AADSTS50020` | L'account non è nella directory di un'applicazione single tenant | Usa un account della directory |
| Microsoft `AADSTS90094` o "Approval required" | Deve approvare un amministratore | Vedi [Approvarla](/tasselli-dotnet/0.41.0/en/provider-applications#approve-it) |

Un segreto sbagliato o scaduto si vede dopo, quando il tuo host scambia il codice. Il
provider risponde `invalid_client`, e la prova di connessione riporta `Credentials`. Presso
Microsoft la causa è spesso il Secret ID al posto del Value. Tasselli non riporta il testo
del provider: il codice esatto, `AADSTS7000215` per un segreto sbagliato o `AADSTS7000222`
per uno scaduto, è nei **Sign-in logs** di Microsoft Entra.

## Togliere un'applicazione

- **Google:** chiudi il progetto in **IAM & Admin** > **Settings**, **Shut down**. Google
  lo elimina dopo 30 giorni.
- **Microsoft:** elimina la registrazione. Si può ripristinare per 30 giorni.
