# Collegare la casella di una persona con il consenso

Una persona che ha fatto l'accesso collega la propria casella Microsoft 365 o
Gmail: sceglie l'account presso il provider, accetta e la tua applicazione invia
da lì. Con Microsoft può anche
[leggere la casella](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#read-the-mailbox), e la persona può
collegare una [casella condivisa](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#connect-a-shared-mailbox)
su cui ha diritti. Tasselli esegue il flusso, sigilla il refresh token, lo rinnova,
trattiene la posta in coda quando il consenso termina e lo rimuove quando la
casella viene scollegata.

Restano tuoi l'elenco delle caselle, le schermate, le route e la decisione su chi
può collegarne o usarne una. È tutto opzionale: un host che non chiama nessuna di
queste registrazioni non vede cambiamenti. Definito nella RFC 0022.

Usalo quando il mittente è la casella di una persona. Per una casella della tua
applicazione, o che l'amministratore di un cliente le apre, vedi i
[token Graph solo applicazione](/tasselli-dotnet/0.41.0/en/connected-mail#app-only-graph-tokens-for-each-connection)
e la [posta transazionale](/tasselli-dotnet/0.41.0/en/transactional-mail).

Leggi [cosa non è stato provato](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#what-has-not-been-tried)
prima di prometterlo a qualcuno.

## Cosa serve

| Pacchetto | A cosa serve |
| --- | --- |
| `Tasselli.Authentication.OpenIdConnect` | Provider, flusso e rinnovo |
| `Tasselli.Mailing` | Access token delle caselle collegate |
| `Tasselli.Mailing.MicrosoftGraph`, `Tasselli.Mailing.Google` | Invio, e lettura con Microsoft |
| `Tasselli.Infrastructure` | Salvataggio dei consensi e outbox, con EF Core |
| `Tasselli.Authentication.EntityFrameworkCore` | Store degli intent monouso |

Alla tua applicazione servono anche:

- persone con accesso effettuato dietro un `IStrongAuthenticationAuthority`, per
  esempio l'[identità di Tasselli](/tasselli-dotnet/0.41.0/en/strong-authentication);
- un `ISecretProtector` con chiavi condivise da tutti i nodi web e da tutti i
  worker (vedi [proteggere i segreti](/tasselli-dotnet/0.41.0/en/secret-protection));
- con più nodi web, un solo key ring di ASP.NET Core Data Protection per tutti,
  anche quando il tuo `ISecretProtector` non lo usa: protegge lo state e il cookie
  della conclusione;
- la [outbox della posta](/tasselli-dotnet/0.41.0/en/background-work#persist-before-delivery), se la
  posta in coda deve aspettare una persona;
- il runtime ASP.NET Core in ogni processo che invia, worker compresi, perché il
  pacchetto con i provider vi fa riferimento.

## Registrazione presso Microsoft

Tutti i passaggi nelle due console sono in
[creare le applicazioni](/tasselli-dotnet/0.41.0/en/provider-applications). Qui c'è ciò che serve alle caselle.

In Microsoft Entra ID registra un'applicazione solo per le caselle. L'avvio
fallisce se ha il client id di un provider con cui le persone fanno l'accesso,
compresi quelli delle sue app native. I client id dei
[provider a runtime](/tasselli-dotnet/0.41.0/en/runtime-external-login) sono nel tuo store, quindi l'avvio
non può confrontarli: controllali tu.

1. Scegli chi può usarla. Per qualsiasi organizzazione, scegli gli account in
   qualsiasi directory organizzativa e passa `organizations` al provider. Solo
   per la tua directory, passa il suo id. Gli account Microsoft personali non
   funzionano: `common` e `consumers` falliscono all'avvio.
2. Aggiungi un redirect URI di tipo **Web**,
   `https://app.example.com/auth/oidc/callback/microsoft-mail`. L'ultimo
   segmento è l'id del tuo provider.
3. Crea un client secret.
4. Aggiungi i permessi delegati di Microsoft Graph `openid`, `profile`,
   `offline_access`, `User.Read`, `Mail.Send` e `Mail.ReadWrite`. Elenca
   `Mail.ReadWrite` anche se quasi tutti possono farne a meno, così un
   amministratore può
   [approvarlo per tutti](https://learn.microsoft.com/entra/identity-platform/application-consent-experience).
   Per leggere aggiungi `Mail.Read`, e per le caselle condivise quelli della
   [loro tabella](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#connect-a-shared-mailbox).

Cosa devono fare gli altri:

- **La persona** sceglie il suo account di lavoro o di scuola e accetta.
- **Il suo amministratore** spesso deve approvare. Il
  [default consigliato da Microsoft](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-app-consent-policies#microsoft-recommended-current-settings)
  lascia che una persona approvi `Mail.Send` ma non `Mail.Read` o `Mail.ReadWrite`, e
  l'applicazione di un publisher non verificato può
  [richiedere un amministratore](https://learn.microsoft.com/entra/identity/enterprise-apps/configure-risk-based-step-up-consent).

## Registrazione presso Google

Usa un progetto Google Cloud dedicato, diverso da quello dell'accesso. Scollegare
una casella revoca presso Google, e la revoca
[chiude tutti i consensi dell'account per l'intero progetto](https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke).

1. Abilita la Gmail API.
2. Configura la schermata di consenso con gli scope `openid`, `email` e
   `https://www.googleapis.com/auth/gmail.send`.
3. Crea un client OAuth di tipo applicazione web con il redirect URI
   `https://app.example.com/auth/oidc/callback/google-mail`.
4. Pubblica il progetto e chiedi la verifica.

**La verifica.** Ogni applicazione la affronta per sé. `gmail.send` è uno scope
sensibile e la
[revisione può richiedere fino a 10 giorni](https://developers.google.com/identity/protocols/oauth2/production-readiness/sensitive-scope-verification).
Senza, le persone vedono un avviso e possono accettare solo
[100 utenti in tutto](https://support.google.com/cloud/answer/7454865). Finché il
progetto è in "Testing", ogni consenso
[termina dopo sette giorni](https://developers.google.com/identity/protocols/oauth2#expiration).
Un'applicazione usata solo dentro l'organizzazione proprietaria del progetto non
ha bisogno di revisione.

La persona sceglie un account e accetta. L'amministratore del suo Workspace può
limitare le applicazioni che possono usare Gmail.

## Aggiungerlo alla tua applicazione

```csharp
Uri publicOrigin = new("https://app.example.com");

// In every process that sends mail, also a worker without a web server.
builder.Services.AddTasselliMailboxProviders(
    new OidcProvider("microsoft-mail", OidcProviderProfile.Microsoft,
        microsoftClientId, publicOrigin, "organizations"),
    new OidcProvider("google-mail", OidcProviderProfile.Google,
        googleClientId, publicOrigin));
builder.Services.AddTasselliOidcClientSecrets(builder.Configuration.GetSection("Oidc"));
builder.Services.AddTasselliMailboxTokens();
builder.Services.AddTasselliMailboxGrants<AppDb>(); // storage with EF Core
builder.Services.AddTasselliGraphMail();
builder.Services.AddTasselliConnectedGmail();
builder.Services.AddScoped<IMailConnectionAuthority, MailboxAuthority>();

// Only where people connect.
builder.Services.AddTasselliOneTimeIntentStore<AppDb>();
builder.Services.AddTasselliMailboxConsent<ConnectMailbox>();

WebApplication app = builder.Build();
app.UseAuthentication(); // serves the callback
```

- I client secret vengono da `Oidc:ClientSecrets:microsoft-mail` e
  `Oidc:ClientSecrets:google-mail`.
- `AddTasselliMailboxProviders` va prima di `AddTasselliMailboxConsent`.
- Se hai un tuo `IMailAccessTokenSource`, registralo prima di
  `AddTasselliMailboxTokens`: continua a servire tutte le altre richieste.
  `AddTasselliGraphConnectionTokens` può stare prima o dopo.
- Un provider di caselle non può impostare scope, conservazione dei token, client
  nativi o riautenticazione, e sono ammessi solo Google e Microsoft.
- Servono anche un `IDbContextFactory<AppDb>` e la
  [pulizia degli intent monouso](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up).

### Modello e migrazione

Aggiungi le due configurazioni, tieni una tua tabella delle caselle con una
revisione come concurrency token, poi genera una migrazione. Tasselli non ne
fornisce.

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    modelBuilder.ApplyTasselliMailboxGrants(); // mailbox_grants, mailbox_revocations
    modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
    modelBuilder.Entity<Mailbox>().Property(m => m.Revision).IsConcurrencyToken();
}

public sealed class Mailbox
{
    public string Id { get; set; } = "";
    public Guid OwnerId { get; set; }
    public string ProviderId { get; set; } = ""; // "microsoft-mail" or "google-mail"
    public long Revision { get; set; }
    public bool Enabled { get; set; }
    public MailProvider Provider { get; set; }
    public string? MailboxId { get; set; }
    public string? Address { get; set; }

    public void Connected(MailProvider provider, string id, string address)
    {
        (Provider, MailboxId, Address, Enabled) = (provider, id, address, true);
        Revision++; // always: it drops the token cached for the old revision
    }

    public void Disable()
    {
        Enabled = false;
        Revision++;
    }
}
```

### L'authority

È sempre il tuo
[`IMailConnectionAuthority`](/tasselli-dotnet/0.41.0/en/connected-mail#product-authority-and-credentials)
a decidere a ogni invio se la casella può essere usata. Un consenso salvato da
solo non invia nulla.

```csharp
public sealed class MailboxAuthority(IDbContextFactory<AppDb> databases) : IMailConnectionAuthority
{
    public async Task<MailConnection?> ResolveAsync(
        string connectionId, short? databaseIndex, MailCapability capability, CancellationToken ct)
    {
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        Mailbox? row = await db.Mailboxes.SingleOrDefaultAsync(
            m => m.Id == connectionId && m.Enabled, ct);
        return row is null ? null : new MailConnection(
            row.Id, row.Revision, row.Provider, MailboxOwnership.User,
            MailAuthentication.DelegatedOAuth, row.MailboxId!, MailCapability.Send, [row.Address!])
        {
            DatabaseIndex = databaseIndex,
        };
    }

    public async Task EnsureCurrentAsync(
        MailConnection connection, MailCapability capability, CancellationToken ct)
    {
        MailConnection? current = await ResolveAsync(
            connection.Id, connection.DatabaseIndex, capability, ct);
        if (current?.Revision != connection.Revision)
        {
            throw new MailSubmissionException(MailFailure.Unavailable);
        }
    }
}
```

Qui contano tre regole:

- **Continua a restituire una casella il cui consenso è terminato.** Altrimenti
  l'invio fallisce come `Unavailable` prima che venga interrogata la fonte dei
  token, e la posta non viene trattenuta.
- **Rifiuta con `MailSubmissionException`, come sopra.** Ogni altra eccezione, anche
  una del tuo database, vale come `Unavailable`: la mail non è partita e la outbox la
  ritenta. Questo controllo viene eseguito anche a metà di una mail grande.
- **Non dipendere da una persona con accesso effettuato.** La interrogano anche i
  worker e il passaggio in background che rinnova i consensi inutilizzati.

## Collegare una casella

Mappa due route `POST`. La prima avvia il flusso e la seconda lo conclude.

```csharp
app.MapPost("/mailboxes/{id}/connect", async (string id, bool? small, HttpContext http,
    Mailboxes mailboxes, IMailboxGrantStore grants, MailboxConsentFlow flow, CancellationToken ct) =>
{
    Mailbox mailbox = await mailboxes.RequireOwnAsync(id, ct); // your rule
    MailboxGrant? before = await grants.FindAsync(mailbox.Id, null, ct);
    await flow.BeginAsync(http, new MailboxConsentRequest(
        mailbox.ProviderId, mailbox.Id, DatabaseIndex: null, mailbox.Revision,
        MailCapability.Send, "/settings/mailboxes")
    {
        // The choice of the person, then what the mailbox had, then the default.
        LargeMessages = small is null ? before?.LargeMessages ?? true : !small.Value,
    });
}).RequireTasselliAssurance(AuthenticationAssurance.Primary, TimeSpan.FromMinutes(10));

app.MapPost("/mailboxes/finish", (HttpContext http, MailboxConsentFlow flow, CancellationToken ct) =>
    flow.FinishAsync(http, ct))
    .RequireAuthorization(policy => policy
        .AddAuthenticationSchemes(InteractiveSessionDefaults.Scheme)
        .RequireAuthenticatedUser());
```

`BeginAsync` vuole un accesso recente secondo la tua policy di step-up, così una
sessione rubata non può collegare la casella di qualcun altro. Con
l'[identità di Tasselli](/tasselli-dotnet/0.41.0/en/strong-authentication), metti
`RequireTasselliAssurance` sulla route perché conti una prova di step-up inviata
con la richiesta; `AcceptTasselliStepUp` da solo non basta. Una sessione di
impersonificazione viene rifiutata.

`Capabilities` è `MailCapability.Send`, `Read` o entrambe. `ListFolders` va con
`Read`, o da sola per una schermata che mostra soltanto le cartelle. Google accetta
solo `Send`: per il resto `BeginAsync` lancia `ArgumentException`. Ogni flusso chiede
l'insieme completo e sostituisce ciò che la casella aveva, quindi passa tutto ciò che
le serve.

La route di conclusione indica lo schema della sessione perché `FinishAsync` legge
l'utente della richiesta. In un host senza schema predefinito, senza di esso una
persona che ha fatto l'accesso riceve 401.

Il percorso di ritorno è un percorso locale senza query. `LoginHint` nella
richiesta precompila un indirizzo presso Google e non prova nulla. Microsoft non lo
riceve: non lo accetta insieme alla scelta dell'account, che la persona vede sempre.

### Salvare la casella

La conclusione chiama il tuo `IMailboxConsentCompletion`. Ricontrolla che la
persona sia proprietaria della casella e che la revisione sia quella dell'avvio,
poi salva la tua riga e il consenso in un'unica transazione:

```csharp
public sealed class ConnectMailbox(IDbContextFactory<AppDb> databases, IMailboxGrantWriter grants)
    : IMailboxConsentCompletion
{
    public async Task CompleteAsync(MailboxConsent consent, CancellationToken ct)
    {
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        Mailbox mailbox = await db.Mailboxes.SingleAsync(m =>
            m.Id == consent.ConnectionId && m.OwnerId == consent.Subject.UserId
            && m.Revision == consent.ConnectionRevision, ct);
        mailbox.Connected(consent.Provider, consent.MailboxId, consent.Address);
        await grants.SaveAsync(consent, db, ct);
        await db.SaveChangesAsync(ct);
    }
}
```

Se il completamento lancia un'eccezione non viene salvato nulla. Registra qui
l'audit del collegamento, nella stessa transazione. Su SQLite chiama `SaveAsync`
prima della prima scrittura della transazione: finché non è passato il primo
passaggio in background, gli serve una seconda connessione, che aspetta la tua
transazione di scrittura e poi fallisce.

`SaveAsync` lancia `InvalidOperationException` quando la casella ha un consenso di
un altro account, o uno per un'altra casella, che non è stato scollegato, per esempio
quando due persone concludono nello stesso momento. **Rifiuta qui una persona in corso di
cancellazione:** un consenso salvato dopo l'ultimo passaggio della cancellazione
resta finché la cancellazione non viene ripetuta.

`consent.Address` è un'etichetta, non la prova di chi sia la persona. Lo scrive
l'amministratore di un'altra directory Microsoft. Non usarlo per trovare un
account, ammettere qualcuno in un'azienda o confermare un dominio.

### La pagina

La pagina chiama entrambe le route con `fetch`: una `POST` con corpo JSON dal tuo
sito, su HTTPS, con la sessione.

```js
// Add the headers your other POST routes need, such as X-Session-CSRF.
const post = url => fetch(url, {
  method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
});

// small: true or false for a button that chooses, nothing to keep what it had.
async function connect(id, small) {
  const query = small === undefined ? "" : `?small=${small}`;
  const response = await post(`/mailboxes/${id}/connect${query}`);
  if (!response.ok) return showError(response); // for example a step-up first
  location.assign((await response.json()).authorizationUrl);
}

// On /settings/mailboxes, after the person comes back:
if (new URLSearchParams(location.search).get("mailbox") === "finish") {
  await renewSession();
  const response = await post("/mailboxes/finish");
  if (!response.ok) return showError(response); // signed out: renew, post again
  show((await response.json()).mailbox);
}
```

Concludi subito: un codice Microsoft
[dura circa un minuto](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow).

La persona torna con `?mailbox=` e uno di questi valori:

| Query | Cosa fare |
| --- | --- |
| `finish` | Fai la `POST` sulla seconda route |
| `denied` | La persona non ha accettato. Lascia i pulsanti |
| `failed` | Proponi di ricominciare |

La conclusione risponde `{ "mailbox": "..." }`:

| Risposta | Significato | Cosa fa la pagina |
| --- | --- | --- |
| `connected` | Salvata | Mostra la casella |
| `missing-permission` | La persona ha escluso un permesso | Lo spiega e propone di ricollegare |
| `other-account` | La casella ha il consenso di un altro account | Chiede di usare lo stesso account, o di scollegare prima |
| `other-mailbox` | La tua richiesta indica una casella diversa da quella del consenso che ha: un'altra condivisa, o una condivisa al posto della propria | Chiede di scollegare prima |
| `no-access` | Microsoft non lascia aprire la casella condivisa alla persona, o non la conosce | Dice di chiedere i diritti all'amministratore, e mostra l'indirizzo |
| `try-again` | Google: l'accesso a questo account sta per essere chiuso. Microsoft: non ha risposto sull'account o sulla casella condivisa | Aspetta fino a due minuti e propone di ricollegare |
| `repeated` | Già concluso, o niente da concludere, come dopo un reload | Rilegge la casella per qualche secondo |
| `failed` | Tutto il resto | Propone di ricominciare. Il log del server ha un warning con il passo e il motivo |

Un browser tiene un solo flusso in sospeso: una seconda scheda che ritorna
sostituisce la prima. Il cookie che porta il codice alla conclusione è di circa
3,5 KB e può arrivare a 8,3 KB, quindi un proxy che limita un header a 8 KiB può
rifiutare la conclusione.

Un flusso fallito non conserva token e non revoca nulla. Presso Google la persona
può vedere ancora l'accesso nell'elenco e può rimuoverlo lì.

## Messaggi grandi e piccoli

Per default una casella Microsoft può inviare messaggi grandi, per esempio un
preventivo con i disegni. Microsoft chiede allora `Mail.ReadWrite`, **che
permette all'applicazione di leggere e modificare tutta la posta della casella**,
e che spesso un amministratore deve approvare. Un messaggio più grande viene
scritto come bozza nella casella, i file vengono caricati e la bozza viene
inviata (vedi
[posta grande con Graph](/tasselli-dotnet/0.41.0/en/connected-mail#large-mail-over-microsoft-graph)).
Non serve impostare `GraphMailOptions.LargeMessages`: decide il consenso.

| Casella | Cosa può portare un messaggio |
| --- | --- |
| Microsoft, consenso di default | I tuoi limiti: per default 6 MiB di allegati e 10 MiB per l'intero messaggio |
| Microsoft, solo messaggi piccoli | Una richiesta di 4.000.000 byte: circa 2,1 MiB di file e immagini |
| Gmail | I tuoi limiti: per default 6 MiB di allegati e 10 MiB per l'intero messaggio |

Per inviare di più, alza entrambi i limiti:
`MailAttachmentOptions.MaximumTotalBytes` e `MaximumMimeBytes` di
`GraphMailOptions` e `GmailOptions` (vedi
[limiti e default](/tasselli-dotnet/0.41.0/en/connected-mail#limits-and-defaults)). Una casella
Microsoft accetta
[35 MB, salvo modifiche dell'amministratore](https://learn.microsoft.com/office365/servicedescriptions/exchange-online-service-description/exchange-online-limits#message-limits),
e Gmail fino a 35 MiB. Una mail in coda conserva per valore al massimo 8 MiB di
file, tutti insieme: allega quelli più grandi per
[riferimento](/tasselli-dotnet/0.41.0/en/connected-mail#attach-by-value-or-by-reference).

Cosa succede a un preventivo o a una fattura troppo grandi:

- **Oltre il limite degli allegati:** l'accodamento lancia
  `MailAttachmentException` con `TooLarge` e non viene accodato nulla.
- **Oltre il limite dell'intero messaggio:** fallisce al momento dell'invio con
  `MessageTooLarge`.
- **Oltre circa 2 MB da una casella per messaggi piccoli:** fallisce con
  `MessageTooLarge` e tipo di limite `ProviderRequest`, prima di qualsiasi token
  o richiesta. Non viene ritentato né trattenuto, e **non parte più tardi**
  quando la persona concede il permesso più ampio: accodalo di nuovo.

Per avvisare prima di accodare, leggi `MailboxGrant.LargeMessages` e confronta
file e immagini del messaggio con 2 MiB.

### Offri sempre entrambi i pulsanti

Una persona la cui organizzazione rifiuta può vedere una pagina di Microsoft che
lo dice e non tornare più da te. Finché una casella Microsoft non è collegata, o
il suo consenso è terminato, mostra entrambi:

- **Collega**, il default;
- **Collega solo per messaggi piccoli**, la stessa route con `?small=true`.

Metti questo testo accanto al primo pulsante, nella lingua della pagina. Ciò che
dice vale per Tasselli; aggiungi il resto se la tua applicazione fa altro con il
permesso.

> Microsoft ti chiederà di consentire a questa applicazione di leggere e
> modificare tutta la posta della tua casella. Microsoft lo richiede per inviare
> messaggi con più di circa 2 MB di file. L'applicazione lo usa per preparare
> quei messaggi nelle Bozze e per controllare che non siano già stati inviati. Se
> tu o la tua organizzazione non lo volete, scegli "Collega solo per messaggi
> piccoli".

Tasselli non ripiega mai da solo sul permesso ridotto. Dopo l'approvazione di un
amministratore, la persona preme di nuovo il primo pulsante. A una casella già
collegata per messaggi piccoli serve `?small=false`, altrimenti la route chiede
ciò che aveva.

- **Da piccoli a grandi:** un nuovo flusso con `?small=false`, stesso account. Il
  vecchio consenso continua a inviare finché quello nuovo non è salvato.
- **Da grandi a piccoli:** un nuovo flusso con `?small=true`. Tasselli da quel
  momento chiede solo `Mail.Send`, ma **il permesso resta presso Microsoft**,
  perché un refresh token copre
  [tutto ciò che è già stato approvato](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow#refresh-the-access-token).
  Per toglierlo, la persona o un amministratore rimuove l'applicazione presso
  Microsoft e la persona ricollega la casella.

Presso Google la scelta viene registrata e non cambia nulla.

## Leggere la casella

Solo Microsoft 365. Registra il reader accanto al resto, e leggi con `IMailboxReader`
come in [leggere una casella collegata](/tasselli-dotnet/0.41.0/en/reading-mailboxes):

```csharp
builder.Services.AddTasselliGraphMailboxReader();
```

1. Passa `MailCapability.Send | MailCapability.Read` nella richiesta, o solo `Read`.
   Microsoft chiede allora `Mail.Read`, per cui spesso serve un amministratore.
   `LargeMessages` conta solo insieme a `Send`: una casella che legge soltanto non
   chiede mai `Mail.ReadWrite`.
2. Nel completamento, salva `consent.Capabilities` nella tua riga.
3. Nella tua authority, costruisci la connessione con quelle capability e con
   `ReadableFolders`: **presso Microsoft un consenso apre l'intera casella, e solo
   `ReadableFolders` limita le cartelle**.

**Caselle collegate prima.** Un consenso per inviare non copre la lettura. Quando la tua
connessione dice `Read` e il consenso no, il reader fallisce con
`AuthenticationRequired` prima di chiedere un token o chiamare Graph. Il consenso non
termina e l'invio continua. Per distinguere i due casi guarda il `MailboxGrant`:
`EndedAt` è null e `Capabilities` non ha `Read`. Chiedi alla persona di ricollegare la
casella con entrambe le capability.

Al contrario, un consenso che legge soltanto non invia nulla: la mail fallisce con
`AuthenticationRequired`, o con `MessageTooLarge` se è grande, prima di qualsiasi
richiesta a Graph e non viene trattenuta.

Quando una pagina ricollega una casella, prendi `Capabilities` dal consenso salvato, come
fai per `LargeMessages`. In un consenso senza `Send`, `LargeMessages` è sempre false:
non prenderlo da lì quando aggiungi l'invio.

**Togliere la lettura** è un nuovo flusso senza `Read`. Tasselli smette di leggere, ma il
permesso resta presso Microsoft, come per i messaggi grandi.

## Collegare una casella condivisa

Solo Microsoft 365. La persona accede con il proprio account, e la tua applicazione usa
la casella condivisa con i diritti di quella persona:

```csharp
await flow.BeginAsync(http, new MailboxConsentRequest(
    mailbox.ProviderId, mailbox.Id, DatabaseIndex: null, mailbox.Revision,
    MailCapability.Send | MailCapability.Read, "/settings/mailboxes")
{
    SharedMailbox = mailbox.SharedAddress, // from your own data, such as sales@example.com
    LargeMessages = false,
});
```

Passa lo stesso `SharedMailbox` quando la pagina ricollega la casella: il `MailboxGrant`
non lo mostra. L'indirizzo viaggia nello state cifrato, mai nella callback. Usa l'indirizzo
principale: Graph cerca uno user principal name, quindi un alias può non essere trovato.
Può avere lettere, cifre e `. - _ +`. `consent.MailboxId` e `consent.Address` sono
entrambi questo indirizzo in minuscolo, e la tua authority li usa come per ogni altra
casella.

Microsoft chiede permessi diversi da quelli per la casella della persona. Aggiungili
all'applicazione:

| Cosa chiedi | Permesso |
| --- | --- |
| `Send` | `Mail.Send.Shared` |
| `Send` con `LargeMessages` | `Mail.Send.Shared`, `Mail.ReadWrite.Shared` |
| `Read` | `Mail.Read.Shared` |

- **L'amministratore** dà alla persona i diritti sulla casella in Exchange: **Full
  access** per leggere o per inviare messaggi grandi, e **Send as** per inviare. Spesso
  deve anche approvare i permessi. Una modifica in Exchange può richiedere un po' di
  tempo.
- **La persona** collega la casella come al solito e sceglie il proprio account, non
  quello condiviso.

**Questi permessi aprono ogni casella condivisa su cui la persona ha diritti**, non solo
questa. Tasselli usa il token solo per la casella del consenso, anche quando una persona
ha collegato la propria: con un altro `MailboxId` nella tua connessione la chiamata
fallisce con `InvalidConfiguration`. Salva `consent.MailboxId` così com'è, non
l'indirizzo al suo posto.

### Cosa controlla la conclusione

| Hai chiesto | Cosa viene controllato |
| --- | --- |
| `Read`, `ListFolders` o messaggi grandi | La persona può aprire la posta in arrivo. Senza accesso la risposta è `no-access` e non viene salvato nulla |
| Solo messaggi piccoli | Nulla: nessuna richiesta può provarlo senza un permesso di lettura |

**Il diritto di inviare come la casella non viene mai controllato**, perché solo un invio
lo prova. Senza, la casella risulta collegata e ogni mail fallisce. Invia un messaggio di
prova subito dopo il collegamento.

### A chi appartiene

Il consenso resta della persona che lo ha dato. Quando lascia l'azienda, perde i diritti
o viene cancellata, la casella condivisa smette di funzionare finché non viene
ricollegata. Un collega riceve `other-account`: scollega prima, tranne dopo una
cancellazione. Decidi nella tua route chi può collegare una casella condivisa, e
ricontrollalo nel completamento.

Anche una connessione tiene la sua casella: per passare da una condivisa a un'altra, o
tra quella della persona e una condivisa, scollega prima. Altrimenti la conclusione
risponde `other-mailbox`. Cursori, id delle cartelle e posta in coda appartengono a
quella vecchia.

## Inviare dalla casella

Accoda la posta con la casella come `Sender` e il suo indirizzo come `From`.
Senza `From` la outbox usa `DefaultFrom`, da cui la casella può non essere
autorizzata a inviare.

```csharp
MailOutboxItem item = new("app", "quote", "customer@example.com", model)
{
    Sender = mailbox.Id,
    From = mailbox.Address,
};
await outbox.EnqueueAndSaveAsync(item, ct);
```

Tasselli rinnova i token su più nodi senza lock. Non c'è alcun ripiego su
un'altra casella.

## Quando un consenso termina

Un consenso può terminare senza che nessuno lo chieda: una reimpostazione della
password Microsoft da parte di un amministratore, una regola di accesso che
richiede di nuovo la persona, un cambio di password Google, un lungo periodo di
inutilizzo (vedi
[Microsoft](https://learn.microsoft.com/entra/identity-platform/refresh-tokens)
e [Google](https://developers.google.com/identity/protocols/oauth2#expiration)).
Per mantenere collegate le caselle inutilizzate, il passaggio in background
rinnova un consenso non rinnovato da 30 giorni (`RenewIdleAfter`).

Quando il provider dice che un consenso è terminato, **la posta in coda
aspetta**:

- la outbox la ritenta ogni 15 minuti, oppure ogni
  `MailOutboxOptions.MaxRetryAfter` se è più breve, senza consumare tentativi e
  senza chiamare il provider;
- per tre giorni, contati **dalla fine del consenso** e non da quando la mail è
  stata accodata. Lo cambia `MailboxTokenOptions.HoldQueuedMail`, fino a 30
  giorni; zero lo disattiva;
- poi la mail usa i tentativi rimasti e fallisce, e lo stesso vale per quella
  accodata dopo.

L'attesa richiede la outbox e un'authority che continui a restituire la casella.
Un invio diretto riceve una `MailSubmissionException` con `Hold` impostato, e il
[tuo classificatore](/tasselli-dotnet/0.41.0/en/background-work#classify-failures) deve rispettarlo.

I file allegati per riferimento vengono riletti a ognuno di questi tentativi, circa
288 volte in tre giorni. Tienili disponibili per tutta l'attesa, altrimenti la mail
fallisce con `AttachmentMissing`.

La posta **non** viene trattenuta se il tuo client secret è sbagliato o scaduto.
Fallisce dopo i suoi tentativi, circa 15 minuti con i default, mentre le caselle
restano collegate. Tieni d'occhio la scadenza del secret Microsoft.

### Avvisare la persona

Registra un `IMailboxGrantObserver`. Viene eseguito nella transazione che
registra la fine, quindi aggiungi solo modifiche tracciate e lascia che salvi
Tasselli:

```csharp
builder.Services.AddScoped<IMailboxGrantObserver, MailboxNotices>();

public sealed class MailboxNotices : IMailboxGrantObserver
{
    public Task OnChangedAsync(MailboxGrantChange change, DbContext context, CancellationToken ct)
    {
        if (change.Outcome == MailboxGrantOutcome.Ended)
        {
            context.Add(new ReconnectNotice { MailboxId = change.ConnectionId }); // your table
        }
        return Task.CompletedTask;
    }
}
```

Un observer che lancia un'eccezione annulla la fine. La mail consuma allora i suoi
tentativi e fallisce, senza essere trattenuta, finché la fine non si può salvare.

Gli altri esiti riportano una revoca dopo uno scollegamento o una cancellazione:
`Revoked`, `RevocationAbandoned` e, per Microsoft, `RevocationUnsupported`. Non ne
ricevi nessuno quando un altro consenso attivo nello stesso database ha lo stesso
account: allora non viene revocato nulla, anche presso Microsoft. Per mostrare lo
stato in una pagina, leggi `EndedAt` del consenso da `IMailboxGrantStore`.

`RevocationAbandoned` significa che il token non è stato revocato: tutti i tentativi
presso il provider sono falliti, oppure il token non si potrà mai leggere, perché la
sua chiave è persa. Di' alla persona di togliere l'accesso presso il provider. Per
uno scollegamento il cui token non si legge arriva durante `DisconnectAsync`, con il
tuo context, prima che tu salvi. Se lì l'observer lancia un'eccezione, il consenso
resta.

**Può ricollegarsi solo lo stesso account.** Finché una casella ha un consenso,
terminato o no, un altro account riceve `other-account`, e lo stesso account per
un'altra casella riceve `other-mailbox`. Per cambiare l'uno o l'altra, scollega prima.

## Scollegare

Disabilita la tua riga e rimuovi il consenso nella stessa transazione:

```csharp
await using AppDb db = await databases.CreateDbContextAsync(ct);
Mailbox mailbox = await db.Mailboxes.SingleAsync(m => m.Id == id && m.OwnerId == userId, ct);
mailbox.Disable();
await grants.DisconnectAsync(mailbox.Id, db, cancellationToken: ct); // IMailboxGrantWriter
await db.SaveChangesAsync(ct);
```

Un rinnovo del token che capita nel mezzo fa fallire il salvataggio con
`DbUpdateConcurrencyException`: ripeti tutta l'operazione. Se tieni una
[history per il recupero](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#after-a-restore), scrivi prima
l'evento.

Uno storage delle chiavi che non risponde, o un key ring senza chiavi, non fa mai
perdere un consenso: `DisconnectAsync` lancia un'eccezione, una cancellazione resta
`Partial` e una revoca aspetta. Riprova quando le chiavi sono tornate.

- **Non viene trattenuto nulla.** La posta in coda della casella finisce in
  `Failed`, a meno che tu la annulli prima.
- **Google:** il passaggio in background revoca il token. Aspetta 15 minuti,
  quindi l'accesso termina fino a circa 20 minuti dopo. Revoca solo se in questo
  database non c'è un altro consenso attivo dello stesso account. Un provider
  irraggiungibile viene ritentato 12 volte in circa un giorno.
  `revokeAtProvider: false` salta la revoca.
- **Microsoft:** non si può revocare nulla. Scrivi nella pagina che il permesso
  resta valido finché la persona o un amministratore non rimuove l'applicazione
  presso Microsoft.

`GraphConnectionTokenCache.Forget` non agisce sui token delle caselle collegate.
Un nodo può tenere in memoria un access token per circa un'ora; la tua authority
rifiuta comunque l'invio.

## Un database per ogni tenant

La callback non indica il tenant, quindi il database viaggia nello state cifrato
del flusso. In una route che ha autorizzato il tenant:

- passa l'indice del router come `DatabaseIndex` della richiesta e a
  `FindAsync`. Con qualsiasi router, anche `AddTasselliSingleTenantDatabase`,
  l'indice non è mai null; con quest'ultimo è `0`, o l'indice che gli hai dato;
- nel completamento, apri il database di `consent.DatabaseIndex` e ricontrolla
  l'appartenenza. `SaveAsync` rifiuta il context di un altro database;
- nell'authority, cerca solo nel database indicato (vedi
  [indice del database](/tasselli-dotnet/0.41.0/en/connected-mail#database-index)).

**Decidi se usare un router prima che qualcuno si colleghi.** L'indice fa parte del
sigillo. Se un host senza router ne aggiunge uno in seguito, anche
`AddTasselliSingleTenantDatabase`, l'indice passa da null a un numero: nessun
consenso salvato si legge più e nessuno può collegare una casella. Succede lo stesso
se cambia l'indice dato a `AddTasselliSingleTenantDatabase`.

Il passaggio in background e la cancellazione visitano tutti i database del
router. Una revoca Google confronta solo i consensi di un database, quindi chiude
anche l'accesso dello stesso account collegato in un altro tenant, la cui posta
viene poi trattenuta.

## Dopo un ripristino

Un backup ripristinato può far tornare una casella scollegata dopo il backup. Se
usi il [recupero](/tasselli-dotnet/0.41.0/en/recovery-after-restore), preparati adesso.

**Con una history fuori dal database**, scrivi
`MailboxDisconnected(mailboxId)` a ogni scollegamento e a ogni modifica che toglie un
permesso (da messaggi grandi a piccoli, o niente più lettura), e restituiscilo dal tuo `IRecoveryHistory`. Il
recupero chiude allora i consensi indicati, e il passaggio in background li revoca
dopo l'avvio degli host. Tutti gli altri restano. Uno scollegamento che manca nella
history torna collegato, e niente può accorgersene.

Anche la tua riga è tornata indietro, e il recupero non la tocca. Senza il suo
consenso la casella non può inviare, ma le tue pagine la mostrano attiva.
Disabilita quelle scollegate prima di avviare gli host, in
[un tuo passo](/tasselli-dotnet/0.41.0/en/recovery-after-restore#what-happens-to-your-data) alla fase
`Product`. L'evento non dice quale delle due cose è successa, quindi annotalo nel
tuo log: una casella passata ai messaggi piccoli resta abilitata e la persona la
ricollega. Fino ad allora la sua posta fallisce e non viene trattenuta.

**Senza history** (`WithoutHistory`), nessuno può dire quali caselle erano state
scollegate. Tutti i consensi restano e il report li conta, quindi **una casella
scollegata dopo il backup è di nuovo collegata**, anche quella di una persona
cancellata, e può inviare appena partono gli host. Presso Microsoft il suo token
funziona ancora. Presso Google una revoca già completata la fa fallire al rinnovo
successivo. Quando l'esecuzione è riuscita, e prima di avviare gli host:

1. confronta il tuo elenco delle caselle con quello che sai, da ticket, posta
   alle persone o log tuoi;
2. disabilita e scollega quelle che non dovrebbero esserci;
3. cerca le caselle passate ai messaggi piccoli o al solo invio, che hanno di nuovo il
   permesso più ampio.

Aspettati anche questo:

- un consenso dato dopo il backup qui è perso, e presso il provider è ancora
  valido. Una casella con un consenso precedente continua con quello; altrimenti la
  persona la ricollega;
- un consenso terminato dopo il backup è di nuovo attivo fino al prossimo rinnovo, e
  i tre giorni della sua posta partono da lì;
- per la posta trattenuta di solito l'ora di invio è già arrivata, quindi il
  recupero la porta in `UnknownOutcome` come l'altra
  [posta trattenuta](/tasselli-dotnet/0.41.0/en/recovery-after-restore#held-mail). Prima la persona
  ricollega la casella, poi tu la riaccodi;
- un flusso in corso fallisce alla conclusione;
- una copia per test o sviluppo perde entrambe le tabelle e non chiama alcun
  provider.

Un host con un proprio `IMailboxGrantStore` scrive il proprio passo di recupero.

### Quando le chiavi sono perse

I consensi sono sigillati con il tuo key ring. Se non si può ripristinare, nessuno
può collegare una casella, nemmeno nuova: `mailbox_grants` contiene anche una chiave
propria, sigillata allo stesso modo, e Tasselli non la sostituisce mai. Togliere solo
quella riga non serve, perché Tasselli rifiuta di creare una chiave nuova finché
restano consensi.

**Prima cerca il key ring.** Nel report del recupero, confronta `unreadable` di
`mailbox-grants` con la somma dei suoi conteggi `kept` ed `ended`:

- **Sono uguali:** nessun consenso si legge, e svuotare le tabelle non fa perdere
  nulla.
- **È minore, e `mailbox-grants.keys` non ha righe `readable`:** è persa solo la
  chiave propria, come quando al ring manca la chiave più recente. I consensi che si
  leggono continuano a inviare, ma nessuno può collegare una casella. Svuotare le
  tabelle è l'unico modo per tornare a collegarle, e costa i consensi che funzionano
  ancora. Prima avvia gli host e verifica che collegare una casella nuova risponda
  davvero `failed`.
- **È minore, e `mailbox-grants.keys` ha righe `readable`:** non svuotare le tabelle.
  Le persone il cui consenso non si legge scollegano e ricollegano la casella.

Per svuotarle, con tutti i processi fermi e dopo un recupero riuscito, usa lo schema
che hai dato loro:

```sql
DELETE FROM mailbox_revocations;
DELETE FROM mailbox_grants;
```

Poi avvia gli host. Ogni persona ricollega la propria casella, e fino ad allora la
posta in coda di queste caselle fallisce e non viene trattenuta. I vecchi consensi
restano validi presso il provider, dove solo la persona o un amministratore può
toglierli.

## Gestirlo

- **Passaggio in background.** `AddTasselliMailboxGrants` lo esegue su ogni nodo,
  all'avvio e ogni cinque minuti: revoche dovute, consensi inutilizzati, righe
  concluse. Revoche e rinnovi si fermano ciascuno dopo cinque minuti, e il
  passaggio successivo prosegue. Un consenso inutilizzato che non si riesce a
  rinnovare, o la cui casella non viene restituita dalla tua authority, viene
  ritentato dopo un'ora, poi più di rado, fino a una volta al giorno.
- **Cancellazione.** Il partecipante `tasselli.mailbox-grants` chiude tutti i
  consensi dati dalla persona, anche per una casella condivisa (vedi
  [cancellazione di un interessato](/tasselli-dotnet/0.41.0/en/subject-erasure)). Riporta `Partial` con
  `RerunAfter` finché i token non sono spariti: ripeti la cancellazione. La riga
  terminata resta, quindi la posta in coda di quella casella aspetta, fino ai tre
  giorni visti sopra, e poi la può collegare qualsiasi account. **Aumenta la revisione
  della casella quando cancelli la persona**, o disabilitala se la sua posta non deve
  aspettare: un nodo che ha un access token in memoria continua a inviare con quello
  per circa un'ora al massimo.
  Il tuo observer non riceve `Ended`, ma solo l'esito
  della revoca.
- **Metriche** sul [meter della posta](/tasselli-dotnet/0.41.0/en/background-work#mail-meter).
- **Uno store tuo.** Implementa `IMailboxGrantStore` al posto di
  `AddTasselliMailboxGrants`, e rinnova e revoca con `MailboxGrants`. Passaggio
  in background, cancellazione e passo di recupero spettano allora a te.

## Cosa non è stato provato

Tasselli prova questo flusso con un provider finto. È stato provato anche a mano il
28/12/2026, con un'organizzazione Microsoft 365 e una Google Workspace. Ecco cosa è
tornato:

- Microsoft ha accettato un messaggio piccolo, uno con un file di 5 MiB e uno con un
  file di 3.050.000 byte, tutti dalla casella della persona stessa.
- Con il consenso sono state lette la casella della persona e una condivisa, e
  Microsoft ha accettato dalla condivisa un messaggio piccolo e uno con un file di 5 MiB.
- Una casella condivisa che non esiste dà `no-access`.
- Quando deve approvare un amministratore, Microsoft mostra una sua pagina. Chi lì
  annulla torna con `denied`.
- Google non manda `iss` quando una persona rifiuta. La pagina legge `denied`.
- Google accetta `scope` nel rinnovo di un token.
- Con un account Google senza Gmail il consenso riesce e ogni invio fallisce con
  HTTP 400.

Prova questi punti nel tuo tenant e nel tuo progetto prima di farci affidamento:

- l'invio da una casella Gmail;
- cosa risponde Microsoft per una casella condivisa che esiste, a una persona senza
  diritti o con il solo diritto di lettura;
- la conclusione entro il suo minuto su una pagina lenta;
- la revoca presso Google: quanto impiega e cosa chiude negli altri client del
  progetto;
- un indirizzo Google rinominato;
- un file tra 2.999.000 e 3.000.000 byte presso Microsoft;
- se un token chiesto solo per `Mail.Send` porta ancora un `Mail.ReadWrite`
  approvato in precedenza.
