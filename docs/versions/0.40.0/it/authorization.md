# Autorizza le funzionalità senza imporre un modello di identità al prodotto

Stato: disponibile. Ogni applicazione collega esplicitamente l'autorizzazione
del prodotto allo stato corrente. La pubblicazione lascia invariati i permessi
e i prodotti già in esercizio.

## Responsabilità

`Tasselli.Kernel.Security.Authorization` fornisce definizioni immutabili delle
funzionalità, un catalogo per corrispondenza esatta, contratti per attori e
risorse, un'interfaccia di autorizzazione basata sullo stato corrente e un
verificatore. Il livello è indipendente da ASP.NET, DI, EF e dai provider di
identità. Usalo da host HTTP, worker o servizi applicativi.

`Tasselli.Kernel.AspNetCore` aggiunge policy e requisiti per gli endpoint.
`Tasselli.Observability.AspNetCore` introduce la prima funzionalità protetta,
le misurazioni diagnostiche nei tempi di risposta. L'adattatore HTTP di
Observability usa Kernel.AspNetCore e non richiede altre dipendenze di produzione.

Tasselli definisce `tasselli.diagnostics.read`. Il catalogo descrive
l'operazione. Il prodotto assegna l'accesso e gestisce ruoli, assegnazioni
persistite, appartenenza a tenant e aziende, licenze, deleghe, audit ed
eventuali UI o CLI operatore. Il contratto è privo di ruoli universali Admin e
Owner, assegnazioni con wildcard o meccanismi di scrittura delle assegnazioni.
La gestione delle sessioni e delle credenziali richiede una progettazione
separata delle risorse e delle regole di titolarità.

Gli identificativi sono stabili. Sono formati da segmenti separati da punti,
con lettere minuscole, cifre e trattini. Ogni segmento inizia con una lettera.
Il confronto è ordinale. Le definizioni includono un proprietario e una
descrizione espliciti. Il registro immutabile rifiuta gli ID duplicati, anche
se dichiarati da proprietari diversi. L'host attendibile approva le definizioni.
L'etichetta del proprietario da sola non verifica il publisher né costituisce
una prova di sicurezza.

## Adattatori del prodotto

Registra un solo catalogo approvato per host.

```csharp
services.AddTasselliAuthorization(
    new PermissionDefinition(
        "acme.helpdesk.ticket.read",
        "acme.helpdesk",
        "Read an admitted ticket."));
services.AddScoped<IPermissionRequestBinder, ProductPermissionBinder>();
services.AddScoped<IPermissionAuthorizer, ProductPermissionAuthorizer>();
```

Implementa entrambi gli adattatori usando lo stato corrente e attendibile del
prodotto.

- `IPermissionRequestBinder.BindAsync` riceve il principal autenticato e la
  risorsa ASP.NET (`HttpContext` per le policy HTTP). Risolvi sul server
  l'autorità, l'ID stabile del soggetto, il tipo di attore, utente o workload,
  e l'ambito della risorsa. Rifiuta utenti e sessioni revocati, identità ambigue,
  sessioni di recupero o configurazione non ammesse e autorità non corrispondenti.
  Restituisci null per negare l'accesso. Ricava l'attore da una fonte attendibile.
  Un ID proprietario arbitrario, un parametro di query o un'intestazione di
  inoltro non verificata non sono fonti valide.
- `IPermissionAuthorizer.IsGrantedAsync` riceve la definizione esatta del
  catalogo, l'attore e l'eventuale risorsa. Leggi le assegnazioni correnti e
  applica i vincoli di titolarità della risorsa, tenant, licenza e prodotto.
  Controlla le assegnazioni esplicite anche in presenza di ruoli nel token,
  ambiti OAuth o di una definizione nel catalogo.

Le decisioni sui permessi non sono memorizzate in cache. Gli adattatori scoped
vengono risolti a ogni richiesta e la stessa sessione rileva una revoca al
controllo successivo. Adattatori mancanti, ID sconosciuti, wildcard, binding
invalidi e rifiuti espliciti negano l'accesso. L'annullamento si propaga.
Se l'archivio delle autorizzazioni fallisce, vale la normale gestione delle
eccezioni del prodotto. Il verificatore non concede l'accesso, non sostituisce
l'identità con una anonima e non riusa l'ultima autorizzazione valida.

Per gli endpoint, mantieni il middleware di autenticazione e autorizzazione
e componi gli altri requisiti come di consueto.

```csharp
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/tickets/{id}", ReadTicket)
    .RequireTasselliPermission("acme.helpdesk.ticket.read")
    .RequireAuthorization("RecentMfa");
```

Il permesso è distinto dal livello di garanzia MFA, dalla recenza
dell'autenticazione e dalla titolarità della risorsa. La policy aggiuntiva e
i controlli di prodotto devono comunque riuscire. L'applicazione può imporre
il livello di garanzia nei suoi adattatori, tramite requisiti ASP.NET
indipendenti o con
[`RequireTasselliAssurance`](/tasselli-dotnet/0.40.0/en/authorization#combine-permission-and-assurance). I limiti di ambito dei client macchina si aggiungono ai vincoli.
Le assegnazioni agli utenti si verificano separatamente. L'host seleziona
esplicitamente lo schema.

I worker possono creare direttamente `PermissionCatalog` e
`PermissionChecker` e passare un `PermissionActor` verificato dal server, un ID
esatto e un `PermissionResource`. Il verificatore controlla i limiti delle
chiavi. La loro provenienza resta da verificare a monte. `Kind`, `Id` e
`Scope` facoltativo della risorsa sono chiavi opache del prodotto. Un modello
di tenant resta separato. Il prodotto deve tenere conto dell'ambito della
risorsa e del tipo di attore.

## Più moduli, un solo host

Un host registra esattamente un IPermissionAuthorizer. Scegli una
delle due forme.

**Un solo authorizer con permessi come dati (consigliato).** Ogni modulo
dichiara i propri ID di permesso con Owner impostato sul modulo, per esempio
`new PermissionDefinition("acme.sales.order.read", "acme.sales", "Read an
order.")`. Un solo authorizer di prodotto legge dallo store del prodotto i
permessi correnti per ID esatti. Questa forma copre la maggior parte dei
prodotti: ruoli, assegnazioni e tenancy restano in un unico punto e i moduli
aggiungono solo definizioni.

**Un router per owner, per i moduli con una logica propria.** Registra un
authorizer per ogni owner:

```csharp
services.AddTasselliAuthorization(SalesPermissions.All);
services.AddScoped<IPermissionRequestBinder, ProductPermissionBinder>();
services.AddTasselliPermissionOwner<SalesAuthorizer>("acme.sales");
services.AddTasselliPermissionOwner<PayrollAuthorizer>("acme.payroll");
// Optional and explicit: owners without a dedicated authorizer.
services.AddTasselliPermissionFallback<ProductGrantAuthorizer>();
```

PermissionOwnerRouter confronta PermissionDefinition.Owner in modo esatto e
ordinale; `acme.sales.reports` non raggiunge l'authorizer di `acme.sales`. Ogni
authorizer di modulo riceve solo richieste per il proprio owner e la sua
risposta è definitiva: il fallback non viene consultato quando l'authorizer
dedicato nega. Senza un authorizer dedicato o un fallback la richiesta viene
negata. Anche l'owner `tasselli` (tasselli.diagnostics.read) richiede un
proprio authorizer o il fallback. Registrare due volte un owner, un secondo
fallback o un IPermissionAuthorizer semplice accanto al router causa un errore
all'avvio. Non esiste una catena in cui basta il sì di un qualsiasi
authorizer, perché un modulo permissivo potrebbe concedere i permessi di un
altro modulo. Il router è un IPermissionAuthorizer semplice in
Tasselli.Kernel, quindi i worker possono costruirlo direttamente.

**I livelli sono ID distinti.** Tasselli non ha un concetto di livelli.
Modella lettura e modifica come ID distinti, come `acme.sales.order.read` e
`acme.sales.order.edit`, e lascia che l'authorizer stabilisca che un permesso
di modifica soddisfa anche la lettura. Una sezione nascosta è semplicemente
l'assenza di qualsiasi permesso.

## Combina permesso e livello di garanzia

Un permesso non stabilisce l'MFA né
un'autenticazione recente. Dichiara entrambi sull'endpoint, in una sola catena:

```csharp
app.MapPost("/payouts/{id}/approve", ApprovePayout)
    .RequireTasselliPermission("acme.billing.payout.approve")
    .RequireTasselliAssurance(
        AuthenticationAssurance.MultiFactor,
        TimeSpan.FromMinutes(10),
        allowElevation: true)
    .WithTasselliDenials();

app.MapPost("/account/factors/setup", BeginSetup)
    .AllowRestrictedSession(SessionRestrictionKind.SetupRequired)
    .AcceptTasselliStepUp();
```

- `RequireTasselliAssurance(level, maximumAge, allowElevation)` richiede una
  TasselliSession la cui autenticazione, o una prova di verifica rafforzata
  inviata nell'header `X-Tasselli-Step-Up`, soddisfi `level` entro
  `maximumAge` e la policy di verifica rafforzata dell'host. L'endpoint può solo
  rendere la policy più severa: entrambi i livelli devono essere soddisfatti e
  vale l'età più breve. `allowElevation: true` accetta anche la
  [finestra di elevazione](/tasselli-dotnet/0.40.0/en/strong-authentication#session-elevation) della
  sessione. Il livello è Primary, MultiFactor o PhishingResistant e l'età va da
  10 secondi a 1 giorno; un altro valore genera `ArgumentOutOfRangeException`
  quando la route viene mappata.
- `RequireTasselliAssurance(level, maximumAge, allowElevation, tenant)`
  accetta anche una `Func<HttpContext, string?>` che legge l'id del tenant esattamente
  come fa l'handler, così il wrapper valuta le regole di accesso di quel tenant prima
  di riscattare una prova. Con `AddTasselliAccess`, la decisione di accesso entra nella
  combinazione (il livello più severo, l'età più breve) e un `Deny` risponde 403 prima
  che una prova venga riscattata. Vedi [accesso condizionale](/tasselli-dotnet/0.40.0/en/conditional-access#step-up-and-tenant-entry).
- `AcceptTasselliStepUp()` riscatta una prova inviata nell'header senza
  richiederla, così le chiamate successive a `StrongAuthenticationService`, come
  la registrazione di un fattore, vedono il suo livello di garanzia.
- `AllowRestrictedSession(kinds)` ammette le sessioni con restrizioni dei tipi
  elencati, o di ogni tipo quando non ne elenca nessuno. Un tipo può essere `PasswordChangeRequired`, prodotto da
  `RequireChangeAtLogin`; un endpoint che non elenca alcun tipo la ammette
  comunque, e un endpoint del prodotto che non aderisce risponde 403
  `Authentication.SessionRestricted`.
- `AllowImpersonation()` fa eseguire il controllo di garanzia dell'endpoint
  all'interno di una
  [sessione di impersonificazione dello staff](/tasselli-dotnet/0.40.0/en/strong-authentication#impersonate-a-user-as-staff).
  Senza di esso, ogni controllo di garanzia sull'endpoint risponde 409
  `Impersonation.ActorRefused` (azione `tasselli.step-up`) in quella sessione,
  perché altrimenti l'autenticazione MultiFactor recente del membro dello staff
  soddisferebbe un controllo di verifica rafforzata, come una modifica di
  pagamento, come se fosse il destinatario. Questo copre il wrapper e un handler
  che chiama da sé `RequireCurrentAssuranceAsync`. Il controllo confronta poi
  l'autenticazione copiata dallo staff, e non accetta comunque alcuna prova di
  verifica rafforzata. Gli endpoint senza requisito di garanzia restano una tua
  decisione: leggi `SessionIdentity.Session.Actor`, che è null fuori
  dall'impersonificazione.
- Più voci di garanzia sullo stesso endpoint, per esempio su un gruppo e
  sull'endpoint, si combinano in un solo requisito: il livello più restrittivo,
  l'età più breve e l'elevazione solo se ogni voce la consente. La prova viene
  comunque riscattata una sola volta.
- Gli schemi non si combinano in uno più severo: un endpoint con `RequireApiScope` o una
  policy delle credenziali, dentro un gruppo con la policy della sessione, si apre con la
  sola API key. Tieni i due tipi di chiamante in
  [gruppi separati](/tasselli-dotnet/0.40.0/en/identity-http#a-complete-host-with-password-sign-in).

L'header di verifica rafforzata è `TasselliAssuranceOptions.StepUpHeader`.
È l'unico nome: una richiesta che porta solo `X-Identity-Step-Up` conta come priva di
prova, quindi un endpoint con un requisito risponde 401
`Authentication.StepUpRequired` e un endpoint che solo accetta la prova viene
eseguito senza la sovrapposizione.

Un'autenticazione troppo vecchia per il requisito risponde 401
`Authentication.StepUpRequired` quando l'account ha un TOTP o una passkey che una
verifica rafforzata può usare, e `Authentication.ReauthenticationRequired` quando
possono risolverla solo una riautenticazione con password o provider, oppure un
nuovo login (vedi
[quale prova risolve quale codice](/tasselli-dotnet/0.40.0/en/identity-http#send-a-step-up-proof-with-a-request)).

La prova viene riscattata dopo che il middleware di autorizzazione ha ammesso
la richiesta, quindi un permesso negato o una sessione con restrizioni non la
consumano mai. Una prova autentica sotto il requisito viene
consumata e la richiesta riceve la risposta di una richiesta senza prova. Entrambe le convenzioni richiedono `AddTasselliAssurance`, che
`AddTasselliIdentity` chiama; senza di essa la richiesta genera
`InvalidOperationException`. Il lato client, l'header e i codici di risposta
sono nella [guida alle route di identità](/tasselli-dotnet/0.40.0/en/identity-http#send-a-step-up-proof-with-a-request).

Un endpoint che dichiara `RequireTasselliActionConfirmation` fa eccezione:
il wrapper di assurance si fa da parte e il filtro dell'azione applica il requisito
combinato della policy, di queste voci e della policy di verifica rafforzata dell'host, quindi la prova
viene riscattata nella route di verifica e mai da `X-Tasselli-Step-Up`. `AcceptTasselliStepUp`
su un endpoint così o sui suoi gruppi fa fallire l'avvio. Vedi
[conferma un'azione sensibile](/tasselli-dotnet/0.40.0/en/action-confirmation).

I rifiuti mantengono la forma attuale finché l'endpoint non aderisce.
`WithTasselliDenials()` insieme ad `AddTasselliAuthorizationResults()`
risponde ai challenge e ai forbid di quell'endpoint con un `ResultEnvelope`:
`Authentication.InvalidSession` (401) o `Authentication.SessionRestricted`
(403) quando lo schema di sessione ha rifiutato la richiesta,
`Authentication.Unauthorized` (401) negli altri casi, l'errore di una
`TasselliAuthorizationFailureReason`, oppure `Authorization.Forbidden` (403).
Una chiave API il cui
[controllo di ammissione non è disponibile](/tasselli-dotnet/0.40.0/en/request-security#api-keys)
risponde 503 con `Retry-After` al posto di tutti questi.
Su quegli endpoint non viene inviato l'header `WWW-Authenticate`. Ogni altro
endpoint, comprese le route `/auth/session/*`, mantiene il proprio corpo: le
route di sessione rispondono ancora con la forma piatta `{ "code": ..., "traceId": ... }`
e gli endpoint con chiave API e MCP mantengono i loro challenge. Il wrapper del
livello di garanzia scrive i propri rifiuti come `ResultEnvelope` su ogni
endpoint, oppure con `TasselliAssuranceOptions.WriteDenial` quando l'host lo
imposta.

In una sessione di impersonificazione il wrapper risponde inoltre 409
`Impersonation.ActorRefused` come `ResultEnvelope`, e il controllo a livello di
servizio genera lo stesso errore, che `UseTasselliExceptionHandler` risponde
come un envelope 409.

L'MFA del tenant non è un requisito dell'endpoint: Tasselli la applica solo
dove il prodotto chiama `RequireTasselliTenantMfaAsync`, di solito
nell'ammissione al tenant. Consulta l'[MFA del tenant](/tasselli-dotnet/0.40.0/en/identity-http#enforce-tenant-mfa).

## Controlla l'esposizione delle misurazioni diagnostiche

```csharp
services.AddTasselliAuthorization();
services.AddScoped<IPermissionRequestBinder, ProductPermissionBinder>();
services.AddScoped<IPermissionAuthorizer, ProductPermissionAuthorizer>();
services.AddTasselliHttpDiagnostics();
services.AddTasselliDiagnosticDisclosure(options =>
{
    options.Enabled = true;
    options.AllowedEnvironments = [Environments.Development];
});

// Place before authentication/authorization to measure their work.
app.UseTasselliRequestDiagnostics(options =>
    options.JsonHeaderName = "X-Product-Timing");
app.UseAuthentication();
app.UseAuthorization();
```

Importa Kernel.AspNetCore, Kernel.Security.Authorization e
Observability.AspNetCore. Abilita esplicitamente l'esposizione. Per impostazione
predefinita è disabilitata e l'elenco degli ambienti ammessi è vuoto. I nomi
degli ambienti devono coincidere esattamente. Servono sia un ambiente ammesso
sia il permesso corrente `tasselli.diagnostics.read`. Usare Development,
un connettore BFF, il ruolo Owner o un ambito del token da soli non basta.
La configurazione viene acquisita nella composizione dell'host. Il prodotto
gestisce le assegnazioni correnti degli utenti. La route misurata deve
eseguire l'autenticazione.

Il middleware pubblico seleziona
questa policy e disabilita la deroga Development di basso livello, anche se la
callback di personalizzazione cerca di sostituirle. Resta possibile
personalizzare JSON e intestazioni. In caso di rifiuto, il middleware omette
misurazioni, ID di traccia e l'eventuale JSON delle misurazioni, e non invoca la
factory del payload JSON. Le risposte con misurazioni autorizzate hanno
`Cache-Control: no-store`. I prodotti devono conservare questa intestazione
nel BFF o nel proxy ed evitare di memorizzare o riprodurre le intestazioni
autorizzate delle misurazioni. Le metriche interne proseguono a prescindere
dall'esposizione nella risposta. Totali e fasi usano lo stesso snapshot
monotono, acquisito prima dei controlli asincroni di autorizzazione.

Un predicato di policy senza log di rifiuto controlla
l'arricchimento facoltativo delle risposte. Mantiene il vincolo di ambiente
acquisito all'avvio, i requisiti della policy denominata, gli handler e il
valutatore registrati e gli adattatori di prodotto che leggono lo stato corrente,
evitando di invocare il servizio ASP.NET che registra i rifiuti per ogni
risposta ordinaria. I requisiti aggiuntivi di garanzia della policy denominata
continuano a valere. Gli endpoint protetti usano il servizio di autorizzazione
ordinario. Definisci i vincoli di prodotto nei requisiti e handler della policy
o negli adattatori che verificano i permessi correnti. Un decoratore sostitutivo
di IAuthorizationService da solo non basta.
Il middleware di alto livello continua a impedire alle callback di
personalizzazione di aggirare i controlli. Un risultato false omette le
intestazioni e l'evento di rifiuto. I rifiuti degli endpoint mantengono invece
i normali log di autorizzazione. Cache esplicita e validatori impediscono
l'esposizione della diagnostica mantenendo la policy di cache. Consulta
[l'osservabilità](/tasselli-dotnet/0.40.0/en/observability).

Il precedente `UseTasselliRequestDiagnosticsWithPolicy` resta un'API di compatibilità
di basso livello per le policy esistenti gestite dal prodotto. L'esposizione
predefinita in Development è **disattivata**. Impostare
`ExposeInDevelopment = true` espone la diagnostica in Development senza
controllare la `DisclosurePolicy`. Il controllo
pubblico dei permessi deve usare la policy dedicata. Una `DisclosurePolicy`
personalizzata deve imporre direttamente i vincoli di ambiente e autorizzazione
del prodotto. Le misurazioni predefinite in
Development restano nascoste finché l'host non le abilita.

I tempi di risposta della rete rimangono osservabili anche senza le intestazioni
diagnostiche. La verifica delle password va valutata separatamente per il
comportamento a tempo costante. La verifica delle credenziali, i controlli
contro l'enumerazione e i limiti di frequenza restano requisiti di
autenticazione indipendenti.

## Collegamento ai permessi esistenti

Un host che conserva già un'assegnazione di diagnostica, come
`example.diagnostics.read`, mantiene l'identificativo e le sessioni
esistenti. Il suo adattatore può mappare esplicitamente l'operazione
`tasselli.diagnostics.read` a questa assegnazione del prodotto, preservando
i controlli correnti di ambiente, livello di garanzia della sessione e
identità. Il mapping spetta all'applicazione che usa Tasselli, che non ha
fallback legacy per il permesso. CLI di deployment, catalogo e audit dell'host
restano a carico del prodotto. L'adozione è un intervento a sé.

## Verifiche di accettazione

I test coprono corrispondenza esatta, duplicati e definizioni invalide nel
catalogo, contratti worker indipendenti, autorizzazione corrente senza cache,
attori e risorse invalidi, annullamento ed errori dell'archivio. Le richieste
reali ad ASP.NET TestServer coprono adattatori assenti, rifiuti di accessi
anonimi o basati solo su ruolo o ambito, definizioni di terze parti, operazioni
sconosciute, requisiti di ambiente, funzionalità disabilitate per impostazione
predefinita, revoca nella stessa sessione e policy di garanzia indipendenti.
Le applicazioni indipendenti che usano i pacchetti NuGet compilano i contratti
pubblici e verificano il rifiuto in assenza di autorizzazione. Lo schema del
database non richiede nuove tabelle o migrazioni.

Verifica storica dell'incremento iniziale di autorizzazione del 2026-11-16. **Superati 559 test con il solo SDK e tutti
i 14 test su PostgreSQL reale, per 573 test distinti.** Restore bloccato ai
lockfile, controllo degli import inutilizzati, stile, analizzatori,
formattazione e struttura dei sorgenti e build Release completati senza avvisi
o errori. Tutti i 30 archivi NuGet locali superano le verifiche con
applicazioni indipendenti e con gli strumenti installati. L'esportazione della
documentazione senza interfaccia grafica è stata verificata. Il flusso di
rilascio richiede separatamente l'esito positivo della CI sul sorgente del tag
esatto. Ogni applicazione sceglie esplicitamente quando adottare il rilascio.
