# Conferma un'azione sensibile e riautentica l'utente

Un endpoint può chiedere alla persona di confermare
ciò che sta per fare, e di autenticarsi di nuovo, prima che la richiesta abbia
qualsiasi effetto. Dichiari l'azione sull'endpoint, Tasselli risponde con una
challenge finché la persona non conferma, e il tuo handler consuma un ticket
monouso nella stessa transazione della modifica di business. Le primitive di
riautenticazione su cui si appoggia sono precedenti: vedi
[riautenticazione dedicata per utenti con solo OIDC](/tasselli-dotnet/0.40.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication).

## Che cos'è

Una richiesta a un endpoint marcato, senza un ticket valido, riceve una
**challenge** 403 no-store e non viene eseguito nulla. Il client risponde alla
challenge con `POST /action-confirmations/verify` sotto il prefisso dell'identità
(`/auth/identity` per impostazione predefinita), con la frase digitata dalla
persona e, se l'azione lo richiede, una prova di verifica rafforzata. Riceve un
**ticket** e ripete la richiesta originale con il ticket in un header. L'handler
consuma il ticket accanto al suo effetto di business.

- **Azione:** un nome stabile, in minuscolo, che scegli tu, come `project.delete`.
  Non deriva mai dal percorso.
- **Challenge:** la risposta 403. Indica la risorsa come l'ha risolta il server,
  la frase da digitare e l'autenticazione richiesta.
- **Ticket:** la risposta monouso della route di verifica, inviata in
  `X-Tasselli-Action-Ticket`.
- **Chiave dell'operazione:** l'`Idempotency-Key` della richiesta, se ne porta una:
  da 16 a 128 caratteri tra `A-Z`, `a-z`, `0-9`, `_` e `-`, per esempio un GUID.

Un ticket è legato all'utente, alla sessione, al contesto selezionato, al tenant
ammesso, all'azione, ai target e alle loro versioni, al payload e alla chiave
dell'operazione. Se uno di questi cambia dopo la conferma, la richiesta riceve una
nuova challenge invece dell'effetto.

## I due requisiti

Ogni azione sceglie l'uno o l'altro requisito, entrambi o nessuno:

1. **Conferma dell'intento.** La persona digita il nome visualizzato della risorsa
   (`ActionPhrase.DisplayName`), una frase fornita dal tuo resolver
   (`ActionPhrase.Custom`), oppure conferma soltanto (`ActionPhrase.None`). Il
   server risolve la frase dopo l'autorizzazione e ne conserva solo un digest. La
   frase riduce gli errori. Non è un fattore di autenticazione: la challenge la
   mostra, quindi non protegge da chi possiede la sessione.
2. **Autenticazione recente.** Un livello di garanzia e un'età massima, soddisfatti
   con i metodi propri dell'account: una password se ne ha una, una passkey, TOTP,
   una chiave del dispositivo di un'app nativa (o, in un browser, un'approvazione firmata con
   essa) o un identity provider
   collegato. La password non viene mai chiesta a chi usa
   solo una passkey o solo SSO, perché la challenge elenca soltanto i metodi che
   l'account può usare.

L'eliminazione di un tenant può richiedere un nome digitato e un'autenticazione
resistente al phishing entro 5 minuti, un'esportazione solo un'autenticazione
recente. Policy, ammissione ed effetto di business restano tuoi.

## Registralo

`AddTasselliActionConfirmation` richiede `AddStrongAuthentication`,
`AddTasselliSessionHttp`, `AddTasselliAssurance` e `AddTasselliIdentity`.
`AddTasselliIdentity` chiama da sé `AddTasselliAssurance` e richiede gli altri
due. L'avvio fallisce indicando quello mancante, senza un
`IActionConfirmationStore`, quando `TicketLifetime` supera `StepUpMaximumAge` e
quando un configure delle opzioni dello store imposta durate o limiti diversi
(vedi sotto).

```csharp
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

// Issuance, verification and the ticket check use the singleton factory, which
// the access chain needs too. The consume uses the scoped context.
builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString));
builder.Services.AddScoped(provider =>
    provider.GetRequiredService<IDbContextFactory<AppDbContext>>()
        .CreateDbContext());

builder.Services.AddTasselliActionConfirmation();
builder.Services.AddTasselliActionConfirmationStore<AppDbContext>();

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.UseTasselliActionConfirmation();
app.MapTasselliSessions();
app.MapTasselliIdentity(); // maps POST /action-confirmations/verify too
```

`UseTasselliActionConfirmation` va dopo `UseRouting`. Controlla che due endpoint
non condividano un nome d'azione, imposta il flag di capacità ed esegue la
protezione descritta in
[proteggi i client confermabili](/tasselli-dotnet/0.40.0/en/action-confirmation#guard-confirmable-clients).
Messo prima di `UseRouting`, non vede l'endpoint di nessuna richiesta, quindi la
protezione rifiuta ogni prima chiamata di un client confermabile finché non lo
sposti.
Lo store è scoped. Richiede il contesto scoped, la factory singleton e il
protettore dello stato che registra `AddTasselliSessionHttp`; l'avvio fallisce se
mancano il contesto o le sue mappature.

`AddTasselliActionConfirmation` accetta le opzioni qui sotto. Un valore fuori dai
limiti fa fallire l'avvio.

| Opzione | Predefinito | Limiti | Significato |
| --- | --- | --- | --- |
| `TicketHeader` | `X-Tasselli-Action-Ticket` | da 1 a 64 caratteri di `[A-Za-z0-9-]` | Header che porta il ticket |
| `OperationKeyHeader` | `Idempotency-Key` | come sopra | Header che porta la chiave dell'operazione |
| `ChallengeLifetime` | 5 minuti | da 1 a 15 minuti | Per quanto tempo una challenge può essere verificata; deve coprire un redirect al provider |
| `TicketLifetime` | 2 minuti | da 30 secondi a 10 minuti, al massimo `StepUpMaximumAge` | Per quanto tempo un ticket può essere consumato |
| `MaximumAttempts` | 5 | da 1 a 10 | Frasi errate per challenge prima del blocco |
| `ChallengesPerWindow` | 20 | da 1 a 200 | Challenge per soggetto e azione in `ChallengeWindow` |
| `ChallengeWindow` | 15 minuti | da 1 minuto a 1 giorno | La finestra su cui conta `ChallengesPerWindow` |
| `Cooldown` | 15 minuti | da 1 minuto a 1 giorno | Quanto attende un soggetto dopo un blocco |
| `MaximumBatchSize` | 100 | da 1 a 100 | Target che una richiesta può indicare |
| `MaximumPayloadBytes` | 16384 | da 1 KB a 64 KB | Dimensione canonica del payload della richiesta |
| `Retention` | 1 giorno | da 1 ora a 30 giorni | Per quanto tempo si conservano le righe concluse |
| `WriteDenial` | nessuno | | Scrive i rifiuti del filtro e della protezione; null scrive il `ResultEnvelope` |

I due nomi di header devono essere diversi tra loro e da
`X-Tasselli-Action-Expected`. Lo store legge durate e limiti da queste opzioni.
Impostali qui: quando il delegato di `AddTasselliActionConfirmationStore`, o un
altro configure di `ActionConfirmationStoreOptions`, imposta un valore diverso,
l'avvio fallisce. Un host che registra solo lo store, come un worker che fa la
pulizia, li imposta in quel delegato e deve usare `Cooldown`, `ChallengeWindow` e
`Retention` degli host che emettono: valori più brevi cancellano righe che i loro
limiti leggono ancora. `WriteDenial` non vale per la route
di verifica, che scrive sempre l'envelope.

### Mappa le tabelle

Il contesto che passi a `AddTasselliActionConfirmationStore` mappa, sotto un unico
schema:

```csharp
modelBuilder.ApplyConfiguration(new ActionConfirmationConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationAuditActionConfiguration());
// With the access chain on, also:
modelBuilder.ApplyTasselliAccessChainTables();
```

Quando la catena di accesso è attiva e il suo contesto di identità è un altro,
quel contesto (quello che usa `AddTasselliAccessChain<TIdentity>`) mappa anche
`AuthenticationAuditActionConfiguration`, così sigillatore, esportazione e
verifica ricalcolano lo stesso hash scritto dal consumo. L'avvio controlla
entrambi i contesti, senza aprire una connessione, e fallisce indicando la
mappatura mancante: un consumo non resta mai senza audit e una conferma sigillata
non risulta mai manomessa al ricalcolo. Quando le tabelle di identità vivono già in
un altro contesto sullo stesso database, mappa una seconda volta le tabelle di
audit e di catena in questo contesto con `ExcludeFromMigrations()`, così le migra
solo il contesto di identità.

Tasselli non fornisce migrazioni: genera le tue con gli strumenti EF. Vedi
[persistenza e cancellazione](/tasselli-dotnet/0.40.0/en/action-confirmation#persistence-and-erasure).

## Marca un endpoint

`RequireTasselliActionConfirmation(action, configure)` dichiara l'azione su un
endpoint minimal API:

```csharp
using System.Globalization;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;

app.MapDelete("/projects/{id:guid}", DeleteProjectAsync)
    .RequireTasselliPermission("projects.delete")
    .RequireTasselliActionConfirmation("project.delete", action =>
    {
        action.Phrase = ActionPhrase.DisplayName;
        action.Assurance = new AssuranceRequirement(
            AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5));

        // Names the targets and the payload from the bound arguments.
        // Argument<T>(i) counts every handler parameter, services included.
        action.Describe = context => new ActionRequest(
            [new("project", context.Argument<Guid>(0).ToString())],
            ActionPayload.Create().Add("purge", context.Argument<bool?>(1) ?? false));

        // Reads the current state of the targets. Null means not found or not
        // allowed.
        action.Resolve = async (context, request, cancellationToken) =>
        {
            var db = context.Services.GetRequiredService<AppDbContext>();
            Guid id = context.Argument<Guid>(0);
            Project? project = await db.Projects.AsNoTracking()
                .SingleOrDefaultAsync(item => item.Id == id, cancellationToken);
            if (project is null || !ProjectAccess.CanDelete(context.User, project))
            {
                return null;
            }
            return new ActionState([
                new(project.Version.ToString(CultureInfo.InvariantCulture), project.Name),
            ])
            {
                TenantId = project.TenantId,
            };
        };
    });

static async Task<IResult> DeleteProjectAsync(
    Guid id, bool? purge, AppDbContext db, HttpContext http,
    CancellationToken cancellationToken)
{
    await using var transaction =
        await db.Database.BeginTransactionAsync(cancellationToken);
    // Read first: a later change of the row makes the save fail.
    Project? project = await db.Projects
        .SingleOrDefaultAsync(item => item.Id == id, cancellationToken);
    if (project is null)
    {
        return Results.NotFound();
    }
    // Runs Resolve again in this transaction and spends the ticket there.
    await http.ConsumeTasselliActionTicketAsync(cancellationToken);
    if (purge ?? false)
    {
        db.Projects.Remove(project);
    }
    else
    {
        project.Archived = true;
    }
    await db.SaveChangesAsync(cancellationToken);
    await transaction.CommitAsync(cancellationToken);
    return Results.NoContent();
}
```

`Project` e `ProjectAccess` sono tipi tuoi. In `Resolve` leggi con `AsNoTracking`:
viene eseguito di nuovo dentro la transazione dell'handler e deve vedere la riga
corrente, non una copia tracciata. `Version` deve essere un token di concorrenza in
EF, con `IsRowVersion` o `IsConcurrencyToken`. La riga che l'handler ha letto prima
del consumo deve allora essere quella confermata: una modifica nel mezzo fa fallire
il consumo o il salvataggio, e il rollback lascia il ticket utilizzabile.

### La policy

| Membro | Predefinito | Significato |
| --- | --- | --- |
| `Phrase` | `None` | `DisplayName` è il nome visualizzato del primo target; `Custom` è `ActionState.Phrase`, che `Resolve` deve allora impostare; `None` chiede solo una conferma |
| `PhraseCaseSensitive` | false | Confronta la frase digitata rispettando maiuscole e minuscole |
| `Assurance` | null | Autenticazione recente da richiedere; null non ne chiede. Età da 10 secondi a `StepUpMaximumAge` |
| `AllowElevation` | false | Lascia che una finestra di elevazione aperta sostituisca l'autenticazione recente |
| `RequireOperationKey` | false | Rifiuta una richiesta senza chiave dell'operazione |
| `Describe` | obbligatorio | Indica target e payload dalla sola richiesta. Nessun I/O |
| `Resolve` | obbligatorio | Legge lo stato dei target; null significa non trovato o non consentito |

`Describe` restituisce un `ActionRequest`: da 1 a 100 target (`Kind` da 1 a 64
caratteri di `[a-z0-9.-]`, `Id` da 1 a 128 caratteri) e un `ActionPayload`. Metti
nel payload ogni input che cambia ciò che la richiesta fa, query string
compresa. Tasselli non calcola mai l'hash di metodo, percorso o byte del corpo. Il
builder del payload accetta stringhe, booleani, `long`, `decimal`, `Guid`,
`DateTimeOffset`, payload annidati ed elenchi di payload, e scrive i numeri come
stringhe. `Add` lancia `ArgumentException` per un nome duplicato o una stringa non
valida. Un payload canonico oltre `MaximumPayloadBytes` risponde 400
`Authentication.InvalidInput`.

`Resolve` restituisce un `ActionState`: un `ActionTargetState(Version,
DisplayName)` per target, nell'ordine della richiesta. `Version` è il tuo token di
concorrenza come testo, da 1 a 64 caratteri; `DisplayName` e `Phrase` sono testo
semplice da 1 a 200 caratteri; `TenantId` è il tenant ammesso, al massimo 128. Con
`ActionPhrase.DisplayName` una risorsa rinominata cambia il digest dello stato anche
se hai dimenticato di incrementare la versione; con `None` e `Custom` il nome
visualizzato non entra nell'hash, quindi incrementa `Version` alla rinomina quando
il nome conta. Un risultato con un numero di target errato o un valore
non valido risponde 500 vuoto e scrive un errore nel log con il nome dell'azione.
Con più target, la frase e la `resource` della challenge sono quelle del primo.

La challenge mostra il target, non il payload. Quando conta il valore nella
richiesta, come il nuovo proprietario o un importo, usa `ActionPhrase.Custom` e metti
quel valore in `ActionState.Phrase`: la persona lo legge dal tuo server, qualunque
cosa mostri la pagina, e lo digita.

Controlli all'avvio: il nome dell'azione è di 1-64 caratteri di `[a-z0-9.-]`;
`Describe` e `Resolve` sono impostati; l'età di assurance è al massimo
`StepUpMaximumAge`; l'endpoint porta una sola azione, è un endpoint minimal API
la cui data source costruisce i suoi endpoint filter (MVC non si avvia), mappa solo metodi diversi da GET, HEAD, OPTIONS e TRACE e non accetta
ogni metodo (questi saltano il controllo CSRF della sessione, quindi una pagina
estranea potrebbe consumare la finestra di challenge della persona), e né lui né
i suoi gruppi usano `AcceptTasselliStepUp`. Due endpoint con lo stesso nome
d'azione vengono rilevati quando tutti gli endpoint sono mappati: l'host scrive
un errore critico e ogni richiesta fallisce.

### Consuma il ticket nell'handler

`ConsumeTasselliActionTicketAsync` esegue di nuovo `Resolve` con `InTransaction`
true, ricalcola il digest dello stato e consuma il ticket con un solo aggiornamento
condizionale. Scrive anche la riga di audit `Authentication.ActionTicketConsumed` e
la sua riga di dettaglio. Chiamalo una volta, prima dell'effetto e prima di altre
modifiche su quel contesto: rifiuta le modifiche in sospeso, salva le proprie righe
e una seconda chiamata lancia `InvalidOperationException`.

- **Dentro una transazione** (il caso normale) si unisce alla transazione aperta
  sul contesto scoped. Un rollback annulla anche il consumo e il ticket resta
  utilizzabile fino alla scadenza. Gli observer di accesso non vengono chiamati,
  perché il consumo non può sapere quando fai il commit; le righe vengono comunque
  scritte e concatenate.
- **Senza transazione**, per un'esportazione o un altro effetto che non è una
  scrittura sul database, apre e conferma una transazione propria prima
  dell'effetto e poi chiama gli observer di accesso. Un nuovo tentativo della
  execution strategy dopo un commit la cui risposta è andata persa conta come
  questo consumo. Un fallimento dopo il commit consuma il ticket, e la persona
  conferma di nuovo.
- **Un rifiuto** lancia `ActionAlreadyCompletedException` oppure
  `ActionConfirmationException`. Lascia che esca dall'handler, così la sua
  transazione viene rilasciata: il filtro risponde 409
  `Authentication.ActionAlreadyCompleted`, una nuova challenge, oppure 404 quando
  la risorsa non esiste più. Un handler che cattura l'eccezione riceve comunque
  quella risposta.
- **Un errore del database** durante il consumo esce dall'handler allo stesso
  modo e il filtro risponde 503 `Authentication.ActionConfirmationUnavailable`
  con `no-store`. Dentro la tua transazione questa fa rollback e il ticket resta
  utilizzabile. Senza transazione, un commit arrivato prima dell'errore, con i
  tentativi esauriti o la richiesta annullata, ha consumato il ticket senza
  effetto, e la persona conferma di nuovo.
- **Un consumo dimenticato.** Se l'handler termina senza consumare e il suo
  risultato non è uno stato 400 o superiore, Tasselli scrive un errore nel log,
  emette `tasselli.action.unconsumed` e, in Development, lancia un'eccezione. Il
  filtro vede il risultato prima che venga eseguito, quindi un handler che fa
  streaming o redirect deve consumare prima di restituire il risultato.

Tasselli non blocca le tue righe. `Resolve` nella transazione è il controllo
autorevole di permessi e stato della risorsa, e il tuo aggiornamento mantiene il
proprio controllo ottimistico della versione. Con un database per tenant, quando le
tabelle di business vivono in un database del tenant e la tabella delle conferme
nel database dell'host, il consumo non può condividere la transazione: mappa le
tabelle nel contesto del tenant, oppure usa la forma senza transazione e accetta
che un rollback dopo il consumo consumi il ticket.

L'handler può leggere `http.Features.Get<IActionConfirmationFeature>()` per
`Action`, `ConfirmationId` (per correlarlo con l'audit trail dei record), `Targets`,
`OperationKey` e `ConsumedAt`. Il ticket non viene mai esposto.
Mentre l'handler gira il filtro imposta anche `ITasselliActionTicketFeature`, da
`Tasselli.Kernel.AspNetCore`: il suo `ConsumeAsync` è lo stesso consumo, per le
route di altri pacchetti Tasselli, come le
[route dei webhook](/tasselli-dotnet/0.40.0/en/outbound-webhooks#routes), che spendono il ticket senza
riferire questo pacchetto.

`Describe` e `Resolve` ricevono il principal della sessione confermata dal filtro,
in `ActionResolutionContext.User`. `http.User` nell'handler è ciò che ha prodotto
l'autorizzazione dell'endpoint: su un endpoint che accetta anche un altro schema,
come una chiave API, i due possono differire. Decidi i permessi in `Resolve`, che
gira di nuovo dentro il consumo, e non da `http.User`.

## La challenge

Una richiesta senza un ticket utilizzabile riceve 403 con `Cache-Control:
no-store`. Questo è ciò che scrive il serializzatore per l'endpoint qui sopra, per
un account con un'app di autenticazione. I membri compaiono sempre in quest'ordine,
e i valori qui sono inventati:

```json
{
  "isSuccess": false,
  "value": null,
  "error": {
    "challengeId": "q3J0Q2xkYm9yZ2l4aWV6Yw",
    "action": "project.delete",
    "reason": "required",
    "resource": { "kind": "project", "displayName": "Billing API" },
    "count": 1,
    "phrase": { "text": "Billing API", "caseSensitive": false },
    "assurance": { "level": "multiFactor", "maximumAgeSeconds": 300 },
    "methods": ["totp"],
    "attemptsLeft": 5,
    "expiresAt": "2026-12-04T10:05:00+00:00",
    "code": "Authentication.ActionConfirmationRequired",
    "description": "This action needs confirmation.",
    "type": 5
  },
  "traceId": "..."
}
```

`type` vale 5, `ErrorType.RequireAuthConfirmation`, quindi un client che si basa su
`error.type` continua a funzionare.

| Membro | Significato |
| --- | --- |
| `challengeId` | 22 caratteri; rimandalo alla route di verifica |
| `reason` | `required` (nessun ticket utilizzabile), `expired` (il ticket è scaduto, sconosciuto, riusato o non tuo), `changed` (la richiesta o lo stato non corrispondono più) oppure `stale` (l'autenticazione è più vecchia dell'età richiesta al momento dell'uso) |
| `resource`, `count` | Il primo target come risolto, e quanti target ci sono |
| `phrase` | Cosa digitare, o null quando non ne serve una |
| `assurance` | Il requisito effettivo, o null; `level` è `primary`, `multiFactor` oppure `phishingResistant` |
| `methods` | I metodi di verifica rafforzata che raggiungono quel livello per questo account, nel vocabolario di `stepUp.methods` in `/state`: `passkey`, `totp`, `deviceKey` (solo per una sessione del client nativo che possiede una chiave), `deviceKeyApproval` (solo per una sessione browser, dove il livello è `multiFactor` e la policy consente [l'approvazione](/tasselli-dotnet/0.40.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)), `primary`. Per `primary` leggi il blocco `reauthentication` di `/state` per password e provider. Vuoto quando `assurance` è null |
| `attemptsLeft` | Frasi errate rimaste prima che la challenge si blocchi |
| `expiresAt` | Quando la challenge smette di essere accettata |

`assurance` è ciò che la verifica richiederà: la policy combinata con ogni voce
`RequireTasselliAssurance` sull'endpoint e sui suoi gruppi e con la policy di
verifica rafforzata dell'host, prendendo il livello più rigoroso e l'età più
breve. Se l'account non ha passkey né TOTP e il livello è sopra Primary, la
risposta è 403 `Authentication.MfaSetupRequired` e non viene scritta alcuna riga. Una
chiave del dispositivo del client della sessione conta qui come fattore, e così
l'approvazione su un browser dove il livello è MultiFactor. Quando l'unico
fattore dell'account è una chiave del dispositivo di un altro client nativo, il rifiuto
porta `factorElsewhere: true`, anche quando l'MFA non è richiesta: una chiave conta per la
gestione su ogni client, quindi registrare un secondo fattore altrove è un vicolo cieco
(vedi la [guida all'app nativa](/tasselli-dotnet/0.40.0/en/native-app#let-another-client-say-where-the-key-is)).
Una discordanza di stato tra challenge e uso è una normale nuova challenge con
motivo `changed` e non emette alcun segnale.

Il filtro viene eseguito dopo routing, autenticazione, autorizzazione, il controllo
antiforgery e il model binding, e prima dell'handler, come filtro più esterno
dell'endpoint, quindi i filtri di gruppo che leggono `IAssuranceVerifiedFeature`
girano al suo interno. Le altre risposte che può dare prima di una challenge o al
suo posto:

| Stato e codice | Quando |
| --- | --- |
| 401 `Authentication.Unauthorized` | Nessuna sessione e nessun'altra identità autenticata |
| 401 `Authentication.InvalidSession` | La sessione è scaduta o revocata, oppure a una scrittura da browser manca l'header CSRF |
| 403 `Authentication.ActionConfirmationUnavailable` | Un altro schema autenticato, come una chiave API, oppure una sessione Recovery |
| 403 `Authentication.SessionRestricted` | Una sessione limitata, anche dove l'endpoint ne ammette una |
| 409 `Impersonation.ActorRefused` | Una sessione di impersonificazione |
| 400 `Authentication.InvalidInput` | Più di un header di ticket o di chiave, una chiave dell'operazione non valida o mancante (la descrizione indica il formato), troppi target o un payload oltre il limite |
| 405 `Authentication.InvalidInput` | Una richiesta GET, HEAD, OPTIONS o TRACE arrivata all'endpoint, come un preflight CORS che il routing ammette senza un middleware CORS che gli risponda; controllata prima della sessione |
| 404, vuoto, `no-store` | `Resolve` ha restituito null: non viene scritto nulla e nessuna challenge nomina la risorsa |
| 429 `Authentication.ActionConfirmationLimit` | In cooldown oppure oltre `ChallengesPerWindow`; `Retry-After` indica quando riprovare |
| 500, vuoto | `Describe` o `Resolve` ha restituito un record non valido |
| 503 `Authentication.ActionConfirmationUnavailable`, `no-store` | `UseTasselliActionConfirmation` non è nella pipeline (viene registrato un errore), oppure lo store è fallito con un errore del database leggendo il ticket o emettendo la challenge: non viene emesso nulla e nessun effetto viene eseguito. Un errore del database è una `DbException` o un'eccezione che ne contiene una; uno store personalizzato che lancia altro risponde 500. Distinguilo dal 403 con lo stesso codice tramite lo stato: il 503 merita un nuovo tentativo |

## Verifica la challenge

`POST /auth/identity/action-confirmations/verify` richiede una sessione e il corpo
`{challengeId, phrase}`, al massimo 2 KB. Ometti `phrase` per una challenge di sola
conferma: inviarla risponde 400 `Authentication.InvalidInput`. La prova di verifica
rafforzata viaggia in `X-Tasselli-Step-Up`, mai nel corpo; la route non accetta
password o codici propri. Il client ottiene la prova dalle route esistenti:
`/step-up/totp/complete`, `/step-up/passkey/complete`,
`/step-up/device-key-approval/complete`,
`/step-up/device-key/complete`, `/reauthentication/password` oppure la
riautenticazione tramite provider (vedi [le route di identità](/tasselli-dotnet/0.40.0/en/identity-http#routes)).

La route esegue questi passi, in ordine:

1. Carica la challenge per questo soggetto e questa sessione. Sconosciuta, di un
   altro, scaduta, già verificata o bloccata: un'unica risposta, 409
   `Authentication.ActionChallengeExpired`.
2. Rifiuta durante il cooldown del soggetto e dell'azione: 429
   `Authentication.ActionConfirmationLimit` con `Retry-After`.
3. Confronta la frase. Entrambi i lati vengono privati dei caratteri che nessuno
   vede: i caratteri di formato Unicode, come i controlli bidirezionali, quelli
   a larghezza zero e il trattino morbido, i selettori di variante e i
   riempitivi invisibili. Una frase fatta solo di questi li conserva. Ogni
   sequenza di spazi, compresi quelli non separabili, gli altri spazi Unicode e
   gli a capo, conta poi come un solo spazio normale, come la mostra una pagina.
   Entrambi vengono poi normalizzati in NFC, privati degli spazi ai bordi e,
   salvo `PhraseCaseSensitive`, portati in maiuscolo con la cultura invariante.
   Una frase errata consuma un tentativo e risponde 400
   `Authentication.ActionPhraseMismatch` con `attemptsLeft`; l'ultimo blocca la
   challenge e avvia il cooldown (429). La prova non viene riscattata in caso di
   frase errata.
4. Controlla il livello di garanzia: l'autenticazione propria della sessione, una
   finestra di elevazione quando la challenge la consente, oppure la prova di
   verifica rafforzata, rispetto al requisito registrato nella challenge. Un
   requisito non soddisfatto risponde come il wrapper di assurance: 401
   `Authentication.StepUpRequired` o `Authentication.ReauthenticationRequired`, 400
   `Authentication.InvalidProof` oppure 409 `Authentication.Conflict`. Una
   prova autentica sotto il requisito viene consumata e il controllo
   procede come senza prova.
5. Segna la challenge come verificata con un solo aggiornamento condizionale,
   scrive `Authentication.ActionConfirmed` nell'audit e restituisce il ticket.

```json
{ "isSuccess": true, "value": { "ticket": "q3J0Q2xk...c3.2mZ0...Ok", "expiresAt": "2026-12-04T10:02:00+00:00" } }
```

La route richiede l'header CSRF della sessione o l'header di binding nativo (una
scrittura da browser senza di esso risponde 401 `Authentication.InvalidSession`), e
rifiuta una sessione limitata, una sessione di impersonificazione (409
`Impersonation.ActorRefused`) e una sessione Recovery (403
`Authentication.ActionConfirmationUnavailable`). Senza
`UseTasselliActionConfirmation` nella pipeline risponde 503
`Authentication.ActionConfirmationUnavailable` e scrive un errore nel log; un
errore del database dello store risponde con lo stesso 503 e non emette alcun
ticket. Metti il
tuo rate limiter HTTP davanti alla route; i limiti sulle righe qui sotto si
aggiungono.

### Prova un'azione con una chiave del dispositivo

Un'app nativa può rispondere alla challenge con una chiave del
dispositivo. Chiama `POST /auth/identity/step-up/device-key` con
`{keyId, actionChallengeId}`, dove `actionChallengeId` è il `challengeId` della
challenge. Tasselli carica quella challenge per questo soggetto e questa sessione,
aperta e non scaduta (altrimenti 409 `Authentication.ActionChallengeExpired`, e 400
`Authentication.InvalidInput` quando la conferma di azione non è registrata), e
costruisce un messaggio che nomina l'azione e l'id della challenge. L'app lo firma, e
il completamento emette una prova MultiFactor che porta l'id della challenge di
azione.

- La verifica accetta una prova con chiave del dispositivo solo quando è legata al
  proprio `challengeId`. Una prova con chiave del dispositivo non legata risponde 400
  `Authentication.InvalidProof` e non viene consumata; resta valida per il wrapper di
  garanzia e per `/elevate`. Le prove TOTP e passkey sono accettate non legate, come
  prima.
- Ogni altro riscatto (il wrapper di garanzia, `/elevate`, un riporto di registrazione,
  l'MFA del tenant) risponde 400 `Authentication.InvalidProof` per una prova legata a
  un'azione, senza consumarla. Così una firma per un'azione non si può spendere su un
  altro endpoint o su un'altra azione.
- Il messaggio nomina l'azione e la sua challenge, non la risorsa né il payload; questi
  restano legati dai digest della riga della challenge. Il ticket e il dettaglio di
  audit registrano il metodo `deviceKey`.
- Una finestra di elevazione aperta con una prova con chiave del dispositivo non legata
  soddisfa comunque un'azione la cui policy imposta `AllowElevation`, come qualsiasi
  finestra.

Un `IActionConfirmationStore` personalizzato che convalida `ActionVerification.Method`
deve accettare le lettere maiuscole, perché i nomi dei metodi sono `deviceKey` e `deviceKeyApproval`: la regola
è `[A-Za-z0-9.-]`.

### Prova un'azione con un'approvazione della chiave del dispositivo

Un browser può far rispondere alla sfida dall'app. Chiama
`POST /auth/identity/step-up/device-key-approval` con `{actionChallengeId}`, mostra il
codice e interroga finché riceve la prova, come descritto nelle
[route di identità](/tasselli-dotnet/0.40.0/en/identity-http#device-key-approval-routes). L'app mostra il nome
dell'azione, non la risorsa. Come per una chiave del dispositivo, la verifica accetta
una prova di approvazione solo quando è legata al proprio `challengeId`, e ogni altro
riscatto di una prova legata risponde 400 `Authentication.InvalidProof` senza
consumarla. Il ticket e il dettaglio di audit registrano il metodo
`deviceKeyApproval`. Una policy che richiede PhishingResistant non la offre mai.

## Il ticket

Un ticket è di 66 caratteri: il selettore di 22 caratteri, che è anche l'id della
challenge, un punto e un segreto di 43 caratteri. Tasselli conserva solo lo
SHA-256 del segreto, lo confronta in tempo costante e non scrive mai l'header nel
log. Il ticket dura `TicketLifetime` ed è valido per una sola richiesta: la stessa
azione, gli stessi target, lo stesso payload e la stessa chiave dell'operazione, e
lo stesso stato.

Il client ripete la richiesta originale con il ticket in `TicketHeader`. Con una
chiave dell'operazione, invia lo stesso `Idempotency-Key` in entrambe le chiamate:
fa parte del digest della richiesta, quindi una chiave diversa è una richiesta
diversa. La chiave è di 16-128 caratteri di `[A-Za-z0-9_-]`; un altro valore
risponde 400 `Authentication.InvalidInput`. Un client browser che chiama
direttamente l'API consente gli header del ticket e della chiave nella policy CORS
dei propri endpoint di prodotto; la policy CORS di identità li consente già sulle
route di identità. Il ticket non è un token CSRF: l'endpoint dell'azione mantiene il
proprio controllo antiforgery. Per dare a una ripetizione la risposta registrata
dell'azione, aggiungi
[AcceptTasselliIdempotencyKey](/tasselli-dotnet/0.40.0/en/idempotency-key#with-an-action-confirmation),
che legge lo stesso header.

Un ticket che il server giudica inutilizzabile riceve una nuova challenge invece
dell'effetto: uno di un'altra sessione o di un altro soggetto, uno con il segreto
sbagliato, uno per un'altra richiesta, uno scaduto, uno la cui risorsa o richiesta
è cambiata, oppure uno la cui autenticazione ora è più vecchia dell'età (motivo
`stale`).

## Risposte perse e AlreadyCompleted

L'autenticazione monouso non equivale a un'esecuzione esattamente una volta. Se
l'handler ha fatto il commit e la risposta si è persa, il client rimanda la stessa
richiesta con lo stesso ticket e la stessa chiave. Prima di risolvere qualsiasi
cosa, il filtro cerca il ticket. Se è stato consumato dalla stessa richiesta,
risponde 409 `Authentication.ActionAlreadyCompleted` con `confirmationId` e
`consumedAt`, qualunque sia l'aspetto attuale della risorsa, anche se `Resolve`
restituirebbe null o la versione è andata avanti:

```json
{
  "isSuccess": false,
  "value": null,
  "error": {
    "confirmationId": "q3J0Q2xkYm9yZ2l4aWV6Yw",
    "consumedAt": "2026-12-04T10:01:20+00:00",
    "code": "Authentication.ActionAlreadyCompleted",
    "description": "This action was already completed.",
    "type": 4
  },
  "traceId": "..."
}
```

Consideralo come già eseguito e leggi lo stato invece di rimandare la richiesta.
Funziona finché la riga della conferma esiste: Tasselli la conserva per
`Retention` dopo la scadenza del ticket. Un rollback lascia il ticket utilizzabile
fino alla scadenza. Un ticket consumato e inviato con un'altra richiesta, per
esempio con un'altra chiave dell'operazione, è un riuso: emette
`tasselli.action.ticket.replay` e la richiesta riceve una nuova challenge, oppure
404 quando la risorsa non esiste più.

## Limiti

I limiti vivono sulle righe delle conferme, quindi valgono tra i nodi e dopo i
riavvii:

- **Tentativi e blocco.** `MaximumAttempts` frasi errate per challenge. L'ultima la
  blocca.
- **Cooldown.** Dopo un blocco il soggetto attende `Cooldown` per quell'azione. Si
  controlla all'emissione e alla verifica, quindi una challenge sostitutiva non lo
  azzera.
- **Finestra delle challenge.** Al massimo `ChallengesPerWindow` challenge per
  soggetto e azione in `ChallengeWindow`. Richieste concorrenti possono superare il
  conteggio del numero di richieste in corso; tentativi e cooldown restano esatti.

Tutti e tre rispondono 429 `Authentication.ActionConfirmationLimit` con
`Retry-After`. La frase è mostrata nella challenge, quindi indovinarla non frutta
nulla; i limiti fermano i cicli e mantengono significative le metriche. Le password
restano su `/reauthentication/password` e sul suo limitatore di tentativi.

## Accesso condizionale

Con `AddTasselliAccess`, l'emissione della challenge e
`POST /action-confirmations/verify` sono punti `StepUp` della
[policy di accesso](/tasselli-dotnet/0.40.0/en/conditional-access#action-confirmation), per il tenant che il
`Resolve` dell'azione ha ammesso. Un `Deny` risponde 403 `Authentication.AccessDenied`
prima che venga creata una challenge, speso un tentativo o riscattata una prova. Un esito
sul fattore entra nel campo `assurance` della challenge, così il client vede che cosa
chiederà la verifica. Il controllo del ticket e `ConsumeTasselliActionTicketAsync` non
valutano di nuovo: un ticket già emesso funziona fino alla fine di `TicketLifetime`. Fa
eccezione un endpoint marcato con `RequireTasselliTenant`. Lì anche il controllo del
ticket è un punto `StepUp`, per il tenant in cui gira l'endpoint: un `Deny` risponde 403
e non consuma il ticket, e un esito sul fattore conta come soddisfatto dalla verifica
del ticket.

## Impersonificazione, sessioni limitate e recupero

- **L'impersonificazione** viene rifiutata dal filtro e dalla route di verifica con
  409 `Impersonation.ActorRefused` e l'azione
  `ImpersonationActions.ActionConfirmation` (`tasselli.action-confirmation`),
  qualunque cosa dica `AllowImpersonation()`. Il membro dello staff termina
  l'impersonificazione e agisce come se stesso.
- **Le sessioni limitate** ricevono 403 `Authentication.SessionRestricted`, anche su
  un endpoint che chiama `AllowRestrictedSession`.
- **Le sessioni Recovery** ricevono 403
  `Authentication.ActionConfirmationUnavailable`. Il recupero non è un ripiego per
  le azioni sensibili.
- **Le chiavi API e gli altri schemi** ricevono 403
  `Authentication.ActionConfirmationUnavailable`. Il filtro autentica da sé lo
  schema della sessione interattiva e la convenzione non aggiunge alcuna policy di
  autorizzazione.

Un endpoint con azione non riscatta mai `X-Tasselli-Step-Up`; lo fa solo la route di
verifica, per una challenge. Il wrapper di assurance si fa da parte su un endpoint
così, e `AcceptTasselliStepUp` su di esso o sui suoi gruppi fa fallire l'avvio. Un
client che prima inviava una prova con una scrittura a un endpoint che ora ha
un'azione riceve una challenge invece dell'effetto. `AllowElevation` lascia che una
[elevazione della sessione](/tasselli-dotnet/0.40.0/en/strong-authentication#session-elevation) aperta
soddisfi il requisito alla verifica; il ticket registra allora il metodo
`elevation` e l'istante della verifica rafforzata che ha aperto l'elevazione. Il
ticket invecchia da quell'istante, quindi all'uso riceve il motivo `stale` quando
la verifica rafforzata supera l'età massima, anche entro `TicketLifetime`.

## Proteggi i client confermabili

Un client che invia la scrittura prima che la persona confermi, come fa una finestra
di dialogo confermabile, deve fallire in modo sicuro quando l'endpoint non può
emettere una challenge. Due protezioni lo garantiscono:

1. **Protezione lato server.** Il client invia `X-Tasselli-Action-Expected: 1` in
   quella prima chiamata. `UseTasselliActionConfirmation` risponde 400
   `Authentication.ActionConfirmationNotConfigured` prima che l'handler giri, quando
   l'header raggiunge un endpoint senza azione, ed emette
   `tasselli.action.not-configured`. Una richiesta con l'header che non trova
   alcun endpoint riceve lo stesso 400 senza segnale; è ogni richiesta quando il
   middleware gira prima di `UseRouting`. Su un endpoint con azione l'header viene
   ignorato.
2. **Flag di capacità.** `GET /state` aggiunge `features: { "actionConfirmation": true }`
   quando `AddTasselliActionConfirmation` è registrato e
   `UseTasselliActionConfirmation` è nella pipeline. Altrimenti il membro è omesso.
   Un client lo legge prima di fare affidamento sulla challenge, così un host più
   vecchio non riceve mai una scrittura non confermata.

## Segnali e metriche

Tasselli emette questi segnali tramite `ISecuritySignalWriter`. Il dettaglio è il
nome dell'azione, tranne per `not-configured`, che riporta il pattern della route:

| Regola | Gravità | Emesso quando |
| --- | --- | --- |
| `tasselli.action.ticket.foreign` | High | Un ticket con il segreto giusto arriva da un'altra sessione o da un altro soggetto; una volta all'ora per persona e azione su ogni nodo |
| `tasselli.action.ticket.replay` | High | Un ticket consumato arriva con un'altra richiesta; una volta all'ora per persona e azione su ogni nodo |
| `tasselli.action.ticket.secret` | Medium | Un selettore noto arriva con il segreto sbagliato; una volta all'ora per persona e azione su ogni nodo |
| `tasselli.action.locked` | Medium | Una challenge si blocca dopo frasi errate |
| `tasselli.action.unconsumed` | High | Un handler è terminato senza consumare |
| `tasselli.action.not-configured` | Medium | L'header atteso ha raggiunto un endpoint senza azione; una volta all'ora per rete del client su ogni nodo |
| `tasselli.action.challenge.limit` | Low | Un soggetto ha raggiunto la finestra delle challenge; una volta all'ora per soggetto e azione su ogni nodo |

Le prove con chiave del dispositivo emettono segnali e contatori propri, elencati nel
[rilevamento delle intrusioni](/tasselli-dotnet/0.40.0/en/intrusion-detection#device-key-signals) e
nell'[osservabilità](/tasselli-dotnet/0.40.0/en/observability#device-key-counters); le approvazioni aggiungono i
[segnali dell'approvazione](/tasselli-dotnet/0.40.0/en/intrusion-detection#device-key-approval-signals) e
[i loro contatori](/tasselli-dotnet/0.40.0/en/observability#device-key-approval-counters).

Il meter `Tasselli.Authentication` pubblica tre contatori. Il tag `action` è il nome
della tua azione:

| Strumento | Altro tag e valori |
| --- | --- |
| `tasselli.action.challenges` | `reason`: `required`, `expired`, `changed`, `stale`, `limited` |
| `tasselli.action.verifications` | `outcome`: `verified`, `mismatch`, `locked`, `limited`, `invalid`, `assurance`, `expired` |
| `tasselli.action.consumptions` | `status`: `consumed`, `completed`, `changed`, `expired`, `stale`, `unconsumed` |

I codici di audit sono `Authentication.ActionConfirmed`,
`Authentication.ActionConfirmationLocked`, `Authentication.ActionTicketConsumed` e
`Authentication.ActionTicketRejected` (un segreto corretto con una sessione o un
soggetto di un altro; una volta all'ora per ogni ticket e sessione che lo presenta,
su ogni nodo). Entrano nella catena di accesso. Challenge e frasi errate
vanno solo nelle metriche. La modifica di business resta nell'audit trail dei
record, che correli con `ConfirmationId`.

## Persistenza e cancellazione

Due tabelle, che contengono solo digest e codici. Ogni colonna di digest è di 64
caratteri esadecimali minuscoli (SHA-256 con un prefisso per scopo):

- `authentication_action_confirmations`: una riga per challenge, con chiave del
  soggetto, sessione, contesto, tenant, azione, digest di richiesta, stato e frase,
  il livello di garanzia richiesto, lo stato (aperta, verificata, bloccata), i
  tentativi, il digest del segreto del ticket, l'istante di autenticazione e gli
  istanti di scadenza e di consumo.
- `authentication_audit_action`: la riga di dettaglio di un evento di audit (azione,
  tipo di risorsa, digest degli id dei target, della richiesta, dello stato e della
  chiave dell'operazione, metodo). Entra nell'hash della catena solo quando esiste,
  quindi gli hash e le esportazioni sigillati senza di esso non cambiano.

Il digest della frase tiene i nomi delle risorse fuori dalla vista, ma un nome breve
o comune si può recuperare provando dei candidati. Tratta la tabella come dato
personale: conservazione breve e cancellazione.

Un servizio ospitato elimina le righe concluse ogni 15 minuti, senza un'esecuzione
all'avvio. Una riga viene eliminata dopo `Retention` dall'ultimo tra la scadenza del
ticket, il blocco più `Cooldown` e la creazione più `ChallengeWindow`, quindi non si
rimuove mai una riga che un limite legge ancora. La cancellazione del soggetto
elimina le sue righe di conferma per chiave dell'account. Conserva le righe di
`authentication_audit` e `authentication_audit_action`, come conserva le righe di
dettaglio delle ispezioni: contengono solo digest e codici, e oscurarle romperebbe
l'hash della catena. Vedi [cancella i dati di una persona](/tasselli-dotnet/0.40.0/en/subject-erasure).

Quando lo store fallisce con un errore di database (una `DbException` o
un'eccezione che ne contiene una), il filtro, la route di verifica e il consumo
rispondono 503 `Authentication.ActionConfirmationUnavailable` con `no-store`: nulla
viene confermato e la transazione dell'handler fa rollback; uno store personalizzato
che lancia qualsiasi altra eccezione risponde 500.

## Riautenticazione dedicata per utenti con solo OIDC

`OidcLoginPurpose.Reauthenticate` usa un contesto gestito dal server che associa
soggetto e sessione correnti, hash del binding di sessione, issuer e subject già
collegati e hash dell'operazione. Il flusso usa soltanto l'associazione esistente,
senza cercare corrispondenze per email, registrare account o collegare provider.
`IOidcReauthenticationAuthority` deve verificare nuovamente l'ammissione sullo
stato corrente prima del redirect, alla callback e in modo atomico con il
completamento e l'audit del prodotto. Il prodotto deve registrare un adattatore che
verifichi effettivamente l'ammissione e costruire i record di contesto sul server,
senza accettarli da JSON del browser.
`AddTasselliIdentityOidcReauthentication` fornisce questa
autorità e le route intorno a essa per gli host con identità Tasselli, che si
concludono con una prova di verifica rafforzata Primary: vedi
[riautenticarsi tramite un provider esterno](/tasselli-dotnet/0.40.0/en/identity-http#reauthenticate-through-an-external-provider).

`OidcProvider.SupportsReauthentication` vale false per impostazione predefinita.
Abilitalo solo dopo aver verificato la capacità dell'issuer configurato di
attestare un'autenticazione recente. Se mancano la capacità o l'autorità, il
flusso si interrompe prima del redirect con
`Authentication.ReauthenticationUnavailable`. Il rifiuto alla callback restituisce
403 con no-store e `Authentication.ReauthenticationRejected`. L'annullamento o
il fallimento lascia intatta la sessione esistente. Il flusso funziona senza
password locale. Se un metodo è indisponibile, evita di riproporre la password
o nuovi tentativi all'infinito.

Il bridge richiede `prompt=login`, `max_age=0` e il claim essenziale firmato
`auth_time`, come specificato in
[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest).
Richiede che il provider abbia effettivamente autenticato l'utente entro l'età
massima richiesta e che l'autenticazione risalga al più a 30 secondi prima della
creazione dell'intento, per tollerare lo scarto tra orologi. Il bridge accetta
un timestamp futuro con uno scarto massimo di 30 secondi e in quel caso lo
riporta all'istante corrente. Confronta gli istanti DateTimeOffset e normalizza
in UTC gli orari delle prove persistite o trasmesse. Una nuova callback,
l'emissione di un token o la selezione dell'account da sole non dimostrano
un'autenticazione recente. I claim `amr` e `acr` del provider non attestano
automaticamente l'MFA locale o la resistenza al phishing.
A un provider con `ReauthenticationFreshness = RecentSession` viene
chiesto solo il claim essenziale `auth_time`, e il bridge accetta una sessione
del provider che ha fatto l'accesso entro la sua
`ReauthenticationMaximumSessionAge`, anche prima dell'intento: una garanzia più
debole per i provider che non possono imporre un nuovo accesso, come Google.
Consulta [scegli la freschezza](/tasselli-dotnet/0.40.0/en/identity-http#choose-the-freshness).

Dopo aver verificato l'identità primaria, un host attendibile può chiamare
`CompletePrimaryStepUpAsync` con le versioni di sicurezza delle credenziali e
della sessione acquisite prima della cerimonia. L'host fornisce l'attore primario
verificato, il binding esatto della sessione corrente e l'ora di autenticazione
del provider. Un'authority dell'host che completa una riautenticazione tramite
provider passa `verification.Freshness ==
OidcReauthenticationFreshness.RecentSession` all'overload con
`recentProviderSession`; l'overload senza registra una prova da nuovo
accesso. La chiamata emette e registra nell'audit una prova StepUp monouso,
utilizzabile solo per lo step-up. Una policy MFA più rigorosa richiede una prova
adeguata. Al consumo della prova, il flusso controlla nuovamente recenza, livello
di garanzia, metodi e versioni di sicurezza. La conferma dell'azione riscatta una
prova così nella sua route di verifica e lega il ticket all'operazione. Un host che
implementa un proprio controllo deve comunque associare l'hash
dell'operazione e impedire il completamento in caso di revoca concorrente: le
prove generiche di Tasselli da sole non autorizzano operazioni di business
arbitrarie.

Una passkey o un fattore TOTP già registrato può rinnovare la recenza della
prova partendo da una sessione ammessa in precedenza se
`AuthenticationPolicy.AllowStepUpFromExistingSession` è abilitato
esplicitamente. L'host verifica comunque lo stato corrente della sessione a
ogni richiesta. Il flusso richiede le versioni di sicurezza dell'account,
la verifica effettiva del fattore e una prova recente. Restano in vigore i
requisiti di recenza per registrazione, accesso e gestione dei fattori.
Il recupero non sostituisce automaticamente la riautenticazione per operazioni
sensibili. Per invalidare tutte le sessioni serve un'azione esplicita del
prodotto. Il collaudo con IdP reali e dispositivi fisici è separato dai test
controllati con protocollo e autenticatori software.

## Associa l'autenticazione all'azione effettiva

Una prova di verifica rafforzata lega il soggetto e la sessione, non l'azione.
Neppure il collegamento di un account, la registrazione o la coincidenza dell'email
possono stabilire questa autorità. La conferma dell'azione descritta sopra aggiunge
il legame dove l'azione è nota: il ticket porta la richiesta e lo stato canonici di
una sola operazione, e `Resolve` verifica di nuovo permessi e stato della risorsa
nella tua transazione. Se la riautenticazione viene annullata o fallisce, la
sessione corrente resta intatta e si offre un metodo supportato oppure un esito
esplicito di indisponibilità.

Un prodotto può anche aprire una breve
[elevazione della sessione](/tasselli-dotnet/0.40.0/en/strong-authentication#session-elevation) con una
sola prova di step-up, così le chiamate sensibili dei minuti successivi superano
RequireCurrentAssuranceAsync senza una nuova richiesta. Un'elevazione dimostra
un'autenticazione recente solo su quella sessione e non è legata a un'operazione.
Un'azione soddisfa il proprio requisito tramite un'elevazione solo con
`AllowElevation`. Per azioni che non devono sfruttare una finestra aperta e non
richiedono una frase digitata, mantieni una prova per operazione riscattata con
RedeemAsync e chiama RequireCurrentAssuranceAsync(false).

Un endpoint può dichiarare la recenza e il livello di
garanzia richiesti con RequireTasselliAssurance, e il client invia una prova
di verifica rafforzata nell'header `X-Tasselli-Step-Up`; Tasselli la
riscatta dopo l'autorizzazione, una volta per richiesta. Consulta
[combina permesso e livello di garanzia](/tasselli-dotnet/0.40.0/en/authorization#combine-permission-and-assurance).
Usalo per un controllo senza frase digitata né ticket; usa la conferma dell'azione
quando è la richiesta stessa a dover essere confermata.

## Verifiche di integrazione

Prova l'autenticazione recente della stessa identità, un'identità diversa con
la stessa email, autenticazioni scadute o future, annullamento, sessioni
revocate e cambiamenti di autorità. Verifica che un ticket non possa passare tra
utenti, sessioni, tenant od operazioni, e che una prova non indebolisca la policy
MFA scelta. Prova un handler che fa rollback dopo il consumo (il ticket resta
utilizzabile), una risposta persa (lo stesso ticket e la stessa chiave rispondono
`AlreadyCompleted`), una risorsa cambiata tra challenge e uso, una revoca
concorrente e un consumo dimenticato. La revoca globale delle sessioni richiede
un'operazione esplicita anche dopo la conferma di un'azione.

Prosegui con [l'accesso esterno](/tasselli-dotnet/0.40.0/en/oidc-login), [l'autenticazione forte](/tasselli-dotnet/0.40.0/en/strong-authentication)
e la [protezione delle richieste](/tasselli-dotnet/0.40.0/en/request-security).
