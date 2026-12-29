# Presenza sui documenti

La presenza dice a una pagina chi altro ha aperto
lo stesso record e se ha modifiche non salvate. Una pagina invia un beat ogni 20
secondi per una risorsa opaca, Tasselli conserva in uno store condiviso una
voce di breve durata per ogni pagina aperta, e uno snapshot elenca i soggetti
che il tuo prodotto consente al chiamante di vedere. Ogni cambiamento invia un
avviso privo di contenuto a chi osserva quella risorsa. Il tuo prodotto decide
quali risorse esistono, chi può vederle e che aspetto ha l'intestazione.

Un host che non registra la presenza non vede nessun cambiamento: nessuna
tabella, nessuna route, nessun hub e nessun servizio in background.

Questa guida segue l'ordine in cui la costruisci, a partire da
[come si compongono le parti](/tasselli-dotnet/0.40.0/en/presence#how-it-fits-together) e dalla
[configurazione](/tasselli-dotnet/0.40.0/en/presence#set-up): registrazione, sorgente dello scope,
autorizzatore e i suoi gruppi, route e relativo rate limit, hub, scadenza, fine
sessione, impersonificazione, persistenza, metriche e cancellazione. Finisce con
le [note di sicurezza](/tasselli-dotnet/0.40.0/en/presence#security-notes) e il
[riferimento](/tasselli-dotnet/0.40.0/en/presence#reference).

## Come si compongono le parti

| Termine | Significato |
| --- | --- |
| Risorsa | Ciò che le persone hanno aperto, nominato dal tuo prodotto: un tenant, un'azienda, un'app, un tipo di risorsa e un id di risorsa, per esempio `("t-42", "c-7", "crm", "order", "8812")`. Tasselli la valida e non la interpreta mai |
| Client | Una pagina aperta, di solito una scheda, nominata da un id client casuale che la pagina genera. Due schede dello stesso soggetto sono due voci |
| Voce | Un client su una risorsa, `Viewing` o `Editing` (modifiche non salvate), con una scadenza. Un beat la crea o la rinnova |
| Snapshot | Un elemento per soggetto presente, con lo stato combinato |
| Gruppo di presenza | Una breve etichetta che l'autorizzatore dà alle voci del chiamante, e l'insieme di etichette che il chiamante può vedere. Le voci fuori da quell'insieme non lasciano mai il server, e i loro cambiamenti non avvisano mai il chiamante |
| Watch | Una sottoscrizione all'hub per gli avvisi di cambiamento della risorsa. Non rende presente il chiamante |

Un beat è una richiesta HTTP: la pagina invia il proprio id client e lo stato,
Tasselli autorizza il chiamante sulla risorsa, scrive la voce e risponde con lo
snapshot. Un'uscita rimuove la voce. Una lettura risponde con lo snapshot senza
scrivere. Beat e letture funzionano senza l'hub, quindi una pagina che interroga
a ogni intervallo dei beat non ha bisogno d'altro; l'hub fa solo arrivare prima i
cambiamenti.

| Pacchetto | Contiene |
| --- | --- |
| `Tasselli.Application` | I contratti e le porte in `Tasselli.Application.Presence`, le opzioni, i codici di errore, la grammatica delle risorse e la chiave di risorsa; nessuna dipendenza da ASP.NET |
| `Tasselli.Infrastructure` | Il servizio di presenza, gli store EF e in memoria, lo sweep e il canale di fine sessione |
| `Tasselli.Presence.AspNetCore` | Le route HTTP e l'hub di presenza, su `Tasselli.Realtime.SignalR` |
| `Tasselli.Kernel` | `PresenceUnavailableError`, l'errore 503 `Presence.Unavailable` |

Il tuo prodotto conserva quattro cose: il sorgente dello scope, l'autorizzatore,
le policy delle route (autorizzazione e un rate limit partizionato per sessione)
e le schermate. Un browser che non può mantenere una connessione all'hub invia
beat e letture solo via HTTP.

## Configurazione

1. Registra la presenza, uno store e le tue due porte
   ([Registrazione](/tasselli-dotnet/0.40.0/en/presence#register-it)).
2. Implementa `IPresenceScopeSource` ([Sorgente dello scope](/tasselli-dotnet/0.40.0/en/presence#scope-source))
   e `IPresenceAuthorizer` ([Autorizzatore](/tasselli-dotnet/0.40.0/en/presence#authorizer)).
3. Per lo store EF, applica `PresenceEntryConfiguration` nel tuo contesto,
   registra una factory del contesto e genera la tua migrazione
   ([Persistenza](/tasselli-dotnet/0.40.0/en/presence#persistence)).
4. Aggiungi una policy di rate limit partizionata per sessione e mappa le route
   ([Route HTTP](/tasselli-dotnet/0.40.0/en/presence#http-routes)).
5. Opzionale: aggiungi e mappa l'hub
   ([Hub in tempo reale](/tasselli-dotnet/0.40.0/en/presence#realtime-hub)). Con più istanze, aggiungi
   un backplane SignalR.

## Registrazione

```csharp
builder.Services.AddTasselliPresence(options =>
{
    options.EntryLifetime = TimeSpan.FromSeconds(60);
    options.MaximumResourcesPerSession = 20;
});
builder.Services.AddDbContextFactory<AppDbContext>(/* your provider */);
builder.Services.AddTasselliPresenceStore<AppDbContext>(); // or AddTasselliPresenceMemoryStore()
builder.Services.AddSingleton<IPresenceAuthorizer, OrderPresenceAuthorizer>();
builder.Services.AddSingleton<IPresenceScopeSource, CompanyPresenceScope>();
builder.Services.AddTasselliPresenceHub(); // optional

// In OnModelCreating:
modelBuilder.ApplyConfiguration(new PresenceEntryConfiguration("app"));

builder.Services.AddRateLimiter(options =>
    options.AddPolicy("presence", http => /* a partition per session */));
app.MapTasselliPresence("/presence", "app-user", "presence");
app.MapTasselliPresenceHub("/hubs/presence", "app-user");
```

`AddTasselliPresence` sta in `Tasselli.Infrastructure`. Valida le opzioni
all'avvio, registra `IPresence`, lo sweep e il canale di fine sessione, aggiunge
`TimeProvider.System` a meno che ne sia registrato uno, e aggiunge un canale di
avvisi che non invia nulla a meno che ne sia registrato uno, così un host senza
l'hub funziona con soli beat e letture. L'avvio fallisce senza un
`IPresenceStore` o un `IPresenceAuthorizer`.

`MapTasselliPresence` e `MapTasselliPresenceHub` richiedono anche un
`IPresenceScopeSource` e lanciano `InvalidOperationException` al mapping quando
manca. Un prefisso, una route o un nome di policy vuoto lancia `ArgumentException`.

`IPresenceAuthorizer` può avere scope. Il controllo periodico dell'hub lo
chiama fuori da qualsiasi richiesta, da uno scope di servizi proprio per ogni
chiamata, quindi può dipendere da servizi con scope come un `DbContext`.

### Scegliere uno store

| Store | Usalo quando |
| --- | --- |
| `AddTasselliPresenceStore<TContext>()` | Il tuo host ha più di un'istanza, oppure vuoi che le voci sopravvivano a un riavvio. Conserva le voci nel database del contesto registrato |
| `AddTasselliPresenceMemoryStore()` | Una sola istanza: le voci non raggiungono mai un altro processo, quindi una seconda istanza mostrerebbe un elenco diverso |

Lo store EF apre un contesto per operazione da `IDbContextFactory<TContext>`,
quindi non si unisce mai alla tua transazione. L'avvio fallisce a meno che la
factory sia registrata con `AddDbContextFactory` e `PresenceEntryConfiguration`
sia applicata al contesto. Un host può fornire invece il proprio `IPresenceStore`
condiviso; le sue operazioni sono documentate sull'interfaccia.

## Sorgente dello scope

`IPresenceScopeSource.ResolveAsync(ClaimsPrincipal, CancellationToken)` restituisce
il `PresenceScope(Tenant, Company, App)` del chiamante da un contesto attendibile
lato server, per esempio un claim o il tenant ammesso dal tuo middleware. Non
legge mai il corpo della richiesta. Restituire `null` rifiuta: la route risponde
404 `Presence.NotFound` e l'hub rifiuta il watch.

Tenant, azienda e app fanno parte della chiave di risorsa, quindi due tenant con
lo stesso tipo e lo stesso id di risorsa non si incontrano mai. Le route prendono
dal percorso solo il tipo e l'id della risorsa.

Un sorgente dello scope che lancia un'eccezione o impiega più di
`AuthorizerTimeout` risponde 503 `Presence.Unavailable`.

## Autorizzatore

`IPresenceAuthorizer.AuthorizeAsync(subject, resource, cancellationToken)`
risponde con un `PresenceAccess(Allowed, Group, VisibleGroups)`. Viene eseguito
una volta per beat, lettura e watch, mai per voce, quindi tienilo leggero.
Restituisci `PresenceAccess.Denied` sia per una risorsa sconosciuta sia per una
vietata, così le due sembrano uguali.

```csharp
sealed class OrderPresenceAuthorizer(IDbContextFactory<AppDbContext> contexts)
    : IPresenceAuthorizer
{
    public async ValueTask<PresenceAccess> AuthorizeAsync(
        AuthenticationSubject subject,
        PresenceResource resource,
        CancellationToken cancellationToken)
    {
        await using AppDbContext db = await contexts.CreateDbContextAsync(cancellationToken);
        return resource.ResourceType == "order"
            && await Orders.CanReadAsync(db, subject, resource.Tenant, resource.Company, resource.ResourceId, cancellationToken)
                ? PresenceAccess.Shared   // everyone in group "shared", seeing "shared"
                : PresenceAccess.Denied;
    }
}
```

Un helpdesk è asimmetrico: gli agenti vedono gli altri agenti e il cliente, il
cliente non vede nessuno tranne le proprie altre schede.

```csharp
return await Tickets.IsAgentAsync(db, subject, resource.ResourceId, cancellationToken)
    ? new PresenceAccess(true, "agent", new HashSet<string> { "agent", "customer" })
    : await Tickets.IsRequesterAsync(db, subject, resource.ResourceId, cancellationToken)
        ? new PresenceAccess(true, "customer", new HashSet<string>())
        : PresenceAccess.Denied;
```

Gli agenti leggono "il cliente sta scrivendo una risposta" dai beat `Editing` del
cliente. Gli snapshot e gli avvisi del cliente non includono mai un agente.

La risposta viene controllata prima dell'uso. Quando `Allowed`, `Group` e ogni
gruppo visibile sono da 1 a 32 caratteri di `[a-z0-9.-]`, i gruppi visibili sono
al più 16 e l'insieme non è null. `VisibleGroups` non deve contenere `Group`. Una
risposta non valida, un'eccezione o un timeout rispondono 503 `Presence.Unavailable`
e non scrivono nulla. Una risposta `Denied` su un beat o una lettura rimuove la
voce del chiamante per quel client e risponde 404, quindi un diritto perso fa
sparire la persona da ogni snapshot al beat successivo.

### Gruppi di presenza

Un gruppo di presenza è un'etichetta su una voce. La query dello snapshot filtra
nel database sui `VisibleGroups` del chiamante, quindi le voci di altri gruppi
non lasciano mai il server, e `Truncated` non conta mai una riga nascosta. Un
cambiamento nel gruppo G avvisa solo il gruppo dell'hub di G, e un watcher si
unisce solo ai gruppi dell'hub dei propri gruppi visibili.

- `PresenceAccess.Shared` mette tutti nel gruppo `shared`, che vedono `shared`.
- Le altre voci del chiamante restano visibili a lui qualunque sia il loro gruppo,
  come `Self`. Non rivelano nulla che il chiamante non sappia. Questo non vale in
  una [sessione di impersonificazione](/tasselli-dotnet/0.40.0/en/presence#impersonation).
- Quando il gruppo di un soggetto cambia tra due beat, ogni voce viva di quel
  soggetto sulla risorsa passa al nuovo gruppo con un solo aggiornamento,
  qualunque sia `MinimumWriteInterval`, e entrambi i gruppi vengono avvisati.
- Un cliente può comunque dedurre l'attività dai dati del prodotto, come lo stato
  di un ticket che cambia. La presenza non lo nasconde.

## Route HTTP

```csharp
app.MapTasselliPresence("/presence", "app-user", "presence");
```

`MapTasselliPresence(prefix, authorizationPolicy, rateLimitPolicy)` restituisce il
`RouteGroupBuilder` e richiede entrambe le policy con nome. Il chiamante è la
sessione Tasselli: le route leggono `tasselli:authority`, `tasselli:user_id`,
`tasselli:session_id` e, in impersonificazione, `tasselli:actor_key` dall'identità
dello schema `TasselliSession`. Un principal senza quell'identità, come una chiave
API, risponde 404. Lo stesso vale per una sessione con restrizioni, anche sotto un
gruppo con `AllowRestrictedSession()`. Ogni scrittura passa il controllo di scrittura del browser dell'handler di sessione
(`X-Session-CSRF`) prima che la route venga eseguita.

| Route | Corpo | Risposta |
| --- | --- | --- |
| `POST {prefix}/{type}/{id}/beat` | `{ "clientId": "...", "state": "viewing" }` | 200 snapshot |
| `POST {prefix}/{type}/{id}/leave` | `{ "clientId": "..." }` | 204 |
| `GET {prefix}/{type}/{id}?clientId=` | | 200 snapshot |

- `state` è `viewing` o `editing`. Altre grafie e numeri rispondono 400.
- `clientId` è di 16-64 caratteri di `[A-Za-z0-9_-]`; lo genera la pagina, per
  esempio con `crypto.randomUUID()` in memoria per pagina. Un id client non è una
  credenziale: ogni scrittura è filtrata dall'id sessione del chiamante.
- Il corpo di una scrittura deve essere un oggetto JSON di al più 1 KiB con un
  content type JSON. Un corpo più grande, un altro content type, JSON malformato o
  un valore di query ripetuto rispondono 400 `Presence.InvalidInput`.
- Sulla route di lettura `clientId` è opzionale. Senza di esso, ogni voce del
  soggetto del chiamante conta come `Self`.
- `type` è di 1-64 caratteri di `[a-z0-9.-]` che inizia con una lettera o una
  cifra, e `id` è di 1-128 caratteri di `[A-Za-z0-9._:-]`. Codifica ogni altro id
  prima che arrivi nel percorso. Una risorsa malformata risponde 404, come una
  sconosciuta.
- Un'uscita risponde 204 che una voce esistesse o no, e anche per uno scope null o
  una risorsa malformata. Non chiama l'autorizzatore: riduce soltanto ciò che è
  conservato, e solo le righe del chiamante. Un id client malformato risponde 400.

Un corpo 200 è il `value` dell'envelope del risultato di Tasselli; un fallimento
è l'envelope con `error.code` e `traceId`:

```json
{
  "isSuccess": true,
  "value": {
    "viewers": [
      {
        "subject": { "authority": "https://id.example", "userId": "1f0c5c1e-6a43-4a8e-9c1b-2d4b0f3c9a10" },
        "state": "editing",
        "self": false
      }
    ],
    "truncated": false,
    "beatIntervalSeconds": 20
  }
}
```

- `viewers` ha un elemento per soggetto, ordinato per authority e poi per id
  utente. `state` è `editing` quando una qualsiasi voce viva del soggetto è in
  modifica.
- Il client del chiamante non viene mai elencato. Un'altra scheda o dispositivo
  dello stesso soggetto sì, con `self` true, così la pagina può dire "hai
  modifiche non salvate in un'altra scheda".
- `truncated` è true quando righe o visualizzatori sono stati tagliati a
  `MaximumViewers`.
- La pagina invia un beat ogni `beatIntervalSeconds`, deciso dall'host (almeno 1).
- Lo snapshot non contiene id sessione, id client, istante di ingresso né istante
  di ultima attività.

Le risposte portano `Cache-Control: no-store`. Gli errori sono elencati in
[Codici di errore](/tasselli-dotnet/0.40.0/en/presence#error-codes).

### Cosa fa un beat

1. Valida la risorsa, l'id client e lo stato.
2. Chiama l'autorizzatore. Un rifiuto rimuove la voce del chiamante per questo
   client, avvisa il suo gruppo e risponde 404.
3. Scrive la voce, a meno che la sessione sia un'impersonificazione. Un nuovo
   client entra, fino a `MaximumResourcesPerSession` voci vive per sessione (oltre,
   409 `Presence.TooManyResources`; il limite è approssimativo con ingressi
   concorrenti). Una voce viva viene rinnovata, e un cambio di stato avvisa il
   gruppo della voce.
4. Legge lo snapshot e lo restituisce.

Una voce viene scritta al più una volta per `MinimumWriteInterval`, cambio di
stato compreso. Un beat dentro quella finestra viene accorpato: non scrive nulla,
e l'ultimo stato vince alla scrittura consentita successiva. Fino ad allora, per
impostazione predefinita fino a 5 secondi, ogni lettore vede ancora lo stato
precedente, quindi una pagina che cambia stato invia di nuovo un beat quando la
finestra termina.

### Rate limiting

La policy di rate limit deve essere partizionata per sessione o per soggetto. Una
partizione per tenant, risorsa o indirizzo lascia che i beat di un partecipante
esauriscano il bucket di un altro, e il 429 rivela allora un'attività che
l'autorizzatore nasconde: i beat di un agente potrebbero far fallire le richieste
di un cliente.

```csharp
builder.Services.AddRateLimiter(options =>
    options.AddPolicy("presence", http =>
        http.User.FindFirst("tasselli:session_id")?.Value is { } session
            ? RateLimitPartition.GetTokenBucketLimiter(
                session,
                _ => new TokenBucketRateLimiterOptions
                {
                    TokenLimit = 20,
                    TokensPerPeriod = 20,
                    ReplenishmentPeriod = TimeSpan.FromSeconds(10),
                    QueueLimit = 0,
                })
            : RateLimitPartition.GetNoLimiter("no-session")));

app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();
```

L'autenticazione deve essere eseguita prima del rate limiter, altrimenti la
policy non vede il claim della sessione. Una richiesta senza sessione non riceve
alcun limiter di questa policy, quindi non condivide mai un bucket con un
partecipante; l'autorizzazione della route la rifiuta comunque.

Un beat costante costa un aggiornamento e una lettura per ogni pagina aperta a
ogni intervallo dei beat. Il limiter risponde 429 prima che venga eseguito
qualsiasi codice di presenza.

## Hub in tempo reale

```csharp
builder.Services.AddTasselliPresenceHub();
app.MapTasselliPresenceHub("/hubs/presence", "app-user");
```

`AddTasselliPresenceHub` usa la registrazione degli hub di `Tasselli.Realtime.SignalR`:
errori dettagliati disattivati, chiusura immediata quando una sessione termina e
riautenticazione periodica. Registra anche il canale degli avvisi dell'hub,
sostituendo il canale che `AddTasselliPresence` aggiunge in qualunque ordine di
registrazione e mantenendone uno registrato dal tuo host. Un host senza
`AddTasselliPresenceHub`, `AddTasselliPresence`, un `IPresenceAuthorizer` o un
`IPresenceScopeSource` lancia `InvalidOperationException` al mapping.

Una connessione non sente nulla finché non chiama `Watch(resourceType, resourceId)`.
`Watch` lascia i gruppi dell'hub del watch precedente, risolve lo scope, autorizza
e unisce un gruppo dell'hub per ogni gruppo di presenza visibile. Una connessione
osserva una sola risorsa: una pagina di editor apre un solo stream. `Unwatch()`
lascia i gruppi. Osservare non rende mai presente il chiamante; lo fa solo un beat.

Il client riceve:

| Messaggio | Payload | Significato |
| --- | --- | --- |
| `changed` | `{ eventId, type, revision }` | Un gruppo visibile è cambiato. `type` è `presence.changed`, `eventId` un GUID casuale e `revision` l'ora Unix in millisecondi. Non contiene risorsa, soggetto né stato: leggi lo snapshot |
| `denied` | nessuno | Il controllo periodico ha trovato il watch non più consentito e l'ha abbandonato. Il client si ferma |

| Esito di `Watch` | L'errore che legge il client | Azione del client |
| --- | --- | --- |
| Rifiutato, risorsa malformata, scope null, nessuna sessione Tasselli | `HubException: Presence.Denied` | Fermarsi |
| Un secondo `Watch` entro 2 secondi, una sessione che ha già un watch su `MaximumResourcesPerSession` connessioni, un sorgente dello scope o un autorizzatore che lancia, va in timeout o risponde con un accesso non valido | `HubException: Presence.Unavailable` | Riprovare con jitter |

Entrambi i rifiuti lasciano i gruppi dell'hub precedenti. Confronta il codice alla
fine del messaggio.

A ogni `ReauthenticationInterval` realtime, oppure ogni 60 secondi quando
quell'opzione è null, un controllo in background esegue di nuovo l'autorizzatore
per ogni watch dell'istanza, distribuito sull'intervallo. Lascia i gruppi dell'hub
non più visibili, unisce quelli diventati visibili e, in caso di rifiuto, rimuove
i gruppi e invia `denied`. Un autorizzatore che lancia, va in timeout o risponde
con un accesso non valido mantiene il watch; il terzo controllo di fila di questo
tipo lo abbandona come un rifiuto, e una risposta valida azzera il conteggio. Il
controllo non ha una richiesta, quindi riusa la risorsa risolta al `Watch`.

Un watcher senza gruppi visibili non si unisce a nessuno e non riceve avvisi. Non
esiste un gruppo dell'hub per soggetto, quindi un watcher vede le proprie altre
schede solo al beat o alla lettura successivi.

I nomi dei gruppi sono `PresenceRealtimeGroups.Name(resourceKey, group)`:
`tasselli-presence:` e l'SHA-256 esadecimale minuscolo della chiave di risorsa, un
a capo e il gruppo. Un overload accetta un `PresenceResource`. I nomi non
raggiungono mai un client. Un hub del prodotto che inoltra gli avvisi di presenza
si unisce agli stessi nomi e registra il proprio `IPresenceNoticeChannel` per
inviarvi; il canale riceve la chiave di risorsa e il gruppo, perché lo sweep e una
fine sessione conoscono solo la chiave con hash.

Un invio raggiunge le connessioni dell'istanza che ha fatto il cambiamento. Con
più istanze, aggiungi un backplane SignalR; senza, i watcher di un'altra istanza
vedono il cambiamento al loro beat successivo. Un avviso è consultivo e privo di
contenuto, quindi uno perso costa al più un intervallo dei beat.

## Durata e sweep

Un beat imposta la scadenza di una voce a `EntryLifetime` (60 secondi) per
`Viewing` e a `EditingEntryLifetime` (3 minuti) per `Editing`. Una scheda nascosta
rallenta i propri timer, e una voce in modifica è quella che non deve sparire
mentre il suo proprietario guarda altrove. Il costo è che un editor andato in
crash mostra "modifiche non salvate" fino a 3 minuti.

Le letture confrontano la scadenza con l'orologio dell'istanza che legge, quindi
una voce scaduta sparisce subito da ogni risposta. Le righe vengono eliminate da
uno sweep in background che `AddTasselliPresence` registra su ogni istanza. A ogni
`SweepInterval` (10 secondi), più uno scarto casuale fino a un quarto
dell'intervallo, seleziona fino a 256 coppie distinte (chiave di risorsa, gruppo)
con righe scadute, le elimina in modo condizionale e avvisa ogni coppia che ha
perso una riga. Due istanze che eseguono lo sweep insieme eliminano ogni riga una
sola volta: decide il database, e l'altra non elimina nulla e non invia nulla.

Una scadenza rilevata dallo sweep raggiunge i watcher al più `EntryLifetime +
SweepInterval` dopo l'ultimo beat: 70 secondi per impostazione predefinita, e
`EditingEntryLifetime + SweepInterval` (3 minuti e 10 secondi) per una voce in
modifica. Uno sweep fallito viene registrato nel log, conteggiato e rieseguito
all'intervallo successivo.

## Fine sessione

`AddTasselliPresence` registra un canale di fine sessione. Quando una scrittura di
Tasselli termina delle sessioni, il canale rimuove le voci della sessione
terminata oppure, quando la fine non nomina nessuna sessione, ogni voce del
soggetto tranne quelle della sessione che la fine mantiene. Elimina e avvisa per
coppia (chiave di risorsa, gruppo) entro il limite di 2 secondi del publisher; ciò
che non finisce scade. Lo store è condiviso, quindi l'istanza che conferma la
revoca rimuove le voci per tutte.

Il canale implementa `ISessionEndCleanup`, un marcatore che estende
`ISessionEndChannel` per un canale che rimuove dati conservati e non chiude
nessuna connessione dell'hub. Il controllo di avvio realtime ora verifica se ogni
canale è un `LocalSessionEndChannel` o un `ISessionEndCleanup`. Registrare la
presenza quindi non soddisfa mai `RequireDistributedChannel` e non silenzia mai
l'avviso di canale solo locale.

Lacune, limitate da `EntryLifetime + SweepInterval` (`EditingEntryLifetime +
SweepInterval` per una voce in modifica):

- Un beat già oltre l'autenticazione può inserire dopo l'eliminazione.
- Un processo che termina sessioni senza la presenza registrata non rimuove nulla.
- La scadenza per inattività o assoluta di una sessione non pubblica nessuna fine
  sessione. Chiudere questa lacuna richiederebbe un timer per sessione o un join
  con lo store delle sessioni a ogni lettura.

## Impersonificazione

Una sessione di impersonificazione legge la presenza e non la scrive mai: la
persona del supporto vede chi è presente ma non compare mai come il cliente. Un
beat in una sessione di impersonificazione autorizza, non scrive nulla e risponde
con lo snapshot. In quello snapshot `self` è false su ogni visualizzatore e
l'eccezione per le voci del chiamante non si applica, quindi lo staff vede
esattamente ciò che i `VisibleGroups` del cliente consentono.

## Persistenza

`PresenceEntryConfiguration(string? schema = null)` mappa una sola tabella,
`presence_entries`. Tasselli non fornisce migrazioni: generi la tua con gli
strumenti del tuo ORM dopo aver applicato la configurazione.

| Colonna | Tipo | Note |
| --- | --- | --- |
| `ResourceKey` | 64 ASCII | SHA-256 esadecimale minuscolo della risorsa canonica |
| `SessionId` | Guid | |
| `ClientId` | 64 ASCII | |
| `SubjectAuthority` | 128 | |
| `SubjectUserId` | Guid | |
| `State` | int | 0 Viewing, 1 Editing |
| `PresenceGroup` | 32 ASCII | Dall'autorizzatore all'ultima scrittura |
| `JoinedUtcTicks` | long | |
| `SeenUtcTicks` | long | |
| `ExpiresUtcTicks` | long | |

La chiave primaria è (`ResourceKey`, `SessionId`, `ClientId`). Indici non filtrati
coprono `ExpiresUtcTicks` per lo sweep, `SessionId` per una fine sessione e
(`SubjectUserId`, `SubjectAuthority`) per una fine riferita a tutto il soggetto.

La tabella non contiene tenant, azienda, app né id di risorsa in chiaro. La chiave
di risorsa è un SHA-256 sui segmenti, ciascuno preceduto dalla propria lunghezza,
quindi due risorse non condividono mai una chiave. Dà una chiave di lunghezza fissa
e tiene gli id grezzi fuori da indici e nomi di gruppo; non è riservatezza, perché
un hash senza chiave di un id indovinabile si trova per enumerazione.

Lo store risolve un inserimento concorrente di un client rileggendo la riga, e
risponde `Presence.Unavailable` quando un'istruzione fallisce, compreso un deadlock
di SQL Server o un database SQLite occupato. Lo store EF è provato su SQLite e
PostgreSQL 16, e dal vivo su SQL Server 2022; il mapping dell'host viene controllato
senza indici filtrati. Un router dei database per tenant non viene usato: le voci
vivono nel database del contesto registrato.

## Osservabilità

Il meter è `Tasselli.Presence`. Tag e righe di log non contengono mai un id di
risorsa, soggetto, sessione o client; gli avvisi nominano la parte che fallisce e
solo il tipo di eccezione. Vedi [Metriche](/tasselli-dotnet/0.40.0/en/presence#metrics) per i contatori.

Imposta un allarme su un aumento di `tasselli.presence.sweep_failures` e
`tasselli.presence.notice_failures`, e su `tasselli.presence.refusals` con
`reason=unavailable`, che significa che il tuo sorgente dello scope,
l'autorizzatore o lo store stanno fallendo.

## Cancellazione del soggetto

La presenza non aggiunge nessun partecipante alla cancellazione. La fine sessione
`Erased` rimuove le voci di un soggetto tramite il canale di fine sessione, e lo
sweep rimuove ciò che è sfuggito entro `EntryLifetime + SweepInterval`. Vedi
[Cancellare un soggetto dei dati](/tasselli-dotnet/0.40.0/en/subject-erasure).

## Note di sicurezza

| Minaccia | Controllo |
| --- | --- |
| Lettura tra tenant | Tenant, azienda e app vengono dal sorgente dello scope sul server, mai dalla richiesta, e fanno parte della chiave di risorsa |
| Lettura di un record che il chiamante non può vedere | L'autorizzatore viene eseguito a ogni beat, lettura e watch; risorse negate, malformate e sconosciute rispondono tutte con lo stesso 404 |
| Il sorgente dello scope o l'autorizzatore falliscono | Fail closed: 503 `Presence.Unavailable`, nulla scritto, limitato da `AuthorizerTimeout` |
| Un diritto perso continua a mostrare dati | Il beat o la lettura successivi rispondono 404 e rimuovono la voce; il controllo dell'hub abbandona il watch entro circa due intervalli di riautenticazione, perché ogni passaggio controlla i watch trovati al suo inizio, distribuiti sull'intervallo e in ordine casuale; un autorizzatore che va in timeout allunga un passaggio. Un autorizzatore che continua a fallire lo abbandona al terzo controllo fallito di fila |
| Agire sulla voce di un'altra sessione | Ogni scrittura e cancellazione è filtrata dall'id della sessione autenticata; l'id client non è una credenziale |
| Visibilità asimmetrica | Lo snapshot è filtrato per gruppo nella query del database; gli avvisi vanno solo ai gruppi dell'hub dei gruppi visibili |
| Bucket di rate limit condiviso | La policy deve essere partizionata per sessione o soggetto, altrimenti il 429 rivela attività nascosta |
| Impersonificazione | Lo staff legge la presenza e non scrive mai voci; `self` è false |
| Voci fantasma dopo il logout | Il canale di fine sessione elimina le righe della sessione; il resto scade entro `EntryLifetime + SweepInterval` |
| La presenza nasconde un canale distribuito mancante | Il controllo di avvio realtime ignora i canali `ISessionEndCleanup` |
| Inondazione dello store per un bug del client | Un limite di `MaximumResourcesPerSession` voci vive, una scrittura per voce per `MinimumWriteInterval`, il tuo rate limit e corpi da 1 KiB |
| Fughe tramite avvisi, log e metriche | Gli avvisi portano un id casuale, un tipo e un'ora; i nomi dei gruppi dell'hub hanno hash; log e tag portano solo nomi di parti e tipi di eccezione |
| Profilazione dell'attività | Un elemento per soggetto, senza istante di ingresso, di ultima attività, id sessione né id client |
| Scritture cross-site | Le scritture sono POST sotto il controllo CSRF della sessione |

Un chiamante non autenticato non apprende nulla: ogni route e l'hub richiedono una
sessione Tasselli. La presenza non scrive righe di audit: un beat ogni 20 secondi
per ogni editor aperto sommergerebbe l'audit trail e non registrerebbe nulla che
serva a una revisione di sicurezza. I rifiuti sono conteggiati in
`tasselli.presence.refusals`.

## Riferimento

Opzioni, codici di errore e metriche in un unico posto.

### Opzioni

`AddTasselliPresence` controlla ogni valore all'avvio e l'host si ferma quando uno
è fuori intervallo.

| Opzione | Predefinito | Intervallo |
| --- | --- | --- |
| `EntryLifetime` | 60 secondi | da 15 secondi a 10 minuti |
| `EditingEntryLifetime` | 3 minuti | da `EntryLifetime` a 5 minuti, oppure a `EntryLifetime` quando è più lungo |
| `BeatInterval` | 20 secondi | da 5 secondi a `EntryLifetime / 2`; comunicato alla pagina come `beatIntervalSeconds` |
| `MinimumWriteInterval` | 5 secondi | da 1 secondo a `BeatInterval` |
| `MaximumResourcesPerSession` | 20 | da 1 a 200 voci vive per sessione, e altrettante connessioni dell'hub della sessione con un watch |
| `MaximumViewers` | 50 | da 1 a 200 per snapshot |
| `SweepInterval` | 10 secondi | da 1 secondo a 5 minuti |
| `AuthorizerTimeout` | 5 secondi | da 1 a 30 secondi, per il sorgente dello scope e l'autorizzatore |
| `NoticeTimeout` | 2 secondi | da 100 ms a 10 secondi per invio di avviso |

La grammatica delle risorse è fissa: tenant, azienda e app sono di 1-200 caratteri,
non vuoti, senza caratteri di controllo; un tipo di risorsa è di 1-64 caratteri di
`[a-z0-9.-]`; un id di risorsa è di 1-128 caratteri di `[A-Za-z0-9._:-]`; un id
client è di 16-64 caratteri di `[A-Za-z0-9_-]`.

### Codici di errore

| Codice | Stato | Quando |
| --- | --- | --- |
| `Presence.NotFound` | 404 | Una risorsa malformata, uno scope null, nessuna sessione Tasselli, oppure l'autorizzatore ha risposto `Denied` |
| `Presence.InvalidInput` | 400 | Un id client, uno stato, un corpo, un content type o un valore di query ripetuto malformato |
| `Presence.TooManyResources` | 409 | La sessione ha già `MaximumResourcesPerSession` voci vive |
| `Presence.Unavailable` | 503 | Il sorgente dello scope, l'autorizzatore o lo store hanno lanciato un'eccezione, sono andati in timeout o hanno risposto con un accesso non valido. Nulla è stato scritto; riprova con jitter |
| `Presence.Denied` | nessuno | Solo hub: il messaggio della `HubException` di un `Watch` rifiutato |

`PresenceException` porta i primi quattro codici. `PresenceUnavailableError` è un
errore di `Tasselli.Kernel` di tipo `Failure` che sia `ToApiResult` sia
`UseTasselliExceptionHandler` mappano a 503, accanto a
`AccessPolicyUnavailableError`. Il 503 non porta l'header `Retry-After`.

### Metriche

Ogni contatore è sul meter `Tasselli.Presence`. I tag non contengono mai un
identificatore.

| Metrica | Conta | Tag |
| --- | --- | --- |
| `tasselli.presence.beats` | Beat che hanno scritto o sono stati accorpati | `result`: `refreshed`, `changed`, `joined`, `coalesced` |
| `tasselli.presence.joins` | Voci inserite | |
| `tasselli.presence.leaves` | Voci rimosse da un'uscita, o da un beat o una lettura negati | |
| `tasselli.presence.expiries` | Coppie (chiave di risorsa, gruppo) le cui voci scadute lo sweep ha eliminato, non righe | |
| `tasselli.presence.session_removals` | Coppie (chiave di risorsa, gruppo) le cui voci una fine sessione ha eliminato, non righe | |
| `tasselli.presence.refusals` | Richieste rifiutate | `reason`: `forbidden`, `limit`, `invalid`, `unavailable` |
| `tasselli.presence.notice_failures` | Avvisi falliti o andati in timeout | |
| `tasselli.presence.sweep_failures` | Sweep falliti e rieseguiti all'intervallo successivo | |
