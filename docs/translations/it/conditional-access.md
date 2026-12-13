# Controlla l'accesso per zona di rete, blocco di origine e paese

Disponibile dalla **0.34.0**. Indichi le reti di cui ti fidi, come un ufficio o
l'uscita di una VPN, e scrivi regole che aggiungono passaggi in più in base a
dove arriva la richiesta: un secondo fattore, una nuova verifica rafforzata o un
rifiuto. Puoi anche bloccare una sorgente che sta indovinando password e
rifiutare interi paesi. La policy viene eseguita a login, refresh della sessione,
ingresso nel tenant e verifica rafforzata, non a ogni richiesta. Nella 0.34.0 le
regole aggiungono solo passaggi in più. Una regola non permette mai a una
richiesta di saltare un fattore che altrimenti verrebbe presentato.

## Che cosa fa

- **Zona:** un insieme di reti con un nome, come `main-office`. Un host dichiara
  le sue zone nelle opzioni. L'amministratore di un tenant può aggiungere zone
  per quel tenant.
- **Regola:** un esito (`RequireMultiFactor`, `RequireFreshStepUp` o `Deny`) in
  uno o più punti di accesso, scelti in base a dove si trova l'indirizzo, ai ruoli
  del soggetto e, al login, al metodo di login.
- **Blocco:** un insieme di reti rifiutato su ogni route senza sessione, al login
  e al refresh, prima che venga letta qualsiasi credenziale o account.
- **Condizione sul paese:** un elenco di paesi da rifiutare o un elenco di soli
  paesi ammessi, a cui risponde il tuo `ICountryResolver`. Tasselli non include
  dati di geolocalizzazione.
- **Gate:** un middleware che risolve una volta per richiesta l'indirizzo del
  client e la decisione sul blocco. Il gate non rifiuta nulla: ogni route legge la
  decisione e risponde nella propria forma.

Un indirizzo IP non è un'identità e arriva a Tasselli di seconda mano, tramite il
tuo proxy o BFF. Perciò un indirizzo mancante o non attendibile è fuori da ogni
zona, e le regole di accesso non rendono mai un login più debole di quanto è oggi.
Vedi [limiti e rischi residui](doc:conditional-access#limits-and-residual-risks).

## Registralo

`AddTasselliAccess` registra la policy, come `AddTasselliActionConfirmation`
registra la conferma delle azioni, e installa il gate in testa alla pipeline. Ha
bisogno di uno store per i blocchi runtime e i dati dei tenant, quindi chiama
anche `AddTasselliAccessStore<TContext>`. Chiama `AddTasselliAccess` dopo
`AddTasselliCredentials` e dopo la registrazione della correlazione delle
richieste.

```csharp
using System.Collections.Immutable;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString));
builder.Services.AddScoped(provider =>
    provider.GetRequiredService<IDbContextFactory<AppDbContext>>()
        .CreateDbContext());

builder.Services.AddTasselliAccess(access =>
{
    access.AddressSource = ClientAddressSource.BffAuthenticated;
    access.BffPeers = ["10.20.0.0/24"];
    access.AuthorizeHostAdmin = (http, ct) =>
        ValueTask.FromResult(http.User.IsInRole("security-admin"));
    access.HostZones =
    [
        new NetworkZone(
            "main-office",
            "Main office",
            ["203.0.113.0/24", "2001:db8:1200::/48"]),
    ];
    access.HostRules =
    [
        new AccessRule(
            "mfa-outside-office",
            AccessPoint.Login,
            AccessOutcome.RequireMultiFactor)
        {
            Zone = ZoneCondition.OutsideAll,
        },
        new AccessRule(
            "admins-in-office",
            AccessPoint.Login | AccessPoint.StepUp,
            AccessOutcome.Deny)
        {
            Zone = ZoneCondition.OutsideAll,
            SubjectRoles = ["admin"],
        },
    ];
    access.StandingBlocks =
    [
        new StandingBlock(
            "stuffing-2026-12",
            "Credential stuffing against the login",
            ["198.51.100.0/24"]),
    ];
});
builder.Services.AddTasselliAccessStore<AppDbContext>();

app.MapTasselliIdentity();
app.MapTasselliAccess(); // le route di amministrazione
```

Con queste opzioni:

- L'indirizzo è quello che il BFF inoltra con un segreto valido, e solo quando il
  BFF si connette da `10.20.0.0/24`. Una richiesta senza questa prova non ha
  indirizzo, e nessun indirizzo è fuori da ogni zona.
- Un utente che accede dall'ufficio non corrisponde a nessuna regola. Il login
  funziona come prima: un utente con un fattore registrato lo presenta comunque.
- Un utente che accede da qualsiasi altro luogo corrisponde a `mfa-outside-office`.
  Un utente senza fattore viene trattato come se per questo login fosse richiesta
  l'MFA: una sessione con restrizioni SetupRequired, oppure
  `Authentication.MfaSetupRequired` quando `RestrictSetupRequiredSessions` è
  disattivato.
- Un utente con il ruolo `admin` viene rifiutato fuori dall'ufficio, al login e
  alla verifica rafforzata. Al login il rifiuto arriva dopo il secondo fattore, o
  sembra una password errata per un utente che non ne ha uno.
- Una richiesta da `198.51.100.0/24` viene rifiutata su ogni route di identità
  senza sessione prima che venga letta qualsiasi credenziale o account, con la
  risposta che quella route dà a una credenziale errata. Al refresh riceve 401
  `Authentication.InvalidSession` senza che il suo token venga letto, e non viene
  revocato nulla.

`AddTasselliAccess` fallisce all'avvio se non dichiari la sorgente dell'indirizzo
e non registri un `IAccessPolicyStore`. Vedi [controlli all'avvio](doc:conditional-access#start-checks).
Sostituisce anche la registrazione di `CredentialService` fatta da
`AddTasselliCredentials` con una factory che passa la copertura dell'accesso,
quindi i personal access token vengono controllati all'emissione (vedi
[personal access token](doc:conditional-access#personal-access-tokens)).

`AddTasselliAccessStore<TContext>` registra lo store Entity Framework su un
contesto che ha un `IDbContextFactory<TContext>`. L'host registra anche l'autorità
di `InteractiveSessionOptions` e un `IAuthenticationStateProtector`, che
`AddTasselliSessionHttp` registra. Lo store usa un `ICountryResolver` e un
`IAccessZoneSource` quando li registri.

### Mappa le tabelle

Tasselli non include migrazioni. Il contesto che passi a
`AddTasselliAccessStore` mappa, sotto un unico schema opzionale:

```csharp
modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration("security"));
modelBuilder.ApplyConfiguration(new AccessRuleConfiguration("security"));
modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration("security"));
modelBuilder.ApplyConfiguration(new AuthenticationAuditAccessConfiguration("security"));
// Quando il contesto di accesso cattura gli indirizzi IP (CaptureIpAddress), anche:
modelBuilder.ApplyConfiguration(new AuthenticationAuditAccessSourceConfiguration("security"));
// Con la catena di accesso attiva, anche:
modelBuilder.ApplyTasselliAccessChainTables("security");
```

Quando la catena di accesso è attiva e il suo contesto di identità è un altro,
quel contesto di identità (quello che usa `AddTasselliAccessChain<TIdentity>`)
mappa anche `AuthenticationAuditAccessConfiguration`, così il sigillo,
l'esportazione e la verifica ricalcolano l'hash scritto dall'evento di accesso.
L'avvio controlla entrambi i contesti, senza connessione, e fallisce indicando la
mappatura mancante.

Genera la tua migrazione con gli strumenti EF. L'aggiornamento aggiunge quattro
tabelle al tuo database: `authentication_network_zones`,
`authentication_access_rules`, `authentication_audit_access` e
`authentication_audit_access_sources`. Vedi
[persistenza e cancellazione](doc:conditional-access#persistence-and-erasure).

### Posiziona il gate

Per impostazione predefinita `AddTasselliAccess` aggiunge uno startup filter che
mette la risoluzione dell'indirizzo e il gate all'esterno di tutto ciò che c'è in
`Program.cs`, dopo la correlazione delle richieste, così vengono eseguiti prima di
`UseRouting`, dell'autenticazione e di `UseTasselliActionConfirmation`. Lo fa che
tu configuri o meno una zona, un blocco o un paese, perché i blocchi runtime e le
zone di rifiuto dei tenant vengono creati più tardi via HTTP e non devono mai
trovare il gate assente.

Imposta `AutoInstallGate = false` per posizionarlo tu. Poi chiama
`UseTasselliAccessGate()` come primo middleware e chiama `UseRouting()`
esplicitamente subito dopo, perché altrimenti `WebApplication` inserisce prima il
routing e ogni richiesta trova il gate in ritardo:

```csharp
builder.Services.AddTasselliAccess(access =>
{
    access.AutoInstallGate = false;
    // ...
});

var app = builder.Build();
app.UseTasselliAccessGate();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
```

Una seconda chiamata, o una chiamata mentre `AutoInstallGate` è attivo, è
innocua: vince il primo gate. ASP.NET Core non espone la pipeline costruita,
quindi un gate che viene eseguito in ritardo si rileva alla prima richiesta, non
all'avvio. A ogni richiesta il gate controlla se il routing è già stato eseguito,
se l'autenticazione è già stata eseguita o se la risposta è già iniziata. Uno
qualsiasi di questi casi scrive un log di errore per processo, solleva
`tasselli.access.gate.late` e fa rispondere 503
`Authentication.AccessPolicyUnavailable` a ogni punto di valutazione di quella
richiesta, anche in produzione. In Development la richiesta lancia un'eccezione
con la correzione.

I middleware posti prima del gate sono invisibili a questo controllo. Il gate non
rifiuta nulla, quindi i middleware che vengono eseguiti prima delle route, incluso
il tuo logging del body, vengono eseguiti anche per una richiesta bloccata. Il
posto migliore per scartare il volume è il bordo della rete.

## Indica da dove arriva l'indirizzo del client

`AddressSource` non ha un valore predefinito. Dichiaralo, o l'avvio fallisce.

| Sorgente | L'indirizzo è | Usala quando |
| --- | --- | --- |
| `SocketPeer` | L'indirizzo remoto della connessione | I client raggiungono direttamente l'API. Le opzioni `Network` non devono attivare l'inoltro del BFF |
| `BffAuthenticated` | L'indirizzo del visitatore che un BFF ha provato con il segreto condiviso, solo da un peer di socket in `BffPeers` | Il BFF del Kit o un tuo BFF chiama l'API |

Con `BffAuthenticated`, `BffPeers` è obbligatorio ed elenca i peer di socket del
BFF. Il middleware del BFF sostituisce l'indirizzo della connessione, quindi il
gate legge `BffClientIpFeature.Peer`, che registra il peer originale. Un indirizzo
inoltrato conta solo se il peer che lo ha portato è in `BffPeers`, quindi un
segreto del BFF trapelato da solo non afferma nulla. Una richiesta senza una prova
valida non ha indirizzo. `BffClientIp` porta le opzioni di inoltro; quando è null
il gate collega la sezione `Network` che legge `UseBffClientIp(configuration)`.
L'avvio fallisce con `BffAuthenticated` quando quelle opzioni non attivano
l'inoltro. `UseBffClientIp` è idempotente, quindi passa le stesse opzioni a
entrambe le chiamate, oppure imposta `BffClientIp` ed elimina la tua chiamata.

- **Gli header inoltrati vengono rifiutati.** Nessuna delle due sorgenti legge
  `X-Forwarded-For`. L'avvio fallisce quando `ASPNETCORE_FORWARDEDHEADERS_ENABLED`
  è attivo, perché i valori predefiniti del web host installerebbero il middleware
  degli header inoltrati all'esterno di ogni startup filter.
- **Il BFF deve eliminare `X-Original-For`.** Una richiesta che porta
  `X-Original-For` (o l'`OriginalForHeaderName` che imposti con
  `Configure<ForwardedHeadersOptions>`) ha un peer che un middleware degli header
  inoltrati ha sostituito. Ogni punto di valutazione risponde 503 e solleva
  `tasselli.access.gate.late`. Fai in modo che il BFF elimini quell'header dalle
  richieste dei client.
- **Le reti di infrastruttura non corrispondono mai.** Un indirizzo dentro
  `InfrastructureNetworks`, uno con uno scope id o uno che non viene interpretato
  non è un indirizzo. Dichiara lì i tuoi proxy e load balancer.
- **Limiti di ampiezza.** L'avvio rifiuta una voce di `InfrastructureNetworks` o
  `BffPeers` più ampia di IPv4 `/8` o IPv6 `/32`.
- **Gli IPv6 mappati su IPv4** vengono letti come IPv4.

I blocchi possono solo rifiutare, quindi hanno una sorgente in più. Quando
l'indirizzo è null ma il gate conosce il peer di socket (il peer con `SocketPeer`,
o un peer fuori da `BffPeers` con `BffAuthenticated`), i blocchi corrispondono a
quel peer. Le regole di zona e le condizioni sul paese continuano a vedere null.

Con `SocketPeer` il gate viene eseguito prima di qualsiasi `UseBffClientIp`
dell'host. Se l'inoltro del BFF è comunque attivo, un punto che lo rileva scrive
un errore nel log, solleva `tasselli.access.gate.late` una volta per processo e
tratta l'indirizzo come null.

Client nativi: usa `SocketPeer` solo quando l'API è raggiunta direttamente. Dietro
un load balancer senza BFF, ogni richiesta nativa è fuori da ogni zona, a meno che
tu non metta il load balancer in `InfrastructureNetworks` e accetti questa
conseguenza.

## Descrivi zone e regole

### Zone

```csharp
new NetworkZone("main-office", "Main office", ["203.0.113.0/24"])
{
    TenantReferable = true,
}
```

| Proprietà | Regola |
| --- | --- |
| `Id` | Da 1 a 64 caratteri di `[a-z0-9-]`, senza `:` |
| `DisplayName` | Da 1 a 80 caratteri, testo semplice |
| `Networks` | Da 1 a 64 voci CIDR, indirizzo base canonico, senza `/0`, senza scope `%` |
| Ampiezza | Almeno IPv4 `/16` e IPv6 `/48`; fino a `/8` e `/32` solo con `AllowWideZones` |
| Intervalli privati | RFC 1918, `100.64.0.0/10`, loopback, link-local, `fc00::/7`, NAT64 `64:ff9b::/96` e 6to4 `2002::/16` solo con `AllowPrivateRanges`, perché un indirizzo tradotto indica il traduttore, non il client |
| Sovrapposizione | Nessuna con `InfrastructureNetworks` |
| Numero | Al massimo 32 zone dell'host, 16 per tenant |

Una zona dell'host si referenzia con il suo `Id` semplice. Una zona di tenant è
`t:{tenantId}:{id}`, divisa all'ultimo due punti perché un id di tenant può
contenere `:`. Un blocco di origine è `b:{id}`. Le zone dell'host sono invisibili
ai tenant a meno che tu non imposti `TenantReferable`. Opzioni non valide fanno
fallire l'avvio con `OptionsValidationException`
(`Authentication.InvalidNetworkZone`); le route di amministrazione rispondono 400.

### Regole ed esiti

```csharp
new AccessRule("recent-factor-for-finance", AccessPoint.StepUp | AccessPoint.TenantEntry,
    AccessOutcome.RequireFreshStepUp)
{
    Zone = ZoneCondition.OutsideZone,
    ZoneId = "main-office",
    TenantRoles = ["finance"],
    StepUpMaximumAge = TimeSpan.FromMinutes(2),
}
```

| Membro | Significato |
| --- | --- |
| `Id` | Da 1 a 64 caratteri di `[a-z0-9-]`, univoco tra le regole del suo proprietario |
| `Points` | Uno o più tra `Login`, `Refresh`, `TenantEntry`, `StepUp`, `Anonymous` |
| `Outcome` | `Allow`, `RequireMultiFactor`, `RequireFreshStepUp` o `Deny` |
| `Zone` e `ZoneId` | `Any`, `InsideAny`, `OutsideAll`, `InsideZone`, `OutsideZone`; gli ultimi due indicano una zona |
| `SubjectRoles` | Fino a 50 ruoli, ciascuno da 1 a 128 caratteri; vuoto corrisponde a ogni soggetto |
| `TenantRoles` | Fino a 50 ruoli nel tenant del punto; richiede un punto diverso da `Login` e `Anonymous` |
| `Methods` | `Password`, `Passkey`, `ExternalProvider`, `EmailLink`; solo per il punto `Login`, `None` corrisponde a qualsiasi metodo |
| `StepUpMaximumAge` | Solo `RequireFreshStepUp`, da 30 secondi fino a `StepUpMaximumAge` delle opzioni di identità |

Limiti: 64 regole dell'host e 32 regole per tenant. `OutsideAll` e `OutsideZone`
corrispondono a una richiesta senza indirizzo. Una regola con `SubjectRoles` non
corrisponde mai a una richiesta senza soggetto, quindi in `Anonymous` si applicano
solo le regole senza ruoli. Una regola che nomina `Anonymous` può solo `Deny`,
perché una richiesta senza sessione non ha un fattore da chiedere. `Methods`
nomina solo i metodi di login primari: una regola non può condizionare su TOTP,
recupero o un metodo di verifica rafforzata.

Dove esiste una sessione (refresh, verifica rafforzata, ingresso nel tenant,
impersonificazione, conferma di un'azione) i ruoli vengono dal principal della
sessione (`ISessionPrincipalSource`). Dove non ne esiste ancora una (login,
`/login` della sessione, emissione di token) vengono da
`IAuthenticationFactsSource.GetPrincipalAsync`. Un principal null rifiuta, quindi
un'interruzione fallisce in modo chiuso. I ruoli del tenant vengono da
`GetTenantAsync`, dopo il controllo di appartenenza. Una regola dell'host nel
punto `Login` che nomina `SubjectRoles` richiede `AddTasselliIdentity`, che legge
i ruoli di un soggetto; l'avvio fallisce senza.

### Come si combinano gli esiti

La precedenza non dipende dall'ordine delle regole. Tasselli raccoglie ogni regola
che corrisponde e prende l'esito più forte: `Allow` < `RequireMultiFactor` <
`RequireFreshStepUp` < `Deny`. Tra le regole `RequireFreshStepUp` vince l'età più
breve, e l'id della regola riportato è il più basso tra i vincitori. Le regole
dell'host e quelle del tenant si combinano allo stesso modo, quindi un tenant non
può scavalcare un `Deny` dell'host. Nessuna regola corrispondente equivale a
`Allow`, cioè nessun passaggio in più. `Allow` non allenta mai nulla.

Una regola di accesso è un punto di integrazione separato, composto dopo
`MfaPolicy`. Un `IIdentityPolicyProvider` o `IStrongAuthenticationAuthority`
personalizzato non può escluderla, perché la decisione di accesso viene
combinata dopo la loro risposta.

## Blocca una sorgente

Un blocco è un insieme di reti che viene rifiutato su ogni route senza sessione,
al login e al refresh, prima che venga letta qualsiasi credenziale, account,
token o finestra di tentativi. Si comporta come una regola `Deny` implicita
dell'host in `Anonymous | Login | Refresh`. I punti `StepUp` e `TenantEntry` non
controllano i blocchi, quindi una sessione che esiste quando un blocco viene
aggiunto continua a funzionare sugli endpoint protetti fino al refresh
successivo, o finché il suo access token non scade.

I **blocchi fissi** (standing blocks) stanno nelle opzioni.
Non hanno scadenza né limite di numero, quindi si adattano a elenchi di migliaia
di CIDR, e cambiano solo con un deploy. L'avvio valida ogni voce con le regole del
runtime e una sola voce non valida fa fallire l'avvio. Tasselli unisce le voci per
famiglia di indirizzi in intervalli ordinati e fusi, cercati con una ricerca
binaria, quindi una ricerca costa O(log n) per richiesta. Una corrispondenza con un
blocco fisso riporta l'id di blocco `standing`, perché gli intervalli
fusi non conoscono più la loro voce. All'avvio e ogni 24 ore l'audit degli accessi
e il segnale `tasselli.access.block.standing` registrano il conteggio, il tempo
di costruzione e uno SHA-256 dell'elenco canonico ordinato, così una modifica
silenziosa emerge. L'avvio scrive anche il conteggio e il tempo di costruzione nel
log a livello Information, e un warning sopra le 100.000 voci.

I **blocchi runtime** vengono scritti via HTTP da un chiamante che
`AuthorizeHostAdmin` ammette (vedi [amministra la policy](doc:conditional-access#administer-the-policy-over-http)):

```http
PUT /auth/identity/access/blocks/stuffing-2026-12-13
Content-Type: application/json

{ "networks": ["198.51.100.0/24"], "reason": "Credential stuffing", "expiresAt": "2026-12-20T00:00:00Z" }
```

| Regola | Valore |
| --- | --- |
| `Id` | Come un id di zona, nel suo spazio di riferimento `b:` |
| `Reason` | Da 1 a 200 caratteri di testo semplice |
| `expiresAt` | Obbligatorio, nel futuro e al massimo 90 giorni dopo la scrittura |
| `permanent: true` | Sostituisce `expiresAt`: nessuna scadenza, sottoposto ad audit, elencato ogni settimana da `tasselli.access.block.permanent` |
| Numero | Al massimo 256 blocchi runtime in vigore, inclusi quelli permanenti; un blocco scaduto non conta più |
| Reti | Da 1 a 64 voci, senza `/0`, almeno IPv4 `/16` a meno di `AllowWideZones`; un singolo indirizzo IPv4 è ammesso; un blocco IPv6 è almeno un `/64`, perché un client ruota liberamente dentro il suo `/64` |
| Sovrapposizione | Nessuna con una zona dell'host, `BffPeers` o `InfrastructureNetworks` (`Authentication.InvalidNetworkZone`) |

L'autore è il soggetto con la sessione attiva, impostato dal server e mai letto
dal body. Un blocco scaduto smette subito di corrispondere, e Tasselli lo elimina
30 giorni dopo la scadenza. L'audit conserva lo storico.

La corrispondenza avviene in memoria su uno snapshot che ogni nodo aggiorna ogni
30 secondi. Il nodo che ha ricevuto la scrittura si aggiorna subito. Se lo
snapshot ha più di 5 minuti, cioè lo store è irraggiungibile da tanto, le route
senza sessione rispondono 503 `Authentication.AccessPolicyUnavailable` e anche
`/refresh` risponde 503. La tabella dei blocchi condivide il database con le
tabelle di identità, quindi un'interruzione così lunga fa già fallire il login.

Che cosa riceve una richiesta bloccata:

- Su una route senza sessione, la risposta che quella route dà a una credenziale
  errata o a un account sconosciuto (vedi [route senza sessione](doc:conditional-access#routes-without-a-session)).
  Una richiesta bloccata non consuma nessuna finestra dell'account.
- A `/refresh`, 401 `Authentication.InvalidSession`, senza che il token venga
  letto. Non viene revocato nulla, quindi la sessione torna a funzionare quando il
  blocco termina.
- Un chiamante bloccato non vede alcun motivo.

Non affidarti a un blocco da solo per assorbire il volume. Scarta quel traffico al
bordo della rete e lascia che questo controllo sia l'ultima linea.

## Lascia che i tenant aggiungano passaggi in più

Con `AllowTenantZones` attivo, i tenant tengono le proprie zone, regole ed elenchi
di paesi, scritti tramite le route di amministrazione da un chiamante che
`AuthorizeTenantAdmin` ammette. Serve un `IAccessTenantSnapshots`, che
`AddTasselliAccessStore` registra. I dati del tenant aggiungono solo passaggi in
più. Una regola del tenant non può scavalcare un `Deny` dell'host e non può
nominare la zona di un altro tenant né una zona dell'host non marcata.

- **Zone del tenant.** Seguono le regole di zona qui sopra, referenziate come
  `t:{tenantId}:{id}`.
- **Regole del tenant.** Possono usare solo `TenantEntry`, `StepUp` e `Refresh`.
  Un tenant non deve plasmare il login di tutti i tenant, quindi `Login` e
  `Anonymous` vengono rifiutati (`Authentication.InvalidAccessRule`).
- **Zone di rifiuto.** `PUT /access/zones/{id}?tenantId=` con `"kind": "deny"`
  marca una zona del tenant che rifiuta ingresso, verifica rafforzata e refresh
  dall'interno, solo all'interno di quel tenant. Al refresh un rifiuto del tenant
  azzera il contesto selezionato della sessione. Non revoca mai la famiglia di
  sessioni, quindi un tenant non può chiudere le sessioni di un utente negli altri
  tenant.
- **Riferimenti a zone dell'host.** Una regola del tenant può referenziare una
  zona dell'host solo se hai impostato `TenantReferable`. Un id sconosciuto e una
  zona dell'host non marcata danno lo stesso `Authentication.InvalidAccessRule`,
  così l'amministratore di un tenant non può sondare quali zone dell'host esistono.
- **Sorgente delle zone.** Un prodotto che possiede già i dati di rete dei suoi
  tenant registra un `IAccessZoneSource` al posto dello store per le zone dei
  tenant:

  ```csharp
  public interface IAccessZoneSource
  {
      // Null o default: non disponibile. Vuoto: nessuna zona, anche per un tenant sconosciuto.
      ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(string tenantId, CancellationToken ct);
  }
  ```

  La sorgente restituisce id semplici e `TenantNetworkZone(Zone, Deny)`. Tasselli
  aggiunge il prefisso `t:{tenantId}:`, e un id che contiene `:` non è valido. Con
  una sorgente le route delle zone del tenant non vengono mappate, e lo store si
  rifiuta di scrivere zone. Regole ed elenchi di paesi restano nello store di
  Tasselli. Tasselli valida ogni snapshot con le regole dello store, dà alla
  chiamata un budget di 1 secondo, la legge solo per un tenant di cui il chiamante
  ha già superato l'appartenenza, e conserva l'ultimo snapshot valido per 5 minuti.
  Dopo, o senza ancora uno snapshot valido, il tenant fallisce in modo chiuso con
  503. Una modifica viene sottoposta ad audit una sola volta tra nodi e riavvii:
  lo SHA-256 dell'ultimo snapshot sottoposto ad audit è conservato per tenant in
  `authentication_access_rules` sotto l'id di regola riservato `:source-hash`.
- **Riferimenti pendenti.** L'eliminazione di una zona del tenant che una regola
  del tenant referenzia viene rifiutata con `Authentication.InvalidNetworkZone`.
  Una zona dell'host che perde `TenantReferable`, o una sorgente che smette di
  restituire una zona, rende non valido lo snapshot del tenant: quel tenant
  risponde 503, Tasselli lo scrive nel log e `tasselli.access.zone.dangling`
  (High) scatta una volta per tenant e per ora. Il servizio ospitato scrive un
  avviso nel log per ogni regola del tenant che nomina una zona dell'host
  scomparsa o non marcata `TenantReferable`.
- **Gli elenchi dei tenant sono in cache per tenant per 30 secondi.** Un errore
  di lettura dello store fa fallire subito quel tenant in modo chiuso.
- **Sollevare un segnale.** Una modifica a una zona di ammissione che aggiunge più
  di un IPv4 `/24` o di un IPv6 `/48`, o che introduce una rete più ampia del
  minimo predefinito (solo `AllowWideZones` ne ammette una), solleva
  `tasselli.access.zone.widened`. Vedi [gestiscilo in esercizio](doc:conditional-access#operate-it)
  per il significato della tolleranza.

Con un database per tenant (`Tasselli.Tenancy.EntityFrameworkCore`) le tabelle di
accesso stanno con le tabelle di identità nel database dell'host, non in quello
del tenant, perché login e refresh vengono eseguiti prima che un tenant sia
instradato.

## Aggiungi condizioni sul paese

`Countries` contiene gli elenchi dell'host, e un tenant ha i propri nello store.
Un elenco richiede un `ICountryResolver`, che fornisci tu:

```csharp
public interface ICountryResolver
{
    ValueTask<string?> ResolveAsync(IPAddress address, CancellationToken ct);
}
```

Un elenco configurato senza resolver fa fallire l'avvio. Lo store si rifiuta di
scrivere un elenco di tenant non vuoto senza resolver, perché un
`AllowOnlyCountries` di tenant senza resolver farebbe rispondere 503 all'intero
tenant.

```csharp
access.Countries = new CountryConditions(
    DenyCountries: ["KP"],
    AllowOnlyCountries: []);
```

I codici sono ISO 3166-1 alpha-2 in maiuscolo, al massimo 250 per elenco.
Tasselli chiama il resolver solo quando una route chiede la decisione, quindi le
richieste del prodotto non risolvono mai un paese. Mette i risultati in cache per
10 minuti per indirizzo IPv4 e per `/64` IPv6, al massimo 100.000 voci, e concede
al resolver 200 ms. Una ricerca ha tre risultati: un paese, nessun paese (il
resolver ha risposto null, o l'indirizzo è null) o una risoluzione fallita (un
errore o un timeout). Una risoluzione fallita non viene messa in cache.

| Elenco | Un paese noto | Nessun paese | Risoluzione fallita |
| --- | --- | --- | --- |
| `DenyCountries` | Rifiutato se nell'elenco | Passa | Passa |
| `AllowOnlyCountries` (non vuoto) | Rifiutato se non nell'elenco | Rifiutato | 503 `Authentication.AccessPolicyUnavailable` a ogni punto, nulla viene revocato |

I due falliscono in direzioni opposte di proposito. Un elenco di rifiuto è un
filtro anti-rumore, e le sue lacune lasciano in piedi gli altri controlli. Un
elenco di ammissione sostiene che possono entrare solo questi paesi, e un indirizzo
che non si riesce a risolvere non deve poterlo aggirare. Una corrispondenza sul
paese produce sempre e solo `Deny`. Non concede mai `Allow`, non salta mai un
fattore e non allenta mai nulla. Una VPN o un proxy la aggira, quindi trattala come
un filtro.

Gli elenchi dell'host si applicano alle route senza sessione, al login, al
refresh, all'ingresso nel tenant e alla verifica rafforzata. Gli elenchi del
tenant si applicano solo a ingresso nel tenant, verifica rafforzata e refresh in
quel tenant. Un tenant può impostare `AllowOnlyCountries`: esclude solo i suoi
utenti, ogni modifica viene sottoposta ad audit con l'elenco vecchio e quello
nuovo, e `GET /access/countries?tenantId=` mostra gli elenchi attivi ai suoi
amministratori.

L'audit e i segnali indicano il paese con il codice, nessun paese come `unknown` e
una risoluzione fallita come `unresolved`.

## Dove viene eseguita la policy

Ciascuno dei punti seguenti viene valutato prima che la richiesta riscatti una
prova, emetta un token, consumi un tentativo o scriva. Una decisione che non si
riesce a leggere risponde 503 `Authentication.AccessPolicyUnavailable`. Senza il
gate ogni punto risponde 503, scrive un errore nel log e solleva
`tasselli.access.gate.missing`, una volta per processo. Non procede mai senza
controllo. Un host che non chiama `AddTasselliAccess` mantiene il comportamento di
oggi.

### Route senza sessione

Ogni route senza sessione legge la decisione `Anonymous` del gate prima di leggere
il proprio body, un account o una finestra di tentativi. Questo copre le route di
login (`/login/{profile}/*`: password, secondo fattore, recupero, passkey,
richiesta e riscatto del link via email, e la callback OIDC sotto
`/login/browser/oidc`), `/passkey-login/*`, il `/login` della sessione e le route
di reset della password. Una richiesta rifiutata riceve la risposta da credenziale errata propria della route,
quindi un blocco non dice più di quanto dica una password errata:

| Route | Risposta a un blocco o a un rifiuto `Anonymous` |
| --- | --- |
| Login con password | `Authentication.InvalidCredentials` |
| Secondo fattore, passkey, recupero, riscatto del link via email | `Authentication.InvalidProof` |
| `/login` della sessione (`/auth/session/{profile}/login`) | `Authentication.InvalidProof` |
| Callback OIDC | `Authentication.ExternalRejected` |
| Richieste di link via email e di reset della password | Il 202 con padding, trattenuto per la durata minima della route |
| `/refresh` | 401 `Authentication.InvalidSession`, token non letto, nulla revocato |

Le condizioni sul paese dell'host su queste route rispondono allo stesso modo.
Le tue regole `Anonymous` possono solo rifiutare.

### Login

Il punto `Login` viene eseguito nel flusso di login, dopo la password o un altro
passaggio primario, con il soggetto noto. Tre idee valgono ovunque:

- **Non esiste un codice di rifiuto distinto.** Un soggetto con un fattore
  registrato riceve il `Deny` dopo il fattore, come l'attuale 403
  `Authentication.AccessDenied` senza motivo. Un soggetto senza fattore riceve
  `Authentication.InvalidCredentials` con il body e i tempi di una password
  errata, quindi un rifiuto di zona non conferma mai una password. Il fallimento
  sintetico viene speso nelle finestre del limite di tentativi esattamente come
  uno reale. Non scrive alcuno stato persistente di login fallito né una riga
  `Authentication.PasswordRejected`; `Authentication.AccessEvaluated` registra il
  motivo reale.
- **`RequireMultiFactor`** per un soggetto senza fattore lo tratta come se per
  questo login fosse richiesta l'MFA: una sessione con restrizioni
  SetupRequired quando `RestrictSetupRequiredSessions`, altrimenti
  `Authentication.MfaSetupRequired`. `AllowedFactors` continua ad applicarsi. Per
  un soggetto con un fattore nulla cambia: il secondo fattore è già richiesto.
  `RequireFreshStepUp` al login si riduce a `RequireMultiFactor`.
- **Si applica il risultato più severo.** La valutazione viene eseguita al
  passaggio primario e di nuovo al completamento del fattore, e la continuazione
  mantiene la decisione più severa finora. Una continuazione salvata prima
  dell'aggiornamento non ha una decisione, quindi il suo passaggio del fattore
  viene valutato da solo.

Altre forme di login:

| Login | Dove viene valutato | Risposta al rifiuto |
| --- | --- | --- |
| Password | Dentro la verifica della password, dopo una password corretta e prima che le finestre del nome vengano restituite | Come sopra |
| Passkey (individuabile) | Dopo che l'asserzione risolve il soggetto, prima della sessione | 403 `Authentication.AccessDenied`, perché la passkey è il fattore. Con `RequireMultiFactor` (o `RequireFreshStepUp`), una passkey senza verifica dell'utente è un login Primary e risponde 400 `Authentication.AssuranceInsufficient` |
| Link via email | L'indirizzo della richiesta che lo riscatta, non di quella che lo ha chiesto | `Authentication.InvalidProof` con il body di un link rifiutato; il link viene consumato; nessuno stato di login fallito |
| OIDC | La richiesta di callback (il browser dell'utente tramite il BFF), mai l'indirizzo del provider. L'`amr` del provider continua a non contare come MFA locale | `Authentication.ExternalRejected` per un soggetto senza fattore; una policy illeggibile risponde allo stesso modo, e la metrica la registra come non disponibile |
| `/login` della sessione | Un punto `Login` a sé, con il soggetto della prova, dopo che la prova è stata consumata e lo store delle sessioni ha creato la sessione; un rifiuto revoca quella sessione prima di qualsiasi hook di login | 403 `Authentication.AccessDenied`. Un esito su fattore con una prova Primary risponde 401 `Authentication.MfaLoginRequired` per un soggetto con un fattore e 403 `Authentication.MfaSetupRequired` per uno senza |
| Soggetto esca | Esattamente come uno reale | Il fallimento ordinario |

Una regola `Login` dell'host si applica a un soggetto esca esattamente come a uno
reale, quindi la risposta e la sua classe di tempo non li distinguono.

### Refresh ed elevazione

Con `ReevaluateOnRefresh` attivo (il valore predefinito) ogni refresh valuta le
regole dell'host e, per il contesto selezionato della sessione, quelle di quel
tenant. La decisione viene presa dentro `RefreshAsync`, dopo la lettura del
principal e prima della rotazione del token, quindi un rifiuto non lascia mai un
token ruotato. Disattivarlo è una scelta più debole: la rivalutazione al refresh è
l'unico controllo che limita una sessione rubata fuori dalla zona. I blocchi di
origine rifiutano comunque un refresh anche quando è disattivato.

| Decisione al refresh | Risultato |
| --- | --- |
| Blocco di origine | 401 `Authentication.InvalidSession` prima che il token venga letto; nulla revocato |
| `Deny` dell'host | La famiglia di sessioni viene revocata; 401 `Authentication.InvalidSession`; `Authentication.SessionRevoked` viene sottoposto ad audit accanto a `Authentication.AccessEvaluated`; la sessione termina con `SessionEndReasons.AccessPolicy` |
| `RequireMultiFactor` o `RequireFreshStepUp` dell'host su una sessione sotto MultiFactor | La famiglia viene revocata, la fine viene pubblicata, 401 `Authentication.MfaLoginRequired` senza motivo: il client accede di nuovo con un fattore |
| `Deny` del tenant, o un fattore del tenant su una sessione sotto MultiFactor | Il contesto selezionato della sessione viene azzerato. Il refresh riesce e non viene emessa alcuna asserzione di contesto |
| Risoluzione del paese fallita, store o sorgente illeggibili | 503; nulla ruota e nulla viene revocato, quindi il client riprova con lo stesso token |
| `Allow` | Nulla cambia |

Esenzioni e nuovi tentativi:

- **Una sessione con restrizioni SetupRequired è esente dall'esito su fattore
  dell'host.** È ciò che `RequireMultiFactor` dà a un soggetto senza fattore al
  login, può solo registrarne uno, e `SetupSessionLifetime` la limita. Revocarla
  rimanderebbe al login una registrazione lenta. Dopo una registrazione la
  sessione sale a MultiFactor solo se il primo fattore è stato provato di nuovo
  per lei; altrimenti la restrizione viene tolta e la sessione resta Primary,
  quindi il refresh successivo sotto quella regola la revoca con
  `MfaLoginRequired` e il nuovo login arriva a MultiFactor.
- **Una sessione che soddisfa MultiFactor soddisfa il fattore di un tenant** come
  soddisfa quello dell'host, e mantiene il suo contesto. Solo gli esiti dell'host
  terminano o rifiutano una sessione.
- **Un nuovo tentativo entro `RetryWindow`** risponde con la concessione che lo
  store ha salvato alla rotazione. Tasselli azzera il contesto di ogni
  concessione di questo tipo che non sia quella valutata dall'accesso in questo
  refresh, e la route non emette alcuna asserzione per essa.
- **La decisione è durevole.** Una volta presa una decisione, la sua riga di
  audit, la revoca, la fine della sessione e l'evento di sicurezza non vengono
  annullati insieme alla richiesta. Una revoca non attende mai la sua riga
  `AccessEvaluated`: una riga che non si riesce a scrivere viene contata su
  `tasselli.access.audit.errors` e scritta nel log, e la sessione termina
  comunque. Un refresh che ruoterebbe, o una prova che `/elevate` riscatterebbe,
  la cui riga non si riesce a scrivere, risponde invece 503.

`POST /auth/session/{profile}/elevate` valuta il punto `StepUp` dopo il controllo
di `ElevationLifetime` (quindi un host con l'elevazione disattivata risponde 403
`Authentication.ElevationUnavailable` a tutti) e prima che la prova venga
consumata. `Deny` risponde 403 `Authentication.AccessDenied` e la prova resta non
consumata. Un esito su fattore lì non cambia nulla: il livello e l'età vengono
misurati dove un endpoint li richiede, e quel controllo conta anche la finestra di
elevazione.

### Verifica rafforzata e ingresso nel tenant

Il punto `StepUp` viene eseguito dove si emette una prova (`/step-up/*/complete`
e le route `/reauthentication/*`) e dove si controlla il requisito di un endpoint
(il wrapper di garanzia). L'emissione applica `Deny` (403
`Authentication.AccessDenied`) e `RequireMultiFactor` per un soggetto senza
fattore da dare (`Authentication.MfaSetupRequired`). Il wrapper combina la
decisione di accesso con il requisito dell'endpoint:

- `RequireMultiFactor` alza il livello richiesto a MultiFactor.
- `RequireFreshStepUp(age)` è una voce in più nella combinazione, quindi l'età
  massima effettiva è `min(età dell'endpoint, StepUpMaximumAge, età della regola)`.
  Una finestra di elevazione accettata con `allowElevation` si misura sulla stessa
  età. Una prova `RecentProviderSession` conta la sua età dall'`auth_time` del
  provider, quindi un'età di regola più breve di `ReauthenticationMaximumSessionAge`
  rifiuta una sessione del provider più vecchia.
- `Deny` risponde 403 `Authentication.AccessDenied`, e una policy illeggibile 503,
  prima che venga riscattata qualsiasi prova. La prova resta non consumata, così il
  client non legge la risposta come "nessuna finestra, invia la prova con la
  scrittura".

Anche un endpoint con il solo `AcceptTasselliStepUp` è un punto `StepUp`, con o
senza prova. Il livello e l'età che un esito su fattore richiede vengono
conservati per la richiesta come soglia minima che ogni controllo di garanzia
successivo combina: la prova che la richiesta riscatta,
`RequireCurrentAssuranceAsync` e la sua finestra di elevazione, e la gestione dei
fattori. Quindi `DELETE /factors/{id}` e `POST /factors/recovery-codes` rispettano
la regola. Un soggetto senza fattore è vincolato alla sola età della soglia dove
riscatta una prova, e alla sola policy dell'host per la sua prima registrazione,
quindi una regola sui fattori non rende mai impossibile registrare un primo
fattore.

**Quale tenant valuta un punto.** Tasselli non sa se un contesto del prodotto sia
un tenant, quindi il tenant viene dal chiamante dove possibile:

- `RequireTasselliAssurance(level, maximumAge, allowElevation, tenant)` accetta un
  `Func<HttpContext, string?>` che legge l'id del tenant dalla richiesta
  esattamente come lo legge l'handler. Il wrapper valuta le regole `TenantEntry` e
  `StepUp` di quel tenant prima di riscattare una prova. La costruzione
  dell'endpoint fallisce quando gli si applica più di un delegate del tenant,
  dall'endpoint o dai suoi gruppi, e quando manca `AddTasselliIdentity`, che legge
  l'appartenenza del soggetto al tenant. Un risultato null ripiega sul contesto
  selezionato. Un id vuoto risponde 400 `Authentication.InvalidInput`.
- `RequireTasselliTenantMfaAsync(tenantId)` valuta le regole `TenantEntry` e
  `StepUp` del tenant. Un'età che la garanzia della richiesta non soddisfa
  risponde 401 `Authentication.StepUpRequired`. Su un endpoint senza
  `RequireTasselliAssurance` né `AcceptTasselliStepUp`, la chiamata riscatta da sé
  una prova `X-Tasselli-Step-Up` quando è presente e una regola `StepUp` è
  corrisposta (del tenant o dell'host), una volta per richiesta e dopo il suo
  controllo di appartenenza. Un client che riceve `StepUpRequired` lì può sempre
  riprovare con una prova. Vedi
  [invia una prova di verifica rafforzata con una richiesta](doc:identity-http#send-a-step-up-proof-with-a-request).
- La conferma di un'azione usa il tenant che il `Resolve` dell'azione ha ammesso.
- Solo dove nessuno di questi dà un tenant (le route di emissione, `/elevate`, il
  wrapper senza l'overload, un'azione senza tenant, il refresh) e `AllowTenantZones`
  è attivo, subentra l'id del contesto selezionato della sessione. Lì un utente può
  azzerare il contesto o selezionare un tenant più permissivo.

L'appartenenza viene controllata prima di qualsiasi lettura dello store o della
sorgente del tenant. Un tenant a cui il soggetto non appartiene risponde 403
`Authentication.AccessDenied`, quindi un'interruzione non dice mai a un chiamante
che un tenant esiste. Il tuo `IAccessPolicyEvaluator` non riceve alcun tenant in
nessun punto di sessione; combina ciò che sa in un'unica decisione.

L'**ingresso nel tenant** viene valutato dentro `RequireTasselliTenantMfaAsync(tenantId)`
e a `POST /session-context`, con le regole del tenant e i ruoli del tenant. Un
`Deny`, e un contesto che la sorgente dei claim ammette ma per cui il prodotto non
conosce fatti sul tenant, rispondono 403 `Authentication.AccessDenied`. Un
`RequireMultiFactor` su una sessione Primary risponde 401
`Authentication.MfaLoginRequired` senza motivo. Il client legge il motivo da
`access.reason` di `GET /state?tenantId=`.

### Conferma di un'azione

L'emissione della challenge e `POST /action-confirmations/verify`
sono punti `StepUp`, con il tenant che il `Resolve` dell'azione ha ammesso.
All'emissione la decisione di accesso entra nella combinazione della garanzia
dell'azione, quindi il membro `assurance` della challenge mostra che cosa chiederà
la verifica. Un `Deny` risponde 403 `Authentication.AccessDenied` e non crea
nessuna challenge, quindi non si consuma alcuna finestra di challenge. La verifica
valuta di nuovo nella sua richiesta, prima di confrontare la frase o riscattare
una prova: un `Deny` non consuma alcun tentativo e non riscatta alcuna prova, e
viene imposto un esito più severo di quello salvato. Il controllo del ticket e
`ConsumeTasselliActionTicketAsync` non valutano di nuovo. Un ticket è legato alla
sessione e dura al massimo `TicketLifetime`, e la rivalutazione al refresh termina
comunque la sessione. Una zona `Deny` quindi rifiuta la challenge e la verifica
successive, e non rifiuta mai un ticket già emesso. Se l'azione non ha un requisito
di garanzia proprio, si applica il requisito di una regola sui fattori
(MultiFactor, con l'età della regola).

### Avvio dell'impersonificazione

`POST /impersonation/{profile}` è un punto `StepUp` valutato due volte. Il
wrapper di garanzia della route valuta il membro dello staff da solo. L'handler
poi valuta di nuovo con il bersaglio prima che la sessione venga creata: il
soggetto è il bersaglio con i suoi ruoli, l'attore lo staff con i suoi, e una
regola dell'host corrisponde una volta a ciascun insieme di ruoli, applicando
l'esito più severo. Nel passaggio dell'handler non si applica alcun tenant, quindi
lì le regole del tenant non corrispondono; il passaggio del wrapper sul solo staff,
come ogni controllo di garanzia della sessione, usa il contesto selezionato con
`AllowTenantZones`. `Deny` risponde 403 `Authentication.AccessDenied`. Un esito su
fattore che l'autenticazione dello staff (la prova riscattata, altrimenti
un'elevazione più forte, altrimenti il login) non soddisfa risponde 401
`Authentication.StepUpRequired`. Una regola su fattore che corrisponde solo per il
bersaglio è sconosciuta al passaggio del wrapper, quindi il wrapper può riscattare
la prova dello staff e l'handler rispondere comunque 401: quella prova è consumata,
e un nuovo tentativo con una prova nuova che soddisfa la regola avvia
l'impersonificazione. Il controllo di accesso viene prima del controllo
dell'esca. L'indirizzo del membro dello staff viene valutato all'avvio, al refresh
e a ogni controllo di garanzia di un endpoint `AllowImpersonation()`.

### Personal access token

Le credenziali API sono escluse dalla valutazione: `CredentialNetworkPolicy`
resta il loro controllo di rete. Un controllo unisce i due in
`CredentialService.IssueAsync`, per un token il cui proprietario è un utente. Una
regola dell'host copre il proprietario quando il suo esito è `Deny`, i suoi punti
includono `Login`, `Refresh` o `StepUp`, la sua condizione di zona è `OutsideAll`
o `OutsideZone`, e i suoi `SubjectRoles` sono vuoti o si intersecano con i ruoli
del proprietario. Le regole che rifiutano dentro una zona non contano. Per un
proprietario coperto, `CredentialNetworkMode.Unrestricted` viene rifiutato, così
come un `AllowList` che contiene una rete fuori dalle zone dell'host che le regole
coprenti ammettono (inclusi `0.0.0.0/0` e `::/0`). Entrambi lanciano
`Credentials.InvalidNetworkPolicy`, quindi il tuo prodotto chiede un `AllowList`
dentro le reti dell'ufficio. Un proprietario la cui autorità non è
`InteractiveSessionOptions.Authority`, il cui `SubjectId` non è un GUID, o i cui
fatti sul principal sono null, viene rifiutato allo stesso modo, ma solo finché
una regola dell'host potrebbe coprire qualche proprietario. I proprietari di
workload non vengono mai controllati. I token emessi prima che la regola esistesse
continuano a funzionare finché non scadono o vengono revocati. I token non vengono
mai controllati rispetto a blocchi o condizioni sul paese, né all'emissione né
all'uso. La copertura legge solo le regole dell'host: le zone e le regole dei
tenant non vincolano mai un personal access token.

Le richieste MCP sono autorizzate dall'autenticazione e dalla policy dell'host,
quindi le regole di accesso non vengono mai eseguite su di esse (vedi [MCP](doc:mcp)).
Un host che lì ammette credenziali API di Tasselli ottiene la loro policy di rete
e il rifiuto qui sopra. Un host che ammette altri token applica il proprio
controllo di rete.

## Amministra la policy via HTTP

`MapTasselliAccess(prefix = "/auth/identity")` mappa le route di amministrazione.
Richiede `AddTasselliIdentity`, `AddTasselliAccess` e un `IAccessPolicyStore`, e
lancia un'eccezione al mapping senza `AuthorizeHostAdmin` e, con
`AllowTenantZones`, senza `AuthorizeTenantAdmin`. Tasselli non decide chi
amministra un tenant o l'host, quindi chiama i tuoi predicati:

```csharp
access.AuthorizeTenantAdmin = (http, tenantId, ct) =>
    tenants.IsAdminAsync(http.User, tenantId, ct);
access.AuthorizeHostAdmin = (http, ct) =>
    ValueTask.FromResult(http.User.IsInRole("security-admin"));
```

Ogni route richiede una sessione, un'autenticazione MultiFactor non più vecchia di
5 minuti, ed è rifiutata in impersonificazione con 409 `Impersonation.ActorRefused`
e `ImpersonationActions.AccessAdministration` (`tasselli.access-administration`).
Le risposte sono un `ResultEnvelope` con `Cache-Control: no-store` sotto la policy
CORS dell'identità, che ora ammette `PUT`.

| Route | Body | Richiede |
| --- | --- | --- |
| `GET /access/zones?tenantId=` | | `AuthorizeTenantAdmin` |
| `PUT /access/zones/{id}?tenantId=` | `{ displayName, networks, kind }`, `kind` è `zone` (predefinito) o `deny` | `AuthorizeTenantAdmin`; non mappata con un `IAccessZoneSource` |
| `DELETE /access/zones/{id}?tenantId=` | | come sopra; rifiutata finché una regola referenzia la zona |
| `GET /access/rules?tenantId=` | Le regole del tenant; le righe riservate non compaiono mai | `AuthorizeTenantAdmin` |
| `GET`, `PUT`, `DELETE /access/rules/{id}?tenantId=` | `{ points, outcome, zone, zoneId, subjectRoles, tenantRoles, methods, stepUpMaximumAgeSeconds }` | `AuthorizeTenantAdmin` |
| `GET`, `PUT /access/countries?tenantId=` | `{ denyCountries, allowOnlyCountries }` | `AuthorizeTenantAdmin` |
| `GET /access/blocks`, `PUT`, `DELETE /access/blocks/{id}` | `{ networks, reason, expiresAt }` oppure `{ networks, reason, permanent: true }` | `AuthorizeHostAdmin` |
| `POST /access/zones/test` (con o senza `?tenantId=`) | `{ address }` | `AuthorizeTenantAdmin` con un tenant, `AuthorizeHostAdmin` senza |

Le route dei tenant vengono mappate solo con `AllowTenantZones`. La route di test
delle zone viene mappata solo quando è registrato un
`IAuthenticationAttemptLimiter`.

- **Controllo di amministratore del tenant.** Una route del tenant chiama
  `AuthorizeTenantAdmin` prima di leggere o scrivere qualsiasi cosa. Un chiamante
  rifiutato e un tenant sconosciuto ricevono la stessa risposta 403
  `Authentication.AccessDenied`. Un `tenantId` mancante, vuoto, ripetuto o
  malformato risponde 400 `Authentication.InvalidInput` prima che venga letta
  qualsiasi policy.
- **La via di fuga dell'amministratore dell'host.** Sulle route dei tenant, un
  chiamante che `AuthorizeHostAdmin` ammette a sua volta è vincolato alle sole
  regole di accesso dell'host, quindi una regola del tenant non può mai escludere
  l'host dalle route che la rimuovono. Anche le route dell'host (quelle dei blocchi
  e la prova delle zone senza `tenantId`) vincolano un amministratore dell'host alle
  sole regole dell'host, quindi lì una regola del tenant del contesto selezionato
  non si applica mai. Un chiamante che è solo amministratore del
  tenant resta vincolato alle regole `TenantEntry` e `StepUp` del tenant. Un
  tenant che aggiunge una regola `Deny` per ogni punto esclude i propri
  amministratori, e l'host può rimuoverla.
- **Validazione.** Gli errori di input rispondono 400
  `Authentication.InvalidNetworkZone` o `Authentication.InvalidAccessRule`, mai
  500. Gli id di regole e zone sono `[a-z0-9-]` in minuscolo. Una regola nomina le
  zone come `t:{tenantId}:{id}` per quelle proprie del tenant e come id semplice
  per una zona dell'host `TenantReferable`. Punti, esiti, condizioni di zona e
  metodi sono nomi (`"stepUp"`, `"requireMultiFactor"`) in sole lettere ASCII.
- **Scritture.** Ogni scrittura prende una riga di claim, valida l'intero
  risultato memorizzato, scrive le righe e l'evento di audit in un'unica
  transazione e registra come autore il soggetto con la sessione attiva. Uno store
  che non si riesce a leggere risponde 503 `Authentication.AccessPolicyUnavailable`.
  Un altro nodo si allinea entro il suo refresh di 30 secondi.
- **La route di test delle zone** riporta quali zone e regole corrispondono a un
  indirizzo, mai l'indirizzo stesso, dalla policy come memorizzata ora. Con un
  tenant riporta le zone e le regole di quel tenant e le zone dell'host
  `TenantReferable` per id. Senza, riporta le zone dell'host, le regole dell'host
  e il blocco corrispondente. Concede `ZoneTestLimit` per soggetto con sessione
  attiva (30 al minuto per impostazione predefinita, un unico budget per ogni
  `tenantId`) e risponde 429 `Authentication.AttemptsExceeded` oltre il limite. Un
  indirizzo non valido consuma anch'esso un tentativo, quindi la route non può
  scandagliare lo spazio degli indirizzi.

Le zone dell'host, le regole dell'host, i blocchi fissi e gli elenchi
di paesi dell'host sono solo opzioni e non sono modificabili via HTTP. I blocchi
runtime sono l'unica scrittura con ambito host.

## Leggi la zona da un client

Quando l'accesso è registrato, `GET /state` ottiene un membro `access`, impostato
dalla route di identità a partire dall'indirizzo della richiesta e omesso
altrimenti:

```json
"access": {
  "zone": { "id": "main-office", "displayName": "Main office" },
  "reason": null
}
```

`zone` è null fuori da ogni zona dell'host, per un indirizzo sconosciuto, e quando
non ci si può fidare del gate per la richiesta; `/state` non risponde mai 503 per
questo e non viene contata né sottoposta ad audit come decisione. Nessuna rete
viene mai trasmessa. `reason` è null a meno che tu non legga
`GET /state?tenantId=` e la policy rifiuti l'ingresso di questa sessione in quel
tenant: allora è `outsideZone`, `unknownAddress`, `rule` o `country`. I blocchi
sono solo dell'host e non si applicano mai all'ingresso nel tenant. È l'unico
punto in cui un motivo raggiunge un client: ogni risposta di rifiuto, prima o dopo
che esista una sessione, porta il suo codice e nessun motivo. Nessun nome di zona
compare prima che la sessione esista, quindi un chiamante non autenticato non
impara nulla su quale regola corrisponda al suo indirizzo. Vedi
[leggi lo stato di autenticazione](doc:identity-http#read-the-authentication-state).

## Audit

Gli eventi di accesso sono righe `authentication_audit` con una riga di dettaglio
in `authentication_audit_access`: il tipo di evento, il punto di accesso,
l'esito, il motivo, gli id di regola, zona, tenant e blocco, un paese, i limiti
orari e i conteggi di una riga oraria di rifiuti, e il JSON canonico di una
modifica. Entra nell'hash di catena dell'evento con un proprio tag, solo quando
esiste, quindi gli hash e le esportazioni sigillati prima della 0.34.0 non
cambiano (vedi [la traccia di audit](doc:audit-trail)).

| Codice | Scritto quando |
| --- | --- |
| `Authentication.AccessEvaluated` | Una decisione di login, refresh, verifica rafforzata o ingresso nel tenant che non è `Allow`; e le righe orarie di rifiuti |
| `Authentication.NetworkZoneChanged`, `Authentication.AccessRuleChanged` | Si scrive una zona, una regola o un elenco di paesi; l'attore, il tenant o l'host, i valori vecchi e nuovi per intero |
| `Authentication.SourceBlockAdded`, `Authentication.SourceBlockRemoved` | Un blocco runtime viene scritto o rimosso; autore, motivo, reti e scadenza |
| `Authentication.StandingBlocksSnapshot` | All'avvio e ogni 24 ore; conteggio, tempo di costruzione in millisecondi e hash dell'elenco |

Un semplice `Allow` non viene mai sottoposto ad audit, e le metriche contano ogni
decisione.

**Righe limitate.** Una decisione che non è `Allow` e non rifiuta nulla (al
refresh un fattore dell'host o del tenant che la sessione soddisfa, o un fattore
dell'host che una sessione con restrizioni SetupRequired deve ancora
soddisfare; a un controllo di verifica rafforzata o a un ingresso nel tenant un
fattore che il login stesso della sessione soddisfa, senza prove in gioco) viene
scritta al massimo una volta per punto di accesso, sessione, tenant ed esito per
ora di orologio. Il limite vive in memoria su ogni nodo, quindi una riga di questo
tipo non nasconde mai un rifiuto. Rifiuti, revoche, contesti azzerati e un esito su
fattore soddisfatto solo con una prova vengono sempre scritti. Una riga che non si
riesce a scrivere per una decisione che lascia proseguire la richiesta risponde 503
prima che qualcosa venga riscattato, emesso o memorizzato. Un rifiuto viene
comunque risposto come rifiuto.

**Righe delle ore di rifiuto.** Un blocco o un rifiuto del paese dell'host su una
route senza sessione non ha soggetto. Ogni nodo li conta in memoria per blocco o
paese e ora, e il suo servizio ospitato scrive una riga `AccessEvaluated` per
blocco o paese quando l'ora si chiude, e svuota l'ora aperta quando l'host si
ferma (l'istante dello svuotamento è la fine dell'ora). La riga non viene mai
aggiornata, come richiede la catena di hash. Ha una chiave di account e una chiave
di attore null, nessuna riga del contesto di accesso, e produce l'hash solo
dell'id del blocco o del paese, dei limiti orari, del conteggio dei colpi e di un
conteggio di overflow. Le partizioni di origine vanno nella tabella laterale
`authentication_audit_access_sources`, fuori dall'hash:

- Vengono scritte solo quando `AccessContextOptions.CaptureIpAddress` è attivo
  (disattivato per impostazione predefinita), protette con il data protector del
  contesto di accesso, ed eliminate dopo il più breve tra 30 giorni e
  `AccessContextOptions.Retention`.
- La riga conserva le 10 partizioni con più colpi. Una chiave conta al massimo
  1.000 partizioni all'ora e un nodo al massimo 100.000, e i colpi di ulteriori
  partizioni aumentano solo il conteggio di overflow.
- Una corrispondenza con un blocco fisso riporta l'id di blocco
  `standing`.
- Un nodo che si ferma senza `StopAsync` perde dall'audit la sua ora aperta. Le
  metriche la hanno comunque. Una riga la cui scrittura fallisce viene ritentata al
  minuto successivo; dopo tre svuotamenti falliti viene scartata e contata.

Vedi [la traccia di audit](doc:audit-trail) per l'SQL dei grant delle quattro
tabelle.

## Segnali e metriche

Tasselli scrive questi segnali di rilevamento tramite `ISecuritySignalWriter`. Il
prefisso `tasselli.` è riservato, quindi un prodotto non può falsificarli. Il
dispatcher deduplica per regola, chiave di posizionamento e ora, quindi un blocco
o un paese dà un solo alert all'ora, e il conteggio di aggiornamenti dell'alert
conta segnali, non colpi.

| Regola | Gravità | Sollevato quando |
| --- | --- | --- |
| `tasselli.access.deny` | Medium | Un `Deny` della policy ha seguito un fattore valido |
| `tasselli.access.zone.widened` | High | Una modifica a una zona aggiunge più di un IPv4 `/24` o di un IPv6 `/48`, o usa `AllowWideZones` |
| `tasselli.access.address.unknown` | High | Più del 5% delle richieste non aveva indirizzo in 10 minuti (con `BffAuthenticated` contano solo le richieste il cui peer è in `BffPeers`, almeno 20 richieste) |
| `tasselli.access.address.dominant` | High | Un indirizzo fuori da ogni zona dell'host e da `BffPeers` porta più della metà dei soggetti distinti in 10 minuti, con almeno 20 soggetti: un proxy che riduce ogni client al proprio indirizzo |
| `tasselli.access.block.hit` | Low | La prima corrispondenza di un blocco in un'ora; `PlacementKey` `b:{id}`, nessuna partizione di origine |
| `tasselli.access.block.standing` | Low | Ogni giorno: conteggio e hash dell'elenco dei blocchi fissi |
| `tasselli.access.block.permanent` | Low | Ogni settimana: gli id dei blocchi runtime permanenti, da rivedere |
| `tasselli.access.country.denied` | Low | Il primo rifiuto di un paese e livello in un'ora; `PlacementKey` `country:{code or unknown or unresolved}:{host or tenant id}` |
| `tasselli.access.gate.late` | Medium | Il gate è stato eseguito dopo il routing, l'autenticazione o una risposta già iniziata, oppure ha incontrato `X-Original-For`; una volta per processo |
| `tasselli.access.gate.missing` | High | Un punto di valutazione non ha visto alcun gate; una volta per processo |
| `tasselli.access.zone.dangling` | High | Una regola del tenant referenzia una zona che non si risolve più; una volta per tenant e per ora |

Un NAT d'ufficio dentro una zona dell'host, e i peer del BFF, non contano mai per
`address.dominant`. Le finestre di 10 minuti delle due regole sugli indirizzi
vivono in memoria su ogni nodo, e il `Detail` di un segnale non porta alcun elenco
di reti né segreti.

Il meter `Tasselli.Authentication` aggiunge:

| Strumento | Tag | Conta |
| --- | --- | --- |
| `tasselli.access.decisions` | `point`, `outcome`, `reason` | Ogni decisione che un punto chiede. `point` è `login`, `refresh`, `tenant_entry`, `step_up` o `anonymous`; `outcome` è `allow`, `require_multi_factor`, `require_fresh_step_up`, `deny` o `unavailable`; `reason` è `none`, `outside_zone`, `unknown_address`, `rule`, `block` o `country` |
| `tasselli.access.unknown_address` | `bff_peer` | Richieste che il gate ha lasciato senza indirizzo |
| `tasselli.access.zone_store.errors` | nessuno | Letture fallite dello store delle zone o della sorgente delle zone |
| `tasselli.access.block.hits` | `block` | Decisioni che un blocco ha rifiutato; `standing` per ogni blocco fisso |
| `tasselli.access.country.denials` | `country` | Rifiuti per paese, per codice, `unknown` o `unresolved` |
| `tasselli.access.country.unknown` | `result` (`unknown` o `unresolved`) | Decisioni sul paese senza un paese noto, così un resolver che fallisce è visibile |
| `tasselli.access.audit.errors` | `operation` | Scritture di audit degli accessi fallite: `refused_hours`, `sources`, `standing_snapshot`, `references`, `purge`, `prune`, `permanent` per il lavoro ospitato, e `access_evaluated` per i punti refresh ed elevate |
| `tasselli.access.refusals.dropped` | `reason` | Conteggi orari di rifiuti non conservati: `keys` (il limite di chiavi del nodo), `pending` (righe chiuse tenute per un nuovo tentativo oltre il loro limite) e `attempts` (una riga che ha fallito tre svuotamenti) |

Nessun tag porta un soggetto, un indirizzo, una rete o il testo di una regola.
Imposta un alert su un `tasselli.access.audit.errors` o un
`tasselli.access.refusals.dropped` in crescita: un rifiuto che non si riesce a
sottoporre ad audit è la lacuna che un attaccante sfrutterebbe. Vedi anche
[segnali e metriche della conferma delle azioni](doc:action-confirmation#signals-and-metrics)
e [rilevamento](doc:intrusion-detection).

## Controlli all'avvio

`AddTasselliAccess` valida all'avvio e fallisce, indicando il problema, quando:

- `AddressSource` è `Undeclared`.
- `BffAuthenticated` non ha `BffPeers`, o le sue opzioni BFF non attivano
  l'inoltro o non sono valide.
- `SocketPeer` incontra opzioni di inoltro del BFF.
- `ASPNETCORE_FORWARDEDHEADERS_ENABLED` è attivo.
- `InfrastructureNetworks` o `BffPeers` contiene una rete più ampia di IPv4 `/8` o
  IPv6 `/32`.
- La policy non è valida: zone, regole, blocchi fissi o elenchi di
  paesi.
- Non è registrato alcun `IAccessPolicyStore`.
- Un elenco di paesi non ha un `ICountryResolver`.
- `AllowTenantZones` non ha un `IAccessTenantSnapshots`.
- Un filtro marcato `IRequestCorrelationStartupFilter` è registrato dopo
  `AddTasselliAccess`, quindi la correlazione verrebbe eseguita dentro il gate.
  Registra prima la correlazione, o posiziona tu il gate.
- Il `CredentialService` registrato non ha copertura dell'accesso, per esempio
  perché `AddTasselliAccess` è stato eseguito prima di `AddTasselliCredentials`.
- Lo store registrato scrive l'audit degli accessi tramite un contesto che non
  mappa `AuthenticationAuditAccessConfiguration`.
- Una regola dell'host nel punto `Login` nomina `SubjectRoles` senza
  `AddTasselliIdentity`.

`AddTasselliAccessStore<TContext>` fallisce quando `TContext` non mappa le tabelle
qui sopra, quando i contesti della catena di accesso non hanno la mappatura del
dettaglio, quando la cattura degli IP è attiva e la tabella delle sorgenti non è
mappata, e senza `AddTasselliAccess`. `MapTasselliAccess` lancia un'eccezione senza
`AddTasselliIdentity`, `AddTasselliAccess`, un `IAccessPolicyStore`,
`AuthorizeHostAdmin` o, con `AllowTenantZones`, `AuthorizeTenantAdmin`. Due
delegate di tenant su un endpoint, o un delegate di tenant senza
`AddTasselliIdentity`, fanno fallire la costruzione dell'endpoint.

Alcune condizioni vengono scritte nel log a runtime invece di far fallire
l'avvio:

- Un blocco runtime che si sovrappone a una zona dell'host, a un peer del BFF o a
  una rete di infrastruttura viene scritto nel log come errore una volta per id
  di blocco quando il refresh lo legge, e l'intero elenco runtime viene rifiutato.
  L'elenco precedente resta, e dopo 5 minuti le route senza sessione rispondono
  503. Elimina il blocco o cambia le sue reti.
- Una regola del tenant che nomina una zona dell'host scomparsa o non
  `TenantReferable` viene scritta nel log come avviso, e quel tenant risponde 503.
- Uno store registrato senza lo store ospitato di `AddTasselliAccessStore` scrive
  un avviso nel log: non vengono scritte righe orarie, snapshot dei blocchi di
  configurazione né pulizie.

## Persistenza e cancellazione

| Tabella | Contiene |
| --- | --- |
| `authentication_network_zones` | Zone dei tenant (kind `zone`), zone di rifiuto dei tenant (`deny`) e blocchi runtime (`block`, id di tenant vuoto, id di blocco semplice, motivo, chiave dell'autore, scadenza, flag permanente), con una versione e l'ora di aggiornamento in tick UTC |
| `authentication_access_rules` | Regole dei tenant, e righe riservate il cui id contiene `:`, cosa che un id di regola non può: gli elenchi di paesi (`:countries`), l'ultimo hash della sorgente delle zone sottoposto ad audit (`:source-hash`) e i claim di scrittura (`:lock`, `:blocks`). Le righe riservate non sono regole: `GET /access/rules` non le elenca mai e non contano per il limite di 32 regole |
| `authentication_audit_access` | Una riga di dettaglio per ogni evento di audit degli accessi, con chiave l'id della riga di audit |
| `authentication_audit_access_sources` | Le partizioni di origine delle righe orarie di rifiuti: id della riga di audit, payload protetto, scadenza. Fuori dall'hash |

Le zone dell'host, le regole dell'host, i blocchi fissi e gli elenchi
di paesi dell'host non vengono persistiti. Tasselli non include migrazioni, quindi
genera la tua dopo aver mappato le quattro tabelle. Le tabelle esistenti non
cambiano. Per aggiornare, mappa le tabelle, genera la migrazione e distribuiscila
con il nuovo codice. Finché le tabelle non esistono, la lettura dei blocchi runtime
fallisce e, dopo 5 minuti, le route senza sessione rispondono 503.

La cancellazione di un soggetto elimina le righe del limite di test delle zone
(`access.zone-test.subject`), imposta a null la chiave dell'autore di un blocco
runtime quando il suo autore è il soggetto cancellato, e conserva le righe di
audit e di dettaglio, come fa per ogni tabella di audit. Vedi
[cancellazione di un soggetto](doc:subject-erasure#what-happens-to-each-table).

## Gestiscilo in esercizio

- **Il lavoro ospitato.** `AddTasselliAccess` registra due servizi ospitati. Uno
  carica i blocchi runtime all'avvio e ogni 30 secondi, e mantiene l'elenco
  precedente quando una lettura fallisce. L'altro, con un tick di un minuto,
  scrive le righe orarie di rifiuti, lo snapshot giornaliero dei blocchi di
  configurazione e l'elenco settimanale dei permanenti, elimina i blocchi runtime
  30 giorni dopo la scadenza, pota le righe laterali scadute e solleva i segnali
  su indirizzi, blocchi e paesi. Ciascuno attende una chiamata al database
  all'avvio: la prima lettura dei blocchi e la scrittura dello snapshot dei blocchi
  di configurazione, e una lettura o scrittura fallita non fa mai fallire
  l'avvio. Tutto il resto attende il primo tick. Un database che si blocca
  ritarda quindi l'avvio solo di quelle due chiamate, fino al tuo timeout dei
  comandi e al timeout di avvio dell'host.
- **Un primo caricamento dei blocchi che non riesce mai** rende non disponibile la
  ricerca dei blocchi 5 minuti dopo l'avvio, quindi le route senza sessione
  rispondono 503 invece di funzionare senza blocchi.
- **La tolleranza di ampliamento è per scrittura.** `tasselli.access.zone.widened`
  confronta una modifica con le reti precedenti della zona e tollera fino a un
  IPv4 `/24` o un IPv6 `/48` di spazio aggiunto. Un amministratore che fa crescere
  una zona di un `/24` alla volta non solleva nulla. Rivedi le righe
  `NetworkZoneChanged`, che contengono i valori vecchi e nuovi per intero.
- **Rimuovere una zona di rifiuto non solleva alcun segnale,** e nemmeno
  modificarla, perché aggiunge solo passaggi in più. L'audit ha la modifica.
- **Una sessione da codice di recupero non può sostituire dall'esterno un fattore
  perso** con una regola sui fattori. La rimozione di un fattore e la
  rigenerazione dei codici di recupero rispettano la soglia, che chiede
  MultiFactor, e una sessione avviata con un codice di recupero ha garanzia
  Recovery. Una persona che ha perso ogni fattore accede con un codice di recupero
  da dentro una zona, oppure ottiene un reset dallo staff. Un soggetto senza
  fattore può comunque registrare un primo fattore da qualsiasi luogo.
- **Le route che solo accettano sono punti di verifica rafforzata.** Le route di
  registrazione dei fattori, di rimozione dei fattori e dei codici di recupero
  dichiarano il solo `AcceptTasselliStepUp`, quindi sono anch'esse punti
  `StepUp`. In una sessione di impersonificazione un `Deny` dello staff risponde
  403 prima del 409 `Impersonation.ActorRefused`.
- **Più nodi.** I contatori dei blocchi, il limite dell'audit degli accessi e le
  finestre sugli indirizzi sono per nodo. Un host con più nodi scrive una riga
  oraria di rifiuti per nodo e per ora, e le modifiche a zone e blocchi
  impiegano fino a 30 secondi a raggiungere gli altri nodi.
- **Un tenant che si esclude da solo.** L'amministratore dell'host rimuove la
  regola tramite la stessa route, vincolato alle sole regole dell'host.
- **Scarta il volume al bordo della rete.** Il controllo dei blocchi del gate è
  un'ultima linea. Per elenchi grandi preferisci il tuo WAF o CDN.

## Limiti e rischi residui

- Un indirizzo IP non è un'identità. Una zona è un'asserzione di un
  amministratore, e un NAT condiviso o l'uscita di una VPN dentro una zona ammette
  chiunque ci sia dietro. I limiti di ampiezza riducono il problema e non lo
  eliminano.
- Non c'è alcun controllo dell'indirizzo a ogni richiesta. Una sessione il cui
  login ha presentato un fattore valido continua a funzionare fuori dalla zona
  finché non scade o non viene revocata, a meno che una regola `Deny` non copra
  `Refresh`.
- I client nativi che raggiungono l'API tramite un load balancer senza BFF sono
  fuori da ogni zona.
- Un gate che posizioni a mano viene controllato alla prima richiesta, non
  all'avvio.
- Le route senza sessione dipendono dallo store dei blocchi: dopo 5 minuti senza
  di esso rispondono 503.
- I blocchi fissi cambiano solo con un deploy.
- Un ticket che la conferma delle azioni ha emesso non viene controllato rispetto
  alla zona quando viene usato, entro il suo `TicketLifetime`.
- Il `/login` della sessione giudica la prova dopo che lo store delle sessioni ha
  avviato la sessione, e la revoca a un rifiuto prima di qualsiasi hook di login,
  quindi un login rifiutato può aver già espulso la sessione più vecchia del
  soggetto a `MaximumSessions`.
- I blocchi non vengono controllati nei punti `StepUp` e `TenantEntry`: una
  sessione che esiste quando un blocco viene aggiunto continua a funzionare sugli
  endpoint protetti fino al refresh successivo o finché il suo access token non
  scade.
- Un `Deny` di zona per un soggetto senza fattore risponde come una password
  errata, quindi un utente con la password giusta che viene rifiutato per la rete
  vede un messaggio di password errata e può reimpostare una password che era
  corretta.
- Dove un endpoint non passa alcun tenant, le regole `StepUp` di un tenant
  seguono il contesto selezionato della sessione, che l'utente controlla.
- I contatori delle richieste bloccate e i segnali sugli indirizzi sono per nodo.
- Le condizioni sul paese sono un filtro: una VPN o un proxy le aggira.
- Gli allentamenti, un secondo fattore ricordato e una verifica rafforzata più
  lunga dentro una zona, non fanno parte della 0.34.0.

## Controlli di integrazione

1. `AddressSource` è dichiarato, e `BffPeers` elenca i peer di socket del tuo BFF.
2. `ASPNETCORE_FORWARDEDHEADERS_ENABLED` è disattivato, e il BFF elimina un
   `X-Original-For` del client.
3. Una richiesta da fuori da ogni zona corrisponde a `OutsideAll`: inviane una
   senza prova del BFF e conferma che la regola si applica.
4. Un blocco runtime scritto via HTTP rifiuta la richiesta successiva da
   quell'indirizzo sul nodo che ha ricevuto la scrittura, e sugli altri nodi
   entro 30 secondi.
5. Una richiesta bloccata a `/login/browser/password` risponde con lo stesso body e
   quasi nello stesso tempo di una password errata.
6. `POST /access/zones/test` riporta la zona che ti aspetti per un indirizzo al
   suo interno.
7. `tasselli.access.decisions` conta una decisione per ogni punto su cui fai
   affidamento, e `tasselli.access.audit.errors` resta a zero.
8. La catena di accesso, se ne usi una, si verifica dopo la prima riga
   `AccessEvaluated`.
