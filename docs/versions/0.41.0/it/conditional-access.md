# Controlla l'accesso per zona di rete, blocco di origine e paese

Indichi le reti di cui ti fidi, come un ufficio o
l'uscita di una VPN, e scrivi regole che aggiungono passaggi in più in base a
dove arriva la richiesta: un secondo fattore, una nuova verifica rafforzata o un
rifiuto. Puoi anche bloccare una sorgente che sta indovinando password e
rifiutare interi paesi. La policy viene eseguita a login, refresh della sessione,
ingresso nel tenant e verifica rafforzata. Un'opzione, disattivata per
impostazione predefinita,
[controlla anche ogni richiesta](/tasselli-dotnet/0.41.0/en/conditional-access#check-every-request) di una
sessione. Le regole
aggiungono solo passaggi in più: una regola non permette mai a una richiesta di
saltare un fattore che altrimenti verrebbe presentato. Due opzioni separate, ognuna
dietro una conferma esplicita e disattivata per impostazione predefinita, possono
attenuare un passaggio di proposito: un secondo fattore ricordato e una verifica
rafforzata più lunga dentro una zona (vedi
[attenua un passaggio di proposito](/tasselli-dotnet/0.41.0/en/conditional-access#relax-a-step-on-purpose)).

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
- **Attenuazione:** un'opzione, mai una regola, che permette a un dispositivo
  ricordato di saltare il secondo fattore o a una verifica rafforzata di usare
  un'autenticazione più vecchia dentro una zona. Nulla cambia finché non la
  imposti.
- **Gate:** un middleware che risolve una volta per richiesta l'indirizzo del
  client e la decisione sul blocco. Il gate non rifiuta nulla: ogni route legge la
  decisione e risponde nella propria forma.

Un indirizzo IP non è un'identità e arriva a Tasselli di seconda mano, tramite il
tuo proxy o BFF. Perciò un indirizzo mancante o non attendibile è fuori da ogni
zona, e le regole di accesso non rendono mai un login più debole di quanto è oggi.
Vedi [limiti e rischi residui](/tasselli-dotnet/0.41.0/en/conditional-access#limits-and-residual-risks).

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
using Tasselli.Kernel.AspNetCore;

builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString));
builder.Services.AddScoped(provider =>
    provider.GetRequiredService<IDbContextFactory<AppDbContext>>()
        .CreateDbContext());

builder.Services.AddTasselliAccess(access =>
{
    access.AddressSource = ClientAddressSource.BffAuthenticated;
    access.BffPeers = ["10.20.0.0/24"];
    // The BFF proves the visitor address with this secret (32 to 4096 characters).
    access.BffClientIp = new BffClientIpOptions
    {
        TrustBffClientIpHeader = true,
        BffClientIpSecret = builder.Configuration["Network:BffClientIpSecret"],
    };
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
app.MapTasselliAccess(); // the admin routes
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
  disattivato. Nella sessione con restrizioni basta la password per registrare il
  primo fattore, anche da fuori ufficio. Con `Mfa.RestrictSetupRequiredSessions`
  disattivato, e l'MFA non richiesta da `Mfa.Required` o da un ruolo, una persona
  senza fattore accede solo dall'ufficio, e registra il fattore da quella sessione.
  L'impostazione decide sui login: una sessione già aperta può registrarlo da
  ovunque venga usata.
- Un utente con il ruolo `admin` viene rifiutato fuori dall'ufficio, al login e
  alla verifica rafforzata. Al login il rifiuto arriva dopo il secondo fattore, o
  sembra una password errata per un utente che non ne ha uno.
- Una richiesta da `198.51.100.0/24` viene rifiutata su ogni route di identità
  senza sessione prima che venga letta qualsiasi credenziale o account, con la
  risposta che quella route dà a una credenziale errata. Al refresh riceve 401
  `Authentication.InvalidSession` senza che il suo token venga letto, e non viene
  revocato nulla.

`AddTasselliAccess` fallisce all'avvio se non dichiari la sorgente dell'indirizzo
e non registri un `IAccessPolicyStore`. Vedi [controlli all'avvio](/tasselli-dotnet/0.41.0/en/conditional-access#start-checks).
Sostituisce anche la registrazione di `CredentialService` fatta da
`AddTasselliCredentials` con una factory che passa la copertura dell'accesso,
quindi i personal access token vengono controllati all'emissione (vedi
[personal access token](/tasselli-dotnet/0.41.0/en/conditional-access#personal-access-tokens)).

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
// When the access context captures IP addresses (CaptureIpAddress), also:
modelBuilder.ApplyConfiguration(new AuthenticationAuditAccessSourceConfiguration("security"));
// With the access chain on, also:
modelBuilder.ApplyTasselliAccessChainTables("security");
// Only with RememberedFactor, also:
modelBuilder.ApplyConfiguration(new RememberedFactorConfiguration("security"));
modelBuilder.ApplyConfiguration(new AuthenticationAccountConfiguration("security"));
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
`authentication_audit_access_sources`. Con `RememberedFactor` ne aggiunge una
quinta, `authentication_remembered_factors`. Vedi
[persistenza e cancellazione](/tasselli-dotnet/0.41.0/en/conditional-access#persistence-and-erasure).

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
successivo, o finché il suo access token non scade. Con `EvaluateEveryRequest` un
blocco rifiuta anche la richiesta successiva della sessione (vedi
[controlla ogni richiesta](/tasselli-dotnet/0.41.0/en/conditional-access#check-every-request)).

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
`AuthorizeHostAdmin` ammette (vedi [amministra la policy](/tasselli-dotnet/0.41.0/en/conditional-access#administer-the-policy-over-http)):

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
  errata o a un account sconosciuto (vedi [route senza sessione](/tasselli-dotnet/0.41.0/en/conditional-access#routes-without-a-session)).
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
- **Adesione alle attenuazioni.** Con `AllowTenantRelaxation` un tenant può anche
  accettare le attenuazioni dell'host per le proprie sessioni. Non può mai crearne
  una né nominare una zona per essa. Vedi
  [lascia che un tenant accetti le attenuazioni](/tasselli-dotnet/0.41.0/en/conditional-access#let-a-tenant-accept-the-relaxations).
- **Gli elenchi dei tenant sono in cache per tenant per 30 secondi.** Una
  scrittura tramite lo store vale subito sul nodo che l'ha ricevuta, dopo il suo
  commit; gli altri nodi si allineano entro i 30 secondi. Finché una sorgente di
  zone fallisce, resta in vigore l'ultimo snapshot valido come sopra, senza la
  scrittura. Un errore di lettura dello store fa fallire subito quel tenant in
  modo chiuso.
- **Sollevare un segnale.** Una modifica a una zona di ammissione che aggiunge più
  di un IPv4 `/24` o di un IPv6 `/48`, o che introduce una rete più ampia del
  minimo predefinito (solo `AllowWideZones` ne ammette una), solleva
  `tasselli.access.zone.widened`. Vedi [gestiscilo in esercizio](/tasselli-dotnet/0.41.0/en/conditional-access#operate-it)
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
richieste del prodotto non risolvono mai un paese, a meno che
`EvaluateEveryRequest` non sia attivo. Mette i risultati in cache per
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

## Attenua un passaggio di proposito

Le regole non attenuano mai nulla. Lo fanno due opzioni, e una terza permette a un
tenant di accettarle. Un host che non ne imposta nessuna si comporta come
descritto nelle sezioni precedenti: non compaiono nuove tabelle, route, header,
cookie, membri di `/state` né errori all'avvio. Gli input facoltativi del login
`rememberFactor` e `useRememberedFactor` vi sono accettati e ignorati.

| Opzione | Che cosa attenua | Richiede |
| --- | --- | --- |
| `RememberedFactor` | Il secondo fattore su un dispositivo che lo ha già provato, dentro una zona elencata | `AcknowledgeWeakerLogin = true` |
| `RememberedFactor.AnyNetwork` | Lo stesso, da qualsiasi indirizzo | `AcknowledgeAnyNetworkLogin = true` |
| `ZoneStepUp` | L'età che un controllo di verifica rafforzata accetta, dentro una zona elencata | `AcknowledgeWeakerStepUp = true` |
| `AllowTenantRelaxation` | Permette a un tenant di accettare le attenuazioni dell'host nelle proprie sessioni | `AllowTenantZones` |

Ogni conferma esplicita fa fallire l'avvio se manca. Questi limiti valgono per le
attenuazioni:

- **Solo zone dell'host.** Una zona che elenchi è un id semplice di zona
  dell'host. Una zona di tenant, un blocco, un id sconosciuto o un id ripetuto fa
  fallire l'avvio, quindi nessuna zona scritta da un tenant può sbloccare
  un'attenuazione.
- **Solo quando ogni decisione è `Allow`.** Qualsiasi altro esito, dell'host o di
  un tenant (anche di uno che ha accettato le attenuazioni), annulla
  l'attenuazione per quella richiesta: la sessione o il login contano come
  conterebbero senza di essa.
- **Mai in impersonificazione e mai per una sessione di recupero.** Serve
  l'`AccessPolicyEvaluator` integrato: con un tuo `IAccessPolicyEvaluator` nessuna
  attenuazione si applica, e `/state` non ne elenca mai una.
- **Con audit e conteggio.** Ogni uso scrive una riga di audit e muove
  `tasselli.access.relaxations`, e `GET /state` mostra che cosa si
  applicherebbe.

Disattivare `RememberedFactor` termina ogni sessione ricordata al suo refresh
successivo. Rimuovere `AddTasselliAccess` no: senza di esso nulla controlla una
sessione ricordata, che continua a funzionare come una sessione MultiFactor
completa fino alla sua scadenza assoluta, mai successiva a quella della sua
concessione. Disattiva `RememberedFactor` e lascia che le sessioni facciano il
refresh, oppure revoca tutte le sessioni, prima di rimuovere `AddTasselliAccess`.

### Più debole: salta il secondo fattore su un dispositivo ricordato dentro una zona

Con `RememberedFactor`, chi ha completato un TOTP o una passkey dentro una zona
elencata può chiedere a Tasselli di ricordare il dispositivo. Il login successivo
da quella zona su quel dispositivo finisce senza secondo fattore. Tasselli
conserva l'hash di un segreto casuale, e il dispositivo tiene il segreto.

```csharp
access.HostZones =
[
    new NetworkZone("main-office", "Main office", ["203.0.113.0/24"]),
];
access.RememberedFactor = new RememberedFactorOptions
{
    AcknowledgeWeakerLogin = true,
    Zones = ["main-office"],
    ExcludedRoles = ["admin"],
};
```

| Opzione | Regola |
| --- | --- |
| `AcknowledgeWeakerLogin` | Deve essere true |
| `Zones` | Id di zone dell'host; almeno una, salvo che `AnyNetwork` sia attivo |
| `AnyNetwork`, `AcknowledgeAnyNetworkLogin` | Vedi [qualsiasi rete](/tasselli-dotnet/0.41.0/en/conditional-access#weaker-skip-the-second-factor-on-a-remembered-device-on-any-network) |
| `Lifetime` | Da 1 ora a 30 giorni, 7 giorni per impostazione predefinita; al massimo `SessionMaximumAuthenticationAge`. Conta dal momento in cui il fattore è stato verificato e non scorre mai |
| `ExcludedRoles` | Fino a 50 ruoli del soggetto, da 1 a 128 caratteri ciascuno; un soggetto che ne ha uno non riceve mai una concessione, e una che possiede viene rifiutata |
| `MaximumPerSubject` | Da 1 a 20, 10 per impostazione predefinita; una concessione in più elimina la più vecchia ancora valida |

**Emissione.** Una concessione viene emessa quando valgono tutte queste
condizioni:

- il login ha completato un vero TOTP o una vera passkey; un codice di recupero
  non emette mai, e `rememberFactor` viene ignorato sulla route di recupero;
- ogni passaggio del login (primario e fattore) era dentro la stessa zona
  elencata, e l'esito di accesso combinato è `Allow`;
- il soggetto non ha ruoli esclusi e il login non è un'impersonificazione né un
  login Recovery;
- il client lo ha chiesto, con `rememberFactor: true` nella richiesta del secondo
  fattore TOTP o passkey.

Una [chiave del dispositivo](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor) non
emette né offre mai una concessione: `rememberFactor` sul suo completamento risponde 400
`Authentication.InvalidInput`. Una concessione non sostituisce nemmeno mai una chiave
richiesta. Quando la chiave è l'unico fattore negli `AllowedFactors` del soggetto per il
login, una concessione di un altro tipo viene rifiutata e registrata come
`Authentication.RememberedFactorRejected` con il motivo `policy`. Registrare o rimuovere
una chiave incrementa le versioni, quindi annulla le concessioni del soggetto come ogni
scrittura di un fattore. Anche
[un'approvazione con la chiave del dispositivo](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)
non emette né offre mai una concessione, e una concessione non ne sostituisce mai una
richiesta.

La risposta `secondFactorRequired` porta `rememberFactorOffered: true` e
`rememberFactorScope: "zone"` dopo un primario valido ogni volta che tutti i passi
fin lì sono stati dentro la stessa zona elencata, quindi mostra l'offerta allora.
L'offerta non dipende dall'esito dell'accesso né da `ExcludedRoles`, perché una
risposta data prima che esista una sessione non deve rivelare né l'uno né l'altro:
un login che una regola rifiuta dopo il fattore, e un soggetto con un ruolo
escluso, vedono la stessa offerta e non ricevono alcuna concessione. L'offerta non
è una promessa. Solo la risposta di accesso effettuato (il cookie, oppure
`rememberedFactor` sul profilo nativo) dice che una concessione è stata emessa. Una
concessione registra l'id della zona e un'impronta delle sue reti, quindi
modificare la zona la rende nulla.

**Dove va il segreto.** Il profilo browser riceve un cookie chiamato
`{CookiePrefix}rf` (`__Host-tasselli-rf` per impostazione predefinita):
`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, con un `Max-Age` pari a ciò che
resta della concessione. Il body non porta nulla. Il profilo nativo riceve
`rememberedFactor: { token, expiresAt }` nella risposta signed-in e conserva il
token accanto al suo refresh token. Il segreto si mostra una volta sola: una
risposta rigiocata non lo porta mai. Un BFF tiene il segreto in un cookie proprio
e lo rimanda nell'header `X-Tasselli-Remembered-Factor`.

**Uso.** Un login primario (password, riscatto del link via email, completamento
OIDC) legge il segreto dal cookie o dall'header, su qualsiasi profilo, e controlla
che la concessione:

1. esista per lo stesso account, non sia revocata né scaduta, e il suo fattore sia
   stato verificato non più di `SessionMaximumAuthenticationAge` fa;
2. abbia i `SecurityVersion` e `CredentialVersion` attuali dell'account, quindi un
   cambio o reset della password, la registrazione o la rimozione di un fattore e
   un reset dei fattori da parte dello staff la annullano; rinominare un fattore
   no;
3. sia legata a una zona ancora elencata con le stesse reti, e l'indirizzo della
   richiesta sia dentro quella zona (non solo dentro una zona qualsiasi);
4. incontri un esito `Allow` per questo login, il soggetto non abbia ora ruoli
   esclusi e abbia ancora il tipo di fattore;
5. non sia su un login Recovery.

Quando valgono tutte, il login finisce senza `secondFactorRequired`. Il cookie
viene letto sulla richiesta in cui puoi vederlo: per OIDC e per il link via email è
la richiesta di completamento o di riscatto dal tuo sito, non la callback da un
altro sito, perché un cookie `SameSite=Strict` non viaggia con una navigazione che
arriva da un altro sito. Una concessione che non soddisfa una condizione è come se
non fosse stata inviata: il normale secondo fattore, la stessa risposta, e una riga
`Authentication.RememberedFactorRejected` che indica il motivo (`expired`,
`version`, `outsideZone` o `policy`). Una concessione revocata, per esempio dopo
un'uscita da tutti i dispositivi, riceve `policy`, lo stesso motivo di un rifiuto
da parte di una regola, quindi la sola riga non distingue i due casi. Una
concessione presentata fuori dalla sua zona solleva anche
`tasselli.access.remembered.outside`. Un segreto che non corrisponde a nulla non
scrive nulla, e questo include una concessione eliminata al limite, la cui riga
viene cancellata. Un cookie e un header diversi tra loro, un
valore che non è di 43 caratteri URL-safe e un header ripetuto equivalgono tutti a
nessuna concessione, mai a un errore.

Un client che accede di nuovo dopo un `Authentication.MfaLoginRequired` ricevuto da
una sessione ricordata invia `useRememberedFactor: false` nel body del login
primario, altrimenti la stessa concessione lo ammetterebbe ancora. Il valore
predefinito è true.

**Che cos'è la sessione.** MultiFactor, con il metodo del fattore ricordato
(`totp` o `passkey`), quindi il vocabolario di `/state` non cambia. Il suo istante
di autenticazione è il più vecchio tra il tempo del primario e quello del fattore,
quindi un endpoint con un `maximumAge` esplicito, la gestione dei fattori e la
conferma di un'azione chiedono un fattore valido appena il fattore ricordato è più
vecchio dell'età che ciascuno accetta, e un login ricordato non soddisfa mai una
prova di verifica rafforzata né una verifica di azione. Il
`lastUsedAt` del fattore non si muove. La sessione non sopravvive mai alla sua
concessione: la sua scadenza assoluta è limitata a quella della concessione. A ogni
refresh la concessione viene riletta, come descritto in
[refresh ed elevazione](/tasselli-dotnet/0.41.0/en/conditional-access#refresh-and-elevation).

### Più debole: salta il secondo fattore su un dispositivo ricordato su qualsiasi rete

`AnyNetwork = true`, con `AcknowledgeAnyNetworkLogin = true`, è "fidati di questo
browser". Anche un login che non era dentro una zona elencata riceve una
concessione. Non registra alcuna zona né impronta, ed è valida da qualsiasi
indirizzo.

```csharp
access.RememberedFactor = new RememberedFactorOptions
{
    AcknowledgeWeakerLogin = true,
    AnyNetwork = true,
    AcknowledgeAnyNetworkLogin = true,
    Lifetime = TimeSpan.FromDays(14),
};
```

Con `AnyNetwork`, `Zones` può essere vuoto. Un login dentro una zona elencata
riceve comunque la concessione legata alla zona, quindi elencare la zona
dell'ufficio mantiene la concessione più severa dove si può avere.
`rememberFactorScope` dice al client quale sta offrendo: `"zone"` ("ricorda
questo dispositivo su questa rete") o `"anyNetwork"` ("fidati di questo browser
per N giorni"). Ogni altra condizione qui sopra vale per entrambi gli ambiti. Una
regola che chiede un fattore vince comunque: un login il cui esito combinato non è
`Allow`, come `RequireMultiFactor` fuori dall'ufficio, riceve l'offerta di una
concessione come ogni altro login, quindi l'offerta non rivela nulla della regola,
ma non ne riceve mai una e non viene mai ammesso da una.

Quindi una comune regola "MFA fuori dall'ufficio", `RequireMultiFactor` su `Login`
e `Refresh` con `OutsideAll`, spegne "fidati di questo browser" fuori dalle zone
host: una concessione any-network presentata viene rifiutata al login (una riga
`Authentication.RememberedFactorRejected` con `policy`), nessuna concessione viene
rilasciata dopo il secondo fattore, e un refresh da fuori le zone termina ogni
sessione ricordata con 401 `Authentication.MfaLoginRequired`. Con questa regola le
concessioni any-network funzionano solo dentro le zone.

Un segreto any-network rubato funziona da qualsiasi luogo finché la concessione non
scade o non viene revocata. È limitato da:

- una durata fissa di al massimo 30 giorni che l'uso non estende;
- i cambi di versione descritti sopra, revoke-all, `DELETE /remembered-factors/all`,
  e `DELETE /remembered-factors` chiamato dal dispositivo da cui il segreto è stato
  preso;
- revoke-others solo se chiamato da un altro dispositivo: mantiene la concessione
  che il dispositivo richiedente presenta, che è quella rubata quando il ladro l'ha
  copiata proprio da quel dispositivo. `DELETE /remembered-factors/all` o un cambio
  di password sono il reset completo;
- il cookie `HttpOnly`, `Secure`, `SameSite=Strict` e host-only, e un BFF che non
  lo consegna mai allo script della pagina;
- i tenant che non hanno accettato le attenuazioni, che lo ignorano.

Le passkey legano la prova al dispositivo e non hanno bisogno di questa
attenuazione, quindi sono la strada consigliata per chi accede da molte reti.
Scegli `AnyNetwork` solo dove non è possibile.

### Più debole: verifica rafforzata più lunga dentro una zona

Un endpoint che chiama `RequireTasselliAssurance(level, maximumAge)` accetta
un'autenticazione non più vecchia di `maximumAge`, limitata da `StepUpMaximumAge`
(10 minuti per impostazione predefinita). Con `ZoneStepUp`, il tetto diventa
un'età più lunga dentro una zona elencata.

```csharp
access.ZoneStepUp = new ZoneStepUpOptions
{
    AcknowledgeWeakerStepUp = true,
    Zones = ["main-office"],
    MaximumAge = TimeSpan.FromHours(1),
};
```

| Opzione | Regola |
| --- | --- |
| `AcknowledgeWeakerStepUp` | Deve essere true |
| `Zones` | Id di zone dell'host; almeno una |
| `MaximumAge` | Più di `StepUpMaximumAge` e al massimo 1 giorno; 1 ora per impostazione predefinita |

L'età più lunga si applica a due istanti, ciascuno registrato con la zona in cui è
avvenuto: l'istante di autenticazione della sessione (la zona in cui si trovava il
login, conservata solo quando ogni suo passaggio era dentro la stessa zona
elencata) e l'inizio di una finestra di elevazione (la zona della richiesta
`/elevate` che l'ha aperta). Un controllo usa l'età più lunga solo quando la
richiesta che si appoggia a quell'istante è dentro la stessa zona elencata. L'id
della zona è registrato senza impronta, quindi un host che allarga una zona
elencata allarga con essa questa attenuazione, fino al tetto di un giorno.

Alza solo un tetto. Un endpoint che dichiara 30 minuti ottiene 30 minuti invece di
10, e uno che dichiara 2 minuti ne ottiene comunque 2. Non si applica mai a:

- l'età `Assurance` di un'azione o `TicketLifetime`;
- la gestione dei fattori, la rigenerazione dei codici di recupero o l'avvio di
  un'impersonificazione;
- un endpoint che accetta solo una prova (il solo `AcceptTasselliStepUp`), perché
  non dichiara alcun requisito da allungare;
- una prova di verifica rafforzata, che mantiene la sua breve durata;
- una sessione creata da un fattore ricordato, da un codice di recupero o da
  un'impersonificazione, né a una sessione avviata dalla route `/login` della
  sessione con una prova, che non registra alcuna zona;
- una richiesta fuori dalla zona, in un tenant che non ha accettato le
  attenuazioni, o dove una qualsiasi decisione di accesso della richiesta non è
  `Allow`.

Un controllo che passa solo grazie all'età più lunga scrive una riga
`Authentication.AccessEvaluated` con esito `allow`, punto `step_up` e l'id della
zona, al massimo una volta per sessione e tenant per ora di orologio su un nodo, e
muove `tasselli.access.relaxations`. Una riga che non si riesce a scrivere risponde
503 `Authentication.AccessPolicyUnavailable` prima che venga riscattata qualsiasi
prova.

### Lascia che un tenant accetti le attenuazioni

Un'attenuazione dell'host non si applica mai in un tenant che non ha aderito.
Imposta `AllowTenantRelaxation = true` (richiede `AllowTenantZones`, altrimenti
l'avvio fallisce) e un amministratore del tenant può aderire:

```http
PUT /auth/identity/access/tenant-settings?tenantId=acme
Content-Type: application/json

{ "acceptRelaxations": true }
```

`GET` sullo stesso percorso risponde per impostazione predefinita
`{ "acceptRelaxations": false }`. Le route sono mappate solo con entrambe le
opzioni, usano lo stesso wrapper delle altre route dei tenant (MultiFactor entro 5
minuti, il tuo `AuthorizeTenantAdmin`, nessuna impersonificazione) e richiedono il
membro `acceptRelaxations`: uno mancante o null è 400 `Authentication.InvalidInput`,
mai "false". Scrivere il valore già memorizzato non cambia nulla e non scrive righe di audit.

Attivarla scrive una riga `Authentication.AccessRuleChanged` (id di regola
`:settings`, valori vecchio e nuovo) e solleva `tasselli.access.zone.widened`, una
volta per ogni passaggio da disattivata ad attivata. Disattivarla non solleva
nulla.

In un tenant che non le ha accettate, e questo include ogni tenant quando
`AllowTenantRelaxation` è disattivato:

- una sessione ammessa da un fattore ricordato conta come Primary per l'MFA del
  tenant (`RequireTasselliTenantMfaAsync`), l'ingresso nel tenant, le soglie di
  verifica rafforzata del tenant e il controllo del tenant al refresh, quindi al
  client viene chiesto un fattore valido (401 `Authentication.MfaLoginRequired`
  all'ingresso);
- `ZoneStepUp` non allunga una verifica rafforzata valutata per quel tenant.

Dove nessun tenant è in gioco, la sessione conta come MultiFactor.

Contare come Primary cambia una risposta solo dove in quel tenant viene chiesto un
fattore: `TenantMfaMode.RequiredForEveryone`, `RequiredForRoles` per un ruolo che
l'utente ha, una regola del tenant che ne chiede uno, o un endpoint che richiede
MultiFactor e indica il tenant tramite `RequireTasselliAssurance`. Altrove,
attivare o disattivare l'adesione non cambia nulla per una sessione ricordata.

### Dimentica i dispositivi ricordati

| Route | Revoca | Richiede |
| --- | --- | --- |
| `DELETE /remembered-factors` | La concessione che questo dispositivo presenta (cookie o header) | Una sessione. Nessun fattore recente, perché toglie soltanto un privilegio. Non è un punto `StepUp` |
| `DELETE /remembered-factors/all` | Ogni concessione dell'utente | MultiFactor entro 5 minuti, vincolata alle sole regole dell'host |

Entrambe rispondono `{ "revoked": 0 }` oppure `{ "revoked": n }`, fanno scadere il
cookie `rf` quando la richiesta lo portava, e sono rifiutate in impersonificazione
con 409 `Impersonation.ActorRefused` e `ImpersonationActions.AccessAdministration`.
Un dispositivo che non presenta alcuna concessione, o quella di un altro account,
non revoca nulla e riceve la stessa forma. `MapTasselliIdentity` le mappa ogni
volta che `RememberedFactor` è impostato. Altri modi in cui una concessione
termina:

- `POST /revoke-all`, e `InvalidateSubjectAsync` dello staff, revocano ogni
  concessione ancora valida del soggetto nella stessa transazione delle sessioni.
- `POST /revoke-others` revoca ogni concessione tranne quella che il dispositivo
  richiedente presenta, quindi "esci dagli altri dispositivi" mantiene attendibile
  questo browser e gli altri chiedono di nuovo il loro fattore.
  `RevokeOtherSessionsAsync`, chiamato senza un dispositivo, le revoca tutte.
- L'eliminazione al raggiungimento di `MaximumPerSubject` cancella la concessione
  valida più vecchia e scrive una riga `Authentication.RememberedFactorRevoked`
  per ogni concessione eliminata.
- Un cambio di versione, una modifica alla zona e la scadenza annullano una
  concessione per confronto e non scrivono alcuna riga di revoca.

La revoca delle sessioni tocca le concessioni solo quando il contesto dello store
delle sessioni mappa `RememberedFactorConfiguration`. Revoke-all, l'invalidazione
dello staff e revoke-others revocano concessioni solo in quella tabella: un host
che registra un proprio `IRememberedFactorStore` tiene le sue concessioni altrove,
dove queste route non arrivano. Revocale tramite quello store, oppure con
`DELETE /remembered-factors/all`, che passa da esso.

### Configura il fattore ricordato

`AddTasselliAccessStore<TContext>` registra lo store. Con `RememberedFactor`
impostato, il contesto mappa anche la tabella e la riga dell'account che
l'emissione di una concessione blocca. Revocare tutte le sessioni revoca tutte le
concessioni nella stessa transazione, quindi il contesto dello store EF delle
sessioni deve raggiungere la stessa tabella: mappa `RememberedFactorConfiguration`
con lo stesso schema, sullo stesso database, e mappa
`AuthenticationAuditAccessConfiguration` per la riga di revoca. Un solo contesto
per entrambi fa tutto questo:

```csharp
modelBuilder.ApplyConfiguration(new RememberedFactorConfiguration("security"));
modelBuilder.ApplyConfiguration(new AuthenticationAccountConfiguration("security"));
```

L'avvio fallisce indicando la mappatura mancante, un nome di tabella o uno schema
diversi tra i due contesti, oppure due contesti il cui provider riporta un'altra
origine dati o un altro nome di database. Dai a entrambi la stessa stringa di
connessione, perché anche due grafie dello stesso server falliscono. Un provider
non relazionale non viene confrontato, quindi tieni tu entrambi sullo stesso
database. Senza `RememberedFactor` nessuna delle due serve e della tabella non si
controlla nulla. Tasselli non include
migrazioni: l'aggiornamento aggiunge `authentication_remembered_factors`, che
contiene un hash di ogni segreto, mai il segreto. Il lavoro ospitato degli accessi
elimina le righe 30 giorni dopo che sono scadute o state revocate, e la
cancellazione di un soggetto le elimina. La policy CORS dell'identità ammette
`X-Tasselli-Remembered-Factor` solo con `RememberedFactor`.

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
  `RequireFreshStepUp` al login si riduce a `RequireMultiFactor`. Una chiave del
  dispositivo è un fattore che la regola può richiedere sul client nativo che la
  possiede, quindi lì il login la richiede, e su un browser dove la policy del soggetto
  consente
  [l'approvazione](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key),
  quindi il login richiede quella; altrimenti, lì o su un altro client, il soggetto non ha
  un fattore da dare e segue il percorso SetupRequired. Il callback OIDC differito non ha
  un client nativo, quindi per un soggetto il cui unico fattore è una chiave del
  dispositivo, e la cui policy non consente l'approvazione, un `Deny` lì termina il
  callback come login rifiutato invece che dopo il fattore.
- **Si applica il risultato più severo.** La valutazione viene eseguita al
  passaggio primario e di nuovo al completamento del fattore, e la continuazione
  mantiene la decisione più severa finora. Una continuazione salvata prima
  dell'aggiornamento non ha una decisione, quindi il suo passaggio del fattore
  viene valutato da solo.
- **Un rifiuto al passaggio del fattore consuma la continuazione.** Quando il
  `Deny` arriva dopo che il fattore è stato verificato (il 403
  `Authentication.AccessDenied` qui sopra), un nuovo tentativo con la stessa
  continuazione risponde 400 `Authentication.InvalidProof`, quindi un client
  abbandona il suo stato di secondo fattore in sospeso a quella risposta. Un 503
  `Authentication.AccessPolicyUnavailable` al passaggio del fattore non consuma
  nulla.

Con `RememberedFactor`, il passaggio primario legge anche il fattore ricordato che
la richiesta presenta, e uno valido salta il secondo fattore (vedi
[il fattore ricordato](/tasselli-dotnet/0.41.0/en/conditional-access#weaker-skip-the-second-factor-on-a-remembered-device-inside-a-zone)).
L'esito di accesso del login viene valutato per primo, quindi una regola che chiede
un fattore, o un `Deny`, vince sempre su una concessione.

Altre forme di login:

| Login | Dove viene valutato | Risposta al rifiuto |
| --- | --- | --- |
| Password | Dentro la verifica della password, dopo una password corretta e prima che le finestre del nome vengano restituite | Come sopra |
| Passkey (individuabile) | Dopo che l'asserzione risolve il soggetto, prima della sessione | 403 `Authentication.AccessDenied`, perché la passkey è il fattore. Con `RequireMultiFactor` (o `RequireFreshStepUp`), una passkey senza verifica dell'utente è un login Primary e risponde 400 `Authentication.AssuranceInsufficient` |
| Link via email | L'indirizzo della richiesta che lo riscatta, non di quella che lo ha chiesto | `Authentication.InvalidProof` con il body di un link rifiutato; il link viene consumato; nessuno stato di login fallito |
| OIDC | La richiesta di callback (il browser dell'utente tramite il BFF), mai l'indirizzo del provider. L'`amr` del provider continua a non contare come MFA locale | `Authentication.ExternalRejected` per un soggetto senza fattore; una policy illeggibile risponde allo stesso modo, e la metrica la registra come non disponibile |
| Registrazione esterna | `RedeemAsync` e `PeekAsync` di `TasselliOidcRegistration`, prima che l'handle venga consumato: le regole senza ruoli, perché non c'è ancora un soggetto. `ContinueLoginAsync` valuta il nuovo account come la riga OIDC | `Authentication.InvalidProof`; l'handle resta utilizzabile |
| `/login` della sessione | Un punto `Login` a sé, con il soggetto della prova, dopo che la prova è stata consumata e lo store delle sessioni ha creato la sessione; un rifiuto revoca quella sessione prima di qualsiasi hook di login | 403 `Authentication.AccessDenied`. Un esito su fattore con una prova Primary risponde 401 `Authentication.MfaLoginRequired` per un soggetto con un fattore e 403 `Authentication.MfaSetupRequired` per uno senza |
| Soggetto esca | Esattamente come uno reale | Il fallimento ordinario |

Una regola `Login` dell'host si applica a un soggetto esca esattamente come a uno
reale, quindi la risposta e la sua classe di tempo non li distinguono.

### Refresh ed elevazione

Con `ReevaluateOnRefresh` attivo (il valore predefinito) ogni refresh valuta le
regole dell'host e, per il contesto selezionato della sessione, quelle di quel
tenant. La decisione viene presa dentro `RefreshAsync`, dopo la lettura del
principal e prima della rotazione del token, quindi un rifiuto non lascia mai un
token ruotato. Disattivarlo è una scelta più debole: a meno che
`EvaluateEveryRequest` non sia attivo, la rivalutazione al refresh è l'unico controllo che limita una sessione rubata fuori dalla zona. I blocchi di
origine rifiutano comunque un refresh anche quando è disattivato.

Una sessione ha un contesto selezionato solo tramite `POST /session-context`, che
`MapTasselliSessionContext` mappa dopo `AddTasselliSessionAssertions` (vedi
[asserzioni di sessione](/tasselli-dotnet/0.41.0/en/bff-authentication#verify-the-session-assertion-in-the-bff)),
o tramite una tua chiamata a `InteractiveSessionService.SelectContextAsync`. Il
contesto conta come tenant solo con l'evaluator integrato, `AllowTenantZones` e un
`ISessionClaimsSource` registrato. Senza di essi un refresh valuta solo le regole
dell'host, e ogni punto che ripiega sul contesto selezionato non trova alcun
tenant.

| Decisione al refresh | Risultato |
| --- | --- |
| Blocco di origine | 401 `Authentication.InvalidSession` prima che il token venga letto; nulla revocato |
| `Deny` dell'host | La famiglia di sessioni viene revocata; 401 `Authentication.InvalidSession`; `Authentication.SessionRevoked` viene sottoposto ad audit accanto a `Authentication.AccessEvaluated`; la sessione termina con `SessionEndReasons.AccessPolicy` |
| `RequireMultiFactor` o `RequireFreshStepUp` dell'host su una sessione sotto MultiFactor | La famiglia viene revocata, la fine viene pubblicata, 401 `Authentication.MfaLoginRequired` senza motivo: il client accede di nuovo con un fattore |
| `Deny` del tenant, o un fattore del tenant su una sessione sotto MultiFactor | Il contesto selezionato della sessione viene azzerato. Il refresh riesce e non viene emessa alcuna asserzione di contesto |
| Una sessione ricordata la cui concessione non regge più, o che è fuori dalla sua zona | La famiglia viene revocata, la fine viene pubblicata, 401 `Authentication.MfaLoginRequired`; vedi sotto |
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
  terminano o rifiutano una sessione. L'eccezione è una sessione ammessa da un
  fattore ricordato, che conta come Primary per un tenant che non ha accettato le
  attenuazioni (vedi
  [lascia che un tenant accetti le attenuazioni](/tasselli-dotnet/0.41.0/en/conditional-access#let-a-tenant-accept-the-relaxations)),
  quindi l'esito su fattore di quel tenant azzera il suo contesto.
- **Una sessione ricordata è vincolata alla sua concessione a ogni refresh.**
  Tasselli legge la concessione per id, anche quando `ReevaluateOnRefresh` è
  disattivato, e anche quando `RememberedFactor` è stato nel frattempo
  disattivato, cosa che termina ogni sessione ricordata. Revoca la famiglia e
  risponde 401 `Authentication.MfaLoginRequired` quando la concessione è revocata,
  eliminata, cancellata o di un altro soggetto; quando è scaduta o i
  `SecurityVersion` o `CredentialVersion` dell'account non corrispondono più;
  quando la sua zona non è più elencata, le sue reti sono cambiate o un ruolo è
  ora escluso; quando l'opzione di una concessione any-network è disattivata; e
  quando una sessione legata a una zona fa refresh da fuori dalla sua zona, cosa
  che scrive anche una riga `Authentication.RememberedFactorRejected`
  (`outsideZone`) e solleva `tasselli.access.remembered.outside`. Anche ogni esito
  dell'host diverso da `Allow` la termina, e un esito del tenant diverso da
  `Allow`, anche di un tenant che ha aderito, la fa contare come Primary per quella
  richiesta. Se il gate non è stato eseguito, il refresh risponde 503 e non
  revoca nulla.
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
elevazione. Con `ZoneStepUp`, la finestra registra la zona elencata in cui si
trovava la richiesta `/elevate`, ed è ciò che un controllo successivo confronta.

### Controlla ogni richiesta

Per impostazione predefinita una sessione viene giudicata al refresh, quindi una
sessione o un access token rubati funzionano ancora fuori dalla zona fino al refresh
successivo o finché l'access token non scade. `EvaluateEveryRequest` chiude questa
finestra: la policy viene applicata a ogni richiesta che una sessione Tasselli
autentica.

```csharp
builder.Services.AddTasselliAccess(access =>
{
    // The address source, the zones and the rules, as above.
    access.HostRules =
    [
        new AccessRule("staff-in-office", AccessPoint.Login | AccessPoint.Refresh,
            AccessOutcome.Deny)
        {
            Zone = ZoneCondition.OutsideZone,
            ZoneId = "main-office",
            SubjectRoles = ["staff"],
        },
    ];
    access.EvaluateEveryRequest = true;
});
```

Applica i tuoi blocchi di sorgente, gli elenchi di paesi dell'host e le regole
dell'host che indicano il punto `Refresh`. Non c'è un punto separato: una regola che
non indica `Refresh` non viene controllata a ogni richiesta. In pratica una richiesta
viene rifiutata quando l'host rifiuterebbe un refresh dallo stesso indirizzo, ma non
viene revocato nulla.

| Decisione su una richiesta | Risposta |
| --- | --- |
| `Allow` | La richiesta prosegue |
| Blocco di sorgente, paese dell'host o `Deny` dell'host | 403 `Authentication.AccessDenied`, nulla viene revocato |
| `RequireMultiFactor` o `RequireFreshStepUp` dell'host, sessione a MultiFactor | La richiesta prosegue. L'età non viene misurata: una verifica rafforzata a ogni richiesta non si potrebbe soddisfare |
| `RequireMultiFactor` o `RequireFreshStepUp` dell'host, sessione sotto MultiFactor | 403 `Authentication.AccessDenied`, nulla viene revocato. Il refresh successivo chiede un nuovo login con un fattore. Una sessione limitata alla configurazione prosegue, come al refresh |
| Sessione ricordata fuori dalla zona della sua concessione, o la cui zona o il cui ruolo non sono più accettati dalle opzioni | 403 `Authentication.AccessDenied`. La concessione stessa viene letta solo al refresh |
| Elenco dei blocchi più vecchio di 5 minuti, paese di un elenco allow-only che non si riesce a risolvere, valutatore che fallisce, gate assente, in ritardo o non affidabile | 503 `Authentication.AccessPolicyUnavailable`, nulla viene revocato |

La risposta è 403 e non 401 di proposito. Un client risponde a un 401 con un refresh,
e un refresh da fuori dalla zona può terminare la sessione per sempre. Con un 403 il
client conserva la sessione, e la stessa richiesta funziona di nuovo da una rete che
la policy ammette.

**Che cosa copre**

- I cookie del browser e gli access token bearer nativi, su ogni endpoint che chiede
  la sessione: i tuoi, `/state`, `/me`, `/elevate`, le route di revoca, e MCP quando
  la sua policy usa la sessione.
- L'handshake di una connessione a un hub e ogni richiesta di una connessione long
  polling. Un WebSocket già aperto non viene controllato di nuovo: conserva
  l'indirizzo da cui è stato aperto, e si chiude quando il suo access token scade.
- L'uscita funziona sempre. `/logout` riceve il refresh token e nessuna sessione,
  quindi una persona può uscire da qualsiasi luogo, anche da un indirizzo bloccato. Le
  route che revocano altre sessioni sono rifiutate fuori dalla zona.
- Un endpoint che ammette chiamanti anonimi risponde comunque, ma non vede alcun
  utente autenticato quando la sessione viene rifiutata.

**Che cosa non copre**

- I personal access token e le chiavi API, che conservano
  [le proprie regole di rete](/tasselli-dotnet/0.41.0/en/conditional-access#personal-access-tokens).
- Le regole dei tenant, le zone di rifiuto dei tenant, i paesi dei tenant e le regole
  dell'host con `TenantRoles`. Richiedono l'appartenenza e i ruoli che legge il tuo
  prodotto, e questo controllo non invia alcun comando al database. Si applicano a
  refresh, verifica rafforzata e ingresso nel tenant.
- Un'asserzione di sessione che un BFF o un altro servizio verifica offline, fino al
  suo `exp`.
- Il codice che chiama direttamente `InteractiveSessionService` invece dello schema
  `TasselliSession`.

È lo schema di sessione a eseguire il controllo, quindi nessun ordine dei middleware
lo salta. Senza il gate la richiesta risponde 503 e viene emesso
`tasselli.access.gate.missing`.

**Che cosa costa**

- **Chi si sposta viene rifiutato.** Un telefono che lascia il Wi-Fi dell'ufficio per
  la rete mobile è subito fuori dalla zona, nel mezzo del lavoro, e funziona di nuovo
  quando rientra. È lo scopo dell'opzione, ed è il motivo per cui è disattivata per
  impostazione predefinita. Usala per i ruoli che lavorano da reti note, con
  `SubjectRoles` sulla regola, e non per tutti.
- **Chi resta fuori viene comunque disconnesso dal refresh.** Con
  `ReevaluateOnRefresh` attivo, il primo refresh da fuori di un `Deny` termina la
  sessione. Se è disattivato, la sessione sopravvive e resta inutilizzabile finché la
  persona non rientra. In cambio rinunci alle decisioni su fattore e tenant al
  refresh. Un ladro può allora anche tenere viva da fuori la sessione rubata, che
  funziona di nuovo da qualsiasi indirizzo dentro la zona.
- **IPv6 ha bisogno delle proprie reti.** Un dispositivo ha spesso sia un indirizzo
  IPv4 sia uno IPv6 e può passare dall'uno all'altro da una richiesta alla successiva.
  Una zona che elenca solo la rete IPv4 rifiuta allora alcune richieste e altre no.
  Aggiungi il prefisso IPv6 dell'ufficio, non singoli indirizzi, perché un dispositivo
  cambia indirizzo dentro il prefisso.
- **Proxy e VPN decidono che cosa vedi.** Una VPN con split tunnel, un relay per la
  privacy o un operatore che cambia indirizzo di uscita portano una persona fuori
  dalla zona senza che faccia nulla. Dietro un load balancer o un BFF, controlla prima
  [l'origine dell'indirizzo](/tasselli-dotnet/0.41.0/en/conditional-access#say-where-the-client-address-comes-from):
  se è sbagliata rifiuta tutti a ogni richiesta, non solo al login.
- **Ogni richiesta dipende dall'elenco dei blocchi.** Se lo store non si può leggere
  per 5 minuti, ogni richiesta di una sessione risponde 503, non solo le route senza
  sessione.
- **Lavoro a ogni richiesta.** È una ricerca in memoria su blocchi, zone e regole,
  senza alcuna lettura dello store. Un elenco di paesi chiama il tuo
  `ICountryResolver` per un indirizzo che non è nella sua cache, e un indirizzo che
  non si riesce a risolvere viene chiesto di nuovo a ogni richiesta, fino a 200 ms
  ogni volta. Un tuo `IAccessPolicyEvaluator` viene chiamato a ogni richiesta, al
  punto `Refresh`, quindi tieni in memoria anche quello.

Le richieste rifiutate non scrivono una riga di audit propria, perché una pagina che
interroga il server di continuo ne scriverebbe una per chiamata. Un blocco o un paese
conta nella [sua riga oraria](/tasselli-dotnet/0.41.0/en/conditional-access#audit). Un rifiuto dovuto a una
regola viene solo contato, su `tasselli.access.decisions` con `point` `request`,
finché un refresh dallo stesso indirizzo non scrive la sua riga
`Authentication.AccessEvaluated`.

**Reagire a una richiesta rifiutata**

Registra un `IRequestRefusalObserver` per emettere un tuo evento di sicurezza, per
esempio quando una sessione viene usata da fuori della rete dell'ufficio:

```csharp
public sealed class SessionOutsideOffice(SecurityAlerts alerts) : IRequestRefusalObserver
{
    public async Task OnRequestRefusedAsync(RequestRefusal refusal, CancellationToken cancellationToken)
    {
        // 503 means that the policy could not be read, not that it refused.
        if (refusal is { Status: 403, Decision.Reason: AccessReason.OutsideZone })
        {
            await alerts.SessionOutsideAsync(refusal.Subject, refusal.SessionId,
                refusal.RoutePattern, refusal.Count, cancellationToken);
        }
    }
}

builder.Services.AddSingleton<IRequestRefusalObserver, SessionOutsideOffice>();
```

`RequestRefusal` porta il `Subject` e il `SessionId`, il membro dello staff come
`Actor` in una sessione di impersonificazione, la `Decision`, il `Code` e lo `Status`
del rifiuto, e il nome `Endpoint` e il `RoutePattern` della route corrispondente.
Entrambi sono null quando nessuna route corrisponde, o quando l'autenticazione viene
eseguita prima del routing. Non porta mai un token, un cookie, il percorso o
l'indirizzo. Un observer che ha bisogno dell'indirizzo legge
`IAccessContextAccessor.Current`, se lo acquisisci nell'[access
context](/tasselli-dotnet/0.41.0/en/access-context) e `UseTasselliAccessContext` viene eseguito prima
dell'autenticazione.

- **Non viene chiamato a ogni rifiuto.** Su ogni nodo, il primo rifiuto di una
  sessione, un endpoint, un codice e un motivo in un'ora di orologio (UTC) chiama
  subito l'observer, e gli altri vengono trattenuti, così una pagina che interroga il
  server di continuo non lo sommerge. `Count` dice quanti rifiuti rappresenta una
  chiamata: la prima chiamata nell'ora seguente aggiunge quelli trattenuti. Quando le
  richieste si fermano, l'ultimo conteggio non viene consegnato:
  `tasselli.access.decisions` ha ogni rifiuto.
- **Un secondo indirizzo non lo chiama di nuovo.** Quando un altro indirizzo usa la
  stessa sessione sullo stesso endpoint nella stessa ora, cresce solo il `Count` della
  chiamata successiva. Un observer che legge l'indirizzo vede solo quello del primo
  rifiuto.
- **Non cambia mai la risposta.** La richiesta attende gli observer, eseguiti fianco a
  fianco, per al massimo 2 secondi, e solo quando uno viene chiamato. Un client che si
  disconnette non annulla la chiamata.
- **È best effort.** Un'eccezione o un timeout viene scritto nel log con i nomi
  dell'observer e del tipo di eccezione, contato su
  `tasselli.access.refusal_observer.errors`, e non ritentato in quell'ora. Per un
  avviso durevole, fai scrivere all'observer una tua coda o una tua tabella.
- **Non bloccare il thread.** Attendi chiamate asincrone e passa loro il token, che
  viene annullato dopo 2 secondi. Su ogni nodo sono in corso al massimo 64 chiamate di
  un observer alla volta, e una che ignora il token tiene il suo posto finché non
  finisce. Un rifiuto oltre queste non viene segnalato e non è in `Count`: viene
  contato come `busy` sulla stessa metrica, e il successivo riprova. Ogni observer ha
  le sue 64.
- **Registralo come singleton**, altrimenti l'avvio fallisce. Apri uno scope con
  `IServiceScopeFactory` per i servizi scoped come un `DbContext`. Senza
  `EvaluateEveryRequest` non viene mai chiamato.
- **Un rifiuto non è la prova di un furto.** Una persona che lascia il Wi-Fi
  dell'ufficio è indistinguibile da un ladro. Anche un endpoint che ammette chiamanti
  anonimi segnala la sessione rifiutata, sebbene risponda comunque.

Una sessione di impersonificazione viene giudicata con i ruoli dell'utente e del
membro dello staff, come al refresh. `ZoneStepUp` non cambia: confronta già
l'indirizzo di ogni richiesta.

Prima di attivarla, osserva per qualche giorno `tasselli.access.decisions` con `point`
`refresh`: le persone che rifiuta lì sono quelle che questa opzione rifiuta subito.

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
  Una sessione più vecchia risponde come il wrapper risponde sempre: 401
  `Authentication.StepUpRequired` quando l'account ha un TOTP o una passkey che
  una verifica rafforzata può usare, `Authentication.ReauthenticationRequired`
  quando non li ha (vedi
  [invia una prova di verifica rafforzata con una richiesta](/tasselli-dotnet/0.41.0/en/identity-http#send-a-step-up-proof-with-a-request)).
  Una finestra di elevazione accettata con `allowElevation` si misura sulla stessa
  età. Una prova `RecentProviderSession` conta la sua età dall'`auth_time` del
  provider, quindi un'età di regola più breve di `ReauthenticationMaximumSessionAge`
  rifiuta una sessione del provider più vecchia.
- `Deny` risponde 403 `Authentication.AccessDenied`, e una policy illeggibile 503,
  prima che venga riscattata qualsiasi prova. La prova resta non consumata, così il
  client non legge la risposta come "nessuna finestra, invia la prova con la
  scrittura".
- Con `ZoneStepUp`, quando ogni decisione è `Allow`, l'età che la sessione o la sua
  finestra di elevazione possono avere è quella più lunga dentro la zona elencata
  (vedi
  [verifica rafforzata più lunga dentro una zona](/tasselli-dotnet/0.41.0/en/conditional-access#weaker-longer-step-up-inside-a-zone)).
  Si allunga solo un requisito che l'endpoint dichiara, quindi un endpoint con il
  solo `AcceptTasselliStepUp` non ottiene nulla.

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
  [invia una prova di verifica rafforzata con una richiesta](/tasselli-dotnet/0.41.0/en/identity-http#send-a-step-up-proof-with-a-request).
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
`access.reason` di `GET /state?tenantId=`. Una sessione ammessa da un fattore
ricordato conta qui come Primary quando il tenant non ha accettato le
attenuazioni, quindi risponde con lo stesso 401.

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
successive, ma non un ticket già emesso. Su un endpoint marcato con
`RequireTasselliTenant` anche il controllo del ticket è un punto `StepUp`: un `Deny`
rifiuta il ticket senza consumarlo, e un esito sul fattore conta come soddisfatto
dalla sua verifica. Se l'azione non ha un requisito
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
quindi le regole di accesso non vengono mai eseguite su di esse (vedi [MCP](/tasselli-dotnet/0.41.0/en/mcp)),
salvo che `EvaluateEveryRequest` copre una policy che autentica con la sessione
Tasselli.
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
| `GET`, `PUT /access/tenant-settings?tenantId=` | `{ acceptRelaxations }`, obbligatorio su `PUT` | `AuthorizeTenantAdmin`; solo con `AllowTenantRelaxation` |
| `GET /access/blocks`, `PUT`, `DELETE /access/blocks/{id}` | `{ networks, reason, expiresAt }` oppure `{ networks, reason, permanent: true }` | `AuthorizeHostAdmin` |
| `POST /access/zones/test` (con o senza `?tenantId=`) | `{ address }` | `AuthorizeTenantAdmin` con un tenant, `AuthorizeHostAdmin` senza |

Le route dei tenant vengono mappate solo con `AllowTenantZones`, e la route delle
impostazioni del tenant solo anche con `AllowTenantRelaxation`. La route delle
impostazioni del tenant resta mappata con un `IAccessZoneSource`, perché
un'impostazione non è una zona. La route di test delle zone viene mappata solo
quando è registrato un `IAuthenticationAttemptLimiter`. Le due route
`DELETE /remembered-factors` non fanno parte di questo gruppo: le mappa
`MapTasselliIdentity` (vedi
[dimentica i dispositivi ricordati](/tasselli-dotnet/0.41.0/en/conditional-access#forget-remembered-devices)).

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
questo e non viene contata né sottoposta ad audit come decisione. Con
`EvaluateEveryRequest` la route è una richiesta della sessione come le altre, quindi
risponde 403 o 503 prima di leggere la zona. Nessuna rete
viene mai trasmessa. `reason` è null a meno che tu non legga
`GET /state?tenantId=` e la policy rifiuti l'ingresso di questa sessione in quel
tenant: allora è `outsideZone`, `unknownAddress`, `rule` o `country`. I blocchi
sono solo dell'host e non si applicano mai all'ingresso nel tenant. È l'unico
punto in cui un motivo raggiunge un client: ogni risposta di rifiuto, prima o dopo
che esista una sessione, porta il suo codice e nessun motivo. Nessun nome di zona
compare prima che la sessione esista, quindi un chiamante non autenticato non
impara nulla su quale regola corrisponda al suo indirizzo. Vedi
[leggi lo stato di autenticazione](/tasselli-dotnet/0.41.0/en/identity-http#read-the-authentication-state).

Con un'attenuazione configurata, `access` porta altri due membri:

```json
"access": {
  "zone": { "id": "main-office", "displayName": "Main office" },
  "reason": null,
  "rememberedFactor": { "active": true, "expiresAt": "2026-12-20T09:00:00+00:00", "scope": "zone" },
  "relaxations": ["rememberedFactor", "zoneStepUp"]
}
```

`rememberedFactor` compare solo con `RememberedFactor`. `active` è true quando la
concessione che ha ammesso questa sessione è ancora non revocata, non scaduta e del
soggetto stesso, oppure quando la richiesta presenta una concessione di questo
soggetto in questo stato, alle versioni attuali dell'account. `expiresAt` è la
scadenza di quella concessione e `scope` è `zone` o `anyNetwork`. Finché nulla
è in vigore `expiresAt` è `null` e `scope` è omesso. Uno store che non riesce
a rispondere lo mostra
come inattivo. `relaxations` compare quando una delle due attenuazioni è
configurata, nell'ordine fisso `rememberedFactor`, `zoneStepUp`, ed elenca ciò che
si applicherebbe a questa sessione a questo indirizzo adesso. È un array vuoto
quando non se ne applicherebbe nessuna, ed è sempre vuoto quando l'evaluator non è
quello integrato. `rememberedFactor` è elencato quando la decisione `Login`
dell'host per l'indirizzo è `Allow`, l'indirizzo è dentro una zona elencata (o
`AnyNetwork` è attivo) e il soggetto non ha ruoli esclusi. `zoneStepUp` è elencato
quando la sessione non è un'impersonificazione, la decisione `StepUp` dell'host è
`Allow` e la sessione o la sua finestra di elevazione è stata registrata in una zona
elencata che contiene l'indirizzo. Con `?tenantId=` entrambe richiedono anche che
quel tenant abbia accettato le attenuazioni. L'id della zona della concessione,
qualsiasi rete e il segreto non vengono mai inviati. Un BFF inoltra il segreto
nell'header `X-Tasselli-Remembered-Factor` anche su `/state`, così una sessione che
un fattore ricordato non ha ammesso riporta comunque una concessione che il suo
dispositivo possiede.

## Audit

Gli eventi di accesso sono righe `authentication_audit` con una riga di dettaglio
in `authentication_audit_access`: il tipo di evento, il punto di accesso,
l'esito, il motivo, gli id di regola, zona, tenant e blocco, un paese, i limiti
orari e i conteggi di una riga oraria di rifiuti, e il JSON canonico di una
modifica. Entra nell'hash di catena dell'evento con un proprio tag, solo quando
esiste, quindi gli hash e le esportazioni sigillati senza di esso non
cambiano (vedi [la traccia di audit](/tasselli-dotnet/0.41.0/en/audit-trail)).

| Codice | Scritto quando |
| --- | --- |
| `Authentication.AccessEvaluated` | Una decisione di login, refresh, verifica rafforzata o ingresso nel tenant che non è `Allow`; e le righe orarie di rifiuti |
| `Authentication.NetworkZoneChanged`, `Authentication.AccessRuleChanged` | Si scrive una zona, una regola o un elenco di paesi; l'attore, il tenant o l'host, i valori vecchi e nuovi per intero |
| `Authentication.SourceBlockAdded`, `Authentication.SourceBlockRemoved` | Un blocco runtime viene scritto o rimosso; autore, motivo, reti e scadenza |
| `Authentication.StandingBlocksSnapshot` | All'avvio e ogni 24 ore; conteggio, tempo di costruzione in millisecondi e hash dell'elenco |
| `Authentication.RememberedFactorIssued`, `.Used` | Una concessione viene emessa dopo un fattore, e una concessione ammette un login |
| `Authentication.RememberedFactorRejected` | Una concessione presentata non soddisfa una condizione; il motivo è `expired`, `version`, `outsideZone` o `policy` (una concessione revocata o di un altro account, una zona non più elencata o modificata, un ruolo escluso e ogni esito diverso da `Allow` sono `policy`) |
| `Authentication.RememberedFactorRevoked` | Una concessione viene revocata da una route, da revoke-all o revoke-others, o eliminata al limite; revoke-all, revoke-others e `DELETE /remembered-factors/all` scrivono una riga con il conteggio, un'eliminazione una riga per la concessione eliminata |

Un semplice `Allow` non viene mai sottoposto ad audit, e le metriche contano ogni
decisione. L'unico `Allow` che viene scritto è quello che ha usato un'attenuazione:
la riga `.Used` di un login ricordato, e una riga `Authentication.AccessEvaluated`
con esito `allow` per una verifica rafforzata che è passata solo grazie a
`ZoneStepUp`.

Le righe del fattore ricordato sono anch'esse eventi di accesso, con i tipi
`remembered-issued`, `remembered-used`, `remembered-rejected` e
`remembered-revoked`. La loro riga di dettaglio contiene l'id della zona dell'host,
che è null per una concessione any-network e per una revoca che copre ogni
concessione del soggetto, e il motivo in caso di rifiuto. Una concessione
presentata da un altro account scrive la sua riga `.Rejected` sulla catena del
proprietario, e un segreto sconosciuto non scrive nulla. Stanno in
`authentication_audit_access`, quindi l'SQL dei grant di
[la traccia di audit](/tasselli-dotnet/0.41.0/en/audit-trail) non cambia; la tabella del fattore ricordato
non è una tabella di audit.

**Righe limitate.** Una decisione che non è `Allow` e non rifiuta nulla (al
refresh un fattore dell'host o del tenant che la sessione soddisfa, o un fattore
dell'host che una sessione con restrizioni SetupRequired deve ancora
soddisfare; a un controllo di verifica rafforzata o a un ingresso nel tenant un
fattore che il login stesso della sessione soddisfa, senza prove in gioco) viene
scritta al massimo una volta per punto di accesso, sessione, tenant ed esito per
ora di orologio. Il limite vive in memoria su ogni nodo, quindi una riga di questo
tipo non nasconde mai un rifiuto. Rifiuti, revoche, contesti azzerati e un esito su
fattore soddisfatto solo con una prova vengono sempre scritti, tranne i rifiuti del
[controllo di ogni richiesta](/tasselli-dotnet/0.41.0/en/conditional-access#check-every-request). Una riga che non si
riesce a scrivere per una decisione che lascia proseguire la richiesta risponde 503
prima che qualcosa venga riscattato, emesso o memorizzato. Un rifiuto viene
comunque risposto come rifiuto.

**Righe delle ore di rifiuto.** Un blocco o un rifiuto del paese dell'host su una
route senza sessione non ha soggetto, e uno del controllo di ogni richiesta non
scrive una riga propria. Ogni nodo li conta in memoria per blocco o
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

Vedi [la traccia di audit](/tasselli-dotnet/0.41.0/en/audit-trail) per l'SQL dei grant delle quattro
tabelle.

## Segnali e metriche

Tasselli scrive questi segnali di rilevamento tramite `ISecuritySignalWriter`, che
`AddTasselliSecurityAlerts` registra. Senza un writer registrato vengono
scartati. Il prefisso `tasselli.` è riservato, quindi un prodotto non può
falsificarli. Il dispatcher deduplica per regola, chiave di posizionamento e
ora, quindi un blocco o un paese dà un solo alert all'ora, e il conteggio di
aggiornamenti dell'alert conta segnali, non colpi.

| Regola | Gravità | Sollevato quando |
| --- | --- | --- |
| `tasselli.access.deny` | Medium | Un `Deny` della policy ha seguito un fattore valido |
| `tasselli.access.zone.widened` | High | Una modifica a una zona aggiunge più di un IPv4 `/24` o di un IPv6 `/48`, o usa `AllowWideZones`; e un tenant attiva `acceptRelaxations` (solo da disattivato ad attivato) |
| `tasselli.access.remembered.outside` | Medium | Un fattore ricordato viene presentato fuori dalla zona in cui è stato concesso, oppure una sessione che ha ammesso fa refresh da fuori da quella zona; il dettaglio nomina il soggetto e nessuna zona, rete o indirizzo |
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
| `tasselli.access.decisions` | `point`, `outcome`, `reason` | Ogni decisione che un punto chiede. `point` è `login`, `refresh`, `tenant_entry`, `step_up`, `anonymous` o, con `EvaluateEveryRequest`, `request`; `outcome` è `allow`, `require_multi_factor`, `require_fresh_step_up`, `deny` o `unavailable`; `reason` è `none`, `outside_zone`, `unknown_address`, `rule`, `block` o `country` |
| `tasselli.access.unknown_address` | `bff_peer` | Richieste che il gate ha lasciato senza indirizzo |
| `tasselli.access.zone_store.errors` | nessuno | Letture fallite dello store delle zone o della sorgente delle zone |
| `tasselli.access.block.hits` | `block` | Decisioni che un blocco ha rifiutato; `standing` per ogni blocco fisso |
| `tasselli.access.country.denials` | `country` | Rifiuti per paese, per codice, `unknown` o `unresolved` |
| `tasselli.access.country.unknown` | `result` (`unknown` o `unresolved`) | Decisioni sul paese senza un paese noto, così un resolver che fallisce è visibile |
| `tasselli.access.relaxations` | `relaxation`, `result` | Usi di un'attenuazione: `relaxation` è `remembered_factor` o `zone_step_up`, `result` è `issued`, `used`, `rejected` o `revoked`. Uno `zone_step_up` è sempre e solo `used` |
| `tasselli.access.audit.errors` | `operation` | Scritture di audit degli accessi fallite: `refused_hours`, `sources`, `standing_snapshot`, `references`, `purge`, `prune`, `permanent` e `purge_remembered` per il lavoro ospitato, `access_evaluated` per i punti refresh, elevate e verifica rafforzata, `remembered_issue` e `remembered_rejected` per una concessione o una riga di rifiuto che il login non ha potuto scrivere (il login prosegue e l'errore viene scritto nel log), e `remembered_rejected` per la riga di una sessione ricordata che il refresh ha terminato |
| `tasselli.access.refusals.dropped` | `reason` | Conteggi orari di rifiuti non conservati: `keys` (il limite di chiavi del nodo), `pending` (righe chiuse tenute per un nuovo tentativo oltre il loro limite) e `attempts` (una riga che ha fallito tre svuotamenti) |
| `tasselli.access.refusal_observer.errors` | `reason` | Richieste rifiutate che un `IRequestRefusalObserver` non ha ricevuto o non ha accettato: `failed` (ha lanciato un'eccezione), `timeout` (ha impiegato più di 2 secondi), `busy` (64 chiamate dell'observer erano ancora in corso sul nodo) e `keys` (più di 100.000 combinazioni di sessione, endpoint, codice e motivo sul nodo in un'ora, o 10.000 di quelle con un 503) |

Nessun tag porta un soggetto, un indirizzo, una rete o il testo di una regola.
Imposta un alert su un `tasselli.access.audit.errors`, un
`tasselli.access.refusals.dropped` o un `tasselli.access.refusal_observer.errors` in
crescita: un rifiuto che non si riesce a sottoporre ad audit o a segnalare è la lacuna
che un attaccante sfrutterebbe. Vedi anche
[segnali e metriche della conferma delle azioni](/tasselli-dotnet/0.41.0/en/action-confirmation#signals-and-metrics)
e [rilevamento](/tasselli-dotnet/0.41.0/en/intrusion-detection).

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
- Un `IRequestRefusalObserver` non è registrato come singleton.
- `AllowTenantRelaxation` è attivo senza `AllowTenantZones`.
- `RememberedFactor` è impostato senza `AcknowledgeWeakerLogin`; non ha né zone né
  `AnyNetwork`; imposta `AnyNetwork` senza `AcknowledgeAnyNetworkLogin`; ha un
  `Lifetime` fuori da 1 ora a 30 giorni, o più lungo di
  `SessionMaximumAuthenticationAge`; ha un `MaximumPerSubject` fuori da 1 a 20; ha
  `ExcludedRoles` non validi; oppure non trova alcun `IRememberedFactorStore`
  (lo registra `AddTasselliAccessStore`).
- `ZoneStepUp` è impostato senza `AcknowledgeWeakerStepUp`; non ha zone; oppure ha
  un `MaximumAge` che non è più lungo di `StepUpMaximumAge` o è più lungo di un
  giorno.
- Una zona elencata per `RememberedFactor` o `ZoneStepUp` è sconosciuta, è una zona
  di tenant o un blocco, o è elencata due volte.

`AddTasselliAccessStore<TContext>` fallisce quando `TContext` non mappa le tabelle
qui sopra, quando i contesti della catena di accesso non hanno la mappatura del
dettaglio, quando la cattura degli IP è attiva e la tabella delle sorgenti non è
mappata, e senza `AddTasselliAccess`. Con `RememberedFactor` fallisce anche se
`TContext` non mappa `RememberedFactorConfiguration` e
`AuthenticationAccountConfiguration`, e se il contesto dello store EF delle
sessioni non mappa anche `RememberedFactorConfiguration` con lo stesso nome di
tabella e lo stesso schema, sulla stessa origine dati e sullo stesso database, e
`AuthenticationAuditAccessConfiguration` (uno store delle sessioni di altro tipo non
viene controllato). `MapTasselliAccess` lancia un'eccezione senza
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
| `authentication_access_rules` | Regole dei tenant, e righe riservate il cui id contiene `:`, cosa che un id di regola non può: gli elenchi di paesi (`:countries`), l'accettazione delle attenuazioni da parte di un tenant (`:settings`, scritta solo mentre è true, quindi disattivarla elimina la riga), l'ultimo hash della sorgente delle zone sottoposto ad audit (`:source-hash`) e i claim di scrittura (`:lock`, `:blocks`). Le righe riservate non sono regole: `GET /access/rules` non le elenca mai e non contano per il limite di 32 regole |
| `authentication_remembered_factors` | Solo con `RememberedFactor`. Una riga per concessione: id, account, lo SHA-256 del segreto (univoco, mai il segreto), l'id della zona e la sua impronta (entrambi null per una concessione any-network), il metodo del fattore, l'istante in cui il fattore è stato verificato, la scadenza, le due versioni dell'account all'emissione, l'istante di revoca e quello di creazione, in tick UTC. Nessuna chiave esterna |
| `authentication_audit_access` | Una riga di dettaglio per ogni evento di audit degli accessi, con chiave l'id della riga di audit |
| `authentication_audit_access_sources` | Le partizioni di origine delle righe orarie di rifiuti: id della riga di audit, payload protetto, scadenza. Fuori dall'hash |

Le zone dell'host, le regole dell'host, i blocchi fissi e gli elenchi
di paesi dell'host non vengono persistiti. Tasselli non include migrazioni, quindi
genera la tua dopo aver mappato le quattro tabelle, e la quinta quando attivi
`RememberedFactor`. Le tabelle esistenti non cambiano. Per aggiornare, mappa le
tabelle, genera la migrazione e distribuiscila con il nuovo codice. Finché le tabelle non esistono, la lettura dei blocchi runtime
fallisce e, dopo 5 minuti, le route senza sessione rispondono 503.

La cancellazione di un soggetto elimina le righe del limite di test delle zone
(`access.zone-test.subject`), elimina le righe dei fattori ricordati del soggetto,
imposta a null la chiave dell'autore di un blocco runtime quando il suo autore è il soggetto cancellato, e conserva le righe di
audit e di dettaglio, come fa per ogni tabella di audit. Vedi
[cancellazione di un soggetto](/tasselli-dotnet/0.41.0/en/subject-erasure#what-happens-to-each-table).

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
  fattore può comunque registrare un primo fattore da ogni sua sessione, ovunque
  venga usata.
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
- **Un dispositivo ricordato sopravvive a una disconnessione, di proposito.**
  Uscire termina la sessione, non la concessione, quindi il login successivo da
  quel dispositivo salta il secondo fattore. Per dimenticare un dispositivo,
  chiama `DELETE /remembered-factors` da esso. "Esci dagli altri dispositivi"
  mantiene la concessione del dispositivo che l'ha chiesto e revoca le altre,
  quindi non termina una copia del segreto di quel dispositivo.
  `DELETE /remembered-factors/all` è il reset completo: è il modo per far chiedere
  di nuovo il fattore a ogni dispositivo senza cambiare la password.
- **Un decorator attorno allo store EF delle sessioni salta la revoca delle
  concessioni di revoke-others.** Revoke-all e l'invalidazione dello staff
  revocano le concessioni dentro la transazione dello store EF, quindi un decorator
  che gli delega la mantiene. Revoke-others richiede lo store EF stesso: uno store
  che lo avvolge e ne nasconde l'interfaccia revoca le altre sessioni e lascia le
  loro concessioni, e il controllo all'avvio non guarda attraverso di esso.
- **`SameSite=Strict` mostra il cookie solo alla prima richiesta dello stesso
  sito.** Un login raggiunto da un altro sito (un link in un client di posta, il
  ritorno da un identity provider) non lo porta in quella navigazione, ed è per
  questo che OIDC e il link via email lo leggono sulla richiesta di completamento e
  di riscatto dal tuo sito. Una prima richiesta che arriva da un altro sito e ha
  comunque bisogno della concessione legge l'header che invia un BFF.
- **Oscura il segreto nei log.** Un host che registra richieste o header HTTP deve
  oscurare l'header `X-Tasselli-Remembered-Factor` e il cookie `rf`. Il segreto è
  una credenziale al portatore finché la concessione non termina.
- **La zona di elevazione è la zona della richiesta `/elevate`,** e la zona di
  emissione della prova non viene registrata. `ZoneStepUp` registra un id di zona
  senza impronta, quindi allargare una zona elencata la allarga.
- **Gli endpoint che solo accettano non ottengono la verifica rafforzata più
  lunga.** Un endpoint con il solo `AcceptTasselliStepUp` non dichiara alcun
  requisito, quindi non c'è alcuna età da allungare.

## Limiti e rischi residui

- Un indirizzo IP non è un'identità. Una zona è un'asserzione di un
  amministratore, e un NAT condiviso o l'uscita di una VPN dentro una zona ammette
  chiunque ci sia dietro. I limiti di ampiezza riducono il problema e non lo
  eliminano.
- Per impostazione predefinita non c'è alcun controllo dell'indirizzo a ogni
  richiesta. Una sessione il cui login ha presentato un fattore valido continua a
  funzionare fuori dalla zona finché non scade o non viene revocata, a meno che una
  regola `Deny` non copra `Refresh`, e in quel caso fino al refresh successivo.
  `EvaluateEveryRequest` la rifiuta subito, con i costi descritti in
  [controlla ogni richiesta](/tasselli-dotnet/0.41.0/en/conditional-access#check-every-request).
- I client nativi che raggiungono l'API tramite un load balancer senza BFF sono
  fuori da ogni zona.
- Un gate che posizioni a mano viene controllato alla prima richiesta, non
  all'avvio.
- Le route senza sessione dipendono dallo store dei blocchi: dopo 5 minuti senza
  di esso rispondono 503.
- I blocchi fissi cambiano solo con un deploy.
- Un ticket che la conferma delle azioni ha emesso non viene controllato rispetto
  alla zona quando viene usato, entro il suo `TicketLifetime`. Su un endpoint marcato
  con `RequireTasselliTenant` un `Deny` lo rifiuta comunque.
- Il `/login` della sessione giudica la prova dopo che lo store delle sessioni ha
  avviato la sessione, e la revoca a un rifiuto prima di qualsiasi hook di login,
  quindi un login rifiutato può aver già espulso la sessione più vecchia del
  soggetto a `MaximumSessions`.
- I blocchi non vengono controllati nei punti `StepUp` e `TenantEntry`: una
  sessione che esiste quando un blocco viene aggiunto continua a funzionare sugli
  endpoint protetti fino al refresh successivo o finché il suo access token non
  scade, a meno che `EvaluateEveryRequest` non sia attivo.
- Un `Deny` di zona per un soggetto senza fattore risponde come una password
  errata, quindi un utente con la password giusta che viene rifiutato per la rete
  vede un messaggio di password errata e può reimpostare una password che era
  corretta.
- Dove un endpoint non passa alcun tenant, le regole `StepUp` di un tenant
  seguono il contesto selezionato della sessione, che l'utente controlla.
- I contatori delle richieste bloccate e i segnali sugli indirizzi sono per nodo.
- Le condizioni sul paese sono un filtro: una VPN o un proxy le aggira.
- Un segreto di fattore ricordato rubato funziona finché la sua concessione non
  termina. Uno legato a una zona solo dentro la sua zona, uno any-network da
  qualsiasi luogo, ed è per questo che quell'opzione ha una conferma esplicita
  propria e che le passkey sono la risposta migliore per chi usa molte reti.
- Un fattore ricordato si fida del dispositivo, non della persona: chiunque abbia
  il profilo del browser ha il segreto, e il cookie sopravvive a una
  disconnessione.
- Una sessione ammessa da una concessione sopravvive alla revoca di quella
  concessione fino al suo refresh successivo, al massimo una durata di accesso
  (`InteractiveSessionOptions.AccessLifetime`), e così una sessione il cui login ha
  usato la concessione appena prima che un revoke-all venisse confermato. Il
  refresh la termina.
- L'offerta del secondo fattore dice a chi conosce la password se l'indirizzo è
  dentro una zona elencata: `rememberFactorScope` vale `zone` lì, e `anyNetwork` (o
  nessuna offerta senza `AnyNetwork`) altrove. È l'unico segnale prima che esista
  una sessione; l'esito dell'accesso e i ruoli non cambiano mai l'offerta.
- `ZoneStepUp` registra l'id della zona senza impronta, quindi una zona che allarghi
  in seguito la allarga, entro un giorno.
- Le attenuazioni richiedono l'`AccessPolicyEvaluator` integrato: con un tuo
  evaluator nessuna zona di login, zona di elevazione o concessione si applica.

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
9. Con `RememberedFactor`: accedi da una zona elencata con un fattore e
   `rememberFactor: true`, esci, e accedi di nuovo con il cookie: nessun secondo
   fattore. Da un altro indirizzo il secondo fattore viene chiesto e
   `tasselli.access.remembered.outside` sale (serve un `ISecuritySignalWriter`
   registrato; senza, viene scartato). Dopo `DELETE /remembered-factors` il
   fattore viene chiesto di nuovo.
10. Un tenant che non ha accettato le attenuazioni e richiede l'MFA, o ha una
    regola che chiede un fattore, chiede ancora un fattore valido a una sessione
    ricordata all'ingresso nel tenant.
11. I tuoi log non contengono alcun header `X-Tasselli-Remembered-Factor` né il
    cookie `rf`.
12. Con `EvaluateEveryRequest`: una richiesta autenticata da fuori dalla zona risponde
    403 `Authentication.AccessDenied`, la stessa sessione funziona di nuovo da dentro,
    e l'uscita funziona da entrambe. Provalo su IPv4 e su IPv6.

Per vedere prima una verifica rafforzata in un ambiente di test puoi abbassare
`StepUpMaximumAge` (da 30 secondi a 1 giorno), ma altri valori sono legati a esso:

- `ZoneStepUp.MaximumAge` deve essere più lungo di `StepUpMaximumAge`, altrimenti
  l'avvio fallisce.
- Il `TicketLifetime` della conferma delle azioni, l'età di autenticazione di
  un'azione confermabile e un `ReauthenticationMaximumSessionAge` OIDC non devono
  superarlo, altrimenti l'avvio fallisce.
- Il `ContinuationLifetime` effettivo è limitato a esso, quindi anche la
  continuazione del login si accorcia.
- `RememberedFactor.Lifetime` non può scendere sotto 1 ora qualunque sia
  `StepUpMaximumAge`, quindi verifica la scadenza di una concessione con un
  `TimeProvider` che controlli.
