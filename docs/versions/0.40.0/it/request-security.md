# Proteggere le richieste del browser e delle macchine

Obiettivo: imporre la protezione delle scritture del browser e distinguere le
sessioni umane dalle credenziali delle macchine. Il solo riferimento a un
pacchetto non protegge un endpoint.

## Scritture del browser

Configura autenticazione e autorizzazione nel prodotto. Installa un controllo
antiforgery che le impone dopo l'autorizzazione. Chiamare solo UseAntiforgery
non impone la convalida del token su ogni scrittura JSON. Le scritture anonime
basate su cookie devono aderire con RequireAntiforgery; le route di macchine o
webhook già esaminate possono rinunciarvi con DisableAntiforgery mantenendo la
propria autenticazione.

Errore atteso: una prova antiforgery assente o non valida rifiuta la scrittura
prima che il gestore modifichi i dati. Un cookie di login valido da solo non
basta.

## Indirizzo client attendibile

Usa GetClientIp o GetClientIpPartition per l'audit e per partizionare il rate
limit. Non considerare mai autorevoli le intestazioni grezze di Cloudflare o di
inoltro. L'inoltro autenticato da un BFF si abilita esplicitamente e richiede
una prova su un'intestazione IP sovrascritta. Tasselli rimuove la prova di
inoltro prima del middleware successivo.

Un BFF può aggiungere `X-Forwarded-Proto` e `X-Forwarded-Host` nel punto in cui invia
le sue richieste all'API. Prendi entrambi dall'indirizzo pubblico nella sua
configurazione, mai dalla richiesta del browser. L'API li accetta solo dai proxy che
elenchi in `CreateForwardedHeadersOptions`. Non inviare l'indirizzo del client in
`X-Forwarded-For`: lì Tasselli non lo legge.

## Chiavi API

IApiKeyManager restituisce il materiale casuale della chiave una sola volta. La
persistenza conserva gli hash. L'host registra il suo contesto EF, entrambe le
configurazioni di consumer e chiavi API, lo schema di autenticazione con nome e
l'autorizzazione per scope. Emissione e revoca sono operazioni amministrative.
Uno scope non stabilisce l'appartenenza a un tenant. Una chiave sopravvive alla
sessione che l'ha emessa, quindi rifiuta `IssueAsync` durante un'impersonificazione
dello staff: Tasselli non sa chi lo chiede.

Il ciclo di vita carica lo snapshot delle chiavi prima che l'avvio termini. In
caso di errori successivi l'ultimo snapshot valido resta utilizzabile solo
entro MaximumStaleAge, poi la risoluzione fallisce in modo chiuso. La
convergenza della revoca tra repliche segue RefreshInterval; un'invalidazione
globale immediata richiede infrastruttura del prodotto.

Una volta registrato, quel provider risponde per ogni schema API key dell'host.
Uno schema aggiunto con `AddApiKey` che imposta anche `Keys` o `Validator` ferma
l'avvio: il messaggio indica lo schema e che cosa togliere, così le chiavi
rimaste nelle impostazioni dopo il passaggio al provider non vengono né accettate
né dimenticate. Se quelle chiavi arrivano con un ricaricamento successivo delle
opzioni, o se lo schema è stato aggiunto con `AddScheme`, falliscono invece le sue
richieste. `Keys` e `Validator` sono per un host senza il provider.

Uno schema senza `Keys` accetta ogni chiave attiva del provider. Per riservarlo a
pochi client, richiedi uno scope sui suoi endpoint o rifiuta gli altri in
`AdmitAsync`.

`ApiKeyAuthenticationOptions.AdmitAsync` è il punto in cui il prodotto aggancia
quel controllo. Viene eseguito dopo che una chiave corrisponde, tramite lo
snapshot, `Validator` o `Keys`, con la richiesta, il principal (con i claim di
consumer e id della chiave quando lo snapshot l'ha risolto) e il token di
annullamento della richiesta, e risponde se la richiesta può proseguire, per un
prodotto che ricontrolla il client o la credenziale a ogni richiesta (revocata,
sospesa, piano cambiato). Una chiave assente, troppo lunga o sconosciuta non lo
raggiunge mai. `false` o un'eccezione falliscono come una chiave sconosciuta,
con lo stesso 401, e di un'eccezione viene registrato solo il tipo. Lo snapshot
registra l'uso quando la chiave corrisponde, prima dell'hook, quindi una chiave
rifiutata aggiorna comunque l'ora dell'ultimo uso. L'hook viene eseguito a ogni
richiesta con una chiave corrispondente, prima del rate limiter, quindi un
client rifiutato può comunque sollecitare lo store dietro l'hook alla piena
frequenza delle richieste: metti in cache ciò che legge e tienilo veloce:

```csharp
builder.Services
    .AddAuthentication()
    .AddApiKey(options =>
        options.AdmitAsync = (context, principal, cancellationToken) =>
            context.RequestServices
                .GetRequiredService<IClientStanding>()
                .IsActiveAsync(
                    principal.FindFirstValue(TasselliClaimTypes.KeyId),
                    cancellationToken
                )
    );
```

`IClientStanding` rappresenta il servizio del prodotto.

Con `AdmitAsync` un client non può distinguere una chiave revocata da
un'indisponibilità dello store del prodotto: entrambe rispondono 401, e un client
automatico smette di riprovare. Per distinguerle imposta invece
`EvaluateAdmissionAsync`. Viene eseguito nello stesso punto, con gli stessi
argomenti e a ogni richiesta con una chiave corrispondente, e restituisce un
`ApiKeyAdmission`. Impostare entrambi gli hook fa fallire la validazione delle
opzioni:

```csharp
options.EvaluateAdmissionAsync = async (context, principal, cancellationToken) =>
    await context.RequestServices
        .GetRequiredService<IClientStanding>()
        .IsActiveAsync(
            principal.FindFirstValue(TasselliClaimTypes.KeyId),
            cancellationToken
        )
        ? ApiKeyAdmission.Admitted
        : ApiKeyAdmission.Refused;
```

- `Admitted` lascia proseguire la richiesta, e `Refused` risponde con il 401 di
  una chiave sconosciuta.
- `Unavailable(retryAfter)` dice che il controllo non è stato possibile. La
  richiesta non è autenticata, e il suo challenge risponde 503 con `Retry-After`,
  senza `WWW-Authenticate` e con l'errore `Authentication.ApiKeyCheckUnavailable`.
  L'attesa è arrotondata per eccesso ai secondi interi e tenuta tra un secondo e
  un'ora; se manca vale 30 secondi.
- Un'eccezione o un timeout nell'hook valgono come `Unavailable()`, e ne viene
  registrato solo il tipo. Passa solo l'annullamento della richiesta stessa.

Una chiave sconosciuta risponde 401 senza chiamare l'hook, quindi un 503 conferma
a chi lo riceve che la chiave corrisponde: solo chi possiede già una chiave
corrispondente viene a sapere che il controllo non è disponibile.

Un controllo non disponibile non dà alcun risultato di autenticazione, invece di
un fallimento, quindi il codice che conta `AuthenticateResult.Failure` non scambia
un'indisponibilità per un attacco alle credenziali. Ne consegue che:

- Un endpoint che consente l'accesso anonimo viene eseguito senza l'identità della
  chiave, come per una chiave rifiutata.
- Quando un altro schema della policy autentica la richiesta, questa prosegue con
  quella sola identità. Se quell'identità non è autorizzata, lo schema API key
  risponde 503 invece di 403, perché la chiave poteva concedere ciò che manca.
- ASP.NET Core esegue il challenge di ogni schema di una policy, uno dopo l'altro,
  e lo schema API key scrive un corpo, quindi elencalo per ultimo: uno schema
  successivo che imposta uno stato fallisce sulla risposta già iniziata. Tra più
  schemi API key risponde il primo a ricevere il challenge.
  `WithTasselliDenials()` scrive una sola risposta per l'intera policy, 503 quando
  uno qualsiasi degli schemi API key della policy non è disponibile; vedi
  [autorizzazione](/tasselli-dotnet/0.40.0/en/authorization).

## Sessioni umane

Nello stack legacy rilasciato, le righe di refresh e il contatore delle
sessioni condividono un unico database. La revoca le aggiorna in una
transazione. IUserSessionStore è l'unico proprietario del contatore. I
prodotti implementano IAccessTokenIssuer e impongono il contatore sulle
richieste protette. Le prove di replay dei refresh token devono restare fino
alla scadenza.

Un adattatore separato e completo per sessioni a token opachi fornisce i
profili cookie/CSRF e bearer/binding nativo, la rotazione atomica e la
convalida autorevole delle richieste. Il suo contatore ha un solo scrittore
nello store di autenticazione e sessioni. Non adotta automaticamente le
sessioni legacy. La sua prova X-Session-CSRF è distinta dalla convenzione
antiforgery precedente; quando lo adotti mantieni la protezione delle
scritture anonime e configura esplicitamente le policy del prodotto. Vedi
[autenticazione forte e sessioni](/tasselli-dotnet/0.40.0/en/strong-authentication).

## Verificare il confine

Prova token mancanti, snapshot scaduti, intestazioni di inoltro contraffatte,
chiavi revocate, scope insufficienti e accessi tra tenant attraverso la vera
pipeline dell'host. Questi controlli stanno accanto ai test di integrazione
dell'autorizzazione del prodotto.

Avanti: [autenticazione forte](/tasselli-dotnet/0.40.0/en/strong-authentication) e
[API HTTP del Kernel](/tasselli-dotnet/0.40.0/en/api.tasselli.kernel.aspnetcore).
