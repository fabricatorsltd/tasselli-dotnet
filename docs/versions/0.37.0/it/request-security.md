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

## Chiavi API

IApiKeyManager restituisce il materiale casuale della chiave una sola volta. La
persistenza conserva gli hash. L'host registra il suo contesto EF, entrambe le
configurazioni di consumer e chiavi API, lo schema di autenticazione con nome e
l'autorizzazione per scope. Emissione e revoca sono operazioni amministrative.
Uno scope non stabilisce l'appartenenza a un tenant.

Il ciclo di vita carica lo snapshot delle chiavi prima che l'avvio termini. In
caso di errori successivi l'ultimo snapshot valido resta utilizzabile solo
entro MaximumStaleAge, poi la risoluzione fallisce in modo chiuso. La
convergenza della revoca tra repliche segue RefreshInterval; un'invalidazione
globale immediata richiede infrastruttura del prodotto.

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
[autenticazione forte e sessioni](/tasselli-dotnet/0.37.0/en/strong-authentication).

## Verificare il confine

Prova token mancanti, snapshot scaduti, intestazioni di inoltro contraffatte,
chiavi revocate, scope insufficienti e accessi tra tenant attraverso la vera
pipeline dell'host. Questi controlli stanno accanto ai test di integrazione
dell'autorizzazione del prodotto.

Avanti: [autenticazione forte](/tasselli-dotnet/0.37.0/en/strong-authentication) e
[API HTTP del Kernel](/tasselli-dotnet/0.37.0/en/api.tasselli.kernel.aspnetcore).
