# Verificare gli avvisi con un'esercitazione di sicurezza

Usa l'esercitazione di sicurezza per verificare, in un ambiente di test, che
ogni regola di rilevamento su cui conti raggiunga i tuoi sink. L'esercitazione
fa scattare ogni regola che si può esercitare attraverso la tua pipeline HTTP
reale, attende che ogni avviso sia consegnato a ogni sink previsto dal routing
e restituisce un report. Eseguila in CI e prima di una release: un percorso di
avviso che non è mai stato esercitato è un'ipotesi.

L'esercitazione richiede il [rilevamento delle intrusioni](/tasselli-dotnet/0.40.0/en/intrusion-detection)
registrata con gli avvisi e, per le regole sugli account, i decoy. Esiste solo
dietro un controllo di accesso: si rifiuta di partire, e la sua route si rifiuta
di essere mappata, fuori da un ambiente di test.

## Cosa fa l'esercitazione

Un'esecuzione ha un id (un GUID che scegli tu) e fa scattare, in quest'ordine:

- `decoy.login.attempt` e `decoy.login.verified`, con un login con password
  dell'account decoy dell'esercitazione;
- `decoy.email-link.request` e `decoy.reset.request`;
- `decoy.staff.reset` e `decoy.staff.impersonation`, i passi dello staff;
- `decoy.credential.presented`, tramite lo schema bearer e lo scambio
  client-credentials;
- `decoy.session.refused`, tramite un avvio diretto di sessione con una prova
  che l'esercitazione crea per il suo decoy, e `decoy.session.probe`, tramite
  `POST /login` con l'id del decoy dell'esercitazione e una prova priva di senso;
- `decoy.collision`, tramite una chiamata diretta a `ISecuritySignalWriter` che
  rappresenta il tuo hook di collisione;
- `honeypot.hits`, tramite richieste a un percorso honeypot.

Attende, fino a `DrillOptions.DeliveryTimeout`, che ognuno di questi avvisi sia
`Delivered` per ogni sink scelto dal router. Poi esegue il passo dei limiti, che
supera il piccolo limite per esecuzione dell'esercitazione con una regola solo
dell'esercitazione e attende il riepilogo del limite. Il report chiama questo
passo `tasselli.drill.cap`. Infine attende che finiscano le consegne del passo dei
limiti, così nessun sink resta a metà invio quando le righe vengono cancellate.

Un'esecuzione dura quindi fino a circa tre volte `DeliveryTimeout` più la
pulizia. Un'esecuzione genera circa `DetectionOptions.MaxDrillAlertsPerRun`
avvisi, ciascuno verso ogni sink, quindi un sink di posta invia circa altrettante
mail `[DRILL]` per esecuzione. Le esecuzioni non si sovrappongono: un host esegue
una sola esercitazione alla volta.

Alcune regole non si possono provare con l'esercitazione e sono coperte solo dai
test di Tasselli: `decoy.second-factor.attempt` (per un decoy non esiste una
continuazione), `decoy.email-link.redeemed` e `decoy.reset.redeemed` (a un decoy
non viene mai emesso un link), `decoy.oidc.*` (serve un provider) e
`decoy.passkey.resolved` (serve una chiave privata).

## Conoscere il controllo di accesso

L'esercitazione gira solo quando `DrillOptions.Enabled` è `true` **e** il nome
dell'ambiente dell'host è `Development` oppure è elencato in
`DrillOptions.AllowedEnvironments`.

- `Production` in `AllowedEnvironments` è sempre un errore, anche dove il
  controllo di accesso sarebbe chiuso.
- `AddTasselliSecurityDrill` fuori dal controllo di accesso non registra nulla
  e non lancia eccezioni, così lo stesso codice di avvio può girare in ogni
  ambiente.
- `MapTasselliSecurityDrill` fuori dal controllo di accesso lancia
  `Detection.DrillRefused`. Chiamalo solo dietro una tua condizione (lo stesso
  controllo sull'ambiente), così un host fuori dal controllo non fallisce
  all'avvio.
- Una chiamata all'esercitazione su un host con il controllo chiuso rifiuta con
  `Detection.DrillRefused`, e la route risponde `404`.
- Dentro il controllo di accesso, il decoy dell'esercitazione è creato
  dall'esercitazione stessa e la sua password è tenuta nella voce di registro
  dell'esercitazione. I decoy dell'esercitazione sono raggiungibili solo dentro
  il controllo di accesso.

Il controllo di accesso è la tua configurazione. Un host di produzione
configurato per errore come `Development` e dotato della chiave
dell'esercitazione eseguirebbe l'esercitazione. Non dare mai una chiave
dell'esercitazione a un host di produzione.

## Registrare l'esercitazione

Crea una chiave per l'esercitazione: almeno 32 byte casuali, conservati nel tuo
secret store, separati dalle chiavi di rilevamento e dei decoy.

```csharp
builder.Services.AddTasselliSecurityDrill(options =>
{
    options.Enabled = true;
    options.Key = [.. Convert.FromBase64String(builder.Configuration["Drill:Key"]!)];
    options.AllowedEnvironments = ["Staging"];
});

app.MapTasselliSecurityDrill();
```

| Opzione | Predefinito | Significato |
| --- | --- | --- |
| `Enabled` | `false` | Attiva l'esercitazione, dentro il controllo di accesso |
| `Key` | nessuno | La chiave del token dell'esercitazione, almeno 32 byte |
| `AllowedEnvironments` | nessuno | Nomi di ambiente oltre a `Development`; mai `Production` |
| `DeliveryTimeout` | 60 secondi | Quanto attende un'esecuzione ogni avviso previsto |

`AddTasselliSecurityDrill` registra `ISecurityDrill` e uno startup filter,
entrambi solo dentro il controllo di accesso. `MapTasselliSecurityDrill`
mappa la route che chiama il tool `tasselli-drill`.

### La route

`MapTasselliSecurityDrill` mappa `POST /security/drill`
(`SecurityDrillRegistration.RoutePath`). La route non ha un'autenticazione
propria: richiede il token dell'esercitazione che il middleware dell'esercitazione
ha verificato per quella stessa richiesta. Il corpo è JSON:

```json
{ "runId": "5d0c6f8e-2a4b-4c11-9a52-0e0b6a1f3c77", "includeStaffSteps": true }
```

`includeStaffSteps` è facoltativo e vale `true` per impostazione predefinita. La
route risponde:

| Stato | Significato |
| --- | --- |
| `200` | Il report come JSON, **anche quando un passo è fallito**: leggi `passed` |
| `400` | Il corpo è malformato, oppure il suo id di esecuzione differisce da quello del token |
| `401` | Il token manca, non è valido o è già stato usato |
| `404` | Il controllo di accesso è chiuso |

`DrillOptions.DeliveryTimeout` limita ogni attesa, e un'esecuzione attende fino a
tre volte, quindi imposta un timeout del client almeno altrettanto lungo.

### Aggiungere i passi dello staff

Il passo di impersonificazione richiede una sessione dello staff. Implementa
`IDrillStaffSessionSource` per fornirla:

```csharp
public sealed class DrillStaffSessionSource(IHostEnvironment environment) : IDrillStaffSessionSource
{
    public ValueTask<(SessionIdentity Actor, ImpersonationGrant Grant, string ActorKey)> GetAsync(
        CancellationToken cancellationToken
    )
    {
        if (!environment.IsEnvironment("Staging"))
        {
            throw new InvalidOperationException("The drill staff session exists only in Staging.");
        }
        return ValueTask.FromResult(DrillStaff.Create());
    }
}

builder.Services.AddSingleton<IDrillStaffSessionSource, DrillStaffSessionSource>();
```

Regole:

- L'account è un account di test dedicato dello staff, mai una persona reale.
- Il tuo authorizer dell'impersonificazione ammette quell'account solo per i
  decoy dell'esercitazione, le voci con `Drill = true`.
- La sorgente genera un'eccezione fuori dal controllo di accesso
  dell'esercitazione.
- Non registrarla su un host di staging che contiene copie di identità reali
  dello staff.

Senza la sorgente il passo di impersonificazione è riportato come `Skipped`. Una
richiesta può anche escludere i passi dello staff con
`DrillRequest.IncludeStaffSteps = false`.

## Eseguire l'esercitazione in un test

Chiama `ISecurityDrill.RunAsync` con un `HttpClient` che raggiunge la pipeline
dell'host stesso. Con `WebApplicationFactory` è il client della factory:

```csharp
await using WebApplicationFactory<Program> factory = new StagingFactory();
using HttpClient client = factory.CreateClient();
ISecurityDrill drill = factory.Services.GetRequiredService<ISecurityDrill>();

DrillReport report = await drill.RunAsync(
    new DrillRequest(Guid.NewGuid()),
    client,
    cancellationToken
);

string failed = string.Join(", ", report.Steps
    .Where(step => step.Status == DrillStepStatus.Failed)
    .Select(step => step.Rule));
Assert.True(report.Passed, failed);
```

Un'esecuzione è ripetibile: una seconda esecuzione di seguito passa allo stesso
modo, perché ogni segnale, chiave di deduplicazione e limite include l'id
dell'esecuzione, quindi un'esecuzione successiva non si fonde mai con gli avvisi
di una precedente.

## Eseguire l'esercitazione dalla riga di comando

`tasselli-drill` chiama la route dell'esercitazione di un ambiente di test già
distribuito. Dipende solo da `HttpClient`:

```bash
dotnet tool install --global Tasselli.Detection.Drill.Tool --version 0.40.0
tasselli-drill run --url https://staging.example.com --key-file ./drill.key
```

Il testo d'uso completo:

```text
Usage: tasselli-drill run --url <base-url> [--key-file <path>] [options]

Runs the Tasselli security drill against a test environment and
prints the report as JSON on stdout. Exit codes:
  0 every step passed or was skipped    3 no answer (network, TLS, timeout)
  1 at least one step failed            4 host refused the token (401)
  2 usage error, nothing was sent       5 drill gate closed or no route (404)
                                        6 any other answer

Options:
  --url <base-url>      Base address of the host, https by default.
  --key-file <path>     File with the drill key (see below). When
                        absent the key is read from TASSELLI_DRILL_KEY.
  --run-id <guid>       Run id; a new one by default.
  --timeout <seconds>   Total time to wait, 1 to 3600, default 600. A run
                        lasts about three times the host's
                        DrillOptions.DeliveryTimeout plus cleanup.
  --skip-staff-steps    Skip the staff reset and impersonation steps.
  --allow-http          Allow http, for localhost, 127.0.0.1 and ::1 only.
  -h, --help            Show this text.

Key: the bytes the host configured as DrillOptions.Key (at least 32),
written as hex or base64 text, whitespace ignored (wrapped lines are
fine), with an optional "hex:" or "base64:" prefix. It is never
accepted as an argument. The drill runs only in a test
environment; never give this tool a production host.
```

- La chiave arriva da `--key-file` o dalla variabile d'ambiente `TASSELLI_DRILL_KEY`,
  e il file vince quando sono presenti entrambi. Sono i byte che hai configurato
  come `DrillOptions.Key`, scritti come testo esadecimale o base64. Non è mai un
  argomento, perché gli argomenti compaiono negli elenchi dei processi e nella
  cronologia della shell.
- Il timeout predefinito è 600 secondi, sufficiente per un'esecuzione di tre
  timeout di consegna da 60 secondi ciascuno, predefiniti, più la pulizia.
  Aumentalo quando aumenti `DeliveryTimeout`.
- Su un sistema diverso da Windows, un file della chiave leggibile dal gruppo o
  da altri fa stampare un avviso al tool. Un file della chiave oltre 4096 byte
  viene rifiutato con codice di uscita `2`.
- `--allow-http` accetta `http` solo per indirizzi loopback.
- `--skip-staff-steps` invia `includeStaffSteps: false`.
- Il tool stampa il report come JSON sullo standard output e un riepilogo sullo
  standard error, così puoi inoltrare il report a un file o a uno strumento JSON.

| Codice di uscita | Significato |
| --- | --- |
| `0` | Almeno un passo è riuscito e nessuno è fallito |
| `1` | Almeno un passo è fallito o nessuno è riuscito, anche quando il report dice `passed: true` |
| `2` | Un errore d'uso: non è stato inviato nulla |
| `3` | Nessuna risposta: un errore di rete o TLS, oppure il timeout |
| `4` | L'host ha rifiutato il token (`401`); il messaggio copre anche un proxy che riscrive il percorso |
| `5` | Il controllo di accesso è chiuso o la route manca (`404`) |
| `6` | Qualsiasi altra risposta |

## Leggere il report

La route e `ISecurityDrill` restituiscono lo stesso `DrillReport`:

```json
{
  "runId": "5d0c6f8e-2a4b-4c11-9a52-0e0b6a1f3c77",
  "passed": false,
  "steps": [
    { "rule": "decoy.login.attempt", "status": "Passed", "reason": null },
    { "rule": "honeypot.hits", "status": "Skipped", "reason": "TrustedClientAddress is false, so a drill source address has no partition and hits reach only the global aggregate" }
  ]
}
```

| Stato | Significato |
| --- | --- |
| `Passed` | L'avviso previsto è stato consegnato a ogni sink instradato |
| `Failed` | Non è stato consegnato in tempo, o il passo è fallito; `reason` ne spiega il motivo |
| `Skipped` | Il passo non può girare su questo host; `reason` ne spiega il motivo |

`passed` è `true` quando almeno un passo è riuscito e nessuno è fallito. Un passo
saltato non fa fallire l'esecuzione, quindi leggi quelli saltati. Motivi tipici:

- Un passo che richiede una funzione che non hai registrato (login con password,
  login con link per email, reset della password, credenziali, sessioni
  interattive) viene saltato e il motivo la nomina. Se i decoy non sono
  registrati, ogni passo sui decoy viene saltato.
- Il passo honeypot richiede `UseTasselliHoneypots` e
  `HoneypotOptions.TrustedClientAddress`. Dietro un proxy dove è `false`, le
  visite raggiungono solo l'aggregato globale e il passo viene saltato.
- Il passo di impersonificazione richiede un `IDrillStaffSessionSource`.
- I passi dello staff vengono saltati quando la richiesta li esclude.

Un passo fallisce con un motivo come "no alert was created for the rule" o "a
sink refused the alert for good". Quando i decoy dell'esercitazione non si possono
creare, ogni passo che ne ha bisogno fallisce e nomina l'errore. Il passo honeypot fallisce anche su un host
che serve solo HTTPS, perché l'esercitazione chiama l'host in loopback e il
loopback convalida il certificato. Un'esecuzione fallita è riportata come
`passed: false` con una risposta `200`. `Detection.DrillFailed` è il codice di
errore definito per questo caso ed è riservato; questa versione segnala il fallimento nel
report e non lancia nulla.

## Come viene autenticata una richiesta

Ogni richiesta dell'esercitazione porta un'intestazione
`Authorization: Drill <runId>.<nonce>.<timestamp>.<mac>`. Il mac è un
HMAC-SHA256 con `DrillOptions.Key` calcolato su metodo, percorso e query, SHA-256
del corpo, id dell'esecuzione, nonce e timestamp. Una richiesta è valida per 5
minuti. Ogni nodo ricorda ogni coppia `(runId, nonce)` per 11 minuti (5 minuti di finestra per lato, più uno) e rifiuta un
secondo uso, quindi un'esecuzione invia molte richieste e nessuna può essere
riproposta o dirottata su un altro percorso.

Ne derivano due limiti. La memoria dei replay è per nodo, quindi un token
riproposto a un altro nodo della stessa flotta non viene rifiutato dalla memoria
di quel nodo. Il token non è legato a un host: funziona su qualsiasi host che
condivide la chiave, entro 5 minuti. Dai a ogni ambiente la propria chiave
dell'esercitazione.

## Indirizzi di origine

Con `WebApplicationFactory` l'indirizzo remoto è vuoto e la partizione di rete è
`anonymous`. Dentro il controllo di accesso, e solo per le richieste che portano
un token valido dell'esercitazione, uno startup filter imposta l'indirizzo
remoto a un indirizzo di `198.51.100.0/24` (TEST-NET-2, mai instradato), così i
passi honeypot e dei limiti di rete hanno una partizione reale e isolata. Poiché
quel filtro tocca solo le richieste con un token valido, un client reale non ne
è mai toccato.

## Cosa lascia un'esecuzione

Ogni segnale e avviso dell'esercitazione porta `Drill = true` e l'id
dell'esecuzione. I payload dei webhook riportano `"drill": true` e gli oggetti
delle mail iniziano con `[DRILL]`, così nessuno scambia un avviso
dell'esercitazione per un incidente.

Dopo un'esecuzione, Tasselli cancella segnali, marcatori di deduplicazione e
consegne dell'esercitazione per id di esecuzione. Un job di pulizia cancella
quelli lasciati da un'esecuzione interrotta quando hanno più di un'ora.

Tasselli crea un account decoy dell'esercitazione e due credenziali piantate
(un token bearer e un segreto di scambio) alla prima esecuzione, nel placement
`drill`, e li riusa, così i residui non crescono a ogni esecuzione. Ecco cosa
significa:

- Il placement `drill` raggiunge le porte del tuo prodotto
  (`IDecoyAccountWriter`, `IDecoyPersonaSource`). Trattalo come un placement
  usa e getta che non è un tenant reale.
- `DecoyEntry.PlantedSecret` dell'account dell'esercitazione contiene la password
  dell'account, quindi la contengono anche il registro e un export escrow. È
  casuale e mai violabile.
- Un'esecuzione lascia queste righe nel database di un ambiente di test, e
  nessuna API può cancellarle: le righe `authentication_audit` dell'account
  dell'esercitazione (`PasswordSet` e, per ogni esecuzione, `PasswordRejected`,
  `PasswordResetIssued`, `Verified`, `SessionCreated` e `SessionRevoked`) e una
  riga di sessione revocata, le sue righe dell'access context, che scadono con la
  loro conservazione, e le sue voci della catena degli accessi, che non vengono
  mai cancellate; l'account e le sue righe di password; e le righe
  `action_limits` del login dell'esercitazione e della partizione TEST-NET-2, che
  la pulizia del limitatore rimuove quando le loro finestre passano.

Per un decoy non viene inviata alcuna mail, quindi l'outbox della posta non
contiene nulla di un'esercitazione. Non puntare un'esercitazione su un database
il cui audit trail deve restare privo di righe di test.

### Disattivare l'esercitazione

**Ritira i decoy dell'esercitazione prima di spegnerla.** Lo sweep dei decoy
recupera i fallimenti dei decoy da `authentication_audit`. Quando il controllo di
accesso è chiuso, un nodo non tratta più le righe del placement `drill` come
righe dell'esercitazione, quindi recupererebbe le righe di audit passate
dell'esercitazione come avvisi ordinari sul placement `drill`. Ritira le voci con
`IDecoyProvisioner.RetireAsync` mentre il controllo di accesso è ancora aperto,
poi disattiva l'esercitazione.

## Errori

| Codice | Causa |
| --- | --- |
| `Detection.DrillRefused` | L'esercitazione è disattivata o l'ambiente non è consentito; `MapTasselliSecurityDrill` e una chiamata all'esercitazione fuori dal controllo di accesso |
| `Detection.DrillFailed` | Riservato; questa versione segnala un'esecuzione fallita nel report |

Prossimo passo: [torna al rilevamento delle intrusioni](/tasselli-dotnet/0.40.0/en/intrusion-detection)
per le chiavi, i sink e le operazioni che l'esercitazione dimostra.
