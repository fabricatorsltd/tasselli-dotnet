# Verificare gli avvisi con un'esercitazione di sicurezza

Usa l'esercitazione di sicurezza per verificare, in un ambiente di test, che
ogni regola di rilevamento su cui conti raggiunga i tuoi sink. L'esercitazione
fa scattare ogni regola che si può esercitare attraverso la tua pipeline HTTP
reale, attende che ogni avviso sia consegnato a ogni sink previsto dal routing
e restituisce un report. Eseguila in CI e prima di una release: un percorso di
avviso che non è mai stato esercitato è un'ipotesi. Disponibile dalla
**0.28.0**.

L'esercitazione richiede l'[intrusion detection](doc:intrusion-detection)
registrata con gli avvisi e, per le regole sugli account, i decoy. Esiste solo
dietro un controllo di accesso: si rifiuta di partire, e la sua route si rifiuta
di essere mappata, fuori da un ambiente di test.

## Cosa fa l'esercitazione

Un'esecuzione ha un id (un GUID che scegli tu) e fa scattare, in quest'ordine:

- `decoy.login.attempt` e `decoy.login.verified`, con un login con password
  dell'account decoy dell'esercitazione;
- `decoy.email-link.request` e `decoy.reset.request`;
- `decoy.staff.reset` e `decoy.staff.impersonation`, i passi dello staff;
- `decoy.credential.presented`, attraverso lo schema bearer e lo scambio
  client-credentials;
- `decoy.session.refused`, attraverso un avvio diretto di sessione con una prova
  che l'esercitazione emette per il proprio decoy, e `decoy.session.probe`,
  attraverso `POST /login` con l'id del decoy dell'esercitazione e una prova
  priva di senso;
- `decoy.collision`, attraverso una chiamata diretta a `ISecuritySignalWriter`
  che rappresenta il tuo hook di collisione;
- `honeypot.hits`, attraverso richieste a un percorso honeypot;
- `fab.alerts.suppressed`, superando il piccolo limite per esecuzione proprio
  dell'esercitazione con una regola usata solo da essa.

Poi attende, fino a `DrillOptions.DeliveryTimeout`, che ogni avviso previsto sia
`Delivered` per ogni sink scelto dal router.

Alcune regole non si possono esercitare e sono coperte solo dai test di
Foundation: `decoy.second-factor.attempt` (per un decoy non esiste alcuna
continuazione), `decoy.email-link.redeemed` e `decoy.reset.redeemed` (a un decoy
non viene mai emesso alcun link), `decoy.oidc.*` (richiede un provider) e
`decoy.passkey.resolved` (richiede una chiave privata).

<!-- TODO(integration): confirm the list and the order of steps against the final SecurityDrill (WP-11). -->

## Conoscere il controllo di accesso

L'esercitazione parte solo quando `DrillOptions.Enabled` è `true` **e** il nome
dell'ambiente dell'host è `Development` oppure è elencato in
`DrillOptions.AllowedEnvironments`.

- `Production` in `AllowedEnvironments` fa fallire la validazione.
- Un ambiente che non è `Development` e non è elencato viene rifiutato con
  `Detection.DrillRefused`.
- `MapFoundationSecurityDrill` genera un'eccezione al momento del mapping fuori
  dal controllo di accesso, quindi un host di produzione che registra la route
  fallisce all'avvio invece di esporla.
- Dentro il controllo di accesso, il decoy dell'esercitazione è violabile per
  costruzione e la sua password è conservata nella voce di registro
  dell'esercitazione. È un'esenzione solo per i test dal controllo
  `AllNodesConfirmed`. Vale solo dentro il controllo di accesso dell'ambiente
  dell'esercitazione.

Il controllo di accesso è la tua configurazione. Un host di produzione
configurato per errore come `Development` e dotato della chiave
dell'esercitazione la eseguirebbe. Non dare una chiave dell'esercitazione a un
host di produzione.

## Registrare l'esercitazione

Crea una chiave per l'esercitazione: almeno 32 byte casuali, conservati nel tuo
secret store, separati dalle chiavi di rilevamento e dei decoy.

```csharp
builder.Services.AddFoundationSecurityDrill(options =>
{
    options.Enabled = true;
    options.Key = [.. Convert.FromBase64String(builder.Configuration["Drill:Key"]!)];
    options.AllowedEnvironments = ["Staging"];
});

app.MapFoundationSecurityDrill();
```

| Opzione | Default | Significato |
| --- | --- | --- |
| `Enabled` | `false` | Attiva l'esercitazione, dentro il controllo di accesso |
| `Key` | nessuno | La chiave del token dell'esercitazione, almeno 32 byte |
| `AllowedEnvironments` | nessuno | Nomi di ambiente oltre a `Development`; mai `Production` |
| `DeliveryTimeout` | 60 secondi | Quanto attende un'esecuzione ogni avviso previsto |

`AddFoundationSecurityDrill` registra `ISecurityDrill` e uno startup filter,
entrambi solo dentro il controllo di accesso. `MapFoundationSecurityDrill`
mappa la route che chiama il tool `fab-drill`.

<!-- TODO(integration): state the route path and its method once WP-11 fixes them. -->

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
- La source genera un'eccezione fuori dal controllo di accesso
  dell'esercitazione.
- Non registrarla su un host di staging che contiene copie di identità reali
  dello staff.

Senza la source il passo di impersonificazione è riportato come `Skipped`. Una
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

`fab-drill` chiama la route dell'esercitazione di un ambiente di test
distribuito. Dipende solo da `HttpClient`:

```bash
dotnet tool install --global Fabricators.Detection.Drill.Tool --version 0.28.0
fab-drill run --url https://staging.example.com --key-file ./drill.key
```

| Argomento | Significato |
| --- | --- |
| `--url` | L'URL di base dell'ambiente di test |
| `--key-file` | Un file che contiene la chiave dell'esercitazione (base64) |
| `--run-id` | Un id di esecuzione; per default un nuovo GUID |
| `--timeout` | Secondi di attesa per il report |

La chiave viene da `--key-file` o dalla variabile d'ambiente `FAB_DRILL_KEY`, e
mai da un argomento della riga di comando, perché gli argomenti compaiono
nell'elenco dei processi e nella cronologia della shell. Il tool stampa il
report come JSON ed esce con `0` quando ogni passo è riuscito, `1` quando un
passo è fallito e `2` per un errore d'uso.

<!-- TODO(integration): confirm the exact flags, the key file format and the exit codes against WP-12. -->

## Leggere il report

La route e `ISecurityDrill` restituiscono lo stesso `DrillReport`:

```json
{
  "runId": "5d0c6f8e-2a4b-4c11-9a52-0e0b6a1f3c77",
  "passed": false,
  "steps": [
    { "rule": "decoy.login.attempt", "status": "Passed", "reason": null },
    { "rule": "honeypot.hits", "status": "Skipped", "reason": "HoneypotOptions.TrustedClientAddress is false" }
  ]
}
```

| Stato | Significato |
| --- | --- |
| `Passed` | L'avviso previsto è stato consegnato a ogni sink previsto dal routing |
| `Failed` | Non è stato consegnato in tempo; `reason` ne indica il motivo |
| `Skipped` | Il passo non può girare su questo host; `reason` ne indica il motivo |

`passed` è `true` quando nessun passo è fallito. Un passo saltato non fa fallire
l'esecuzione, quindi leggi quelli saltati:

- Il passo honeypot richiede `HoneypotOptions.TrustedClientAddress`. Dietro un
  proxy dove vale `false`, gli hit raggiungono solo l'aggregato globale, e
  l'esercitazione riporta il passo come saltato invece di darlo per riuscito o
  fallito.
- Il passo di impersonificazione richiede un `IDrillStaffSessionSource`.

`Detection.DrillFailed` è il codice di errore per un'esecuzione che non ha visto
consegnati tutti gli avvisi previsti.

<!-- TODO(integration): confirm where Detection.DrillFailed surfaces (report only, or an exception) against WP-11. -->

## Come viene autenticata una richiesta

Ogni richiesta dell'esercitazione porta un header
`Authorization: Drill <runId>.<nonce>.<timestamp>.<mac>`. Il mac è un
HMAC-SHA256 sotto `DrillOptions.Key` calcolato su metodo, percorso e query,
SHA-256 del body, id dell'esecuzione, nonce e timestamp. Una richiesta è valida
per 5 minuti. L'host ricorda ogni coppia `(runId, nonce)` per 10 minuti e rifiuta
un secondo uso, quindi un'esecuzione invia molte richieste e nessuna può essere
riprodotta o reindirizzata a un altro percorso.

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

Al termine di un'esecuzione, Foundation elimina per id dell'esecuzione i segnali,
i marker di deduplicazione e le consegne dell'esercitazione. Un job di pulizia
elimina quelli lasciati da un'esecuzione interrotta da un crash quando hanno più
di un'ora.

Foundation crea un account decoy e una credenziale dell'esercitazione per
ambiente alla prima esecuzione, nel placement `drill`, e li riusa, così i
residui non crescono a ogni esecuzione. Un'esecuzione lascia queste righe nel
database di un ambiente di test, e nessuna API può eliminarle:

- le righe `authentication_audit` dell'account dell'esercitazione
  (`PasswordSet` e una riga `PasswordRejected` per esecuzione), le sue righe di
  access context, che scadono con la loro conservazione, e le sue voci
  dell'access chain, che non vengono mai eliminate;
- l'account dell'esercitazione e le sue righe di password;
- le righe `action_limits` per il login dell'esercitazione e la partizione
  TEST-NET-2, che la pulizia del limiter rimuove quando le loro finestre
  scadono.

Per un decoy non viene inviata alcuna mail, quindi l'outbox delle mail non
contiene nulla di un'esercitazione. Non puntare un'esercitazione a un database
il cui audit trail devi mantenere privo di righe di test.

<!-- TODO(integration): confirm the residue list and the janitor age against WP-11. -->

## Errori

| Codice | Causa |
| --- | --- |
| `Detection.DrillRefused` | L'esercitazione è disattivata o l'ambiente non è ammesso |
| `Detection.DrillFailed` | Un'esecuzione non ha visto consegnati tutti gli avvisi previsti |

Prossimo passo: [torna all'intrusion detection](doc:intrusion-detection) per le
chiavi, i sink e le operazioni che l'esercitazione verifica.
