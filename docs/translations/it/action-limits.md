# Limitare in modo durevole le azioni di sicurezza

Usa `IActionLimiter` per limiti che devono valere tra istanze e riavvii, come 3
mail di recupero per indirizzo all'ora o 20 reset di sicurezza per attore al
giorno. Il rate limiter HTTP continua a proteggere gli endpoint; questo limiter
protegge una singola azione di business dentro la sua transazione. Questa API
non è ancora rilasciata; segue la 0.21.4.

## Registrare il limiter

Referenzia `Fabricators.Authentication.EntityFrameworkCore`, applica il mapping
e genera la migrazione con il tuo tooling EF:

```csharp
modelBuilder.ApplyConfiguration(new ActionLimitConfiguration("security"));
services.AddFoundationActionLimiter<AppDbContext>(options =>
    options.PartitionKey = [.. Convert.FromBase64String(limitKeyFromVault)]
);
```

`PartitionKey` è obbligatoria: un segreto dell'host di almeno 32 byte casuali,
letto dal tuo archivio di segreti e mai da file di configurazione sotto
controllo di versione. Senza di essa l'avvio fallisce. Tutte le repliche devono
usare la stessa chiave; ruotarla fa ripartire da zero ogni limite.
`AddFoundationActionLimiter` usa l'`AppDbContext` con ciclo di vita scoped. Con una context
factory, costruisci `new EfActionLimiter<AppDbContext>(context, options)` sul
contesto che possiede la transazione. La tabella `action_limits` ha una riga per chiave:
il digest della chiave, il nome del limite, la finestra in tick, le acquisizioni
ancora dentro la finestra e una scadenza indicizzata.

## Acquisire dentro la transazione del chiamante

```csharp
await using IDbContextTransaction transaction =
    await context.Database.BeginTransactionAsync(cancellationToken);
Result limit = await limiter.TryAcquireAsync(
    [
        new("reset.target", targetUserId, TimeSpan.FromDays(1), 3),
        new("reset.actor", actorUserId, TimeSpan.FromDays(1), 20),
    ],
    clock.GetUtcNow(),
    cancellationToken
);
if (limit.IsFailure)
{
    return limit.ToApiResult();
}
// Esegui l'azione, salva e conferma.
await transaction.CommitAsync(cancellationToken);
```

- La chiamata genera un'eccezione se il contesto non ha una transazione
  corrente. Senza transazione i lock sulle righe terminerebbero subito e due
  richieste potrebbero passare entrambe.
- La finestra è scorrevole: una chiave ammette al massimo `Max` acquisizioni in
  qualsiasi periodo di durata `Window` che termina in `now`.
- Tutte le chiavi o nessuna. Se una chiave è piena non viene registrata alcuna acquisizione e il
  risultato è un `RetryAfterError` con codice `ActionLimit.Exceeded`. Il suo
  `RetryAfterSeconds` è l'attesa più lunga tra le chiavi piene, arrotondata per
  eccesso ai secondi, così `ToApiResult` risponde 429 con un header
  `Retry-After` corretto.
- Se la transazione viene annullata, anche l'acquisizione viene annullata. Per
  contare i tentativi falliti, come codici errati, conferma l'acquisizione prima
  che il tentativo fallisca oppure acquisisci in una transazione breve separata.
- Esegui una sola chiamata `TryAcquireAsync` per transazione, con tutte le
  chiavi necessarie. L'ordinamento copre le chiavi di una chiamata; due chiamate
  nella stessa transazione possono comunque andare in deadlock con due chiamate
  in ordine opposto.

## Lock e deadlock

La riga di ogni chiave viene bloccata con un `ExecuteUpdate` condizionale e poi
letta. Se la riga non esiste ancora, il limiter la inserisce tramite EF dentro un
savepoint e la blocca di nuovo; se una chiamata concorrente l'ha inserita per
prima, il limiter torna al savepoint, così la transazione del chiamante resta
utilizzabile su PostgreSQL, e riprova. Poiché l'inserimento salva tramite il
contesto del chiamante, la chiamata genera un'eccezione se il contesto ha già
modifiche in sospeso: acquisisci i limiti per primi.

Le righe vengono bloccate in ordine ordinale del digest della chiave, qualunque
sia l'ordine passato dal chiamante, quindi chiamate concorrenti sulle stesse
chiavi non possono andare in deadlock tra loro. Acquisisci i limiti prima che la
transazione blocchi altre righe. Su SQLite la prima scrittura blocca l'intero
database, quindi l'ordine conta su PostgreSQL e SQL Server.

## Provider supportati

Il limiter non usa SQL scritto a mano, solo query EF, `ExecuteUpdate`,
`SaveChanges` e savepoint, quindi funziona con qualsiasi provider relazionale che
supporti i savepoint. Foundation lo esegue su SQLite e PostgreSQL, inclusi i test
di concorrenza e deadlock. Per SQL Server verifica la DDL generata senza un server
attivo; esegui un tuo test di concorrenza su SQL Server prima del rilascio.

## Limiti

| Limite | Valore |
| --- | --- |
| Chiavi per chiamata | Da 1 a 8, senza duplicati |
| `Name` | Identificatore minuscolo, al massimo 64 caratteri |
| `Partition` | Da 1 a 256 caratteri, senza caratteri di controllo |
| `Window` | Da 1 secondo a 366 giorni |
| `Max` | Da 1 a 1000 |

`Name` e `Window` identificano un limite, quindi 3 all'ora e 20 al giorno sulla
stessa partizione sono due chiavi con due righe.

## Partizioni e dati personali

La partizione non viene mai salvata. La chiave della riga è un HMAC-SHA256 di
nome, finestra e partizione con `PartitionKey`, quindi senza il segreto
dell'host non è possibile ricavare dalla tabella un indirizzo email o IP
calcolando l'hash dei valori candidati. Chi possiede sia la tabella sia la
chiave può comunque farlo: proteggi la chiave come gli altri segreti dell'host.
`ActionLimitKey.ToString()` mostra solo il nome, `ActionLimiterOptions.ToString()`
nasconde la chiave e la descrizione dell'errore indica il limite, mai la
partizione.

## Pulizia

Chiama `EfActionLimiter<TContext>.PurgeAsync(now)` da un job in background.
Elimina le righe le cui acquisizioni sono tutte fuori dalla finestra, senza
perdere lo stato dei limiti.

Avanti: [link monouso per email](doc:one-time-intents) e
[sicurezza delle richieste](doc:request-security).
