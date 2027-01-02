# Limitare in modo durevole le azioni di sicurezza

Usa `IActionLimiter` per limiti che devono valere tra istanze e riavvii, come 3
mail di recupero per indirizzo all'ora o 20 reset di sicurezza per attore al
giorno. Il rate limiter HTTP continua a proteggere gli endpoint; questo limiter
protegge una singola azione di business e registra ogni acquisizione in una
transazione del database.

## Registrare il limiter

Referenzia `Tasselli.Authentication.EntityFrameworkCore`, applica il mapping
e genera la migrazione con il tuo tooling EF:

```csharp
modelBuilder.ApplyConfiguration(new ActionLimitConfiguration("security"));
services.AddTasselliActionLimiter<AppDbContext>(options =>
    options.PartitionKey = [.. Convert.FromBase64String(limitKeyFromVault)]
);
```

`PartitionKey` è obbligatoria: un segreto dell'host di almeno 32 byte casuali,
letto dal tuo archivio di segreti e mai da file di configurazione sotto
controllo di versione. Senza di essa l'avvio fallisce. Tutte le repliche devono
usare la stessa chiave; ruotarla fa ripartire da zero ogni limite.
`AddTasselliActionLimiter` registra `EfActionLimiter<AppDbContext>` con ciclo
di vita scoped sull'`AppDbContext` scoped, e risolve `IActionLimiter` sulla
stessa istanza. Con una context factory, costruisci
`new EfActionLimiter<AppDbContext>(context, options)` sul contesto che possiede
la transazione. La tabella `action_limits` ha una riga per chiave: il digest
della chiave, il nome del limite, la finestra in tick, le acquisizioni ancora
dentro la finestra e una scadenza indicizzata.

## Acquisire, confermare, poi agire

Gli store e i trasporti di posta di Tasselli non partecipano alla tua
transazione: `OneTimeIntentService`, i reset dei fattori e le operazioni sulle
sessioni aprono connessioni al database proprie, e `IMailTransport` invia
subito. Acquisisci il limite in
una transazione breve, confermala e solo dopo chiama lo store o invia la mail:

```csharp
await using (
    IDbContextTransaction transaction =
        await context.Database.BeginTransactionAsync(cancellationToken)
)
{
    Result limit = await limiter.TryAcquireAsync(
        [
            new("reset.target", targetUserId, TimeSpan.FromDays(1), 3),
            new("reset.actor", actorKey, TimeSpan.FromDays(1), 20),
        ],
        clock.GetUtcNow(),
        cancellationToken
    );
    if (limit.IsFailure)
    {
        return limit.ToApiResult();
    }
    await transaction.CommitAsync(cancellationToken);
}
await authentication.ResetFactorsAsync(
    subject,
    eventId,
    FactorResetScope.All,
    actorKey,
    cancellationToken
);
```

Non chiamare uno store di Tasselli e non inviare posta mentre la transazione
del limiter è aperta. Su SQLite la seconda connessione dello store attende il
lock di scrittura tenuto dal limiter e fallisce allo scadere del busy timeout.
Su PostgreSQL non si blocca, ma l'azione viene confermata da sola e il limite non è
atomico con essa. Confermare prima significa che anche un'azione fallita conta
per il limite, il comportamento predefinito corretto per le azioni di
sicurezza.

Mantieni acquisizione e azione nella stessa transazione solo quando l'azione è
una scrittura dell'host sullo stesso `DbContext`, per esempio una riga in una
tua tabella: in quel caso un rollback rimuove anche l'acquisizione.

- La chiamata genera un'eccezione se il contesto non ha una transazione
  corrente. Senza transazione i lock sulle righe terminerebbero subito e due
  richieste potrebbero passare entrambe.
- La finestra è scorrevole: una chiave ammette al massimo `Max` acquisizioni in
  qualsiasi periodo di durata `Window` che termina in `now`.
- Tutte le chiavi o nessuna. Se una chiave è piena non viene registrata alcuna
  acquisizione e il risultato è un `RetryAfterError` con codice
  `ActionLimit.Exceeded`. Il suo `RetryAfterSeconds` è l'attesa più lunga tra
  le chiavi piene, arrotondata per eccesso ai secondi, così `ToApiResult`
  risponde 429 con un header `Retry-After` corretto.
- Se la transazione viene annullata, anche l'acquisizione viene annullata. Per
  una scrittura dell'host nella stessa transazione che può fallire, come un
  codice errato, conferma prima l'acquisizione se il tentativo fallito deve
  contare.
- Esegui una sola chiamata `TryAcquireAsync` per transazione, con tutte le
  chiavi necessarie. L'ordinamento copre le chiavi di una chiamata; due chiamate
  nella stessa transazione possono comunque andare in deadlock con due chiamate
  in ordine opposto.

## Contare i tentativi falliti

Per i tentativi che devono contare anche quando falliscono, come un codice coupon tirato a
indovinare, lascia che il limiter confermi da solo:

```csharp
services.AddTasselliCommittedActionLimiter<AppDbContext>();
```

Richiede un `IDbContextFactory<AppDbContext>` e la chiave di partizione di
`AddTasselliActionLimiter`; senza la chiave l'avvio fallisce. `ICommittedActionLimiter.TryAcquireAsync` apre un contesto e una
transazione propri e conferma prima di restituire il risultato, quindi chiamalo prima di
aprire una tua transazione. Chiavi, errori e tabella `action_limits` sono gli stessi.

```csharp
DateTimeOffset now = clock.GetUtcNow();
ActionLimitKey[] keys = [new("coupon.user", userId, TimeSpan.FromHours(1), 10)];
Result limit = await limiter.TryAcquireAsync(keys, now, cancellationToken);
if (limit.IsFailure)
{
    return limit.ToApiResult();
}
```

Per contare solo i codici sbagliati, restituisci il tentativo di un codice giusto con
`ReleaseAsync(keys, now, cancellationToken)`, con lo stesso istante.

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

## Limiti usati da Tasselli

I [servizi per le password](/tasselli-dotnet/0.41.0/en/passwords) e il login con passkey
delle route di identità registrano i tentativi tramite
`IAuthenticationAttemptLimiter`. `AddTasselliPasswordStore` lo implementa con
`EfAuthenticationAttemptLimiter`, che esegue questo limiter in un contesto e in
una transazione propri, con la strategia di esecuzione del contesto, e conferma
prima che il chiamante prosegua, così un tentativo conta anche quando il
chiamante fallisce dopo. Un errore transitorio ripete l'intera acquisizione; una
ripetizione dopo una conferma persa può contare un tentativo due volte, mai
zero. `ReleaseAsync` restituisce un'acquisizione per chiave, allo stesso modo;
il login con password lo usa per restituire i tentativi di
`password.login.name` e `password.login.account` di una password verificata. Le
chiavi sono `password.login.pair`, `password.login.name`, `password.login.account`,
`password.network`, `password.reauth`, `password.reset.pair`,
`password.reset.login`, `password.reset.network`, `passkey.login.network` e
`passkey.login.global`, nella stessa tabella `action_limits` e con la stessa
`PartitionKey` dei tuoi limiti. Non riusare questi nomi per i limiti del
prodotto. `mfa.login.pair` e `mfa.login.subject` coprono
il secondo fattore di un login (un fattore corretto restituisce i tentativi del
soggetto e della coppia tramite `ReleaseAsync`) e `email-link.pair`,
`email-link.login` e `email-link.network` coprono i link di login via email.
`password.reset.account` e `email-link.account` sono i limiti delle email per
account (10 all'ora e 30 al giorno per impostazione predefinita).
`external.reauth` ed `external.network` coprono l'avvio della
[riautenticazione tramite provider](/tasselli-dotnet/0.41.0/en/identity-http#reauthenticate-through-an-external-provider),
con i limiti della riautenticazione con password. `factor.rename.subject` limita
le rinomine di fattori per soggetto via HTTP. `mfa.step-up.session` e
`mfa.step-up.subject` limitano i
[codici TOTP di una verifica rafforzata](/tasselli-dotnet/0.41.0/en/strong-authentication#limit-the-totp-codes-of-a-step-up);
un codice giusto restituisce entrambi i tentativi.

## Provider supportati

Il limiter non usa SQL scritto a mano, solo query EF, `ExecuteUpdate`,
`SaveChanges` e savepoint, quindi funziona con qualsiasi provider relazionale che
supporti i savepoint. Tasselli lo esegue su SQLite, PostgreSQL e SQL Server 2022,
inclusi i test di concorrenza; quelli sui deadlock girano sugli ultimi due.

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

`AddTasselliIdentityCleanup` elimina le righe le cui acquisizioni sono tutte fuori
dalla finestra, senza perdere lo stato dei limiti, insieme alle altre righe di
identità scadute; vedi [pulizia](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up).

Senza di essa, chiama `EfActionLimiter<TContext>.PurgeAsync(now)` da un tuo job in
background: risolvi `EfActionLimiter<AppDbContext>` da uno scope oppure costruiscilo
su un contesto. Ogni riga è un'istruzione a sé, per chiave
primaria, quindi la pulizia non va in deadlock con le acquisizioni. Chiamala
fuori da una transazione e abbastanza spesso da tenere piccolo l'arretrato: fa
una chiamata al database per riga.

Avanti: [link monouso per email](/tasselli-dotnet/0.41.0/en/one-time-intents) e
[sicurezza delle richieste](/tasselli-dotnet/0.41.0/en/request-security).
