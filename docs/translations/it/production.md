# Eseguire Tasselli in produzione

Una libreria non può scegliere le impostazioni del runtime: appartengono alla
tua applicazione. Questa pagina elenca quelle che contano per un host basato su
Tasselli, che cosa non è supportato e come dimensionare il lato database.

## Impostazioni del runtime

| Impostazione | Consiglio |
| --- | --- |
| Compilazione a livelli e PGO dinamico | Lascia i valori predefiniti, cioè attivi. Con il PGO spento, i cicli che abbiamo misurato erano fino a 2,2 volte più lenti. |
| `PublishReadyToRun` | Impostalo nell'applicazione quando conta l'avvio a freddo, per esempio se le istanze scalano da zero. Compila anche gli assembly di Tasselli. Rende l'output più grande e non rende più veloce un server già caldo. |
| Server GC | I progetti web lo usano per impostazione predefinita. Il workstation GC usa meno memoria su un'istanza piccola. |
| DATAS | Attivo per impostazione predefinita con il server GC da .NET 9: l'heap cresce e si riduce con il carico. Tienilo, e spegnilo solo dopo aver misurato il tuo carico. |

Misura con i limiti di memoria e CPU del deployment reale, perché il garbage
collector si dimensiona in base a quelli.

## Memoria del container

In un container con un limite di memoria, l'heap gestito può usarne il 75% per
impostazione predefinita. Lascia il resto agli stack dei thread, alle librerie
native e a TLS.

L'hashing delle password è l'operazione di Tasselli che usa più memoria. Una
verifica Argon2id occupa 19 MiB, e un
[hash importato](doc:passwords#import-existing-hashes) può chiederne fino a
quattro volte tanto. `MaximumConcurrentVerifications` limita quante verifiche
girano insieme in un processo e vale per impostazione predefinita il numero di
processori, quindi prevedi:

```text
MaximumConcurrentVerifications x 19 MiB        (x 4 con hash importati)
```

Con 8 processori sono 152 MiB, o 608 MiB nel caso peggiore. Abbassa l'opzione su
un'istanza piccola: più chiamanti aspetteranno al
[limite delle verifiche](doc:passwords#storage-and-hashing).

## Non supportato

**Globalizzazione invariante.** Non impostare `InvariantGlobalization` né
`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT`. Tasselli normalizza il testo Unicode, e
senza i dati ICU il runtime può lasciare invariato il testo non ASCII senza dare
errore, come abbiamo visto su macOS. La ricerca mantiene allora gli accenti,
quindi `ete` non trova più `été`, e due grafie dello stesso carattere producono
digest diversi della frase di un'azione. Alcune immagini di container attivano
questa modalità: lo fanno le immagini .NET Alpine e chiseled. Usa un'immagine che
include ICU, come le varianti chiseled `-extra`, oppure installa ICU e imposta la
variabile a `false`.

**Native AOT e trimming.** Un host che usa EF Core o il login interattivo non è
supportato con `PublishAot` o `PublishTrimmed`. EF Core e altre dipendenze hanno
bisogno di codice che queste modalità rimuovono.

## Connessioni al database

Ogni istanza ha il proprio pool di connessioni, e ogni stringa di connessione
diversa ha un pool a sé. Npgsql e SqlClient si fermano entrambi a 100 connessioni
per pool per impostazione predefinita, mentre PostgreSQL ne accetta 100 in
totale. Mantieni:

```text
istanze x pool per istanza x limite del pool  <  limite di connessioni del server
```

- Conta le istanze in più che girano durante un aggiornamento progressivo.
- Conta un pool per ogni utente del database, come il sealer dell'audit, e uno
  per ogni [database di tenant](doc:tenant-databases).
- Lascia spazio a migrazioni, backup e amministrazione.
- Imposta il limite nella stringa di connessione: `Maximum Pool Size` su Npgsql,
  `Max Pool Size` su SqlClient. Un pool più piccolo, che fa aspettare un poco una
  richiesta, è meglio di un server che rifiuta le connessioni.

## Contesti in pool

`AddPooledDbContextFactory` riusa le istanze di `DbContext` invece di crearne una
per ogni operazione. Mette in pool i contesti, non le connessioni, e non cambia
nessuno dei limiti qui sopra. Gli store di Tasselli chiedono un
`IDbContextFactory<TContext>`, quindi cambia solo la registrazione:

```csharp
builder.Services.AddPooledDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString));
```

Usalo solo per un contesto che non contiene tenant, utente o altro stato della
richiesta. Un'istanza in pool passa da una richiesta alla successiva, ed EF Core
azzera solo il proprio stato: un campo o una proprietà che imposti sull'istanza
resta lì e arriva alla richiesta successiva. EF Core rifiuta anche di mettere in
pool un contesto il cui costruttore riceve altro oltre alle sue opzioni.

| Contesto | In pool |
| --- | --- |
| Store di sessioni, password e altri store di autenticazione | Sì, a meno che tu non registri un `IAccessContextObserver` |
| Record con [audit](doc:audit-trail) | Sì, a meno che tu non passi il contesto a `IAuditCaptureSwitch.RecordAsync` |
| Webhook, outbox della posta, notifiche, ricerca, presenza, rilevamento e tracciamento del database | Sì |
| Contesto con un campo tenant o utente, per esempio per un filtro delle query | No |
| Contesti che un `ITenantDatabaseRouter` apre per [un database per tenant](doc:tenant-databases#a-database-per-tenant) | No: la connessione e l'etichetta del tenant appartengono a un solo tenant |

Le due eccezioni tengono un'annotazione per ogni istanza del contesto finché il
suo salvataggio non è confermato. Se il salvataggio fallisce, l'annotazione
sopravvive alla richiesta:

- Con un [osservatore degli accessi](doc:access-context#react-to-events),
  l'evento del salvataggio fallito può arrivare all'osservatore più tardi,
  insieme a un evento di un'altra richiesta.
- Con un interruttore di cattura, il salvataggio successivo su quell'istanza può
  registrare un tipo la cui cattura è spenta.

Per questi contesti usa `AddDbContextFactory`.

## Timeout dei comandi e nuovi tentativi

Un comando scade dopo 30 secondi per impostazione predefinita, sia su Npgsql sia
su SqlClient. Imposta un limite più breve per i contesti che servono richieste,
così un database lento non trattiene tutte le connessioni, ed esegui le
migrazioni con un limite proprio più lungo:

```csharp
builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString, npgsql => npgsql
        .CommandTimeout(10)
        .EnableRetryOnFailure()));
```

`EnableRetryOnFailure` ripete un'operazione dopo un errore transitorio, come un
failover o un deadlock. Gli store di Tasselli funzionano con una strategia che
ripete. Nel tuo codice:

- apri la transazione dentro `Database.CreateExecutionStrategy().ExecuteAsync`,
  perché la strategia ne rifiuta una aperta fuori;
- aspettati che l'intero delegate venga eseguito di nuovo, quindi tieni fuori
  mail e chiamate HTTP e usa l'[outbox](doc:background-work);
- somma i tentativi al timeout: il caso peggiore di una richiesta è la somma di
  tutti i suoi tentativi e delle attese tra l'uno e l'altro.
