# Instradare il lavoro verso i database dei tenant

`Tasselli.Tenancy.EntityFrameworkCore` (namespace `Tasselli.Tenancy`) è il
contratto che notifiche e audit trail condividono per trovare il database di
uno scope, di un indice o di un contesto. Un host con un solo database registra
il router integrato; un host con un database per tenant implementa
`ITenantDatabaseRouter` una sola volta per ogni funzionalità che lo usa: notifiche,
audit trail e, dalla 0.35.0, l'outbox della posta. Disponibile dalla **0.32.0**.

Il pacchetto referenzia EF Core e le astrazioni di DI, logging e hosting, e
nessun altro pacchetto Tasselli.

## Un solo database

```csharp
services.AddDbContextFactory<AppDbContext>(options => options.UseNpgsql(app));
services.AddTasselliSingleTenantDatabase<AppDbContext>(
    sealerContextFactory: provider => provider.GetRequiredService<SealerContextFactory>(),
    retentionContextFactory: provider => provider.GetRequiredService<RetentionContextFactory>()
);
```

Il router integrato ha un solo database, l'indice 0, che è anche il database
dell'account. `IndexOfAsync` risponde 0 per qualsiasi contesto, di qualunque
tipo. `OpenAsync` apre ogni ruolo di accesso con la propria factory:

| Accesso | Factory | Senza una factory propria |
| --- | --- | --- |
| `Application` | l'`IDbContextFactory<TContext>` registrata | obbligatoria |
| `Sealer` | `sealerContextFactory` | usa la factory dell'applicazione e registra un avviso una volta |
| `Retention` | `retentionContextFactory` | lancia un'eccezione; la conservazione non si connette mai come l'applicazione |

Le funzionalità registrano da sole il router integrato quando non ne è
registrato nessuno, quindi un host che passa le factory dei principal chiama
`AddTasselliSingleTenantDatabase` prima delle funzionalità. Una chiamata con le
factory dei principal dopo che un router è già registrato lancia
`InvalidOperationException` invece di tenere in silenzio il primo.

## Un database per tenant

Implementa `ITenantDatabaseRouter` e registralo come singleton prima delle
funzionalità:

| Membro | Risponde |
| --- | --- |
| `ForScopeAsync` | il database che possiede uno scope del prodotto; null se sconosciuto |
| `ForIndexAsync` | il database con quell'indice; null se sconosciuto |
| `AccountDatabase` | il database a livello di account |
| `AllAsync` | tutti i database, compreso quello dell'account |
| `IndexOfAsync` | il database a cui è connesso un contesto; null se sconosciuto |
| `OpenAsync` | un nuovo contesto su un database, connesso come il principal del ruolo di accesso |

Regole che il router deve rispettare:

- `TenantDatabase.Index` è obbligatorio, univoco, non negativo e stabile tra
  riavvii e rilasci. I token di disiscrizione e le partizioni dell'audit
  (`s{Index}.`) lo nominano, quindi un indice non viene mai riusato per un
  altro tenant.
- Gli scope sono univoci tra i tenant: uno scope corrisponde a un solo
  database.
- `IndexOfAsync` risponde in base alla risoluzione del tenant dell'host, per
  esempio un tag che l'host imposta su ogni contesto che apre. Tasselli non
  può vedere a quale tenant appartiene una connessione, e chi scrive rifiuta un
  contesto il cui indice è null o diverso da quello di destinazione.
- `OpenAsync` connette `Sealer` e `Retention` come principal di database
  propri e lancia un'eccezione per `Retention` quando nessuno è configurato.
  Tasselli non può vedere quale principal usa il contesto restituito, quindi
  questa è una responsabilità del router.

## Controlli all'avvio

`AddTasselliSingleTenantDatabase` e `RequireTenantDatabaseAccess(access)` (che
le funzionalità chiamano per i ruoli che usano) registrano un controllo che
viene eseguito prima dell'avvio di qualsiasi servizio ospitato. L'host rifiuta
di avviarsi quando:

- non è registrato alcun `ITenantDatabaseRouter`;
- `AllAsync` elenca un database null, un indice negativo o due volte lo stesso
  indice;
- `ForIndexAsync` non risponde a un indice elencato con quell'indice;
- `AccountDatabase` non è uno dei database elencati;
- `Retention` è richiesto e il router integrato non ha una factory di
  conservazione.

Il controllo chiama `AllAsync` una volta e `ForIndexAsync` una volta per
database. Non apre alcuna connessione.

## Passate su tutti i database

`TenantDatabasePasses` esegue un delegato per database per il lavoro in
background, come un dispatcher o il sigillatore dell'audit. Ogni proprietario
crea la propria istanza e chiama `RunAsync` dal proprio servizio ospitato:

```csharp
var passes = new TenantDatabasePasses(
    router,
    new TenantDatabasePassesOptions { Parallelism = 4, IdleInterval = TimeSpan.FromSeconds(30) },
    async (database, cancellationToken) =>
    {
        await using DbContext context = await router.OpenAsync(
            database, TenantDatabaseAccess.Application, cancellationToken);
        return await DispatchAsync(context, cancellationToken) > 0;
    },
    logger
);
await passes.RunAsync(stoppingToken);
```

Il delegato risponde se ha trovato lavoro:

| Opzione | Predefinito | Effetto |
| --- | --- | --- |
| `Parallelism` | 4 | database elaborati contemporaneamente (da 1 a 256) |
| `MinimumInterval` | 1 s | base del raddoppio quando non c'è lavoro (la prima attesa è il doppio), e intervallo minimo tra le letture del router che i suggerimenti per indici sconosciuti possono causare |
| `IdleInterval` | 30 s | tetto dell'intervallo, che raddoppia finché un database non trova lavoro; al massimo un giorno |
| `FailureDelay` | 30 s | un database la cui passata lancia un'eccezione viene saltato per questo tempo, suggerimenti compresi; al massimo un giorno |
| `RefreshInterval` | 1 min | ogni quanto `AllAsync` viene riletto; al massimo un giorno |

Un database la cui passata ha trovato lavoro viene rielaborato subito, senza
attesa: una passata che segnala sempre lavoro gira senza pause, quindi segnala
lavoro solo quando la passata ne ha svolto. Un database non esegue mai due
passate contemporaneamente, nemmeno quando il router smette di elencarlo e lo
elenca di nuovo mentre la sua passata è in corso. Una
passata fallita viene registrata solo con il tipo di errore, perché i messaggi
delle eccezioni possono contenere dettagli della connessione. Quando una
rilettura elenca un indice null, negativo o duplicato, oppure `AllAsync` lancia
un'eccezione, l'elenco precedente viene mantenuto e l'errore registrato. Il
costo del polling cresce con il numero di database: con 1 000 database inattivi
e un tetto di 30 secondi un nodo esegue circa 33 passate al secondo, ognuna con
le query del proprio proprietario.

## Posta

Dalla 0.35.0 l'outbox della posta è la terza funzionalità che usa il router. Un
host con un database per tenant registra:

```csharp
builder.Services.AddTasselliTenantMailOutboxDispatcher<TenantDb>();
builder.Services.AddTasselliTenantMailErasure();
```

`AddTasselliTenantMailOutboxDispatcher<TContext>` esegue una passata su ogni
database con `TenantDatabasePasses`, un batch limitato per passata, e collega il
suggerimento di lavoro a `TContext`; `ITenantMailOutbox.For(database)` accoda su un
solo database da fuori di una richiesta di tenant. `AddTasselliTenantMailErasure()`
esegue la cancellazione della posta su ogni database e riporta una voce per indice,
come `mail:3`. Entrambe richiedono il ruolo di accesso `Application` e sostituiscono
`AddTasselliMailOutboxDispatcher` e `AddTasselliMailErasure`, che l'avvio rifiuta
accanto a loro, perché il router elenca anche il database degli account. Vedi [il
dispatcher per tenant](/tasselli-dotnet/0.35.0/en/background-work#dispatch-the-outbox-of-every-tenant-database).

Per la posta il router risponde di più che per le altre funzionalità:

- Un ID di connessione è unico solo nel suo database. Tasselli passa l'indice di
  ogni elemento alla tua `IMailConnectionAuthority`, alla tua fonte dei token e al
  tuo `IMailAttachmentSource`, e nessuno di loro può cercare in un altro database.
  Vedi [indice del database](/tasselli-dotnet/0.35.0/en/connected-mail#database-index).
- `IndexOfAsync` deve rispondere per il contesto che un writer possiede: il writer
  dell'outbox della posta rifiuta qualsiasi elemento, con `InvalidOperationException`,
  quando risponde null, perché l'elemento registra il database in cui è stato scritto.
- L'indice registrato in un payload dell'outbox deve coincidere con il database in
  cui il dispatcher legge la riga, quindi un indice non viene mai riutilizzato per
  un altro tenant.

## Suggerimenti di lavoro

`TenantDatabaseWorkHintInterceptor<TRow>` accorcia l'attesa sul nodo che
scrive: quando un salvataggio che ha aggiunto o modificato righe `TRow` viene
confermato, chiede al router l'indice del contesto e chiama `Hint(index)` sulle
passate, che elaborano subito quel database (o quando finisce il salto dopo un
errore). Senza una transazione esplicita il suggerimento arriva dopo
`SaveChanges`; dentro una transazione, dopo il commit e mai dopo un rollback.

```csharp
options.AddInterceptors(new TenantDatabaseWorkHintInterceptor<OutboxRow>(router, passes));
```

Un suggerimento non fa mai fallire il salvataggio: un router che lancia
un'eccezione non invia alcun suggerimento e registra un avviso; uno che
risponde null non invia alcun suggerimento. Con un `SaveChanges` sincrono il
suggerimento viene inviato solo quando `IndexOfAsync` termina in modo sincrono,
così il salvataggio non resta mai bloccato sul router; rispondi con dati già
presenti sul contesto, come un tag. Una transazione confermata fuori da EF Core
non invia suggerimenti. Gli
altri nodi si affidano al polling, quindi lì una scrittura attende fino a
`IdleInterval`. Un suggerimento per un indice che le passate non conoscono
ancora fa rileggere `AllAsync` al giro successivo, al massimo una volta per
`MinimumInterval`.
