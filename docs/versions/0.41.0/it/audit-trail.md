# Tenere un audit trail a prova di manomissione

Usa l'audit trail per registrare chi ha creato, modificato o eliminato un record
designato, quando, perché, e quali erano i valori prima e dopo. Le voci vengono
scritte nel tuo `SaveChanges`, quindi una modifica e la sua voce di audit si
confermano o si annullano insieme. Tasselli concatena le voci in una hash
chain e firma dei checkpoint, così una modifica fatta in seguito nel database
viene rilevata.

Ogni parte è facoltativa. Un host che non registra nulla mantiene il proprio
schema. L'audit trail ha due stream:

- `Records`: le voci delle entità che contrassegni, descritte di seguito.
- `Access`: le righe esistenti di `authentication_audit` (accesso, uscita,
  fallimenti, step-up, impersonificazione), concatenate quando abiliti la
  access chain (vedi sotto). I dati del client di quegli eventi sono una
  funzione separata, l'[access context](/tasselli-dotnet/0.41.0/en/access-context), che funziona senza
  l'audit trail.

## Cosa fornisce Tasselli

Una libreria non può rendere un sistema conforme al 21 CFR Part 11. La
conformità è una proprietà di un sistema validato e gestito con procedure.
Questa tabella indica quali controlli Tasselli fornisce come meccanismi
testati e quali restano al prodotto e all'operatore. Le firme elettroniche
(sottoparte C della Part 11) sono fuori ambito: Tasselli non ha
alcun supporto per le firme.

| Clausola | Tasselli fornisce | Prodotto | Operatore |
| --- | --- | --- | --- |
| 11.10(a) Validazione, rilevare record alterati | Evidenze di test per ogni release, il verificatore della chain | Validare il sistema configurato, valutare Tasselli come fornitore | Eseguire la validazione |
| 11.10(b) Copie per l'ispezione | Export per chain e intervallo in JSON Lines e CSV, con un manifest | Decidere chi esporta, presentare la copia | Nessuno |
| 11.10(c) Protezione dei record | Nessuna API di update o delete sulle tabelle di audit | Periodo di conservazione per tipo di record | Backup, test di ripristino, permessi del database (vedi "Concedere i permessi del database") |
| 11.10(d) Limitare l'accesso | Sessioni, policy MFA, limiti sui tentativi, permission router | Chi è autorizzato | Provisioning degli account |
| 11.10(e) Audit trail delle modifiche ai record | Cattura, hash chain, checkpoint firmati, export | Contrassegnare le entità, non scriverle mai fuori dal percorso di cattura | Sincronizzazione degli orologi |
| 11.10(f) Sequenza dei passi | Nessuno: l'audit registra la sequenza che hai imposto | Regole di workflow | Nessuno |
| 11.10(g) Controlli di autorità | Permission router; una voce può portare il permesso che ha ammesso la modifica | Definizione dei permessi | Nessuno |
| 11.10(h) Controlli sul dispositivo | Id di sessione su ogni voce; user agent e versione del client nell'access context | Identità dello strumento o del terminale dove richiesta | Nessuno |
| 11.30 Sistemi aperti | Checkpoint firmati, ancoraggio esterno facoltativo, campi protetti | Nessuno | TLS e controlli di rete |
| Da 11.50 a 11.300 Firme elettroniche | Fuori ambito | Implementarle fuori da Tasselli se servono | Procedure |

Le altre clausole 11.10 (formazione, policy scritte, controllo della
documentazione) sono organizzative. Le sezioni 9 e 12 dell'Allegato 11 delle
GMP dell'UE corrispondono agli stessi meccanismi.

## Registrare l'audit trail

Referenzia `Tasselli.Auditing.EntityFrameworkCore`, applica le tabelle al
tuo `DbContext` e genera la migrazione con il tuo tooling EF. Tasselli non
fornisce né migrazioni né SQL:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    modelBuilder.ApplyTasselliAuditTables("audit");
}
```

La chiamata mappa cinque tabelle: `audit_entries`, `audit_pending`,
`audit_seals`, `audit_chain_heads` e `audit_checkpoints`. Non hanno chiavi
esterne verso le tue tabelle. `audit_entries` ha gli indici usati dalle letture
di Tasselli, che iniziano con la catena. Se la interroghi per attore, per
transazione o per entità su più catene, aggiungi il tuo indice dopo la chiamata,
per esempio `modelBuilder.Entity<AuditEntryRecord>().HasIndex(row => row.TransactionId)`;
ognuno aggiunge una scrittura a ogni riga di audit. Poi registra l'interceptor e
indica a Tasselli chi agisce:

```csharp
builder.Services.AddDbContextFactory<AppDbContext>(options => options.UseNpgsql(connectionString));
builder.Services.AddScoped(provider =>
    provider.GetRequiredService<IDbContextFactory<AppDbContext>>().CreateDbContext());
builder.Services.AddTasselliAuditTrail<AppDbContext>(options =>
{
    options.DisconnectedUpdates = AuditDisconnectedUpdates.Reload;
});
builder.Services.AddTasselliAuditSessionActor();
```

- `AddTasselliAuditTrail<TContext>` aggiunge l'interceptor di `SaveChanges` ad
  `AddDbContext`, alle factory di contesto e ai pool, e registra `IAuditScope`,
  `IAuditTrail` e il resolver di partizioni predefinito. Sealer, export e
  verifica leggono tramite un `IDbContextFactory<TContext>` registrato, quindi
  registrane uno (`AddDbContextFactory`) come sopra, oppure accanto ad
  `AddDbContext` con durata singleton delle opzioni.
- Il sigillo è separato: vedi "Sigillare la chain e firmare i checkpoint" più
  avanti.
- Le sorgenti di attore, i resolver di partizioni e `IAuditScope` sono
  singleton. Leggi i dati della richiesta tramite un accessor che segue il
  flusso async, mai da uno scope catturato.
- I campi protetti richiedono un `ISecretProtector` nel container.
  `AddTasselliDataProtection` ne registra uno.

## Contrassegnare i record

Contrassegna ogni entità che è un record elettronico due volte: con l'attributo
`[AuditedRecord]` e con `IsAuditedRecord` nel modello. L'host non si avvia se ne è
presente uno solo (vedi "Cosa controlla l'host all'avvio").

```csharp
using Tasselli.Application.Auditing;

[AuditedRecord]
public sealed class Batch
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Tenant { get; set; } = "";
    public string Name { get; set; } = "";
    public string? Secret { get; set; }
    public string? Note { get; set; }
    public Guid Version { get; set; } = Guid.NewGuid();
}

modelBuilder.Entity<Batch>(batch =>
{
    batch.Property(row => row.Version).IsConcurrencyToken();
    batch.IsAuditedRecord(options =>
        options
            .EntityType("batch")
            .ReasonRequired(AuditReasonRequirement.OnModifyAndDelete)
            .Exclude(row => row.Secret)
            .Protect(row => row.Note)
    );
});
```

| Opzione | Effetto |
| --- | --- |
| `EntityType(name)` | Il nome stabile salvato su ogni voce. Il valore predefinito è il nome completo del tipo CLR: impostalo, perché una ridenominazione spezza altrimenti lo storico del record |
| `ReasonRequired(requirement)` | `None`, `OnModifyAndDelete` oppure `Always`: senza un motivo il salvataggio fallisce con `Audit.ReasonRequired` |
| `Protect(property)` | Il valore è cifrato con `ISecretProtector`; la chain calcola l'hash sul testo cifrato |
| `Exclude(property)` | Viene registrato solo il fatto che il campo è cambiato |
| `ReloadWithoutConcurrencyToken()` | Accetta il record senza un concurrency token: le modifiche concorrenti allora non si notano (vedi "Record senza una colonna di versione") |

`Protect` ed `Exclude` valgono per la proprietà e per tutto ciò che una voce
memorizza sotto di essa: i campi di un tipo owned o complesso, nella stessa
tabella, in una tabella propria o in una colonna JSON, e gli elementi di una
collezione owned.

- `Protect(row => row.Home)` cifra `Home.City` e `Home.Geo.Point`. Dove due regole
  coprono un campo vince la più severa, in qualunque ordine siano: prima
  `Exclude`, poi `Protect`.
- Le regole di un tipo base sottoposto ad audit valgono anche per un tipo derivato
  che configuri a sé.
- Valgono anche per una voce che scrivi con `IAuditTrail.AppendAsync`, quando
  nomina il tipo stabile di un'entità sottoposta ad audit di quel contesto e il
  campo con il suo percorso o la sua chiave. Una modifica che porta il nome di un
  oggetto (`Home`) contiene l'oggetto intero, quindi la regola più severa su
  qualunque cosa sotto di esso copre l'intera modifica. Una cattura più severa nella
  bozza resta.
- Una regola che non copre nessun campo memorizzato da una voce viene rifiutata: una
  navigazione, una proprietà non mappata, un membro di un valore memorizzato intero,
  come quello dietro un value converter.
- Una voce nomina il suo record con la chiave primaria e un elemento di una
  collezione owned con la propria chiave (`Lines[7].Sku`), entrambe in chiaro. Una
  regola su una proprietà della chiave primaria, o su una collezione, viene quindi
  rifiutata quando quella chiave è un valore come un testo, una data o un enum, anche se
  il database può generarla o la memorizza come numero. È accettata quando la chiave è un
  numero o un `Guid`, un tuo tipo memorizzato come uno di questi, oppure una chiave degli
  elementi che nessuna proprietà della tua classe contiene. Quella chiave resta leggibile
  nella chiave della voce o nel nome del campo.

### Cosa controlla l'host all'avvio

Un host che chiama `AddTasselliAuditTrail<TContext>` controlla il modello di `TContext`
quando si avvia: entrambi i contrassegni di ogni record, le regole `Protect` ed
`Exclude`, i campi dichiarati e il concurrency token richiesto da
`DisconnectedUpdates.Reload`. Se uno di questi controlli fallisce, l'host non si avvia e
il messaggio nomina l'entità e la proprietà. Anche un host che sigilla o esporta
soltanto viene controllato: dagli lo stesso `DisconnectedUpdates` degli host che salvano.

L'host registra un avviso nel log quando una regola `Protect` vale per un campo
memorizzato e nessun `ISecretProtector` è registrato: un salvataggio che scrive una voce
di quel tipo allora fallisce. Un host che sigilla o esporta soltanto non ne ha bisogno e
può ignorare l'avviso.

Il controllo parte dopo i tuoi servizi ospitati. Legge il modello e nessun dato. Prova `IDbContextFactory<TContext>`, poi il
`TContext` registrato, poi l'`ITenantDatabaseRouter`, finché uno di loro costruisce il
context, per al massimo 10 secondi. Quando nessuno ci riesce, per esempio perché il
context ha bisogno di una richiesta HTTP o di un tenant, l'host si avvia: il modello è
controllato al primo salvataggio, e ogni salvataggio su di esso lancia un'eccezione
finché il modello non è corretto. `AuditModelSnapshot.Describe` controlla in un test i
contrassegni, le regole e i campi dichiarati.

### Cosa contiene una voce

| Modifica | Catturato |
| --- | --- |
| Created | Ogni proprietà scalare mappata con il suo nuovo valore |
| Modified | Ogni proprietà cambiata, vecchio e nuovo valore; le proprietà invariate non si ripetono |
| Deleted | Ogni proprietà scalare mappata con il suo vecchio valore, così il contenuto eliminato resta nel trail |
| Tipi owned e colonne JSON | Inglobati nella voce del proprietario con nomi puntati (`Address.City`) |
| Collezioni di tipi complessi | Non catturate: usa una collezione owned (`OwnsMany`) per il contenuto che il record deve conservare |
| Navigazioni | Solo gli scalari delle chiavi esterne |
| Valori generati dallo store | Marcati `storeGenerated`, valore omesso |

Non escludere un campo che fa parte del record che devi conservare; la tua
validazione dichiara quali campi sono esclusi e perché. I tipi owned non si
possono sottoporre ad audit da soli: sottoponi ad audit il proprietario. Un
tipo derivato (TPH, TPT o TPC) di un record sottoposto ad audit viene
sottoposto ad audit con le impostazioni del tipo base più vicino che lo è, con
l'`EntityType` di quella base, a meno che tu non lo configuri a sé; marca solo
la base. Le impostazioni proprie sostituiscono quelle del tipo base, tranne le
regole `Protect` ed `Exclude`, che si sommano. `dotnet ef migrations add` scrive
nello snapshot del modello un marcatore fisso per ogni tipo sottoposto ad audit,
e cambiare le impostazioni di audit non crea operazioni di migrazione. Non usare
un modello compilato (`dotnet ef dbcontext optimize`) con record sottoposti ad
audit: non può contenere le impostazioni, quindi l'host non si avvia e ogni
`SaveChanges` su quel contesto lancia `InvalidOperationException` invece di salvare
senza una voce.
Le voci di un `SaveChanges` condividono un id di transazione. Una voce può
contenere al massimo 262.144 caratteri di modifiche serializzate; un valore più
grande fallisce con `Audit.PayloadTooLarge`, quindi registra i documenti grandi
come digest più il tuo riferimento di archiviazione.

### Chiavi stabili e suggerimenti di visualizzazione

Una voce nomina ogni campo con il percorso della proprietà (`Address.City`),
quindi rinominare una proprietà divide la storia del campo. Dichiara una chiave
stabile con `Field` e, se vuoi, un suggerimento che dice ai lettori come
mostrare il valore:

```csharp
batch.IsAuditedRecord(options =>
    options
        .EntityType("invoice")
        .Field(row => row.Status, "status",
            AuditFieldHint.Enum<InvoiceStatus>(status => status.ToKey()))
        .Field(row => row.CustomerId, "customer",
            AuditFieldHint.Reference("sales.customer"))
        .Field(row => row.Total, "total", AuditFieldHint.Decimal)
        .Field(row => row.Number, "number")
);
```

| Suggerimento | Significato |
| --- | --- |
| `Text`, `Number`, `Decimal`, `Boolean`, `Date`, `DateTime` | Il valore è mostrato in quel formato |
| `Enum<T>(label)` | La voce salva anche `oldLabel` e `newLabel`: la chiave stabile che `label` restituisce per ciascun lato. Usa chiavi, mai testo tradotto |
| `Reference(entityType)` | Il valore è la chiave di un record di quel tipo di entità stabile |

- Un campo senza `Field` mantiene il percorso della proprietà e le sue voci non
  cambiano. Una chiave senza suggerimento rinomina il campo e nient'altro.
- Adottare `Field` su un campo che ha già voci cambia il suo nome dal percorso
  alla chiave, quindi la sua storia si divide. Tieni nel lettore una mappa
  dal vecchio percorso alla chiave.
- Una chiave usa `a-z`, `0-9`, `.`, `_` e `-`, al massimo 128 caratteri, ed è
  unica nel tipo di entità. Una chiave non deve coincidere con il nome salvato
  di un altro campo. Un percorso deve indicare una proprietà scalare mappata,
  una proprietà di un tipo complesso o di un riferimento posseduto; il modello
  è controllato all'avvio dell'host, al primo salvataggio e da
  `AuditModelSnapshot.Describe`.
- Le etichette esistono solo sui campi Plain: l'etichetta di un valore protetto
  o escluso potrebbe rivelarlo. `Field` con un suggerimento enum su un campo che
  una regola `Protect` o `Exclude` copre lancia un'eccezione. Un
  suggerimento di formato senza etichette è ammesso.
- Un suggerimento enum deve corrispondere al tipo della proprietà (anche
  nullable) e la sua funzione di etichetta deve restituire, per ogni membro,
  un'etichetta distinta, non vuota, di al massimo 128 caratteri. Una funzione
  di etichetta che lancia fa fallire il salvataggio con `Audit.InvalidValue`.

Una voce i cui campi hanno un suggerimento è scritta nel formato di payload 2:
gli oggetti campo aggiungono `format`, `ref`, `oldLabel` e `newLabel`. Ogni
altra voce resta nel formato di payload 1, byte per byte, e le catene esistenti
si verificano invariate: la versione del payload fa parte del contenuto
calcolato in hash, ma nessun verificatore, export o strumento la usa per
diramare. Le bozze esplicite possono impostare `Format`, `OldLabel`,
`NewLabel` e `ReferenceType` su `AuditFieldChange`; una combinazione che lo
scrittore non può salvare come data (etichette senza il formato enum, etichette
su un campo protetto, formato reference senza tipo, etichetta troppo lunga)
fallisce con `Audit.InvalidValue`.

`AuditModelSnapshot.Describe(model)` restituisce la forma controllata come
testo: chiavi dei tipi di entità, nomi salvati dei campi, acquisizioni,
suggerimenti e insiemi di etichette enum. Confrontalo con una copia salvata in
un test, così una modifica che altera una chiave o un'etichetta fa fallire la
build:

```csharp
Assert.Equal(File.ReadAllText("audit-model.txt"), AuditModelSnapshot.Describe(db.Model));
```

Per fissare un solo record, passa il suo tipo di entità:
`AuditModelSnapshot.Describe(db.Model.FindEntityType(typeof(Batch))!)` restituisce
solo il blocco di quel record. L'intero modello viene comunque controllato. Un tipo
derivato senza impostazioni proprie dà il blocco del suo tipo base sottoposto ad audit,
e un tipo che non è sottoposto ad audit lancia `ArgumentException`.

### Aggiornamenti di entità scollegate

L'audit trail conosce i vecchi valori di un'entità solo quando il lease
corrente del contesto l'ha caricata con una query con tracking, l'ha inserita
o ha salvato un aggiornamento che ha scritto tutte le sue proprietà. Ogni altra
entità sottoposta ad audit e modificata è scollegata: una collegata con
`Update`, una collegata con `Attach` e poi modificata (per esempio uno stub con
solo la chiave e il token), una scollegata e collegata di nuovo, e una il cui
salvataggio precedente ha scritto solo alcune proprietà, perché gli altri suoi
valori sono ancora quelli che hai collegato. Un contesto in pool inizia ogni
lease senza conoscere nulla. Decide `DisconnectedUpdates`: `Reload` (il
predefinito) legge la riga una volta e ne prende i vecchi valori delle
proprietà che vengono salvate, comprese quelle dei complex type, così le proprietà invariate di uno stub non
vengono scritte; richiede un concurrency token sull'entità, che l'avvio
controlla, a meno che il record
[ne faccia a meno](/tasselli-dotnet/0.41.0/en/audit-trail#records-without-a-version-column). La colonna del tenant di
[`IsTenantOwned`](/tasselli-dotnet/0.41.0/en/tenant-isolation#what-the-rows-enforce) non conta, perché
nessun salvataggio la cambia. `Refuse` fallisce con `Audit.DisconnectedUpdate`. Le entità caricate
e modificate nello stesso contesto, il percorso normale, non costano letture
aggiuntive.

Una cancellazione registra ogni vecchio valore e ne ricava la partizione,
quindi un'entità sottoposta ad audit rimossa senza essere stata caricata (uno
stub passato a `Remove`, o uno collegato e poi rimosso) segue la stessa regola:
`Reload` ne legge la riga e `Refuse` fallisce. Uno stub rimosso che non porta
con sé i suoi valori owned fallisce con `Audit.DisconnectedUpdate` in entrambe
le modalità, perché la lettura copre solo le colonne del proprietario: carica
il record con una query con tracking prima di rimuoverlo.

Con `Refuse`, un'entità caricata nello stesso contesto non richiede né letture
né concurrency token, quindi i suoi vecchi valori sono quelli con cui è stata
caricata. Se un altro writer modifica la riga nel frattempo, la voce registra
come vecchio il valore caricato, non quello sovrascritto dall'aggiornamento.
Dai alle entità sottoposte ad audit un concurrency token in entrambe le
modalità, così un salvataggio del genere fallisce.

`Entry(entity).Reload()` e `GetDatabaseValues()` chiamati dal tuo codice non
vengono visti: l'entità resta sconosciuta, quindi la sua modifica successiva
costa una lettura in più con `Reload` e fallisce con `Refuse`. Ricaricala
invece con una query con tracking.

Dentro una transazione aperta da te, le entità scritte da un salvataggio
diventano note solo quando la transazione esegue il commit. Un rollback (o un
rollback a un savepoint) fa dimenticare al contesto tutto ciò che conosceva,
perché i suoi valori tracciati potrebbero non essere più quelli del database:
la modifica successiva di un'entità sottoposta ad audit viene ricaricata, o
rifiutata con `Refuse`. Una transazione eliminata senza commit né rollback
lascia sconosciute le entità salvate al suo interno. Con un `TransactionScope`
ambient vale la stessa regola: le entità scritte da un salvataggio diventano
note quando lo scope esegue il commit, e uno scope eliminato senza `Complete`
fa dimenticare al contesto tutto ciò che conosceva.

#### Record senza una colonna di versione

`Reload` rifiuta un record senza un concurrency token. Quando non puoi aggiungere una
colonna di versione, accettalo per quel solo record:

```csharp
modelBuilder.Entity<Setting>().IsAuditedRecord(options =>
    options.EntityType("setting").ReloadWithoutConcurrencyToken());
```

I vecchi valori di un'entità scollegata si leggono comunque dal database subito prima del
salvataggio, ma nulla mostra una modifica fatta da altri:

- Il salvataggio sovrascrive senza errori una modifica fatta dopo che il tuo client ha
  letto la riga.
- Quando un altro writer esegue il commit fra quella lettura e il salvataggio, la voce
  riporta come vecchio il valore letto, non quello che il salvataggio ha sovrascritto.
  Il valore sovrascritto è allora nella trail solo se anche l'altro writer è sottoposto
  ad audit. Per un'entità caricata nello stesso contesto, questo vale dal momento in cui
  è stata caricata.

Gli altri record mantengono il controllo. Non indicare la chiave come concurrency token
per superarlo: una chiave non cambia mai, quindi il token non mostra mai una modifica, e
nulla nel modello lo dice. Nemmeno la colonna del tenant è una versione, ma tiene
comunque un salvataggio lontano dalla riga di un altro tenant. Con `Refuse` l'opzione non
ha effetto.

### Chiavi generate

Tasselli non può conoscere una chiave generata dal database prima
dell'inserimento. Per un'entità di questo tipo salva dentro una transazione
esplicita; senza, il salvataggio lancia `Audit.TransactionRequired` prima di
scrivere qualsiasi cosa. Le chiavi generate dal client (`Guid`) non richiedono
transazione e sono la scelta consigliata. Racchiudi l'unità di lavoro in
`CreateExecutionStrategy().ExecuteAsync` quando il tuo provider ritenta.

La voce di un'entità di questo tipo è scritta quando il suo salvataggio finisce. Un
interceptor che chiama di nuovo `SaveChanges` in `SavedChanges` deve quindi girare dopo
quello dell'audit: registralo più tardi. Prima di allora il suo salvataggio lancia
`InvalidOperationException`. Quando un salvataggio fallisce dopo l'inserimento, o non
accetta le sue modifiche, annulla
l'intera transazione, non fino a un savepoint: fino ad allora ogni altro salvataggio di
quel contesto al suo interno è rifiutato. Non farne il commit.

## Dare un motivo a ogni modifica

Apri un `IAuditScope` attorno al caso d'uso:

```csharp
using (scope.Begin(
    new AuditReason("data-correction", "Wrong batch size entered"),
    authority: "batch.edit"))
{
    batch.Name = "B-1042";
    await context.SaveChangesAsync(cancellationToken);
}
```

`AuditReason(Code, Text)` prende un codice dal tuo catalogo (al massimo 100
caratteri) e un testo libero (al massimo 2000). `authority` registra il
permesso che ha ammesso la modifica e `correlationId` collega le voci a una
richiesta. Gli scope si annidano e seguono il flusso async, quindi casi d'uso
paralleli mantengono ciascuno il proprio.

## Indicare l'attore

Ogni voce indica la persona che ha agito, come `SubjectKey` e, in una sessione
di impersonificazione, l'account a cui appartiene la sessione come
`OnBehalfOfKey`. Per un utente con accesso effettuato entrambe le chiavi sono hash,
non id utente. Per mostrare un nome calcola
`AuthenticationRules.SubjectKey(subject)` (in `Tasselli.Authentication`) per i
tuoi utenti, oppure memorizzala accanto a ciascuno, e confronta.

- Richieste: `AddTasselliAuditSessionActor()` (in
  `Tasselli.Authentication.AspNetCore`) legge l'attore dalla sessione
  Tasselli autenticata. In una sessione di impersonificazione l'attore è il
  membro dello staff e l'account impersonificato è `OnBehalfOfKey`.
- Chiamate di un altro servizio: `AddTasselliAuditSignedCallActor()` indica la
  persona di una [chiamata firmata](/tasselli-dotnet/0.41.0/en/signed-calls#name-the-actor-in-the-audit-trail).
- Job e servizi: la sorgente di attore predefinita non restituisce nessun
  attore, e un salvataggio senza attore fallisce con `Audit.ActorMissing`.
  Esegui il job come attore con nome:

```csharp
using (scope.RunAs(new AuditActor("job:nightly-import", AuditActorKind.Service)))
{
    await context.SaveChangesAsync(cancellationToken);
}
```

`AuditActorKind` è `User`, `Service` oppure `System`. `DisplayName` salva un
nome in chiaro come istantanea, quindi non può mai essere cancellato con una
chiave. Per risolvere gli attori in un altro modo, registra il tuo
`IAuditActorSource`.

## Partizioni e multi-tenancy

Una chain è identificata dal suo stream e da una chiave di partizione, per
esempio `Records:default`. Ogni partizione ha la propria sequenza, i propri
checkpoint e il proprio export. Una chiave di partizione è lunga da 1 a 128
caratteri tra `[a-z0-9._-]`, così nessuna collation del database cambia il
confronto delle chiavi; qualsiasi altra cosa fallisce con
`Audit.InvalidPartition`.

| Forma del prodotto | Cosa fai |
| --- | --- |
| Tenant singolo | Niente: tutto va nella partizione `default` |
| Schema condiviso con colonna del tenant | Registra un `IAuditPartitionResolver` che restituisce la chiave del tenant dai valori del record |
| Database per tenant | Ogni database del tenant contiene le proprie tabelle di audit; `AddTasselliAuditTenantSealer` li sigilla tutti tramite il catalogo dei tenant |
| Schema per tenant | Passa lo schema a `ApplyTasselliAuditTables`; come per il database per tenant |

```csharp
public sealed class TenantPartitions : IAuditPartitionResolver
{
    public ValueTask<string> ResolveAsync(AuditPartitionRequest request, CancellationToken cancellationToken) =>
        ValueTask.FromResult(request.Values?.GetValueOrDefault("Tenant") as string ?? "default");

    public ValueTask<string?> ResolveActorPartitionAsync(
        AuditActor actor, string? actorContextKey, CancellationToken cancellationToken) =>
        ValueTask.FromResult(actorContextKey);
}
```

- Ricava la partizione di un record dal record stesso
  (`AuditPartitionRequest.Values`), mai dalla richiesta. Il record finisce così
  sempre nella chain del proprio tenant.
- Quando è registrato un resolver, un salvataggio fallisce anche con
  `Audit.InvalidPartition` se il contesto selezionato dall'attore corrisponde a
  un'altra partizione (`ResolveActorPartitionAsync`). Un utente interattivo
  senza un contesto selezionato viene rifiutato. Gli attori di tipo service e
  system senza contesto non vengono controllati. Imposta
  `AuditTrailOptions.RequireContextMatch` per cambiare questo comportamento.
- Lo staff che lavora su più tenant apre lo scope con
  `Begin(..., authority: "...", crossPartition: true)`. Il flag non è
  un'autorizzazione: il tuo codice deve aver già preso una decisione di
  permesso.
- Un record modificato i cui valori vecchi e nuovi risolvono in partizioni
  diverse fallisce con `Audit.PartitionChanged`. Sposta un record come
  un'eliminazione più una creazione.

### Database per tenant: il prefisso del database

Un host con un database per tenant registra
[`AddTasselliTenantDatabases`](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant), o
[`AddTasselliTenantDatabaseSource`](/tasselli-dotnet/0.41.0/en/tenant-databases#your-own-list-of-tenants) con
un proprio elenco dei tenant, e ogni partizione dell'audit nomina il suo database: `s{Index}.c-{companyKey}` oppure
`s{Index}.c-{companyKey}.{retentionClass}`, costruita con
`AuditPartitions.Company(index, companyKey, retentionClass)`. `companyKey` è
`[a-z0-9_-]{1,64}` senza `.`, `retentionClass` è `[a-z][a-z0-9_-]{0,15}`,
l'indice non ha segno né zeri iniziali e non sono ammessi altri segmenti.
`AuditPartitions.TryParse` la rilegge.

Prima di aggiungere qualsiasi riga, chi scrive (interceptor, `IAuditTrail` e
l'interruttore di cattura) chiede al router a quale database è connesso il
contesto (`IndexOfAsync`). La risposta deve essere nota e uguale al prefisso
della partizione, e `ForIndexAsync` deve conoscere l'indice; altrimenti il
salvataggio fallisce con `Audit.InvalidPartition` e non viene aggiunto nulla,
così un contesto del database A non può mai scrivere in una chain del database
B. Nessuna impostazione ammette una partizione senza prefisso: dal primo
rilascio di questa versione una scrittura su `default` (o su qualsiasi
partizione senza prefisso) fallisce in un host di questo tipo, e la sua
modifica di business viene annullata. Cambia la risoluzione delle partizioni o
le chiamate a `BeginPartition` nello stesso rilascio.

Un host senza un `ITenantDatabaseRouter` registrato, oppure con
`AddTasselliSingleTenantDatabase`, è un host con un solo database: non ha
bisogno del prefisso, mantiene le sue partizioni senza prefisso e non esegue la
protezione del database, con due eccezioni che falliscono con
`Audit.InvalidPartition`. Una partizione della grammatica delle aziende che
nomina un indice diverso da quello del database (0, o l'indice dato a
`AddTasselliSingleTenantDatabase`), come `s1.c-acme`, fallisce, così un host con un
database per tenant che ha dimenticato di registrare il suo catalogo fallisce
alla prima scrittura. Fallisce anche una partizione che inizia con il prefisso
ma non rispetta la grammatica delle aziende (`s1.archive`, `s0.legacy`): nomina
un database senza nominare un'azienda, e la retention non sa collocarla.
Rinomina una partizione del genere con un nome senza prefisso o con
`s0.c-{companyKey}`; le chain già scritte con quel nome restano leggibili e
verificabili, e la retention registra un avviso per esse a ogni passaggio.

### Sigillare un database per tenant

Un host con un database per tenant registra il suo
[catalogo](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) e il sealer dei tenant al
posto di `AddTasselliAuditSealer`. Il sealer apre ogni database con il suo login
di sigillatore: quello di un tenant viene dal catalogo, quello del database degli
account da `AccountSealerContextFactory`, e nessuno dei due ripiega
sull'applicazione. Gli serve anche il login applicativo di ogni tenant, per
controllare che il database sia quello giusto. Legge il catalogo con il proprio
login degli account, perché quello dell'applicazione
[non ha alcun diritto sulle connessioni del sealer](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections).
Con un proprio elenco dei tenant l'host
[dichiara il ruolo](/tasselli-dotnet/0.41.0/en/tenant-databases#roles) e apre con esso ogni database.

```csharp
services.AddTasselliTenantDatabases<AccountDb, TenantDbContext>(
    (options, connectionString) => options.UseNpgsql(connectionString),
    catalog =>
    {
        catalog.AccountSealerContextFactory = provider => accountSealerFactory;
        catalog.CatalogContextFactory = provider => accountSealerFactory;
    });
services.AddTasselliAuditTrail<TenantDbContext>();
services.AddTasselliAuditTenantSealer<TenantDbContext>(options =>
{
    options.PrefixedPartitionsOnly = true;
    options.Signing.Keys = [new("audit-2026", signingKeyPem)];
    options.CheckpointInterval = TimeSpan.FromHours(24);
});
```

Ogni partizione di un database del tenant porta il prefisso `s{Index}.`
descritto sopra, per esempio `s12.c-acme` nel database 12. Il prefisso indica
il database in cui una chain è nata; una chain non si sposta mai.

`PrefixedPartitionsOnly` è obbligatorio: impostandolo l'host dichiara che
nessun nodo scrive più partizioni senza prefisso, quindi il sealer tratta
ogni chain senza prefisso come una chain legacy e la chiude. L'host rifiuta
di avviarsi finché è false. Impostalo nello stesso rilascio che porta ogni
scrittore a partizioni con prefisso, mai su un host che scrive ancora
`default`.

`AuditTenantSealer` elabora ogni database elencato dal router, tenant sospesi
compresi, al massimo
`Parallelism` alla volta, e apre ciascuno con `OpenAsync(database,
TenantDatabaseAccess.Sealer)`. In ogni passata:

1. sigilla le chain con voci in attesa, partendo dall'arretrato più vecchio;
2. lascia non sigillata una chain il cui prefisso indica un altro database e
   la conta su `tasselli.audit.foreign_chains`: una copia delle righe di un
   altro tenant non entra nella storia di questo database;
3. ogni `CheckpointScanInterval`, scrive il checkpoint a intervallo delle
   chain inattive e chiude le chain legacy (sotto);
4. ogni `MaintenanceInterval`, esegue il controllo degli orfani (come
   `Application`) e la pulizia delle righe in attesa (come `Sealer`),
   scaglionati per indice del database.

| Opzione | Predefinito | Effetto |
| --- | --- | --- |
| `Parallelism` | 4 | database sigillati contemporaneamente (da 1 a 256) |
| `PollInterval` | 2 s | intervallo di un database dopo che ha sigillato voci o dopo un suggerimento di lavoro |
| `IdleInterval` | 60 s | tetto dell'intervallo, che raddoppia finché un database non ha nulla da sigillare; i target di sigillo registrati si fermano a 5 s, o a questo intervallo se è più breve |
| `CheckpointScanInterval` | 5 min | ricerca delle chain inattive che devono ricevere un checkpoint e delle chain legacy |
| `PrefixedPartitionsOnly` | false | obbligatorio: nessun nodo scrive più partizioni senza prefisso |

Le opzioni di batch, lease, checkpoint, manutenzione e firma sono quelle di
`AddTasselliAuditSealer`. Un database la cui passata sigilla voci viene
rielaborato subito, dopo i database già in scadenza, e così uno la cui
scansione dei checkpoint ha un'altra pagina; gli altri checkpoint e le chain
saltate non contano come lavoro. Un database il cui modello non mappa le
tabelle di audit viene saltato con un avviso.

La registrazione aggiunge anche un suggerimento di lavoro alle opzioni di
`TContext`: quando le voci vengono confermate, il nodo che scrive sigilla
subito quel database invece di attendere `IdleInterval`. Chiamala dopo
`AddTasselliAuditTrail`. Gli altri nodi trovano le voci con il polling. I
contesti di altri tipi, o costruiti a mano, aggiungono da soli
`TenantDatabaseWorkHintInterceptor<AuditPendingRecord>` preso dal service
provider, al primo salvataggio e non mentre si costruiscono le loro opzioni:
risolverlo richiede il router, che può richiedere quelle opzioni.

Più nodi possono eseguire il sealer dei tenant: ogni chain viene sigillata
sotto il lease della sua testa, quindi due driver non sigillano mai due volte
una chain. Il sealer sigilla anche i target di sigillatura registrati, come la
access chain di `AddTasselliAccessChain`. L'host rifiuta di avviarsi quando è
registrato anche `AddTasselliAuditSealer`. Un solo database usa
`AddTasselliAuditSealer`; con `AddTasselliTenantDatabases` anche questo rifiuta di
avviarsi e indica `AddTasselliAuditTenantSealer`, quello da usare.

Per guidarlo dal tuo scheduler, risolvi `AuditTenantSealer` e chiama
`SealDatabaseAsync(database)`, `MaintainDatabaseAsync(database)` e
`SealTargetsAsync()`; `RequeueOrphansAsync(database)` reinserisce le righe in
attesa delle voci orfane. Senza un router, `AuditSealer.SealAsync<TContext>(factory,
chainId, ...)` sigilla ancora una chain Records tramite una factory.

#### Chain legacy

Una chain senza prefisso, come `Records:default` scritta prima
dell'aggiornamento, non indica alcun database ed esiste in più database. Il
sealer dei tenant:

1. sigilla le voci ancora in attesa in ogni database;
2. quando la chain non ha avuto nuovi sigilli per `OrphanAge`, firma un
   checkpoint finale sulla testa (o mantiene l'ultimo se copre già la testa),
   lo ancora quando è registrato un `IAuditCheckpointAnchor` e chiude la
   chain. Una firma o un ancoraggio falliti lasciano quella chain aperta per la
   ricerca successiva, e le altre vengono chiuse. Una testa legacy ancora senza sigilli non ha nulla da
   firmare e resta aperta.

Il checkpoint finale viene ancorato tramite
`IAuditCheckpointAnchor.AnchorAsync(checkpoint, databaseIndex, cancellationToken)`.
Sovrascrivilo per registrare l'indice del database insieme alla ricevuta;
l'implementazione predefinita ancora solo il checkpoint, e allora solo il
proprietario di chiusura descritto sotto registra l'indice.

Una chain chiusa non riceve altri sigilli né checkpoint: il lease della sua
testa resta per sempre al proprietario `tasselli:closed:s{Index}`, che
registra il database in cui è stata chiusa. Il prefisso di proprietario
`tasselli:closed` è riservato: un sealer che lo usa viene rifiutato, quindi
nessun nodo può rilasciare o riaprire una chain chiusa. Le voci in attesa che
arrivano a una chain chiusa restano non sigillate e vengono contate su
`tasselli.audit.closed_chain_pending`. La chain si esporta e si verifica
ancora; quando ci sono voci così in attesa, verificala fino al suo checkpoint
finale (`ToSequence`), perché fino in fondo resta `Unauthenticated`. Il
checkpoint finale ancorato e l'indice registrato distinguono le copie in
database diversi. Completa il passaggio di ogni scrittore a
partizioni con prefisso prima dell'aggiornamento, altrimenti le voci scritte
in una chain legacy dopo la chiusura non vengono mai sigillate.

### Partizione dallo scope di esecuzione

Quando il prodotto ha già deciso per quale azienda lavora un caso d'uso
(tenant e appartenenza all'azienda verificati), può mandare ogni voce del
flusso nella partizione di quell'azienda invece di derivarla da ogni record:

```csharp
using (auditScope.BeginPartition(AuditPartitions.Company(database.Index, companyKey), "company-member"))
using (auditScope.Begin(correlationId: operationRowId.ToString("N")))
{
    await useCase.RunAsync(context, cancellationToken);
}
```

- `BeginPartition(partition, authority)` non è un'autorizzazione: aprilo solo
  dopo il tuo controllo. `authority` nomina quella decisione e diventa
  l'`Authority` della voce quando né la bozza né un `Begin` interno ne danno
  una. È un membro di interfaccia predefinito: un `IAuditScope` personalizzato
  compila senza implementarlo, ma solleva `NotSupportedException` da
  `BeginPartition` finché non lo implementa.
- `Begin` e `RunAs` al suo interno mantengono la partizione. Un
  `BeginPartition` annidato con la stessa partizione è ammesso; un'altra
  partizione solleva `Audit.InvalidPartition`, a meno che lo scope esterno sia
  cross-partition.
- Il resolver viene comunque interrogato, con i soli valori del record (nessun
  `SubjectKey`, nessun `ActorContextKey`). Può rispondere `default` o la
  partizione dello scope; qualsiasi altra risposta fallisce con
  `Audit.InvalidPartition`. Un resolver su una colonna dell'azienda continua
  quindi a proteggere la colonna: un record modificato i cui valori vecchi e
  nuovi risolvono in modo diverso fallisce con `Audit.PartitionChanged`, e con
  il resolver predefinito i record modificati si salvano normalmente.
- Un attore `User` con un contesto selezionato deve appartenere alla partizione
  (`ResolveActorPartitionAsync` risponde null o la partizione), a meno che lo
  scope sia cross-partition o `RequireContextMatch` sia `false`. Un `Begin`
  cross-partition dentro `BeginPartition` toglie quel controllo e permette a
  un `BeginPartition` annidato di cambiare azienda: aprilo solo per il
  personale che il tuo codice ha autorizzato su più aziende. Un attore
  `User` senza contesto è ammesso: lo scope è l'autorizzazione. Gli attori di
  servizio e di sistema non vengono controllati.

## Attivare la cattura per azienda

`IAuditCapturePolicy.IsEnabledAsync(partition, entityType)` decide se
l'interceptor e `IAuditTrail.AppendAsync` scrivono una voce. Sotto una
partizione di scope girano prima la partizione e la protezione del database,
poi la policy; una voce disattivata non risolve alcun attore e non scrive
nulla, mentre la sua modifica di business si salva. Sotto una partizione del
resolver girano prima attore, resolver e corrispondenza del contesto, poi la
policy. Ogni voce saltata incrementa `tasselli.audit.capture_skipped` (senza
tag di partizione). Senza una policy registrata si cattura tutto.

La policy consigliata tiene l'interruttore nella chain stessa:

```csharp
services.AddTasselliSingleTenantDatabase<AppDbContext>(); // or AddTasselliTenantDatabases
services.AddTasselliAuditTrail<AppDbContext>();
services.AddTasselliChainCapturePolicy(options => options.CacheDuration = TimeSpan.FromSeconds(30));

// In the transaction that changes the company's setting:
await captureSwitch.RecordAsync(context, partition, "sales.", enabled: false,
    new AuditReason("company.change-log-disabled"), cancellationToken);
await context.SaveChangesAsync(cancellationToken);
```

- `IAuditCaptureSwitch.RecordAsync` aggiunge una voce `tasselli.audit-capture`
  (chiave: il pattern; campo `enabled` con il valore vecchio e nuovo) alla chain
  dell'azienda nella tua transazione. Passa la protezione del database e la
  corrispondenza del contesto e la policy non la salta mai, così la chain
  mostra quando la cattura si è fermata e quando è ripartita. Richiede
  un'autorità (un `Begin(authority: ...)` o un `BeginPartition` che la
  racchiude) e senza solleva `InvalidOperationException`. Disattivare la
  cattura nasconde modifiche al registro: autorizza chi chiama (per esempio
  con un permesso di amministratore dell'azienda) prima di chiamarlo.
- Un pattern è una chiave di tipo di entità, un prefisso che termina con `.`
  (`sales.`) oppure `*`. Per un tipo di entità decide il pattern più specifico
  con una voce di interruttore: la chiave esatta, poi il prefisso più lungo,
  poi `*`. Nessuna voce significa attivo.
- `ChainAuditCapturePolicy` legge le ultime voci di interruttore della
  partizione. Ignora, e conta su `tasselli.audit.capture_switches_ignored`,
  una riga che non riesce a leggere, una riga datata più di due minuti avanti
  rispetto al suo orologio, una riga il cui hash del contenuto non corrisponde,
  e una riga "off" senza una riga pending o di sigillo: una riga scritta
  direttamente nella tabella non ferma la cattura. Un "off" scritto fino a due
  minuti prima di un "on" dello stesso pattern perde contro di esso, così un
  nodo con l'orologio avanti non può nascondere modifiche successive.
- Solo le risposte "on" vanno in cache, per partizione per `CacheDuration` (30
  secondi per impostazione predefinita, al massimo 1 ora); prima di saltare una
  voce gli interruttori vengono riletti. Un interruttore che attiva la cattura
  si vede quindi subito su ogni nodo; uno che la disattiva viene applicato da
  un altro nodo dopo al massimo `CacheDuration`, durante il quale quel nodo
  continua a catturare. Un interruttore salvato sullo stesso nodo svuota la
  cache dopo il suo commit; uno salvato dentro un `TransactionScope`
  ambientale la svuota solo al salvataggio.
- Chi scrive interroga la policy sulla chain tramite il contesto che salva,
  sulla sua connessione e nella sua transazione, e non mette in cache ciò che
  legge dentro una transazione. Finché un contesto ha un interruttore non
  ancora confermato per una partizione, ogni voce che vi scrive viene
  catturata, così le scritture dopo un interruttore nella stessa transazione
  non vengono mai saltate.
- `tasselli.audit-capture` è riservato: `EntityType` e `AppendAsync` lo
  rifiutano.
- Un record a cui si applica `ReasonRequired` richiede un motivo anche quando
  la cattura è disattivata per esso.
- Voci esplicite: è possibile anche saltare `AppendAsync` per un'azienda
  disattivata. La chain prova allora che ciò che hai scritto non è stato
  cambiato dopo, non che ogni modifica sia stata scritta.
- Una policy tua al posto della policy sulla chain deve scrivere una voce di
  interruttore nella transazione che cambia la sua risposta; un cambio senza
  voce nasconde un periodo senza voci che la chain non può rilevare.

## Cosa non viene catturato

La cattura avviene in `SaveChanges` tramite il change tracker di EF. Queste
modifiche lo aggirano e non vengono sottoposte ad audit:

- `ExecuteUpdate` e `ExecuteDelete` su un'entità sottoposta ad audit;
- SQL grezzo;
- modifiche dirette nel database;
- righe che il database stesso cancella o modifica, con `ON DELETE CASCADE` o
  `SET NULL`, per dipendenti non caricati: carica i dipendenti sottoposti ad
  audit prima di cancellare il loro principale, oppure configura per loro
  `DeleteBehavior.ClientCascade` o `Restrict`;
- modifiche many-to-many tramite skip navigation: le righe di join non sono
  record sottoposti ad audit e i proprietari non risultano modificati. Mappa il
  join come entità a sé e marcala quando l'associazione fa parte del record;
- modifiche fatte da un interceptor di `SaveChanges` che viene eseguito dopo
  quello dell'audit (soft delete o timestamp, per esempio): la voce contiene i
  valori precedenti a quell'interceptor. Imposta quei valori nel tuo codice, o
  in un override di `SaveChanges` prima che chiami il metodo base.

Non usare operazioni bulk sui tipi sottoposti ad audit, oppure registra ogni
record interessato nella stessa transazione con `IAuditTrail.AppendAsync`:

```csharp
await using IDbContextTransaction transaction = await context.Database.BeginTransactionAsync(cancellationToken);
List<Batch> open = await context.Batches
    .AsNoTracking()
    .Where(b => b.Tenant == tenant && b.Status == "open")
    .ToListAsync(cancellationToken);
#pragma warning disable TAS0101 // Each changed batch is recorded with AppendAsync below.
await context.Batches
    .Where(b => b.Tenant == tenant && b.Status == "open")
    .ExecuteUpdateAsync(set => set.SetProperty(b => b.Status, "closed"), cancellationToken);
#pragma warning restore TAS0101
foreach (Batch batch in open)
{
    await trail.AppendAsync(
        context,
        new AuditEntryDraft(AuditAction.Modified, "batch", JsonSerializer.Serialize(new[] { batch.Id }))
        {
            Changes =
            [
                new(
                    "Status",
                    JsonSerializer.SerializeToElement(batch.Status),
                    JsonSerializer.SerializeToElement("closed"),
                    AuditFieldCapture.Plain
                ),
            ],
            Reason = new AuditReason("bulk-close"),
            PartitionValues = new Dictionary<string, object?> { ["Tenant"] = tenant },
        },
        cancellationToken);
}
await context.SaveChangesAsync(cancellationToken);
await transaction.CommitAsync(cancellationToken);
```

L'analyzer `TAS0101`, distribuito in `Tasselli.Authoring`, segnala con un avviso
un `ExecuteUpdate`, `ExecuteUpdateAsync`, `ExecuteDelete` o `ExecuteDeleteAsync`
su un insieme di un tipo marcato `[AuditedRecord]`, o di un tipo che ne deriva.
L'SQL grezzo non è controllato. In una build di validazione trasforma l'avviso
in errore in un `.editorconfig` (in un globalconfig metti prima
`is_global = true` e togli la riga di sezione):

```text
[*.cs]
dotnet_diagnostic.TAS0101.severity = error
```

Una scrittura bulk registrata con `AppendAsync`, come nell'esempio sopra,
genera comunque `TAS0101`. Sopprimilo solo per quell'istruzione, con
`#pragma warning disable TAS0101` e `#pragma warning restore TAS0101` attorno,
oppure per un metodo con
`[SuppressMessage("Tasselli.Auditing", "TAS0101", Justification = "...")]`
(`System.Diagnostics.CodeAnalysis`). Funzionano entrambi anche quando la
severità è `error`. Non abbassare la severità per tutto il progetto per fare
posto a una sola scrittura bulk registrata.

Leggi le righe prima dell'update bulk, nella stessa transazione, così le voci
contengono i vecchi valori reali. In un sistema concorrente blocca le righe o
filtra per concurrency token, altrimenti una riga può cambiare tra la lettura e
l'update.

`AppendAsync` aggiunge la voce al contesto; viene confermata con il
`SaveChanges` successivo. `EntityKey` è l'array JSON dei valori della chiave
primaria, costruito come lo costruisce l'interceptor (`["3f2504e0-..."]` per un
`Guid`, `[42]` per un `int`), così lo storico di un record resta sotto un'unica
chiave.
Tasselli non può rilevare una voce mancante per una modifica che nessuno ha
registrato. Se devi chiudere questo vuoto, riconcilia periodicamente le tue
tabelle con il trail. `AuditAction.Annotated` con `TargetEntryId` allega una
nota a una voce precedente senza modificarla.

## Sigillare la chain e firmare i checkpoint

Una transazione del prodotto non tocca mai la chain: inserisce una voce e una
riga pending. Un sealer assegna poi numeri di sequenza e hash di chain poco
dopo, a lotti. Una voce è quindi protetta dalla chain dal momento in cui viene
sigillata, non da quello in cui viene confermata. Mantieni il ritardo breve e
fai in modo che il principal del database dell'applicazione non possa
modificare le voci (vedi "Concedere i permessi del database").

```csharp
builder.Services.AddTasselliAuditSealer<AppDbContext>(
    options =>
    {
        options.Signing.Keys = [new AuditSigningKey("2026-11", pemFromVault)];
        options.CheckpointEvery = 10_000;
        options.CheckpointInterval = TimeSpan.FromHours(1);
    },
    sealerContextFactory: provider => sealerFactory
);
```

- `AddTasselliAuditSealer` registra un sealer ospitato. Prende il lease di una
  chain alla volta (più nodi possono eseguirlo), sigilla fino a `BatchSize`
  (500) voci pending per passata ogni `PollInterval` (1 secondo), ricalcola ogni
  hash di contenuto e scrive un checkpoint ogni `CheckpointEvery` voci (10.000)
  o `CheckpointInterval` (1 ora).
- Finché nessuna chain ha voci pending, il sealer raddoppia l'attesa dopo ogni
  passata, fino a `IdleInterval` (5 secondi, o `PollInterval` se è più lungo).
  Una voce scritta dopo un periodo di inattività può quindi restare non
  sigillata fino a 5 secondi prima che una passata la trovi. Una passata che
  trova voci, o che fallisce, ripristina `PollInterval`. Imposta `IdleInterval`
  uguale a `PollInterval` per un polling a ritmo costante; un valore più breve
  fa fallire l'avvio. Un valore uguale al predefinito di quel momento vale come
  non impostato e segue ancora un `PollInterval` configurato dopo, quindi imposta
  prima `PollInterval`. La ricerca dei checkpoint dovuti avviene in queste
  passate: quando il sealer ha rallentato, viene eseguita al massimo una volta
  per `IdleInterval`, anche se `CheckpointScanInterval` è più breve.
- Se l'hash salvato di una voce differisce da quello ricalcolato, il sealer la
  sigilla comunque, la marca `ContentMismatch`, collega l'hash ricalcolato e
  incrementa `tasselli.audit.content_mismatches`. Lo stato del sigillo fa
  parte dell'hash di chain, quindi trasformare un sigillo `ContentMismatch` in
  `Sealed` rompe la chain, e il verificatore confronta da sé l'hash salvato con
  quello ricalcolato.
- Ogni passata sigilla per prime le chain con le voci pending più vecchie, e
  scrive i checkpoint a intervallo prima per le chain mai sottoposte a
  checkpoint, poi per quelle con l'ultimo checkpoint più vecchio, così le
  partizioni più attive non bloccano le altre.
- Una chain che fallisce non ferma le altre: la passata prosegue, poi fallisce con
  il primo errore. Una chain che è fallita, o che un altro sealer detiene, viene
  ritentata a ogni passata, dopo le altre e senza occupare uno dei loro
  `ChainsPerPass` posti. Una passata finisce prima solo quando il database non
  risponde più.
- Il log nomina una chain che fallisce, con il suo database di tenant sotto il sealer
  dei tenant: al primo errore, poi una volta per `CheckpointScanInterval` finché la
  chain non riprende. Riporta il tipo dell'errore, mai il suo testo, tranne che per una
  chain senza testa (punto successivo), per la quale dice che cosa ripristinare.
- Il sealer crea la testa di una chain nuova. Non la crea mai per una chain che ha
  già sigilli o checkpoint: il sigillo di quella chain fallisce finché non
  ripristini la riga della testa, dal backup da cui viene il suo sigillo più
  recente.
- `sealerContextFactory` dovrebbe connettersi come principal del database del
  sealer. Senza, il sealer usa la factory dell'applicazione e registra un
  warning all'avvio, perché allora anche il principal dell'applicazione può
  scrivere sigilli. Imposta `RequireSealerContextFactory` per rifiutare invece
  l'avvio, come conviene quando il principal dell'applicazione non può leggere
  ogni chain (vedi "Row-level security").
- Un checkpoint è firmato con ES256 (P-256, SHA-256). Il signer predefinito
  legge chiavi PEM da `Signing.Keys`; leggile dal tuo secret store, mai da una
  configurazione nel controllo di versione. Firma un checkpoint la prima chiave
  valida in quel momento (`ValidFrom` incluso, `ValidUntil` escluso), quindi
  elenca la chiave successiva con il suo `ValidFrom` prima che scada quella
  attuale. Quando nessuna chiave è valida, un checkpoint dovuto viene saltato e
  contato su `tasselli.audit.checkpoints_skipped`; l'avvio rifiuta una
  configurazione senza chiavi valide in quel momento. Tieni una
  chiave ritirata nell'elenco (o la sua metà pubblica in `RetiredKeys`) perché i
  vecchi checkpoint restino verificabili. Registra il tuo
  `IAuditCheckpointSigner` per un key vault o un HSM.
- Registra un `IAuditCheckpointAnchor` per salvare ogni checkpoint firmato fuori
  dal database, per esempio su un'autorità di marcatura temporale o su uno
  storage write-once. La ricevuta viene salvata in `ExternalReceipt`. Tasselli
  non fornisce nessun anchor. Senza, la rimozione delle voci più recenti e della
  testa non è rilevabile oltre l'ultimo checkpoint che qualcuno ha conservato
  altrove, e il sealer ospitato lo dice in un log informativo quando parte.
- Il sealer ospitato esegue anche la manutenzione ogni `MaintenanceInterval` (1
  giorno), anche quando una chain fallisce (allora di nuovo dopo `OrphanAge`, quando
  è più breve): segnala le voci orfane
  (`tasselli.audit.orphan_entries`), guardando indietro di `OrphanWindow` (7
  giorni), e rimuove le righe pending che non corrispondono a nessuna voce
  (`tasselli.audit.pending_rejected`), qualunque sia la loro data. Entrambe le
  operazioni lasciano stare l'ultima `OrphanAge` (1 ora). Una voce e la sua riga
  pending sono scritte da una sola transazione, quindi una transazione ancora
  aperta non sembra mai né l'una né l'altra cosa. Un'orfana viene contata a ogni
  esecuzione finché non è più vecchia di `OrphanWindow`, poi non più: alza il valore
  una volta, anche ad anni, per guardare voci più vecchie. Dopo che una riga pending è stata
  cancellata a mano, chiama `AuditTrailMaintenance<TContext>.RequeueOrphansAsync`
  per reinserirla. Il conteggio degli orfani e la rimessa in coda usano la
  factory dell'applicazione, oppure la `maintenanceContextFactory` passata ad
  `AddTasselliAuditSealer`; la pulizia usa la factory del sealer.
- Per gestire tu il sigillo, risolvi `AuditSealer` e chiama `SealPendingAsync`.

Cosa rileva la chain: una voce modificata, una voce eliminata (un buco), una
voce inserita e una chain ricalcolata dopo una modifica (il checkpoint firmato
non corrisponde più). Cosa non rileva: una voce falsa inserita con hash validi
da chi possiede le credenziali del database dell'applicazione, e un orologio di
server sbagliato. Proteggi le credenziali e tieni database e host applicativi
su NTP.

### Scegliere l'intervallo dei checkpoint

`CheckpointInterval` è 1 ora e `CheckpointEvery` è 10.000 voci per impostazione
predefinita, sia su `AuditSealerOptions` sia su `AuditTenantSealerOptions`. Una
chain ha un checkpoint dovuto quando ha voci dopo l'ultimo e uno dei due limiti
è raggiunto, quindi una chain senza voci nuove non ne scrive. Una chain che non
ha mai avuto un checkpoint è dovuta appena ha una voce e viene firmata nella
passata che la sigilla.

Una chain rimasta inattiva riceve il checkpoint a intervallo da una scansione
che i sealer ospitati eseguono ogni `CheckpointScanInterval` (5 minuti per
impostazione predefinita, sia su `AuditSealerOptions` sia su
`AuditTenantSealerOptions`; la prima scansione avviene all'avvio). Il
checkpoint di una chain inattiva può quindi arrivare fino a
`CheckpointInterval` più `CheckpointScanInterval` dopo l'ultimo. Una scansione
prende `ChainsPerPass` chain (100 per impostazione predefinita). Una chain che non
si può firmare non ferma le altre e viene ritentata dopo di loro nella pagina
successiva; tre fallimenti di fila chiudono la pagina, come quando il signer non
risponde. Se la pagina era piena e almeno una delle sue chain è stata firmata o
rifiutata, il polling successivo
prende un'altra pagina, quindi molte chain che diventano inattive insieme sono
firmate una pagina alla volta. Le chain rifiutate sono saltate e non occupano
posto nella pagina. La scansione di un database tenant funziona allo stesso
modo: la pagina successiva segue subito, ma dopo i database già in scadenza,
quindi uno con molte chain inattive non trattiene gli altri.

Una scansione fallita viene ripetuta dopo `PollInterval`, e ogni altro
fallimento raddoppia l'attesa fino a `CheckpointScanInterval`. Dopo una passata
fallita, un database tenant attende inoltre almeno 30 secondi.
`SealPendingAsync` e `SealTargetsAsync` esaminano una pagina a ogni chiamata;
`SealDatabaseAsync` prende una pagina per chiamata finché la sua scansione è
dovuta.

Per le chain dei registri delle modifiche, imposta `CheckpointInterval` a 24
ore. Un host con un database per tenant ha una chain Records per azienda, e una
in più per ogni classe di retention che un'azienda usa, e una chain che scrive
poche voci al giorno guadagna comunque un checkpoint a ogni intervallo. Con il
valore predefinito di 1 ora ogni chain attiva può scrivere fino a 24 checkpoint
al giorno, ciascuno una riga di circa 350 byte e una firma ES256. Una stima, non
una misura: 1.000 aziende con una chain ciascuna, attive ogni giorno per 10
anni, scrivono al massimo 3,65 milioni di righe di checkpoint a 24 ore, circa
1,3 GB, e fino a 24 volte tanto con il valore predefinito. Ogni classe di
retention in più per azienda moltiplica di nuovo le righe. L'esempio in
"Sigillare un database per tenant" imposta 24 ore.

Un intervallo più lungo ha un prezzo che devi accettare consapevolmente:

- Le voci dopo l'ultimo checkpoint sono segnalate come `Unauthenticated`:
  coerenti, ma non ancora coperte da nessuna firma. Con 24 ore, fino a un giorno
  di voci può stare in quella coda. Una verifica a metà intervallo segnala la
  coda, quindi esporta fino a un checkpoint (`to`) quando consegni una copia
  interamente firmata. `UnsignedTail` conta voci, non tempo: imposta un avviso
  quando supera le voci che una chain scrive normalmente nell'intervallo che hai
  scelto.
- Un'ancora esterna riceve un checkpoint quando viene scritto, quindi lo stato
  ancorato più recente è indietro rispetto alla testa fino a un intervallo.
- `CheckpointEvery` forza comunque un checkpoint dopo 10.000 voci su una chain
  molto trafficata.
- L'intervallo appartiene al sealer, non a una chain. `AuditSealer` e
  `AuditTenantSealer` sigillano i loro target registrati con le stesse
  impostazioni, quindi l'intervallo governa anche la access chain che
  sigillano. Un host che ha bisogno di una coda firmata più corta per gli eventi
  di accesso che per i registri delle modifiche non può impostarli
  separatamente.

## Concatenare gli eventi di accesso

Per concatenare gli eventi di accesso e di sicurezza, mappa le tabelle della
access chain e collegale al sealer:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration("security"));
modelBuilder.ApplyTasselliAccessChainTables("security");
modelBuilder.ApplyConfiguration(new AuthenticationAuditInspectionConfiguration("security"));
modelBuilder.ApplyConfiguration(new AuthenticationAuditActionConfiguration("security")); // for action confirmation
```

Le tabelle delle identità e quelle delle operazioni possono stare in contesti
diversi. Questo esempio sigilla i record di `AuditDbContext` e gli eventi di
accesso di `IdentityDbContext`:

```csharp
builder.Services.AddTasselliAuditSealer<AuditDbContext>(configureSealer);
builder.Services.AddTasselliAccessChain<IdentityDbContext>(
    options => options.ChainRefreshEvents = true,
    sealerContextFactory: provider => identitySealerFactory
);
```

- Una volta mappate le tabelle, lo store di autenticazione forte scrive una
  riga di chain e una riga pending accanto a ogni riga `authentication_audit`,
  nella stessa transazione, con o senza `AddTasselliAccessChain`. Quella
  chiamata collega lo stream al sealer e all'export, e richiede un sealer che
  registri il signer dei checkpoint, `AddTasselliAuditSealer` o
  `AddTasselliAuditTenantSealer`. Passa `sealerContextFactory` anche qui: lo
  stream degli accessi sigilla con una factory propria, quella di
  `AddTasselliAuditSealer` serve solo lo stream dei record, e senza questo
  argomento la access chain sigilla con la factory dell'applicazione senza
  alcun warning, cosa che i grant qui sotto non consentono.
- Gli eventi di accesso vanno nella partizione `default`. Un
  `IAuditPartitionResolver` registrato può restituirne un'altra dal soggetto o
  dal contesto selezionato della sessione.
- La chain copre la riga dell'evento, l'id di sessione e un commitment sui dati
  del client, mai i dati del client stessi. Eliminare o cancellare l'[access
  context](/tasselli-dotnet/0.41.0/en/access-context) non rompe quindi la verifica.
- `ChainRefreshEvents` (predefinito `true`) controlla se gli eventi di refresh
  entrano nella chain. Le revoche per replay sono sempre concatenate. Un
  conflitto di refresh non cambia nulla e non scrive alcun evento.
- Gli export e le verifiche fatti tramite `MapTasselliAuditExport`, e gli
  export fatti tramite `IAuditExporter` mentre è registrato un
  `IAuditInspectionRecorder`, sono registrati come eventi `Audit.Exported` e
  `Audit.Verified`, con chain, intervallo, formato, se sono stati inclusi
  valori protetti, chi ha ispezionato (`PerformedByKey`) e, in una sessione di
  impersonificazione, l'account impersonificato (`OnBehalfOfKey`), in
  `authentication_audit_inspection` quando quella tabella è mappata. Questi
  dettagli fanno parte dell'hash di chain dell'evento. L'evento è registrato
  nella chain di accesso della partizione ispezionata: un export di
  `Records:tenant-b` finisce in `Access:tenant-b`, chiunque l'abbia fatto. Chi ha ispezionato è
  conservato così come arriva (fino a 128 caratteri), quindi è registrato anche
  quando non è una chiave soggetto Tasselli. Una chiamata a
  `AuditChainVerifier` dal tuo codice non registra nulla.
- La conferma delle azioni scrive `Authentication.ActionConfirmed`,
  `Authentication.ActionTicketConsumed` e gli altri eventi d'azione con una riga di dettaglio in
  `authentication_audit_action`: l'azione, il tipo di risorsa e i digest dei target,
  della richiesta e dello stato. La riga entra nell'hash di chain dell'evento solo quando
  esiste, quindi gli hash e gli export sigillati senza di essa non cambiano. Mappa
  `AuthenticationAuditActionConfiguration` anche sul contesto di identità della chain di accesso, così
  sealer, export e verifica ricalcolano lo stesso hash (vedi
  [conferma un'azione sensibile](/tasselli-dotnet/0.41.0/en/action-confirmation#map-the-tables)).
- L'accesso condizionale scrive `Authentication.AccessEvaluated`,
  `Authentication.NetworkZoneChanged`, `Authentication.AccessRuleChanged` e gli eventi
  dei blocchi di origine con una riga di dettaglio in `authentication_audit_access`: il
  tipo di evento, il punto di accesso, l'esito e il motivo, gli id di regola, zona,
  tenant e blocco, un paese, i limiti dell'ora e i conteggi di una riga oraria di
  rifiuti, e il JSON canonico di una modifica. La riga entra nell'hash di chain
  dell'evento, dopo il dettaglio d'azione, con il byte di tag `0x02`, e l'export la
  riporta come `"access"`, entrambi solo quando esiste, quindi gli hash e gli export
  sigillati senza di essa non cambiano. I dati del client non vi entrano mai: le
  partizioni di origine di una riga oraria di rifiuti vanno in
  `authentication_audit_access_sources`, fuori dall'hash. Mappa
  `AuthenticationAuditAccessConfiguration` anche sul contesto di identità della chain di
  accesso, per lo stesso motivo del dettaglio d'azione. Con l'opzione
  `RememberedFactor`, la stessa tabella di dettaglio contiene i tipi
  `remembered-issued`, `remembered-used`, `remembered-rejected` e
  `remembered-revoked`, scritti con i codici `Authentication.RememberedFactorIssued`,
  `.Used`, `.Rejected` e `.Revoked`, con l'id della zona dell'host (null per una
  concessione any-network) e, in caso di rifiuto, il motivo. L'SQL dei grant qui
  sotto non cambia: `authentication_remembered_factors` non è una tabella di audit e
  usa i normali diritti di lettura e scrittura dell'applicazione (vedi
  [accesso condizionale](/tasselli-dotnet/0.41.0/en/conditional-access#audit)).
- Con `AddTasselliProviderGrantStore` il contesto di identità scrive anche
  quattro eventi con il solo codice, concatenati come gli altri e legati al soggetto
  quando il grant è associato: `Authentication.ProviderGrantStored`,
  `Authentication.ProviderGrantRevoked`, `Authentication.ProviderGrantRevocationFailed`
  (ogni tentativo fallito di una revoca di cancellazione o di scollegamento) e
  `Authentication.ProviderGrantAbandoned` (una riga eliminata senza revoca). Non hanno una
  tabella di dettaglio e non contengono mai un token, un account del provider o un id di
  client (vedi [lo store dei grant](/tasselli-dotnet/0.41.0/en/oidc-login#let-tasselli-keep-and-revoke-the-grants)).
- Il recorder delle ispezioni accetta anche `Audit.Revealed`, `Audit.Viewed` e
  `Audit.Retired` (`AuditInspection.Revealed`, `Viewed`, `Retired`) con gli
  stessi dettagli, per le letture del registro delle modifiche e la retention
  di questa release; ogni altro codice evento viene rifiutato.
- Il sealer in hosting controlla anche lo stream di accesso come quello delle
  operazioni: gli eventi concatenati senza sigillo né riga pending sono contati
  su `tasselli.audit.orphan_entries`, e le righe pending che non
  corrispondono ad alcun evento concatenato, o a uno già sigillato, sono
  cancellate e contate su `tasselli.audit.pending_rejected`. Il conteggio degli
  orfani guarda indietro di `OrphanWindow` (7 giorni), la rimozione non ha quel
  limite, ed entrambi ignorano le righe più recenti di `OrphanAge` (1 ora),
  impostati su `AccessChainOptions`.
  `AccessChainMaintenance.RequeueOrphansAsync` rimette in coda gli orfani.

### Abilitarla su ogni nodo, poi eseguire il backfill

Un nodo senza la access chain scrive eventi senza riga di chain, che quindi non
sono concatenati. Abilita prima la chain su ogni nodo, poi esegui il backfill
una sola volta, fuori dagli orari di punta. Legge `authentication_audit` per
tempo senza un indice dedicato:

```csharp
AccessChainBackfillResult result = await maintenance.BackfillAccessChainAsync(
    before: null,
    cancellationToken
);
```

Risolvi `AccessChainMaintenance<IdentityDbContext>`. Concatena le righe senza
riga di chain e più vecchie di `BackfillMargin` (1 ora per impostazione
predefinita, così non entra mai in competizione con un login in corso) e di
`before` quando lo passi, dalla più vecchia, a pagine di `BackfillBatchSize`, e
registra l'esecuzione come evento `Audit.AccessChainBackfilled` concatenato
subito dopo. Un ispettore può così vedere che le righe precedenti sono state
concatenate retroattivamente. Il risultato riporta il numero e i tempi
dell'evento più vecchio e più recente concatenati; conservalo nei registri
operativi, perché la riga dell'evento non ha colonne per questi dati. Allo stesso modo, un
nodo senza interceptor scrive modifiche ai record senza voce: abilita l'audit
delle operazioni su ogni nodo prima di trattare un'entità come record
elettronico.

## Verificare la chain

`AddTasselliAuditExport` registra `AuditChainVerifier`. Pianifica una
verifica e imposta un avviso su `tasselli.audit.verification_failures`. Una
verifica eseguita dal tuo codice non scrive nessun evento `Audit.Verified`; lo
registra solo la route di verifica:

```csharp
// sources is an injected IEnumerable<IAuditChainSource>.
IAuditChainSource source = sources.Single(item => item.Stream == AuditStream.Records);
AuditVerificationReport report = await verifier.VerifySourceAsync(
    source,
    AuditChains.ChainId(AuditStream.Records, "default"),
    keys.Keys,
    cancellationToken: cancellationToken
);
if (report.Issues.Any(issue => issue.Kind != AuditVerificationIssueKind.Unauthenticated))
{
    logger.LogError("Audit chain broken at {Sequence}.", report.FirstBreak);
}
else if (report.WaitingSince < DateTimeOffset.UtcNow - TimeSpan.FromMinutes(5))
{
    logger.LogError("Entries unsealed since {Since}.", report.WaitingSince);
}
else if (report.EntriesChecked == 0 && report.RetiredThrough is null)
{
    logger.LogError("Audit chain {ChainId} has no entries.", report.ChainId);
}
```

`source` è l'`IAuditChainSource` dello stream e `keys` è
l'`AuditVerificationKeys` registrato. Il verificatore ricalcola gli hash di
contenuto e gli hash di chain, controlla la densità della sequenza e ogni firma
di checkpoint, e riporta ogni problema anziché solo il primo
(`tasselli.audit.verification_failures` conta i report con un problema di
integrità; `Unauthenticated` da solo non lo è): `SequenceGap`,
`MissingEntry`, `ContentAltered`, `ContentMismatch`, `ChainBroken`,
`CheckpointSignatureInvalid`, `CheckpointMismatch`, `Truncated`,
`HeadMismatch` e `Unauthenticated`. `UnsignedTail` è il numero di voci dopo
l'ultimo checkpoint. Una chiave verifica solo i checkpoint creati tra il suo
`ValidFrom` e il suo `ValidUntil`.

Verificare dal database prova che la chain è coerente e che i checkpoint che vi
trova sono firmati. Non può provare che nessun checkpoint sia stato cancellato:
chi ha accesso in scrittura al database può modificare una voce, ricalcolare i
sigilli e la head da lì in poi e cancellare i checkpoint successivi. Per questo
le voci dopo l'ultimo checkpoint verificato sono riportate come
`Unauthenticated`, e una chain senza checkpoint verificati non è mai valida: un
report è valido solo quando un checkpoint firmato copre la sua ultima sequenza.
Tra due checkpoint quel problema è atteso; imposta un avviso quando
`UnsignedTail` supera il tuo intervallo di checkpoint.

`Waiting` è il numero di voci della chain che aspettano il sigillo, e
`WaitingSince` è quando è stata registrata la più vecchia. Non hanno ancora una
sequenza, quindi finché ce ne sono una verifica senza `ToSequence` risponde
`Unauthenticated`, anche subito dopo un checkpoint. In una chain in uso
è atteso: una voce aspetta il sealer per qualche secondo, e dopo un periodo di
quiete fino al suo `IdleInterval` (5 secondi, 60 per un database di tenant). Per
verificare una chain in uso:

- Non impostare un avviso su `IsValid`. Impostalo su ogni problema tranne
  `Unauthenticated`, su `UnsignedTail` e su un `WaitingSince` vecchio di qualche
  minuto: il sealer non è in esecuzione, o non tiene il passo.
- Per un esito che non dipende dal momento, chiudi l'intervallo a un checkpoint.
  La sua sequenza è `LastSequence` meno `UnsignedTail` di un primo report, o
  quella di `source.LastCheckpointAsync(chainId, cancellationToken)`. Con questo
  `ToSequence`, `Waiting` conta ancora tutta la chain e non cambia l'esito.
- Fai lo stesso con `toSequence` quando verifichi lo stream `access` con la
  route. Lo step-up di chi chiama è una voce di quello stream, e lo è anche
  l'evento `Audit.Verified` che ogni chiamata registra dopo la verifica.

Entrambi sono null quando la sorgente non può dirlo: un file esportato, che
contiene solo voci sigillate, o un `IAuditChainSource` scritto da te. Le voci
orfane non sono in questo conteggio; sono su `tasselli.audit.orphan_entries`. Il
conteggio legge `audit_pending` (`access_pending` per la access chain), quindi
l'utente del database che verifica ha bisogno di `SELECT` su quella tabella,
come negli script di "Concedere i permessi del database". Con la row-level
security conta le righe che quell'utente può vedere.

Una chain senza voci risponde `Unauthenticated` con `EntriesChecked` a 0: un
nome di partizione con un errore di battitura, una partizione sottoposta ad
audit in cui nulla è ancora stato registrato e una chain le cui righe sono state
tutte cancellate, testa compresa, appaiono uguali. Crea un allarme, come fa
l'esempio, per ogni partizione che sai avere voci. Con `Waiting` sopra 0 le voci
sono state registrate e nessuna ha il sigillo. Due intervalli vuoti sono validi
finché nessuna voce aspetta, perché un checkpoint firmato copre la sequenza che
li precede: quello che inizia subito dopo un checkpoint e quello di una chain
ritirata fino alla fine.

Senza un anchor esterno, la cancellazione dei checkpoint non è rilevabile.
Conserva i checkpoint fuori dal database (un `IAuditCheckpointAnchor`, o i
checkpoint di export precedenti) e passali come `TrustedCheckpoints`: un
checkpoint fidato a cui la chain non corrisponde più viene riportato, e uno
oltre la head riporta `Truncated`, anche quando `ToSequence` chiude
l'intervallo prima di esso. Anche un intervallo con `ToSequence` le cui voci
finiscono prima della head (o prima di `ToSequence`, quando la head è più
avanti) riporta `Truncated`. Una riscrittura precedente all'ultimo
checkpoint è riportata dal verificatore come `CheckpointMismatch`; una
riscrittura successiva, con i checkpoint seguenti cancellati, è rilevata solo
da un checkpoint fidato.

Il sealer non firma mai una head che non discende dall'ultimo checkpoint
firmato: la firma dell'ultimo checkpoint deve essere valida, e ogni sigillo
successivo deve collegarsi a esso con il proprio hash di contenuto ricalcolato.
Un rifiuto è contato in `tasselli.audit.checkpoints_refused`, e quella chain
non viene ricontrollata prima che sia passato `CheckpointInterval`, quindi le
sue voci successive restano non firmate finché la causa non è rimossa. Una
sorgente che passi tu a `SealAsync` o `CheckpointAsync` viene ricontrollata a
ogni chiamata. La firma è controllata con le chiavi pubbliche del signer e con
le chiavi di verifica registrate (`AuditExportOptions.PublicKeys`): conserva in
una delle due la chiave pubblica di ogni chiave che ha firmato un checkpoint
(`RetiredKeys` per il signer PEM), altrimenti una rotazione ferma i
checkpoint.

Quando `checkpoints_refused` cresce:

1. Verifica la chain dal database e con i checkpoint che conservi fuori da esso
   come `TrustedCheckpoints`. I problemi indicano la sequenza.
2. `CheckpointSignatureInvalid` sull'ultimo checkpoint, il cui `KeyId` è una
   delle tue chiavi di firma, senza altri problemi: manca la sua chiave
   pubblica. Aggiungila e riavvia il sealer.
3. `CheckpointSignatureInvalid` su una riga di checkpoint che nessuna delle
   tue chiavi ha firmato: non l'ha scritta il sealer. Conservane una copia come
   prova, poi cancellala con il principal proprietario delle migrazioni (il
   sealer può solo inserire e leggere i checkpoint), come passo manuale che
   registri.
4. `ContentAltered`, `ChainBroken` o `CheckpointMismatch`: trattalo come un
   incidente. Ripristina le righe alterate da un backup o da un export,
   verifica di nuovo, e registra cosa è successo e cosa è stato ripristinato.

I checkpoint riprendono al tentativo successivo dopo `CheckpointInterval`, o
subito dopo un riavvio del sealer.

`VerifyBundleAsync` verifica un file di export senza il database. Passa le
chiavi pubbliche di cui ti fidi: un bundle risulta valido solo quando un
checkpoint firmato da una di esse copre la sua ultima sequenza. Senza chiavi
fidate (quelle del manifest viaggiano con il file) o con voci dopo l'ultimo
checkpoint, aggiunge un problema `Unauthenticated`: il file è coerente, ma la
sua origine non è dimostrata. Un bundle senza voci non è mai valido. Voci che
finiscono prima del `toSequence` del manifest riportano `Truncated`, e così un
checkpoint fidato della chain oltre l'ultima voce, anche oltre l'intervallo del
manifest: il manifest non è firmato, quindi un intervallo accorciato non prova
nulla. Passa solo i checkpoint fidati fino alla fine dell'intervallo esportato
quando l'export copre una parte della chain. Esporta fino a un checkpoint
(`to`) per consegnare una copia interamente firmata.

Tutto ciò che nel file non è coperto né da un hash né da una firma, e che
l'exporter non scrive, viene segnalato come `ContentAltered`: una riga di voce senza
il suo sigillo, una riga di un altro tipo, un membro che nessuno scrive o uno scritto
due volte, un checkpoint di un'altra chain o di un altro intervallo. Di un file
esportato la chain non dimostra quattro cose:

- `revealed`, i valori decifrati di un export fatto con `IncludeProtectedValues`. La
  chain copre il loro testo cifrato. Il verificatore segnala un valore rivelato che
  non corrisponde a nessun campo `Protect` della sua voce, ma non ha una chiave per
  confrontare il valore stesso. `RevealedValues` nel report li conta, il valore
  vecchio e quello nuovo di un campo come due; non sono un problema. Per farvi
  affidamento, decifra il testo cifrato in `payload` con il sistema che possiede
  la chiave, come sotto.
- Che nessuno abbia tolto un membro `revealed`, o il `contentHash` dentro il
  `content` di una voce: il verificatore non si accorge che ne manca uno. Segnala
  invece un `contentHash` modificato.
- Il manifest: il suo intervallo è confrontato con le voci, il resto è un'etichetta.
- `sealedUtcTicks` di un sigillo, `id` ed `externalReceipt` di un checkpoint.

Il sistema che possiede la chiave confronta i valori rivelati con il testo
cifrato coperto dalla chain, dopo che `VerifyBundleAsync` ha trovato valido il
file. Ogni voce di un export fatto con `IncludeProtectedValues` ha il membro
`revealed`, quindi così si trova anche uno che manca:

```csharp
bundle.Position = 0;
IAsyncEnumerable<JsonElement> lines =
    AuditBundleFormat.ReadLinesAsync(bundle, cancellationToken);
await foreach (JsonElement line in lines)
{
    if (line.GetProperty("type").GetString() != "entry")
    {
        continue;
    }
    JsonElement content = line.GetProperty("content");
    JsonElement recorded = AuditPayload.Reveal(
        content.GetProperty("payload").GetString()!,
        protector, // The registered ISecretProtector.
        "default", // The partition of the chain.
        content.GetProperty("entityType").GetString()!
    );
    if (
        !line.TryGetProperty("revealed", out JsonElement revealed)
        || !JsonElement.DeepEquals(revealed, recorded)
    )
    {
        string? id = content.GetProperty("id").GetString();
        logger.LogError("Entry {Id} shows other values.", id);
    }
}
```

## Verificare una chain lunga in background

`POST /audit/{stream}/verify` legge tutto l'intervallo prima di rispondere. Se la tua
chain più grande viene verificata entro i limiti di tempo davanti al tuo host, continua a
usarla: un milione di voci richiede circa 20 secondi. Oltre, avvia la verifica con una
richiesta che risponde subito `202 Accepted` e leggi il report più tardi (RFC 0032). Si
attiva su richiesta, e un host che non chiama nulla di tutto questo non ha tabelle, route
o worker in più.

In un host che verifica già, aggiungi tre chiamate:

```csharp
modelBuilder.ApplyTasselliAuditVerifications("audit");   // then generate your migration
builder.Services.AddTasselliAuditVerifications<IdentityDbContext>();
app.MapTasselliAuditVerifications(options =>
{
    options.VerifyPermission = "audit.verify";
    options.RequireStepUp = routes => routes.RequireTasselliAssurance(
        AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5));
});
```

Il context è quello che registra le ispezioni di audit, e gli serve un
`IDbContextFactory`. L'host non parte senza il mapping della tabella,
`AddTasselliAuditExport` e un `IAuditInspectionRecorder`.

La pagina avvia una verifica, con lo stesso body facoltativo della route sincrona:

```http
POST /audit/records/verifications?partition=default

HTTP/1.1 202 Accepted
Location: /audit/records/verifications/0b0e7c52-5d0c-4a55-8a35-2f6f7f0f3c1d?partition=default
Retry-After: 5

{ "id": "0b0e7c52-5d0c-4a55-8a35-2f6f7f0f3c1d", "state": "waiting", "createdAt": "2026-12-25T10:00:00+00:00" }
```

Richiede quell'indirizzo dopo `Retry-After` finché `state` è `done`, e lì trova il
`report` per 24 ore. `done` vuol dire che il controllo è finito, non che la chain è
valida. Tieni l'id nell'indirizzo della pagina: non esiste un elenco, quindi a chi torna
serve per ritrovare il report. L'id è nel body perché un BFF può rimuovere un `Location`
che porta al backend.

### Le route

Tutte accettano `?partition=`, richiedono `VerifyPermission` e rispondono con
`Cache-Control: no-store`.

| Route | Step-up | Risposta |
| --- | --- | --- |
| `POST {prefix}/{stream}/verifications` | Sì | 202 con lo stato |
| `GET {prefix}/{stream}/verifications/{id}` | No | 200 con lo stato, e il report quando è `done` |
| `DELETE {prefix}/{stream}/verifications/{id}` | No | 204. La riga sparisce, finita o no |

Solo chi ha avviato una verifica la legge o la elimina: la persona nominata dall'evento
di audit, con lo stesso account impersonato se c'è. Un avvio senza una persona nota è
403. Un id sconosciuto, scaduto, o di un'altra persona o chain è 404. Gli stati sono
`waiting`, `running`, `done` e `failed`. Una verifica fallita è un 200 con un `error`,
`Audit.VerificationTimedOut` o `Audit.VerificationFailed`, e non dice nulla sulla chain.

L'avvio rifiuta ciò che rifiuta la route sincrona, come uno stream sconosciuto o più di
256 checkpoint fidati. Un body oltre 256 KB è 413. Il parametro `database` delle chain
legacy qui non è supportato e risponde 400.

**Una verifica per persona alla volta.** Finché è in attesa o in corso, la stessa chain e
lo stesso body restituiscono la stessa, con 202. Un'altra è 429
`Audit.VerificationBusy` con `Retry-After`, e `value` ha `id`, `stream` e `partition` di
quella attiva, così chi l'ha persa può ancora leggerla o eliminarla. Non c'è un limite per l'intero host. Un avvio elimina
anche le righe scadute della persona e tutte quelle finite tranne le dieci più recenti.

### Il worker

Ogni processo esegue una verifica alla volta. Le partizioni si alternano, e ognuna dà la
sua richiesta più vecchia, quindi le richieste di un tenant non trattengono gli altri per
più di una verifica per processo. Una partizione per cui lavora già un altro processo
viene per ultima.

| Opzione | Predefinito | Limiti |
| --- | --- | --- |
| `Execute`: questo processo fa il lavoro | `true` | |
| `MaximumDuration` di un tentativo | 1 ora | da 1 minuto a 12 ore |
| `Retention`, dall'avvio, di nuovo mentre un tentativo è in corso, e dalla fine | 24 ore | da `MaximumDuration` a 7 giorni |

| Caso | Cosa succede |
| --- | --- |
| Due nodi | Vince una sola presa in carico. La lease dura 2 minuti e viene rinnovata ogni 30 secondi |
| Un tentativo lancia un'eccezione | Dopo un minuto un nuovo tentativo riparte da capo. Dopo 3 tentativi: `failed` |
| Un nodo muore | Finita la sua lease, un nuovo tentativo riparte da capo |
| Un tentativo raggiunge `MaximumDuration` | `failed` subito |
| Un riavvio normale | Il worker restituisce la riga, e il tentativo non conta |
| Nessun processo ha `Execute` | La riga resta `waiting` fino alla scadenza. Un processo con `Execute` spento lo scrive nel log all'avvio |
| `DELETE` mentre è in corso | Al rinnovo successivo il worker non trova la riga e si ferma |
| Un tenant sospeso | Le sue richieste sono rifiutate. Il lavoro continua, perché legge soltanto |

Il worker apre la chain attraverso `IAuditChainSources`, quindi raggiunge ogni database, e
gli servono le chiavi di `AddTasselliAuditExport`. Non ha il tenant di una richiesta,
quindi con le [policy di riga](/tasselli-dotnet/0.41.0/en/audit-trail#row-level-security) il suo login deve vedere ogni chain:
un login che vede un solo tenant trova vuote le altre chain, e il loro report dice
`Unauthenticated`. Se il processo web non ha un login del genere, imposta lì
`Execute = false` ed esegui il worker in un altro processo.

Con [login separati per il database](/tasselli-dotnet/0.41.0/en/audit-trail#grant-database-permissions), il processo web e quello
del worker hanno entrambi bisogno di questo permesso, che gli script di quella sezione non
contengono. L'avvio dell'host controlla il modello, non i diritti:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON audit.audit_verifications TO audit_app;
```

### Cosa significa il report

- Senza `toSequence` vengono controllate anche le voci sigillate durante la lettura, e le
  più recenti possono risultare `Unauthenticated` fino al checkpoint successivo. Per un
  intervallo fisso, invia la sequenza di un checkpoint; [l'elenco delle
  chain](/tasselli-dotnet/0.41.0/en/audit-trail#list-the-chains) mostra l'ultimo.
- Se durante la lettura sono state ritirate voci della chain, non c'è ancora un report e
  inizia il tentativo successivo. Solo un report conservato conta nella metrica delle
  verifiche fallite.
- Il report salvato ha i primi 1.000 problemi e `issueCounts`, il numero di ogni tipo,
  quindi nessuno resta nascosto. Le sue chiavi sono i nomi dei tipi, per esempio
  `{ "CheckpointSignatureInvalid": 1001 }`, mentre `issues[].kind` è il loro numero, a meno
  che le tue opzioni JSON scrivano le enum come testo.
  `AuditVerificationOptions.MaximumIssues` fa lo stesso per una verifica dal tuo codice.

Un `Audit.Verified` viene scritto dopo la lettura e prima di salvare il report, come sulla
route sincrona, ma senza dati del client. Se non si riesce a scriverlo, il tentativo
fallisce e non c'è report. Un crash tra le due scritture, o una lease o una riga persa in
quel momento, può lasciare un evento in più. Avvio, lettura e `DELETE` non scrivono nulla.

La tabella `audit_verifications` contiene le chiavi della persona e dell'account
impersonato, l'id della chain, che può nominare un tenant, e un report con sequenze e id
delle voci ma nessun valore di una voce. I checkpoint fidati sono salvati senza le loro
ricevute esterne, e l'input viene cancellato alla fine. Le righe scadute non vengono
servite, e il worker le elimina. La [cancellazione
dell'interessato](/tasselli-dotnet/0.41.0/en/subject-erasure) elimina le righe in cui l'interessato, o una delle
actor key della richiesta, è la persona o l'account impersonato. Chi può scrivere nella
tabella può cambiare un report, che quindi non è una prova: per una prova, [verifica
un'esportazione](/tasselli-dotnet/0.41.0/en/audit-trail#verify-an-export).

## Elencare le chain

`AddTasselliAuditChainReader<TContext>()` registra `IAuditChainReader`, che elenca
le chain di uno stream con il loro stato, per una pagina dei tuoi operatori. Legge
ogni chain che ha una testa o una voce in attesa del sigillo, nell'ordine dell'id
della chain:

```csharp
builder.Services.AddTasselliAuditChainReader<AppDbContext>();

// chains is the injected IAuditChainReader.
var query = new AuditChainQuery(AuditStream.Records);
AuditChainPage? page = await chains.ListAsync(query, cancellationToken);
```

| Valore | Significato |
| --- | --- |
| `SealedSequence` | L'ultima sequenza sigillata; 0 prima del primo sigillo, null senza una testa: nessun sealer ha ancora preso la chain, o la testa è andata persa |
| `Waiting` | Le voci in attesa del sigillo, quelle che il sealer prenderà |
| `CheckpointSequence`, `CheckpointAt`, `CheckpointKeyId` | L'ultimo checkpoint, quando è stato firmato e l'id della chiave che lo ha firmato; null se non ce n'è uno |
| `UncoveredSince` | Quando è stata sigillata la prima voce dopo quel checkpoint; null quando il checkpoint copre ogni sigillo |

Quando `Waiting` è 0 e `UncoveredSince` è null, niente aspetta nella coda della
chain e un checkpoint copre tutto ciò che è sigillato. Un checkpoint arriva dopo
un'ora o 10.000 voci, come valore predefinito, quindi un `UncoveredSince` fino a
circa un'ora è normale. In una chain chiusa `Waiting` non scende mai: nessun sealer
la prende più. L'elenco trova una chain dalla sua testa o dalla sua coda: una che ha
perso la testa e non ha niente in attesa non compare. La verifica di quella chain
scopre la perdita.

`TotalAsync` dà lo stato di un intero database senza le pagine:

```csharp
AuditChainTotals? totals = await chains.TotalAsync(
    AuditStream.Records,
    databaseIndex: 0,
    cancellationToken
);
```

| Valore | Significato |
| --- | --- |
| `Waiting` | Le voci in attesa del sigillo, in ogni chain dell'elenco |
| `WaitingSince` | Quando è stata registrata la più vecchia; null quando niente aspetta |
| `UncoveredSince` | Il primo `UncoveredSince` delle chain; null quando i checkpoint coprono ogni sigillo |

Una voce in attesa in una chain chiusa conta per sempre, anche in `WaitingSince`:
trova la sua chain nell'elenco. La coda viene letta prima dei sigilli, quindi una voce
sigillata nel frattempo può contare in tutti e due, mai in nessuno dei due.

- **Mostralo solo agli operatori.** Gli id nominano le partizioni di ogni tenant.
  Tasselli non mappa nessuna route per l'elenco e non controlla permessi, e
  `IAuditReadAccess` decide per una sola partizione: metti la pagina dietro un tuo
  permesso. L'elenco non mostra il contenuto delle voci, e la sua lettura non viene
  registrata.
- **Pagine.** `Limit` va da 1 a 100, 50 come valore predefinito, e `Cursor` è il
  `NextCursor` della pagina precedente. Una query non valida, o un cursore di un
  altro stream o database, lancia `Audit.InvalidValue`.
- **Stream e database.** Una chiamata legge uno stream. Con un database per tenant
  `DatabaseIndex` nomina il database delle chain `Records`; `Access` sta nel database
  delle identità e accetta solo 0. Un host che ha dato un indice al suo unico database
  passa quell'indice per `Records`, qui e a `TotalAsync`. La risposta è null per un database sconosciuto,
  per uno senza tabelle di audit e per uno stream `Access` che nessuna sorgente
  registrata di Tasselli contiene.
- **Costo.** Una pagina legge una volta tutta la coda, con la voce e il sigillo di
  ogni riga, come fa ogni passata del sealer. I totali la leggono due volte, e per
  ogni chain cercano l'ultimo checkpoint e il primo sigillo successivo. Chiedili una
  volta al minuto, non a ogni richiesta.
- **Row-level security.** L'elenco viene letto come applicazione. Con una policy per
  un solo tenant è quindi corto o vuoto, e nessun errore lo segnala. Passa una
  `contextFactory` che si connette con il ruolo `audit_status` dello script in
  "Row-level security". Serve lo stream `Records`; l'host non parte se la passi con
  un database per tenant.

L'elenco non è una prova: non controlla nessun hash e nessuna firma. Lo fa
"Verificare la chain". Una voce senza sigillo e senza riga nella coda non compare; le
conta `tasselli.audit.orphan_entries`.

## Esportare per l'ispezione

```csharp
builder.Services.AddTasselliAuditExport();

var result = await exporter.ExportAsync(
    output,
    AuditExportRequest.For(AuditStream.Records, "default", AuditExportFormat.JsonLines),
    cancellationToken
);
```

Un export trasmette una chain e un intervallo con memoria costante. Quando è
registrato un `IAuditInspectionRecorder`, registra `Audit.Exported` prima di
trasmettere, e se la registrazione fallisce l'export si ferma; senza recorder,
un export programmatico non viene registrato. Scegli un intervallo con `FromSequence` e `ToSequence`, oppure con
`FromUtc` (incluso) e `ToUtc` (escluso).

- `JsonLines` scrive ogni riga di voce seguita dalla sua riga di sigillo, poi
  una riga per checkpoint, poi una riga di manifest con chain, intervallo, hash
  della testa, chiavi pubbliche con validità, istante dell'export, esportatore
  e versione di Tasselli.
- `Csv` è la copia leggibile: UTC del server in una colonna a parte e un'ora
  locale nel fuso orario di presentazione quando è registrato un `IZonedClock`. Un
  testo che un foglio di calcolo potrebbe leggere come formula riceve un apostrofo,
  quindi la copia esatta è quella JSON Lines. Una riga di ritiro esclude voci solo
  quando una delle tue `AuditExportOptions.RetentionKeys` la verifica.
- `IncludeProtectedValues = true` decifra i campi protetti in un membro separato
  e richiede un `ISecretProtector`. Lo stream degli accessi non contiene valori
  protetti e lo rifiuta.

### Mappare le route

`MapTasselliAuditExport` in `Tasselli.Auditing.AspNetCore` mappa
`GET /audit/{stream}/export` e `POST /audit/{stream}/verify`, dove `stream` è
`records` oppure `access`. Per impostazione predefinita non viene mappato nulla
e nessun permesso ha un valore predefinito:

```csharp
builder.Services.AddTasselliAssurance();
builder.Services.AddTasselliAuditExport();
builder.Services.AddTasselliAuditInspectionRecorder<IdentityDbContext>();

app.MapTasselliAuditExport(options =>
{
    options.ExportPermission = "audit.export";
    options.VerifyPermission = "audit.verify";
    options.ProtectedValuesPermission = "audit.export-protected";
    options.ProtectedExportRateLimitPolicy = "audit-export";
    options.RequireStepUp = routes =>
        routes.RequireTasselliAssurance(
            AuthenticationAssurance.MultiFactor,
            TimeSpan.FromMinutes(5)
        );
});
```

- Servono tutti e tre i permessi, e serve un `IAuditInspectionRecorder`
  (`AddTasselliAuditInspectionRecorder<TContext>`, oppure
  `AddTasselliAccessChain`), altrimenti la mappatura lancia un'eccezione
  all'avvio indicando la chiamata mancante.
- Lo step-up è obbligatorio. `RequireStepUp` viene applicato alle route, la
  mappatura lancia un'eccezione senza di esso e ogni richiesta fallisce se il
  wrapper di assurance di Tasselli non vi ha imposto un requisito
  (`IAssuranceVerifiedFeature`, impostato solo dopo che il requisito è stato
  soddisfatto). Una convenzione che non ne aggiunge nessuno, o che dichiara
  soltanto un `IAssuranceRequirementMetadata` di un altro tipo, non può aprire
  le route. Un export semplice non fissa un livello minimo: usa almeno
  `MultiFactor` entro 5 minuti, come sopra.
- `protected=true` sottopone l'export alla soglia minima della rivelazione.
  Il requisito imposto deve essere almeno `MultiFactor` entro 15 minuti,
  altrimenti l'export risponde 403 `Audit.ProtectedExportStepUpTooWeak` prima
  di leggere o registrare qualsiasi cosa. Una sessione di impersonificazione
  viene rifiutata con 409 `Impersonation.ActorRefused` (azione
  `tasselli.audit-export`), anche quando `RequireStepUp` aggiunge
  `AllowImpersonation()`. Un export semplice mantiene il requisito di
  `RequireStepUp`. Una sola route serve entrambi, quindi un host che esporta
  valori protetti imposta `RequireStepUp` ad almeno `MultiFactor` entro 15
  minuti per ogni export.
- `ProtectedExportRateLimitPolicy` attiva gli export protetti. Senza di essa,
  `protected=true` risponde 403 `Audit.ProtectedExportUnavailable` prima di
  leggere o registrare qualsiasi cosa, e gli export semplici non applicano
  alcuna policy. Una volta indicata, si applica a ogni export (non alla
  verifica), quindi una policy che limita solo gli export protetti
  partiziona sulla presenza del parametro `protected`, che la route
  interpreta senza distinguere maiuscole e minuscole (viene limitato anche un
  export con `protected=false`):

```csharp
builder.Services.AddRateLimiter(options =>
    options.AddPolicy("audit-export", http =>
        http.Request.Query.ContainsKey("protected")
            ? RateLimitPartition.GetFixedWindowLimiter(
                http.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 5,
                    Window = TimeSpan.FromHours(1),
                    QueueLimit = 0,
                }
            )
            : RateLimitPartition.GetNoLimiter("plain")
    )
);

app.UseRateLimiter();
```

- L'ispettore registrato è l'`IAuditActorSource` registrato quando indica un
  utente. Con `AddTasselliAuditSessionActor`, un export fatto in una sessione
  di impersonificazione indica come attore il membro dello staff presente e
  come per conto di l'account impersonificato. Senza, viene registrato il
  soggetto autenticato.
- L'export accetta `partition`, `format` (`jsonl` oppure `csv`), `from` e `to`
  (sequenze), `fromUtc` e `toUtc`, e `protected=true`. La verifica accetta
  `partition` nella query e un corpo JSON facoltativo con `fromSequence`,
  `toSequence` e `trustedCheckpoints` (checkpoint conservati fuori dal
  database, come li scrive un export, al massimo 256; di più fallisce con
  400). Anche un `toSequence` prima di `fromSequence` è 400. Non esiste una
  route "tutte le partizioni".
- La route di verifica risponde con ogni problema che trova, senza un limite:
  una chain danneggiata in molti punti dà un report lungo, tenuto in memoria
  finché non è inviato.
  [Una verifica in background](/tasselli-dotnet/0.41.0/en/audit-trail#verify-a-long-chain-in-the-background)
  conserva i primi 1.000 e li conta tutti.
- Entrambe le route portano la partizione nella query string, quindi il tuo
  permission binder la legge dall'`HttpContext` che riceve
  (`Request.Query["partition"]`) e decide per partizione prima che venga
  eseguito l'handler: scrivi tu quella decisione.

### Un database per tenant

Con un database per tenant, registra
[`AddTasselliTenantDatabases`](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) e
dichiara che ogni partizione ha il prefisso:

```csharp
builder.Services.Configure<AuditPartitionOptions>(options =>
    options.PrefixedPartitionsOnly = true
);
```

`AuditTenantSealerOptions.PrefixedPartitionsOnly` imposta la stessa scelta su
un nodo che sigilla, quindi export e sigillatore dei tenant concordano sempre;
un nodo che si limita a esportare o a scrivere la imposta come sopra. Lo
scrittore, la policy di cattura e l'export seguono un'unica regola: le
partizioni indicano i database con un database per tenant, con o senza la scelta (il suo
scrittore rifiuta già le partizioni senza prefisso), e con il router integrato
a database singolo quando la scelta è impostata, il che rende anche quell'host
solo con prefisso. Lì, `AddTasselliAuditExport` trova ogni chain Records
tramite `IAuditChainSources`:
il prefisso `s{Index}.` della partizione indica il database, che viene aperto
come principal applicativo con `OpenAsync`, e l'host rifiuta di avviarsi senza
un router. Per export e verifica non serve registrare alcun
`IDbContextFactory<TContext>`; l'`IAuditChainSource` che registra
`AddTasselliAuditTrail` si risolve anche senza e lancia un'eccezione solo
quando viene usato. Le chain degli accessi restano nel database delle identità
e usano la sorgente degli accessi registrata. Senza router, o con quello
integrato senza la scelta, rispondono le sorgenti registrate e ogni partizione
appartiene all'unico database; una partizione di azienda che
indica un altro indice (`s5.c-acme`) risponde null e le route rispondono 404,
quindi nessuna chain viene letta o verificata dal database sbagliato.

Dove le partizioni indicano i database, una partizione con prefisso che non
segue la grammatica delle aziende (per
esempio `s1.legacy`) indica un prefisso di database ma nessuna azienda:
`ForChainAsync` risponde null e il parametro `database` la rifiuta perché ha un
prefisso. Una chain così non è raggiungibile per export o verifica: esportala
prima di passare a un database per tenant o di attivare la scelta.

Una partizione con prefisso di un database che il router non conosce risponde
404, mentre una di un database noto risponde normalmente, anche quando la chain
è vuota. Chi ha il permesso di export o di verifica può quindi sapere quali
indici di database esistono; il permission binder decide per partizione, quindi
rifiuta lì le partizioni fuori dai database del chiamante se l'elenco degli
indici non è pubblico.

Autorizza nel permission binder l'intera partizione, `s{Index}.` compreso, mai
la sola chiave dell'azienda. Le chiavi delle aziende possono essere uniche solo
all'interno di un database di tenant, quindi `s1.c-acme` e `s2.c-acme` possono
essere due aziende diverse, e con un database per tenant le chain di ogni database sono
raggiungibili anche senza la scelta; un binder che controlla solo `acme`
lascerebbe leggere a un chiamante la chain di un altro tenant.

```csharp
IAuditChainSource? source = await chainSources.ForChainAsync(
    "Records:s12.c-acme",
    cancellationToken
);
```

Una partizione senza prefisso scritta prima dell'aggiornamento (una chain
legacy come `default`) non indica alcun database, quindi `ForChainAsync`
risponde null e le route rispondono 404. La si raggiunge indicando il database:

- Da codice: `ForDatabaseAsync(chainId, database, cancellationToken)` con il
  verificatore, e `exporter.ExportAsync(output, database, request,
  cancellationToken)` oppure `AuditExportRequest.Database`. Entrambi rifiutano
  una partizione con prefisso e una chain degli accessi con
  `Audit.InvalidPartition`.
- HTTP: `database=<indice>` su export e verifica, solo per gli amministratori.
  Imposta `LegacyChainPermission`; il chiamante deve allora averlo oltre al
  permesso di export o di verifica. Senza quell'opzione il parametro risponde
  400, come con una partizione con prefisso, lo stream `access` o un indice
  negativo; un permesso mancante risponde 403 e un database sconosciuto 404,
  tutto prima di leggere o registrare qualcosa. Il parametro sta nella query,
  quindi lo vede anche il tuo permission binder.

L'id di una chain legacy esiste in più database, quindi una copia della chain
legacy di un database si verifica anche in un altro. Un accesso legacy registra
il database letto: l'evento `Audit.Exported` o `Audit.Verified` lo porta nei
dettagli di ispezione sottoposti a hash (`AuditInspection.Database`, salvato
come `{chainId}@{indice}` nella colonna della chain di
`authentication_audit_inspection`, senza migrazione), e il manifest del bundle
porta un membro `database`. Il membro del manifest è un'etichetta per chi legge
il bundle, non firmata; il record è l'evento di accesso. Un'ispezione senza
database non ha alcuna parte di database nei dettagli sottoposti a hash, nella
colonna della chain o nel manifest del bundle. Il recorder rifiuta
un id di chain che non si interpreta, quindi nessuna nuova riga può terminare
con `@<cifre>` senza un database; una riga di ispezione scritta a mano
la cui colonna della chain termina con `@<cifre>` si legge come
riferita a un database, produce un hash diverso e risulta manomessa.

## Leggere il registro delle modifiche

`AddTasselliAuditEntryReader<TContext>()` registra `IAuditEntryReader`, che
pagina le voci della chain Records di una partizione, e
`MapTasselliAuditEntries` lo espone via HTTP. `AuditPayload.Read(payload,
payloadVersion)` analizza un payload memorizzato di formato 1 o 2: i campi
Protected ed Excluded tornano con la loro modalità di cattura e senza valori,
quelli generati dallo store contrassegnati, i suggerimenti così come scritti;
tutto il resto fallisce con `Audit.InvalidValue`.

```csharp
builder.Services.AddTasselliAssurance();
builder.Services.AddTasselliAuditEntryReader<AppDbContext>();
builder.Services.AddScoped<IAuditReadAccess, CompanyAuditReaders>();
builder.Services.AddTasselliAuditInspectionRecorder<IdentityDbContext>();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("audit-read", http => RateLimitPartition.GetFixedWindowLimiter(
        http.User.FindFirstValue(ClaimTypes.NameIdentifier)
            ?? http.Connection.RemoteIpAddress?.ToString() ?? "",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1) }));
    options.AddPolicy("audit-reveal", http => RateLimitPartition.GetFixedWindowLimiter(
        http.User.FindFirstValue(ClaimTypes.NameIdentifier)
            ?? http.Connection.RemoteIpAddress?.ToString() ?? "",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 30, Window = TimeSpan.FromMinutes(10) }));
});

// After UseAuthentication, so the policies see the signed-in subject;
// without one they fall back to the client IP.
app.UseRateLimiter();
app.MapTasselliAuditEntries(options =>
{
    options.ReadPermission = "audit.read";
    options.RevealPermission = "audit.reveal";
    options.ReadRateLimitPolicy = "audit-read";
    options.RevealRateLimitPolicy = "audit-reveal";
    options.RequireStepUp = routes =>
        routes.RequireTasselliAssurance(
            AuthenticationAssurance.MultiFactor,
            TimeSpan.FromMinutes(5),
            allowElevation: true
        );
});
```

| Route | Richiede |
| --- | --- |
| `GET /audit/records/entries?partition=` | `ReadPermission`, un lettore da `IAuditReadAccess`, `ReadRateLimitPolicy` |
| `GET /audit/records/entries/{id}?partition=` | lo stesso |
| `GET /audit/records/entries/reveal?partition=` e `GET /audit/records/entries/{id}/reveal?partition=` | quanto sopra più `RevealPermission`, il `MayReveal` del lettore, lo step-up e `RevealRateLimitPolicy` |

- Servono entrambi i permessi, entrambe le policy di rate limiting,
  `RequireStepUp`, `IAuditReadAccess`, un `IAuditInspectionRecorder` e un
  `ISecretProtector`, altrimenti la mappatura lancia un'eccezione all'avvio
  indicando cosa manca.
- `IAuditReadAccess.ResolveReaderAsync(principal, partition, ...)` decide per
  partizione chi legge adesso; null risponde 404, quindi una partizione che il
  chiamante non può leggere sembra una che non esiste. Anche il permission
  binder vede la partizione nella query, come per l'export. Un lettore con il
  permesso può paginare tutta la storia in chiaro di un'azienda; i valori
  protetti escono solo tramite la rivelazione o l'export.
- L'elenco accetta `entityType` (esatto, oppure un prefisso che termina con
  `.` come `sales.`), `entityKey` (il testo dell'array JSON memorizzato, con
  un `entityType` esatto), `action` (`created`, `modified`, `deleted`,
  `annotated`), `reasonCode` (vedi "Filtrare per il codice di un atto"),
  `fromUtc` (incluso), `toUtc` (escluso), `order`, `limit` (da 1
  a 100, predefinito 50) e `cursor`. Un cursore appartiene alla query che lo
  ha restituito; un'altra query risponde 400. Gli errori usano il result
  envelope di Tasselli: 400 per una partizione, una query o un cursore non
  validi, 403 senza un permesso o il diritto di rivelazione, 404 quando la
  porta risponde null, il database è sconosciuto o l'id appartiene a un'altra
  partizione, 429 dal rate limiter, 503 `Audit.RecordUnavailable` quando una
  rivelazione o una consultazione registrata non si può registrare. Sulle
  route di rivelazione lo step-up aggiunge 401
  `Authentication.ReauthenticationRequired` o
  `Authentication.StepUpRequired` senza un'autenticazione abbastanza recente,
  400 `Authentication.InvalidProof` per una prova scaduta o già usata (una
  prova autentica sotto il livello viene consumata e riceve la
  risposta di nessuna prova) e 409 `Impersonation.ActorRefused`. Ogni risposta scritta
  dalle route e dallo
  step-up è `Cache-Control: no-store`; il rate limiter scrive da sé il suo 429,
  quindi imposta l'header nel suo `OnRejected` se ti serve anche lì.
- `order=recorded` (predefinito) mette prima le voci più recenti per
  `RecordedUtc`, l'orologio dell'applicazione al `SaveChanges`, preso prima del
  commit. Una transazione che esegue il commit in ritardo può finire dietro un
  cursore già restituito, e questo ordine può differire da quello della chain.
  `order=sequence` elenca solo le voci sigillate, prima la sequenza più alta:
  completo e stabile, in ritardo del tempo di sigillatura. Ogni elemento dice se
  è sigillato e la sua sequenza. Una pagina è una vista, non una prova: per
  quella servono export e verifica.
- Ogni campo porta `key`, `capture` (`plain`, `protected`, `excluded`), `old`
  e `new` per i valori in chiaro, `format`, `ref`, `oldLabel` e `newLabel`
  quando scritti, e `storeGenerated`. Un elemento il cui payload memorizzato
  non si analizza porta `fieldsError: "invalid"` al posto di `fields`.
- Con un database per tenant il lettore segue la stessa regola dello scrittore
  e dell'export (un database per tenant, o `PrefixedPartitionsOnly`): il prefisso
  `s{Index}.` della partizione indica il database, aperto come principal
  dell'applicazione; una partizione senza prefisso o un indice sconosciuto
  risponde 404. Ogni query filtra su `Records:{partition}`, quindi un id
  dell'azienda B chiesto sotto l'azienda A risponde 404 anche nello stesso
  database.

### Filtrare per il codice di un atto

"Tutti i rimborsi" è una domanda sul codice che hai dato all'atto con
`AuditReason`, per esempio `order.refunded`. `AuditEntryQuery.ReasonCode`, e
`reasonCode` sull'elenco e sulla rivelazione di un elenco, accettano il codice
intero, da 1 a 100 caratteri; un'altra lunghezza risponde 400. Il filtro resta
dentro la partizione e si combina con gli altri. Il codice lo confronta il database:
con una collation che ignora maiuscole e minuscole, quella predefinita di SQL
Server, corrisponde anche `Order.Refunded`. L'hash della query, in una consultazione
o rivelazione registrata, comprende il codice.

Il filtro funziona anche senza indice, solo più lento: il database percorre la chain
dalla voce più recente finché la pagina è piena, quindi un codice raro legge tutta la
chain, e può volerci più del timeout dei tuoi comandi. Un host che filtra per codice
aggiunge l'indice, dopo la chiamata che mappa le tabelle, e genera una migrazione:

```csharp
modelBuilder.ApplyTasselliAuditTables("audit");
modelBuilder.ApplyTasselliAuditReasonCodeIndex();
```

- Ogni riga sottoposta ad audit costa allora una scrittura di indice in più. Per
  questo l'indice ha una chiamata sua.
- L'indice dà l'ordine predefinito, `recorded`. Con `order=sequence` il database può
  ancora percorrere tutta la chain per un codice raro, quindi con questo filtro usa
  `recorded`.
- Su una tabella grande costruisci l'indice senza bloccare le scritture: modifica la
  migrazione generata come in "Migrazione" più sotto, con `CREATE INDEX CONCURRENTLY`
  su PostgreSQL e `ONLINE = ON` su SQL Server dove l'edizione lo prevede.
- Aggiorna ogni nodo prima che un client invii `reasonCode`: un nodo di una versione
  precedente lo ignora e risponde, o rivela, la pagina senza il filtro. Un tuo
  `IAuditEntryReader` deve applicare `ReasonCode` da sé.

### Rivelare i valori protetti

Una rivelazione aggiunge `revealed: { "old", "new" }` a ogni campo protetto,
oppure `revealError: "unavailable"` quando un valore non si può decifrare, e
serve al massimo 20 voci per pagina (il limite predefinito in quel caso). Un
oggetto owned sostituito per intero ha due campi con lo stesso nome, uno con il
valore vecchio e uno con quello nuovo.

- Lo step-up deve essere recente: una prova nell'header di step-up, riscattata
  per quella sola richiesta, oppure una finestra di elevazione della sessione
  aperta, che serve più pagine finché dura. Imposta `allowElevation: true`
  perché la finestra conti; un host che vuole una prova per ogni rivelazione
  non imposta una durata di elevazione.
- La soglia è imposta: ogni requisito di assurance dichiarato su un endpoint
  di rivelazione deve essere almeno `MultiFactor` entro `RevealMaximumAge` (5
  minuti per impostazione predefinita, al massimo 15), altrimenti la mappatura
  lancia un'eccezione. Ogni richiesta verifica poi cosa ha imposto il wrapper
  di assurance di Tasselli (`IAssuranceVerifiedFeature`), quindi una
  convenzione aggiunta dopo che abbassa il requisito, o un tipo di requisito
  che nessuno impone, fa fallire la richiesta.
- Una prova nell'header viene consumata appena lo step-up ammette la
  richiesta, prima che giri la route: una rivelazione che la route poi rifiuta
  (400 per la query, 403 `Audit.RevealDenied`, 404, 503) l'ha già usata, e il
  tentativo successivo richiede una nuova prova o una finestra di elevazione.
  Un permesso mancante rifiuta prima che la prova venga letta e la lascia
  intatta.
- Le sessioni di impersonificazione vengono rifiutate (409
  `Impersonation.ActorRefused`), anche quando la convenzione di step-up ammette
  l'impersonificazione.
- `Audit.Revealed` viene scritto in `Access:<partition>` tramite ogni
  `IAuditInspectionRecorder` prima che venga scritto qualsiasi valore. Porta
  `Records:<partition>`, la sequenza sigillata più bassa e più alta della
  pagina (0 e 0 quando nessuna è sigillata), `Format` = `reveal:` seguito da
  `AuditEntryQuery.Hash()` (lo SHA-256 di partizione, filtri, ordine, cursore e
  limite), `IncludesProtectedValues` e la persona presente. Per le voci non
  sigillate l'evento indica la query, non le voci. Una registrazione fallita
  risponde 503 `Audit.RecordUnavailable` e non rivela nulla.
- `RevealRateLimitPolicy` è separata da quella delle letture; 30 richieste ogni
  10 minuti per soggetto è un punto di partenza ragionevole.

### Registrare le consultazioni

`RecordViews = true` scrive `Audit.Viewed` per ogni elenco e lettura singola,
con `Format` = `view:` seguito dall'hash della query e senza valori protetti;
anche qui una registrazione fallita risponde 503. È disattivato per
impostazione predefinita perché `Access:<partition>` non ha retention in
Tasselli: una riga per ogni pagina consultata lo farebbe crescere senza limite
e lo riempirebbe di rumore di consultazione, che i log delle richieste coprono
già. Rivelazioni, export, verifiche e ritiri vengono sempre registrati, e la
chain di accesso cresce con loro.

### Migrazione

Genera una migrazione del consumer dopo l'aggiornamento. Aggiunge l'indice
`(ChainId, EntityType, EntityKey, RecordedUtcTicks, Id)` e sostituisce
`(ChainId, RecordedUtcTicks)` con `(ChainId, RecordedUtcTicks, Id)` su
`audit_entries`, e allarga `Format` di `authentication_audit_inspection` da 16
a 80 caratteri, abbastanza per `reveal:` e 64 caratteri esadecimali. Nessun
contenuto sottoposto a hash cambia.

- PostgreSQL: per costruire gli indici senza bloccare le scritture su una
  tabella grande, creali in modo concorrente in una migrazione a parte
  (`IsCreatedConcurrently()` di Npgsql, oppure `migrationBuilder.Sql(...,
  suppressTransaction: true)`). `CREATE INDEX CONCURRENTLY` non può girare
  dentro una transazione; controlla la migrazione generata prima di
  applicarla. Non verificato nei test di Tasselli.
- SQL Server: sostituire `(ChainId, RecordedUtcTicks)` ricostruisce un indice
  su `audit_entries` e blocca le scritture finché è in corso; `ONLINE = ON`
  richiede l'edizione Enterprise o Azure SQL. Pianifica una finestra sulle
  tabelle grandi.
- Finché la colonna `Format` non è allargata, PostgreSQL e SQL Server
  rifiutano i valori `reveal:` e `view:` di 71 caratteri, quindi ogni
  rivelazione, e ogni lettura con `RecordViews`, risponde 503 e non mostra
  nulla. Applica la migrazione del database delle identità prima di mappare le
  route.

## Verificare un'esportazione

`tasselli-audit` verifica un export JSON Lines su qualsiasi macchina, senza
l'applicazione, il suo database o la rete. Serve a un ispettore che ha ricevuto
il file. Esegue lo stesso `AuditChainVerifier` di `VerifyBundleAsync`:

```sh
dotnet tool install --global Tasselli.Auditing.Tool
tasselli-audit verify records-default.jsonl --keys keys.json
```

`keys.json` contiene le chiavi pubbliche di cui ti fidi, pubblicate dal sistema
che ha prodotto l'export, come array JSON. `validFrom` e `validUntil` sono
facoltativi:

```json
[
  {
    "keyId": "audit-2026",
    "algorithm": "ES256",
    "publicKey": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE..."
  }
]
```

`--checkpoints anchors.jsonl` aggiunge i checkpoint che conservi fuori dal
database: un oggetto JSON per riga, nel formato scritto da un export. Una riga
che non è un checkpoint viene ignorata, quindi come file va bene un export
precedente. Un checkpoint così, oltre l'ultima voce dell'export, riporta
`Truncated`, anche oltre l'intervallo dichiarato dal manifest, perché il
manifest non è firmato: quando l'export copre solo una parte della chain, passa
solo i checkpoint fino alla sua fine. Anche voci che finiscono prima del
`toSequence` del manifest riportano `Truncated`, e un export senza voci non è
mai valido. `--json` stampa il
risultato come un unico documento JSON con `status` (`valid`, `unauthenticated`,
`retired` o `broken`), la catena, l'intervallo, i conteggi, la prima rottura e ogni
problema con `kind`, `sequence` ed `entryId`. Tra i conteggi, `revealedValues` è
quanti valori decifrati mostra il file; non sono dimostrati.

| Codice di uscita | Significato |
| --- | --- |
| 0 | L'export è coerente e un checkpoint firmato da una chiave fidata copre la sua ultima voce. |
| 1 | Il verificatore ha segnalato almeno un problema, compreso `Unauthenticated`. |
| 2 | Argomenti errati, oppure il file manca, non è leggibile o è malformato. Non è stato verificato nulla. |

Leggi il codice di uscita 1 dallo stato. `unauthenticated` non è una
manomissione: l'export è coerente, ma nessuna chiave fidata ha firmato un
checkpoint sulla sua ultima voce, quindi la sua origine non è dimostrata. Succede
quando non passi `--keys` (le chiavi dentro il file non provano nulla, e
l'output lo dice) oppure quando ci sono voci dopo l'ultimo checkpoint. `broken`
indica un problema diverso da `Unauthenticated`: una voce alterata, un buco,
un legame rotto, una firma errata, una coda rimossa o un contenuto che nulla copre
(`ContentAltered`). Quando l'export mostra valori rivelati, l'output di testo dice
che non sono dimostrati, qualunque sia il risultato. Nemmeno `retired` è una
manomissione: l'intervallo dell'export finisce prima del ritiro dopo il quale
parte (`RangeRetired`), quindi non è stata controllata alcuna voce.

Lo strumento verifica gli stream `Records` e `Access`. L'export di uno stream di
audit definito dal tuo prodotto richiede un hasher proprio, quindi lo strumento
lo rifiuta con codice di uscita 2; verificalo con `VerifyBundleAsync` e il tuo
hasher. Lo strumento legge solo gli export e non ha una modalità database.

## Ritirare le voci vecchie

Una chain cresce per sempre se non ne ritiri le posizioni più vecchie. La
retention le cancella solo attraverso un checkpoint firmato `S`: ogni posizione
fino a `S` viene eliminata, il checkpoint a `S` resta e diventa l'origine della
chain, e una riga firmata di `audit_retirements` registra il ritiro. La verifica
parte quindi dopo `S` dal `ThroughChainHash` firmato del ritiro, che deve
coincidere con il checkpoint a `S`.

```csharp
services.AddTasselliSingleTenantDatabase<AppDbContext>(
    retentionContextFactory: provider => new RetentionFactory(provider)
);
services.AddTasselliAccessChainRecorder<IdentityDbContext>();
services.AddTasselliAuditRetention(options =>
{
    options.Signing = new AuditCheckpointSigningOptions
    {
        Keys = [new("retention-2026", retentionPem)],
    };
    options.Classes[""] = TimeSpan.FromDays(3653);
    options.Classes["r2"] = TimeSpan.FromDays(731);
    options.CheckpointKeys = checkpointPublicKeys;
});
```

Questa è l'intera registrazione dell'audit dell'host di retention, accanto ad
`AddDbContextFactory` di entrambi i context e agli store delle identità che il
tuo host registra già. Non contiene `AddTasselliAuditSealer`,
`AddTasselliAuditTenantSealer` né `AddTasselliAccessChain`: quelli girano
sull'host del sealer.

Mappa `audit_retirements` in ogni context che ritira, esporta o verifica una
chain ritirata: `modelBuilder.ApplyTasselliAuditRetirements()` accanto ad
`ApplyTasselliAuditTables()`, poi genera la tua migration. Senza la tabella una
chain ritirata viene letta dalla sequenza 1 e le posizioni ritirate segnalano
`MissingEntry` e `SequenceGap`.

La classe di retention è l'ultimo segmento di una partizione di azienda:
`s12.c-acme.r2` è la classe `r2`, `s12.c-acme` e ogni altra partizione sono la
classe `""`. Vengono ritirate solo le chain di una classe elencata in `Classes`.
Poiché la classe fa parte dell'id della chain, ogni checkpoint e ogni ritiro la
firmano.

`AuditRetention.RetireAsync` passa su ogni database del router;
`RetireDatabaseAsync` e `RetireChainAsync` prendono un database o una chain.
`PassInterval` (almeno un minuto) esegue lo stesso passaggio come hosted
service, con una differenza: `RetireAsync` si ferma al primo database che
fallisce e lancia il suo errore, mentre il passaggio hosted continua con quello
successivo. Registra nel log l'indice e il tipo di errore di un database di
tenant che è fallito, e alla fine l'errore del database degli account. Il
passaggio successivo li riprova entrambi.

Ogni chain attraversa questi passi:

1. Un ritiro interrotto (rimangono righe fino alla sua sequenza) viene
   completato per primo.
2. `S` è il checkpoint più recente la cui ora firmata ha almeno il periodo di
   retention della classe e la cui sequenza è sotto l'ultimo interruttore di
   cattura di ogni pattern.
3. L'intervallo fino a `S` viene verificato con le chiavi di checkpoint
   fidate; qualsiasi problema rifiuta l'esecuzione.
4. Un `IAuditRetirementArchive`, se registrato, copia l'intervallo su uno
   storage write-once. Quella copia contiene dati personali e ha bisogno di una
   propria data di fine.
5. `Audit.Retired` viene registrato in `Access:<partizione>` con formato
   `retire`.
6. L'esecuzione attende, al massimo `AttestationTimeout` (10 minuti), che il
   sealer di accesso sigilli quell'evento. L'ora del sigillo `T` è l'ora del
   ritiro, non l'orologio dell'host di retention. Un timeout, o un `T`
   precedente all'ora del checkpoint più la retention minima della classe,
   rifiuta l'esecuzione; l'evento resta e documenta il tentativo.
7. Il ritiro viene firmato con la chiave di retention a `T`, salvato una sola
   volta (una nuova esecuzione trova la riga tramite l'indice unico
   `(ChainId, ThroughSequence)`) e passato a ogni
   `IAuditCheckpointAnchor.AnchorRetirementAsync`.
8. Sigilli, relative voci e righe pending vengono cancellati per id di voce a
   blocchi di `DeleteBatchSize`, una transazione ciascuno, poi i checkpoint
   sotto `S`.

Un'esecuzione rifiutata conta su `tasselli.audit.retirements_refused`; le
posizioni ritirate contano su `tasselli.audit.entries_retired`.

La policy di cattura predefinita legge i suoi interruttori dalla chain, e un
pattern senza una voce di interruttore viene catturato. Per questo la retention
conserva, per ogni pattern, il suo ultimo interruttore e ogni interruttore
registrato nei due minuti precedenti, acceso o spento che sia, e si ferma a un
checkpoint sotto di essi; l'esecuzione registra nel log a livello
`Information` la sequenza prima della quale si ferma. Come nella policy,
l'ultimo interruttore è l'ultimo datato al massimo due minuti dopo l'orologio
dell'host di retention; anche un interruttore datato più avanti viene
conservato. Un interruttore che non
viene più registrato trattiene la retention di tutto ciò che lo segue. Per
permettere alla retention di superarlo, registra di nuovo lo stesso valore con
`IAuditCaptureSwitch.RecordAsync`: la nuova voce diventa l'ultima e quella
vecchia può essere ritirata.

### Chiavi e chi le detiene

I ritiri sono firmati con chiavi proprie, mai con le chiavi di checkpoint: la
codifica ha un proprio prefisso, quindi una firma di checkpoint non verifica
mai un ritiro e viceversa, e `AuditVerificationKeys.RetentionKeys` le elenca
separate da `Keys`. L'host di retention detiene la chiave di retention e il
principal di database di retention e non deve detenere la chiave di
checkpoint. Con entrambi può ritirare solo attraverso checkpoint autentici
abbastanza vecchi; non può firmare un checkpoint più recente che faccia
sembrare integra una chain accorciata.

`MinimumRetention` sostituisce, per classe, il minimo che l'ora del ritiro e
ogni verificatore applicano: `CreatedUtcTicks(S) + MinimumRetention <=
RetiredUtcTicks <= adesso`. Il valore predefinito è il periodo di retention
della classe e non può superarlo. Gli host che verificano senza ritirare
impostano le chiavi pubbliche di retention e la retention minima in
`AddTasselliAuditExport` (`RetentionKeys`, `MinimumRetention`); un host che
registra la retention aggiunge le proprie.

L'host non si avvia senza un principal di retention, senza una chiave di
retention valida adesso o senza sorgente e recorder della chain di accesso
(`AddTasselliAccessChainRecorder`), che registrano `Audit.Retired` e leggono il
sigillo scritto dall'host del sealer. Si rifiuta inoltre di avviarsi quando
nello stesso container è registrato un `IAuditCheckpointSigner` o un sealer
qualsiasi (`AddTasselliAuditSealer`, `AddTasselliAuditTenantSealer`,
`AddTasselliAccessChain`), e rifiuta una chiave di retention il cui id o la cui
chiave pubblica coincide con una chiave di checkpoint nota. Quando sono
configurate chiavi di retention e il context di audit non mappa
`audit_retirements`, all'avvio registra un avviso nel log.

L'host di retention raggiunge il database delle identità come suo principal
applicativo (la factory usata da `AddTasselliAccessChainRecorder`), mai come
principal del sealer: inserisce l'evento `Audit.Retired` e legge i sigilli di
accesso, e non deve poterli scrivere.

### Conservare le vecchie chiavi

Una chain ritirata conserva la sua origine, il checkpoint firmato a `S`, e la
riga di ritiro accanto. Entrambi devono verificare finché restano nel database,
e spesso è per sempre: una chain ritirata del tutto conserva la sua origine, e
le chain di una classe che non elenchi in `Classes`, e le access chain, non
vengono mai ritirate. Una chiave pubblica resta quindi pubblicata finché esiste
un checkpoint o un ritiro che ha firmato, il che nella maggior parte degli host
significa a tempo indeterminato:

- Conserva la chiave pubblica di ogni chiave di checkpoint che abbia mai firmato
  un checkpoint ancora presente nel database: in `Signing.RetiredKeys` del
  sealer, in `AuditExportOptions.PublicKeys` su un nodo che si limita a
  verificare e in `AuditRetentionOptions.CheckpointKeys` sull'host di retention.
  La retention verifica prima l'intervallo fino a `S`, e il checkpoint di origine
  di un'esecuzione precedente è in quell'intervallo: con la sua chiave mancante
  il checkpoint segnala `CheckpointSignatureInvalid`, la chain
  `RetirementInvalid`, e ogni esecuzione successiva per quella chain viene
  rifiutata.
- Conserva la chiave pubblica di ogni chiave di retention che abbia firmato un
  ritiro ancora presente nel database, o che un bundle che conservi porta con sé
  (`RetiredKeys` di `AuditRetentionOptions.Signing`, oppure
  `AuditExportOptions.RetentionKeys`). Senza, la chain segnala
  `RetirementInvalid`.
- Fai il backup della chiave privata di retention come fai quello delle chiavi di
  checkpoint (vedi "Distribuirlo in sicurezza"). Una chiave di retention persa
  ferma il ritiro successivo, perché l'host non si avvia senza una chiave valida
  adesso; non impedisce a nulla di già firmato di verificare, e questo richiede
  solo chiavi pubbliche.

### Cosa dimostra la verifica di una chain ritirata

| Dopo il ritiro | Dimostrato da |
| --- | --- |
| Ogni voce dopo `S` è inalterata, in ordine, senza buchi | Hash ricalcolati dal `ThroughChainHash` firmato, uguale al checkpoint firmato a `S` |
| Quando e fino a quale punto le voci sono state ritirate | Il ritiro firmato da una chiave di retention; la sua ora è il sigillo di `Audit.Retired` da parte del sealer di accesso |
| Il contenuto delle voci ritirate | Niente nel database; solo la tua copia write-once |

Il report indica `RetiredThrough`, conta in `RetirementPending` i residui di
un'esecuzione interrotta (non è un problema) e in `AnchorsRetired` le ancore
sotto `S` (le loro voci non ci sono più, quindi non vengono controllate;
un'ancora a `S` deve coincidere). `RetirementInvalid` significa che il ritiro
non regge: una firma errata, un checkpoint a `S` mancante o discordante, ore
che violano la regola sopra, nessuna retention minima per la sua classe, o un
sigillo di `Audit.Retired` che indica un'altra ora o un altro intervallo.
`RetirementUnattested` significa che l'ora non è dimostrata: una verifica dal
database senza la chain di accesso, o un bundle senza una ricevuta con marca
temporale. Come `Unauthenticated` non è un problema di integrità.

Una chain ritirata del tutto (`S` è la testa) è valida senza voci quando lo è
la sua origine e nessuna voce aspetta il sigillo. Un host di retention che
cancella prima del passo 6 lascia una chain con voci mancanti e senza origine
finché il ritiro non esiste; una verifica pianificata con un avviso limita
quella finestra.

Un secondo residuo: il principal di retention ha `DELETE` su `audit_entries` e
`audit_pending`, quindi può cancellare righe registrate ma non ancora
sigillate. Non ricevono mai una sequenza, quindi la chain non mostra alcun
buco. Solo i record del prodotto (le righe di business che ogni voce descrive)
lo rivelano.

Un report è valido per le posizioni che ha controllato, `[FromSequence, to]` dopo
l'origine, e non dice nulla su quelle ritirate. Un giudizio su una chain
ritirata richiede quindi `RetiredThrough` nel report e un'ora di ritiro
attestata: un report con `RetirementUnattested` non è valido, qualunque altra
cosa abbia trovato. Cita `RetiredThrough` insieme al giudizio, così chi legge
vede quanta parte della chain copre.

Un intervallo che finisce prima dell'origine chiede solo posizioni ritirate, e
il report lo dice con `RangeRetired`: verificare da `fromSequence` 1 a
`toSequence` 10 una chain ritirata fino a 50 non è valido, non controlla alcuna
voce e indica `RetiredThrough` 50, sulla route di verifica, da
`VerifySourceAsync` e nello strumento. Non è un problema di integrità e da solo
non incrementa mai `tasselli.audit.verification_failures`; il contenuto di
quelle posizioni è solo nella tua copia write-once. Un intervallo che finisce all'origine (`toSequence` 50) controlla il
ritiro e il checkpoint a `S` ed è valido quando reggono, ed è così che la
retention riprende un'esecuzione interrotta. Un intervallo che finisce dopo
l'origine parte dopo di essa: `FromSequence` 51 e le voci da lì.

### Esportazioni e bundle di una chain ritirata

Un'esportazione parte dopo l'origine e scrive il ritiro nel manifest come
`origin`, insieme al checkpoint a `S`. In un bundle solo una ricevuta di ancora
con marca temporale attesta l'ora del ritiro: il sigillo di `Audit.Retired` è
un campo semplice che chi prepara il bundle potrebbe scegliere. Passa a
`VerifyBundleAsync` un `IAuditReceiptTime` che legga il formato di ricevuta
della tua ancora; senza una ricevuta leggibile il report aggiunge
`RetirementUnattested`. Usa un'ancora con marca temporale quando le chain
ritirate vengono ispezionate da bundle.

`tasselli-audit verify` accetta `--retention-keys keys.json` e un
`--minimum-retention <classe>=<giorni>d` per classe (`default` indica la classe
`""`, per esempio `--minimum-retention default=3653d --minimum-retention
r2=731d`), e rifiuta con codice di uscita 2 un bundle con un'origine quando
manca uno dei due. Lo strumento non sa leggere il formato di ricevuta di un
host, quindi lì un bundle ritirato segnala `RetirementUnattested`. I controlli
sul ritiro di un bundle rilevano un'origine modificata, non un'origine rimossa:
il manifest non è firmato, quindi un bundle senza `origin` si verifica come
un'esportazione parziale dal suo `FromSequence`. Per un giudizio su una chain
ritirata verifica dal database o richiedi la ricevuta con marca temporale. Verifica
i bundle di chain ritirate con lo strumento `tasselli-audit` attuale.

## Eseguirlo con un database per tenant

Questa ricetta mette i pezzi di sopra nell'ordine di distribuzione per un host
che tiene un database per tenant. Quando hai finito, ogni database di tenant ha
le proprie tabelle di audit e le proprie chain, un solo host sealer le sigilla
tutte, e export, letture del registro delle modifiche e retention raggiungono
ogni chain nel database in cui è nata. Le sezioni che
cita portano i dettagli; questa dà l'ordine e cosa rifiuta di avviarsi quando
salti un passo.

### Quale host registra cosa

| Host | Registra | Si connette come |
| --- | --- | --- |
| Nodi applicativi | Il catalogo, `AddTasselliAuditTrail<TContext>`, `AddTasselliAuditSessionActor`, e dove leggono o esportano `AddTasselliAuditEntryReader<TContext>`, `AddTasselliAuditExport` e le route | `Application` in ogni database di tenant; il database delle identità come suo principal applicativo |
| Host sealer | Il catalogo, `AddTasselliAuditTrail<TContext>`, `AddTasselliAuditTenantSealer<TContext>`, `AddTasselliAccessChain<IdentityDbContext>` | `Sealer` e `Application` in ogni database di tenant; il database delle identità come suo principal del sealer, che legge anche il catalogo, e come principal applicativo per il key ring. Detiene la chiave di checkpoint |
| Host di retention | Il catalogo, `AddTasselliAccessChainRecorder<IdentityDbContext>`, `AddTasselliAuditRetention` | `Retention` e `Application` in ogni database di tenant; il database delle identità come principal applicativo e come suo principal di retention, che legge anche il catalogo. Detiene la chiave di retention, mai quella di checkpoint |

Il catalogo è
`AddTasselliTenantDatabases`, e il database delle identità è il suo database degli
account.

Un nodo applicativo può eseguire anche il sealer. Così si rinuncia alla separazione
dei due: il processo legge allora le connessioni del sealer, quindi chi prende il
controllo dell'applicazione può scrivere sigilli. L'host di retention resta un
container a sé: rifiuta di avviarsi accanto a qualsiasi sealer o signer di
checkpoint.

### La regola unica: quando le partizioni nominano i database

Lo scrittore, la policy di cattura, il lettore del registro delle modifiche, e
l'export e la verifica seguono una sola regola, enunciata in "Database per
tenant: il prefisso del database" e "Un database per tenant": le partizioni
nominano i database con un database per tenant, o con il router integrato una volta
impostato `AuditPartitionOptions.PrefixedPartitionsOnly`. Un sealer dei tenant
imposta l'opzione sul proprio nodo. In questa ricetta impostala allo stesso modo
su ogni nodo, come nel Passo 5.

### Passo 1: registrare il catalogo

Registra il [catalogo](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) su ogni nodo,
con il contesto delle identità come contesto degli account. Implementa il router,
quindi un indice non cambia mai né passa a un altro tenant, un contesto che apre
nomina il suo database, e `Sealer` e `Retention` si connettono con i propri
login. Ogni nodo registra anche il key ring del processo di provisioning, che apre
le connessioni memorizzate.

```csharp
public sealed class TenantDbContext(DbContextOptions<TenantDbContext> options) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyTasselliTenantIdentity("tenancy")
            .ApplyTasselliAuditTables("audit")
            .ApplyTasselliAuditRetirements("audit");
}

services.AddDbContextFactory<IdentityDbContext>(options => options.UseNpgsql(identityApplicationConnection));
services.AddTasselliTenantDatabases<IdentityDbContext, TenantDbContext>(
    (options, connectionString) => options.UseNpgsql(connectionString));
```

`IdentityDbContext` mappa anche `ApplyTasselliTenantCatalog("tenancy")`: nello
schema predefinito, un diritto su tutte le tue tabelle comprenderebbe anche le
connessioni del sealer e della retention. I contesti che il catalogo apre
applicano ogni `ConfigureDbContext<TenantDbContext>`, quindi portano
l'interceptor dell'audit e il suggerimento di lavoro senza alcuna tua chiamata.
Il processo di provisioning registra lo stesso catalogo e scrive le proprie
voci, una per ogni modifica di un tenant.

### Passo 2: mappare le tabelle e migrare ogni database

Mappa le tabelle di audit nel context del tenant, come sopra, e genera la tua
migration. Il tuo `ITenantDatabaseHost.MigrateAsync` la applica a ogni database
di tenant prima che il tenant sia attivo. Mappa le tabelle della access chain e
`AuthenticationAuditInspectionConfiguration` nel context delle identità (vedi
"Concatenare gli eventi di accesso"): `Access:<partition>` sta lì per ogni
tenant. Aggiungi i grant di "Permessi con un database per tenant" nello stesso
passo.

### Passo 3: mandare ogni flusso alla partizione della sua azienda

Apri la partizione dopo il tuo controllo di tenant e azienda, con l'indice del
database di quel tenant, che `ITenantDatabaseRouter.ForScopeAsync(scope)`
restituisce. Lo scope è l'id del tenant, se non imposti `TenantOfScope`:

```csharp
string partition = AuditPartitions.Company(database.Index, company.Key);
using (auditScope.BeginPartition(partition, "company-member"))
using (auditScope.Begin(correlationId: operation.Id.ToString("N")))
{
    await useCase.RunAsync(context, cancellationToken);
}
```

Ogni partizione in un host di questo tipo porta il prefisso `s{Index}.`. Un
salvataggio in qualsiasi altra partizione fallisce con `Audit.InvalidPartition`
e la sua modifica di business viene annullata. Lo scrittore chiede al router il
database a cui è connesso il context e richiede che coincida con il prefisso,
quindi un context del database A non può scrivere in una chain del database B
(vedi "Database per tenant: il prefisso del database"). Le entità che devi
conservare per un obbligo di legge e quelle che non devi conservare vanno in
classi di retention diverse, che sono partizioni diverse: vedi "Cancellazione e
audit trail".

### Passo 4: sigillare con un solo sealer dei tenant

L'host sealer registra il catalogo del Passo 1 con due factory, che si connettono
entrambe al database delle identità come suo principal del sealer:

```csharp
services.AddTasselliTenantDatabases<IdentityDbContext, TenantDbContext>(
    (options, connectionString) => options.UseNpgsql(connectionString),
    catalog =>
    {
        catalog.AccountSealerContextFactory = provider => identitySealerFactory;
        catalog.CatalogContextFactory = provider => identitySealerFactory;
    });
```

Questo host legge anche le connessioni del sealer dei tenant, e non si avvia
senza `CatalogContextFactory`. Non dare invece all'applicazione un diritto su di
esse: vedi [Login e connessioni](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections).
Poi:

```csharp
services.AddTasselliAuditTrail<TenantDbContext>();
services.AddTasselliAuditTenantSealer<TenantDbContext>(options =>
{
    options.PrefixedPartitionsOnly = true;
    options.Signing.Keys = [new("audit-2026", checkpointPem)];
    options.CheckpointInterval = TimeSpan.FromHours(24);
});
services.AddTasselliAccessChain<IdentityDbContext>(
    options => options.ChainRefreshEvents = true,
    sealerContextFactory: provider => identitySealerFactory);
```

Passa anche qui ad `AddTasselliAuditTrail` il `DisconnectedUpdates` dei nodi applicativi,
altrimenti l'host può non avviarsi. Imposta `PrefixedPartitionsOnly` solo nel rilascio
che porta ogni scrittore a partizioni con prefisso. L'host rilegge ogni
minuto la lista del router, quindi un database che aggiungi viene sigillato dal
refresh successivo. Usa 24 ore per l'intervallo dei checkpoint, come spiega
"Scegliere l'intervallo dei checkpoint". `AddTasselliAccessChain` richiede un
signer di checkpoint registrato, e il sealer dei tenant registra quello
predefinito. Un test su SQLite sigilla la chain `Access` di un'azienda sotto il
sealer dei tenant, la verifica e controlla che la verifica fallisca dopo la
modifica di un evento sigillato.

Le registrazioni rifiutano di avviarsi in questi casi, per esempio, ciascuno
indicando la correzione:

| Registrazione | Rifiutata quando |
| --- | --- |
| `AddTasselliAuditTrail` | Un contrassegno, una regola o un campo dichiarato di un record è rifiutato (vedi "Cosa controlla l'host all'avvio") |
| `AddTasselliAuditTenantSealer` | `PrefixedPartitionsOnly` è false, o è registrato anche `AddTasselliAuditSealer` |
| `AddTasselliAuditSealer` | L'host registra `AddTasselliTenantDatabases` o `AddTasselliTenantDatabaseSource`; sigilla un solo database, e lì le partizioni nominano i database |
| `AddTasselliTenantDatabases` | È registrato un sealer senza `AccountSealerContextFactory` |
| `AddTasselliTenantDatabaseSource` | È registrato un sealer o la retention e `Roles` non ha il suo ruolo |
| `AuditPartitionOptions.PrefixedPartitionsOnly` | Non è registrato nessun `ITenantDatabaseRouter` |
| `AddTasselliAuditRetention` | Non c'è una chiave di retention valida adesso, o nessun principal di retention (`retentionContextFactory`, o `AccountRetentionContextFactory` con un database per tenant), nello stesso container c'è un sealer o un signer di checkpoint, una chiave di retention condivide id o chiave pubblica con una chiave di checkpoint, o mancano sorgente e recorder della chain di accesso |

### Passo 5: esportare, leggere e verificare

```csharp
services.Configure<AuditPartitionOptions>(options => options.PrefixedPartitionsOnly = true);
services.AddTasselliAuditExport(options => options.PublicKeys = checkpointPublicKeys);
services.AddTasselliAuditEntryReader<TenantDbContext>();
services.AddTasselliAuditInspectionRecorder<IdentityDbContext>();
```

Mappa le route come in "Mappare le route" e "Leggere il registro delle
modifiche". Ogni richiesta nomina una partizione, e il tuo permission binder e
`IAuditReadAccess` devono autorizzare l'intera partizione, `s{Index}.` compreso:
le chiavi azienda possono ripetersi tra database di tenant, quindi `s1.c-acme` e
`s2.c-acme` possono essere due aziende. I nodi che verificano chain con posizioni
ritirate impostano anche `RetentionKeys` e `MinimumRetention` sulle opzioni di
export.

### Passo 6: ritirare con un host dedicato

L'host di retention registra il catalogo del Passo 1 con due factory, che si
connettono entrambe al database delle identità come suo principal di retention:

```csharp
services.AddTasselliTenantDatabases<IdentityDbContext, TenantDbContext>(
    (options, connectionString) => options.UseNpgsql(connectionString),
    catalog =>
    {
        catalog.AccountRetentionContextFactory = provider => identityRetentionFactory;
        catalog.CatalogContextFactory = provider => identityRetentionFactory;
    });
```

La `IDbContextFactory<IdentityDbContext>` registrata resta quella applicativa, per il
recorder e il key ring, e qui non legge mai il catalogo: l'applicazione non deve
avere alcun diritto sulle connessioni di retention, che possono eliminare voci
dell'audit. Senza `CatalogContextFactory` l'host non si avvia. Poi:

```csharp
services.AddTasselliAccessChainRecorder<IdentityDbContext>();
services.AddTasselliAuditRetention(options =>
{
    options.Signing = new AuditCheckpointSigningOptions { Keys = [new("retention-2026", retentionPem)] };
    options.Classes[""] = TimeSpan.FromDays(3653);
    options.Classes["r2"] = TimeSpan.FromDays(731);
    options.CheckpointKeys = checkpointPublicKeys;
    options.PassInterval = TimeSpan.FromHours(6);
});
```

L'host apre ogni database come `Retention`, compreso quello degli account. In un
database di tenant quel principal ha bisogno dei suoi diritti di retention, di
`CONNECT` e di `SELECT` su `tenancy_identity`, e di nient'altro: vedi
[Login e connessioni](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections). Leggi
"Ritirare le voci vecchie" e "Chiavi e chi le detiene" prima della prima
esecuzione.

### Spostare un'azienda in un altro database

Una chain non si sposta mai: la sua partizione nomina il database in cui è nata e
ogni anello ne fa l'hash. Tasselli non ha un'operazione che sposti un'azienda,
quindi i passi sono tuoi. Scrivi un'ultima voce nella vecchia chain che nomini
la nuova partizione e lascia che un checkpoint la copra; apri la nuova chain
dell'azienda nel database di destinazione con il prefisso di destinazione, con
una prima voce che nomini l'id della vecchia chain e l'hash del suo checkpoint
finale; tieni la vecchia chain in sola lettura nel suo database fino alla fine
della retention, oppure esportala su uno storage write-once con una propria data
di fine prima di dismettere il database. La storia completa di un'azienda sono
allora due partizioni, e una lettura prende una partizione per richiesta.

## Costruire il registro delle modifiche di un'azienda

Questa ricetta costruisce la "storia di questo record" che un prodotto mostra al
personale di un'azienda: cosa è cambiato, chi l'ha cambiato, perché, con le
parole del prodotto, con i valori protetti dietro uno step-up recente. Non tiene
nel trail nulla che non puoi tenere per tutta la vita del trail (vedi
"Cancellazione e audit trail"). Un host con un
database per tenant configura prima le partizioni, come in "Eseguirlo con un
database per tenant"; un host con un solo database scrive su `default` o su una
partizione del resolver ("Partizioni e multi-tenancy") e segue gli stessi passi.

### Passo 1: contrassegnare i record e nominarne i campi

Dai a ogni entità un nome di tipo stabile, e a ogni campo una chiave stabile e un
suggerimento che dice ai lettori come mostrarlo:

```csharp
modelBuilder.Entity<Invoice>(invoice =>
{
    invoice.Property(row => row.Version).IsConcurrencyToken();
    invoice.IsAuditedRecord(options => options
        .EntityType("sales.invoice")
        .ReasonRequired(AuditReasonRequirement.OnModifyAndDelete)
        .Field(row => row.Status, "status", AuditFieldHint.Enum<InvoiceStatus>(status => status.ToKey()))
        .Field(row => row.CustomerId, "customer", AuditFieldHint.Reference("sales.customer"))
        .Field(row => row.Total, "total", AuditFieldHint.Decimal)
        .Protect(row => row.BankDetails));
});
```

- Il nome di tipo con i punti permette a un lettore di elencare un modulo con
  `entityType=sales.`.
- `Protect(row => row.BankDetails)` copre l'intero oggetto quando `BankDetails` è un
  tipo owned o complesso: ogni campo sotto di esso è cifrato.
- Una persona o un'azienda in un valore è un `Reference`: la voce memorizza la
  chiave e il tipo stabile, e la tua schermata risolve il nome attuale quando
  disegna. Un nome memorizzato come testo resta nel trail per sempre.
- Le etichette degli enum sono chiavi stabili, mai testo tradotto. Traducile
  nella schermata.
- Fissa la forma auditata con un test di `AuditModelSnapshot.Describe`, così una
  chiave rinominata fa fallire un test invece di spezzare lo storico di un
  campo.

"Chiavi stabili e suggerimenti di visualizzazione" ha le regole e cosa cambia
quando adotti `Field` su un campo che ha già delle voci.

### Passo 2: registrare motivi e attori che puoi conservare

- Chiedi un motivo sulle modifiche e invia un codice dal tuo catalogo,
  `new AuditReason("invoice.approved")`. Lascia il testo null: viene memorizzato
  in chiaro e con hash, e non può mai essere rimosso, quindi non deve portare i
  dati di nessuno.
- Usa `AddTasselliAuditSessionActor`: questo attore lascia `DisplayName` a null, e lo snapshot in
  chiaro non può essere cancellato, quindi tienilo null. La schermata risolve
  `actor.key` tramite la tua tabella utenti: la chiave è
  `AuthenticationRules.SubjectKey(subject)`, quindi memorizzala accanto a ogni
  utente, oppure calcolala quando disegni.
- Tieni fuori dal trail i dati che non ti serve conservare: escludili con `Exclude`. `Protect`
  limita chi può leggere un valore, non quanto resta: un valore protetto viene
  conservato fino al ritiro della sua chain, come ogni altro.

### Passo 3: delimitare e correlare ogni caso d'uso

Apri la partizione dopo il tuo controllo sull'azienda, e lega le voci di
un'operazione con l'id della tua riga di operazione:

```csharp
using (auditScope.BeginPartition(partition, "company-member"))
using (auditScope.Begin(new AuditReason("invoice.approved"), correlationId: operation.Id.ToString("N")))
{
    invoice.Approve();
    await context.SaveChangesAsync(cancellationToken);
}
```

Un id di correlazione è lungo al massimo 64 caratteri; senza, le voci portano
l'id di trace corrente. Tieni una chiave di operazione più lunga nella tua riga e
metti nello scope l'id della riga.

### Passo 4: lasciare che un'azienda spenga il registro

Un'azienda che può spegnere il proprio registro delle modifiche ha bisogno della
policy di chain (`AddTasselliChainCapturePolicy`), così il trail stesso mostra
quando la cattura si è fermata e quando è ripartita. La policy richiede un
router: un host con un solo database registra prima
`AddTasselliSingleTenantDatabase`, e l'host rifiuta di avviarsi senza. Autorizza
prima il chiamante, come spiega "Attivare la cattura per azienda". Un'azienda che
non può mai spegnerlo non ha bisogno di nulla qui: ogni voce viene catturata.

### Passo 5: leggere il registro

Registra il lettore e la tua porta di accesso, e mappa le route come in "Leggere
il registro delle modifiche". La porta decide, per partizione, chi legge adesso e
chi può rivelare:

```csharp
public sealed class CompanyAuditReaders(ICompanyAccess companies) : IAuditReadAccess
{
    public async ValueTask<AuditReader?> ResolveReaderAsync(
        ClaimsPrincipal principal, string partition, CancellationToken cancellationToken)
    {
        string? subject = principal.FindFirstValue(ClaimTypes.NameIdentifier);
        if (subject is null || !AuditPartitions.TryParse(partition, out AuditCompanyPartition company))
        {
            return null;
        }
        // Your own check, per tenant database and company key, retention class aside.
        CompanyRole? role = await companies.RoleAsync(subject, company.Index, company.CompanyKey, cancellationToken);
        return role is null ? null : new AuditReader(subject, role.MayRevealAudit);
    }
}
```

`ICompanyAccess` e `CompanyRole` sono tuoi. Una risposta null è un 404, quindi
un'azienda che il chiamante non può leggere sembra una che non esiste.
`AuditReader.SubjectKey` è solo l'ispettore registrato quando non c'è un attore
utente registrato; impostalo a `AuthenticationRules.SubjectKey(subject)` del
soggetto autenticato, non al claim grezzo, così coincide con le chiavi attore
nelle voci. Poiché la partizione nomina una classe di retention (`s12.c-acme.r2`),
il registro di un'azienda è una partizione per classe: chiedi una volta per
ciascuna.

Una lista risponde con una pagina, prima le più recenti, e ogni elemento è fatto
così (valori inventati):

```json
{
  "id": "0197a3c4-5e1b-7c52-9d0e-1f2a3b4c5d6e",
  "recordedUtc": "2026-12-01T09:14:07.1234567Z",
  "action": "Modified",
  "entityType": "sales.invoice",
  "entityKey": "[\"3f2504e0-4f89-41d3-9a0c-0305e82c3301\"]",
  "actor": { "key": "9b2c...", "kind": "User", "onBehalfOfKey": null, "displayName": null },
  "reason": { "code": "invoice.approved", "text": null },
  "authority": "company-member",
  "correlationId": "5d0c8e0a7b1f4c3a9e6d2b4f8a1c7e30",
  "targetEntryId": null,
  "sealed": true,
  "sequence": 41,
  "fields": [
    { "key": "BankDetails", "capture": "protected" },
    { "key": "customer", "capture": "plain", "old": "c-17", "new": "c-42",
      "format": "reference", "ref": "sales.customer" },
    { "key": "total", "capture": "plain", "old": 120.5, "new": 130, "format": "decimal" }
  ]
}
```

Disegnalo dai campi, non dai nomi delle proprietà:

- Mostra `oldLabel` e `newLabel` quando presenti, tradotti dalla tua schermata, e
  altrimenti il valore. Mostra un `reference` tramite `ref` e il valore, con un
  segnaposto quando il record non c'è più.
- Un campo `protected` mostra che è cambiato e nessun valore. Una rivelazione
  aggiunge `revealed: { old, new }` oppure `revealError: "unavailable"`.
- Un campo con `storeGenerated` non ha valore. Un elemento con
  `fieldsError: "invalid"` non ha `fields`: mostra la voce e di' che il dettaglio
  non si può leggere.
- `sealed: false` significa che la chain non copre ancora la voce. Una pagina è
  una vista, non una prova: dai a un ispettore un'esportazione (sotto).

### Passo 6: rivelare i valori protetti

Mappa le route di rivelazione con lo step-up di "Rivelare i valori protetti".
Una schermata chiede la stessa query sulla variante `/reveal` dopo aver ottenuto lo
step-up (una prova nell'header di step-up, o una finestra di elevazione aperta),
per al massimo 20 voci a pagina. Mostra il motivo per cui lo chiedi: ogni
rivelazione viene registrata in `Access:<partition>` con la persona presente, e
una schermata che apre una finestra una volta lascia a chi legge di scorrere lo
storico di un record senza una prova per pagina.

### Passo 7: consegnare la prova a un ispettore

Esporta una partizione e un intervallo come in "Esportare per l'ispezione", e dai
all'ispettore le chiavi pubbliche e `tasselli-audit` ("Verificare
un'esportazione"). Esporta fino a un checkpoint (`to`) per consegnare una copia
interamente firmata.

## Cancellazione e audit trail

Questa sezione enuncia la posizione che la libreria prende e cosa lascia a te. È
una posizione tecnica, non una consulenza legale: il tuo consulente la conferma
per il tuo prodotto e la tua giurisdizione.

L'audit trail viene conservato, non cancellato. `ISubjectEraser` lascia in pace
l'audit trail e aggiunge un evento `Authentication.SubjectErased` (vedi
[l'access context](/tasselli-dotnet/0.41.0/en/access-context)). Una voce è inserita nell'hash di una
chain, quindi modificarne o eliminarne una rompe la chain per progetto. L'unico
modo in cui le voci se ne vanno è il ritiro: intere posizioni fino a un
checkpoint firmato, una volta trascorso il periodo di retention della chain
("Ritirare le voci vecchie"). Lo shredding delle chiavi per soggetto non è
fornito: nessuna parte della libreria cifra le voci per soggetto, e la
cattura `Protected` non è un sostituto, perché il suo ambito di chiave è
(partizione, tipo di entità, campo), non un soggetto.

Cosa ne segue:

- L'articolo 17(3)(b) del GDPR copre i record che il titolare deve conservare in
  forza di un obbligo di legge, e solo quelli. Metti un tipo di entità in una
  chain con il periodo di retention lungo solo quando un tale obbligo lo copre,
  per esempio le registrazioni contabili in diversi Stati membri dell'UE. Ogni
  altro tipo di entità ha bisogno di una propria base e di un periodo più breve:
  scrivilo in una chain con un'altra classe di retention
  (`AuditPartitions.Company(index, company, "r2")`) e dai a quella classe un
  periodo più breve in `AuditRetentionOptions.Classes`. Il ritiro funziona per
  chain, quindi ogni classe si ritira con la propria tempistica. Le voci
  conservate sono trattate solo per lo scopo della retention e lette solo con il
  permesso del registro delle modifiche. Spetta al consulente decidere se si applichi loro
  una limitazione dell'articolo 18.
- Un flusso scrive una partizione, e un `BeginPartition` annidato con un'altra
  partizione lancia un'eccezione a meno che lo scope esterno sia
  cross-partition, quindi un caso d'uso che modifica entità di due classi le
  salva in due scope, uno dopo l'altro.
- La copia write-once di un `IAuditRetirementArchive` è una copia di dati
  personali. Ha bisogno di una propria data di fine e di una propria
  cancellazione, o sopravvive al periodo per cui è stata fatta.
- Le chiavi attore sono pseudonimi, non dati anonimi. La chiave è lo SHA-256 in
  esadecimale minuscolo dell'authority, un byte zero e l'id utente, quindi
  chiunque abbia un id utente e l'authority può calcolarla, e l'`EntityKey` di un
  record utente o persona può portare quell'id utente. È la stessa
  pseudonimizzazione che l'evento di cancellazione descrive per
  `erased:<ErasureId>`.
- `DisplayName` e il testo libero di un `AuditReason` sono memorizzati in chiaro
  e con hash, quindi nessuno dei due può essere rimosso. Lascia `DisplayName`
  null (l'attore di sessione lo fa) e invia codici motivo, mai testo che possa
  nominare una persona.
- Un valore che nomina una persona è una chiave con un suggerimento `Reference`,
  non il nome, a meno che il record stesso sia sotto l'obbligo di conservazione.
  Il nome vive allora nelle tue tabelle, dove la cancellazione lo raggiunge.

Di' ai tuoi operatori cosa dice la tabella della cancellazione nell'[access
context](/tasselli-dotnet/0.41.0/en/access-context): le voci dell'audit trail (il registro delle
modifiche) sono conservate fino al ritiro della loro chain, e le chiavi attore
restano calcolabili dall'id utente.

## Distribuirlo in sicurezza

La chain dimostra l'integrità dopo il sigillo. I permessi del database qui
sotto impediscono all'applicazione di riscrivere la storia fin dall'inizio, e
spetta all'operatore applicarli. Tasselli non fornisce SQL; questi script sono
esempi da adattare.

1. Crea tre principal del database: l'applicazione, il sealer e un proprietario
   delle migrazioni che esegue il DDL e non viene usato a runtime; aggiungi un
   principal di retention se ritiri voci.
2. Applica i grant per il tuo provider, poi passa una `sealerContextFactory`
   con la connessione del principal del sealer sia ad `AddTasselliAuditSealer`
   sia ad `AddTasselliAccessChain`. Solo la prima registra un warning quando la
   factory manca.
3. Attiva `READ_COMMITTED_SNAPSHOT` su SQL Server.
4. Tieni ogni host su NTP e monitora lo scarto: la chain non può rilevare un
   orologio sbagliato.
5. Fai il backup delle chiavi di firma e delle tabelle di audit, e prova un
   ripristino. Dopo un ripristino le catene proseguono dalla testa ripristinata:
   vedi il [recupero dopo un ripristino](/tasselli-dotnet/0.41.0/en/recovery-after-restore).

### Concedere i permessi del database

Gli script presuppongono i nomi di tabella predefiniti e uno schema `audit` per
le tabelle delle operazioni e `security` per quelle delle identità; adattali se
passi altri nomi (le configurazioni accettano un argomento `table`) o usi una
naming convention. Le colonne mantengono i nomi delle proprietà EF.

| Principal | Tabelle | Diritti |
| --- | --- | --- |
| Applicazione | `audit_entries`, `audit_pending`, `authentication_audit`, `authentication_audit_chain`, `authentication_audit_inspection`, `authentication_audit_action`, `authentication_audit_access`, `authentication_audit_access_sources`, `authentication_access_context`, `access_pending` | `INSERT`, `SELECT` |
| Applicazione | `audit_seals`, `audit_chain_heads`, `audit_checkpoints`, `access_seals`, `access_chain_heads`, `access_checkpoints` | `SELECT` |
| Applicazione | `authentication_access_context`, `authentication_audit_access_sources` | anche `DELETE`, per pulizia e cancellazione |
| Applicazione, con le [verifiche in background](/tasselli-dotnet/0.41.0/en/audit-trail#the-worker) | `audit_verifications` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` |
| Sealer | `audit_entries`, `authentication_audit`, `authentication_audit_chain`, `authentication_audit_inspection`, `authentication_audit_action`, `authentication_audit_access` | `SELECT` |
| Sealer | `audit_pending`, `access_pending` | `SELECT`, `DELETE` |
| Sealer | `audit_seals`, `access_seals`, `audit_checkpoints`, `access_checkpoints` | `INSERT`, `SELECT` |
| Sealer | `audit_chain_heads`, `access_chain_heads` | `SELECT`, `INSERT`, `UPDATE`: il sealer crea una testa alla genesi |
| Sealer | `audit_checkpoints`, `access_checkpoints` | `UPDATE` solo sulla colonna `ExternalReceipt` |
| Applicazione, Sealer | `audit_retirements` | `SELECT` |
| Retention | `audit_entries`, `audit_seals`, `audit_pending`, `audit_checkpoints` | `SELECT`, `DELETE` |
| Retention | `audit_chain_heads` | `SELECT` |
| Retention | `audit_retirements` | `SELECT`, `INSERT` e `UPDATE` solo sulla colonna `ExternalReceipt` |
| Host di retention, database delle identità | `authentication_audit`, `authentication_audit_chain`, `authentication_audit_inspection`, `authentication_audit_action`, `authentication_audit_access`, `access_pending`, `access_seals` | I diritti del principal applicativo sopra, mai il principal del sealer |

Nessun principal ottiene `UPDATE` su voci, sigilli o `authentication_audit`, e
solo il principal di retention, che non serve alcuna richiesta, ottiene
`DELETE` su voci e sigilli. Ometti le righe di retention se non ritiri. L'applicazione ha bisogno anche dei tuoi diritti
abituali sulle altre tabelle delle identità; verificali sul tuo carico di
lavoro.

PostgreSQL. Racchiudi i nomi delle colonne tra virgolette, perché PostgreSQL
converte in minuscolo i nomi senza virgolette. I test PostgreSQL di Tasselli
eseguono questo script su un database nuovo e ritirano una chain come
`audit_retention`; rivedilo comunque prima su una copia:

```sql
-- Give the LOGIN roles a password, or grant audit_app, audit_sealer and
-- audit_retention to your existing login users instead.
CREATE ROLE audit_app LOGIN;
CREATE ROLE audit_sealer LOGIN;
CREATE ROLE audit_retention LOGIN;

GRANT USAGE ON SCHEMA audit, security TO audit_app, audit_sealer;
GRANT USAGE ON SCHEMA audit TO audit_retention;

GRANT INSERT, SELECT ON audit.audit_entries, audit.audit_pending,
    security.authentication_audit, security.authentication_audit_chain,
    security.authentication_audit_inspection, security.authentication_audit_action,
    security.authentication_audit_access, security.authentication_audit_access_sources,
    security.authentication_access_context, security.access_pending TO audit_app;
GRANT SELECT ON audit.audit_seals, audit.audit_chain_heads, audit.audit_checkpoints,
    security.access_seals, security.access_chain_heads,
    security.access_checkpoints TO audit_app;
GRANT DELETE ON security.authentication_access_context,
    security.authentication_audit_access_sources TO audit_app;

GRANT SELECT ON audit.audit_entries, security.authentication_audit,
    security.authentication_audit_chain, security.authentication_audit_inspection,
    security.authentication_audit_action, security.authentication_audit_access
    TO audit_sealer;
GRANT SELECT, DELETE ON audit.audit_pending, security.access_pending TO audit_sealer;
GRANT INSERT, SELECT ON audit.audit_seals, security.access_seals,
    audit.audit_checkpoints, security.access_checkpoints TO audit_sealer;
GRANT SELECT, INSERT, UPDATE ON audit.audit_chain_heads,
    security.access_chain_heads TO audit_sealer;
GRANT UPDATE ("ExternalReceipt") ON audit.audit_checkpoints TO audit_sealer;
GRANT UPDATE ("ExternalReceipt") ON security.access_checkpoints TO audit_sealer;

GRANT SELECT ON audit.audit_retirements TO audit_app, audit_sealer;
GRANT SELECT, DELETE ON audit.audit_entries, audit.audit_seals, audit.audit_pending,
    audit.audit_checkpoints TO audit_retention;
GRANT SELECT ON audit.audit_chain_heads TO audit_retention;
GRANT SELECT, INSERT ON audit.audit_retirements TO audit_retention;
GRANT UPDATE ("ExternalReceipt") ON audit.audit_retirements TO audit_retention;
```

SQL Server. **Non verificato su un SQL Server reale.** Provalo prima su una
copia del tuo database:

```sql
CREATE ROLE audit_app;
CREATE ROLE audit_sealer;
ALTER ROLE audit_app ADD MEMBER [app_user];
ALTER ROLE audit_sealer ADD MEMBER [sealer_user];

GRANT INSERT, SELECT ON OBJECT::audit.audit_entries TO audit_app;
GRANT INSERT, SELECT ON OBJECT::audit.audit_pending TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit_chain TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit_inspection TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit_action TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit_access TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit_access_sources TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_access_context TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.access_pending TO audit_app;
GRANT SELECT ON OBJECT::audit.audit_seals TO audit_app;
GRANT SELECT ON OBJECT::audit.audit_chain_heads TO audit_app;
GRANT SELECT ON OBJECT::audit.audit_checkpoints TO audit_app;
GRANT SELECT ON OBJECT::security.access_seals TO audit_app;
GRANT SELECT ON OBJECT::security.access_chain_heads TO audit_app;
GRANT SELECT ON OBJECT::security.access_checkpoints TO audit_app;
GRANT DELETE ON OBJECT::security.authentication_access_context TO audit_app;
GRANT DELETE ON OBJECT::security.authentication_audit_access_sources TO audit_app;

GRANT SELECT ON OBJECT::audit.audit_entries TO audit_sealer;
GRANT SELECT ON OBJECT::security.authentication_audit TO audit_sealer;
GRANT SELECT ON OBJECT::security.authentication_audit_chain TO audit_sealer;
GRANT SELECT ON OBJECT::security.authentication_audit_inspection TO audit_sealer;
GRANT SELECT ON OBJECT::security.authentication_audit_action TO audit_sealer;
GRANT SELECT ON OBJECT::security.authentication_audit_access TO audit_sealer;
GRANT SELECT, DELETE ON OBJECT::audit.audit_pending TO audit_sealer;
GRANT SELECT, DELETE ON OBJECT::security.access_pending TO audit_sealer;
GRANT INSERT, SELECT ON OBJECT::audit.audit_seals TO audit_sealer;
GRANT INSERT, SELECT ON OBJECT::security.access_seals TO audit_sealer;
GRANT INSERT, SELECT ON OBJECT::audit.audit_checkpoints TO audit_sealer;
GRANT INSERT, SELECT ON OBJECT::security.access_checkpoints TO audit_sealer;
GRANT SELECT, INSERT, UPDATE ON OBJECT::audit.audit_chain_heads TO audit_sealer;
GRANT SELECT, INSERT, UPDATE ON OBJECT::security.access_chain_heads TO audit_sealer;
GRANT UPDATE (ExternalReceipt) ON OBJECT::audit.audit_checkpoints TO audit_sealer;
GRANT UPDATE (ExternalReceipt) ON OBJECT::security.access_checkpoints TO audit_sealer;

CREATE ROLE audit_retention;
ALTER ROLE audit_retention ADD MEMBER [retention_user];
GRANT SELECT ON OBJECT::audit.audit_retirements TO audit_app;
GRANT SELECT ON OBJECT::audit.audit_retirements TO audit_sealer;
GRANT SELECT, DELETE ON OBJECT::audit.audit_entries TO audit_retention;
GRANT SELECT, DELETE ON OBJECT::audit.audit_seals TO audit_retention;
GRANT SELECT, DELETE ON OBJECT::audit.audit_pending TO audit_retention;
GRANT SELECT, DELETE ON OBJECT::audit.audit_checkpoints TO audit_retention;
GRANT SELECT ON OBJECT::audit.audit_chain_heads TO audit_retention;
GRANT SELECT, INSERT ON OBJECT::audit.audit_retirements TO audit_retention;
GRANT UPDATE (ExternalReceipt) ON OBJECT::audit.audit_retirements TO audit_retention;

ALTER DATABASE CURRENT SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
```

L'isolamento `READ COMMITTED` predefinito fa attendere la lettura del sealer
sugli inserimenti non confermati del prodotto in `audit_pending`.
`READ_COMMITTED_SNAPSHOT ON` elimina l'attesa; Tasselli non può usare un hint
di tabella, perché non fornisce SQL. `WITH ROLLBACK IMMEDIATE` disconnette le
altre sessioni, quindi eseguilo in una finestra di manutenzione.

SQLite non ha grant. L'audit trail funziona su SQLite e la chain rileva
comunque le modifiche, ma l'applicazione e il sealer condividono un solo file
di database, quindi nulla impedisce all'applicazione di scrivere sigilli.
Considera SQLite solo come integrità per rilevazione, adatta a test e
installazioni a nodo singolo. Preferisci la modalità WAL. PostgreSQL non
richiede altre impostazioni.

Funzioni facoltative del database come le ledger table di SQL Server e i backup
write-once sono una tua scelta e non sono richieste. Anche la row-level security
è facoltativa; "Row-level security" più avanti descrive la configurazione che
Tasselli testa.

#### Permessi con un database per tenant

Ogni database di tenant ha le proprie `audit_entries`, `audit_pending`,
`audit_seals`, `audit_chain_heads`, `audit_checkpoints` e `audit_retirements`,
quindi le righe `audit` della tabella valgono in ogni database di tenant, per gli
stessi tre principal. Le righe `security` valgono una volta, nel database a cui
si connette il tuo context delle identità: la access chain, gli eventi di
ispezione e `Audit.Retired` stanno lì, a qualunque tenant appartenga una chain.

Non eseguire gli script qui sopra in un database di tenant. Nominano entrambi gli
schemi, e tralasciano ciò che lì serve a ciascuno dei tre principal oltre alle
tabelle dell'audit: `CONNECT`, che gli altri tenant non devono avere, e `SELECT` su
`tenancy_identity`, che ogni ruolo legge con il proprio login prima del suo lavoro.
Le istruzioni per un database di tenant, per PostgreSQL e SQL Server, e la tabella di
chi può fare cosa sono in
[Login e connessioni](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections).

Nel database delle identità, dai i diritti degli script qui sopra ai ruoli
`account_app`, `account_sealer` e `account_retention` di quella pagina, al posto di
`audit_app`, `audit_sealer` e `audit_retention`. Togli gli oggetti `audit` quando il
context delle identità non li mappa. Li mappa quando il processo di provisioning
registra l'audit trail, i cui diritti sono anch'essi in quella pagina.

Esegui i grant di un database di tenant nel tuo `ITenantDatabaseHost`, dopo ogni
migrazione, così che valgano prima che il tenant sia attivo. Senza, una creazione che
richiede questi ruoli si ferma dopo il passo 5, e la passata di un database esistente
fallisce.

Con un database per tenant, ogni ruolo di accesso si connette con la connessione
che il catalogo conserva per quel ruolo, e il database degli account con la
factory che dai per esso. Tasselli non può vedere quale principal nomina una
stringa di connessione: una che nomina il principal applicativo per `Sealer` o
`Retention` toglie la separazione che queste tabelle descrivono, e Tasselli non
lo rileva (vedi
[database dei tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections)). Prova i ruoli
tu stesso: apri ciascuno e tenta un `UPDATE` di `audit_entries`, che ogni
principal deve vedersi rifiutare.

### Row-level security

Con uno schema condiviso e una colonna del tenant, la row-level security può
limitare il principal dell'applicazione alle chain del proprio tenant in ogni
tabella di audit. Il principal dell'applicazione inserisce soltanto in
`audit_entries` e `audit_pending` e legge soltanto le altre tabelle di audit,
quindi gli basta una policy che ammette le chain del tenant della transazione.
Gli altri principal lavorano su tutti i tenant:

| Principal | Legge e scrive | Sotto row-level security |
| --- | --- | --- |
| Applicazione | Le voci e le righe pending del suo tenant; legge i sigilli, le teste, i checkpoint e i ritiri del suo tenant | Una policy per tenant |
| Sealer | Ogni chain con voci pending | Deve vedere ogni chain |
| Retention | Ogni chain che ritira | Deve vedere ogni chain |
| Manutenzione | Gli orfani di ogni chain, che rimette in coda in `audit_pending` | Deve vedere ogni chain e inserire in `audit_pending` |
| Stato | Legge lo stato di ogni chain, per `IAuditChainReader` | Deve vedere ogni chain |

Dai al sealer, alla retention e alla manutenzione una factory ciascuno e imposta
`RequireSealerContextFactory`, così niente ricade sul principal
dell'applicazione. Le factory del sealer e della manutenzione vanno ad
`AddTasselliAuditSealer`; quella della retention va ad
`AddTasselliSingleTenantDatabase` (con un database per tenant, ad `AccountRetentionContextFactory`),
come descrive "Ritirare le voci vecchie":

```csharp
builder.Services.AddTasselliSingleTenantDatabase<AppDbContext>(
    sealerContextFactory: provider => sealerFactory,
    retentionContextFactory: provider => retentionFactory
);
builder.Services.AddTasselliAuditSealer<AppDbContext>(
    options =>
    {
        options.Signing.Keys = [new AuditSigningKey("2026-11", pemFromVault)];
        options.RequireSealerContextFactory = true;
    },
    sealerContextFactory: provider => sealerFactory,
    maintenanceContextFactory: provider => maintenanceFactory
);
```

L'overload con `maintenanceContextFactory` richiede anche
`sealerContextFactory`; passa `sealerContextFactory: null` quando vuoi solo la
factory di manutenzione. Un `AuditTrailMaintenance<TContext>` registrato prima
di `AddTasselliAuditSealer` prevale su entrambe. Senza
`maintenanceContextFactory` il conteggio degli orfani e la rimessa in coda
girano come principal dell'applicazione, che allora vede solo il tenant della
sua transazione, o nessuno: il conteggio risulta troppo basso e nessun errore
lo segnala. La factory dello stato va ad `AddTasselliAuditChainReader`. Se non
elenchi le chain (vedi "Elencare le chain"), togli `audit_status`: il ruolo con i
suoi grant, e il suo nome nelle policy qui sotto.

Scrivi la policy su `ChainId`, come corrispondenza esatta. Una chain Records è
`Records:` seguito dalla partizione, quindi con l'impostazione del tenant
`acme` la policy ammette `Records:acme` e nient'altro: né `Records:acme.eu`, che
è un'altra partizione, né `Records:acmex`. Un record che il tuo resolver manda a
`default` finisce in `Records:default`, che una policy per tenant rifiuta: o non
rispondere mai `default` per i dati di un tenant, o ammetti `Records:default`
per il principal che lo scrive.

Imposta il tenant una volta per transazione con `set_config(..., true)`. Le
connessioni sono in pool, quindi un'impostazione di sessione porterebbe il
valore di un tenant nella richiesta successiva che riusa la connessione.
Un'impostazione locale alla transazione finisce con la transazione, quindi ogni
`SaveChanges` che scrive righe di audit deve girare dentro una transazione che
l'ha impostata prima. Le letture di Tasselli, come l'esportazione, il lettore
del registro delle modifiche e la verifica, aprono contesti propri: eseguile
come un principal con una policy aperta, oppure imposta tu il tenant per loro,
per esempio con un interceptor delle transazioni. Tasselli non testa questa
parte.

Come lo scope di partizione incontra una policy `WITH CHECK`:

- `BeginPartition` manda ogni voce del flusso alla partizione dello scope. Il
  tenant della transazione deve essere quello che la partizione nomina,
  altrimenti l'inserimento viene rifiutato e l'intero `SaveChanges` viene
  annullato, comprese le righe del prodotto.
- Uno scope cross-partition (`Begin(..., crossPartition: true)`, o un
  `BeginPartition` annidato al suo interno) scrive voci nelle chain di più
  tenant in un solo `SaveChanges`, che è una sola transazione. Una policy che
  ammette un solo tenant lo rifiuta per intero. Esegui questi flussi dello staff
  come un principal la cui policy ammette i tenant coinvolti, oppure salva una
  volta per tenant.

La scelta consigliata è una policy aperta per ruolo: `USING (true)` e
`WITH CHECK (true)` limitate con `TO` ai ruoli del sealer, della retention, della
manutenzione e dello stato. Ogni ruolo vede così ogni riga di audit, i suoi grant
decidono ancora cosa può farne, e le policy delle tabelle del prodotto non
cambiano. L'alternativa è `ALTER ROLE ... BYPASSRLS` per quei ruoli. È più
breve, ma un attributo di ruolo vale per tutto il server: il ruolo scavalca ogni
policy di ogni tabella in ogni database, comprese quelle del prodotto.

Row-level security di PostgreSQL per le tabelle di audit. Eseguila dopo lo
script dei permessi; aggiunge un ruolo di manutenzione e uno per lo stato, usa
`app.tenant` come nome dell'impostazione e mette ogni tabella di audit sotto
`FORCE ROW LEVEL SECURITY`. I test PostgreSQL di Tasselli la eseguono, poi
scrivono, sigillano, cercano gli orfani, li rimettono in coda, ritirano ed
elencano le chain con questi ruoli:

```sql
CREATE ROLE audit_maintenance LOGIN;
GRANT USAGE ON SCHEMA audit TO audit_maintenance;
GRANT SELECT ON audit.audit_entries, audit.audit_seals TO audit_maintenance;
GRANT SELECT, INSERT ON audit.audit_pending TO audit_maintenance;

CREATE ROLE audit_status LOGIN;
GRANT USAGE ON SCHEMA audit TO audit_status;
GRANT SELECT ON audit.audit_entries, audit.audit_pending, audit.audit_seals,
    audit.audit_chain_heads, audit.audit_checkpoints TO audit_status;

-- True for the chain of the transaction's tenant; false while none is set.
CREATE FUNCTION audit.tenant_chain(chain text) RETURNS boolean
    LANGUAGE sql STABLE
    AS $$ SELECT coalesce(
        chain = 'Records:' || NULLIF(current_setting('app.tenant', true), ''),
        false) $$;
REVOKE ALL ON FUNCTION audit.tenant_chain(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.tenant_chain(text) TO audit_app;

ALTER TABLE audit.audit_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_entries FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_pending ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_pending FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_seals ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_seals FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_chain_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_chain_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_checkpoints FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_retirements ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_retirements FORCE ROW LEVEL SECURITY;

-- The application: its tenant's chains only.
CREATE POLICY tenant_rows ON audit.audit_entries TO audit_app
    USING (audit.tenant_chain("ChainId")) WITH CHECK (audit.tenant_chain("ChainId"));
CREATE POLICY tenant_rows ON audit.audit_pending TO audit_app
    USING (audit.tenant_chain("ChainId")) WITH CHECK (audit.tenant_chain("ChainId"));
CREATE POLICY tenant_rows ON audit.audit_seals FOR SELECT TO audit_app
    USING (audit.tenant_chain("ChainId"));
CREATE POLICY tenant_rows ON audit.audit_chain_heads FOR SELECT TO audit_app
    USING (audit.tenant_chain("ChainId"));
CREATE POLICY tenant_rows ON audit.audit_checkpoints FOR SELECT TO audit_app
    USING (audit.tenant_chain("ChainId"));
CREATE POLICY tenant_rows ON audit.audit_retirements FOR SELECT TO audit_app
    USING (audit.tenant_chain("ChainId"));

-- Every chain for the principals that work across tenants; their grants
-- still limit what they may do.
CREATE POLICY every_chain ON audit.audit_entries
    TO audit_sealer, audit_retention, audit_maintenance, audit_status
    USING (true) WITH CHECK (true);
CREATE POLICY every_chain ON audit.audit_pending
    TO audit_sealer, audit_retention, audit_maintenance, audit_status
    USING (true) WITH CHECK (true);
CREATE POLICY every_chain ON audit.audit_seals
    TO audit_sealer, audit_retention, audit_maintenance, audit_status
    USING (true) WITH CHECK (true);
CREATE POLICY every_chain ON audit.audit_chain_heads
    TO audit_sealer, audit_retention, audit_maintenance, audit_status
    USING (true) WITH CHECK (true);
CREATE POLICY every_chain ON audit.audit_checkpoints
    TO audit_sealer, audit_retention, audit_maintenance, audit_status
    USING (true) WITH CHECK (true);
CREATE POLICY every_chain ON audit.audit_retirements
    TO audit_sealer, audit_retention, audit_maintenance USING (true) WITH CHECK (true);
```

Se hai eseguito lo script della 0.39.2 o precedente, non eseguirlo di nuovo: le policy
esistono già. Crea il ruolo `audit_status` con i suoi grant, poi aggiungilo alle policy.
Senza, l'elenco è vuoto e nessun errore lo segnala:

```sql
ALTER POLICY every_chain ON audit.audit_entries
    TO audit_sealer, audit_retention, audit_maintenance, audit_status;
ALTER POLICY every_chain ON audit.audit_pending
    TO audit_sealer, audit_retention, audit_maintenance, audit_status;
ALTER POLICY every_chain ON audit.audit_seals
    TO audit_sealer, audit_retention, audit_maintenance, audit_status;
ALTER POLICY every_chain ON audit.audit_chain_heads
    TO audit_sealer, audit_retention, audit_maintenance, audit_status;
ALTER POLICY every_chain ON audit.audit_checkpoints
    TO audit_sealer, audit_retention, audit_maintenance, audit_status;
```

La variante per le classi di retention. Una partizione di azienda costruita con
`AuditPartitions.Company(index, companyKey)` è `s0.c-acme`, e le chain delle sue
classi di retention aggiungono la classe dopo un altro punto:
`Records:s0.c-acme` e `Records:s0.c-acme.r2`. Una chiave di azienda non può
contenere un punto, quindi quando l'impostazione del tenant è sempre una
partizione di azienda intera come `s0.c-acme`, una chain che inizia con
`Records:s0.c-acme.` può essere solo una delle classi di quell'azienda. Solo
allora sostituisci la funzione perché le policy ammettano anche quelle chain:

```sql
CREATE OR REPLACE FUNCTION audit.tenant_chain(chain text) RETURNS boolean
    LANGUAGE sql STABLE
    AS $$ SELECT coalesce(
        chain = 'Records:' || NULLIF(current_setting('app.tenant', true), '')
        OR starts_with(chain,
            'Records:' || NULLIF(current_setting('app.tenant', true), '') || '.'),
        false) $$;
```

Non usarla mai con chiavi di tenant senza prefisso: con l'impostazione `acme`
ammetterebbe `Records:acme.eu`, la partizione di un altro tenant.

In ogni transazione che scrive righe di audit, prima di `SaveChanges`. La
strategia di esecuzione serve perché una strategia con nuovi tentativi
(`EnableRetryOnFailure`) rifiuta una transazione che l'applicazione apre fuori
da essa:

```csharp
IExecutionStrategy strategy = context.Database.CreateExecutionStrategy();
await strategy.ExecuteAsync(async () =>
{
    await using var transaction = await context.Database.BeginTransactionAsync(cancellationToken);
    await context.Database.ExecuteSqlAsync(
        $"SELECT set_config('app.tenant', {tenantKey}, true)", cancellationToken);
    await context.SaveChangesAsync(cancellationToken);
    await transaction.CommitAsync(cancellationToken);
});
```

Un `DbTransactionInterceptor` che esegue lo stesso `set_config` all'avvio di una
transazione fa lo stesso per ogni transazione del contesto.

`FORCE` mette sotto le policy anche il proprietario della tabella. Il
proprietario delle migrazioni esegue DDL, su cui le policy non agiscono; dagli
una policy propria o `BYPASSRLS` solo se le tue migrazioni spostano righe di
audit. Le tabelle della chain degli accessi nello schema `security` restano qui
senza policy, quindi restano leggibili tra i tenant per ogni principal che ha i
grant su di esse, comprese le attestazioni `Audit.Retired` che la retention
scrive nella chain `Access:{company}` di ogni azienda.

SQL Server. **Non verificato su un SQL Server reale.** Crea una security policy
con un predicato `FILTER` e un predicato `BLOCK` `AFTER INSERT` su
`audit_entries` e `audit_pending`, e un predicato `FILTER` sulle altre tabelle
di audit. Ognuno chiama una funzione inline con valori di tabella che confronta
`ChainId` con il tenant letto da `SESSION_CONTEXT`, e ammette i ruoli del
sealer, della retention, della manutenzione e dello stato dentro il predicato
stesso, per esempio con `IS_MEMBER('audit_sealer') = 1`, perché SQL Server non ha
policy per ruolo. Imposta il tenant con `sp_set_session_context` all'inizio di ogni
transazione, e non fare mai affidamento su un valore lasciato da un uso
precedente di una connessione in pool. Tieni `READ_COMMITTED_SNAPSHOT ON`: il
predicato aggiunge letture a ogni query, e senza di esso il sealer aspetta gli
inserimenti non confermati del prodotto come descritto sopra. Il ruolo dello stato:

```sql
CREATE ROLE audit_status;
ALTER ROLE audit_status ADD MEMBER [status_user];
GRANT SELECT ON OBJECT::audit.audit_entries TO audit_status;
GRANT SELECT ON OBJECT::audit.audit_pending TO audit_status;
GRANT SELECT ON OBJECT::audit.audit_seals TO audit_status;
GRANT SELECT ON OBJECT::audit.audit_chain_heads TO audit_status;
GRANT SELECT ON OBJECT::audit.audit_checkpoints TO audit_status;
```

## Errori e metriche

`AuditException` porta uno di questi codici. Un salvataggio o un append che
fallisce non scrive nulla:

| Codice | Causa |
| --- | --- |
| `Audit.ActorMissing` | Nessun attore: registra una sorgente di attore o usa `RunAs` |
| `Audit.ReasonRequired` | Il record richiede un motivo e nessuno scope lo ha fornito |
| `Audit.DisconnectedUpdate` | Un aggiornamento scollegato con `DisconnectedUpdates.Refuse`, o un valore owned modificato il cui proprietario non è tracciato dal contesto |
| `Audit.TransactionRequired` | Una chiave generata dal database senza transazione esplicita |
| `Audit.PayloadTooLarge` | Le modifiche serializzate superano i 262.144 caratteri |
| `Audit.InvalidPartition` | Una partizione fuori da `[a-z0-9._-]{1,128}`, un contesto non corrispondente, una risposta del resolver fuori dalla partizione dello scope, o una partizione che non nomina il database del contesto |
| `Audit.PartitionChanged` | Un record modificato è stato spostato tra partizioni |
| `Audit.InvalidValue` | Una stringa malformata, un carattere NUL o un motivo non valido |

`Audit.ReasonRequired`, `Audit.PayloadTooLarge` e `Audit.InvalidValue`
rispondono come errori di validazione; gli altri sono problemi di
configurazione e restano inattesi.

Il meter `Tasselli.Auditing` pubblica `tasselli.audit.entries`,
`tasselli.audit.seal_lag` (secondi, istogramma),
`tasselli.audit.oldest_pending_age` (secondi, gauge),
`tasselli.audit.orphan_entries`, `tasselli.audit.pending_rejected`,
`tasselli.audit.content_mismatches`, `tasselli.audit.verification_failures`,
`tasselli.audit.observer_failures`, `tasselli.audit.capture_skipped` e
`tasselli.audit.capture_switches_ignored`. La retention aggiunge
`tasselli.audit.retirements_refused` e `tasselli.audit.entries_retired`. Il
sealer dei tenant aggiunge `tasselli.audit.foreign_chains`,
`tasselli.audit.closed_chain_pending` e `tasselli.audit.chains_closed`, con il
tag `tasselli.database` che porta l'indice. Imposta avvisi su
`retirements_refused`, `content_mismatches`, `orphan_entries`,
`verification_failures`, `foreign_chains` o `closed_chain_pending` diversi da
zero, e su `oldest_pending_age` quando supera qualche minuto o è assente.

`oldest_pending_age` è da quanto tempo la voce più vecchia attende il suo sigillo,
e 0 quando nessuna attende. Ogni passata di un sealer la misura, che sigilli o
no, e continua a crescere finché una chain, o l'intera passata, continua a
fallire. `seal_lag` viene registrato solo quando una voce è sigillata, quindi dice
quanto è veloce il sealer e tace quando è fermo. Il gauge porta il tag
`tasselli.audit.stream` (`Records` o `Access`) e, per un database tenant,
`tasselli.database` con l'indice. Lascia fuori le chain estranee e quelle chiuse,
che hanno i loro contatori, e una sorgente tua. Un sealer che non ha trovato nulla
in attesa e poi non fa passate per 5 minuti, o per tre volte `IdleInterval` quando
è più lungo, non riporta alcun valore invece di un vecchio 0, e così un host il
cui sealer non è in esecuzione. Una voce in attesa in un database di tenant ritirato
viene riportata finché l'host non riparte.

Avanti: l'[access context](/tasselli-dotnet/0.41.0/en/access-context) e l'[autenticazione
forte](/tasselli-dotnet/0.41.0/en/strong-authentication).
