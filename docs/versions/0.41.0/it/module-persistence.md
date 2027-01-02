# Comporre la persistenza tra moduli

Consenti ai moduli approvati di condividere un modello EF, con responsabilità
esplicite per contesti, transazioni e ammissione dei tenant. Le API di
composizione sono facoltative.

## Scegliere a chi spettano le responsabilità

L'host gestisce il DbContext, la connessione al provider, la selezione dei tenant
autorizzati, il ciclo di vita della factory e lo storico delle migrazioni. Un
modulo contribuisce con le proprie mappature tramite `IModuleModel`. La scoperta
indiscriminata degli assembly e la scelta della connessione dal corpo di una
richiesta restano escluse. Le estensioni della factory e del modello offerte da
Tasselli richiedono che l'host gestisca l'isolamento dei tenant, i controlli
dei permessi e il provisioning dello schema.

Referenzia `Tasselli.Infrastructure` nel livello di integrazione e scegli
esplicitamente il provider EF. Mantieni le entità di prodotto e gli invarianti
di dominio nei rispettivi livelli. Consulta le
[responsabilità dei pacchetti](/tasselli-dotnet/0.41.0/en/packages).

## Registrare la factory dei contesti

Configura `IDbContextFactory<TContext>` dell'host, poi registra l'adattatore per
i moduli con `AddTasselliModuleDbContext<TContext>()`. Un modulo richiede un
nuovo contesto a `IModuleDbContextFactory`. Il chiamante è responsabile del
rilascio asincrono del contesto e di ogni transazione che avvia.

### Più contesti

Dai una chiave a ogni contesto quando l'host ne ha più di uno, per esempio un database
di controllo e un database dei documenti:

```csharp
builder.Services.AddDbContextFactory<ControlDbContext>(options => options.UseNpgsql(control));
builder.Services.AddDbContextFactory<DocumentsDbContext>(options => options.UseNpgsql(documents));
builder.Services.AddTasselliModuleDbContext<ControlDbContext>("control");
builder.Services.AddTasselliModuleDbContext<DocumentsDbContext>("documents");
```

Un modulo nomina la chiave, non il tipo di contesto:

```csharp
public sealed class ArchiveModule(
    [FromKeyedServices("documents")] IModuleDbContextFactory databases);
```

- Una chiave indica un solo contesto. La stessa registrazione ripetuta è accettata; un
  altro contesto sotto la stessa chiave genera `InvalidOperationException`.
- La registrazione senza chiave accetta ancora un solo contesto, e un host può usarla
  accanto a quelle con chiave. Un modulo che chiede la factory senza chiave riceve quello.
- Con [un database per tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant), la chiave del
  contesto del tenant apre a ogni chiamata il database del tenant in esecuzione, e genera
  `TenantRequiredException` fuori da un tenant. La chiave del contesto degli account apre
  sempre il database degli account.
- Ciò che registri per un tipo di contesto vale solo per quel tipo. Con
  [righe di molti tenant](/tasselli-dotnet/0.41.0/en/tenant-isolation#worked-example-one-database), chiama
  `AddTasselliTenantRows<TContext>` per ogni contesto che le contiene, e allo stesso modo
  `AddTasselliAuditTrail<TContext>` per ogni contesto con record sottoposti ad audit.
- Un `ModuleModelSet` registrato come servizio è lo stesso per ogni contesto che lo
  prende. Quando i contesti hanno moduli diversi, dai a ciascuno il proprio.

### Transazioni

L'adattatore mantiene separate le transazioni dei contesti creati
indipendentemente. Se un caso d'uso deve scrivere in più moduli in modo atomico,
l'orchestrazione attendibile deve usare esplicitamente lo stesso contesto e la
stessa transazione, oppure il meccanismo del provider per condividere
transazioni. Una convenzione che salva per singolo repository non offre questa
garanzia. Evita di mettere un DbContext in cache o di usarlo contemporaneamente
in più richieste.

Il [partecipante alla scrittura della password](/tasselli-dotnet/0.41.0/en/passwords#write-product-rows-with-the-password)
riceve il contesto dello store e consente al codice del prodotto di operare
nella stessa transazione di Tasselli. Mappa le entità del partecipante nello
stesso `TContext`.

## Descrivere esplicitamente un modello variabile

Un `ModuleModelSet` è uno snapshot immutabile e ordinato dei contributi
approvati, identificati da ID del modulo, revisione della mappatura e tipo di
implementazione. L'impronta include anche la variante di modello dichiarata
dall'host. Rifiuta gli ID duplicati e aggiorna la revisione o la variante ogni
volta che cambia la mappatura risultante.

Un contesto che implementa `IModuleModelContext` espone lo snapshot. Abilita
`UseTasselliModuleModelCache` nelle opzioni EF per includere nelle chiavi
della cache il tipo di contesto, l'impronta della composizione e il flag di
progettazione. Senza questa opzione, la cache EF standard basata sul tipo di
contesto può riutilizzare nello stesso processo il modello di una composizione
diversa.

Mantieni separati l'impronta, l'autorizzazione e la ricevuta di installazione
dell'app. La composizione del modello, i permessi e l'accesso ai tenant hanno
cicli di vita distinti. Ogni modifica alla composizione è una decisione di
distribuzione dell'host e va tenuta fuori dalle opzioni anonime delle singole query.

## Applicare le migrazioni sotto la responsabilità dell'host

L'host deve definire come trasformare le mappature in uno schema e mantenere
immutabili le migrazioni già applicate. Verifica lo storico previsto, genera
SQL con gli strumenti di migrazione del provider, sottoponilo a revisione e
distribuiscilo con l'identità del proprietario appropriato. Evita di eseguire DDL
con il ruolo di runtime dell'API o di creare un nuovo storico su un database
cliente già popolato.

Durante l'aggiornamento di un'applicazione, queste estensioni non adottano
automaticamente un assembly modificato se la release immutabile dell'app è la
stessa. Agli installer delle applicazioni spettano le verifiche di release,
versione e ricevuta di installazione. Tasselli non fornisce meccanismi per
aggirarle.

## Verificare la composizione prima della distribuzione

Prova due insiemi di moduli nello stesso processo, cambi di revisione e variante,
chiavi di progettazione e conflitti tra mappature. Usa il provider relazionale
effettivo per verificare commit, rollback e rilascio dei contesti. Per provare
che lo schema sia pronto e che i tenant siano isolati servono verifiche oltre a
quella della cache dei modelli.

Approfondisci con l'[API di Infrastructure](/tasselli-dotnet/0.41.0/en/api.tasselli.infrastructure),
i [confini della cache](/tasselli-dotnet/0.41.0/en/caching) e le
[verifiche per i contributi](/tasselli-dotnet/0.41.0/en/authoring).
