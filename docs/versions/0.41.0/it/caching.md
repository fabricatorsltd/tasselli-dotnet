# Usare la cache senza indebolire le garanzie sui dati

La cache migliora le prestazioni. Il database resta la fonte autorevole per
saldi, consumo delle quote, permessi e licenze.

## Definire un ambito attendibile

CacheScope combina gli identificatori di tenant, azienda e app, applica
l'escape e delimita esplicitamente ogni segmento. Ricava gli identificatori
dal contesto autorizzato del server. Usa una chiave di risorsa specifica per
l'applicazione e aggiorna la revisione quando cambia la rappresentazione in
cache. Evita che gli utenti possano controllare le ricerche in altri ambiti.

## Scegliere l'adattatore

Tasselli.Caching.FusionCache implementa ICacheService senza dipendere da EF.
Tasselli.Infrastructure conserva la facciata esistente per compatibilità.
Le nuove applicazioni che usano soltanto la cache dovrebbero referenziare
l'adattatore separato.

La registrazione predefinita è locale al processo. Per più repliche, scegli
esplicitamente uno store e un backplane distribuiti e una strategia di
serializzazione e invalidazione. Decidi quali letture tollerano dati non
aggiornati e quali devono consultare direttamente la fonte autorevole.

### Scegliere che cosa esce dal processo

Con una cache distribuita sulla FusionCache dell'host, ogni valore di `ICacheService` ci
finisce dentro. Dai a `AddTasselliCache` una regola per inviare solo ciò che indichi:

```csharp
HashSet<Type> shared = [typeof(MenuDto), typeof(MailTemplateContent)];
builder.Services.AddTasselliCache((key, type) => shared.Contains(type));
```

Tutto il resto rimane nella memoria dell'istanza che lo ha caricato, e non viene né letto
dalla cache distribuita né scritto lì. La regola vede la chiave e il tipo della chiamata:
`SetAsync<object>` chiede per `object`. Preferisci il tipo, perché un prefisso della chiave
è facile da sbagliare: `user:1` può essere una persona con un hash della password e
`user:search:a` un elenco pubblico. Rispondi sempre allo stesso modo per la stessa chiave e
lo stesso tipo, e usa un solo tipo per una chiave.

Per un valore che resta in memoria:

- una scrittura o una rimozione dice alle altre istanze di scartare la loro copia, tramite
  il backplane se c'è. Quel messaggio porta la chiave, quindi non mettere dati personali
  nelle chiavi;
- una scrittura elimina anche ciò che la cache distribuita conserva ancora sotto quella
  chiave, come un valore precedente alla regola, così nessuno lo rilegge. Aspetta
  quell'eliminazione, entro i timeout dell'host;
- un caricamento con `GetOrSetAsync` non dice loro nulla, perché nulla è cambiato.

La registrazione lancia un'eccezione quando c'è già un altro `ICacheService` o un'altra
regola, perché la regola non si applicherebbe.

`RemoveAsync` aspetta l'eliminazione distribuita, entro i timeout dell'host, anche quando
l'host lascia eseguire le operazioni distribuite in background. Per svuotare la cache di
ogni istanza, chiama `ClearAsync` sulla `IFusionCache` dell'host. FusionCache non può
elencare le chiavi: elenca quelle dei tuoi store in memoria e distribuiti.

## Tenere fuori dalla cache lo stato del contesto di esecuzione

Escludi dalle voci condivise il contesto del tenant per la singola richiesta,
i contesti EF, le credenziali e i contesti di rendering. I template Scriban
compilati richiedono una valutazione prima di essere distribuiti tra processi.
Scegli DTO espliciti e invalida le voci interessate da modifiche di dominio
dopo il commit della transazione.

Verifica l'isolamento usando gli stessi nomi di risorsa in ambiti con tenant,
aziende e app diversi. Verifica invalidazione e gestione degli errori
nell'ambiente di distribuzione scelto.

## Cache predefinite per metadati e template

`AddTasselliHandlers` e `AddEndpoints` memorizzano in cache risultati di
scoperta immutabili per ogni assembly esplicitamente approvato. Le chiavi con
riferimenti deboli consentono lo scaricamento degli assembly che lo supportano.
La cache riguarda solo la scoperta da assembly selezionati ed esclude istanze
di servizi e decisioni di autorizzazione. L'ordine dei moduli viene fissato
una volta per ogni service provider composto con `AddModules`. Le modifiche
all'attivazione richiedono un nuovo host.
EF mantiene una propria cache dei modelli. Se l'insieme dei moduli varia
all'interno dello stesso processo, l'host deve includerlo nella chiave della
cache dei modelli EF.

`AddTasselliTemplates()` abilita una cache privata locale al processo per
la sintassi Scriban analizzata, con 128 voci, durata di 30 minuti e protezione
locale contro rigenerazioni concorrenti. Le chiavi sono hash del contenuto
esatto del sorgente, quindi i contenuti modificati vengono analizzati subito.
La cache esclude gli errori di parsing. Ogni rendering crea un nuovo contesto,
un nuovo oggetto dati e un nuovo writer di output, mantenendo l'escape, la
cancellazione e i limiti di risorse esistenti. La cache esclude anche il
risultato del rendering e i dati dei destinatari. Sorgenti identici possono
condividere la sintassi tra tenant perché l'AST è privo di stato del tenant.

```csharp
services.AddTasselliTemplates(options =>
{
    options.MaximumEntries = 256;
    options.Duration = TimeSpan.FromMinutes(15);
    // Set Enabled = false to disable parsed-template reuse.
});
```

I valori ammessi vanno da 1 a 4096 voci e da 1 secondo a 1 giorno. Gli alberi
sintattici restano nel processo di rendering, indipendenti dall'`IFusionCache`
condivisa dall'host, dalla cache distribuita e dal backplane. Il rilascio del
renderer libera la cache privata. `ScribanTemplateRenderer.CacheStatistics`
espone soltanto il conteggio delle analisi e delle voci, senza testo sorgente,
chiavi della cache o dati di input. Sono snapshot diagnostici. La fatturazione
e la misurazione esatta del tasso di hit richiedono dati diversi.

Evita cache trasparenti per la convalida delle sessioni, la revoca delle
credenziali, le decisioni su appartenenze e licenze, il consumo di quote, i
saldi e l'autorizzazione delle scritture. Per le query di prodotto definisci
regole esplicite di aggiornamento e invalidazione dopo il commit. L'adattatore
generico FusionCache è facoltativo per questi modelli di lettura. L'esecuzione
unica tra processi e la coerenza transazionale richiedono meccanismi aggiuntivi.

Prosegui con [l'esempio eseguibile](/tasselli-dotnet/0.41.0/en/getting-started)
o con l'[API dell'adattatore FusionCache](/tasselli-dotnet/0.41.0/en/api.tasselli.caching.fusioncache).

## Guide di integrazione correlate

Per i modelli EF variabili, consulta la
[composizione della persistenza](/tasselli-dotnet/0.41.0/en/module-persistence).
Per valori già localizzati, differenzia la cache in base alle
[preferenze di presentazione effettive](/tasselli-dotnet/0.41.0/en/presentation-localization).
