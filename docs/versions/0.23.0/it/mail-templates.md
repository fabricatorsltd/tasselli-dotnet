# Salvare template di posta localizzati

Conserva i template della posta transazionale nel database, una riga per app,
chiave e locale, e trasformali in `OutgoingMail` tramite l'`ITemplateRenderer`
esistente. Foundation gestisce l'allowlist dei locale, la catena di fallback e la
revisione; il prodotto gestisce il testo dei template, chi può modificarli e
quando viene inviata la posta. Disponibile dalla
**0.22.0**.

## Registrare i template e lo store

Referenzia `Fabricators.Templating.Scriban` e `Fabricators.Infrastructure`:

```csharp
services.AddFoundationMailTemplates(options =>
{
    options.Locales.Add("en");
    options.Locales.Add("it");
    options.Locales.Add("it-CH");
    options.DefaultLocale = "en";
});
services.AddFoundationMailTemplateStore<AppDbContext>();
```

`AddFoundationMailTemplates` registra anche il renderer Scriban con i limiti
predefiniti. L'avvio fallisce se l'allowlist è vuota, contiene tag non validi o
duplicati senza distinzione tra maiuscole e minuscole, oppure non contiene il
locale predefinito. Va chiamato una sola volta: dalla **0.23.0** una seconda
chiamata lancia `InvalidOperationException` prima di registrare qualsiasi cosa,
invece di eseguire entrambe le callback di configurazione. Lo store usa
l'`IDbContextFactory<AppDbContext>` dell'host.
Applica il mapping e genera la migrazione con il tuo tooling EF; Foundation non
distribuisce migrazioni:

```csharp
modelBuilder.ApplyConfiguration(new MailTemplateConfiguration("mail"));
```

La tabella `mail_templates` ha come chiave `AppId`, `Key` e `Locale` e contiene
i sorgenti di oggetto, testo e HTML facoltativo, la modalità di escape HTML, la
revisione e l'ultimo aggiornamento in tick UTC.

## Distribuire i template con l'applicazione

Disponibile dalla **0.23.0**. I template di cui è responsabile il prodotto, come
la posta di sistema, possono essere distribuiti come file JSON dentro
l'applicazione invece che come righe modificate da una persona. Scrivi un file
per app e locale:

```json
{
  "format": 1,
  "appId": "app",
  "locale": "it",
  "templates": [
    {
      "key": "password-reset",
      "subject": "Reimposta la password, {{ Name }}",
      "text": "Apri {{ Link }}",
      "html": "<p>Apri <a href=\"{{ Link }}\">il link</a></p>",
      "htmlKind": "Html"
    }
  ]
}
```

- `format` deve valere `1`. `appId`, `locale`, `templates` e, per ogni voce,
  `key`, `subject` e `text` sono obbligatori; `html` e `htmlKind` sono
  facoltativi. `htmlKind` vale `Html` (predefinito) o `HtmlExplicitEscaping`.
- Non esiste un campo di revisione: ogni revisione viene calcolata con
  `ComputeRevision()`, come per le righe salvate.
- Vengono rifiutati proprietà sconosciute o duplicate, commenti, virgole finali,
  annidamenti oltre 8 livelli, identificatori o tag non validi e contenuti fuori
  dai [limiti](/dotnet-foundation/0.23.0/en/mail-templates#bounds). La stessa terna (app, chiave, locale)
  può comparire una sola volta in tutti i file; i locale sono confrontati senza
  distinzione tra maiuscole e minuscole.

Carica i file con `PackagedMailTemplates`, dalle risorse incorporate o da
qualsiasi `IFileProvider`. Il caricamento legge e convalida ogni file, quindi un
contenuto non valido lancia `InvalidDataException` mentre l'host registra i
servizi; anche nessun file trovato lancia un'eccezione, così un prefisso
sbagliato non avvia un host senza template:

```csharp
// <EmbeddedResource Include="MailTemplates/*.json" /> in the project file.
PackagedMailTemplates packaged = PackagedMailTemplates.FromAssembly(
    typeof(Program).Assembly,
    "MyApp.MailTemplates."
);
// Or: PackagedMailTemplates.FromFileProvider(
//     builder.Environment.ContentRootFileProvider, "MailTemplates");
```

`FromAssembly` legge le risorse il cui nome inizia con il prefisso e termina con
`.json`; `FromFileProvider` legge i file `.json` direttamente nella cartella. Il
locale viene dal contenuto del file, non dal nome, e deve usare la forma
dell'allowlist: le righe sono confrontate sul locale esatto, quindi un file con
`IT` non viene mai servito per un `it` in allowlist. Chiama i file incorporati
`{locale}.json`, per esempio `it.json`: MSBuild sposta una risorsa con un nome
come `app.it.json` in un assembly satellite, dove `FromAssembly` non cerca, a
meno che l'elemento non imposti `WithCulture="false"`.

### Servirli in sola lettura

```csharp
services.AddFoundationMailTemplates(options => { /* allowlist */ });
services.AddFoundationPackagedMailTemplateStore(packaged);
```

`PackagedMailTemplateStore` è un `IMailTemplateStore` senza database: le letture
accettano da 1 a 16 locale, come nello store EF, e confrontano app, chiave e
locale nella loro forma esatta. `SaveAsync` e `DeleteAsync` lanciano
`NotSupportedException`. Le righe riportano la revisione calcolata e `UpdatedAt`
impostato all'epoca Unix. Registra un solo store:
`AddFoundationPackagedMailTemplateStore` lancia un'eccezione se è già registrato
un `IMailTemplateStore`, quindi chiamarlo dopo `AddFoundationMailTemplateStore`
fallisce all'avvio. L'ordine inverso non fallisce:
`AddFoundationMailTemplateStore` usa `TryAdd` e mantiene in silenzio lo store
distribuito. Un locale distribuito che non è in allowlist non viene
mai servito.

### Popolarli nel database

Per servire i template distribuiti da `mail_templates` tramite lo store EF,
sincronizza il pacchetto, per esempio in un passo di avvio o di deploy:

```csharp
var store = new EfMailTemplateStore<AppDbContext>(dbContextFactory);
MailTemplateSyncResult result = await store.SyncAsync(
    packaged,
    MailTemplateSyncMode.InsertMissing,
    timeProvider.GetUtcNow(),
    cancellationToken
);
```

`SyncAsync` sincronizza per (app, chiave, locale) senza SQL scritto a mano:
legge le revisioni salvate una volta per app e per blocco di 64 chiavi
distribuite, aggiunge le righe mancanti con un solo `SaveChanges` e poi, con
`MailTemplateSyncMode.ReplaceChanged`, sostituisce ogni riga con revisione
diversa tramite un aggiornamento condizionale. `InsertMissing` aggiunge solo le
righe mancanti e mantiene ogni riga salvata, quindi le modifiche fatte tramite
`SaveAsync` sopravvivono a ogni deploy. `ReplaceChanged` sostituisce anche le
righe modificate tramite `SaveAsync`, anche se il pacchetto non è cambiato;
usalo solo quando il pacchetto è il proprietario di quelle chiavi. Una
sostituzione avviene solo se la riga ha ancora la revisione letta dalla
sincronizzazione: una riga modificata o eliminata nel frattempo da una scrittura
concorrente viene saltata e conteggiata in `Conflicted`. Una riga che una
sincronizzazione concorrente ha già portato alla revisione distribuita conta
come `Unchanged`. Le righe assenti dal pacchetto vengono mantenute. Eseguirlo di
nuovo con lo stesso pacchetto non cambia nulla. Se una scrittura concorrente
inserisce prima una delle righe mancanti, `SyncAsync` rilegge una volta.

## Scegliere il locale

`MailTemplateLocales.Chain(requested)` costruisce una catena di fallback
esplicita: il tag richiesto, poi ogni genitore ottenuto togliendo l'ultimo
sottotag, poi il locale predefinito. Vengono mantenuti solo i valori in
allowlist, con le maiuscole configurate. Con la configurazione sopra:

| Richiesto | Catena |
| --- | --- |
| `it-CH` o `IT-ch` | `it-CH`, `it`, `en` |
| `it-IT` | `it`, `en` |
| `fr-FR`, `xx`, vuoto o malformato | `en` |

Il locale richiesto può arrivare da un header del client, ma non amplia mai
quello che viene chiesto allo store: ogni ricerca legge solo locale in
allowlist, al massimo quanti sono gli elementi della catena, con una sola query.
I tag sono controllati con un pattern limitato; il servizio non chiama
`CultureInfo` su input del client.

## Generare una mail

```csharp
LocalizedMail mail = await templates.RenderAsync(
    "app",
    "password-reset",
    requestLocale,
    JsonSerializer.SerializeToElement(new { Name = user.DisplayName, Link = link }),
    cancellationToken
);
await transport.SubmitAsync(
    mail.ToOutgoingMail(messageId, "noreply@app.example", [user.Email])
);
```

- Oggetto e corpo di testo vengono generati come `TemplateOutputKind.Text`. Un
  oggetto generato vuoto, più lungo di 998 caratteri o con un carattere di
  controllo, di formato o separatore, come un a capo o un override
  bidirezionale, viene rifiutato.
- Il corpo HTML viene generato con l'`HtmlKind` della riga: `Html` applica
  l'escape ai valori, mentre `HtmlExplicitEscaping` lascia l'escape alle
  chiamate `html.escape` del template.
- `LocalizedMail` riporta `Locale` e `Revision` risolti per l'audit.
- `ResolveAsync` restituisce il `MailTemplate` risolto senza generarlo, per chi
  divide i riepiloghi con `TemplateBatchComposer`.

## Referenziare immagini inline

I template possono referenziare immagini con URL `cid:`. Passa le immagini quando
costruisci il messaggio:

```csharp
OutgoingMail outgoing = mail.ToOutgoingMail(
    messageId,
    from,
    [recipient],
    [new MailInlineImage("logo", "image/png", logoBytes)]
);
```

I trasporti convalidano le immagini e richiedono che ognuna sia referenziata dal
corpo HTML. Le immagini non vengono salvate nella riga del template.

## Modificare template e revisioni

`IMailTemplateStore.SaveAsync` crea o sostituisce una riga e ne imposta la
revisione a partire dal contenuto: `MailTemplateContent.ComputeRevision()` è uno
SHA-256 dei sorgenti di oggetto, testo e HTML e della modalità HTML. Ogni
modifica cambia quindi la revisione e le migrazioni di seed possono calcolare lo
stesso valore. Passa la revisione letta come `expectedRevision` per rifiutare
modifiche concorrenti; in caso di conflitto viene restituito `null`. Salva
tramite `LocalizedMailTemplates.SaveAsync`, che usa la forma del locale presente
nell'allowlist e rifiuta gli altri; lo store da solo accetta qualsiasi tag ben
formato, e una riga con un locale fuori dall'allowlist non viene mai servita.

Non esiste una cache di ricerca dei template. Ogni generazione esegue una query
indicizzata e la cache di parsing di Scriban usa come chiave uno SHA-256 di ogni
sorgente, quindi una riga modificata o appena aggiunta vale dalla generazione
successiva su ogni istanza. Aggiungi una tua cache solo se la chiave è la riga
risolta (app, chiave, locale risolto e revisione), mai il locale richiesto.

## Limiti

| Campo | Limite |
| --- | --- |
| `AppId`, `Key` | Identificatori minuscoli, al massimo 128 caratteri |
| `Locale` | Tag in stile BCP 47, al massimo 35 caratteri |
| Allowlist | Da 1 a 64 locale |
| Sorgente dell'oggetto | 2000 caratteri |
| Sorgenti di testo e HTML | 65.536 caratteri ciascuno |
| File distribuiti | Da 1 a 64 in totale, ciascuno al massimo 4 MiB con da 1 a 256 template |

La generazione mantiene i limiti di sorgente, modello e output del renderer.

## Migrare una tabella di template esistente

Un host esistente può salvare righe `LegacyMailTemplate` con chiave `Key` e
`Locale`, un solo corpo, un flag `IsHtml` e una `Version` aggiornata a mano. Per
passare a questa API:

1. Configura l'allowlist con i locale serviti dall'host e un locale predefinito,
   così resta il fallback canonico attuale. Continua a leggere l'header `x-locale` in
   `RequestLocale`, ma passa il primo segmento senza modificarlo: ora la catena
   gestisce il fallback della regione e il controllo dell'allowlist.
2. Applica `MailTemplateConfiguration("mail")` e aggiungi una migrazione che crea
   `mail_templates` accanto a `LegacyMailTemplates`.
3. Popola le nuove righe dai dati di seed legacy con app ID `app`, le stesse
   chiavi e gli stessi locale, la colonna legacy dell'oggetto come `SubjectSource` e
   la colonna legacy del corpo come `HtmlSource` con `HtmlKind = HtmlExplicitEscaping`,
   perché i corpi salvati chiamano già `html.escape`. Calcola ogni revisione con
   `ComputeRevision()` quando generi il seed. `Id`, `Version` e `CreatedAt`
   vengono eliminati.
4. `OutgoingMail` richiede una parte di testo. Scrivi un `TextSource` in testo
   semplice per ogni template; nel frattempo un `TextSource` vuoto invia una
   parte di testo vuota.
5. Nel renderer dei template dell'host sostituisci il `FindAsync` legacy con
   `LocalizedMailTemplates.ResolveAsync("app", key, locale)` e genera con
   `RenderAsync`. `RenderPartsAsync` continua a usare `TemplateBatchComposer` su
   `Content.HtmlSource` e `Content.HtmlKind` risolti.
6. Elimina la cache dei template compilati basata su `Version`; la cache di
   parsing segue già il contenuto. Rimuovi `LegacyMailTemplates` in una release
   successiva, quando nessuno la legge più.

## Provider supportati

Lo store usa solo operazioni EF indipendenti dal provider: il filtro sui locale è
una disgiunzione di parametri semplici, non un parametro di collezione o JSON, e
un conflitto in inserimento viene rilevato rileggendo la riga dopo una
`DbUpdateException`, non tramite un codice di errore del provider. Foundation
esegue lo store su SQLite e PostgreSQL; `SyncAsync` viene eseguito su SQLite.
Per SQL Server verifica la DDL generata, l'SQL inviato da ogni operazione dello
store e la lettura e l'inserimento inviati da `SyncAsync`, senza un server
attivo; esegui i tuoi test di
integrazione sul tuo SQL Server prima del rilascio.

Avanti: [configurazione della posta](/dotnet-foundation/0.23.0/en/mail-setup) e
[localizzazione della presentazione](/dotnet-foundation/0.23.0/en/presentation-localization).
