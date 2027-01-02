# Salvare template di posta localizzati

Conserva i template della posta transazionale nel database, una riga per app,
chiave e locale, e trasformali in `OutgoingMail` tramite l'`ITemplateRenderer`
esistente. Tasselli gestisce l'allowlist dei locale, la catena di fallback e la
revisione; il prodotto gestisce il testo dei template, chi può modificarli e
quando viene inviata la posta.

## Registrare i template e lo store

Referenzia `Tasselli.Templating.Scriban` e `Tasselli.Infrastructure`:

```csharp
services.AddTasselliMailTemplates(options =>
{
    options.Locales.Add("en");
    options.Locales.Add("it");
    options.Locales.Add("it-CH");
    options.DefaultLocale = "en";
});
services.AddTasselliMailTemplateStore<AppDbContext>();
```

`AddTasselliMailTemplates` registra anche il renderer Scriban con i limiti
predefiniti. L'avvio fallisce se l'allowlist è vuota, contiene tag non validi o
duplicati senza distinzione tra maiuscole e minuscole, oppure non contiene il
locale predefinito. Va chiamato una sola volta: una seconda
chiamata lancia `InvalidOperationException` prima di registrare qualsiasi cosa,
invece di eseguire entrambe le callback di configurazione. Lo store usa
l'`IDbContextFactory<AppDbContext>` dell'host.
Applica il mapping e genera la migrazione con il tuo tooling EF; Tasselli non
distribuisce migrazioni:

```csharp
modelBuilder.ApplyConfiguration(new MailTemplateConfiguration("mail"));
```

La tabella `mail_templates` ha come chiave `AppId`, `Key` e `Locale` e contiene
i sorgenti di oggetto, testo e HTML facoltativo, la modalità di escape HTML, la
revisione e l'ultimo aggiornamento in tick UTC.

## Distribuire i template con l'applicazione

I template di cui è responsabile il prodotto, come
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
  `key` e `subject` sono obbligatori; `text`, `html`, `htmlKind` e
  `layout` sono facoltativi. Ogni voce richiede `text`, `html` o
  entrambi. `htmlKind` vale `Html` (predefinito) o `HtmlExplicitEscaping`.
- Non esiste un campo di revisione: ogni revisione viene calcolata con
  `ComputeRevision()`, come per le righe salvate.
- Vengono rifiutati proprietà sconosciute o duplicate, commenti, virgole finali,
  annidamenti oltre 8 livelli, identificatori o tag non validi e contenuti fuori
  dai [limiti](/tasselli-dotnet/0.41.0/en/mail-templates#bounds). La stessa terna (app, chiave, locale)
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

Un host modulare può tenere i template di ogni modulo nel suo assembly e
combinare i pacchetti prima di registrarli. `Combine` genera
`InvalidDataException` quando la stessa terna (app, chiave, locale) compare in
più di un pacchetto, confrontando i locale senza distinguere maiuscole e
minuscole:

```csharp
PackagedMailTemplates packaged = PackagedMailTemplates.Combine(
    PackagedMailTemplates.FromAssembly(typeof(IdentityModule).Assembly, "MyApp.Identity.MailTemplates."),
    PackagedMailTemplates.FromAssembly(typeof(BillingModule).Assembly, "MyApp.Billing.MailTemplates.")
);
```

### Servirli in sola lettura

```csharp
services.AddTasselliMailTemplates(options => { /* allowlist */ });
services.AddTasselliPackagedMailTemplateStore(packaged);
```

`PackagedMailTemplateStore` è un `IMailTemplateStore` senza database: le letture
accettano da 1 a 16 locale, come nello store EF, e confrontano app, chiave e
locale nella loro forma esatta. `SaveAsync` e `DeleteAsync` lanciano
`NotSupportedException`. Le righe riportano la revisione calcolata e `UpdatedAt`
impostato all'epoca Unix. Registra un solo store:
`AddTasselliPackagedMailTemplateStore` lancia un'eccezione se è già registrato
un `IMailTemplateStore`, quindi chiamarlo dopo `AddTasselliMailTemplateStore`
fallisce all'avvio. L'ordine inverso non fallisce:
`AddTasselliMailTemplateStore` usa `TryAdd` e mantiene in silenzio lo store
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

- Oggetto e corpo di testo vengono generati come `TemplateOutputKind.Text`.
  Nell'oggetto generato ogni sequenza di caratteri di controllo, di formato e
  separatori di riga o di paragrafo, come un a capo, un override bidirezionale o un
  unificatore invisibile in un nome, diventa uno spazio, quindi l'oggetto è sempre
  una sola riga. Una emoji composta da più emoji si vede scomposta. Un oggetto più
  lungo di 500 caratteri viene tagliato lì, e uno vuoto viene rifiutato.
- Il corpo HTML viene generato con l'`HtmlKind` della riga: `Html` applica
  l'escape ai valori, mentre `HtmlExplicitEscaping` lascia l'escape alle
  chiamate `html.escape` del template. `Html` applica l'escape anche ai caratteri `&`,
  `<`, `>`, `"` e `'` nei nomi dei campi, per un template che li stampa; un campo si
  trova ancora con il suo nome. Lì non aggiungere `html.escape` a un nome, e
  confronta un nome nella sua forma con l'escape, come `"R&amp;D"`.
- L'escape non controlla dove porta un link. Costruisci ogni link nella tua
  applicazione, o controlla che un indirizzo scritto da una persona inizi con
  `https://`, prima di metterlo nei dati.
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

## Avvolgere la mail in un layout

Un template può indicare con `LayoutKey` una riga
di layout della stessa app. La generazione avviene allora in due passaggi: prima
il template, poi il layout intorno a esso.

```csharp
await templates.SaveAsync(
    "app",
    "frame",
    "en",
    new MailTemplateContent(
        "[App] {{ subject }}",
        null,
        "<div data-mail-text=\"skip\">{{ html.escape subject }}</div><main>{{ body }}</main>"
    )
    {
        HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
    },
    null,
    now
);
await templates.SaveAsync(
    "app",
    "password-reset",
    "en",
    new MailTemplateContent(
        "Reset your password",
        null,
        "<p>Open <a href=\"{{ Link }}\">the link</a></p>"
    )
    {
        LayoutKey = "frame",
    },
    null,
    now
);
```

- Il layout viene generato con `subject`, `text`, `body` e `data`. `body` è
  l'HTML generato dal template e `data` è il modello originale. Lo slot HTML si
  chiama `body` perché `html` è la funzione di escape nei template
  `HtmlExplicitEscaping`.
- Solo `body` può essere stampato senza escape nell'HTML del layout, perché è
  già HTML con escape. `subject`, `text` e ogni valore `data.*` sono testo
  semplice e devono passare da `html.escape`, altrimenti un oggetto come
  `<img onerror=...>` diventa markup.
- Il layout viene risolto tramite la catena dei locale a partire dal locale
  risolto del template, quindi un template italiano usa un layout italiano se
  esiste e altrimenti quello predefinito.
- La riga di layout deve usare `HtmlExplicitEscaping` e non deve indicare un
  proprio layout; altrimenti la generazione genera `InvalidOperationException`.
  Un layout mancante genera `MailTemplateNotFoundException`.
- `LocalizedMail.LayoutKey` e `LayoutRevision` registrano il layout usato.
- `ApplyLayoutAsync(content, appId, layoutKey, data)` avvolge parti generate da
  te, come ogni parte di `TemplateBatchComposer`.
- Le immagini fisse di un layout, come un logo, arrivano da un
  `IMailLayoutImages` registrato dall'host. Il renderer predefinito
  dell'outbox allega solo quelle che l'HTML finale referenzia con `cid:`; un id
  di immagine usato anche da un'immagine dell'elemento è un errore.

## Ricavare il testo dall'HTML

Un template o un layout con HTML può lasciare
`TextSource` a null. Il testo viene allora ricavato dall'HTML generato tramite
`IMailTextDeriver`; `HtmlMailTextDeriver` è registrato da
`AddTasselliMail`, `AddTasselliConnectedMail`,
`AddTasselliGraphSystemMail` e `AddTasselliGoogleSystemMail`.
`LocalizedMailTemplates` senza un deriver genera un'eccezione quando incontra
un `TextSource` null.

- Vengono saltati gli elementi `head`, `style`, `script`, `title` e `template`,
  gli elementi con l'attributo `hidden` o con `display:none` inline e ogni
  elemento marcato `data-mail-text="skip"`, come un preheader o il link del logo.
- Un link diventa `etichetta (url)` per un URL `http` o `https` diverso dalla
  sua etichetta. I link `mailto:`, `cid:` e `#` mantengono solo l'etichetta, e
  un link che contiene solo immagini viene eliminato.
- Gli elementi di blocco e `br` iniziano nuove righe, le voci di elenco iniziano
  con `- `, le entità vengono decodificate, gli spazi vengono compressi e resta
  al massimo una riga vuota.
- Un input oltre 1.048.576 caratteri genera `TemplateLimitException`.

Senza layout, il testo di un template viene dal suo HTML. Con un layout, il
testo del template è il suo `TextSource` generato o il testo ricavato dal suo
HTML, e il testo finale è il `TextSource` del layout generato con `text`, oppure
il testo ricavato dall'HTML finale.

## Modificare template e revisioni

`IMailTemplateStore.SaveAsync` crea o sostituisce una riga e ne imposta la
revisione a partire dal contenuto: `MailTemplateContent.ComputeRevision()` è uno
SHA-256 dei sorgenti di oggetto, testo e HTML, della modalità HTML e della
chiave di layout. Ogni modifica cambia quindi la revisione e le migrazioni di
seed possono calcolare lo stesso valore. Un contenuto senza layout e con un
sorgente di testo mantiene la revisione che aveva, anche quando aggiungi layout, quindi le
revisioni salvate restano valide. Passa la revisione letta come `expectedRevision` per rifiutare
modifiche concorrenti; in caso di conflitto viene restituito `null`. Salva
tramite `LocalizedMailTemplates.SaveAsync`, che usa la forma del locale presente
nell'allowlist e rifiuta gli altri; lo store da solo accetta qualsiasi tag ben
formato, e una riga con un locale fuori dall'allowlist non viene mai servita.

Ogni generazione chiede al database quali righe e revisioni esistono, con una
query indicizzata, quindi una riga modificata o appena aggiunta vale dalla
generazione successiva su ogni istanza. Quando l'host registra un
`ICacheService`, per esempio con `AddTasselliCache`, i sorgenti arrivano da lì:
la chiave di una voce è la sua revisione, che è un hash dei sorgenti, quindi la
voce non diventa mai obsoleta e non va invalidata. La prima generazione di una
revisione esegue una seconda query per riempire la cache. Una cache che fallisce,
o che restituisce un contenuto diverso dalla sua revisione, costa una lettura del
database; una che non risponde costa fino a un quarto di secondo in più. Una riga
la cui revisione salvata non è il `ComputeRevision()` del suo contenuto non viene
messa in cache. Se modifichi i sorgenti con il tuo SQL, imposta anche la nuova
revisione: con quella vecchia, una copia in cache del vecchio testo viene inviata
fino alla scadenza. Con una
[regola su ciò che lascia il processo](/tasselli-dotnet/0.41.0/en/caching#choose-what-leaves-the-process), indica
`MailTemplateContent` nella regola per condividere i sorgenti.

```csharp
builder.Services.AddTasselliMailTemplateStore<AppDbContext>(options =>
{
    options.CacheDuration = TimeSpan.FromHours(6); // default 1 hour
    // options.Cache = false; reads the whole rows on every render
});
```

Anche la cache di parsing di Scriban usa come chiave uno SHA-256 di ogni
sorgente.

### Chi può modificare un template

Un template decide dove va ogni valore del suo modello, quindi chi lo modifica
maneggia quei valori. Affida ogni chiave di template alle persone a cui affideresti il
suo modello:

| Template | Chi lo modifica |
| --- | --- |
| Reimpostazione della password, link di accesso, conferma, invito, codice monouso | Solo chi gestisce l'host. Distribuiscili con l'applicazione |
| Testi senza segreti nel modello, come una newsletter o l'avviso di un ordine | Un cliente può modificarli, per la propria posta |
| Un layout | Le persone a cui affidi ogni template che lo indica: riceve l'intero modello come `data` |

- **Controlla la chiave sul server a ogni salvataggio.** Tieni un elenco delle chiavi
  che un cliente può modificare, rifiuta tutte le altre e controlla anche la
  `LayoutKey`. Le varianti seguono la stessa regola: il tuo `IMailTemplateVariants`
  restituisce il testo di un cliente solo per quelle chiavi.
- **Offri le parole al posto del template.** Per lasciare che un cliente cambi il tono
  di un messaggio che contiene un link, il template resta tuo e il suo saluto o la sua
  firma arrivano come valore del modello. `Html` gli applica l'escape; con
  `HtmlExplicitEscaping` stampalo con `html.escape`, altrimenti il suo testo diventa
  markup.
- **I limiti del renderer non giudicano un testo.** Limitano l'output, i cicli e ciò
  che un template può raggiungere, non quanto dura né che cosa fa con il suo modello.
- **Dai a ogni cliente una variante sua da modificare.** Nell'outbox la posta di una
  variante lenta [attende](/tasselli-dotnet/0.41.0/en/background-work#what-the-dispatcher-does), e quella degli
  altri prosegue. Un testo lento condiviso tra i clienti non viene bloccato: ogni suo
  elemento fa attendere la posta che lo segue, fino a 30 secondi.

Mostra un'anteprima prima di salvare. Genera il testo con dati di esempio fissi, mai
con i dati di una persona reale o con un link funzionante, e mostra l'HTML in un frame
senza script e senza accesso alla tua pagina:

```csharp
using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
limit.CancelAfter(TimeSpan.FromSeconds(5));
LocalizedMail preview = await Task
    .Run(() => templates.RenderAsync(edited, SampleData, limit.Token), limit.Token)
    .WaitAsync(limit.Token);
```

Il token limita il tempo: un template ancora in esecuzione si ferma al suo passo
successivo. Un singolo passo, come la ricerca in un testo molto lungo, può durare ancora
qualche secondo, e fino ad allora la chiamata terrebbe ferma la tua richiesta. `Task.Run` con `WaitAsync` chiude la richiesta in tempo
e lascia finire quel passo in background, quindi limita anche quante anteprime può
avviare una persona.

```html
<iframe sandbox srcdoc="(the encoded HtmlBody)"></iframe>
```

## Varianti

Un host può volere parole diverse per la stessa mail, per tema, canale di
vendita, tipo di cliente o qualsiasi altra cosa. Un `MailTemplateVariant` è un
valore dell'host, da 1 a 128 caratteri ASCII stampabili, che passi quando generi
la mail. Tasselli non lo interpreta: lo passa al tuo `IMailTemplateVariants` e
lo include nella chiave di cache. Sei tu a conservare i testi, a decidere chi
può modificarli e a gestire i conflitti tra le modifiche.

Registra la tua implementazione accanto ad `AddTasselliMailTemplates` e a
qualsiasi store, con `Tasselli.Infrastructure`:

```csharp
services.AddTasselliMailTemplateVariants<OwnTexts>();

public sealed class OwnTexts(IOwnTextTable table) : IMailTemplateVariants
{
    public async Task<IReadOnlyList<MailTemplate>> ReadAsync(
        string appId,
        string key,
        IReadOnlyList<string> locales,
        MailTemplateVariant variant,
        CancellationToken cancellationToken
    )
    {
        // database:theme or database:theme:version, as the host built it.
        string[] parts = variant.Value.Split(':');
        var rows = await table.ReadAsync(
            short.Parse(parts[0], CultureInfo.InvariantCulture),
            parts[1],
            appId,
            key,
            locales,
            cancellationToken
        );
        return
        [
            .. rows.Select(row =>
            {
                var content = new MailTemplateContent(row.Subject, row.Text, row.Html)
                {
                    LayoutKey = row.LayoutKey,
                };
                return new MailTemplate(
                    appId,
                    key,
                    row.Locale,
                    content,
                    content.ComputeRevision(),
                    row.UpdatedAt
                );
            }),
        ];
    }
}
```

`ReadAsync` restituisce i testi che il valore ha tra i locale richiesti, oppure
una lista vuota. Ricava dai suoi argomenti tutto ciò che sceglie un testo, mai
dall'utente o dal tenant corrente: l'outbox genera la mail senza di essi. Ogni
testo restituito deve avere l'app e la chiave richieste, uno dei locale, al
massimo una volta, un contenuto valido e una revisione da 1 a 64 caratteri.
Qualsiasi altra risposta fa fallire la generazione e non viene messa in cache.

Per ogni locale della catena di fallback viene prima il testo della variante e
poi quello comune: chi legge in italiano riceve il testo italiano comune prima
di quello inglese della variante. I layout seguono lo stesso ordine con la
stessa variante, quindi una variante può avere la propria cornice attorno a un
testo comune, oppure il proprio testo nella cornice comune. `ResolveAsync`,
entrambi i `RenderAsync` e `ApplyLayoutAsync` accettano la variante insieme a un
token di annullamento. Una chiamata senza variante non arriva mai al tuo codice.
Una chiamata con una variante e senza un `IMailTemplateVariants` registrato
lancia `InvalidOperationException`: le parole comuni sarebbero quelle
sbagliate.

### Che cosa mettere nel valore

Due generazioni con lo stesso valore possono ricevere gli stessi testi. Metti
nel valore tutto ciò che distingue i tuoi testi, compreso il database del tenant
quando l'host ne ha più di uno: altrimenti due tenant con lo stesso valore
condividono una voce di cache e uno riceve il testo dell'altro.

Con un `ICacheService`, la risposta di `ReadAsync`, anche quando è vuota, viene
messa in cache sotto un hash di variante, app, chiave e locale. Una cache che
fallisce o è lenta costa una chiamata al tuo codice, mentre un errore del tuo
codice fa sempre fallire la generazione.

Un valore con una versione mostra una modifica dalla generazione successiva,
perché la nuova versione è una nuova chiave di cache:

```csharp
LocalizedMail mail = await templates.RenderAsync(
    "app",
    "invoice",
    requestLocale,
    data,
    new MailTemplateVariant($"{databaseIndex}:{theme.Id}:{theme.TextVersion}"),
    cancellationToken
);
```

Senza la versione, come in `$"{databaseIndex}:{theme.Id}"`, una modifica può
impiegare fino a `CacheDuration`:

```csharp
services.AddTasselliMailTemplateVariants<OwnTexts>(options =>
{
    options.CacheDuration = TimeSpan.FromMinutes(5); // default 1 hour
    // options.Cache = false; calls ReadAsync on every render
});
```

### Varianti nell'outbox

Il renderer predefinito dell'outbox chiede la variante di un elemento a un
`IMailOutboxVariantResolver` facoltativo. `Context` è il valore che l'host ha
impostato quando ha accodato la mail:

```csharp
services.AddScoped<IMailOutboxVariantResolver, ItemTheme>();

public sealed class ItemTheme : IMailOutboxVariantResolver
{
    public MailTemplateVariant? Resolve(MailOutboxEntry entry) =>
        entry.Context is { } theme
            ? new($"{entry.DatabaseIndex ?? 0}:{theme}")
            : null;
}
```

Senza un resolver, o quando restituisce null, la mail viene generata con i testi
comuni. Lo stesso elemento deve dare la stessa variante su ogni nodo. Questo valore
non ha una versione, quindi un testo modificato può impiegare fino a
`CacheDuration`. Le anteprime vengono generate con lo stesso percorso dopo
l'invio, quindi mostrano le stesse parole, a meno che il testo non sia stato
modificato nel frattempo.

Un errore del tuo codice fa fallire la generazione. Nell'outbox, come per
qualsiasi generazione, il classificatore predefinito riprova solo dopo errori di
database, di timeout e di I/O; qualsiasi altra eccezione, compresa la mancanza
di un `IMailTemplateVariants`, fa fallire l'elemento.

## Limiti

| Campo | Limite |
| --- | --- |
| `AppId`, `Key` | Identificatori minuscoli, al massimo 128 caratteri |
| `Locale` | Tag in stile BCP 47, al massimo 35 caratteri |
| Allowlist | Da 1 a 64 locale |
| Valore della variante | Da 1 a 128 caratteri ASCII stampabili |
| Revisione di un testo di variante | Da 1 a 64 caratteri |
| Sorgente dell'oggetto | 2000 caratteri |
| Sorgenti di testo e HTML | 65.536 caratteri ciascuno |
| File distribuiti | Da 1 a 64 per pacchetto, ciascuno al massimo 4 MiB con da 1 a 256 template |
| Pacchetti combinati | Al massimo 16384 template in totale |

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
`DbUpdateException`, non tramite un codice di errore del provider. Tasselli
esegue lo store su SQLite, PostgreSQL e SQL Server 2022. `SyncAsync` viene
eseguito solo su SQLite: per SQL Server la lettura e l'inserimento che invia sono
controllati senza un server attivo, quindi provalo sul tuo prima del rilascio.

Avanti: [configurazione della posta](/tasselli-dotnet/0.41.0/en/mail-setup) e
[localizzazione della presentazione](/tasselli-dotnet/0.41.0/en/presentation-localization).
