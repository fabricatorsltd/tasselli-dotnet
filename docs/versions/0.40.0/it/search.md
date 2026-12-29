# Ricerca e memoria d'uso

Tasselli aggiunge due funzioni opt-in per le applicazioni gestionali. La
**ricerca** invia una query in parallelo ai provider che i moduli del tuo
prodotto registrano, interroga solo i provider che la persona può usare nello
scope corrente e unisce le risposte in un unico elenco ordinato. La **memoria
d'uso** conserva una riga aggregata per persona, scope ed elemento usato, con
un punteggio che decade nel tempo, così il tuo prodotto può mostrare "usati
spesso" e "recenti" dopo aver ricontrollato ogni elemento. Il tuo prodotto
scrive i provider, gli interpreti, il resolver e le schermate.

Un host che non registra nessuna delle due non vede nessun cambiamento: nessuna
tabella, nessuna route, nessun servizio e nessun servizio in background.

Questa guida segue l'ordine in cui la costruisci, a partire da
[come si compongono le parti](/tasselli-dotnet/0.40.0/en/search#how-it-fits-together), poi la
[ricerca](/tasselli-dotnet/0.40.0/en/search#register-search) e la
[memoria d'uso](/tasselli-dotnet/0.40.0/en/search#register-usage-memory). Finisce con le
[note di sicurezza](/tasselli-dotnet/0.40.0/en/search#security-notes) e il
[riferimento](/tasselli-dotnet/0.40.0/en/search#reference).

## Come si compongono le parti

| Termine | Significato |
| --- | --- |
| Scope | Il tenant, l'azienda e l'app in cui lavora la persona, dal tuo `IWorkScopeSource`. Non arriva mai dalla richiesta |
| Provider | La ricerca di un modulo sui propri dati, registrata con un id di catalogo, i permessi che richiede, i tipi di risultato che restituisce e un limite di tempo. Filtra le righe da sé e restituisce risultati con un punteggio da 0 a 1 |
| Disponibilità | Un callback opzionale che dice, per richiesta e scope, quali provider registrati partecipano. Un provider spento si comporta come se non fosse registrato |
| Interprete | Il tuo codice che riconosce un pattern nella query, come un numero di documento o un importo, e lo trasforma in un filtro tipizzato |
| Risultato | Un elemento ordinato della risposta unita: tipo, id, titolo, sottotitolo opzionale, un link relativo, il punteggio finale e un gruppo |
| Incompleto | Un provider che la persona può usare e che è scaduto, ha fallito o è stato saltato. Il suo id è elencato perché la pagina possa dire che mancano alcuni risultati |
| Voce d'uso | Una riga per persona, scope, tipo (`page`, `action` o `record`) e id opaco dell'elemento, con un punteggio decaduto. Non è un registro di eventi |
| Resolver | Il tuo callback che prende gli id salvati, scarta quelli che la persona non può più vedere e restituisce i dati da mostrare per gli altri |

| Pacchetto | Contiene |
| --- | --- |
| `Tasselli.Application` | I contratti, le opzioni, i codici di errore e gli helper in `Tasselli.Application.Search`, `Tasselli.Application.Usage` e `Tasselli.Application.Scoping`; nessuna dipendenza da ASP.NET o EF |
| `Tasselli.Infrastructure` | Il servizio di ricerca, il servizio d'uso, gli store d'uso EF e in memoria, lo sweep, lo store di cancellazione e i meter |
| `Tasselli.Search.AspNetCore` | `MapTasselliSearch` e `MapTasselliUsage`, e gli helper dei chiamanti |
| `Tasselli.Kernel` | `SearchUnavailableError` e `UsageUnavailableError`, gli errori 503 |

La ricerca richiede `AddTasselliAuthorization` e un
`IPermissionRequestBinder`; entrambe le funzioni richiedono un
`IWorkScopeSource`.

## Registrare la ricerca

```csharp
builder.Services.AddTasselliAuthorization(Permissions.All); // existing
builder.Services.AddScoped<IPermissionRequestBinder, AppPermissionBinder>(); // existing
builder.Services.AddSingleton<IWorkScopeSource, CompanyScope>();

builder.Services.AddTasselliSearch(options =>
{
    options.Deadline = TimeSpan.FromSeconds(2);
    options.Weights["orders"] = 1.2;
});
builder.Services.AddTasselliSearchProvider<OrderSearch>(
    new("orders", ["orders.read"], ["order"]) { Timeout = TimeSpan.FromMilliseconds(800) });
builder.Services.AddTasselliSearchProvider<CustomerSearch>(
    new("customers", ["customers.read"], ["customer"]));
builder.Services.AddScoped<ISearchProviderScopeInitializer, TenantScopeInitializer>();
builder.Services.AddScoped<ISearchProviderAvailability, ConnectorAvailability>(); // optional
builder.Services.AddTasselliSearchInterpreter<InvoiceNumberInterpreter>();

app.UseRateLimiter(); // after UseRouting, or the policy does not apply
app.MapTasselliSearch("/search", "app-user", "search"); // a policy partitioned per session
```

Il catalogo è chiuso: ogni provider è registrato all'avvio. L'avvio fallisce
quando un id di provider o di interprete non è di 1-64 caratteri `[a-z0-9.-]`
che inizia con una lettera o compare due volte, quando i provider sono più di
32 o gli interpreti più di 16, quando un descrittore non dichiara nessun
permesso, ne dichiara più di 8 o ne nomina uno che non è nel
`PermissionCatalog` (un errore di battitura nasconderebbe altrimenti un
provider a tutti senza alcun errore), quando manca `AddTasselliAuthorization`,
quando un descrittore non dichiara nessun tipo, più di 16 o uno non valido,
quando un timeout è fuori da 100 ms-15 s, quando un'opzione è fuori intervallo
o quando una chiave di `Weights` o `ProviderTimeouts` non è l'id di un
provider. Ogni provider richiede almeno un permesso. Un modulo che chiunque
nello scope può cercare dichiara un permesso che il tuo autorizzatore concede a
tutti, così la scelta è esplicita e il default resta chiuso.

`MapTasselliSearch` e `MapTasselliUsage` richiedono entrambe le policy con nome,
lanciano `ArgumentException` per un nome vuoto e `InvalidOperationException` per
un servizio mancante.

### La sorgente dello scope

```csharp
public interface IWorkScopeSource
{
    ValueTask<WorkScope?> ResolveAsync(ClaimsPrincipal user, CancellationToken ct);
}
```

Ricerca e uso condividono una sola porta: un elemento registrato sotto uno
scope non deve mai essere letto sotto un altro. I segmenti sono di 1-200
caratteri, non vuoti e senza caratteri di controllo. Uno scope nullo risponde
`Search.Forbidden` o `Usage.Forbidden` (403, mai 404: il Kit legge 404 come
"questo host non ha la ricerca").

### Scrivere un provider

Un provider cerca nelle proprie tabelle e filtra le righe a ciò che la persona
può vedere, nella query al database stessa e mai dopo:

```csharp
sealed class OrderSearch(AppDb db) : ISearchProvider
{
    public async Task<IReadOnlyList<SearchHit>> SearchAsync(
        SearchQuery query, CancellationToken ct)
    {
        if (query.Filters.OfType<SearchIdentifierFilter>()
                .FirstOrDefault(f => f.Kind == "order-number") is { } number)
        {
            return await Orders.Visible(db, query.Scope, query.Actor)
                .Where(o => o.Number == number.Value)
                .Select(o => new SearchHit("order", o.Id, o.Number, 1.0)
                    { Subtitle = o.CustomerName, Link = "/orders/" + o.Id, Group = "orders" })
                .ToListAsync(ct);
        }
        // CustomerNameFolded holds SearchText.Fold(CustomerName), kept on save.
        string pattern = SearchPatterns.Contains(SearchText.Fold(query.Residual));
        return await Orders.Visible(db, query.Scope, query.Actor)
            .Where(o => EF.Functions.Like(o.CustomerNameFolded, pattern, SearchPatterns.EscapeCharacter))
            .OrderBy(o => o.CustomerName)
            .Take(query.Limit) // MaximumResultsPerProvider + 1
            .Select(o => new SearchHit("order", o.Id, o.Number, 0.5)
                { Subtitle = o.CustomerName, Link = "/orders/" + o.Id, Group = "orders" })
            .ToListAsync(ct);
    }
}
```

Regole che ogni provider segue:

- **Filtrare le righe spetta al provider.** Tasselli controlla i permessi
  dichiarati, lo scope e la forma di ogni risultato; non può dimostrare che un
  risultato appartenga allo scope o alla persona. Un provider che legge righe
  nascoste e le scarta dopo perde informazioni anche attraverso la propria
  latenza.
- **Solo id surrogati.** Gli id dei risultati e dell'uso sono id di riga come
  `142`, mai un codice fiscale, un numero di documento o un indirizzo email: gli
  id viaggiano nei link, arrivano al browser e, per l'uso, sono salvati per
  persona. Le chiavi naturali possono comparire nei titoli, che non vengono mai
  salvati.
- **Punteggi.** I provider possiedono i propri punteggi, da 0 a 1: 1.0 per una
  corrispondenza esatta di un identificatore, da 0.8 a 0.9 per un prefisso su un
  campo chiave, una similarità trigramma o un valore fisso da 0.3 a 0.6 per il
  testo approssimato. I pesi correggono un provider sistematicamente troppo alto
  o troppo basso. Tasselli non riscala mai i punteggi per risposta.
- **Un timeout dei comandi del database** non più lungo del timeout del
  provider, così il database termina il lavoro che il token non ha potuto
  fermare. Usa il pooling del `DbContext` negli scope dei provider.
- **Le cache** che un provider tiene hanno come chiave scope e attore.
- **Fare l'escape del testo.** `SearchPatterns.Escape`, `Contains` e
  `StartsWith` fanno l'escape di `\`, `%`, `_` e `[`, così chi digita `%` non
  corrisponde a tutte le righe. Usali con `EF.Functions.Like(column, pattern,
  SearchPatterns.EscapeCharacter)`. `SearchText.Fold` toglie accenti e maiuscole
  per una copia ripiegata di una colonna che il tuo prodotto mantiene al
  salvataggio: SQLite ignora le maiuscole solo per ASCII, PostgreSQL distingue
  le maiuscole e SQL Server segue la collation, e confrontare una colonna
  ripiegata con testo ripiegato dà lo stesso risultato su tutti e tre.

### Lo stato della richiesta non segue

Ogni provider gira in uno scope DI proprio, perché EF Core vieta l'uso
concorrente di un solo `DbContext` e il contesto dello scope della richiesta è
condiviso. Quello scope non contiene nulla di ciò che contiene lo scope della
richiesta: né un accessor del tenant riempito da un middleware, né l'utente
corrente, né un `DbContext` con un filtro per tenant impostato. Un provider non
deve nemmeno raggiungere `HttpContext.RequestServices`. Registra un
`ISearchProviderScopeInitializer`: gira in ogni scope di provider, prima che il
provider sia risolto, con il `WorkScope` e il `SearchCaller` fidati, e imposta
quello stato. Un initializer che lancia rende incompleto quel provider. Fai
fallire in chiusura ogni accessor quando è vuoto (lancia, oppure non trova
righe), così un initializer mancante non significa mai "tutti i tenant".

### Disponibilità e opzioni dal vivo

`ISearchProviderAvailability` è risolto una volta per ricerca, solo quando
almeno un provider è consentito, e riceve gli id consentiti nell'ordine del
catalogo. Restituisce gli id che partecipano; un provider che omette viene
scartato esattamente come uno non autorizzato, e gli id che non gli sono stati
chiesti sono ignorati. Un'eccezione, un insieme nullo o un timeout rispondono
`Search.Unavailable` per l'intera ricerca. Accende o spegne un connettore senza
riavvio. Un host che non lo registra e non ricarica mai le opzioni usa un
catalogo fisso.

`SearchOptions` segue il ricaricamento della configurazione. Uno snapshot
conserva l'ultimo valore valido: un ricaricamento non valido è registrato una
volta nel log, contato in `tasselli.search.options.rejected` e ignorato, e una
chiave di `Weights` o `ProviderTimeouts` che non nomina nessun provider è
scartata con un avviso. Ogni richiesta legge lo snapshot pubblicato una volta
sola. `MaximumConcurrentCalls`, `MaximumAbandonedCalls` e `BreakDuration`
dimensionano bulkhead e breaker all'avvio e restano fissi; un ricaricamento che
li cambia è accettato per gli altri membri e registra un avviso che dice che
serve un riavvio. Alzare `Deadline` dal vivo richiede di alzare anche il
`timeoutMs` del BFF, altrimenti il browser vede un timeout invece di
`incomplete`; lo stesso vale per il controllo della lunghezza della query nel BFF
quando cambia `MaximumQueryLength`. Fuori da una richiesta, crea uno scope DI per
ricerca, perché `ISearch` e la disponibilità sono scoped.

### Interpreti

Tasselli non fornisce nessun interprete: riconoscere un numero di documento, un
importo o un codice fiscale dipende dai tuoi formati e dalla lingua della
persona. Un interprete è codice puro e sincrono, senza I/O. Usa
`RegexOptions.NonBacktracking` o un match timeout per ogni pattern, perché
Tasselli può registrare un interprete lento ma non può interromperlo.

```csharp
sealed class InvoiceNumberInterpreter : ISearchInterpreter
{
    static readonly Regex Number = new(@"\bINV-\d{4}-\d{6}\b",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking);

    public string Id => "invoice-number";
    public int Order => 0;

    public IEnumerable<SearchFilter> Interpret(string text, CultureInfo culture) =>
        Number.Matches(text).Select(m => new SearchIdentifierFilter(
            "invoice-number", m.Value.ToUpperInvariant())
            { Span = new(m.Index, m.Length) });
}
```

Gli interpreti girano per `Order` crescente, a parità per `Id`. Ogni interprete
vede lo stesso testo originale e la lingua della richiesta, quindi il risultato
di uno non dipende mai dalla presenza di un altro, e i filtri sovrapposti sono
tutti mantenuti: "142" può essere un numero di documento e un importo insieme.
Tasselli mantiene al più `MaximumFiltersPerInterpreter` filtri di un
interprete e `MaximumFilters` in totale, scarta un filtro il cui span cade fuori
dal testo, imposta `Interpreter` su ogni filtro che mantiene, salta un
interprete che lancia (contato con il suo id) e registra un avviso con l'id di
quello che supera `InterpreterBudget`. `Residual` è il testo senza l'unione
degli span mantenuti. I filtri sono suggerimenti: un provider può ignorarli, e
Tasselli non scarta mai un risultato perché non corrisponde a un filtro.
Esistono per una richiesta, e non vengono mai restituiti, registrati o salvati.

### Una ricerca, passo per passo

1. **Validare.** La query è privata degli spazi ai bordi e ogni sequenza di
   spazi diventa uno spazio solo; deve stare tra `MinimumQueryLength` e
   `MaximumQueryLength` e non contenere caratteri di controllo; il limite va da
   1 a `MaximumResults`. Altrimenti risponde `Search.InvalidInput`.
2. **Autorizzare.** Ogni id di permesso distinto del catalogo è controllato una
   volta, in sequenza, entro `AuthorizationTimeout`, che limita anche la
   sorgente dello scope, il binder e la chiamata di disponibilità. Un provider è
   consentito quando tutti i suoi id sono concessi. Un controllo che lancia o
   scade risponde `Search.Unavailable` e nessun provider gira, così "fallito" e
   "vietato" non si distinguono mai. Senza provider consentiti la risposta è un
   200 vuoto.
3. **Interpretare.**
4. **Distribuire** ai provider consentiti e attivi, avviati insieme, ognuno con
   il proprio timeout: il primo impostato tra `ProviderTimeouts[id]`, il
   `Timeout` del descrittore e `ProviderTimeout`, ridotto al tempo che resta
   prima di `Deadline`, che conta dall'inizio della richiesta, così anche la
   sorgente dello scope, il binder, i controlli e gli interpreti lo consumano.
   Senza tempo rimasto ogni provider è elencato in `incomplete` senza essere
   chiamato. Un provider che scade o lancia è elencato in `incomplete`; la sua
   eccezione è registrata solo per tipo. Quando il chiamante interrompe, la
   ricerca termina con `OperationCanceledException` e non registra nulla.
5. **Unire e ordinare.**

Un provider che ignora il suo token è abbandonato. Il suo scope e il suo token
source sono eliminati solo quando il suo task finisce davvero, e anche il suo
slot del bulkhead è rilasciato allora. Una chiamata è abbandonata quando
l'attesa si arrende per un timeout o per la deadline, mai perché il chiamante ha
annullato. Al più `MaximumConcurrentCalls` chiamate di un provider girano
insieme, abbandonate comprese; un bulkhead pieno salta il provider e lo elenca
in `incomplete`. Quando girano `MaximumAbandonedCalls` chiamate abbandonate, il
breaker si apre per `BreakDuration`; alla sua fine le chiamate riprendono solo
se ne girano ancora meno, altrimenti la pausa è prolungata. I provider saltati
sono elencati in `incomplete`, mai nascosti. Bulkhead e breaker sono per
provider e per istanza, condivisi da tutti i tenant: una sola sessione entro il
suo rate limit può aprire il breaker di un provider per tutti su quell'istanza.

### Risultati e ordinamento

Un risultato che viola una regola è scartato e contato sotto l'id del suo
provider; gli altri risultati del provider sono mantenuti.

| Membro | Regola |
| --- | --- |
| `Type` | 1-64 caratteri `[a-z0-9.-]`, che inizia con una lettera o una cifra, e uno dei `Types` dichiarati dal provider |
| `Id` | 1-128 caratteri `[A-Za-z0-9._:-]` |
| `Title` | 1-200 caratteri, senza caratteri di controllo e senza caratteri di formato bidirezionale (U+061C, U+200E, U+200F, da U+202A a U+202E, da U+2066 a U+2069) |
| `Subtitle` | nullo, oppure 1-200 caratteri con la regola di `Title` |
| `Link` | 1-2048 caratteri, un percorso relativo: inizia con `/`, non con `//` o `/\`, senza caratteri di controllo |
| `Score` | finito, da 0 a 1 compresi; fuori intervallo è scartato, mai limitato |
| `Group` | vuoto (diventa l'id del provider), oppure 1-64 caratteri `[a-z0-9.-]` |

Ordinamento: il punteggio finale è `Score * Weights[provider]` (peso 1 di
default). I risultati hanno come chiave (`Type`, `Id`): vince il punteggio
finale più alto, a parità resta il provider registrato per primo, e i suoi campi
restano interi. L'ordine è totale e deterministico: punteggio finale
decrescente, poi il peso più alto, poi il provider registrato per primo, poi
l'ordine del provider stesso. L'elenco è tagliato a `limit`; `Truncated` è vero
quando il taglio ha scartato risultati, o quando un provider ne ha restituiti
più di `MaximumResultsPerProvider` prima della validazione. Tasselli prende al
più `MaximumResultsPerProvider` risultati da ogni provider e passa
`MaximumResultsPerProvider + 1` come `query.Limit`. Sul filo i punteggi sono
arrotondati a quattro decimali, senza conteggi per provider e senza totale.

### Route e rate limit

| Route | Corpo | Limite | Risposta |
| --- | --- | --- | --- |
| `POST {prefix}` | `{ query, limit? }` | `6 * MaximumQueryLength + 256` byte | 200 con la risposta |

La ricerca è una POST perché la query non compaia mai in un URL, dove log di
accesso, proxy e cronologia del browser la conserverebbero. Il corpo è letto
fino al suo limite e non oltre; un corpo più grande risponde 400
`Search.InvalidInput`. Il chiamante è la sessione Tasselli (un principal con
chiave API e una sessione con restrizioni rispondono 403, anche sotto un gruppo
con `AllowRestrictedSession()`), lo scope viene dalla sorgente dello scope e
`IPermissionRequestBinder.BindAsync(user, scope)` riceve il `WorkScope` come
oggetto risorsa. Le risposte sono la busta del risultato con
`Cache-Control: no-store`:

```json
{
  "results": [
    {
      "type": "invoice",
      "id": "142",
      "title": "INV-2026-000142",
      "subtitle": "Example Ltd, 1,234.56 EUR",
      "link": "/invoices/142",
      "score": 1,
      "group": "invoices"
    }
  ],
  "incomplete": ["products"],
  "truncated": false
}
```

La policy di rate limit è obbligatoria e deve essere partizionata per sessione o
per soggetto: un tasto premuto diventa una query per ciascuno di fino a 32
provider, e una partizione per tenant o per indirizzo lascerebbe che la
digitazione di una persona esaurisca il bucket di un collega, il cui 429
rivelerebbe l'attività del collega. Usa un token bucket di 3-5 ricerche al
secondo per sessione con un burst di 10. L'`HttpLogging` di ASP.NET Core con i
corpi delle richieste abilitati registrerebbe la query: escludi il prefisso
della ricerca.

### Errori di ricerca

| Codice | Stato | Quando |
| --- | --- | --- |
| `Search.InvalidInput` | 400 | Query vuota, troppo corta, troppo lunga o con caratteri di controllo; limite fuori intervallo; corpo malformato |
| `Search.Forbidden` | 403 | Nessuna sessione Tasselli, uno scope nullo o un binding dei permessi nullo |
| `Search.Unavailable` | 503 | La sorgente dello scope, il binder, un controllo dei permessi o la disponibilità hanno lanciato o sono scaduti. I fallimenti dei provider non lo rispondono mai: rendono la risposta incompleta |

Nessuno dei due 503 porta `Retry-After`.

### Ricerca trigramma su PostgreSQL

Tasselli non fornisce nessun pacchetto di ricerca specifico per un database;
questo è codice per il tuo provider. Nel provider EF di Npgsql 10 le traduzioni
dei trigrammi e `EF.Functions.Unaccent` sono nel pacchetto principale.

```csharp
// Product model: the extension and a GIN trigram index, created by the
// product's own generated migration.
modelBuilder.HasPostgresExtension("pg_trgm");
modelBuilder.Entity<Customer>()
    .HasIndex(c => c.NameFolded)
    .HasMethod("gin")
    .HasOperators("gin_trgm_ops");

// Product provider: index-backed word similarity, the similarity as the score.
string folded = SearchText.Fold(query.Residual);
var rows = await db.Customers
    .Where(c => EF.Functions.TrigramsAreWordSimilar(folded, c.NameFolded)) // folded <% column
    .Select(c => new
    {
        c.Id,
        c.Name,
        Score = EF.Functions.TrigramsWordSimilarity(folded, c.NameFolded), // word_similarity
    })
    .OrderByDescending(r => r.Score)
    .Take(query.Limit)
    .ToListAsync(ct);
return rows
    .Select(r => new SearchHit("customer", r.Id, r.Name, r.Score) { Link = "/customers/" + r.Id })
    .ToList();
```

- **Il ripiegamento degli accenti va in una colonna, non in un'espressione di
  indice.** `unaccent()` è `STABLE`, quindi PostgreSQL la rifiuta in
  un'espressione di indice. Riempi una colonna ripiegata al salvataggio con
  `SearchText.Fold`, indicizzala con `gin_trgm_ops` e interrogala con il testo
  ripiegato. `EF.Functions.Unaccent` funziona in una query senza indice su
  tabelle piccole. `SearchText.Fold` e il dizionario `unaccent` differiscono su
  poche lettere, come la sharp s tedesca e la legatura `ae`.
- **Uso dell'indice e soglie.** Un filtro `similarity(...) > x` non può usare
  l'indice, ma `%` e `<%` sì. `TrigramsAreWordSimilar` si traduce in `<%`; la sua
  soglia è `pg_trgm.word_similarity_threshold` (0.6 di default), che imposti per
  il database o il ruolo nella tua migrazione.
- **Punteggio.** `word_similarity` va da 0 a 1 ed è il punteggio del
  risultato, senza riscalatura.

L'esempio è il tuo codice e sta fuori da `src/`: Tasselli non lo compila né lo
testa, e non dipende da Npgsql.

## Registrare la memoria d'uso

```csharp
builder.Services.AddTasselliUsage(options => options.HalfLife = TimeSpan.FromDays(14));
builder.Services.AddTasselliUsageStore<AppDbContext>(); // or AddTasselliUsageMemoryStore()
builder.Services.AddScoped<IUsageItemResolver, AppUsageResolver>();
// OnModelCreating:
//   modelBuilder.ApplyConfiguration(new UsageEntryConfiguration("app"));
//   modelBuilder.ApplyConfiguration(new UsageOptOutConfiguration("app"));

app.MapTasselliUsage("/usage", "app-user", "usage");
```

L'avvio fallisce senza un `IUsageStore` o un `IUsageItemResolver`, o con
un'opzione non valida. `AddTasselliUsageMemoryStore` mantiene lo stesso
contratto in un solo processo: solo istanza singola, perso al riavvio. Non ha
un partecipante alla cancellazione del soggetto, e le sue righe restano finché
scadono o il processo si riavvia, quindi serve per sviluppo e test, non per
un'installazione che deve rispettare una cancellazione.
`AddTasselliUsageStore` usa `IDbContextFactory<TContext>` e apre un contesto per
operazione, quindi non entra mai nella transazione del chiamante. Registra anche
lo stage della cancellazione del soggetto (vedi
[Cancellazione del soggetto](/tasselli-dotnet/0.40.0/en/search#subject-erasure-tenant-removal-and-export)).

Il resolver è chiamato una volta per passo di lettura con tutti gli id
candidati. Restituisce solo gli elementi che la persona può vedere ora, con i
loro dati da mostrare, e gli id che sa essere spariti. Il resolver è l'unica
autorizzazione sull'uso: qualsiasi sessione può registrare qualsiasi id ben
formato, anche id di record che non ha mai aperto e non può leggere, quindi un
id salvato è un input del chiamante. Per ogni record applica le stesse regole di
accesso dell'endpoint di lettura del record, non solo "esiste in questo tenant";
altrimenti frequenti e recenti diventano un modo per elencare titoli e link di
record che la persona non può aprire. Il resolver riceve lo `UsageCaller` e il
`WorkScope`, non un `PermissionActor`, quindi ricava i diritti della persona da
`caller.Subject`:

```csharp
sealed class AppUsageResolver(AppDb db) : IUsageItemResolver
{
    public async ValueTask<UsageResolution> ResolveAsync(
        UsageCaller caller, WorkScope scope, IReadOnlyList<UsageKey> keys, CancellationToken ct)
    {
        var items = await Pages.Resolve(keys, caller, ct)
            .Concat(await Records.ResolveVisible(db, scope, caller.Subject, keys, ct))
            .ToListAsync(ct);
        return new UsageResolution(items);
    }
}
```

Un prodotto può anche registrare l'uso sul server, per esempio quando un record
si apre in una pagina renderizzata dal server, con `IUsageMemory.RecordAsync`.
Costruisci il chiamante con `UsageCallers.From(user)`: un chiamante costruito a
mano perderebbe il flag di impersonificazione, e lo staff scriverebbe nella
memoria della persona. Un risultato di ricerca è registrato come `Record` con
l'id `{type}:{id}` (`UsageKeys.ForResult`). L'id di una pagina o di un'azione è
una chiave stabile come `orders.list`, mai un URL con valori di query. L'uso non
salva testo libero: nessun titolo, nessuna query e nessun URL.

### Il punteggio

Ogni uso conteggiato aggiunge il peso del suo tipo, e il totale si dimezza ogni
`HalfLife` (14 giorni di default): `S(now) = somma di w * 2^(-(now - t_i) / h)`.
La riga salva il punteggio al suo ultimo uso conteggiato e `rank = log2(score) +
t / h`, quindi ordinare per `rank` equivale a ordinare per il punteggio corrente
in qualsiasi istante di lettura, con un semplice ordinamento di colonna indicizzata.
Un uso è conteggiato solo se cade `CoalesceWindow` o più dopo l'ultimo uso
conteggiato; ogni uso imposta l'ultimo uso. Aprire un record cinque volte in un
minuto è un uso solo, e un batch inviato due volte entro la finestra non cambia
nulla. Il punteggio è limitato a `MaximumScore`, e l'aggiornamento è calcolato in
.NET dalla riga appena letta. Dopo un cambio di `HalfLife` lo sweep ricostruisce
i rank obsoleti, e finché non finisce le righe vecchie e nuove sono ordinate un
po' male tra loro.

### Scritture e letture

`RecordAsync` valida ogni chiave, rifiuta un batch oltre `MaximumEventsPerBatch`
con `Usage.InvalidInput`, toglie i duplicati, non scrive nulla in una sessione di
impersonificazione e nulla per una persona che ha disattivato la funzione, poi
aggiorna ogni riga in modo condizionale all'istante conteggiato che ha letto
(una gara persa perde al più un conteggio) oppure la inserisce, ed elimina le
righe con rank più basso oltre `MaximumEntriesPerScope`. L'istante è l'orologio
del server, mai quello del browser. Le scritture non sono autorizzate: l'id è
salvato e non viene mai mostrato, perché ogni lettura passa dal resolver.

`ReadFrequentAsync` ordina per rank e `ReadRecentAsync` per ultimo uso. Ognuna
legge i candidati a passi di `2 * limit` e risolve ogni passo; quando il resolver
scarta tanti elementi che `limit` non è raggiunto, il passo successivo legge più
in basso, al più tre passi che condividono un solo `ResolverTimeout`. In una
sessione di impersonificazione, o quando la persona ha disattivato la funzione,
l'elenco è vuoto (con `OptedOut` impostato nel secondo caso) e il resolver non
viene chiamato. **Fallire in chiusura:** quando il resolver lancia, scade o
restituisce un elemento che non è stato chiesto, l'elenco è vuoto con
`Incomplete` impostato. Titoli, sottotitoli e link restituiti seguono le regole
dei risultati. Le chiavi in `Forget` che erano state richieste sono eliminate; le
chiavi che il resolver ha omesso in silenzio sono mantenute, perché un diritto
perso oggi può tornare domani, e quelle righe scadono comunque.

### Dimenticare, disattivare e scadenza

- **Dimenticare.** `ForgetAsync` elimina le righe del chiamante per le chiavi
  date nello scope corrente; `ForgetScopeAsync` le elimina tutte lì. Entrambe
  rispondono allo stesso modo che le righe esistessero o no.
- **Disattivare.** `SetEnabledAsync(false)` inserisce la riga di opt-out ed
  elimina subito ogni riga d'uso della persona in ogni scope. Da quel momento le
  scritture sono ignorate e le letture vuote. Una scrittura che ha letto "non
  disattivato" appena prima del flag può ancora confermarsi dopo l'eliminazione:
  lo sweep elimina ogni riga di un soggetto con una riga di opt-out, e
  `SetEnabledAsync(true)` elimina le righe prima di rimuovere il flag, così la
  memoria riparte vuota. Una sessione di impersonificazione non può né leggere
  né cambiare l'impostazione (409 `Impersonation.ActorRefused`, azione
  `usage.settings`).
- **Scadenza.** `UsageSweep` gira su ogni istanza ogni `SweepInterval` con uno
  scarto casuale fino a un quarto dell'intervallo. Elimina le righe usate l'ultima
  volta `Retention` fa (90 giorni), le righe dei soggetti con opt-out e ricostruisce
  i rank obsoleti, in batch fino a 500 chiavi di soggetto e al più dieci batch.
  Un fallimento è registrato e contato, e lo sweep riparte al prossimo intervallo.

### Route dell'uso

| Route | Corpo | Limite | Risposta |
| --- | --- | --- | --- |
| `POST {prefix}/events` | `{ events: [{ kind, id }] }` | 8 KiB | 204 |
| `GET {prefix}/frequent?kind=&limit=` | | | 200 con l'elenco |
| `GET {prefix}/recent?kind=&limit=` | | | 200 con l'elenco |
| `POST {prefix}/forget` | `{ items: [{ kind, id }] }` oppure `{ all: true }` | 8 KiB | 204 |
| `GET {prefix}/settings` | | | 200 `{ enabled }` |
| `POST {prefix}/settings` | `{ enabled }` | 256 B | 204 |

`kind` sul filo è `page`, `action` o `record`. L'impostazione appartiene alla
persona e non richiede uno scope. I fallimenti sono la busta del risultato con
`Usage.InvalidInput` (400), `Usage.Forbidden` (403), `Impersonation.ActorRefused`
(409) o `Usage.Unavailable` (503). Un fallimento del resolver non risponde mai
`Usage.Unavailable`: svuota l'elenco.

```json
{
  "items": [
    { "kind": "record", "id": "order:8812", "title": "Order 8812", "subtitle": null, "link": "/orders/8812" }
  ],
  "optedOut": false,
  "incomplete": false
}
```

Gli eventi d'uso arrivano al server a batch, e ogni scrittura è "elemento usato
adesso". Un nuovo invio non aggiunge nulla quando entrambi i tentativi raggiungono
lo store entro una `CoalesceWindow`: la route degli eventi del BFF ha un
`timeoutMs` di 5 secondi, il Kit ritenta un batch fallito al più una volta dopo al
più 10 secondi, e `WriteTimeout` limita una scrittura, quindi lo scarto peggiore
sta sotto la finestra minima di 30 secondi. Il controllo all'avvio fallisce
quando `WriteTimeout` più 15 secondi non è inferiore a `CoalesceWindow`. Un invio
`keepalive` non viene mai ritentato.

### Persistenza

`UsageEntryConfiguration(schema)` mappa `usage_entries`;
`UsageOptOutConfiguration(schema)` mappa `usage_opt_outs`. Le applichi nel tuo
contesto e generi la tua migrazione: Tasselli non ne fornisce.

| Colonna | Note |
| --- | --- |
| `SubjectKey` | La chiave account della persona |
| `ScopeKey` | SHA-256 esadecimale di `usage`, tenant, azienda e app, ciascuno preceduto dalla propria lunghezza in byte UTF-8 |
| `TenantKey` | Lo stesso per `usage-tenant` e il tenant |
| `Kind`, `ItemId` | 0 Page, 1 Action, 2 Record; l'id opaco |
| `ItemKey` | SHA-256 esadecimale dell'id, così id che differiscono solo per maiuscole restano due elementi con qualsiasi collation |
| `Score`, `Rank`, `RankHalfLifeSeconds` | Il punteggio decaduto, il suo rank e l'emivita usata dal rank |
| `CountedUtcTicks`, `LastUsedUtcTicks` | Ultimo uso conteggiato e ultimo uso di qualsiasi tipo |

La chiave primaria è (`SubjectKey`, `ScopeKey`, `Kind`, `ItemKey`). Gli indici non
sono filtrati: per rank e per ultimo uso per soggetto e scope, per ultimo uso per
lo sweep, per tenant, per tenant, tipo ed elemento, e per emivita. Tenant,
azienda e app sono pseudonimizzati con hash senza chiave: tengono gli id fuori
da indici e log ma non sono riservatezza. La tabella non contiene titoli né testo
libero.

L'uso vive nel database dell'unico contesto registrato. Un host con un database
per tenant registra il suo contesto a livello di account, così opt-out e
cancellazione, che sono per persona su ogni tenant, sono una sola istruzione che
non può mancare un tenant. Un host che registra il contesto di un database di
tenant li ottiene solo per quel database. `IUsageStore` è pubblico perché un host
possa fornire un altro store condiviso.

### Cancellazione del soggetto, rimozione del tenant ed esportazione

`AddTasselliUsageStore<TContext>` registra anche la cancellazione; chiamare
pure `AddTasselliUsageErasure<TContext>` non cambia nulla.
`AddTasselliUsageErasure<TContext>` registra lo store `tasselli.usage` allo stage
`Product`, con gli store `usage_entries` e `usage_opt_outs`. Elimina le righe la
cui chiave è uguale alla chiave account, lancia `InvalidOperationException` se
`AddTasselliUsageStore<TContext>` non è stato registrato prima sullo stesso
contesto e, con `Probe`, esegue le stesse ricerche, non scrive nulla e riporta
zeri. Poiché una scheda può ancora inviare un batch fino alla fine di sessione
`Erased`, pubblicata dopo l'intera esecuzione, ogni esecuzione riporta un
`RerunAfter` pari a `ErasureRerunAfter` (2 minuti), contato dall'evento di
cancellazione; una riesecuzione con lo stesso `ErasureId` dopo quel ritardo
elimina ciò che è arrivato nel frattempo e non chiede altro. Conta il ritardo dal
rapporto che hai ricevuto, e tieni `ErasureRerunAfter` ben sopra `WriteTimeout`.

Tasselli non ha una cancellazione del tenant: un host che elimina un tenant
chiama `IUsageStore.RemoveTenantAsync(tenant)`. Un prodotto che cancella il
record di una terza persona, per esempio un cliente che ha chiesto la
cancellazione, chiama `IUsageStore.RemoveItemAsync(tenant, kind, id)`, così l'id
non resta nella memoria di ogni collega che lo ha aperto. Filtra sul tenant e non
sullo scope, perché un record condiviso sta sotto più scope di azienda e app, e
non raggiunge mai un altro tenant, i cui id surrogati si ripetono. Tasselli non
esporta dati personali, e gli eventi d'uso non sono mai in audit, quindi nulla
esporta l'uso.

## Osservabilità

Il meter e l'activity source `Tasselli.Search` portano gli span `tasselli.search`
(tag `tasselli.search.providers`, `.filters`, `.result_count` e `.incomplete`;
`error.type` in caso di fallimento) e `tasselli.search.provider` (tag
`tasselli.search.provider` e `tasselli.search.provider.outcome`), e gli
strumenti `tasselli.search.requests`, `.duration`, `.provider.calls`,
`.provider.duration`, `.provider.abandoned`, `.provider.skipped` (motivo
`bulkhead`, `breaker` o `initializer`), `.invalid_hits`,
`.interpreter.failures`, `.interpreter.slow` e `.options.rejected`.
Il meter `Tasselli.Usage` ha `tasselli.usage.events`, `.reads`, `.evictions`,
`.expiries`, `.refusals` e `.sweep_failures`, e nessuno span.

Il testo della query, il residuo, l'output di un interprete, titoli e id dei
risultati, gli id degli elementi d'uso, i soggetti e gli scope non raggiungono
mai il nome di uno span, un tag, un evento, una riga di log o una metrica. Gli id
di provider e interpreti vengono dal catalogo di avvio, quindi formano un
insieme chiuso di al più 48 valori, e solo i provider consentiti e attivi sono
mai nominati. Gli avvisi nominano solo la parte, l'id di catalogo e il tipo di
eccezione. Ricerca e uso non scrivono righe di audit.

## Note di sicurezza

- **Scope sul server.** Lo scope viene da `IWorkScopeSource`, mai dalla
  richiesta, e ogni riga d'uso porta la sua chiave di scope: le righe di un altro
  scope non corrispondono mai.
- **Un provider che non puoi usare non esiste.** Non è costruito, non è chiamato
  e non è nominato da nessuna parte: né in `incomplete`, né in un errore, un
  header, un conteggio o una metrica. Un controllo dei permessi fallito risponde
  503 per l'intera ricerca.
- **Filtrare le righe spetta a te.** Tasselli valida la forma di un risultato
  (grammatica, tipi dichiarati, link relativo, punteggio), non la sua proprietà.
  Filtra nella query del provider e fai fallire in chiusura gli accessor del
  tenant.
- **La query resta fuori dai log.** Sta nel corpo di una POST, mai in un URL, e
  mai in uno span, un tag, un log o una metrica. Escludi il prefisso della
  ricerca dal logging dei corpi.
- **Nessuna cache tra scope.** Tasselli non mette in cache nessuna risposta; le
  route rispondono `no-store`. Una cache in un provider ha come chiave scope e
  attore.
- **I rate limit** partizionati per sessione, le deadline, i timeout per
  provider, i bulkhead e i breaker limitano il carico di un tasto premuto.
- **L'uso è solo personale.** Non c'è lettura da amministratore, le letture in
  impersonificazione sono vuote e le scritture scartate, e una lettura o un
  cambio di impostazione risponde 409. Ogni lettura ricontrolla ogni elemento
  con il tuo resolver e fallisce in chiusura.
- **Cancellazione e rimozione del tenant** raggiungono le righe d'uso; vedi
  sopra.

## Riferimento

### Opzioni della ricerca

| Membro | Intervallo | Default |
| --- | --- | --- |
| `MinimumQueryLength` | da 1 a 10 | 2 |
| `MaximumQueryLength` | da 16 a 500 | 200 |
| `Deadline` | da 200 ms a 15 s | 2 s |
| `ProviderTimeout` | da 100 ms a 15 s | 1 s |
| `AuthorizationTimeout` | da 100 ms a 10 s | 2 s |
| `MaximumResultsPerProvider` | da 1 a 100 | 20 |
| `MaximumResults` | da 1 a 200 | 50 |
| `MaximumFilters` | da 0 a 32 | 8 |
| `MaximumFiltersPerInterpreter` | da 1 a `MaximumFilters` (almeno 1) | 4 |
| `InterpreterBudget` | da 1 ms a 500 ms | 20 ms |
| `MaximumConcurrentCalls` | da 1 a 256, fisso dopo l'avvio | 16 |
| `MaximumAbandonedCalls` | da 1 a `MaximumConcurrentCalls`, fisso dopo l'avvio | 4 |
| `BreakDuration` | da 5 s a 5 min, fisso dopo l'avvio | 30 s |
| `Weights` | ciascuno sopra 0 e al più 10 | 1 |
| `ProviderTimeouts` | ciascuno da 100 ms a 15 s | nessuno |

### Opzioni dell'uso

| Membro | Intervallo | Default |
| --- | --- | --- |
| `HalfLife` | da 1 ora a 365 giorni | 14 giorni |
| `CoalesceWindow` | da 30 s a 1 ora | 60 s |
| `Retention` | da 1 a 730 giorni | 90 giorni |
| `MaximumEntriesPerScope` | da 50 a 5000 | 500 |
| `MaximumEventsPerBatch` | da 1 a 32 | 32 |
| `MaximumReadLimit` | da 1 a 50 | 20 |
| `MaximumScore` | da 10 a 1.000.000 | 10.000 |
| `KindWeights` | ciascuno da 0,1 a 10 | 1 |
| `ResolverTimeout` | da 100 ms a 10 s | 2 s |
| `WriteTimeout` | da 1 s a 10 s | 5 s |
| `ErasureRerunAfter` | da 30 s a 30 min | 2 min |
| `SweepInterval` | da 1 min a 24 h | 1 h |

### Codici di errore

| Codice | Stato |
| --- | --- |
| `Search.InvalidInput` | 400 |
| `Search.Forbidden` | 403 |
| `Search.Unavailable` | 503 |
| `Usage.InvalidInput` | 400 |
| `Usage.Forbidden` | 403 |
| `Impersonation.ActorRefused` | 409, una lettura o un cambio di impostazione in una sessione di impersonificazione |
| `Usage.Unavailable` | 503 |
