# Paginare per pagina, intervallo di posizioni o cursore

Le API descritte qui sono disponibili. Ogni applicazione sceglie
esplicitamente quando adottarle.

## Contratti e policy degli endpoint

`Tasselli.Kernel.Common.Pagination` fornisce `PaginationInput`,
`PaginationPolicy`, `PaginationParser`, richieste immutabili e convalidate e
strumenti per costruire i risultati. Puoi usarlo indipendentemente da HTTP, EF,
DI e database. L'adattatore facoltativo
`Tasselli.Kernel.AspNetCore.PaginationQuery.ReadPagination` legge i parametri
della query e li passa allo stesso parser.

| Input | Richiesta normalizzata | Semantica |
| --- | --- | --- |
| `page=2&pageSize=50` | `PageRequest` | Pagine numerate da uno, offset 50 e limite 50. |
| `from=50&to=100` | `RangeRequest` | Posizioni numerate da zero, estremo superiore escluso, offset 50 e limite 50. |
| `after=<opaque>&limit=50` | `CursorRequest` | Continua dopo la posizione decodificata dall'applicazione, con limite 50. |

Ogni endpoint dichiara le modalità che supporta e quella predefinita. In assenza
di parametri, Page parte dalla pagina 1, Range da `[0, defaultSize)` e Cursor
parte senza `after`. Il parametro `limit` seleziona Cursor, mentre `pageSize`
seleziona Page. L'uso simultaneo di campi di modalità diverse viene rifiutato.
Un intervallo esplicito richiede sia `from` sia `to` e indica posizioni di riga
anziché date.

```csharp
var policy = new PaginationPolicy(
    defaultMode: PaginationMode.Cursor,
    supportedModes: PaginationModes.Cursor,
    defaultSize: 50,
    maximumSize: 100);
Result<PaginationRequest> parsed = http.Request.ReadPagination(policy);
if (parsed.IsFailure)
{
    return parsed.ToApiResult();
}
```

L'esempio usa `Tasselli.Kernel.Common`, `Tasselli.Kernel.Common.Pagination`
e `Tasselli.Kernel.AspNetCore`. `http` è l'`HttpContext` di un endpoint
autenticato del prodotto. Autenticazione e autorizzazione del chiamante spettano
al prodotto.

La policy predefinita seleziona la modalità Page, supporta tutte e tre le
modalità e imposta una dimensione di 50, una dimensione massima di 200, un offset
massimo di 1.000.000 e una lunghezza massima del cursore di 2.048 caratteri. Puoi
modificarla per ogni endpoint. Una configurazione non valida genera
un'eccezione all'avvio. L'input non valido restituisce l'errore
`Pagination.InvalidRequest` senza correggere i valori o riprodurli nella
risposta. Il mapping standard di `ToApiResult` converte gli errori di convalida
in HTTP 422. Ogni prodotto gestisce esplicitamente il proprio mapping HTTP e la
propria politica di compatibilità.

I calcoli di pagine e intervalli usano un tipo numerico più ampio prima della
conversione negli offset del database. Il parser rifiuta dimensioni nulle o
negative, overflow, offset eccessivi e modalità non supportate. L'adattatore HTTP
rifiuta anche chiavi di paginazione duplicate, valori vuoti, segni, spazi, cifre
decimali non ASCII e overflow degli interi. La gestione delle chiavi dei filtri
resta all'applicazione.

## Costruire query e risultati

Ogni richiesta normalizzata fornisce `Limit` e `WindowSize = Limit + 1`.
Applica prima autorizzazione e filtri, poi un ordinamento deterministico e un
limite alla query. Per `OffsetPaginationRequest`, usa `Offset` e `WindowSize`
già convalidati. Per Cursor, convalida e decodifica `After`, quindi applica il
predicato keyset corrispondente. La generazione del predicato e le eventuali
query COUNT spettano all'applicazione.

Passa la finestra di risultati ordinata al metodo appropriato.

- `OffsetPage<T>.FromWindow(request, window, totalCount: null)` per Page e Range.
- `CursorPage<T>.FromWindow(request, window, createCursor, totalCount: null)`
  per Cursor.

Il risultato contiene al massimo `Limit` righe. La riga aggiuntiva determina
`HasMore`. La factory del cursore riceve **l'ultima riga restituita**, in modo
che la pagina successiva comprenda la riga aggiuntiva. Nell'ultima pagina e in
quelle vuote la factory resta inutilizzata e `NextCursor` è null. Il costruttore
copia gli elenchi degli elementi in collezioni di sola lettura. Finestre troppo
grandi, cursori generati non validi e conteggi incoerenti producono errori di
programmazione per il chiamante, così un errore nella query risulta visibile.

I totali sono facoltativi e di tipo `long` nullable. Le risposte a offset
espongono `TotalPages` esatto quando fornisci il totale. Forniscilo solo se
puoi garantire che rispetti la stessa autorizzazione, gli stessi filtri e lo
stesso snapshot delle righe. La paginazione supporta anche le richieste oltre
l'ultimo offset con una risposta vuota. Per compatibilità, costruttore, proprietà
e JSON di `PagedResult<T>` restano invariati. È la risposta preesistente con
conteggio di tipo int, distinta dal modello di richiesta normalizzato.

## Feed di modifiche

Un feed di modifiche restituisce le modifiche successive a una posizione, e il
client lo interroga periodicamente con il cursore dell'ultima pagina.
`CursorPage<T>` non è adatto: il suo `NextCursor` è null nell'ultima pagina,
quindi un chiamante arrivato in fondo non ha da dove ripartire.
`ChangeFeedPage<T>` contiene sempre un `NextCursor`, e il suo `HasMore` è un
valore indipendente: è true solo quando la finestra conteneva la riga
aggiuntiva, così il client legge subito la pagina successiva invece di
attendere.

```csharp
ChangeFeedPage<Change> page = ChangeFeedPage<Change>.FromWindow(
    request,
    window,
    change => Encode(change.Sequence),
    headCursor: Encode(head));
```

`headCursor` è la posizione coperta dalla lettura, per esempio la sequenza più
alta che delimitava la query. Una finestra piena continua dopo l'ultima riga
restituita, come in `CursorPage<T>`. Una finestra più corta o vuota continua da
`headCursor`, quindi anche una pagina vuota avanza, e anche una prima lettura
senza `after` restituisce un cursore.

Una lettura può anche fermarsi prima della testa, per esempio perché la query
limita quante righe esamina e ne scarta molte. Passa l'ultima posizione
esaminata e `stoppedBeforeHead: true`: la pagina corta continua da lì e
`HasMore` è true, così il client prosegue subito e non si considera aggiornato.

```csharp
ChangeFeedPage<Change> page = ChangeFeedPage<Change>.FromWindow(
    request,
    window,
    change => Encode(change.Sequence),
    reachedCursor: Encode(stopped ? lastScanned : head),
    stoppedBeforeHead: stopped);
```

Una lettura di questo tipo deve avanzare, quindi `reachedCursor` deve essere
oltre `after`: una pagina che restituirebbe lo stesso `after` della richiesta
genera un'eccezione, perché il client la interrogherebbe senza fine. Il
controllo confronta il testo dei cursori: con cursori diversi a ogni risposta,
come i token cifrati, è l'host a dover controllare la posizione.

La finestra deve essere il risultato grezzo di una sola query che applica già
ogni filtro, autorizzazione compresa, è delimitata dalla testa, o dall'ultima
posizione esaminata se la lettura si è fermata prima, ed è limitata a
`WindowSize`. Non filtrarla mai dopo in memoria: una finestra che torna più
corta perché alcune righe sono state scartate sposta `NextCursor` alla testa e
salta in silenzio ogni riga nel mezzo. Leggi prima la testa e delimita le righe
con essa nello stesso snapshot; una testa letta dopo le righe può saltare una
modifica confermata nel frattempo. La testa deve anche essere una posizione
sotto la quale nessuna riga può ancora comparire: un numero di sequenza
assegnato prima del commit in READ COMMITTED può essere confermato più tardi
sotto una testa già letta, e quella riga viene saltata. Il chiamante vede la
testa: una pagina vuota la restituisce come `NextCursor`. Prendila dentro il
filtro del chiamante, per esempio la sequenza più alta delle righe del tenant
stesso, e non da una sequenza condivisa da tutti i tenant. Una testa condivisa
si sposta ogni volta che un tenant scrive, quindi interrogare un feed vuoto dice
al chiamante quando e quanto scrivono gli altri tenant. Se la testa deve venire
da una sequenza condivisa, restituiscila dentro un token legato allo scope e
cifrato con un nonce nuovo, così il cursore cambia a ogni risposta e il
chiamante non capisce quando la testa si è spostata. Lo stesso vale per
l'ultima posizione esaminata da una lettura che si è fermata prima. Entrambi i cursori
superano gli stessi controlli di lunghezza e di caratteri di `CursorPage<T>`. Il
JSON contiene `items`, `limit`, `nextCursor` e `hasMore`. `CursorPage<T>` resta
invariato.

## Ordinamento, gestione dei cursori e aggiornamento dei dati

Includi sempre un criterio univoco e stabile per sciogliere le parità, ad
esempio `(CreatedAt, Id)`. Ordinare per un solo timestamp può saltare o
duplicare righe con lo stesso valore. L'offset consente di aprire direttamente
una pagina, ma la sua posizione può cambiare quando vengono inserite o
eliminate righe. Il cursore evita il costo crescente di OFFSET. Per uno snapshot
tra richieste o per mantenere fissi i campi di ordinamento modificabili, servono
garanzie aggiuntive.

Tratta i cursori come input opaco e non attendibile. Tasselli ne limita la
lunghezza e rifiuta spazi e caratteri di controllo. L'interpretazione e
l'eventuale protezione della posizione restano una scelta del prodotto, che deve
convalidare versione, ordinamento, filtri e ambito tenant e azienda. Usa il
[cursore protetto](/tasselli-dotnet/0.39.2/en/opaque-tokens#protect-a-pagination-cursor) se quei legami
devono resistere alle manomissioni. Includi limiti di risorsa e versione se prometti scansioni
stabili. Controlla l'autorizzazione corrente a ogni pagina, anche per cursori
protetti. Evita di mantenere permessi revocati tramite una cache delle
autorizzazioni in memoria o una dichiarazione nel cursore e restituisci il
totale solo agli utenti autorizzati.

Ogni endpoint può scegliere quali modalità offrire, anche una sola. Per le
scansioni di esportazione e i feed modificabili, documenta separatamente le
garanzie aggiuntive di coerenza e ripresa.

## Verifica e adozione

I test unitari e HTTP coprono l'equivalenza tra offset di pagina e intervallo,
gli estremi esclusivi, gli input incompatibili o non supportati, i valori
predefiniti, l'overflow, i limiti di cursori e finestre, la continuazione senza
salti, i totali facoltativi di grandi dimensioni, l'immutabilità dei risultati
e la compatibilità con il JSON preesistente. Un consumer dei pacchetti
indipendenti esercita queste API senza riferimenti a EF o ASP.NET.

L'API workspace esistente di un host conserva il contratto `after=<UUID>`/`nextAfter`
fino a una release e un'adozione coordinate con il BFF e l'SDK. Questo incremento
richiede un'adozione esplicita per modificare una route già distribuita di un host.

Nella verifica locale hanno avuto esito positivo i controlli completi su
sorgenti, stile, struttura e import inutilizzati, la build Release, l'esportazione
deterministica della documentazione e i test di 30 consumer indipendenti di
pacchetti e strumenti. La paginazione aggiunge 23 test, sette nel kernel e 16
per HTTP. La suite completa dell'SDK passa 582 test. La verifica PostgreSQL
passa anche tutti e 14 i casi sul database, per un totale di 596 test distinti
superati. Le dipendenze di produzione e lo schema persistente restano invariati.
