# Presentazione della richiesta e traduzioni delle app a runtime

Disponibile dalla **0.15.0**. Le API descritte qui sono assenti nella 0.14.0.

`AddTasselliPresentation` e `UseTasselliPresentation` forniscono un
`RequestPresentation` con scope, mantenendo CurrentCulture/CurrentUICulture.
I locale e i fusi orari supportati sono dichiarati esplicitamente e risolti
all'avvio, indipendentemente dalle impostazioni predefinite della macchina.
Le preferenze predefinite sono en-US e UTC. Un consumer può abilitare, ad
esempio, it-IT ed Europe/Rome. L'accesso al tenant richiede un'autorizzazione
separata.

## Contratto HTTP/BFF

Le intestazioni configurabili predefinite sono
`x-locale` e `x-timezone`. Un locale esplicito supportato ha precedenza su
`Accept-Language`. Se nessuno dei due offre un locale utilizzabile, si
applica quello configurato. Accept-Language rispetta i pesi positivi di
preferenza e usa un fallback di lingua deterministico. Per lingue non
supportate si applica il valore predefinito. Le preferenze esplicite non
valide, duplicate o non supportate restituiscono HTTP 400 con la direttiva
no-store e il codice `Presentation.InvalidPreferences`. La negoziazione
applica limiti all'input.

Dalla **0.16.0**, il fallback dalla lingua di base a un locale supportato vale
anche per le preferenze esplicite. `x-locale: it` viene risolto in `it-IT`
quando supportato, come in Accept-Language. `RejectUnsupportedOverrides` ha
valore predefinito true. Se lo imposti a false, i valori non supportati ma
ben formati usano il valore predefinito configurato. I flag con scope
`LocaleOverrideFallback` e `TimeZoneOverrideFallback` registrano questa scelta.
I valori malformati, duplicati, separati da virgole, vuoti o troppo lunghi
continuano a produrre HTTP 400.

`AcceptAnyResolvableTimeZone` ha valore predefinito false. Abilitandolo,
accetti tutti i fusi orari risolti dal TimeZoneInfo dell'host e puoi evitare
di elencarli uno per uno. Gli ID di sistema noti vengono risolti nel
corrispondente ID canonico ignorando maiuscole e minuscole. L'host deve
disporre di dati aggiornati sui fusi orari. Un ID non risolvibile segue la
policy di rifiuto o fallback. Per esempio, imposta it-IT, i locale supportati
[it-IT, en-US], il fuso Europe/Rome, `RejectUnsupportedOverrides = false` e
`AcceptAnyResolvableTimeZone = true`. Cultura corrente e timestamp UTC
canonici restano intatti.

Le risposte dichiarano `Content-Language`, `x-resolved-locale` e
`x-resolved-timezone`. Il middleware integra in Vary le due intestazioni
delle preferenze e Accept-Language. Abilitalo sulle route che restituiscono
contenuti localizzati per evitare variazioni superflue sulle route tecniche.
La presenza di Vary è insufficiente per rendere memorizzabili in cache
pubblica le risposte autenticate o specifiche di un tenant.

In un prodotto con BFF, il browser comunica solo con il proprio BFF. Il BFF
inoltra le preferenze di presentazione convalidate e conserva le protezioni
CSRF e di sessione e il trasporto privato verso il backend. Restituisce o
consuma in modo coerente i metadati delle preferenze risolte. Le intestazioni
del browser non conferiscono autorità o permessi per tenant o azienda e
non stabiliscono legami con le credenziali.

FormatNumber, FormatDate e FormatInstant ricevono cultura e fuso orario
espliciti tramite RequestPresentation. Affianca etichette formattate a
numeri canonici e istanti UTC, conservando intatti l'importo decimale e
l'istante ISO. I DateOnly di dominio restano indipendenti dalla conversione
del fuso orario. Codici di errore e chiavi di traduzione rimangono
identificatori stabili per le macchine accanto al testo tradotto.

## Controlli della risposta

Disponibili dalla **0.18.0**. Risoluzione, convalida rigorosa,
serializzazione invariante e valori predefiniti UTC restano invariati.
Sono disponibili le opzioni seguenti.

| Opzione | Valore predefinito | Comportamento |
| --- | --- | --- |
| `EmitContentLanguageHeader` | `true` | Scrive Content-Language |
| `EmitResolvedLocaleHeader` | `true` | Scrive x-resolved-locale |
| `EmitResolvedTimeZoneHeader` | `true` | Scrive x-resolved-timezone |
| `AddVaryHeader` | `true` | Integra in Vary le intestazioni delle preferenze e Accept-Language |
| `OnInvalidPreferences` | Non impostato | Usa l'errore JSON HTTP 400 esistente |

Le opzioni vengono fissate alla registrazione. Disattivare l'emissione
lascia intatte le intestazioni dell'applicazione. L'integrazione con Vary
preserva i nomi già presenti e un eventuale carattere jolly. Le risposte
valide conservano il proprio Cache-Control. Disabilita Vary per le
preferenze solo sulle route con risposte invarianti o se il consumer
partiziona correttamente la cache. Riutilizza una risposta localizzata
soltanto con preferenze compatibili. La formattazione dei dati resta
indipendente dalle intestazioni.

Il callback attendibile opzionale riceve `HttpContext` e un
`PresentationPreferenceError` che contiene `Kind` (Malformed/Unsupported)
e `HeaderName`, senza il valore rifiutato. Il middleware imposta prima
HTTP 400 e no-store. Il callback sceglie la rappresentazione della risposta
e può risolvere i servizi con scope tramite HttpContext. Mantienilo
thread-safe e rispetta RequestAborted. In assenza di callback, si conserva
il corpo application/json `{ "code": "Presentation.InvalidPreferences" }`.
Le intestazioni malformate, duplicate o troppo lunghe generano un errore
anche con `RejectUnsupportedOverrides = false`. Solo i valori non
supportati possono usare il fallback.

```csharp
services.AddTasselliPresentation(options =>
{
    options.RejectUnsupportedOverrides = false;
    options.AcceptAnyResolvableTimeZone = true;
    options.EmitContentLanguageHeader = false;
    options.EmitResolvedLocaleHeader = false;
    options.EmitResolvedTimeZoneHeader = false;
    options.AddVaryHeader = false; // Only for an appropriate cache contract.
    options.OnInvalidPreferences = (http, error) =>
    {
        http.Response.ContentType = "text/plain";
        return http.Response.WriteAsync(
            "Invalid " + error.HeaderName + " value.", http.RequestAborted);
    };
});
```

Un host può mantenere il convertitore dei timestamp nelle risposte e
l'adattatore di compatibilità HTTP esistenti. Questo incremento lascia
invariati la gestione degli offset dei timestamp JSON, il binding dei
numeri indipendente dalla cultura, i valori predefiniti della paginazione
e i codici di stato. Semantica di IUserContext/ITenantContext e ruoli di
staff e team restano responsabilità del prodotto.

## Contratto dei cataloghi a runtime

`ITranslationCatalogSource`, in Tasselli.Application.Localization, legge a
runtime l'ambito esatto autorizzato di autorità, app, tenant e locale. Un tenant
null identifica il catalogo di base dell'app. `TranslationCatalogComposer` copia
il catalogo di base per il locale esatto, entro i limiti configurati, e le
eventuali sostituzioni per il tenant corrispondente in uno snapshot immutabile.
La chiave di cache dello snapshot è vincolata ad ambito, locale e revisione. La
composizione è limitata ad app, tenant e locale indicati.

Pubblicazione persistente, autorizzazione e audit spettano al prodotto.
Solo un editore ammesso può aggiornare il catalogo della propria app.
Un amministratore autorizzato del tenant può sostituire le chiavi proprie
dell'app per quel tenant. Le modifiche sono limitate al tenant e lasciano
intatto il catalogo originale. Per contribuire ai cataloghi, un'app deve
essere installata e attiva anche se il suo assembly è presente sul server.
L'API lascia al prodotto l'implementazione della sorgente autorizzata e non
fornisce una sorgente che consente tutto, un endpoint pubblico di modifica
o un dizionario globale modificabile.

Scegli esplicitamente l'ordine di fallback. Usa il locale richiesto, poi
la lingua di base dichiarata e infine il valore predefinito dichiarato
dall'app. Per ogni locale dai precedenza ai valori del tenant rispetto a
quelli del catalogo di base. Registra il locale effettivamente usato.
La sorgente e il compositore operano solo sul locale dell'ambito esplicito.
Per pluralizzazione e interpolazione di parametri dei testi delle notifiche
usa il [formatter dei messaggi di notifica](/tasselli-dotnet/0.32.0/en/presentation-localization#notification-message-formatter);
il testo formattato serve un formatter sottoposto a revisione separata. Tratta i messaggi come dati
semplici, evitando di eseguirli come template o di considerarli HTML
attendibile. Applica l'escape adatto al contesto di output.

Pubblica una nuova revisione persistente ogni volta che cambia il
contenuto. Cache e invalidazione devono considerare autorità, tenant,
app, locale, revisioni dei cataloghi e qualsiasi altro ambito di
visibilità. Per valori formattati includi anche fuso orario, formato e
regole di valuta e unità minori. Se manca una sorgente o una funzionalità,
il prodotto deve integrarla esplicitamente. Il catalogo di un altro tenant
rimane fuori dall'ambito autorizzato.

L'incremento iniziale verifica isolamento tra richieste, indipendenza dei
valori tecnici dalla cultura, negoziazione deterministica, visualizzazione
nel fuso orario e isolamento per namespace e revisione. Al consumer
spettano la persistenza e la modifica effettive dei cataloghi delle app,
la verifica degli editori, l'invalidazione tra processi, l'adozione nel BFF
e l'integrazione dei testi nel proprio frontend.

### Limiti dei cataloghi

Configurabili dalla **0.23.0**; le versioni precedenti applicano i valori
predefiniti indicati sotto. `TranslationCatalogComposer` rifiuta con una
ArgumentException un catalogo che supera un limite. Locale e revisione restano
fissi a 64 e 128 caratteri. Gli altri limiti provengono da
`TranslationCatalogOptions`:

| Opzione | Predefinito | Limite massimo | Si applica a |
| --- | --- | --- | --- |
| `MaximumMessages` | 5000 | 100000 | Chiavi di un catalogo in ingresso |
| `MaximumKeyLength` | 256 | 4096 | Caratteri di una chiave |
| `MaximumMessageLength` | 16384 | 1048576 | Caratteri di un valore |
| `MaximumCatalogLength` | 1048576 | 134217728 | Caratteri di chiavi e valori di un catalogo in ingresso |
| `MaximumComposedMessages` | 5000 | 200000 | Chiavi distinte dopo le sostituzioni del tenant |

`MaximumComposedMessages` deve essere almeno pari a `MaximumMessages`. Il
compositore rifiuta con una ArgumentException le opzioni fuori da questi
intervalli. L'overload esistente `Compose(scope, app, tenant)` mantiene i valori
predefiniti, che ammettono 1.048.576 caratteri di chiavi e valori per catalogo.
Per accettare ogni catalogo ammesso dalla validazione dell'host (5000 chiavi,
16384 caratteri per valore) quando il livello del tenant aggiunge chiavi che
l'app non definisce, alza i limiti aggregato e del risultato composto e passa le
opzioni al compositore:

```csharp
var catalogOptions = new TranslationCatalogOptions
{
    MaximumCatalogLength = 5000 * (256 + 16384),
    MaximumComposedMessages = 10_000,
};
TranslationCatalogSnapshot resolved = TranslationCatalogComposer.Compose(
    scope, app, tenant, catalogOptions);
```

Alza allo stesso modo `MaximumKeyLength` se il prodotto ammette chiavi più
lunghe di 256 caratteri, e dimensiona `MaximumCatalogLength` per quella
lunghezza. Un catalogo con limiti alzati resta in memoria una volta per ogni
snapshot composto: dimensiona la cache per il catalogo più grande che ammetti.

## JSON nel fuso della richiesta e controlli per host e worker (0.19.0)

Disponibile dalla **0.19.0**. Le impostazioni predefinite conservano gli
offset espliciti di DateTimeOffset e lasciano invariati in automatico i
valori UTC in uscita. Per i prodotti il cui BFF inoltra sempre le
intestazioni delle preferenze effettive, abilita esplicitamente l'opzione.

```csharp
services.AddTasselliPresentation(options =>
{
    options.DefaultLocale = "it-IT";
    options.SupportedLocales = ["it-IT", "en-US"];
    options.DefaultTimeZone = "UTC";
    options.AcceptAnyResolvableTimeZone = true;
    options.RequireAuthenticationMiddleware = true;
    options.RequireHttpContext = true;
});
// Register after other Tasselli JSON defaults. Numbers retain existing parsing.
services.AddTasselliRequestZoneJson();

app.UseAuthentication();
app.UseTasselliPresentation();
```

G-01 introduce `AddTasselliRequestZoneJson`, che converte tutti i
DateTimeOffset in uscita secondo `RequestPresentation.TimeZone` della
richiesta, inclusi i valori UTC del database. L'ora legale viene valutata
per ogni istante e l'istante rimane identico. Timestamp nullable,
collezioni e DTO annidati usano lo stesso convertitore. La convalida
rigorosa dell'input continua a richiedere un offset e a normalizzare in
UTC. Fuso orario del processo e cultura corrente restano intatti.
`ConfigureJson` conserva la propria policy di output finché non adotti
esplicitamente la nuova configurazione. Il comportamento di DateTime
rimane invariato (G-06). Puoi configurare `OffsetTimestampConverter`
direttamente o tramite `JsonTimeOptions.OutputZone`, mantenendo la
convalida rigorosa dell'input. I resolver con un fuso fisso sono adatti
a job con scope esplicito. Le opzioni HTTP basate sul fuso della
richiesta richiedono il middleware di presentazione. Per persistenza ed
eventi usa serializzatori separati.

G-03 richiede di registrare la presentazione **dopo UseAuthentication**
quando l'host usa l'autenticazione o ricava le preferenze dagli utenti.
Il middleware risolve la presentazione all'ingresso. Il controllo
facoltativo `RequireAuthenticationMiddleware` rileva a runtime l'ordine
inverso. Il valore predefinito è false per supportare gli host anonimi.
Risolvi la presentazione con scope solo dopo l'ingresso nel middleware.

G-04 è un miglioramento facoltativo. `JsonTimeOptions.ConfigureTimestamps` e
`ConfigureNumbers` controllano indipendentemente l'installazione dei
convertitori di date e `NumberHandling` (Strict per impostazione predefinita).
Nelle API di configurazione esistenti entrambe le opzioni valgono true
per impostazione predefinita. Imposta `ConfigureNumbers = false` per
adottare solo la configurazione delle date e mantenere l'analisi numerica
corrente. Un host può anche ripristinare le proprie opzioni numeriche. La
nuova registrazione basata sul fuso della richiesta mantiene il
comportamento numerico per impostazione predefinita. L'analisi dei
decimali resta indipendente dalla lingua.

G-05 riguarda i worker. La risoluzione DI fallisce in un worker autonomo
che omette la registrazione della presentazione, perché Tasselli non
aggiunge automaticamente quel servizio. Un job in un host API che la
registra ha un caso diverso. Senza una richiesta HTTP, storicamente la
risoluzione con scope usava i valori predefiniti configurati, per esempio
UTC/it anziché necessariamente UTC/en. `HasHttpRequest` ora
segnala l'assenza della richiesta e `RequireHttpRequest()` la rifiuta
esplicitamente. Con `RequireHttpContext = true` la rifiuta anche la
risoluzione DI. Per compatibilità il valore predefinito rimane false.
Ogni job deve caricare esplicitamente le preferenze di utente o team e
creare il proprio `RequestPresentation` immutabile.
`PresentationTimeZoneContext` in Application adatta quello stesso snapshot
agli handler `ITimeZoneContext` esistenti senza un secondo resolver.
L'autorità per utente, team e tenant rimane indipendente da entrambi i
contesti.

G-07 riguarda la chiave di cache. Vary partiziona per **intestazioni
della richiesta** indipendentemente dall'identità autenticata. Se la
risoluzione usa anche una preferenza salvata di utente o team,
contrassegna le risposte personalizzate con `Cache-Control: private`
(o no-store quando richiesto). Il solo Vary è insufficiente per
condividerle tramite CDN. Le chiavi della cache interna degli oggetti
devono includere locale e fuso orario **effettivi** e tutti gli ambiti
di visibilità. In alternativa, memorizza dati neutri in UTC e convertili
dopo il recupero. Il BFF definisce la precedenza tra preferenza salvata
dell'utente, fuso rilevato nel browser e fallback. Deve sovrascrivere
le intestazioni delle preferenze in ingresso che non sono attendibili.

G-08 estende il fallback. Con `RejectUnsupportedOverrides = false` anche
i valori espliciti malformati per locale o fuso orario ricadono nei
rispettivi valori predefiniti configurati. I flag di fallback e un evento
di debug lo segnalano. L'evento contiene solo il nome dell'intestazione.
I valori grezzi non validi restano esclusi da log e risposte. Questo
vale anche per i valori duplicati, separati da virgole, vuoti o troppo
lunghi che raggiungono il middleware. L'analisi del protocollo nel
server HTTP o nel proxy può comunque rifiutare intestazioni non valide
prima che Tasselli le elabori. La modalità rigorosa rimane l'impostazione
predefinita e la negoziazione di Accept-Language malformato rimane limitata
e rigorosa. Il rifiuto dei valori malformati in modalità permissiva,
descritto nelle sezioni precedenti, vale fino alla 0.18.0. La modifica
di compatibilità si applica solo se abiliti il fallback.

## Giorni di calendario in un fuso

Disponibile dalla **0.23.0**. `IZonedClock`, in Tasselli.Kernel.Common,
risponde a domande sui giorni di calendario in un unico fuso. `Today` è la
data corrente (`DateOnly`) in quel fuso, letta dal `TimeProvider` iniettato.
`StartOfDay(date)` è il primo istante della data ed `EndOfDay(date)` è la fine
esclusiva, uguale a `StartOfDay(date.AddDays(1))`: un giorno può durare 23, 24
o 25 ore. Interroga un intervallo con `start <= instant && instant < end`.

Quando una transizione dell'ora legale salta la mezzanotte, per esempio da
00:00 a 01:00 in America/Havana o America/Santiago, `StartOfDay` restituisce il
primo istante valido di quella data (le 01:00 con il nuovo offset). Quando la
mezzanotte si ripete perché gli orologi tornano dalle 01:00 alle 00:00,
restituisce la prima occorrenza. L'offset restituito è quello del fuso in
quell'istante.

Un ritorno all'ora solare che attraversa la mezzanotte assegna la parte
ripetuta alla data successiva, quindi `EndOfDay(d)` è sempre uguale a
`StartOfDay(d.AddDays(1))`. `StartOfDay(DateOnly.MinValue)` ed
`EndOfDay(DateOnly.MaxValue)` generano `ArgumentOutOfRangeException`.

Registra un solo clock per il fuso aziendale con
`AddTasselliZonedClock(ianaZoneId)` di Tasselli.Kernel.AspNetCore. Risolve
l'ID IANA alla registrazione, quindi un ID sconosciuto fa fallire l'avvio,
registra un `IZonedClock` singleton e aggiunge `TimeProvider.System` se l'host
non ne ha registrato uno proprio. Genera `InvalidOperationException` quando un
`IZonedClock` è già registrato. Intestazioni della richiesta come `x-timezone`
non lo spostano mai, quindi le richieste API e i job vedono lo stesso `Today`.
`AddTasselliPresentation` non registra alcun clock. Senza la registrazione,
costruiscine uno direttamente:

```csharp
services.AddTasselliZonedClock("Europe/Rome");

// Or, without DI:
var clock = new ZonedClock(
    TimeProvider.System,
    TimeZoneInfo.FindSystemTimeZoneById("Europe/Rome"));
DateTimeOffset from = clock.StartOfDay(clock.Today);
DateTimeOffset until = clock.EndOfDay(clock.Today);
```

## Formatter dei messaggi di notifica

`InboxMessagePattern` in `Tasselli.Application.Notifications` formatta i testi
delle notifiche: segnaposto con nome e selezione del plurale, un sottoinsieme di
ICU MessageFormat. È codice semplice, senza I/O e senza persistenza.
Disponibile dalla **0.32.0**.

```csharp
InboxMessagePattern pattern = InboxMessagePattern.Parse(
    "L'utente {name} ha caricato {n, plural, one {# file} other {# file}}");
InboxFormatResult result = pattern.Format(
    "it",
    new Dictionary<string, InboxMessageValue>
    {
        ["name"] = InboxMessageValue.FromText("Anna"),
        ["n"] = InboxMessageValue.FromInteger(3),
    },
    InboxFormatLimits.Text);
// result.Text: L'utente Anna ha caricato 3 file
```

`Parse` lancia `InboxPatternException` per un pattern malformato; il messaggio
indica il motivo e la posizione, mai il pattern. `Format` non lancia mai per il
contenuto: un `InboxFormatResult` fallito indica l'errore e il parametro, mai un
valore, così il chiamante può passare al testo candidato successivo.

### Sintassi

```
message   := (literal | quoted | argument)*
argument  := '{' ws name ws '}'
           | '{' ws name ws ',' ws 'plural' ws ',' ws branch (ws branch)* ws '}'
branch    := ('=' digits | 'zero' | 'one' | 'two' | 'few' | 'many' | 'other')
             ws '{' inner '}'
inner     := (literal | quoted | '#' | '{' ws name ws '}')*
ws        := Pattern_White_Space*
name      := [A-Za-z_][A-Za-z0-9_]{0,63}
```

- `ws` è l'insieme Unicode Pattern_White_Space: da U+0009 a U+000D, U+0020,
  U+0085, U+200E, U+200F, U+2028 e U+2029, quindi a capo e segni di direzione
  sono ammessi attorno ai token di un plurale.
- Un segnaposto stampa un valore di testo così com'è, o un intero come cifre
  semplici. Un ramo contiene testo, `#` (il numero, stampato come cifre
  semplici senza raggruppamento e con il suo segno) e segnaposto. Un plurale non
  può annidarsi in un ramo.
- `other` è obbligatorio. Sono malformati i rami duplicati (`one` due volte,
  `=1` e `=01`), i selettori sconosciuti, una `}` isolata fuori da un testo
  tra apici e un pattern oltre 8192 caratteri.
- È supportato solo `plural`. Date, numeri, `select` e ordinali no.

### Apostrofi

Gli apostrofi seguono la modalità `DOUBLE_OPTIONAL` di ICU:

- `''` è un solo apostrofo ovunque.
- Un apostrofo singolo apre un tratto tra apici solo se il carattere
  successivo è `{` o `}`, oppure `#` dentro un ramo di plurale. Il tratto
  arriva fino al successivo apostrofo singolo, dove `''` è un apostrofo. Un
  tratto non terminato è malformato.
- Ogni altro apostrofo è letterale: `L'utente {name}` e `dell'ordine` non
  richiedono escape, e `'{'nome'}'` stampa `{nome}`.

Un apostrofo subito prima di un segnaposto apre un tratto. `l'{name}` è
malformato (non terminato), mentre `l'{name} dell'ordine` è valido ma inghiotte
il segnaposto e stampa `l{name} dellordine`. Di' ai traduttori di scrivere
`l''{name}` o di usare U+2019 (virgoletta singola destra), che è testo
semplice. `InboxMessagePattern.Parameters` elenca i segnaposto che il pattern
usa davvero e `Unused` restituisce i parametri dichiarati che non usa: così un
controllo all'avvio trova un segnaposto inghiottito.

### Plurali

Un ramo esatto `=N` ha la precedenza. Altrimenti la categoria cardinale CLDR
dell'intero per il locale del testo sceglie il ramo, e `other` è il ripiego. Il
segno è ignorato per la categoria. Un locale è un tag BCP 47 con trattini; si
risolve con la propria regola, poi con quella di ogni genitore (`it-CH`, poi
`it`), senza distinguere maiuscole.

`InboxPluralRules.Cldr` contiene una tabella generata per 16 lingue: ar, cs,
de, en, es, fr, hr, it, nl, pl, pt, ro, ru, sk, sl e uk. Proviene da CLDR 49
(release 49.0.0 di cldr-json, `plurals.json`, fissata con SHA-256 nel file
generato), e `InboxPluralRules.CldrVersion` ne registra la versione. I
messaggi formattano solo interi, quindi le regole sono valutate senza cifre
decimali e senza esponente compatto: in it, fr, es e pt, 1000000 e i suoi
multipli sono `many`. `pt` è la regola brasiliana (0 e 1 sono `one`), e la tabella contiene anche
`pt-PT`, l'unica regola regionale che CLDR definisce per queste lingue (solo 1
è `one`). Ogni altra regione usa la regola del genitore. Un prodotto aggiunge
una lingua o una regione, o ne sostituisce una, con `With` e passa le regole a
`Format`:

```csharp
InboxPluralRules rules = InboxPluralRules.Cldr.With(
    "pt-PT", n => n == 1 ? InboxPluralCategory.One : InboxPluralCategory.Other);
```

Un locale senza regola fa fallire `Format` con `MissingPluralRule` ogni volta
che il pattern ha un plurale, anche se un ramo esatto `=N` corrisponderebbe. `Supports` permette a un controllo all'avvio di
rifiutare un tale locale. Rigenera la tabella con
`dotnet run --project tools/Tasselli.Notifications.Cldr.Tool`; lo strumento
scarica la release fissata, rifiuta un file con hash diverso e riscrive la
tabella e i campioni dei test byte per byte uguali a ogni esecuzione
(`-- --check` si limita a confrontare).

### Valori e output

- Ogni parametro usato dal pattern va passato, anche se si trova in un ramo non
  scelto; i valori in più sono ignorati. Gli argomenti di un plurale devono
  essere interi, e gli interi devono stare entro +/- (2^53 - 1).
- I valori di testo perdono i caratteri Cc e Cf (controlli bidi, caratteri a
  larghezza zero e altri caratteri di formato), i caratteri tag (da U+E0000 a
  U+E007F), i controlli di annotazione interlineare (da U+FFF9 a U+FFFB) e i
  caratteri di formato deprecati (da U+206A a U+206F); U+2028 e U+2029
  diventano uno spazio. Sono tagliati a 120 caratteri
  su un confine di elemento di testo, con `...` compresi nei 120. Un valore non
  viene mai riesaminato, quindi graffe e apostrofi in un valore restano testo.
- Il risultato mantiene ZWJ, ZWNJ, LRM e RLM del testo del traduttore, e
  rimuove i controlli bidi di embedding, override e isolate (da U+202A a U+202E,
  da U+2066 a U+2069), i caratteri tag, di annotazione e di formato deprecati
  sopra e i Cc tranne l'a capo. I surrogati isolati sono
  scartati ovunque. `InboxFormatLimits.Title` è una riga di al massimo 160
  caratteri, dove un a capo, U+2028 o U+2029 del pattern diventa uno spazio, e
  `InboxFormatLimits.Text` mantiene gli a capo fino a 1000. Un testo
  più lungo è tagliato su un confine di elemento di testo con `...` dentro il
  limite, e nessuna formattazione fallisce per la lunghezza. Le lunghezze
  contano unità di codice UTF-16.

L'output è testo semplice per l'interfaccia; un template di posta lo codifica
per l'HTML. I client di posta possono trasformare indirizzi e URL del testo
semplice in link, quindi non passare URL controllati dall'utente come
parametri.

## Guide di integrazione correlate

Usa [la prima API](/tasselli-dotnet/0.32.0/en/first-api) come host minimo
e l'[integrazione BFF](/tasselli-dotnet/0.32.0/en/bff-authentication) per
trasportare le preferenze attraverso un canale attendibile.
