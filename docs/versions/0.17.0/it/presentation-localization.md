# Presentazione della richiesta e traduzioni delle app a runtime

Disponibile dalla **0.15.0**. Le API descritte qui sono assenti nella 0.14.0.

`AddFoundationPresentation` e `UseFoundationPresentation` forniscono un
`RequestPresentation` con scope, mantenendo CurrentCulture/CurrentUICulture.
I locale e i fusi orari supportati sono dichiarati esplicitamente e risolti
all'avvio, indipendentemente dalle impostazioni predefinite della macchina.
Le preferenze predefinite sono en-US e UTC. Un consumer può abilitare, ad
esempio, it-IT ed Europe/Rome. L'accesso al tenant richiede un'autorizzazione
separata.

## Contratto HTTP/BFF

Le intestazioni configurabili predefinite coincidono con quelle di sfeedo,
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
policy di rifiuto o fallback. Per sfeedo imposta it-IT, i locale supportati
[it-IT, en-US], il fuso Europe/Rome, `RejectUnsupportedOverrides = false` e
`AcceptAnyResolvableTimeZone = true`. Cultura corrente e timestamp UTC
canonici restano intatti.

Le risposte dichiarano `Content-Language`, `x-resolved-locale` e
`x-resolved-timezone`. Il middleware integra in Vary le due intestazioni
delle preferenze e Accept-Language. Abilitalo sulle route che restituiscono
contenuti localizzati per evitare variazioni superflue sulle route tecniche.
La presenza di Vary è insufficiente per rendere memorizzabili in cache
pubblica le risposte autenticate o specifiche di un tenant.

Il browser di example product comunica solo con il suo BFF. Il BFF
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

## Contratto dei cataloghi a runtime

`ITranslationCatalogSource`, in Fabricators.Application.Localization,
legge a runtime l'ambito esatto autorizzato di autorità, app, tenant e
locale. Un tenant null identifica il catalogo di base dell'app.
`TranslationCatalogComposer` copia il catalogo di base per il locale
esatto, entro limiti prefissati, e le eventuali sostituzioni per il tenant
corrispondente in uno snapshot immutabile. La chiave di cache dello
snapshot è vincolata ad ambito, locale e revisione. La composizione è
limitata ad app, tenant e locale indicati.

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
Per pluralizzazione, interpolazione di parametri e testo formattato serve
un formatter sottoposto a revisione separata. Tratta i messaggi come dati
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
spettano la persistenza e la modifica effettive dei cataloghi delle app example product,
la verifica degli editori, l'invalidazione tra processi, l'adozione nel BFF
e l'integrazione dei testi nel proprio frontend.
