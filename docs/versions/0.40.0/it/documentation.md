# Consultare la documentazione e contribuire

La pipeline di contenuti indipendente dal frontend è disponibile. Il primo consumer è tasselli-dotnet stesso. Un futuro SDK delle
app potrà riutilizzare il contratto una volta definite le regole di
contribuzione e visibilità.

## Sorgenti dei contenuti

docs/documentation.json dichiara esplicitamente pagine, progetti dei
pacchetti ed esempi. Le spiegazioni sono scritte in Markdown. ID di pagina
stabili generano percorsi versionati. Il tool convalida e riscrive i link
doc:page-id. I token degli esempi inseriscono fixture sorgente revisionate,
evitando copie separate del codice eseguibile.

Roslyn ricava i simboli delle API pubbliche dai metadati compilati. L'exporter
legge gli assembly di destinazione senza eseguirli. Le sintesi XML provengono
dall'XML del compilatore o dai commenti sorgente associati tramite l'ID di
documentazione del compilatore, senza espandere le inclusioni di file.
Il conteggio delle sintesi mancanti è in catalog.json. Tutorial e spiegazioni
per i membri privi di documentazione devono essere scritti dagli autori.

## Generare un bundle

Esegui la build Release, poi lancia il comando dalla radice del checkout.

```sh
dotnet run --project tools/Tasselli.Documentation.Tool -c Release --no-build -- . docs/documentation.json artifacts/documentation/0.40.0
```

Scegli una destinazione nuova. L'exporter convalida tutti i contenuti,
scrive in una directory temporanea e pubblica la directory completa
rinominandola. Una destinazione già esistente viene protetta da
sovrascritture. Con la versione fissata dell'SDK .NET, lo stesso comando
funziona su Windows, Linux e macOS.

## Contratto del frontend

| Artefatto | Scopo |
| --- | --- |
| catalog.json | Versione dello schema, prodotto, versione, canale, lingua, gruppi ordinati, metadati delle pagine, percorsi, sorgenti, hash e ancore dei titoli |
| pages/*.md | Contenuto versionato con link alla documentazione risolti ed esempi dal sorgente |
| api.json | ID di documentazione stabili del compilatore, tipi di simboli, firme, sintesi, descrizioni dei parametri e dei valori restituiti |
| search.json | Titolo, sintesi, parole chiave e testo della pagina associati ai percorsi canonici |
| examples.json | Codice sorgente, linguaggio, indicazione del livello di verifica, provenienza e hash |
| manifest.schema.json | Contratto di input leggibile dagli strumenti di authoring |
| catalog/api/search/examples.schema.json | Contratti di output leggibili dagli strumenti di rendering e dai client |
| llms.txt | Indice compatto per la scoperta dei contenuti da parte degli agenti per sviluppatori |

Usa le ancore del catalogo come fonte autorevole. Il renderer deve produrre
esattamente questi ID, compresi i suffissi dei titoli duplicati. Usa il
percorso della pagina per la navigazione e Content per recuperare
l'artefatto corrispondente. L'hash copre il Markdown normalizzato in UTF-8
senza BOM. Ricerca e riferimenti API condividono la versione del bundle.

## Rendering e attendibilità

L'exporter produce soltanto contenuti e metadati. Interfaccia, HTML, CSS e
JavaScript spettano al frontend, che gestisce anche il layout, l'evidenziazione
del codice, la navigazione responsiva, l'accessibilità della ricerca e la
qualità visiva. Disabilita l'HTML grezzo e il Markdown attivo e sanifica
l'output e gli URL. Tratta il Markdown come dati ed evita di eseguirlo come
MDX. Verifica la sicurezza del rendering separatamente dalla convalida dei
contenuti.

I contenuti attuali sono documentazione per sviluppatori sottoposta a
revisione. L'eventuale accesso per tenant richiede un sistema distinto dal
bundle statico pubblico. Un futuro endpoint di documentazione a visibilità limitata
dovrà filtrare lato server pagine, navigazione, ricerca, metadati API e
indici per gli agenti, e partizionare le cache per autorità. Nascondere una
voce di navigazione è insufficiente.

## Struttura editoriale

Cloudflare è il riferimento principale per l'architettura delle informazioni,
insieme a Stripe e rfw. Organizza i punti d'ingresso per obiettivi e separa
tutorial, concetti, guide operative e riferimenti. Rendi chiari prerequisiti,
esempi, configurazione, limiti, risoluzione dei problemi e passaggi
successivi. Il formato portabile iniziale è Markdown semplice. Schede, riquadri
e strumenti interattivi per esplorare le API richiedono un futuro contratto
versionato del renderer. Evita componenti arbitrari incorporati da autori
esterni.

Un blocco è in uso: `:::map`, chiuso da `:::`. Il portale disegna le tabelle al suo interno
come una mappa interattiva e le lascia nella pagina. Un renderer che non conosce il blocco
mostra le tabelle. Colonne: nome, livello, dettagli, nomi delle righe che usa oppure `-`.

## Confini di estensione

L'integrazione Swashbuckle dell'host fornisce già OpenAPI. L'importazione di
OpenAPI, la generazione di varianti per i linguaggi degli SDK, la composizione
della documentazione delle app a visibilità limitata e la sostituzione del catalogo
incorporato nel MCP per sviluppatori sono attività previste per una fase
successiva.

## Pubblicazione sul portale pubblico

La documentazione pubblica è distribuita con docsp su
[docs.fabricators.dev](https://docs.fabricators.dev/tasselli/guides/overview/).
I sorgenti Markdown restano in questo repository. L'esportazione versionata
fornisce al portale condiviso le stesse guide e il riferimento API derivato
dai dati del compilatore.

Per completare la documentazione di una release, occorre importare, verificare,
generare e distribuire il progetto docsp corrispondente. Il processo iniziale
prevede una distribuzione del portale. Conserva le
versioni precedenti della documentazione e gli altri progetti del portale.
Tieni fuori dalla pubblicazione configurazioni di runtime private, token e
log generati.

Prima dell'importazione, verifica i contenuti generati contro i valori SHA-256
del catalogo. Mantieni disponibili i file JSON originali del catalogo e delle
API come download versionati per gli strumenti client.
