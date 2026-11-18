# Analizzare i tempi delle richieste al backend

Correla log strutturati e tracce ed esponi il contributo del server a un
futuro pannello sulle prestazioni della pagina senza divulgare query SQL o
input sensibili.

## Configurare l'host

AddFabricatorsObservability configura il formato JSON compatto di Serilog,
la correlazione delle tracce e le risorse OpenTelemetry. Fornisci ServiceName
e ServiceVersion. Gli exporter OTLP si attivano solo quando configuri
esplicitamente OtlpEndpoint. Un worker che produce log può usare questo
pacchetto indipendentemente dagli adattatori ASP.NET o EF.

AddFabricatorsHttpDiagnostics e UseFabricatorsRequestDiagnostics aggiungono
misurazioni delle richieste. L'interceptor EF facoltativo misura la durata
dei comandi senza raccogliere testo SQL o parametri. Aggiungi span di dominio
per le operazioni di prodotto significative ed escludi dai nomi degli span
il contenuto dei documenti, le credenziali e gli identificatori dei clienti.

## Contratto dei tempi di risposta

Server-Timing descrive il lavoro del backend fino **all'inizio della
risposta**. Lo streaming completo della risposta, il rendering nel browser e
il caricamento della pagina richiedono altre misurazioni. Le misurazioni di
cache e database possono sovrapporsi. Consideralo prima di sommarle alla durata
della richiesta.

Il frontend può correlare una traccia autorizzata con le proprie misure di
richiesta, idratazione e rendering, da cui ricava il grafico finale sui tempi
di caricamento. Timing-Allow-Origin tra origini diverse e la propagazione
tramite BFF richiedono una policy esplicita del prodotto.

## Controllare l'esposizione dei dati diagnostici

Dalla 0.14.0, tempi e tracce restano nascosti per impostazione predefinita,
anche in Development. Usa il
[controllo pubblico di autorizzazione](/dotnet-foundation/0.21.4/en/authorization)
per richiedere sia l'abilitazione esplicita nell'ambiente sia il permesso
diagnostico corrente. Per compatibilità, l'API di basso livello conserva una
deroga esplicita per Development o una `DisclosurePolicy` definita dal
prodotto. La release 0.13.0 abilitava l'esposizione in Development per
impostazione predefinita. La modifica al sorgente cambia tale impostazione.
Una singola intestazione del chiamante o un singolo ruolo non basta per
abilitare la diagnostica. Mantieni `Cache-Control: no-store` nel BFF o nel proxy
e tieni la telemetria interna indipendente dall'esposizione nella risposta.

Dalla **0.16.0**, il controllo pubblico valuta la policy registrata senza
generare un log di errore di autorizzazione o bloccare la richiesta in caso
di normale rifiuto dell'esposizione. L'autorizzazione dell'endpoint continua
a usare le policy ASP.NET e a registrare i rifiuti. I requisiti aggiuntivi
della policy e gli adattatori che verificano i permessi correnti continuano a
valere. Il middleware di basso livello accetta anche `DisclosurePredicate`.
Quando è presente, un risultato false esclude la deroga di Development e la
policy precedente.

Il middleware omette le intestazioni di timing, traccia e JSON se la risposta
dichiara direttive di cache o riconvalida, oppure contiene validatori o
metadati della cache. Mantiene le intestazioni esistenti, incluse quelle per
la cache CDN pubblica. Mantiene una policy no-store già presente e la
aggiunge quando l'esposizione è consentita e la risposta è priva di una
policy di cache. Posiziona la diagnostica all'esterno dei componenti che
scrivono nella cache delle risposte, affinché il callback OnStarting legga la
loro policy finale. Il BFF deve preservare questo confine ed escludere i
tempi privati dalle risposte pubbliche memorizzate in cache.

Dalla 0.16.0 vengono conservati gli errori dei comandi EF e dell'host,
incluse le eccezioni all'avvio. Per impostazione predefinita, le query SQL
riuscite e gli eventi ASP.NET grezzi di inizio e fine richiesta restano
soppressi. Foundation fornisce eventi di completamento con dati filtrati.
`ObservabilityOptions.IncludeFrameworkRequestLogs` abilita esplicitamente gli
eventi grezzi quando servono all'host. Possono contenere URL completi e
duplicare i log di completamento. Per i comandi SQL falliti rimane attivo
l'oscuramento predefinito dei parametri di EF. I valori letterali nelle query
SQL e EnableSensitiveDataLogging possono comunque esporre dati. La pulizia
del testo SQL resta a carico del prodotto.

## Verificare la distribuzione

Controlla i log strutturati in locale, quindi verifica l'identità della risorsa
e la propagazione delle tracce sul collector effettivo. La suite di accettazione
loopback di Foundation copre l'ambiente locale. Verifica separatamente il
collector, le policy di rete e le impostazioni di conservazione del cliente.

Approfondisci con l'[API di osservabilità](/dotnet-foundation/0.21.4/en/api.fabricators.observability)
e l'[API di diagnostica HTTP](/dotnet-foundation/0.21.4/en/api.fabricators.observability.aspnetcore).
