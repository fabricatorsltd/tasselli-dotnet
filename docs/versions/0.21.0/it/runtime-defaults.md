# Usare istanti UTC e impostazioni cultura invarianti nei protocolli

Disponibile dalla **0.15.0**. La **0.18.0** preserva gli offset espliciti in
uscita per DateTimeOffset e aggiunge una policy esplicita di uscita solo in UTC.
Le versioni dalla 0.15.0 alla 0.17.0 normalizzano in UTC sia l'ingresso sia
l'uscita. I metodi di configurazione sono assenti nella 0.14.0. Il contratto è
indipendente dalla lingua e dal fuso orario della macchina.

Chiama `FoundationRuntime.UseInvariantCulture()` di `Fabricators.Kernel.Common`
all'avvio dell'eseguibile, prima di costruire l'host, leggere le impostazioni
tecniche o avviare i worker. Il metodo imposta le culture correnti e
predefinite, anche per l'interfaccia utente, dei thread su InvariantCulture.
La registrazione di altri servizi Foundation lascia intatta la cultura globale
del processo. Per la presentazione agli utenti usa esplicitamente la cultura
richiesta e tienila separata da quella usata per calcolare hash e salvare dati.

Configura i serializzatori sotto il tuo controllo con
`FoundationRuntime.ConfigureJson(options)`. Per le Minimal API di ASP.NET usa
`ConfigureHttpJsonOptions`. Per MVC, configura le relative opzioni JSON
separate. Configura esplicitamente anche i serializzatori per la persistenza e
gli eventi. Foundation lascia intatti i payload memorizzati e le impronte
esistenti.

La configurazione richiede token JSON numerici e timestamp ISO con Z o un
offset numerico. In **ingresso**, DateTimeOffset viene normalizzato in UTC. In
**uscita**, conserva l'offset esplicito scelto dall'handler. Un handler che
converte un istante secondo l'intestazione risolta `x-timezone: Europe/Rome` può
restituire `"2026-11-17T20:45:00+01:00"`. La serializzazione conserva quel valore
e lascia intatti gli altri timestamp. L'istante è lo stesso di
`"2026-11-17T19:45:00Z"`.

I prodotti che richiedono un output esclusivamente in UTC possono abilitarlo
esplicitamente.

```csharp
FoundationRuntime.ConfigureJson(options, new JsonTimeOptions
{
    NormalizeOutputToUtc = true,
});

// ASP.NET Minimal API host configuration:
services.AddFoundationRuntimeDefaults(time => time.NormalizeOutputToUtc = true);
```

`JsonTimeOptions` si trova in `Fabricators.Kernel.Common`. La policy di output
viene fissata alla registrazione, quindi le modifiche successive non incidono
sulla serializzazione. Configurala prima di usare il serializzatore. Una nuova
configurazione sostituisce i convertitori di Foundation, senza duplicarli o
rimuovere quelli di altre librerie. Per serializzatori che scrivono dati
persistenti, payload firmati e impronte già in uso, mantieni esplicitamente
l'output solo in UTC per conservare la rappresentazione precedente prima di
adottare questa modifica.

I valori DateTime letti vengono convertiti in UTC. **Per scrivere un DateTime
serve `Kind == Utc`**. `Local` e `Unspecified` generano `JsonException`, che può
far fallire una risposta HTTP in fase di serializzazione. I DateTime caricati
da EF possono avere `Kind == Unspecified`. Prima di esporli in una risposta,
convertili in DateTimeOffset in base al contratto di persistenza e a un fuso
orario esplicito, oppure assegna loro il tipo UTC solo se hai verificato che
il valore salvato rappresenti un istante UTC. Un orario locale arbitrario
richiede una conversione consapevole del fuso di origine. Le stesse regole si
applicano ai timestamp nullable.
Stringhe localizzate come `"1.234,56"` non sono numeri JSON adatti agli importi.
Usa `decimal`, regole esplicite per valuta e unità minori e un arrotondamento
esplicito. Per gli importi contabili evita la virgola mobile binaria. CSV e
importazioni devono dichiarare cultura e regole per risolvere le ambiguità
separatamente dai protocolli tecnici JSON.

Confronta direttamente gli istanti DateTimeOffset, normalizzali con
ToUniversalTime prima di salvarli e ricava da questi istanti i timestamp Unix.
Le risposte destinate alla presentazione possono conservare un offset scelto
esplicitamente. Le regole UTC di dominio e persistenza restano valide.
Confronta solo istanti con un riferimento temporale noto. Evita di confrontare
DateTime.Unspecified con UTC o di ricavare un fuso mancante dalla macchina di
distribuzione. Usa TimeProvider.GetUtcNow per l'istante corrente. La policy di
tolleranza allo scarto degli orologi si applica agli istanti effettivi.

Le date di dominio, come data della fattura, periodo fiscale e scadenza,
rimangono DateOnly. Convertirle nella mezzanotte UTC ne cambierebbe il
significato. Per le ricorrenze usa il fuso orario di dominio e le regole
dell'ora legale configurati esplicitamente. Cronos restituisce già l'istante
convertito in UTC. Per formattare e analizzare stringhe tecniche passa
CultureInfo.InvariantCulture e confronta gli identificatori con Ordinal.
La rappresentazione numerica integrata di JSON è indipendente dalla cultura
anche quando il chiamante sceglie una cultura locale per la presentazione.

Se metti in cache una risposta già localizzata, differenzia le voci per fuso
orario e cultura risolti. Puoi anche memorizzare dati neutri in UTC e convertirli
per la presentazione dopo averli letti dalla cache. Per partizionare la cache
interna degli oggetti servono chiavi dedicate oltre a HTTP `Vary`.

La configurazione mantiene disponibili le banche dati dei fusi orari e delle
culture della piattaforma, senza modificare `TZ` o attivare la modalità di
globalizzazione invariante. Deve funzionare su Windows, Linux e macOS senza
scegliere il fuso locale della macchina. L'adozione da parte del consumer,
le migrazioni dello schema e dei dati e la localizzazione del frontend del
prodotto richiedono operazioni esplicite.

## Altre policy esplicite (0.19.0)

Disponibili dalla **0.19.0**. Restano validi i valori predefiniti della 0.18.0
descritti sopra. `JsonTimeOptions.ConfigureTimestamps` e `ConfigureNumbers`
hanno valore predefinito true. Disabilita `ConfigureNumbers` per mantenere
`JsonNumberHandling` quando adotti la convalida delle date. Disabilita
`ConfigureTimestamps` per configurare solo i numeri. Disabilitare una delle due
opzioni lascia in vigore la policy esistente. `NumberHandling` è configurabile
indipendentemente e ha valore predefinito Strict. L'analisi di importi
monetari secondo una cultura richiede un parser dedicato.

Per i serializzatori con fuso fisso esplicito, `OutputZone` risolve un
TimeZoneInfo per ogni scrittura di DateTimeOffset. È incompatibile con
NormalizeOutputToUtc. Il convertitore riutilizzabile `OffsetTimestampConverter`
mantiene la stessa lettura rigorosa con normalizzazione in UTC. Evita di
acquisire un servizio con scope nelle opzioni globali di serializzazione.
Negli host HTTP usa la
[registrazione JSON basata sul fuso della richiesta](/dotnet-foundation/0.21.0/en/presentation-localization#request-zone-json-and-hostbackground-controls-0190).
Per ogni richiesta corrente usa le preferenze già risolte e genera un errore
se manca la richiesta o il middleware.

G-06 mantiene il contratto di uscita di DateTime. Il tipo UTC viene scritto
con Z. I tipi Local e Unspecified generano un'eccezione. Preferisci DTO con
DateTimeOffset. Per colonne SQL Server datetime2 verificate come contenitori
di istanti UTC, il consumer può applicare esplicitamente un convertitore di
valori o una convenzione EF a quelle proprietà e leggerle con
`DateTime.SpecifyKind(value, DateTimeKind.Utc)`. Convalida UTC in scrittura,
documenta l'invariante di persistenza ed escludi le proprietà che
rappresentano orari locali o date di dominio. Evita di assegnare UTC in
questo modo a valori arbitrari in ingresso o a timestamp Local. Per timestamptz
di PostgreSQL usa il mapping UTC nativo. Spetta al consumer decidere mapping e
migrazioni. Le modifiche al modello EF richiedono il suo intervento.
