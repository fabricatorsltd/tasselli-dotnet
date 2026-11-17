# Usare istanti UTC e impostazioni cultura invarianti nei protocolli

Disponibile dalla **0.15.0**. I metodi di configurazione sono assenti nella
0.14.0. Il contratto è indipendente dalla lingua e dal fuso orario della
macchina.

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
offset numerico e normalizza DateTimeOffset in UTC. I valori DateTime letti
vengono convertiti in UTC. In scrittura, rifiuta i DateTime in un fuso diverso
da UTC e lascia fuori dal calcolo il fuso locale del server. I timestamp
nullable usano gli stessi convertitori. Stringhe localizzate come `"1.234,56"`
non sono numeri JSON adatti agli importi. Usa `decimal`, regole esplicite per
valuta e unità minori e un arrotondamento esplicito. Per gli importi contabili
evita la virgola mobile binaria. CSV e importazioni devono dichiarare cultura
e regole per risolvere le ambiguità separatamente dai protocolli tecnici JSON.

Confronta direttamente gli istanti DateTimeOffset, normalizzali con
ToUniversalTime prima di salvarli o trasmetterli e ricava da questi istanti
i timestamp Unix. Evita di confrontare DateTime.Unspecified con UTC o di
ricavare un fuso mancante dalla macchina di distribuzione. Usa
TimeProvider.GetUtcNow per l'istante corrente. La policy di tolleranza allo
scarto degli orologi si applica agli istanti effettivi, indipendentemente
dall'ora locale scritta come testo.

Le date di dominio, come data della fattura, periodo fiscale e scadenza,
rimangono DateOnly. Convertirle nella mezzanotte UTC ne cambierebbe il
significato. Per le ricorrenze usa il fuso orario di dominio e le regole
dell'ora legale configurati esplicitamente. Cronos restituisce già l'istante
convertito in UTC. Per formattare e analizzare stringhe tecniche passa
CultureInfo.InvariantCulture e confronta gli identificatori con Ordinal.
La rappresentazione numerica integrata di JSON è indipendente dalla cultura
anche quando il chiamante sceglie una cultura locale per la presentazione.

La configurazione mantiene disponibili le banche dati dei fusi orari e delle
culture della piattaforma, senza modificare `TZ` o attivare la modalità di
globalizzazione invariante. Deve funzionare su Windows, Linux e macOS senza
scegliere il fuso locale della macchina. L'adozione da parte del consumer,
le migrazioni dello schema e dei dati e la localizzazione del frontend del
prodotto richiedono operazioni esplicite.
