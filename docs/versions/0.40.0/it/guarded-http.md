# Chiamare URL dei clienti con il client protetto

Quando un tenant o un cliente sceglie l'URL che il tuo prodotto chiama (un
endpoint webhook, un callback di integrazione, un feed da importare), un normale
`HttpClient` gli permette di puntare il tuo server verso la sua stessa rete: un
endpoint di metadati del cloud, una porta di amministrazione su loopback, un
database su un indirizzo privato. Si chiama server-side request forgery (SSRF).

`GuardedHttpClientFactory` in `Tasselli.Kernel` (namespace
`Tasselli.Kernel.Net`) crea un client che rifiuta ogni indirizzo non pubblico,
controlla gli indirizzi a cui si connette davvero, non segue mai un redirect e
non usa mai un proxy. Non richiede registrazione; un host che non lo chiama non
vede nessun cambiamento.

## Qualsiasi destinazione pubblica

```csharp
HttpClient client = GuardedHttpClientFactory.Create(new GuardedHttpOptions
{
    Destinations = GuardedDestinations.AnyPublic,
});
```

Crea un client per ogni insieme di opzioni e tienilo per tutta la vita
dell'host, come faresti con qualsiasi `HttpClient`. Invia con i metodi
asincroni; un `Send` sincrono lancia `NotSupportedException`, perché salterebbe
i controlli.

## Solo endpoint registrati

Un ambiente sandbox che può raggiungere solo gli endpoint registrati dal suo
tenant risponde a ogni richiesta in `AllowAsync`:

```csharp
HttpClient client = GuardedHttpClientFactory.Create(new GuardedHttpOptions
{
    Destinations = GuardedDestinations.AllowList,
    AllowAsync = (request, ct) => registry.IsRegisteredAsync(
        request.Options.TryGetValue(SandboxKey, out string? sandbox) ? sandbox : null,
        request.RequestUri!, ct),
});
```

Il callback viene eseguito per ogni richiesta, prima che un nome venga risolto.
`false` o un'eccezione rifiutano la richiesta. La regola degli indirizzi vale
comunque per gli endpoint che ammette. `AllowList` senza `AllowAsync`, o
`AllowAsync` in modalità `AnyPublic`, fanno fallire `Create`.

## Cosa attraversa una richiesta

1. **Prima della rete.** L'URL è assoluto, al massimo di 2048 caratteri, senza
   informazioni utente né frammento, `https` (salvo che `RequireHttps` sia
   spento) e su una porta ammessa. L'host è al massimo di 253 caratteri, non è
   un'etichetta singola (`intranet`) salvo che `AllowSingleLabelNames` sia
   attivo, e non termina in `.localhost`, `.local`, `.internal` o `.home.arpa`.
   La richiesta non imposta un header `Host`, chiede al massimo HTTP/2 e mai
   `RequestVersionOrHigher`. Un host IP letterale deve superare la regola degli
   indirizzi e i tuoi divieti. In modalità `AllowList` risponde `AllowAsync`.
2. **Connessione.** Il nome viene risolto una sola volta. Quando **una
   qualsiasi** risposta non supera la regola degli indirizzi o i tuoi divieti,
   la richiesta è rifiutata, quindi un nome che mescola un indirizzo pubblico e uno privato non
   può essere usato. Al massimo `MaximumCandidates` indirizzi delle famiglie
   scelte vengono provati in ordine, ciascuno con il proprio
   `ConnectTimeoutPerCandidate`, e il socket si connette all'indirizzo che è
   stato controllato. Una seconda risoluzione non può sostituirlo: è la difesa
   dal DNS rebinding. TLS valida comunque il certificato rispetto al nome
   dell'host.
3. **Risposta.** Un `3xx` ti viene restituito così com'è e non viene mai
   seguito. Del corpo vengono letti al massimo `MaximumResponseBytes` byte. Con
   `Truncate` il resto viene scartato e la connessione chiusa; con `Fail` un
   corpo più lungo è rifiutato. Un corpo troncato è fatto dei byte grezzi con
   gli header del contenuto originali, `Content-Encoding` compreso, quindi un
   corpo compresso o multibyte tagliato potrebbe non decodificarsi.

Il client non usa mai un proxy, qualunque cosa dicano `HTTPS_PROXY` o
`HttpClient.DefaultProxy`: il controllo degli indirizzi avviene nel callback di
connessione, che un proxy aggirerebbe. Gli host dietro un proxy di uscita
obbligatorio non possono usarlo.

Il client non scarica nemmeno certificati. Un server deve inviare i suoi certificati
intermedi: l'URL di uno mancante lo sceglie il certificato del server, e quel
download non passerebbe dalla regola degli indirizzi. Un server che non li invia
viene rifiutato, anche dove un browser lo accetta.

## Opzioni

| Opzione | Predefinito | Intervallo |
| --- | --- | --- |
| `Destinations` | `AnyPublic` | `AnyPublic`, `AllowList` |
| `AllowAsync` | nessuno | Obbligatorio in `AllowList`, rifiutato in `AnyPublic` |
| `RequireHttps` | `true` | `false` accetta anche `http` |
| `AllowedPorts` | 443, 8443 | Porte da 1 a 65535; vuoto accetta ogni porta |
| `AddressFamilies` | `Any` | `Any`, `IPv4Only`, `IPv6Only` |
| `PrivateNetwork` | `Refuse` | `Refuse`, `AllowPrivate` |
| `AllowSingleLabelNames` | `false` | `true` solo con `AllowPrivate` |
| `DeniedNetworks` | vuoto | Reti rifiutate oltre alla regola; nessun prefisso IPv4 mappato, nessun `0.0.0.0/0` |
| `DenyAddress` | nessuno | `true` o un'eccezione rifiutano l'indirizzo |
| `ExclusiveTrustedRoots` | vuoto, le radici di sistema | Certificati CA autoemessi senza chiave privata, almeno uno valido ora |
| `MaximumCandidates` | 4 | Da 1 a 16 |
| `ConnectTimeoutPerCandidate` | 3 secondi | Da 100 millisecondi a 30 secondi |
| `Timeout` | 15 secondi | Da 1 a 120 secondi, per l'intera richiesta |
| `MaximumResponseBytes` | 64 KiB | Da 0 a 16 MiB |
| `ResponseOverflow` | `Truncate` | `Truncate`, `Fail` |
| `MaximumResponseHeadersKilobytes` | 32 | Da 1 a 256 |
| `PooledConnectionLifetime` | 2 minuti | Da zero a 1 ora |
| `PooledConnectionIdleTimeout` | 30 secondi | Da zero a 1 ora |
| `MaxConnectionsPerServer` | 4 | Da 1 a 256 |
| `SuppressActivityHeaders` | `false` | `true` non invia [header di trace](/tasselli-dotnet/0.40.0/en/guarded-http#send-no-trace-headers) |

`Create` copia e controlla le opzioni e lancia `ArgumentException` per un valore
fuori intervallo. Cambiare l'oggetto delle opzioni in seguito non cambia il
client.

Tieni le porte a 443 e 8443 salvo che un cliente ne abbia davvero bisogno di
un'altra: un elenco di porte aperto permette a un tenant di usare il tuo server
per sondare porte arbitrarie di terzi.

## Rifiuti

Ogni rifiuto lancia `GuardedDestinationException`, un `HttpRequestException`,
con un unico messaggio fisso. `Reason` dice al tuo codice cosa è successo:

| `Reason` | Quando |
| --- | --- |
| `Url` | L'URL, l'header `Host`, la versione HTTP o un host IP letterale è stato rifiutato prima della rete |
| `NotAllowed` | `AllowAsync` ha risposto `false` o ha lanciato un'eccezione |
| `NonPublicAddress` | Il nome si è risolto in almeno un indirizzo che la regola, `DeniedNetworks` o `DenyAddress` rifiutano |
| `NoAddress` | Il nome non si è risolto, o non è rimasto alcun indirizzo delle famiglie scelte |
| `Unreachable` | Nessun candidato ha accettato una connessione in tempo |
| `Overflow` | Il corpo superava il limite con `ResponseOverflow = Fail` |

Usa `Reason` solo per i tuoi log e segnali di rilevamento. Non mostrarlo mai a
un tenant, in un messaggio di errore, in un registro delle consegne o in una
pagina di stato: distinguere `NonPublicAddress` da `NoAddress` dice al tenant
quali nomi interni esistono, e il client diventa una mappa della tua rete.
Mostra al tenant che la chiamata è fallita, niente di più.

## Reti private

`PrivateNetwork = AllowPrivate` rende raggiungibili 10.0.0.0/8, 100.64.0.0/10,
172.16.0.0/12, 192.168.0.0/16 e fc00::/7, per gli host che chiamano servizi su
una rete isolata. 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, ::/128, ::1/128,
fe80::/10 e ogni altro blocco della tabella restano rifiutati. Preferisci
`AllowList` con gli endpoint esatti, così un tenant non può raggiungere ogni
servizio privato. Alcuni cloud offrono i propri servizi dentro le reti che
`AllowPrivate` apre. Il client rifiuta sempre fd00:ec2::/32 (AWS), fd20:ce::254
(Google Cloud) e fd00:c1::a9fe:a9fe (Oracle Cloud), e l'indirizzo pubblico
168.63.129.16 (Azure). Un altro, come `100.100.100.200` in 100.64.0.0/10, richiede
una voce in `DeniedNetworks`: `100.100.100.200/32`.

Anche così un nome host deve contenere un punto. `AllowSingleLabelNames = true`
accetta anche un'etichetta singola come `receiver`, il nome di un servizio in
un container o in staging, e `Create` lo rifiuta senza `AllowPrivate`.
`localhost`, `local` e `internal` restano rifiutati. Il resolver può
completare un'etichetta singola con i domini di ricerca della macchina e, su
alcuni sistemi, chiedere alla rete locale con la risoluzione dei nomi
multicast, a cui può rispondere qualunque macchina del segmento, quindi il
nome può arrivare a un indirizzo diverso da quello che ti aspetti. Ogni
risposta passa comunque la regola degli indirizzi e i tuoi divieti alla
connessione, quindi un'etichetta singola non raggiunge alcun indirizzo che
`AllowPrivate` non apra già, e mai loopback o link-local, dove si trova
169.254.169.254. Un indirizzo di metadati dentro una rete che `AllowPrivate`
apre resta raggiungibile, a meno che `DeniedNetworks` non lo rifiuti. Un punto finale (`receiver.`) salta i domini di ricerca.

## Vietare altri indirizzi

Alcuni servizi si fidano del tuo indirizzo pubblico di uscita come origine,
quindi un tenant che punta il client verso quell'indirizzo ne prende in
prestito la fiducia. `DeniedNetworks` rifiuta altre reti in forma CIDR;
`DenyAddress` risponde per ogni indirizzo, per un elenco che cambia mentre
l'host gira:

```csharp
using System.Net;

var options = new GuardedHttpOptions
{
    // The address your own traffic leaves from, which some services trust.
    DeniedNetworks = [new IPNetwork(egressAddress, 32)],
};
using HttpClient client = GuardedHttpClientFactory.Create(options);
```

Entrambi agiscono dove agisce la regola degli indirizzi: su un host IP
letterale prima della rete e su ogni indirizzo risolto alla connessione, quindi
una seconda risoluzione non può aggirarli. Un indirizzo vietato è rifiutato
come uno non pubblico: `Url` per un letterale, `NonPublicAddress` per un nome
con almeno una risposta vietata. Un indirizzo IPv6 mappato su IPv4 è letto come
IPv4, quindi `DenyAddress` non vede mai la forma mappata; `Create` rifiuta un
prefisso IPv4 mappato in `DeniedNetworks`, perché non corrisponderebbe mai.
Rifiuta anche una voce di default, probabilmente un valore che non è stato
letto dalla configurazione, e `0.0.0.0/0`, che .NET considera uguale a essa;
per rifiutare ogni indirizzo IPv4 imposta `AddressFamilies` a `IPv6Only` o
rispondi da `DenyAddress`.
`DenyAddress` che risponde `true` o lancia un'eccezione rifiuta l'indirizzo. I
divieti restringono soltanto la regola: non ammettono mai un indirizzo che la
regola rifiuta, qualunque cosa dica `PrivateNetwork`. Tieni `DenyAddress`
rapido e senza I/O, perché gira sul percorso di connessione. Poiché agisce
alla connessione, un indirizzo appena vietato continua a servire le connessioni
in pool già aperte verso di lui, finché `PooledConnectionLifetime` (2 minuti di
default) o `PooledConnectionIdleTimeout` (30 secondi di default) non le chiude.

Il client OpenID Connect non accetta `DeniedNetworks` né `DenyAddress`. La sua
`ExternalHttpClientPolicy` raggiunge solo le origini e gli endpoint fissati che
l'host elenca, quindi nessun tenant ne sceglie la destinazione; un host che deve
tenere anche il traffico verso i provider di identità lontano da uno dei suoi
indirizzi si affida alle origini di cui si fida, non a queste opzioni.

## Fidarsi di un'autorità di certificazione privata

Un ricevente su una rete di staging o isolata può avere un certificato di
un'autorità di certificazione (CA) privata. `ExclusiveTrustedRoots` indica le
radici di cui si fida questo client, senza cambiare la macchina né gli altri
client:

```csharp
using System.Security.Cryptography.X509Certificates;

using X509Certificate2 root = X509CertificateLoader.LoadCertificateFromFile("staging-ca.crt");
HttpClient client = GuardedHttpClientFactory.Create(new GuardedHttpOptions
{
    ExclusiveTrustedRoots = [root],
});
```

Le radici **sostituiscono** quelle di sistema, non si aggiungono: questo client
rifiuta un certificato di una CA pubblica. Per le destinazioni pubbliche usa un
secondo client, senza l'opzione. Quando l'elenco è vuoto, il client si fida
delle radici di sistema come prima.

- **Che cosa viene ancora controllato.** Il nome dell'host, le date, l'uso per
  l'autenticazione del server e la catena fino a una delle tue radici. La regola
  degli indirizzi e i tuoi divieti valgono come prima: un certificato attendibile
  non apre nessun indirizzo, quindi un ricevente su un indirizzo privato richiede
  anche `AllowPrivate`.
- **Intermedi.** Deve inviarli il server, come con le radici di sistema. Non
  indicare un intermedio come radice: `Create` lo rifiuta.
- **Revoca.** Non viene controllata, come con le radici di sistema. Per non
  fidarti più di una CA privata, togli la sua radice e crea un nuovo client.
- **Che cosa rifiuta `Create`.** Un certificato con la sua chiave privata, uno
  che non è un certificato CA autoemesso e un elenco senza nessun certificato
  valido ora. Durante una rotazione indica insieme la radice vecchia e quella
  nuova: una scaduta, o non ancora valida, non rende attendibile nulla e non
  ferma l'host.
- **Durata.** `Create` copia i certificati, quindi puoi eliminare i tuoi con
  `Dispose`. Un nuovo elenco richiede un nuovo client. Elimina quello vecchio,
  perché le sue connessioni aperte sono state accettate con le radici vecchie.

Un certificato che non supera il controllo lancia un `HttpRequestException` con
dentro un `AuthenticationException`, come per ogni `HttpClient`, e non un
`GuardedDestinationException`. Non mostrarne il messaggio a un tenant.

L'opzione vale solo per questo client. I webhook in uscita e il client OpenID
Connect non la accettano.

## Non inviare header di trace

Di norma .NET aggiunge a ogni richiesta il contesto di trace dell'attività corrente,
come `traceparent`, e il suo baggage. Un terzo può così collegare tra loro le tue
richieste e leggere il baggage. `SuppressActivityHeaders` esclude questi header:

```csharp
using HttpClient probe = GuardedHttpClientFactory.Create(
    new GuardedHttpOptions { SuppressActivityHeaders = true });
```

Un header che il tuo codice imposta su una richiesta viene comunque inviato. .NET
crea lo span client nello stesso passaggio degli header, quindi con l'opzione manca
anche lo span client; le metriche HTTP restano. Avvia un'attività intorno alla
chiamata quando vuoi uno span. I [webhook in uscita](/tasselli-dotnet/0.40.0/en/outbound-webhooks) partono
sempre così.

## Testare il tuo codice con un ricevente locale

Il client rifiuta il loopback, quindi un test non può puntarlo a un ricevente
sulla propria macchina. `GuardedHttpTestClient` crea lo stesso client per i test:
il test elenca i nomi che si risolvono e ogni connessione va a una sola porta di
127.0.0.1.

```csharp
using System.Net;

using HttpClient client = GuardedHttpTestClient.Create(
    new GuardedHttpOptions { ExclusiveTrustedRoots = [testRoot] },
    receiverPort,
    new Dictionary<string, IPAddress[]>
    {
        ["receiver.example.com"] = [IPAddress.Parse("93.184.216.34")],
        ["inside.example.com"] = [IPAddress.Parse("10.0.0.1")],
    });

await client.GetAsync("https://receiver.example.com/hook"); // reaches the receiver
await client.GetAsync("https://inside.example.com/hook");   // NonPublicAddress
```

Ogni regola resta attiva. Gli indirizzi che elenchi passano dalla regola degli
indirizzi e dai divieti come le risposte del DNS, e a loro non viene inviato
nulla. L'URL mantiene la sua porta reale, per esempio 443, qualunque porta abbia
il ricevente. Un nome non elencato fallisce con `NoAddress`, e un URL di loopback
resta rifiutato. TLS è reale: dai al ricevente un certificato di una CA di test e
indicane la radice, oppure imposta `RequireHttps` a `false` nel test.

Non è un modo per aggirare la protezione. Questo client raggiunge una sola porta
della propria macchina e nient'altro, e può crearlo solo il codice: nessuna
opzione, registrazione o valore di configurazione trasforma in questo un client
di `GuardedHttpClientFactory`. Fai ricevere l'`HttpClient` al tuo codice e crea
questo solo nel progetto di test.

## Regola degli indirizzi

`GuardedHttpClientFactory.IsPublicAddress` applica la regola da sola. Un
indirizzo IPv6 mappato su IPv4 è letto come IPv4. La regola rifiuta ogni blocco
dei registri IANA a uso speciale, il multicast e l'intervallo riservato, compresi
i blocchi che IANA segna come raggiungibili globalmente (le assegnazioni AS112,
AMT e anycast, ORCHIDv2, 64:ff9b::/96): nessun normale endpoint HTTPS vive lì.

IPv4, secondo l'aggiornamento del 2026-12-08 del registro IANA IPv4
Special-Purpose Address Registry:

| Blocco | Scopo | `AllowPrivate` |
| --- | --- | --- |
| 0.0.0.0/8 | Questa rete | Rifiutato |
| 10.0.0.0/8 | Uso privato | Raggiungibile |
| 100.64.0.0/10 | Spazio di indirizzi condiviso | Raggiungibile |
| 127.0.0.0/8 | Loopback | Rifiutato |
| 169.254.0.0/16 | Link local, metadati del cloud | Rifiutato |
| 172.16.0.0/12 | Uso privato | Raggiungibile |
| 192.0.0.0/24 | Assegnazioni di protocollo IETF | Rifiutato |
| 192.0.2.0/24 | Documentazione (TEST-NET-1) | Rifiutato |
| 192.31.196.0/24 | AS112-v4 | Rifiutato |
| 192.52.193.0/24 | AMT | Rifiutato |
| 192.88.99.0/24 | Anycast dei relay 6to4, deprecato | Rifiutato |
| 192.168.0.0/16 | Uso privato | Raggiungibile |
| 192.175.48.0/24 | Servizio AS112 a delega diretta | Rifiutato |
| 198.18.0.0/15 | Benchmarking | Rifiutato |
| 198.51.100.0/24 | Documentazione (TEST-NET-2) | Rifiutato |
| 203.0.113.0/24 | Documentazione (TEST-NET-3) | Rifiutato |
| 224.0.0.0/4 | Multicast | Rifiutato |
| 240.0.0.0/4 | Riservato | Rifiutato |
| 255.255.255.255/32 | Broadcast limitato | Rifiutato |

IPv6, secondo l'aggiornamento del 2025-10-09 del registro IANA IPv6
Special-Purpose Address Registry. Ogni indirizzo fuori da 2000::/3 è rifiutato,
il che copre i blocchi del registro sotto di esso; dentro 2000::/3 sono
rifiutati i blocchi elencati.

| Blocco | Scopo | `AllowPrivate` |
| --- | --- | --- |
| Fuori da 2000::/3 | Non global unicast | Rifiutato, salvo fc00::/7 |
| ::/128 | Non specificato | Rifiutato |
| ::1/128 | Loopback | Rifiutato |
| 64:ff9b::/96 | Traduzione IPv4/IPv6 (NAT64) | Rifiutato |
| 64:ff9b:1::/48 | Traduzione IPv4/IPv6 locale | Rifiutato |
| 100::/64 | Solo scarto | Rifiutato |
| 100:0:0:1::/64 | Prefisso fittizio | Rifiutato |
| 5f00::/16 | SID di segment routing (SRv6) | Rifiutato |
| fc00::/7 | Unique local | Raggiungibile |
| fe80::/10 | Link local | Rifiutato |
| ff00::/8 | Multicast | Rifiutato |
| 2001::/23 | Assegnazioni di protocollo IETF: Teredo, anycast, benchmarking, AMT, AS112, ORCHID, tag di entità dei droni | Rifiutato |
| 2001:db8::/32 | Documentazione | Rifiutato |
| 2002::/16 | 6to4 | Rifiutato |
| 2620:4f:8000::/48 | Servizio AS112 a delega diretta | Rifiutato |
| 3fff::/20 | Documentazione | Rifiutato |

NAT64 (64:ff9b::/96) è rifiutato, quindi un host solo IPv6 che raggiunge IPv4
tramite NAT64 non può ancora usare il client.

## Distribuzione

- Esegui queste chiamate da un indirizzo di uscita dedicato, così le allow list
  dei riceventi e il tuo firewall possono distinguerle dal resto del tuo
  traffico.
- Un filtro di uscita di rete che rifiuta le destinazioni private è un utile
  secondo livello; il client non ne ha bisogno.
- Registra nei log `Reason`, il tenant e il nome dell'host, mai l'URL completo
  quando può contenere un token.
