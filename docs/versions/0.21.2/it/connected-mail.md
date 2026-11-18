# Posta con connessioni SMTP e Microsoft Graph

Inizia da [configurare la posta in uscita](/dotnet-foundation/0.21.2/en/mail-setup) per la sequenza di integrazione.
Questa pagina descrive in dettaglio il contratto per connessioni, token e
recapito nella 0.20.0.

## Policy dei certificati SMTP

SMTP offre una policy dei certificati per singola connessione per gli ambienti
di sviluppo e i server interni, anche per host fuori dal loopback. La convalida
rigorosa rimane l'impostazione predefinita.

| `SmtpOptions.CertificateValidation` | Comportamento |
| --- | --- |
| `Strict` | Convalida certificato, nome host, catena e stato di revoca |
| `SkipRevocationCheck` | Disabilita il controllo di revoca e conserva i controlli su nome host, attendibilità e validità |
| `InsecureAcceptAny` | Accetta qualsiasi certificato presentato dal server, inclusi certificati autofirmati, scaduti o con nomi non corrispondenti |

```csharp
services.AddFabricatorsMail(options =>
{
    options.Host = "smtp.internal.example";
    options.Port = 587;
    options.Security = SmtpSecurity.StartTls;
    options.CertificateValidation = SmtpCertificateValidation.SkipRevocationCheck;
});
```

Per un certificato non attendibile o autofirmato, seleziona esplicitamente
`InsecureAcceptAny`. `StartTls` e `Tls` continuano a richiedere la cifratura.
Questa opzione allenta solo la verifica dell'identità del certificato e non
abilita il trasporto in chiaro. `SkipRevocationCheck` è l'impostazione più
restrittiva quando il solo `RevocationStatusUnknown` impedisce di accettare
una catena altrimenti valida.

La posta connessa copia la policy dall'istantanea attendibile di
`ISmtpConnectionSettingsSource`. Il prodotto autorizza chi può configurarla.
Il mittente e i chiamanti API non attendibili non possono fornirla come
argomento. L'impostazione vale per un solo client SMTP e lascia intatti TLS
a livello di processo, altri profili di posta, Graph e OIDC. I valori enum
sconosciuti causano un errore di configurazione.

I test TLS reali in loopback coprono STARTTLS e TLS implicito con un
certificato scaduto, autofirmato e con host errato. La modalità rigorosa e
quella che salta solo la revoca rifiutano la connessione prima
dell'autenticazione SMTP. La modalità non sicura esplicita invia il
messaggio. Una successiva connessione rigorosa continua a rifiutare il
certificato. Un server SMTP privo di STARTTLS non può attivare il downgrade.

Funzionalità disponibile dalla **0.8.0**. I pacchetti 0.7.1 pubblicati
mantengono le API originali. Questa versione fornisce l'invio e i
contratti per la futura lettura. La sincronizzazione della posta in arrivo,
gli allegati, i webhook, l'interfaccia di consenso OAuth e la persistenza
delle credenziali del prodotto richiedono implementazioni separate.

## Pacchetti e compatibilità

- `Fabricators.Application` definisce porte indipendenti dal provider per
  connessioni, fonti dei token, invio e lettori futuri. Le firme dei
  costruttori e della decostruzione di OutgoingMail/MailSubmission restano
  valide. I campi facoltativi Cc/Bcc/ReplyTo, InReplyTo e References usano
  proprietà init. OutgoingMail.ToString oscura i dati sensibili.
- `Fabricators.Mailing` fornisce l'inoltro e la composizione comune di MIME
  con limiti, riusando MimeKit 4.16 già incluso tramite MailKit. Non dipende
  da EF o dal web.
- `Fabricators.Mailing.MailKit` conserva il trasporto configurato IMailTransport
  e aggiunge un provider SMTP associato alla connessione, con password,
  accesso anonimo e SASL XOAUTH2.
- `Fabricators.Mailing.MicrosoftGraph` aggiunge l'invio MIME tramite Graph
  con le primitive HTTP di .NET e lo stesso compositore. Non introduce
  dipendenze dall'adattatore SMTP o dall'SDK Graph.

I limiti di invio attuali sono 50 destinatari complessivi To/Cc/Bcc,
10 indirizzi ReplyTo, 50 References, 200 caratteri per ID di messaggio o
conversazione e 500 caratteri per l'oggetto. L'adattatore 0.16.0 pubblicato
limita inoltre ogni corpo di testo o HTML a 1 Mi caratteri. La 0.17.0
sostituisce tale limite con la policy in byte qui sotto. Prima dell'invio
esterno vengono rifiutati i caratteri di controllo negli header e negli
indirizzi e le collezioni immutabili con valore predefinito. Non sono
accettati header arbitrari o allegati. SMTP mantiene i destinatari nascosti
nella busta del messaggio senza un header Bcc sul canale. Graph riceve
l'header MIME Bcc per elaborare i propri destinatari. Bcc è escluso dalle
proiezioni in ingresso e pubbliche. Gli indirizzi esatti delle caselle in
AllowedSenders sono confrontati con confronto ordinale dopo il parsing MIME.
Fornisci alias canonici approvati.

## Rendering e policy sulle dimensioni dei messaggi

Funzionalità **disponibile dalla 0.17.0**, assente nella 0.16.0. Il rendering
è facoltativo e indipendente dall'invio. `TemplateRenderOptions` controlla
i **caratteri** di sorgente, modello JSON e output, oltre alle iterazioni
dei cicli. I valori predefiniti rimangono 65.536 / 1.048.576 / 1.048.576
caratteri e 10.000 iterazioni. Gli host attendibili possono aumentare o
ridurre questi limiti positivi di tipo `int`, senza i precedenti tetti
fissi. Il renderer ne acquisisce un'istantanea alla creazione. Le richieste
non possono scegliere i propri limiti. Questi limiti proteggono le risorse
di esecuzione e sono indipendenti da quelli dei provider di posta.

`SmtpOptions.MaximumMimeBytes` e `GraphMailOptions.MaximumMimeBytes`
hanno entrambi un valore predefinito di **10.485.760 byte (10 MiB)**.
Contano l'intero MIME serializzato, inclusi header, codifica UTF-8 e di
trasferimento, delimitatori multipart, corpi e CRLF. Prima dell'invio, il
trasporto conta i byte senza tenere in memoria l'intero messaggio.
`MailMessageComposer.Create` compone solo il MIME. La policy si applica
nel trasporto. Per il limite fa fede la rappresentazione usata dal
trasporto, indipendentemente dal conteggio dei caratteri nel corpo o dal
limite di output del renderer.

```csharp
services.AddFabricatorsTemplates(
    configure: _ => { },
    configureRendering: options =>
    {
        options.MaximumModelCharacters = 8 * 1024 * 1024;
        options.MaximumOutputCharacters = 4 * 1024 * 1024;
    });
services.AddFabricatorsMail(options =>
{
    options.Host = "smtp.example.test";
    options.MaximumMimeBytes = 20L * 1024 * 1024;
});
```

`MailConnection.MaximumMimeBytes` è un limite facoltativo e attendibile
della connessione. Può solo abbassare il limite configurato del trasporto.
Fa parte dell'istantanea di autorità e revisione e va riconvalidato come
ogni altro campo. SMTP connesso legge nuove `SmtpOptions` attendibili a ogni
operazione, senza riavvio. Graph acquisisce le opzioni del trasporto una
volta per istanza. Ogni modifica alla policy di connessione a runtime deve
aggiornare la relativa revisione autoritativa.

SMTP applica il minore tra i limiti di host, connessione e `SIZE` positivo
annunciato dal server, usando le funzionalità disponibili dopo TLS e
autenticazione. Misura la rappresentazione preparata da MailKit prima di
`MAIL FROM`, anche se il server omette `SIZE` o annuncia zero. Il
dot-stuffing e il terminatore SMTP appartengono al framing del protocollo
e sono esclusi dal conteggio MIME SIZE. Il server può applicare una policy
più restrittiva per la casella senza annunciarla. Il rifiuto del server fa
fede e non causa un nuovo tentativo automatico.

Graph invia l'intero MIME in Base64 in una richiesta HTTP `text/plain`.
`GraphMailOptions.MaximumRequestBytes` ha un valore predefinito di
**4.000.000 byte** e può solo diminuire. L'adattatore impone in modo
conservativo il tetto documentato di 4 MB per le richieste di scrittura
Graph. Verifica separatamente `4 * ceil(mimeBytes / 3)` prima di richiedere
un token o inviare la richiesta HTTP. Il limite del provider si applica
anche se aumenti il limite MIME. Una risposta Graph HTTP 413 viene
classificata come `MessageTooLarge` e non rivela un limite numerico della
casella. L'accettazione del provider dipende comunque dalla policy della
casella e del tenant. Foundation non deduce variazioni delle quote né
l'avvenuto recapito.

Il rifiuto locale per dimensioni genera `MailSubmissionException` con
`Failure = MailFailure.MessageTooLarge` e `SizeViolation`, che include
tipo di limite, massimo in byte e minimo di byte osservato. Il conteggio
può fermarsi al primo superamento, quindi l'ultimo valore è un limite
inferiore e può essere minore della lunghezza totale del messaggio. Il
rifiuto esclude corpo, credenziali, indirizzi e risposta del provider.
È consentito raggiungere esattamente il limite. Limiti configurati a zero
o negativi non superano la convalida. Nessun trasporto divide, tronca,
ritenta, cambia provider o invia un messaggio alternativo automaticamente.

Foundation fornisce gli strumenti di invio. Le applicazioni gestiscono
campagne, liste, consenso, link e testi di disiscrizione, idoneità dei
destinatari, persistenza della coda, frequenza di invio, quote di throughput
del provider, tentativi e riconciliazione. Questa versione non aggiunge un
servizio di accodamento o di controllo della frequenza. Il
`TemplateBatchComposer` esistente rimane un helper di composizione invocato
esplicitamente dai consumer. L'invio non lo invoca.

Consulta la documentazione sui [limiti delle richieste Graph](https://learn.microsoft.com/en-us/graph/use-the-api)
e [invio MIME tramite Graph](https://learn.microsoft.com/en-us/graph/outlook-send-mime-message).

## Autorità e credenziali del prodotto

Registra `AddFabricatorsConnectedSmtp` e/o `AddFabricatorsGraphMail`, poi
risolvi `IConnectedMailTransport` nello scope di esecuzione autorizzato
del prodotto. SubmitAsync riceve un selettore opaco di connessione e una
richiesta OutgoingMail. I selettori sconosciuti o negati restituiscono
Unavailable. La registrazione duplicata di un provider genera un errore,
evitando una scelta arbitraria.

L'host deve fornire `IMailConnectionAuthority`. ResolveAsync associa il
chiamante e la funzionalità ai dati correnti della connessione.
EnsureCurrentAsync deve riconvalidare **tutti** i campi dell'istantanea,
revisione, stato di abilitazione e autorizzazioni correnti del chiamante
immediatamente prima dell'invio in rete. Il contratto richiede di
convalidare anche casella, mittente e autorizzazioni, che potrebbero
appartenere a un'istantanea contraffatta. L'input del client e il DTO
non costituiscono prove. Il pacchetto non fornisce un'autorità permissiva
o un'implementazione delle credenziali.

Protocollo, titolarità di servizio o utente e autorizzazione delegata o
applicativa sono campi indipendenti. Graph richiede una modalità OAuth e
una casella selezionata attendibile. Non invia automaticamente da /me né
ricava la casella dall'accesso al prodotto. L'adattatore attuale
seleziona /users/{mailbox}/sendMail anche con autorizzazioni delegate.
L'autorizzazione configurata presso il provider deve consentire
esattamente quella casella e quell'alias mittente. Mantieni distinte le
autorizzazioni e gli scope di accesso al prodotto da quelli della casella.

SMTP richiede `ISmtpConnectionSettingsSource`, che restituisce le
impostazioni a runtime associate all'istantanea esatta della connessione.
La modalità password richiede nome utente e password. La modalità anonima
rifiuta credenziali con password configurate. La modalità OAuth usa
OAuthUsername separato e `IMailAccessTokenSource`. Non esegue fallback
automatico all'autenticazione con password. Il percorso di configurazione
AddFabricatorsMail/IMailTransport a livello di distribuzione resta
disponibile per i chiamanti già autorizzati alla posta di sistema.

Graph richiede `IMailAccessTokenSource`. SMTP lo richiede solo per OAuth.
La fonte acquisisce e memorizza in cache i token tramite
l'implementazione OAuth attendibile dell'host, serializza i rinnovi,
protegge la persistenza, riconvalida scope e audience e impedisce l'uso
di sessioni o token dopo la disconnessione. Qui Foundation non
implementa acquisizione MSAL, database dei token di rinnovo o callback
di consenso. MailAccessToken esiste solo a runtime, oscura ToString e
non serializza il valore bearer. Il suo lease è associato a ID
connessione, revisione, audience e una scadenza ad almeno 30 secondi di
distanza. Evita di accettare lease o istantanee di connessione tramite
API pubbliche.

L'adattatore Graph ha lifetime scoped, così le autorità di utenti e
tenant e le fonti dei token non vengono catturate da singleton. Il
gestore dei socket in pool non contiene header bearer predefiniti o
cookie. L'autorizzazione viene assegnata per richiesta. Risolvi le porte
del servizio da uno scope, anche nei worker in background, e rilascia
correttamente scope e trasporti.

## Endpoint, TLS e gestione degli errori

GraphMailOptions usa come valore predefinito
`https://graph.microsoft.com/v1.0/`, con un timeout di 10 secondi.
Sono rifiutati origini remote arbitrarie, credenziali, query o frammenti
nell'URI e percorsi diversi. Per le fixture controllate è possibile
specificare esplicitamente un endpoint HTTP numerico in loopback. Il
profilo non implementa endpoint per cloud nazionali. I redirect sono
disabilitati. Gli errori escludono corpi delle risposte del provider,
valori bearer e risposte SMTP grezze. La convalida standard dei
certificati TLS è l'impostazione predefinita.

STARTTLS obbligatorio e TLS implicito non eseguono downgrade automatico.
Il trasporto in chiaro verso un relay identificato per nome richiede la
policy esplicita UnencryptedTrustedRelay. Le credenziali in chiaro
richiedono un'abilitazione esplicita separata. Per il loopback numerico
esiste una modalità di test distinta. La policy dei certificati può
essere allentata per singola connessione come descritto sopra, lasciando
attiva la convalida globale. Vedi [compatibilità degli host](/dotnet-foundation/0.21.2/en/host-compatibility).

Entrambi gli adattatori restituiscono MailSubmission solo dopo
l'accettazione SMTP o Graph HTTP 202. MessageId è un identificativo
logico e non costituisce ricevuta di recapito, ID oggetto del provider
o chiave di deduplicazione. Il ProviderRequestId facoltativo di Graph
serve solo a correlare la richiesta.

I trasporti connessi classificano gli errori come Unavailable,
InvalidConfiguration, AuthenticationRequired, AccessDenied, Throttled,
Rejected o UnknownOutcome. La versione 0.17.0 aggiunge l'esito esplicito
`MessageTooLarge` descritto sopra. Graph 401/403/429 conservano le
distinzioni tra autenticazione, autorizzazione e limitazione di
frequenza. Gli altri rifiuti ordinari 4xx sono espliciti. Una risposta
408/5xx o un errore di rete dopo l'avvio dell'invio hanno esito incerto
per prudenza. Retry-After supporta intervalli e date, con un limite
di 0–24 ore. Nessuno stato provoca un nuovo tentativo automatico o
la ripetizione dopo una nuova autenticazione. Il rifiuto di un comando
SMTP ha un esito negativo noto. La perdita della risposta dopo DATA
produce UnknownOutcome. Anche l'annullamento dopo l'inizio dell'invio
esterno non dimostra che il messaggio non sia partito. Conserva questo
esito tramite un flusso di chiusura che prosegue anche dopo l'annullamento.

Una nuova verifica delle autorizzazioni non può annullare atomicamente
l'elaborazione SMTP o Graph già in corso. I prodotti devono gestire
intenti outbox persistenti, audit, nuovi tentativi, riconciliazione e
comunicazione degli esiti ambigui. SMTP e Graph non possono partecipare
alla transazione del database del prodotto o garantire un recapito
esattamente una volta. La sola registrazione dei servizi non esegue
chiamate di rete.

## Contratti di lettura disponibili

Sono disponibili `IMailboxReader`, i DTO di cartelle e messaggi, le
chiavi degli elementi del provider e i record di paginazione e cursore.
Non è fornito un lettore predefinito, un poller in background, un archivio
dei messaggi, l'avanzamento dei cursori, il download di allegati o
l'iscrizione a webhook. I futuri lettori devono verificare
l'autorizzazione Read e l'ambito delle cartelle, limitare dimensione delle
pagine e byte, evitare modifiche implicite allo stato di lettura,
spostamento o eliminazione e convalidare le origini dei link di
continuazione prima di usare le credenziali. Salva in modo persistente
dati importati e ricevute prima di far avanzare NextPage o Checkpoint.

Le chiavi Graph devono richiedere ID immutabili. Le chiavi IMAP
richiedono UIDVALIDITY in Epoch e UID in ProviderItemId, nell'ambito
della casella e della cartella. InternetMessageId ha valore descrittivo
e non costituisce una prova per la deduplicazione. Corpi, HTML e
allegati rimangono dati non attendibili. ToString oscura l'output dei
cursori e dei messaggi in ingresso. Il prodotto deve comunque proteggere
l'archiviazione e l'accesso ai DTO.

## Perimetro delle verifiche

I test SMTP reali in loopback coprono compatibilità delle vecchie API,
buste con metadati estesi, password, XOAUTH2, rifiuto e perdita della
risposta. I test Graph usano richieste HTTP effettive e parsing MIME per
le modalità delegata e applicativa, l'isolamento di autorità e token,
la revoca prima dell'I/O, i redirect, la classificazione degli stati,
la limitazione di frequenza e gli esiti ambigui di annullamento e
disconnessione. Progetti indipendenti compilano ed eseguono il nuovo
provider e i contratti di lettura indipendenti dal provider a partire
dai pacchetti. Le suite esistenti per sessioni, MFA e PostgreSQL restano
necessarie per individuare regressioni. Le verifiche non includono
registrazioni reali di caselle o provider né dimostrano il recapito.

Consulta la documentazione di protocollo su [Graph sendMail](https://learn.microsoft.com/en-us/graph/api/user-sendmail?view=graph-rest-1.0)
e [limiti di frequenza Graph](https://learn.microsoft.com/en-us/graph/throttling).
