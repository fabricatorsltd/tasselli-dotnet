# Posta con connessioni SMTP e Microsoft Graph

Inizia da [configurare la posta in uscita](/tasselli-dotnet/0.40.0/en/mail-setup) per la sequenza di integrazione.
Questa pagina descrive in dettaglio il contratto per connessioni, token e
recapito.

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
services.AddTasselliMail(options =>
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

Quando è impostata la
[regola degli indirizzi](/tasselli-dotnet/0.40.0/en/connected-mail#smtp-servers-that-customers-name)
della posta connessa, per controllare un certificato non si scarica nulla.
`Strict` allora non controlla la revoca, come `SkipRevocationCheck`, ed entrambe
rifiutano un server che non invia i propri certificati intermedi.

I test TLS reali in loopback coprono STARTTLS e TLS implicito con un
certificato scaduto, autofirmato e con host errato. La modalità rigorosa e
quella che salta solo la revoca rifiutano la connessione prima
dell'autenticazione SMTP. La modalità non sicura esplicita invia il
messaggio. Una successiva connessione rigorosa continua a rifiutare il
certificato. Un server SMTP privo di STARTTLS non può attivare il downgrade.

Funzionalità disponibile. Questa pagina descrive l'invio e riassume la lettura;
[leggere una casella collegata](/tasselli-dotnet/0.40.0/en/reading-mailboxes) è la guida per la posta in
arrivo e i suoi allegati. Il job di importazione, i webhook, le schermate e la
persistenza delle credenziali del prodotto spettano alla tua applicazione. Per il
consenso alla casella Microsoft 365 o Gmail di una persona, vedi
[collegare una casella con il consenso](/tasselli-dotnet/0.40.0/en/connecting-mailboxes).

## Pacchetti e compatibilità

- `Tasselli.Application` definisce porte indipendenti dal provider per
  connessioni, fonti dei token, invio e lettura delle caselle. Le firme dei
  costruttori e della decostruzione di OutgoingMail/MailSubmission restano
  valide. I campi facoltativi Cc/Bcc/ReplyTo, InReplyTo e References usano
  proprietà init. OutgoingMail.ToString oscura i dati sensibili.
- `Tasselli.Mailing` fornisce l'inoltro e la composizione comune di MIME
  con limiti, riusando MimeKit 4.16 già incluso tramite MailKit. Non dipende
  da EF o dal web.
- `Tasselli.Mailing.MailKit` conserva il trasporto configurato IMailTransport
  e aggiunge un provider SMTP associato alla connessione, con password,
  accesso anonimo e SASL XOAUTH2.
- `Tasselli.Mailing.MicrosoftGraph` aggiunge l'invio MIME tramite Graph
  con le primitive HTTP di .NET e lo stesso compositore. Non introduce
  dipendenze dall'adattatore SMTP o dall'SDK Graph.
- `Tasselli.Mailing.Google` aggiunge un mittente
  API Gmail solo applicazione per una casella Google Workspace tramite un
  service account delegato, con lo stesso compositore e la stessa cache dei
  token e senza l'SDK Google. Vedi [posta transazionale](/tasselli-dotnet/0.40.0/en/transactional-mail).
  Invia anche dalle [caselle Gmail collegate](/tasselli-dotnet/0.40.0/en/connected-mail#gmail-mailboxes).

I limiti di invio attuali sono 50 destinatari complessivi To/Cc/Bcc,
10 indirizzi ReplyTo, 50 References, 200 caratteri per ID di messaggio o
conversazione e 500 caratteri per l'oggetto. La dimensione del messaggio segue
la policy in byte qui sotto. Prima dell'invio
esterno vengono rifiutati i caratteri di controllo negli header e negli
indirizzi e le collezioni immutabili con valore predefinito: l'invio fallisce con
`Rejected`, che l'outbox non riprova. Ogni a capo del testo e dell'HTML viene inviato
come CR LF. Non sono accettati header arbitrari; le sole parti aggiuntive sono le
[immagini inline](/tasselli-dotnet/0.40.0/en/connected-mail#inline-images) con i loro limiti e gli [allegati](/tasselli-dotnet/0.40.0/en/connected-mail#attachments) con i loro limiti. SMTP mantiene i destinatari nascosti
nella busta del messaggio senza un header Bcc sul canale. Graph riceve
l'header MIME Bcc per elaborare i propri destinatari. Bcc è escluso dalle
proiezioni in ingresso e pubbliche. Le voci di
AllowedSenders sono confrontate con l'intero indirizzo From analizzato senza
distinzione tra maiuscole e minuscole, e un From
o un destinatario con una source route obsoleta (`<@host:user@domain>`) viene
rifiutato. Il nome visualizzato e Reply-To non vengono confrontati con
AllowedSenders.

## Rendering e policy sulle dimensioni dei messaggi

Funzionalità disponibile. Il rendering
è facoltativo e indipendente dall'invio. `TemplateRenderOptions` controlla
i **caratteri** di sorgente, modello JSON e output, oltre alle iterazioni
dei cicli. I valori predefiniti rimangono 65.536 / 1.048.576 / 1.048.576
caratteri e 10.000 iterazioni. Non limitano il tempo: quando il suo token
viene annullato, il rendering si ferma al passo successivo del template, e ogni
ricerca di un'espressione regolare ha un secondo. Gli host attendibili possono
aumentare o ridurre questi limiti positivi di tipo `int`, senza i precedenti tetti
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
services.AddTasselliTemplates(
    configure: _ => { },
    configureRendering: options =>
    {
        options.MaximumModelCharacters = 8 * 1024 * 1024;
        options.MaximumOutputCharacters = 4 * 1024 * 1024;
    });
services.AddTasselliMail(options =>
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
casella e del tenant. Tasselli non deduce variazioni delle quote né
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

Tasselli fornisce gli strumenti di invio. Le applicazioni gestiscono
campagne, liste, consenso, link e testi di disiscrizione, idoneità dei
destinatari, persistenza della coda, frequenza di invio, quote di throughput
del provider, tentativi e riconciliazione. Questa versione non aggiunge un
servizio di accodamento o di controllo della frequenza. Il
`TemplateBatchComposer` esistente rimane un helper di composizione invocato
esplicitamente dai consumer. L'invio non lo invoca.

Consulta la documentazione sui [limiti delle richieste Graph](https://learn.microsoft.com/en-us/graph/use-the-api)
e [invio MIME tramite Graph](https://learn.microsoft.com/en-us/graph/outlook-send-mime-message).

## Immagini inline

`OutgoingMail.InlineImages` è una proprietà
init di tipo `ImmutableArray<MailInlineImage>` che per impostazione predefinita è
vuota. Costruttori, decostruzione e `ToString` oscurato restano invariati, e la
posta senza immagini mantiene la struttura MIME precedente. `MailInlineImage`
contiene un Content-ID, un media type, i byte del contenuto e un `FileName`
facoltativo; anche il suo `ToString` è oscurato.

```csharp
var mail = new OutgoingMail(
    messageId,
    "noreply@example.com",
    [recipient],
    subject,
    text,
    "<img src=\"cid:logo\" alt=\"Example\">")
{
    InlineImages = [new("logo", "image/png", logoBytes) { FileName = "logo.png" }],
};
```

`MailMessageComposer.Create` convalida ogni immagine prima di qualsiasi richiesta
di token o chiamata di rete e genera `ArgumentException` quando una regola non è
rispettata; un invio la riporta come `MailSubmissionException` con `Rejected`:

- le immagini inline richiedono `HtmlBody`; l'HTML deve contenere
  `cid:<Content-ID>` per ogni immagine. Lo schema `cid:` corrisponde senza
  distinzione tra maiuscole e minuscole, l'ID in modo esatto, e mai come parte di
  un ID più lungo. Un'immagine non referenziata viene rifiutata, perché alcuni
  client la mostrano come allegato;
- il Content-ID usa lettere ASCII, cifre, `.`, `-`, `_` e al massimo una `@`, ha al
  massimo 128 caratteri, non contiene `..`, non inizia né termina con `.` o `@` e
  non ha un `.` accanto alla `@`. È unico nel messaggio senza distinzione tra
  maiuscole e minuscole. Scrivilo senza parentesi angolari; le aggiunge il
  compositore;
- `MediaType` è esattamente `image/png`, `image/jpeg` o `image/gif` e il
  contenuto deve iniziare con la firma PNG, JPEG o GIF corrispondente;
- un messaggio contiene al massimo 10 immagini, ciascuna di al massimo 1 MiB e in
  totale al massimo 4 MiB di contenuto grezzo. Questo è il limite del
  compositore; il limite del trasporto descritto sotto può essere inferiore.
  `FileName` è facoltativo, ha al
  massimo 100 caratteri tra lettere ASCII, cifre, `.`, `-` e `_` e non inizia
  con `.`.

Con entrambi i corpi la struttura è `multipart/alternative` con la parte di testo
e una parte `multipart/related` la cui radice è l'HTML, seguita da una parte
base64 per immagine con `Content-Disposition: inline`. SMTP, SMTP connesso, Graph
connesso e il mittente Graph solo applicazione compongono tutti con lo stesso
metodo.

Le immagini rientrano nella policy in byte MIME descritta sopra: base64 con le
interruzioni di riga CRLF aggiunge circa il 37% e la richiesta Graph codifica di
nuovo in base64 l'intero MIME, quindi i byte grezzi delle immagini crescono di
circa 1,8 volte rispetto al limite di 4.000.000 byte della richiesta Graph. Un
messaggio oltre un limite MIME o di richiesta fallisce con `MessageTooLarge`
prima che venga richiesto un token. Cosa entra in pratica:

| Trasporto | Limite applicato | Immagini inline grezze |
| --- | --- | --- |
| SMTP e SMTP connesso | `MaximumMimeBytes`, 10 MiB per impostazione predefinita | tutti i 4 MiB |
| Gmail, mittente di sistema o connesso | `GmailOptions.MaximumMimeBytes`, 10 MiB per impostazione predefinita | tutti i 4 MiB |
| Graph, connesso o solo applicazione | richiesta da 4.000.000 byte | circa 2,1 MiB (2.190.000 byte), meno i corpi e le intestazioni |

Il valore per Graph è `4.000.000 / (4/3 * 78/76 * 4/3)`. Mantieni le mail Graph
con immagini ben sotto i 2 MiB, oppure inserisci un link alle immagini più
grandi invece di incorporarle.

`MailInlineImage.Content` è un `ImmutableArray<byte>`, che System.Text.Json
serializza come array di numeri, e un `null` esplicito per `InlineImages` produce
un array predefinito che fa fallire l'invio. Una outbox che salva `OutgoingMail`
deve memorizzare i byte delle immagini in base64 o come riferimenti a risorse
salvate, e ricostruire le immagini prima dell'invio.

## Allegati

`OutgoingMail.Attachments` e
`MailOutboxItem.Attachments` sono membri init di tipo
`ImmutableArray<MailAttachment>` che per impostazione predefinita sono vuoti.
Costruttori, decostruzione e `ToString` oscurato restano invariati, e la posta
senza allegati mantiene il proprio MIME byte per byte. Un allegato è un file
inviato come parte del corpo con `Content-Disposition: attachment`; un'[immagine
inline](/tasselli-dotnet/0.40.0/en/connected-mail#inline-images) è invece l'immagine dell'HTML. Un
`null` esplicito produce un array predefinito che fa fallire l'invio, come per
`InlineImages`.

### Allegare per valore o per riferimento

`MailAttachment` non ha un costruttore pubblico. Le due factory sono le uniche
forme, quindi è impostato esattamente uno tra `Content` e `Reference`.

```csharp
var mail = new OutgoingMail(messageId, from, [to], subject, text, html)
{
    Attachments = [MailAttachment.FromContent("statement.pdf", "application/pdf", bytes)],
};
await transport.SubmitAsync(mail, ct);
```

`FromContent` prende un `ImmutableArray<byte>` e lo incapsula senza copia. Usalo per
file piccoli che esistono solo per questa mail. `FromReference` non porta byte:
indica una revisione di un record che il tuo prodotto conserva, e Tasselli chiede
i byte al tuo `IMailAttachmentSource` quando la mail viene inviata.

```csharp
MailAttachment.FromReference(
    "R-2026-0142.pdf",
    "application/pdf",
    new MailAttachmentReference("report.pdf", report.Id, report.Revision, pdf.Length, pdf.Sha256Hex));
```

| Membro di `MailAttachmentReference` | Regola |
| --- | --- |
| `Kind` | da 1 a 64 caratteri `[a-z0-9.-]`; indica alla tua fonte quale archivio leggere |
| `RecordId` | da 1 a 128 caratteri `[A-Za-z0-9._:-]` |
| `Revision` | da 1 a 64 caratteri dello stesso alfabeto di `RecordId` |
| `Length` | da 1 a `MailAttachment.MaximumContentBytes` (150.000.000) |
| `Sha256` | esattamente 64 caratteri esadecimali minuscoli, l'impronta dei byte che hai fissato |

La fonte restituisce i byte di quella revisione nel database indicato da Tasselli,
e nient'altro:

```csharp
sealed class ReportAttachmentSource(TenantDbFactory databases) : IMailAttachmentSource
{
    public async Task<Stream?> OpenAsync(MailAttachmentRequest request, CancellationToken ct)
    {
        if (request.DatabaseIndex is not { } index) return null;
        await using TenantDb db = await databases.OpenAsync(index, ct);
        return await Reports.OpenFileAsync(db, request.Reference, ct); // null when unknown
    }
}
```

`MailAttachmentRequest` contiene il riferimento, il `DatabaseIndex` dell'elemento
(vedi [indice del database](/tasselli-dotnet/0.40.0/en/connected-mail#database-index)) e, per un elemento
dell'outbox, `OutboxItemId` e `AppId`. Cerca il riferimento solo nel database
indicato: una fonte che cerca in un altro database può inviare il documento di un
tenant al destinatario di un altro tenant. Restituisci `null` per una revisione
sconosciuta. Lo stream viene eliminato da chi chiama.

Un invio diretto tramite un `IMailTransport` di sistema (SMTP, Gmail o Graph) passa
alla fonte un `DatabaseIndex` null, anche quando è registrato un
`ITenantDatabaseRouter`. In un host con un router, una fonte deve rifiutare un
indice null, come fa l'esempio, invece di scegliere un database: invia gli allegati
per riferimento tramite l'outbox, il cui worker passa l'indice della riga. Il
resolver non autorizza: quando un'azione dell'utente sceglie il record
referenziato, verifica al momento dell'accodamento che l'utente possa inviarlo.

Tasselli risolve un riferimento in quest'ordine, nell'outbox dopo il rendering e
prima che l'elemento passi a `Submitting`, e in un invio diretto prima di
comporre:

1. Riserva in un solo passo l'intera lunghezza referenziata dal budget di memoria
   del nodo (vedi sotto).
2. Chiama `OpenAsync`, poi legge al massimo `Length + 1` byte in un unico buffer di
   `Length` byte calcolandone l'impronta. `MailAttachmentOptions.SourceTimeout`
   copre la chiamata di apertura e l'intera lettura.
3. Confronta la lunghezza e poi lo SHA-256 con il riferimento.
4. Applica di nuovo il controllo del formato e i limiti sui byte risolti.

Ogni tentativo risolve di nuovo, quindi un nuovo tentativo, un reinvio con
`ResendUnknownOutcome` o un `RequeueUnknownAsync` inviano esattamente i byte fissati
all'accodamento, oppure nulla. I byte referenziati devono essere durevoli prima
che la riga dell'outbox venga confermata: salvali nella stessa transazione, oppure
confermali prima. Un errore è una `MailAttachmentException` il cui `Failure` ha uno
dei valori sotto; il classificatore dell'outbox lo trasforma nel motivo salvato
sulla riga.

| Esito | `MailAttachmentFailure` | Verdetto e motivo nell'outbox |
| --- | --- | --- |
| Nessun `IMailAttachmentSource` registrato | `Missing`, con `NoSource` true | Fail, `AttachmentMissing` |
| `OpenAsync` restituisce null al primo tentativo dell'elemento | `Missing` | Retry una volta, `AttachmentMissing` |
| `OpenAsync` restituisce null a un tentativo successivo | `Missing` | Fail, `AttachmentMissing` |
| Più o meno byte di `Length`, oppure un'altra impronta | `Mismatch` | Fail, `AttachmentMismatch` |
| I limiti o il controllo del formato falliscono sui byte risolti | `TooLarge` o `NotAllowed` | Fail, `AttachmentTooLarge` o `AttachmentNotAllowed` |
| La fonte genera un errore, oppure scade `SourceTimeout` | `Unavailable`, con l'errore come eccezione interna | Retry, `AttachmentUnavailable` |

Il solo nuovo tentativo di `Missing` copre un host che conferma i byte subito dopo
la riga, o una replica di lettura in ritardo. Dopo, una revisione mancante o
modificata non diventa corretta aspettando. L'eccezione della fonte non viene mai
salvata né registrata, solo il suo tipo. Un invio diretto restituisce la stessa
`MailAttachmentException`, tranne che una fonte che fallisce e un budget che resta
pieno per `SourceTimeout` diventano una `MailSubmissionException` con
`MailFailure.Unavailable`.

`MailTransportAttachments.ResolveAsync(mail, source, policy, databaseIndex, ct)` è
il passo che ogni adattatore Tasselli esegue prima di comporre. Restituisce una
`MailAttachmentResolution` il cui `Mail` contiene i byte verificati; eliminala dopo
che il trasporto ha restituito un risultato o generato un errore, perché restituisce
il budget di memoria. Anche un trasporto personalizzato che compone da sé la usa:
`MailMessageComposer.Create(mail, policy)` accetta solo allegati per valore e
genera `ArgumentException` per un riferimento, quindi non può inviare un file che
nessuno ha verificato.

### Media type e nomi dei file

La allowlist predefinita e le estensioni con cui deve terminare il nome del file:

| Media type | Estensioni | Controllo del formato |
| --- | --- | --- |
| `application/pdf` | `.pdf` | inizia con `%PDF-` |
| `application/xml`, `text/xml` | `.xml` | nessuno, mai analizzato |
| `text/plain` | `.txt` | nessuno |
| `text/csv` | `.csv` | nessuno |
| `image/png` | `.png` | la firma PNG |
| `image/jpeg` | `.jpg`, `.jpeg` | la firma JPEG |

Il media type viene confrontato senza distinzione tra maiuscole e minuscole e
scritto in minuscolo. Tasselli scrive `charset=utf-8` su ogni tipo `text/*` e
nessun altro parametro; non puoi scegliere un altro charset. Il controllo del
formato intercetta chi etichetta il file sbagliato. Non è un controllo di
sicurezza: un PDF che inizia con `%PDF-` può comunque contenere JavaScript.

Per consentire altri tipi chiama `AddTasselliMailAttachments` e aggiungili con le
loro estensioni:

```csharp
builder.Services.AddTasselliMailAttachments(options =>
{
    options.AdditionalMediaTypes["application/zip"] = [".zip"];
});
```

Ogni tipo richiede almeno un'estensione (un punto e da 1 a 15 lettere minuscole o
cifre, al massimo 16 estensioni per tipo). L'avvio fallisce quando un tipo
aggiunto ha parametri, non è un token `type/subtype`, oppure è uno che Tasselli
rifiuta perché un client potrebbe eseguirlo o interpretarlo come contenuto attivo:
`text/html`, `application/xhtml+xml`, `image/svg+xml`, `application/javascript`,
`text/javascript`, qualsiasi `message/*` o `multipart/*` e
`application/octet-stream`. Aggiungere estensioni a un tipo già consentito lo
estende e mantiene il suo controllo del formato; un tipo nuovo non ne ha.
Tasselli non apre mai un archivio né alcun altro allegato.

Il nome di un file viene controllato in quest'ordine, e la prima regola violata
fa rifiutare l'allegato:

- un surrogato isolato o un noncarattere (da U+FDD0 a U+FDEF e ogni punto di
  codice che termina con FFFE o FFFF) viene rifiutato, poi il nome viene
  normalizzato in NFC;
- da 1 a 120 caratteri, che terminano con un'estensione prevista per il suo media
  type, confrontata senza distinzione tra maiuscole e minuscole;
- nessun carattere delle categorie Unicode Cc, Cf, Zl, Zp, Co o Cs. Cf comprende i
  controlli bidirezionali e i caratteri a larghezza zero, quindi
  `report<U+202E>fdp.exe` non può passare per un PDF;
- nessuno tra `/ \ : * ? " < > |`;
- non inizia con `.` o uno spazio e non termina con `.` o uno spazio;
- la radice, la parte prima del primo punto, non è un nome di dispositivo
  riservato senza distinzione tra maiuscole e minuscole: `CON`, `PRN`, `AUX`,
  `NUL`, `CONIN$`, `CONOUT$`, da `COM0` a `COM9`, da `LPT0` a `LPT9`, e `COM` o
  `LPT` seguiti da un 1, 2 o 3 in apice;
- è unico nel messaggio senza distinzione tra maiuscole e minuscole.

Un nome ASCII viene scritto tra virgolette. Qualsiasi altro nome viene scritto con
la codifica dei parametri RFC 2231 sia in `Content-Disposition: attachment;
filename*=` sia in `Content-Type; name*=`, in `iso-8859-1` per un nome Latin-1 e
in UTF-8 negli altri casi. Ogni allegato usa la codifica di trasferimento base64,
anche testo e XML, quindi lunghezza delle righe e dot-stuffing non cambiano mai i
suoi byte. La disposizione è sempre `attachment`; non viene scritto alcun
`Content-ID`, `Content-Description` o altro header, e nessun membro consente a chi
chiama di impostarne uno.

### Limiti e valori predefiniti

| Limite | Predefinito | Origine |
| --- | --- | --- |
| Allegati per mail | 10 | `MailAttachment.MaximumCount`; le immagini inline mantengono il proprio limite di 10 |
| Lunghezza del nome del file | 120 caratteri | `MailAttachment.MaximumFileNameLength` |
| Un file | 150.000.000 byte | `MailAttachment.MaximumContentBytes` |
| Tutti gli allegati di una mail | 6 MiB | `MailAttachmentOptions.MaximumTotalBytes`, da 1 a 150.000.000; le immagini inline mantengono i propri 4 MiB |
| Byte per valore di un elemento dell'outbox | 8 MiB | `MailAttachment.MaximumStoredContentBytes`; i file più grandi vanno per riferimento |
| Byte referenziati tenuti in memoria per nodo | 256 MiB | `MailAttachmentOptions.MaximumInFlightBytes`, da `MaximumTotalBytes` a 4 GiB |
| Una chiamata alla fonte, apertura e lettura | 30 s | `MailAttachmentOptions.SourceTimeout`, da 1 s a 5 min |

I controlli vengono eseguiti in quest'ordine, prima di qualsiasi richiesta di token
o chiamata di rete:

1. Al massimo 10 allegati, ciascuno nel rispetto delle regole su file e nome.
2. Ogni file al massimo di 150.000.000 byte, e tutti insieme al massimo di
   `MaximumTotalBytes`.
3. Il MIME completo rispetto a `MaximumMimeBytes` del trasporto, al limite della
   connessione e, per SMTP, a `SIZE` del server, come per qualsiasi mail.
4. Per Graph, il limite della richiesta, oppure il [flusso per mail
   grandi](/tasselli-dotnet/0.40.0/en/connected-mail#large-mail-over-microsoft-graph).

Un errore al punto 1 o 2, o una regola di forma, è `MailSubmissionException` con
`Rejected` per un invio diretto e `MailAttachmentException` con `NotAllowed` o `TooLarge` dal writer
dell'outbox e dal resolver. Un errore al punto 3 o 4 è `MailSubmissionException` con
`MessageTooLarge`, che il classificatore dell'outbox fa fallire senza nuovo
tentativo. Nulla viene troncato, diviso o inviato senza il suo file.

Base64 con interruzioni di riga CRLF aggiunge circa il 37%, quindi i byte grezzi
che entrano sono meno del budget:

| Trasporto | Limite applicato | Allegati grezzi, corpi e immagini inclusi |
| --- | --- | --- |
| SMTP e SMTP connesso | `MaximumMimeBytes`, 10 MiB per impostazione predefinita | circa 7,3 MiB |
| Gmail, mittente di sistema o connesso | `GmailOptions.MaximumMimeBytes`, 10 MiB per impostazione predefinita | circa 7,3 MiB |
| Graph senza `LargeMessages` | richiesta da 4.000.000 byte | circa 2,1 MiB |
| Graph con `LargeMessages` | `MaximumMimeBytes` e il limite di invio della casella | fino al budget MIME |

Per una casella collegata con il consenso, è il consenso a decidere quale delle
due righe di Graph vale.

Il valore predefinito di 6 MiB per `MaximumTotalBytes` lascia circa 1,8 MiB per
corpi e immagini con il MIME predefinito di 10 MiB. Per inviare di più, aumenta
entrambi:

```csharp
builder.Services.AddTasselliMailAttachments(options =>
{
    options.MaximumTotalBytes = 20 * 1024 * 1024;
});
builder.Services.AddTasselliMail(options =>
{
    options.Host = "smtp.example.test";
    options.MaximumMimeBytes = 30L * 1024 * 1024; // room for 20 MiB of files in base64
});
```

`AddTasselliMailAttachments` fa fallire l'avvio quando la dimensione in base64 di
`MaximumTotalBytes` (`4 * ceil(n / 3) * 78 / 76`) supera `MaximumMimeBytes` di un
trasporto Tasselli SMTP, Graph o Gmail registrato. Il limite di una connessione o
`SIZE` del server possono comunque essere inferiori e vengono controllati per ogni
mail. Senza `AddTasselliMailAttachments` valgono i valori predefiniti sopra e
questo controllo all'avvio non viene eseguito.

### Budget di memoria

Verificare prima di inviare significa tenere il file in memoria: leggerlo dalla
fonte calcolando l'impronta in streaming rileverebbe una discrepanza solo dopo che
i byte sono già partiti. La risoluzione crea un buffer di `Length` per file. I
dispatcher eseguono più elementi insieme, quindi il limite per singola mail non
basta: `MaximumInFlightBytes` è un budget per nodo per i byte referenziati,
condiviso dai dispatcher dell'outbox e dagli invii diretti tramite gli adattatori
Tasselli. I byte per valore non ne fanno parte; viaggiano decifrati con la busta e
restano limitati da `MaximumPayloadBytes` per il numero di elementi in corso.

- Un elemento riserva subito la somma delle lunghezze dei suoi riferimenti, prima
  del primo `OpenAsync`, quindi non trattiene mai una parte del budget mentre
  attende il resto.
- Quando una riserva non entra, si mette in coda dietro le precedenti, in ordine,
  così gli elementi piccoli non possono far attendere all'infinito uno grande. Un
  elemento del dispatcher attende al massimo metà del lease rimasto, poi torna a
  `Pending` con scadenza dopo `PollInterval`, senza consumare un tentativo. Le
  letture vengono dopo l'attesa, quindi anche con il `Lease` minimo valido una
  fonte lenta può far scadere il lease prima del passaggio a `Submitting`: nulla
  viene inviato due volte, ma il tentativo è consumato. Aumenta `Lease` quando le
  tue fonti sono lente. Un invio diretto attende al massimo `SourceTimeout`, poi fallisce con
  `MailFailure.Unavailable` (`MailAttachmentBusyException` dentro il passo degli
  allegati).
- Un elemento che non entra in un budget vuoto fallisce subito con
  `AttachmentTooLarge`. Il controllo all'avvio mantiene `MaximumInFlightBytes`
  almeno pari a `MaximumTotalBytes`, quindi un elemento valido entra sempre.
- La riserva viene rilasciata dopo che il trasporto restituisce un risultato o
  genera un errore, in ogni percorso, comprese una cancellazione e la perdita del
  lease.
- Il budget conta ogni file una volta, ma il picco reale per elemento è più alto:
  la composizione del MIME aggiunge copie base64, circa tre volte i byte degli
  allegati in tutto. Dimensiona la memoria del processo di conseguenza.

### Ciò che la allowlist non protegge

La allowlist non rende un file innocuo per chi lo legge. Tasselli invia i byte che
il tuo prodotto ha prodotto e non li sanifica, quindi i rischi sotto restano al
prodotto:

- **Formule nei CSV.** Una cella che inizia con `=`, `+`, `-` o `@` viene eseguita
  come formula quando il destinatario apre il file in un foglio di calcolo.
  Neutralizza queste celle quando scrivi l'esportazione, oppure invia un formato
  senza formule.
- **Script negli XML.** Un file XML che un destinatario apre in un browser può
  eseguire script tramite un foglio di stile che referenzia. Non emettere
  riferimenti a fogli di stile né altro contenuto attivo negli XML che invii.
- **JavaScript nei PDF.** Un file che inizia con `%PDF-` può comunque incorporare
  script e azioni. Genera i PDF con un tuo renderer e rimuovi il contenuto attivo
  che non ti serve.

Anche il nome di un file o il corpo di un documento possono contenere dati
personali. L'anteprima dell'outbox contiene solo il corpo renderizzato e non
elenca né conserva allegati, e la cancellazione del soggetto non legge i nomi dei
file né i byte per valore; vedi [cancellazione di un
soggetto](/tasselli-dotnet/0.40.0/en/subject-erasure#what-remains).

### Struttura MIME

Senza allegati l'albero è invariato. Con gli allegati la radice è
`multipart/mixed`: la sua prima parte è l'albero di oggi (la parte di testo, o
`multipart/alternative` con l'HTML correlato e le immagini), seguita da una parte
per allegato nell'ordine indicato. SMTP, SMTP connesso, Graph connesso, il
mittente Graph solo applicazione e i due mittenti Gmail compongono tutti con
`MailMessageComposer.Create(mail, policy)`; l'overload senza policy usa
`MailAttachmentPolicy.Default`.

## Mail grandi con Microsoft Graph

Disattivata per impostazione predefinita, salvo per una casella
[collegata con il consenso](/tasselli-dotnet/0.40.0/en/connecting-mailboxes#large-and-small-messages), dove
decide il consenso. `sendMail`
di Graph accetta l'intero MIME in base64 in una sola richiesta di al massimo
4.000.000 byte, che lascia circa 2,1 MiB di contenuto grezzo. Microsoft documenta
un flusso separato per file fino a 150 MB: creare una bozza, aggiungerle i file e
inviare la bozza. Tasselli lo implementa per Graph connesso e per il mittente Graph
solo applicazione dietro `GraphMailOptions.LargeMessages`:

```csharp
builder.Services.Configure<GraphMailOptions>(options =>
{
    options.LargeMessages = true;
    options.MaximumMimeBytes = 60L * 1024 * 1024;
});
```

Per il mittente solo applicazione imposta `options.Graph.LargeMessages` in
`AddTasselliGraphSystemMail`. Senza `LargeMessages` nulla cambia: una mail oltre il
limite della richiesta fallisce con `MessageTooLarge`. Una fonte dei token può
decidere per ogni connessione con `AllowsLargeMessagesAsync`: `true` usa la nuova
strada anche con l'opzione spenta, `false` la rifiuta anche con l'opzione accesa e
`null`, il default, lascia decidere all'opzione. La fonte di
`AddTasselliMailboxTokens` risponde dal consenso; con quella, l'avvio fallisce quando
`MaximumRequestBytes` è inferiore a 4.000.000. Con i messaggi grandi attivi, solo
una mail il cui `4 * ceil(mime / 3)` supera `MaximumRequestBytes` prende la nuova
strada; ogni altra mail passa ancora da `sendMail`, con o senza allegati.

| Membro di `GraphMailOptions` | Predefinito | Regola |
| --- | --- | --- |
| `LargeMessages` | `false` | richiede il permesso `Mail.ReadWrite` oltre a `Mail.Send`; l'avvio fallisce quando `MaximumRequestBytes` è inferiore a 4.000.000 |
| `UploadChunkBytes` | 3.932.160 | un multiplo di 327.680 e al massimo 3.932.160; la dimensione di un intervallo di una sessione di caricamento |

`MaximumRequestBytes` può solo diminuire rispetto al valore predefinito di
4.000.000, quindi con `LargeMessages` lascialo com'è. L'intero MIME deve comunque
entrare in `MaximumMimeBytes` e nel limite della connessione.

### Permesso ed esposizione

Il flusso crea, legge ed elimina bozze nella casella mittente, quindi
l'applicazione o l'utente ha bisogno di `Mail.ReadWrite`, non solo di `Mail.Send`.
Come permesso applicativo, `Mail.ReadWrite` in Entra legge e scrive ogni casella
della directory. Non concederlo mai senza restrizioni. Limita l'applicazione alle
caselle mittenti con Exchange RBAC for Applications (consigliato) oppure, per un
permesso concesso in Entra, con una Application Access Policy:

```powershell
New-ManagementRoleAssignment -App <client-id> -Role "Application Mail.ReadWrite" -CustomResourceScope "Example noreply"
Test-ServicePrincipalAuthorization -Identity <client-id> -Resource noreply@example.com
```

Usa lo scope creato per `Application Mail.Send` nella [guida alla posta
transazionale](/tasselli-dotnet/0.40.0/en/transactional-mail#mode-a-restrict-the-app-with-rbac-for-applications)
e non aggiungere il permesso `Mail.ReadWrite` in Entra, perché i permessi di Entra e
di RBAC si sommano. Per una connessione delegata l'utente concede `Mail.ReadWrite`
tramite il tuo flusso di consenso o
[quello di Tasselli](/tasselli-dotnet/0.40.0/en/connecting-mailboxes); mantieni la connessione limitata alla casella
che seleziona. Microsoft elenca un problema noto per gli allegati grandi nelle
caselle condivise e delegate, quindi prova quelle connessioni prima di abilitare il
flusso. Il 28/12/2026 è stata provata a mano una casella condivisa, con un permesso
dell'applicazione limitato a quella: file da 3.050.000 byte e da 5 MiB sono partiti, e
la stessa applicazione ha ricevuto `AccessDenied` per una casella fuori dall'ambito.

La bozza è visibile nella cartella Bozze della casella per i secondi che dura il
caricamento, e la conservazione e il journaling della casella possono vederla.
Abilita il flusso solo dove questa esposizione è accettabile.

### I quattro passi

Quando una mail prende la strada per mail grandi, il trasporto riverifica
l'autorità della connessione prima della prima scrittura, come fa prima di
`sendMail`, poi esegue:

1. **Residui.** Elenca le bozze della casella il cui `internetMessageId` è uguale al
   Message-ID della mail (`GET users/{id}/mailFolders/drafts/messages` con
   `$filter` e `$select=id`, al massimo 5) e le elimina. Poi cerca lo stesso
   Message-ID in Posta inviata. Se lo trova, un tentativo precedente ha inviato la
   mail e il trasporto restituisce una `MailSubmission` senza inviare di nuovo.
   Questo controllo è solo un tentativo al meglio: Exchange copia
   una mail inviata in Posta inviata in modo asincrono, quindi un esito negativo
   non prova nulla e l'avviso sui duplicati per `ResendUnknownOutcome` vale
   ancora. `ProviderMessageId` resta null, perché l'ID di un messaggio Graph è più
   lungo dei 64 caratteri che il registro di consegna conserva;
   `ProviderRequestId` riporta il `request-id` della ricerca.
   Per un invio diretto, dai a ogni mail il suo `MessageId`: una bozza lasciata da
   un'altra mail con lo stesso Message-ID viene eliminata qui, e una
   corrispondenza in Posta inviata impedisce l'invio di questa mail.
2. **Bozza.** Compone il MIME senza gli allegati che vanno per caricamento e lo
   invia a `users/{id}/messages` come base64 `text/plain`, entro
   `MaximumRequestBytes`. Gli allegati restano nel MIME della bozza, dal più piccolo,
   finché la richiesta entra. La risposta deve avere `isDraft` true e
   l'`internetMessageId` atteso; altrimenti la bozza viene eliminata e la mail
   fallisce con `Rejected` e `ProviderErrorCode` `DraftMessageIdMismatch`, che il
   classificatore predefinito fa fallire senza nuovo tentativo.
3. **File.** Ogni file rimasto viene aggiunto con `POST .../attachments` come
   `fileAttachment` quando quella richiesta JSON entra in `MaximumRequestBytes`,
   altrimenti tramite `createUploadSession`, poi con `PUT` di intervalli di
   `UploadChunkBytes` in ordine fino al 201 finale. Microsoft indica 3 MB come file
   più piccolo di una sessione di caricamento. Un file di poco inferiore a 3 MiB,
   da circa 2,9 MB in su con il limite predefinito, non entra in una richiesta diretta
   e viene provato come caricamento. Se Graph lo rifiuta, la bozza viene eliminata e
   la mail fallisce con `MessageTooLarge` e il tipo di limite `ProviderRequest`.
4. **Invio.** `POST users/{id}/messages/{draft}/send`; 202 è l'accettazione e viene
   riportata con il `request-id`, come per `sendMail`.

L'`uploadUrl` è preautenticato. Il trasporto lo accetta solo se è un URL https
assoluto su `outlook.office.com` o `outlook.office365.com`, sulla porta
predefinita, senza user info (oppure, con `AllowUnencryptedLoopback`, l'host di
loopback della radice configurata). Non gli
invia alcun header `Authorization`, non segue redirect, non lo registra né lo
salva mai ed elimina la sessione di caricamento quando un passo successivo
fallisce; un URL rifiutato fallisce con `ProviderErrorCode` `UploadUrlRefused`. La
query dell'URL contiene il token della sessione. .NET registra `url.full` con la
query oscurata per impostazione predefinita, e Tasselli si affida a questo: non
disattivarlo con `System.Net.Http.DisableUriRedaction`.

### Esiti

Il contratto del trasporto resta valido: ogni errore diverso da `UnknownOutcome`
significa che la mail non è stata inviata.

| Errore in | Classificato come | Pulizia |
| --- | --- | --- |
| Passi da 1 a 3: un 401, 403, 413 o 429, oppure un altro 4xx tranne 408 | La mappatura consueta: `AuthenticationRequired`, `AccessDenied`, `MessageTooLarge`, `Throttled` con `RetryAfter`, `Rejected` | Elimina la bozza, al meglio |
| Passi da 1 a 3: un 408, qualsiasi 5xx, un redirect, un timeout, una cancellazione o una connessione persa | `Unavailable`, mai `UnknownOutcome`: nulla viene inviato prima del passo 4 | Elimina la bozza, al meglio |
| Passo 4: uno stato HTTP di errore | La mappatura consueta | Elimina la bozza, al meglio |
| Passo 4: un timeout o una connessione persa | `UnknownOutcome` | Nessuna: la bozza potrebbe essere in corso di invio |

Questo è più rigoroso della richiesta singola in un punto: un timeout prima del
passo 4 viene ritentato invece di restare sconosciuto. Un arresto anomalo a metà
lascia l'elemento dell'outbox in `Submitting`; lo sweep del lease lo porta a
`UnknownOutcome` e, con `ResendUnknownOutcome`, il tentativo successivo riparte dal
passo 1, che rimuove la bozza orfana e trova una mail che in realtà era stata
inviata.

`SubmitTimeout` dell'outbox limita l'intero flusso e `TimeoutMilliseconds` limita
ogni richiesta. Un file da 150 MB richiede circa 39 richieste; a 50 Mbit/s il
caricamento dura circa 25 secondi. Un host che invia file simili aumenta
`SubmitTimeout` e, con esso, `Lease`. Il limite massimo di invio della casella
vale comunque (Exchange Online consente agli amministratori fino a 150 MB); un
rifiuto è `MessageTooLarge` o `Rejected` e non viene ritentato.

Una bozza il cui elemento non viene più eseguito, perché è fallito
definitivamente o è stato abbandonato e anche la sua eliminazione è fallita,
resta nella casella. Trova queste bozze con
`GET users/{id}/mailFolders/drafts/messages?$select=id,internetMessageId,createdDateTime`
e tieni quelle più vecchie del tuo `SubmitTimeout` il cui `internetMessageId`
termina con `@` e il `MessageIdDomain` della tua outbox. Il meter conta le bozze
eliminate in `tasselli.mail.graph.drafts_deleted` (vedi [il meter della
posta](/tasselli-dotnet/0.40.0/en/background-work#mail-meter)).

I test di Tasselli eseguono il flusso contro un finto server in loopback. Se Graph
mantenga il `Message-ID` MIME come `internetMessageId` su una bozza, supporti il
`$filter` su di esso, mantenga `Bcc` del MIME come destinatario nascosto e
conservi nella mail inviata header come `List-Unsubscribe` e `In-Reply-To` viene
verificato contro un tenant di prova prima di ogni release, non dalla suite
automatica; verificalo nel tuo prima di affidarti al controllo dei duplicati.

SMTP, SMTP connesso e i mittenti Gmail non hanno bisogno di un nuovo flusso: gli
allegati fanno parte del MIME, che il budget MIME e `SIZE` del server (SMTP) o il
caricamento di 35 MiB (Gmail) già limitano.

## Autorità e credenziali del prodotto

Registra `AddTasselliConnectedSmtp`, `AddTasselliGraphMail` e
`AddTasselliConnectedGmail`, o solo quelli che ti servono, poi risolvi
`IConnectedMailTransport` nello scope di esecuzione autorizzato
del prodotto. SubmitAsync riceve un selettore opaco di connessione,
l'[indice del database](/tasselli-dotnet/0.40.0/en/connected-mail#database-index) di quella connessione
e una richiesta OutgoingMail. I selettori sconosciuti o negati restituiscono
Unavailable. La registrazione duplicata di un provider genera un errore,
evitando una scelta arbitraria.

L'host deve fornire `IMailConnectionAuthority`. ResolveAsync associa il
chiamante e la funzionalità ai dati correnti della connessione.
EnsureCurrentAsync deve riconvalidare **tutti** i campi dell'istantanea,
revisione, stato di abilitazione e autorizzazioni correnti del chiamante
immediatamente prima dell'invio in rete. Il contratto richiede di
convalidare anche casella, mittente e autorizzazioni, che potrebbero
appartenere a un'istantanea contraffatta. Rifiuta con una
`MailSubmissionException`, per esempio
`new MailSubmissionException(MailFailure.Unavailable)`. Ogni altra eccezione
durante un invio, anche una del database dell'host, vale come `Unavailable`: la
mail non è partita e la outbox la ritenta. Lo stesso vale per la sorgente delle
impostazioni SMTP e per quella dei token, anche quando quest'ultima restituisce
null. `HostErrorType` dell'errore contiene il tipo dell'eccezione originale, e la
riga di log della outbox finisce con esso: mai con il suo messaggio. L'input del client e il DTO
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
AddTasselliMail/IMailTransport a livello di distribuzione resta
disponibile per i chiamanti già autorizzati alla posta di sistema. Il
[mittente Microsoft Graph solo applicazione](/tasselli-dotnet/0.40.0/en/connected-mail#app-only-microsoft-graph-sender)
può sostituirlo.

Graph e Gmail richiedono `IMailAccessTokenSource`. SMTP lo richiede solo per OAuth.
La fonte acquisisce e memorizza in cache i token tramite
l'implementazione OAuth attendibile dell'host, serializza i rinnovi,
protegge la persistenza, riconvalida scope e audience e impedisce l'uso
di sessioni o token dopo la disconnessione. Per le connessioni Graph
solo applicazione la fornisce Tasselli: vedi
[token Graph solo applicazione per ogni connessione](/tasselli-dotnet/0.40.0/en/connected-mail#app-only-graph-tokens-for-each-connection).
Per le caselle che una persona collega con il consenso, Tasselli fornisce la fonte,
il consenso e, con EF Core, il salvataggio: vedi
[collegare una casella con il consenso](/tasselli-dotnet/0.40.0/en/connecting-mailboxes).
MailAccessToken esiste solo a runtime, oscura ToString e
non serializza il valore bearer. Il suo lease è associato a ID
connessione, indice del database, revisione, audience e una scadenza ad almeno 30 secondi di
distanza. Evita di accettare lease o istantanee di connessione tramite
API pubbliche.

L'adattatore Graph ha lifetime scoped, così le autorità di utenti e
tenant e le fonti dei token non vengono catturate da singleton. Il
gestore dei socket in pool non contiene header bearer predefiniti o
cookie. L'autorizzazione viene assegnata per richiesta. Risolvi le porte
del servizio da uno scope, anche nei worker in background, e rilascia
correttamente scope e trasporti.

### Server SMTP indicati dai clienti

Quando un cliente scrive il server di una casella collegata, il tuo host apre
una connessione verso un indirizzo che non ha scelto. Indica quali indirizzi
sono ammessi quando registri la posta SMTP connessa:

```csharp
services.AddTasselliConnectedSmtp(options =>
    options.AllowAddress = GuardedHttpClientFactory.IsPublicAddress);
```

Questa chiamata prende il posto di `AddTasselliConnectedSmtp()`: non tenerle
entrambe. `IsPublicAddress`, in `Tasselli.Kernel.Net`, è la
[regola degli indirizzi del client protetto](/tasselli-dotnet/0.40.0/en/guarded-http#address-rule). Se
alcuni clienti usano un server interno, indicalo come eccezione:

```csharp
IPAddress[] relays = [IPAddress.Parse("10.20.0.25")];
services.AddTasselliConnectedSmtp(options =>
    options.AllowAddress = address =>
        GuardedHttpClientFactory.IsPublicAddress(address)
        || relays.Contains(address));
```

La regola vale per ogni messaggio e per ogni controllo della connessione,
qualunque sia la `SmtpSecurity` della connessione:

- **Che cosa le viene chiesto.** Tasselli risolve il server una volta sola e
  chiede alla regola di ogni indirizzo del nome, oppure dell'indirizzo stesso se
  il cliente ne ha scritto uno. Un indirizzo IPv6 mappato su IPv4 è letto come
  IPv4.
- **Quando rifiuta.** Un solo indirizzo non ammesso fa rifiutare il server, e lo
  stesso vale per un'eccezione. L'errore è `InvalidConfiguration` e non si apre
  nessuna connessione. Un nome che non si risolve e un server che non risponde
  restano `Unavailable`.
- **Dove va la connessione.** A un indirizzo ammesso dalla regola, senza una
  seconda risoluzione. TLS controlla sempre il certificato rispetto al nome.
- **Quanto dura.** La risoluzione, la regola e la connessione stanno insieme in
  un solo `SmtpOptions.TimeoutMilliseconds`. Tieni la regola veloce e senza I/O.
- **Che cosa costa.** Per controllare il certificato del server non si scarica
  nulla. La revoca non si controlla, nemmeno con `Strict`. Il server deve
  inviare i propri certificati intermedi: uno che non li invia è rifiutato con
  `Unavailable` e la causa `Tls`, anche dove un altro client lo accetta. Solo
  `InsecureAcceptAny` lo accetta ancora. Controlla le connessioni che hai già quando accendi la regola.

Senza `AllowAddress` ogni indirizzo è ammesso. Un host che costruisce da sé
`ConnectedSmtpTransport` non ha la regola finché non passa le opzioni al
costruttore.

La tua `ISmtpConnectionSettingsSource` decide il resto della connessione:

```csharp
public async Task<SmtpConnectionSettings> ResolveAsync(MailConnection connection, CancellationToken ct)
{
    CustomerSmtp saved = await store.ReadAsync(connection, ct);
    if (saved.Port is not (465 or 587))
    {
        throw new MailSubmissionException(MailFailure.InvalidConfiguration);
    }
    return new(new SmtpOptions
    {
        Host = saved.Host,
        Port = saved.Port,
        Security = saved.Port == 465 ? SmtpSecurity.Tls : SmtpSecurity.StartTls,
        Username = saved.Username,
        Password = protector.OpenMailPassword(
            scope, saved.Host, saved.Port, saved.Username, saved.Password),
    });
}
```

- **Lascia l'indirizzo alla regola.** Il nome viene risolto di nuovo quando si
  apre la connessione, quindi un controllo dell'indirizzo fatto qui non decide
  dove va.
- **Lega la password al suo server.** `OpenMailPassword` rifiuta un server per cui
  la password non è stata
  [sigillata](/tasselli-dotnet/0.40.0/en/mail-setup#store-the-password-of-a-connection), quindi un host
  cambiato non riceve mai la vecchia password.
- **Limita anche la rete.** Lascia che i nodi che inviano la posta collegata
  aprano connessioni solo verso indirizzi pubblici, con un firewall o una policy
  di rete, e indica come eccezione ogni server interno che serve.
- **Scegli tu le porte e la sicurezza.** Non prendere dalle impostazioni del
  cliente `UnencryptedTrustedRelay`, `UnencryptedLoopback` o una policy dei
  certificati allentata.
- **Mostra al cliente una sola risposta.** Di' che il server non si può usare, e
  tieni `Failure`, `Diagnostics` e `StatusCode` per i tuoi log. Limita quante
  volte un cliente può controllare una connessione.

Questo riguarda le caselle collegate. Il server di `AddTasselliMail` viene dalla
tua configurazione e può essere un relay interno: la regola non lo riguarda.

### Indice del database

Ogni porta che può leggere dati dei tenant riceve l'indice del
database dell'elemento su cui lavora. Un ID di connessione è unico solo nel suo
database, quindi l'indice è esplicito: Tasselli non lo prende mai dalla richiesta
che sta eseguendo l'invio.

| Host | Indice passato |
| --- | --- |
| Nessun `ITenantDatabaseRouter` registrato | null |
| Un router, dispatcher dell'outbox a database singolo | `router.AccountDatabase.Index` (0 per il router predefinito) |
| Un router, [dispatcher dell'outbox per tenant](/tasselli-dotnet/0.40.0/en/background-work#dispatch-the-outbox-of-every-tenant-database) | l'indice del database in esame |
| Un invio diretto tramite `IConnectedMailTransport` | il valore che passi, null per impostazione predefinita |
| Un invio diretto tramite un `IMailTransport` di sistema | null, anche con un router |

L'indice raggiunge `IMailConnectionAuthority.ResolveAsync(connectionId,
databaseIndex, capability, ct)`, `IConnectedMailTransport.SubmitAsync(connectionId,
databaseIndex, message, ct)`, `IConnectedMailConnectionVerifier.VerifyAsync(connectionId,
databaseIndex, ct)`, `MailAttachmentRequest.DatabaseIndex`, `MailOutboxEntry.DatabaseIndex`
e `MailFailureContext.DatabaseIndex`. Ogni autorità imposta
`MailConnection.DatabaseIndex` sul `databaseIndex` ricevuto, e null resta null.
Un host con `AddTasselliSingleTenantDatabase` ha un router, quindi il suo
dispatcher dell'outbox passa 0: lì un'autorità che lascia la proprietà a null fa
fallire ogni invio connesso dell'outbox con `InvalidConfiguration`.

Cosa deve fare un host con un router:

- **L'autorità** cerca l'ID di connessione solo nel database indicato, imposta
  `MailConnection.DatabaseIndex` su di esso e restituisce null quando quel database
  non ne contiene (l'invio fallisce allora con `Unavailable`, come per qualsiasi ID
  sconosciuto). Deve impostare la proprietà: il trasporto la confronta con l'indice
  richiesto e rifiuta un valore diverso con `MailFailure.InvalidConfiguration`,
  perché l'autorità ha risposto ma dal database sbagliato, un errore dell'host. Il
  classificatore predefinito dell'outbox lo ritenta fino a `MaxAttempts`, quindi una
  volta corretta l'autorità la posta in coda parte; un'autorità che non imposta
  mai la proprietà fa fallire ogni invio connesso che indica un database.
  `ConnectedMailConnectionVerifier` applica lo stesso controllo e genera
  `MailConnectionVerificationException` con `InvalidConfiguration`.
  `EnsureCurrentAsync` non richiede parametri: legge `MailConnection.DatabaseIndex`.
- **La fonte dei token** copia l'indice della connessione nel token: il costruttore
  di `MailAccessToken` prende `databaseIndex` subito dopo l'ID di connessione.
  `MailMessageComposer.RequireToken` rifiuta con `InvalidConfiguration` un token il
  cui `DatabaseIndex` differisce da quello della connessione. Usa come chiave
  della cache dei token `(DatabaseIndex, ConnectionId, ConnectionRevision)`: una
  cache con chiave il solo ID di connessione consegna il token del tenant A al
  tenant B appena gli ID si ripetono tra database.
- **Un renderer o un risolutore di locale** legge l'indice da
  `MailOutboxEntry.DatabaseIndex`. `MailDispatchContext.DatabaseIndex` lo contiene
  per il codice che apre da sé il database senza leggere l'elemento; è impostato per
  l'elemento in elaborazione e null fuori da un'elaborazione, in un invio diretto e
  in un task che sopravvive all'elemento.

### Token Graph solo applicazione per ogni connessione

Un host che invia dalle caselle Microsoft 365 di molti clienti con la propria
identità non deve scrivere la fonte dei token. `AddTasselliGraphConnectionTokens`
richiede, tiene in cache e rinnova il token solo applicazione di ogni connessione;
l'host apre soltanto la credenziale:

```csharp
builder.Services.AddTasselliGraphMail();
builder.Services.AddTasselliGraphConnectionTokens<MailboxCredentials>();

public sealed class MailboxCredentials(ICredentialVault vault) : IGraphConnectionCredentials
{
    public async Task<GraphApplicationCredential?> OpenAsync(MailConnection connection, CancellationToken ct)
    {
        var stored = await vault.FindAsync(connection.DatabaseIndex, connection.Id, connection.Revision, ct);
        return stored is null ? null : GraphApplicationCredential.FromCertificate(
            stored.DirectoryId, stored.ClientId, stored.LoadCertificate());
    }
}
```

Risponde per le connessioni Graph con `MailAuthentication.ApplicationOAuth`. Ogni
altra richiesta va all'`IMailAccessTokenSource` che l'host ha registrato prima di
questa chiamata, nello scope del chiamante e con il proprio lifetime; se non c'è,
fallisce con `AuthenticationRequired`. Una fonte registrata dopo questa chiamata la
sostituisce, e l'host non si avvia.

Cosa deve fare l'host:

- **Aumentare la revisione della connessione** ogni volta che cambiano la credenziale,
  la directory o l'applicazione, e non abbassarla mai. Una revisione più alta elimina
  il token di quella più bassa. Una più bassa fallisce con `InvalidConfiguration` e
  non invia nessuna richiesta.
- **Cercare la credenziale con `connection.DatabaseIndex`**, mai con l'utente o il
  tenant corrente. Una sola richiesta serve tutti i chiamanti della stessa
  connessione, quindi la porta gira in uno scope proprio e non vede i loro valori
  `AsyncLocal`.
- **Restituire ogni volta una credenziale nuova.** Tasselli la rilascia, certificato
  compreso, dopo la richiesta del token.
- **Scrivere nel log i propri errori.** L'errore descritto sotto non conserva nulla
  di ciò che la porta ha generato.
- **Provare di chi è la directory.** Quando molti clienti hanno approvato una sola
  applicazione, l'ID della directory deve venire da un accesso convalidato di un
  amministratore di quella directory. Il valore `tenant` del redirect di consenso
  passa dal browser e da solo non prova nulla. Un cliente che può digitare l'ID può
  inviare dalla casella di un altro cliente, e Tasselli non può accorgersene. Una sola
  applicazione condivisa da più directory non è stata provata su Microsoft 365.

`GraphConnectionTokenCache.Forget(databaseIndex, connectionId)` toglie subito dalla
memoria una casella disconnessa, su questo nodo. Gli altri nodi tengono il token fino
alla scadenza, ma l'autorità viene interrogata di nuovo prima di ogni invio. Non agisce
sui token delle caselle [collegate con il consenso](/tasselli-dotnet/0.40.0/en/connecting-mailboxes).

| `GraphConnectionTokenOptions` | Predefinito | Significato |
| --- | --- | --- |
| `MaximumConnections` | 1.000 | Da 1 a 100.000. Esce prima la connessione usata meno di recente, mai una con una richiesta in corso. Circa 12 KB ciascuna con un token di 2.000 caratteri |
| `TimeoutMilliseconds` | 10.000 | Un'unica scadenza per la porta e la richiesta del token insieme |
| `RefreshBeforeExpiry` | 5 minuti | Come per il [mittente di sistema](/tasselli-dotnet/0.40.0/en/connected-mail#token-cache-and-outcomes) |
| `Authority` | `https://login.microsoftonline.com/` | Mai parte della credenziale, così i dati salvati non possono inviarla altrove |

Ogni errore avviene prima dell'invio della mail, quindi l'outbox non lo legge mai come
esito sconosciuto:

| Causa | `MailFailure` |
| --- | --- |
| La porta genera un errore, la scadenza passa, il chiamante smette di attendere, oppure `Forget` o una revisione più alta superano la richiesta | `Unavailable` |
| La porta restituisce null, o Entra ID rifiuta la credenziale | `AuthenticationRequired` |
| Credenziale, certificato, directory o applicazione non validi | `InvalidConfiguration` |
| Entra ID chiede di attendere, solo per quella connessione, o la cache è piena di richieste in corso | `Throttled` |

Quando Graph risponde 401, il trasporto connesso elimina il token che ha usato, e
l'invio successivo ne richiede uno nuovo.

### Controllare una connessione Graph

`AddTasselliGraphConnectionVerifier` aggiunge le connessioni Graph solo applicazione a
`IConnectedMailConnectionVerifier`. Richiede `AddTasselliGraphConnectionTokens`. Il
controllo richiede un token nuovo e non invia nulla:

```csharp
builder.Services.AddTasselliGraphConnectionVerifier();

MailConnectionVerification result = await verifier.VerifyAsync(connectionId, databaseIndex, ct);
if (result.Scope == MailVerificationScope.Credentials)
{
    // Entra ID accepted the application. Whether it may send from this mailbox is not known yet.
}
```

Non mostrare la casella come pronta per via di questo risultato. Exchange Online può
limitare un'applicazione ad alcune caselle, e il token non lo dice: il rifiuto compare
al primo invio reale, come `AccessDenied`. Per colmare la lacuna, invia una mail di
prova chiesta dalla persona. Un amministratore può anche eseguire
`Test-ServicePrincipalAuthorization`, che verifica solo le autorizzazioni date in
Exchange e può rispondere sì prima che l'invio funzioni.

Dopo un successo anche l'invio successivo su questo nodo richiede un token nuovo, così
vale un permesso concesso nel frattempo. Un controllo fallito lascia il token in cache.

| `MailFailure` del controllo | Significato |
| --- | --- |
| `AuthenticationRequired` | Il certificato o il segreto manca o è stato rifiutato |
| `InvalidConfiguration` | Directory o applicazione sconosciuta, credenziale o ID della casella non validi, o una connessione che non è solo applicazione |
| `AccessDenied` | La connessione non ha la capacità `VerifyConnection` |
| `Throttled`, `Unavailable` | Non si sa nulla: riprova più tardi. `Unavailable` copre anche una connessione sconosciuta |

Il controllo SMTP risponde `Credentials` quando si è autenticato e `Unspecified` per una
connessione anonima. L'accesso può appartenere a un relay, quindi neanche questo prova
qualcosa sulla casella. Un verificatore scritto dall'host risponde `Unspecified` se non
imposta `Scope`. Due verificatori per Graph fermano l'host all'avvio.

### Caselle Gmail

`AddTasselliConnectedGmail`, in `Tasselli.Mailing.Google`, invia dalla casella Gmail di
una persona che ha dato il consenso. Il token viene da
[collegare una casella con il consenso](/tasselli-dotnet/0.40.0/en/connecting-mailboxes), dove Tasselli chiede
il consenso, lo conserva e lo rinnova (RFC 0022), oppure da una tua fonte, come qui
sotto.

```csharp
builder.Services.AddScoped<IMailConnectionAuthority, MailboxAuthority>();
builder.Services.AddScoped<IMailAccessTokenSource, MailboxTokens>(); // your OAuth code
builder.Services.AddTasselliConnectedGmail();

// What MailboxAuthority returns for a Gmail mailbox:
new MailConnection(row.Id, row.Revision, MailProvider.Gmail, MailboxOwnership.User,
    MailAuthentication.DelegatedOAuth, row.Address, MailCapability.Send, [row.Address])
{
    DatabaseIndex = databaseIndex,
};
```

- **Scope.** Al token serve `https://www.googleapis.com/auth/gmail.send` e nient'altro.
  Google lo considera uno scope sensibile ed
  [esamina l'applicazione](https://developers.google.com/identity/protocols/oauth2/production-readiness/sensitive-scope-verification)
  prima che persone esterne alla tua organizzazione possano usarla senza un avviso.
- **Casella.** `MailboxId` è l'indirizzo completo, e ogni richiesta lo indica. `me` è
  rifiutato, perché invierebbe dalla casella a cui appartiene il token, qualunque sia. Un
  403 per il token di un altro account diventa `AccessDenied`; questo caso non è stato
  provato su Gmail.
- **Autenticazione.** Solo `DelegatedOAuth`. `ApplicationOAuth` fallisce con
  `InvalidConfiguration`; per una sola casella di un Workspace usa il
  [mittente di sistema](/tasselli-dotnet/0.40.0/en/transactional-mail).
- **Token.** Alla fonte viene chiesto `MailTokenAudience.Gmail`, e risponde con id,
  revisione e [indice del database](/tasselli-dotnet/0.40.0/en/connected-mail#database-index) della
  connessione. L'autorità viene interrogata prima del token e di nuovo subito prima che
  la mail parta.
- **Token rifiutato.** Se la tua fonte tiene i token in memoria, implementa
  `IRefusedTokenSource` di `Tasselli.Mailing` sulla stessa classe. Dopo un 401 di Gmail
  o Graph, `Invalidate` riceve il token rifiutato: eliminalo se è ancora quello che
  tieni, e l'invio successivo ne chiede uno nuovo. Il metodo non deve generare errori.
- **Con i token Graph solo applicazione.** Registra la tua fonte prima di
  `AddTasselliGraphConnectionTokens`, che le passa le richieste per Gmail e i token
  rifiutati.
- **Limiti.** `GmailOptions` ha un timeout di 30 secondi e un budget MIME di 10 MiB per
  impostazione predefinita. Il budget si può alzare fino ai 35 MiB che Gmail accetta, e
  `MailConnection.MaximumMimeBytes` può abbassarlo.
- **Esiti.** Quelli del
  [mittente di sistema](/tasselli-dotnet/0.40.0/en/transactional-mail#configure-tasselli-for-google-workspace). Una
  connessione interrotta dopo l'inizio del caricamento è `UnknownOutcome`.
- **Nessun controllo e nessuna lettura.** `IConnectedMailConnectionVerifier` e
  `IMailboxReader` rispondono `Unavailable` per una connessione Gmail, a meno che il tuo
  host registri un proprio `IMailConnectionVerifier` o `IMailboxProviderReader`.

L'outbox invia da queste caselle come da qualsiasi altra
[connessione](/tasselli-dotnet/0.40.0/en/background-work#persist-before-delivery). Con una tua fonte, un accesso
rifiutato da Google viene ritentato fino a `MaxAttempts`, poi l'elemento fallisce, a
meno che la fonte imposti `MailSubmissionException.Hold`. Un
[consenso terminato](/tasselli-dotnet/0.40.0/en/connecting-mailboxes#when-a-consent-ends) trattiene la mail.

## Mittente Microsoft Graph solo applicazione

`AddTasselliGraphSystemMail` registra un
`IMailTransport` Graph per la posta di sistema gestita dall'host, come i messaggi
transazionali, in alternativa a SMTP tramite `AddTasselliMail`. Registra solo
uno dei due: ciascuna chiamata genera `InvalidOperationException` se un
`IMailTransport` è già registrato, in qualunque ordine. Tasselli non
cambia trasporto in base alla configurazione: l'host sceglie la registrazione nel
codice, di solito in base a una propria impostazione, e carica da sé il
certificato.

Il mittente è associato a una sola casella, `MailboxId`, e chiama
`/users/{MailboxId}/sendMail`. `From` deve corrispondere a un indirizzo elencato in
`AllowedSenders`, confrontato sull'intero indirizzo senza distinzione tra
maiuscole e minuscole; altrimenti l'invio fallisce con `AccessDenied` prima di
richiedere un token o di effettuare qualsiasi chiamata HTTP. Il nome visualizzato e
Reply-To non vengono controllati. Elenca solo l'indirizzo primario della casella o
i suoi alias: qualsiasi altro indirizzo dipende dai diritti SendAs in Exchange e lì
viene rifiutato. Usa la stessa composizione MIME, gli stessi controlli sulle
dimensioni, la stessa policy su redirect e cookie, la correlazione request-id e la
classificazione degli stati di `GraphMailTransport`. I cloud sovrani non sono
supportati.

### Modalità di autorizzazione

Il mittente richiede un token solo applicazione per
`https://graph.microsoft.com/.default` e non controlla quale concessione lo
autorizza, quindi il tenant può usare l'una o l'altra modalità. La
[guida alla posta transazionale](/tasselli-dotnet/0.40.0/en/transactional-mail#choose-an-authorization-mode)
descrive la configurazione passo per passo e il passaggio dalla modalità B alla
modalità A.

| | Modalità A, limitata (consigliata) | Modalità B, su tutto il tenant |
| --- | --- | --- |
| Concessione | Ruolo `Application Mail.Send` di Exchange RBAC for Applications su un ambito di gestione o un'unità amministrativa | Autorizzazione applicativa Microsoft Graph `Mail.Send` con consenso amministratore in Entra |
| Ambito | Caselle nell'ambito | Tutte le caselle del tenant; limitano il mittente solo `MailboxId` e `AllowedSenders` di Tasselli |
| Impegno di configurazione | App Entra più Exchange Online PowerShell | Solo interfaccia di amministrazione di Entra |
| Impatto se il certificato viene sottratto | La casella nell'ambito | Qualsiasi casella del tenant |
| Tempo di propagazione | Da 30 minuti a 2 ore di cache di Exchange | Non documentato da Microsoft |

Non combinarle: le autorizzazioni di Entra e di RBAC for Applications si
sommano, quindi una concessione Entra `Mail.Send` annulla la limitazione della
modalità A. La modalità B è adatta a un tenant dedicato alla posta
dell'applicazione o a un avvio rapido che passerà poi alla modalità A. La
Application Access Policy legacy può ancora limitare la modalità B.

### Registrazione dell'app in Entra

1. Registra un'applicazione single-tenant in Microsoft Entra ID e annota l'ID
   applicazione (client) e l'ID della directory (tenant).
2. Modalità A: l'assegnazione di ruolo qui sotto concede `Mail.Send` per la
   casella con ambito, quindi non aggiungere in Entra l'autorizzazione
   applicativa Microsoft Graph `Mail.Send` e rimuovila se era già concessa: una
   concessione Entra vale per tutto il tenant e si somma al ruolo con ambito.
   Modalità B: aggiungi `Mail.Send` come autorizzazione applicativa e concedi il
   consenso amministratore; facoltativamente limitala con la Application Access
   Policy legacy.
3. Aggiungi una credenziale certificato (preferita) o un client secret.

### Limitare l'app a una sola casella

Questa è la modalità A, il percorso consigliato: Exchange RBAC for Applications. In Exchange Online
PowerShell usa l'object ID dell'applicazione enterprise (service principal), non
quello della registrazione dell'app:

```powershell
Connect-ExchangeOnline
New-ServicePrincipal -AppId <client-id> -ObjectId <service-principal-object-id> -DisplayName "Example system mail"
New-ManagementScope -Name "Example noreply" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'noreply@example.com'"
New-ManagementRoleAssignment -App <client-id> -Role "Application Mail.Send" -CustomResourceScope "Example noreply"
Test-ServicePrincipalAuthorization -Identity <client-id> -Resource noreply@example.com
```

Il percorso legacy limita una concessione della modalità B con una Application
Access Policy su un gruppo di sicurezza abilitato alla posta che contiene solo la
casella:

```powershell
New-ApplicationAccessPolicy -AppId <client-id> -PolicyScopeGroupId noreply-senders@example.com -AccessRight RestrictAccess -Description "Example system mail"
Test-ApplicationAccessPolicy -AppId <client-id> -Identity noreply@example.com
```

Le modifiche di RBAC for Applications diventano effettive dopo un tempo compreso
tra 30 minuti e 2 ore perché Exchange le memorizza in cache;
`Test-ServicePrincipalAuthorization` ignora quella cache, quindi può indicare
l'accesso prima che l'invio funzioni. Tasselli non esegue questi cmdlet e non
verifica la configurazione del tenant.

### Credenziale certificato

La fonte dei token invia una client assertion JWT firmata a
`https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` con lo scope
`https://graph.microsoft.com/.default`. L'header contiene `alg` (`PS256` per
impostazione predefinita, `RS256` tramite `AssertionAlgorithm`), `typ` e
`x5t#S256`, l'impronta SHA-256 del certificato in base64url. Microsoft documenta
`x5t#S256` con PS256; RS256 è offerto per compatibilità e Tasselli non lo ha
verificato su un tenant reale. I claim sono `aud`
uguale al token endpoint, `iss` e `sub` uguali al client ID, un `jti` casuale,
`nbf`, `iat` e un `exp` cinque minuti dopo.

Usa un certificato RSA di almeno 2048 bit. Carica nella registrazione dell'app solo
la parte pubblica (`.cer`) e carica la chiave privata nell'host da un archivio
protetto, ad esempio con `X509CertificateLoader.LoadPkcs12FromFile`. La fonte dei
token conserva l'oggetto certificato ricevuto nella configurazione, quindi non
deve essere rilasciato finché il service provider è attivo e la sua rotazione
richiede un riavvio. Una chiave che non riesce a firmare con il padding configurato
non supera la convalida delle opzioni all'avvio; una chiave rilasciata in seguito
fallisce con `InvalidConfiguration` prima di qualsiasi richiesta. `ClientSecret` è la
credenziale alternativa; deve essere impostata esattamente una delle due.

### Configurazione

```csharp
X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12FromFile(
    certificatePath,
    certificatePassword);
builder.Services.AddTasselliGraphSystemMail(options =>
{
    options.MailboxId = "noreply@example.com";
    options.AllowedSenders.Add("noreply@example.com");
    options.Application.TenantId = "example.com";
    options.Application.ClientId = "<client-id>";
    options.Application.ClientCertificate = certificate;
});
```

`TenantId` è il GUID della directory o un nome di dominio verificato; `common`,
`organizations` e `consumers` vengono rifiutati. L'authority è fissata a
`https://login.microsoftonline.com/` e `options.Graph` è lo stesso profilo
`GraphMailOptions` di Graph connesso, fissato a `https://graph.microsoft.com/v1.0/`.
Entrambi accettano un indirizzo HTTP numerico di loopback solo con il rispettivo
`AllowUnencryptedLoopback`, per fixture controllate. Le opzioni vengono convalidate
all'avvio.

### Cache dei token ed esiti

`GraphApplicationTokenSource` è un singleton (una registrazione esistente viene
mantenuta). Memorizza il token in cache e avvia il rinnovo `RefreshBeforeExpiry`
prima della scadenza (cinque minuti per impostazione predefinita, al massimo metà
della durata). Finché al token in cache resta più di un minuto, i chiamanti
continuano a riceverlo e il rinnovo avviene in background; se quel rinnovo
fallisce, il token non scaduto resta in uso. I chiamanti concorrenti condividono
una sola richiesta di token in corso e il suo esito, positivo o negativo, e
l'annullamento di un chiamante interrompe solo la sua attesa. Un fallimento
`Throttled` o `Unavailable` con Retry-After blocca le richieste di token fino a
quel momento, al massimo per 10 minuti; nel frattempo i chiamanti ricevono una
nuova eccezione con l'attesa residua e nessuna richiesta viene inviata. Quando
Graph risponde 401, il mittente di sistema scarta il token usato e l'invio
successivo ne richiede uno nuovo. Secret,
assertion e token non compaiono mai nelle eccezioni o in `ToString`, e il pacchetto
non scrive log. I fallimenti del token avvengono prima che qualsiasi messaggio sia
inviato:

| Risultato del token endpoint | `MailFailure` |
| --- | --- |
| `invalid_client` | `AuthenticationRequired` |
| `unauthorized_client`, `invalid_scope` e altri 4xx | `InvalidConfiguration` |
| 429 | `Throttled`, con `RetryAfter` |
| 408, 5xx, errore di rete o timeout | `Unavailable`, con `RetryAfter` se presente |

Il valore OAuth `error` viene conservato in `ProviderErrorCode`; `error_description`
viene scartato. I risultati di Graph `sendMail` sono classificati così:

| Risultato Graph | `MailFailure` |
| --- | --- |
| 202 | accettato, `MailSubmission` |
| 401 | `AuthenticationRequired` |
| 403 | `AccessDenied` |
| 413 | `MessageTooLarge` |
| 429 | `Throttled`, con `RetryAfter` |
| altri 4xx tranne 408 | `Rejected` |
| 503 | `Unavailable`, con `RetryAfter` |
| errore di risoluzione del nome o dell'handshake TLS | `Unavailable` |
| 408, 504, altri 5xx, errore di connessione o timeout | `UnknownOutcome`, con `RetryAfter` se presente |

Un 504 è un timeout del gateway: Graph potrebbe aver già accettato il messaggio,
quindi resta `UnknownOutcome` e non è considerato transitorio, a differenza di 429
e 503. Un 503 e i fallimenti che avvengono prima che esista una connessione
indicano che non è stato inviato nulla.

Per le risposte 4xx `ProviderErrorCode` contiene il valore Graph `error.code` letto
da al massimo 16 KiB di JSON, conservato solo se è composto da 1 a 64 lettere
ASCII, cifre, `.`, `-` o `_`. Il resto del corpo non viene mai restituito. Gli
invii tramite Graph connesso valorizzano la stessa proprietà. `UnknownOutcome`
potrebbe comunque essere stato consegnato, quindi riconcilia prima di ritentare;
nessun nuovo tentativo è automatico.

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
attiva la convalida globale. Vedi [compatibilità degli host](/tasselli-dotnet/0.40.0/en/host-compatibility).

Gli adattatori restituiscono MailSubmission solo dopo
l'accettazione SMTP, Graph HTTP 202 o Gmail HTTP 200. MessageId è un identificativo
logico e non costituisce ricevuta di recapito, ID oggetto del provider
o chiave di deduplicazione. Il ProviderRequestId facoltativo di Graph
serve solo a correlare la richiesta.

I trasporti connessi classificano gli errori come Unavailable,
InvalidConfiguration, AuthenticationRequired, AccessDenied, Throttled,
Rejected o UnknownOutcome. L'esito esplicito
`MessageTooLarge` è descritto sopra. Graph 401/403/429 conservano le
distinzioni tra autenticazione, autorizzazione e limitazione di
frequenza. Gli altri rifiuti ordinari 4xx sono espliciti. Una risposta
408, 504, altri 5xx o un errore di connessione dopo l'avvio dell'invio hanno
esito incerto per prudenza. Graph 503 e gli errori di
risoluzione del nome e di handshake TLS sono `Unavailable`. Retry-After supporta intervalli e date, con un limite
di 0-24 ore. Nessuno stato provoca un nuovo tentativo automatico o
la ripetizione dopo una nuova autenticazione. Il rifiuto di un comando
SMTP ha un esito negativo noto. La perdita della risposta dopo DATA
produce UnknownOutcome. Finché il server non ha chiesto il contenuto, una
connessione persa, un timeout o un annullamento è Unavailable: nulla è partito. Anche l'annullamento dopo l'inizio dell'invio
esterno non dimostra che il messaggio non sia partito. Conserva questo
esito tramite un flusso di chiusura che prosegue anche dopo l'annullamento.

Una nuova verifica delle autorizzazioni non può annullare atomicamente
l'elaborazione SMTP o Graph già in corso. SMTP e Graph non possono
partecipare alla transazione del database del prodotto o garantire un
recapito esattamente una volta. La outbox di Tasselli salva
gli intenti, ripete gli errori noti, lascia sconosciuti gli esiti sconosciuti
salvo che l'host abiliti il nuovo invio e registra ogni tentativo; consulta
[l'outbox](/tasselli-dotnet/0.40.0/en/background-work#persist-before-delivery). I prodotti
gestiscono ancora audit, riconciliazione e comunicazione degli esiti ambigui.
La sola registrazione dei servizi non esegue chiamate di rete.

## Leggere una casella

`IMailboxReader` elenca i nuovi messaggi di una cartella a partire da una posizione
salvata, apre un messaggio e ne trasmette gli allegati o la forma originale. Non
modifica mai la casella. `AddTasselliGraphMailboxReader()` registra il reader per
Microsoft 365 e `AddTasselliImapMailboxReader<TSettings>()` quello per i server IMAP.
Tasselli non ha un job in background né un archivio dei messaggi. Per un altro provider
un host registra il proprio `IMailboxProviderReader` e chiama
`AddTasselliMailboxReader`. Un secondo reader per lo stesso provider fa fallire l'avvio.
Definito nella RFC 0020. Per configurare il reader e importare i messaggi, segui
[leggere una casella collegata](/tasselli-dotnet/0.40.0/en/reading-mailboxes).

- **Che cosa si può leggere.** La lettura richiede `MailCapability.Read` e gli id esatti
  delle cartelle in `MailConnection.ReadableFolders`. Senza, non si può leggere nulla;
  `MailConnection.EveryFolder` le ammette tutte. `ListFoldersAsync` mostra il nome di
  ogni cartella e richiede `MailCapability.ListFolders`: assegnala alla schermata che
  configura la connessione, non al job di importazione. Un `IMailConnectionAuthority`
  che confronta gli snapshot deve confrontare anche `ReadableFolders`.
- **Database.** Ogni chiamata indica
  l'[indice del database](/tasselli-dotnet/0.40.0/en/connected-mail#database-index) della connessione, null su
  un host senza database per tenant. Un cursore di un'altra connessione, di un altro
  database, di un'altra casella o cartella fallisce con `InvalidConfiguration`.
- **Importazione.** Salva i messaggi e `Next` in un'unica transazione, e solo se il
  cursore salvato è ancora quello letto. Conserva `MailboxItemKey.Identity` con un
  indice univoco accanto alla connessione, perché una pagina successiva può ripetere un
  messaggio. Non usare mai `InternetMessageId` a questo scopo: lo scrive il mittente. Una
  pagina con `Restart` non ha `Next` e non deve sostituire il cursore salvato.
- **Contenuto non attendibile.** Nomi, tipi, HTML e file arrivano dal mittente. Sanitizza
  l'HTML prima di mostrarlo, salva i file con nomi tuoi ed esegui una scansione. Non
  rispondere in automatico a un messaggio se `IsAutomatic` non è false.
- **Limiti.** Una pagina ha da 1 a 200 messaggi, un corpo 1.000.000 di caratteri e un
  messaggio 200 allegati elencati. Un download richiede un `maximumBytes` di al massimo
  150 MB e va eliminato con dispose. Gli errori sono `MailboxReadException`, senza parole
  del messaggio o del server. Il [meter della posta](/tasselli-dotnet/0.40.0/en/background-work#mail-meter)
  conta chiamate, messaggi, byte ed errori per provider.

## Perimetro delle verifiche

I test SMTP reali in loopback coprono compatibilità delle vecchie API,
buste con metadati estesi, password, XOAUTH2, rifiuto e perdita della
risposta. I test Graph usano richieste HTTP effettive e parsing MIME per
le modalità delegata e applicativa, l'isolamento di autorità e token,
la revoca prima dell'I/O, i redirect, la classificazione degli stati,
la limitazione di frequenza e gli esiti ambigui di annullamento e
disconnessione. Gmail connesso ha gli stessi test su un endpoint di
caricamento in loopback e un passaggio attraverso l'outbox; nessuno ha
ancora inviato da una casella Gmail reale. Cosa è stato provato a mano con
account reali, e cosa no, è nella guida del
[flusso di consenso](/tasselli-dotnet/0.40.0/en/connecting-mailboxes#what-has-not-been-tried). Progetti indipendenti compilano ed eseguono il nuovo
provider e i contratti di lettura indipendenti dal provider a partire
dai pacchetti. Le suite esistenti per sessioni, MFA e PostgreSQL restano
necessarie per individuare regressioni. I test automatici non usano
caselle o registrazioni reali presso i provider.

Consulta la documentazione di protocollo su [Graph sendMail](https://learn.microsoft.com/en-us/graph/api/user-sendmail?view=graph-rest-1.0)
e [limiti di frequenza Graph](https://learn.microsoft.com/en-us/graph/throttling).
