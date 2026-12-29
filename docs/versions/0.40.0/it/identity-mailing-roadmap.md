# Provider di identità e caselle di posta connesse

Funzionalità disponibili in questa release. Tasselli fornisce
[l'invio](/tasselli-dotnet/0.40.0/en/connected-mail) e [la lettura](/tasselli-dotnet/0.40.0/en/reading-mailboxes) tramite connessioni.
Il [bridge OIDC](/tasselli-dotnet/0.40.0/en/oidc-login) supporta i flussi
descritti per la versione selezionata. L'ammissione del prodotto
e le altre acquisizioni OAuth richiedono un lavoro separato; il consenso per la casella di una persona è
[fornito](/tasselli-dotnet/0.40.0/en/connecting-mailboxes). La configurazione reale
dei provider e delle caselle spetta al prodotto.

## Implementazione riusabile disponibile

Tasselli fornisce Argon2id tramite Infrastructure, cerimonie di
autenticazione forte e MFA, sessioni opache browser e native, mappature
EF transazionali, invio MailKit e rendering Scriban. Gli host di prodotto
forniscono la directory delle identità, la risoluzione attendibile di
autorità e principal, le migrazioni e la policy di autorizzazione reale.

La porta di posta preesistente mantiene un trasporto SMTP configurato.
Sono forniti anche l'invio SMTP e Graph associato alla connessione,
Cc/Bcc e metadati di risposta e conversazione. I lettori per
Microsoft 365 e IMAP aprono i messaggi e i loro allegati, e le autorizzazioni
delle [caselle collegate con il consenso](/tasselli-dotnet/0.40.0/en/connecting-mailboxes) si possono
salvare e rinnovare.

## Responsabilità di Tasselli

| Area | Estensione riusabile | Responsabilità del prodotto |
| --- | --- | --- |
| OIDC | Bridge ASP.NET Core per Google e Apple, convalida Microsoft ufficiale per directory esplicite e alias multitenant, porte obbligatorie con limiti per intenti e completamento | Creazione e collegamento utente, tenant ammessi, mappatura di prove primarie e MFA, passaggio nativo e distribuzioni consentite |
| Hashing delle password | Hashing Argon2id tramite Infrastructure; salvataggio protetto facoltativo, verifica senza enumerazione, limiti ai tentativi, importazione e un servizio di reimpostazione ([password](/tasselli-dotnet/0.40.0/en/passwords)) | Ricerca del login, route di login e reimpostazione, consegna della mail di reimpostazione e ciclo di vita degli account |
| Connessioni di posta | Riferimenti indipendenti dai provider, funzionalità, ciclo di vita di autorizzazioni e token e porte per archivi protetti | Titolarità, autorizzazione corrente, persistenza delle credenziali, consenso e flusso di disconnessione |
| Invio | Invio SMTP legato alla connessione, adattatori Microsoft Graph e Gmail selezionabili separatamente e una outbox persistente con nuovi tentativi e un registro degli invii | Ammissione del mittente, selezione della connessione di sistema o cliente, azioni dell'observer sulla posta fallita o con esito sconosciuto |
| Lettura | Contratti con limiti per cartelle, messaggi, continuazioni e checkpoint, con lettori Microsoft Graph e IMAP selezionabili separatamente | Acquisizione persistente, archivio di posta condiviso, proiezioni applicative, lease, conservazione e privacy |

L'implementazione attuale fornisce l'invio SMTP, Graph e Gmail e la lettura
via Graph e IMAP. Il job che importa i messaggi, la loro archiviazione e le
notifiche di modifica di un provider restano lavoro del prodotto. Il nuovo codice riusa MimeKit e le primitive HTTP .NET già
disponibili, senza aggiungere l'SDK Graph o una nuova libreria OAuth.

## Autenticazione e autorizzazione della casella separate

L'accesso tramite Microsoft autentica l'utente del prodotto. Non concede
Mail.Send o Mail.Read per Graph, non seleziona una casella e non autorizza
un worker in background. Per accedere alla casella, usa intenti e
autorizzazioni OAuth distinti e vincolati allo scopo. Il token di sessione
del prodotto deve rimanere fuori dalle richieste di accesso Graph.
Il logout o lo scollegamento di un'identità e la disconnessione di una
casella producono effetti diversi.

I profili dei provider richiedono controlli su emittente, audience, firma,
stato, nonce, callback e associazione al client. Google identifica gli
utenti dal soggetto stabile, senza usare l'email come chiave. Apple
richiede un segreto client firmato sul server e una gestione specifica
della POST del modulo e del primo accesso. Il profilo Apple mantenuto
per il flusso con codice usa la POST del modulo senza PKCE. Nelle
versioni che supportano lo scambio con SDK nativo, il flusso usa una
challenge di server separata e una convenzione esplicita per il nonce.
Mantieni i requisiti generici di PKCE o nonce. Microsoft richiede
la gestione esplicita dell'emittente secondo il tipo di account e il
tenant. Le fixture specifiche di un provider non dimostrano
l'accettazione con il provider reale. Distingui le prove firmate dai
dati di profilo descrittivi ed evita di collegare automaticamente
identità con la stessa email.

Il tipo di titolarità della connessione, di servizio, condivisa o
personale, è indipendente dal protocollo SMTP, Graph o IMAP.
Distingui le autorizzazioni delegate dall'accesso applicativo
all'organizzazione. Il prodotto associa l'organizzazione o la
casella esterna a una connessione autorizzata e riconvalida stato e
autorizzazioni a ogni operazione. Un indirizzo From non dà il
permesso di inviare come qualsiasi casella. L'invio condiviso richiede
i diritti Exchange applicabili. L'RBAC applicativo di Exchange
delimita l'accesso, ma le autorizzazioni Entra senza ambito si sommano.

L'archiviazione dei token di accesso e rinnovo richiede associazione a
scopo e connessione, cifratura, CAS o serializzazione dei rinnovi e un
meccanismo che renda effettiva la disconnessione anche con operazioni
concorrenti. Il prodotto gestisce archivio e migrazioni. Escludi i
segreti da ToString, URL, errori, tracce e DTO pubblici. ID, cartelle
e URL di continuazione ricevuti dai client non devono poter deviare
le credenziali verso host arbitrari.

## Invio e integrazione della posta in arrivo

Mantieni compatibili costruttori e porte precedenti oppure introduci una
richiesta più ricca con una versione esplicita. Dichiara funzionalità e
limiti per destinatari, header di risposta e conversazione e allegati.
Distingui gli ID operazione locali, Message-ID secondo RFC e gli ID di
oggetto e richiesta del provider. La risposta HTTP 202 di Graph
sendMail, senza corpo, conferma solo l'accettazione. Evita di generare
una ricevuta di recapito o un ID provider fittizio. Un timeout può
produrre UnknownOutcome. Tentativi alla cieca e Message-ID non
garantiscono il recapito esattamente una volta. Il trasporto non può
eseguire il commit atomico con una transazione del database del prodotto.

Per i dati in ingresso da Graph, richiedi ID immutabili nell'ambito
della casella e segui i delta delle cartelle, le continuazioni, le
eliminazioni, gli spostamenti e la scadenza dello stato. Alcune
autorizzazioni delegate su caselle condivise non permettono di creare
sottoscrizioni alle modifiche. Usa le notifiche per avviare
l'elaborazione. Riconciliazione, rinnovo delle sottoscrizioni e
checkpoint persistenti rimangono espliciti. Le chiavi IMAP richiedono
cartella, UIDVALIDITY e UID. Il solo Internet Message-ID è insufficiente.
La lettura non deve cambiare implicitamente lo stato remoto di lettura,
spostamento o eliminazione. Salva le ricevute di acquisizione prima di
far avanzare i checkpoint.

HTML e MIME in ingresso e allegati sono dati non attendibili da
sottoporre a limiti. Evita di eseguirli, scaricare immagini remote o
renderizzare markup grezzo. Acquisizione condivisa e proiezioni
applicative autorizzate distinte evitano che più app spostino o importino
lo stesso messaggio remoto senza coordinarsi.

## Verifiche richieste

- I progetti esistenti per SMTP, sessioni e MFA continuano a superare
  verifiche indipendenti basate sui pacchetti.
- SMTP in loopback, HTTP Graph ed endpoint dei token verificano la
  gestione effettiva di richieste e risposte, l'accettazione dell'invio,
  401/403/429/5xx, Retry-After, permessi mancanti ed esiti ambigui.
- Le fixture OIDC coprono firme valide e non valide, emittente, audience,
  nonce, stato, riutilizzo, associazione del client, modalità delle
  callback e livello di garanzia senza configurare provider reali.
- I prodotti verificano l'unicità di identità e token su PostgreSQL,
  il rollback di audit e outbox, la concorrenza tra rinnovo e
  disconnessione e tra reset e collegamento, e la revoca recuperabile
  con controlli di ammissione correnti.
- Le implementazioni di lettura verificano separatamente reset di
  cursori e UID, riutilizzo, acquisizione concorrente, notifiche perse,
  continuazioni non attendibili, MIME malformato e limiti agli allegati.

## Fonti primarie verificate il 2026-11-15

- [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect).
- [Autenticazione Apple](https://developer.apple.com/documentation/signinwithapple/authenticating-users-with-sign-in-with-apple)
  e [discovery](https://appleid.apple.com/.well-known/openid-configuration).
- [Claim di identità Microsoft](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).
- [Graph sendMail](https://learn.microsoft.com/en-us/graph/api/user-sendmail?view=graph-rest-1.0)
  e [RBAC applicativo di Exchange](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac).
- [ID immutabili](https://learn.microsoft.com/en-us/graph/outlook-immutable-id),
  [delta](https://learn.microsoft.com/en-us/graph/delta-query-messages) e
  [limiti delle notifiche per caselle condivise](https://learn.microsoft.com/en-us/graph/outlook-change-notifications-overview).
