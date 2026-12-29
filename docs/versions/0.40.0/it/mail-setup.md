# Configurare la posta in uscita

Scegli SMTP, Microsoft Graph o la Gmail API, proteggi i segreti a runtime e distingui
l'accettazione del provider dal recapito. Tasselli fornisce gli adattatori di
invio e una outbox con nuovi tentativi, un registro degli invii e
anteprime oscurate. L'applicazione gestisce campagne, liste, frequenza di invio
e consenso dei destinatari.

## Scegliere il modello di connessione

| Situazione | Percorso | Cosa configurare |
| --- | --- | --- |
| Un mittente SMTP gestito dalla distribuzione | `AddTasselliMail` e `IMailTransport` | Impostazioni SMTP attendibili dell'host e uso autorizzato della posta di sistema |
| Clienti che configurano il proprio SMTP | `AddTasselliConnectedSmtp` e `IConnectedMailTransport` | Autorità corrente della connessione e fonte delle impostazioni a runtime |
| Casella Microsoft 365, anche condivisa | `AddTasselliGraphMail` e `IConnectedMailTransport` | Casella esatta selezionata, autorizzazione OAuth approvata e fonte dei token |
| Casella Gmail di una persona o di un cliente | `AddTasselliConnectedGmail` e `IConnectedMailTransport` | Casella esatta selezionata, autorizzazione OAuth con `gmail.send` e fonte dei token, o [consenso tramite Tasselli](/tasselli-dotnet/0.40.0/en/connecting-mailboxes) |
| Una casella di sistema Microsoft 365 | `AddTasselliGraphSystemMail` e `IMailTransport` | Certificato dell'app Entra, ambito RBAC di Exchange e mittenti consentiti |
| Una casella di sistema Google Workspace | `AddTasselliGoogleSystemMail` e `IMailTransport` | Chiave del service account, delega a livello di dominio `gmail.send` e mittenti consentiti |
| Testo o HTML da dati verificati | Adattatore Scriban facoltativo | Template verificato, dati JSON e limiti di rendering |

Microsoft 365 può usare Graph con le autorizzazioni applicative o
delegate approvate per la casella, senza un relay. L'accesso utente
tramite Microsoft OIDC non concede automaticamente l'accesso alla
posta. L'invio Gmail/Workspace via SMTP OAuth richiede che il prodotto
implementi le autorizzazioni e i token Google corrispondenti. Mittenti
di sistema solo applicazione per una casella Microsoft 365
o Google Workspace; [posta transazionale](/tasselli-dotnet/0.40.0/en/transactional-mail) descrive la
configurazione del DNS e del tenant.

## Persistenza della configurazione delle connessioni

Per le connessioni a runtime, salva protocollo, casella, alias mittente
consentiti, titolarità, stato di abilitazione e revisione. Proteggi
password e token di rinnovo con
[protezione dei segreti e key ring EF](/tasselli-dotnet/0.40.0/en/secret-protection).
Mantieni le chiavi leggibili tra repliche e riavvii, usando il
discriminatore applicativo e la policy di cifratura delle chiavi scelti.

Evita di serializzare un client MailKit autenticato o di tenere un
profilo SMTP mutabile di un tenant in un singleton.
`ISmtpConnectionSettingsSource` restituisce l'istantanea attendibile
per la connessione selezionata, aggiornabile senza riavviare l'host.
Usa il servizio di [verifica SMTP a runtime](/tasselli-dotnet/0.40.0/en/secret-protection)
per controllare un profilo salvato o proposto prima di usarlo
nell'applicazione. La verifica non produce una ricevuta di recapito e
non autorizza a esporre la password in una risposta.

Quando sono i tuoi clienti a scrivere il server, fai due cose:

- **Decidi dove possono andare le connessioni.** Imposta
  `ConnectedSmtpOptions.AllowAddress`. Lo consigliamo a ogni host i cui clienti
  indicano un server: senza, ogni indirizzo è permesso, anche quelli della tua rete.
  Vedi [server SMTP indicati dai clienti](/tasselli-dotnet/0.40.0/en/connected-mail#smtp-servers-that-customers-name).
  Il lettore IMAP permette solo indirizzi pubblici, a meno che tu sostituisca la
  [sua regola](/tasselli-dotnet/0.40.0/en/reading-mailboxes#addresses-the-reader-may-connect-to).
- **Lega la password al suo server.** Salvala come mostra la prossima sezione.

### Salvare la password di una connessione

`SealMailPassword` protegge una password insieme all'host, alla porta e al nome
utente per cui è stata scritta, e `OpenMailPassword` la restituisce solo per quelli.
Entrambi estendono `ISecretProtector`, non richiedono una nuova colonna e valgono sia
per SMTP sia per IMAP.

```csharp
using Tasselli.Mailing.MailKit;

// When a person saves the connection.
if (!string.IsNullOrEmpty(form.Password))
{
    row.Password = protector.SealMailPassword(
        scope, form.Host, form.Port, form.UserName, form.Password);
}
else if (!SameServer(row, form))
{
    return AskForThePasswordAgain();
}

// In your ISmtpConnectionSettingsSource or IImapConnectionSettingsSource.
string password = protector.OpenMailPassword(
    scope, row.Host, row.Port, row.UserName, row.Password);
```

`scope` è l'[ambito del segreto](/tasselli-dotnet/0.40.0/en/secret-protection#protect-records-with-explicit-scope)
e `SameServer` il tuo confronto dei tre valori. Se la riga indica un server diverso da
quello della password, `OpenMailPassword` fallisce con `InvalidConfiguration` e non si
apre nessuna connessione: chiedi di nuovo la password. Tre regole lo mantengono vero:

- Cambia ogni punto che legge la password: uno che usa ancora `Unprotect` riceve un
  valore che non è solo la password.
- Quando il campo della password è rimasto vuoto, non aprire mai il valore salvato per
  sigillarlo di nuovo per il nuovo server.
- Un valore salvato con `Protect` non indica un server e si apre ancora per tutti.
  Sigilla questi valori una volta, ognuno per il server che la sua riga ha ora, prima
  di farci affidamento. Il valore sigillato è più lungo di circa 120 caratteri, quindi
  controlla la lunghezza della colonna.

Con OAuth non c'è una password salvata, ma il server riceve il token di accesso. Prendi
l'host di una connessione OAuth dalla tua configurazione, non dalla persona.

## Registrare autorità e invio

Registra solo gli adattatori necessari all'host. Il prodotto fornisce
`IMailConnectionAuthority`. Risolvi la connessione per il chiamante
corrente, poi riconvalida l'intera istantanea, la revisione e le
autorizzazioni correnti subito prima dell'invio in rete. L'ID opaco
della connessione serve solo da selettore.

Le connessioni OAuth richiedono anche `IMailAccessTokenSource`. Per le caselle
Microsoft 365 da cui un'applicazione invia con la propria identità
[la fornisce](/tasselli-dotnet/0.40.0/en/connected-mail#app-only-graph-tokens-for-each-connection)
`AddTasselliGraphConnectionTokens`. Per la casella di una persona che dà il
consenso, Tasselli gestisce il consenso e fornisce il token: vedi
[collegare una casella con il consenso](/tasselli-dotnet/0.40.0/en/connecting-mailboxes). Il lease del
token deve corrispondere a connessione, revisione e audience e restare valido per
la finestra di invio. Con una tua fonte, proteggi i token di rinnovo persistenti,
serializza i rinnovi tra repliche e gestisci esplicitamente le autorizzazioni
revocate. Tasselli non fornisce un'interfaccia di consenso, una cache dei token
MSAL o un fallback automatico da OAuth a password. La gestione esplicita di questi
aspetti evita che l'adattatore nasconda errori di perdita dei token.

Leggi il [contratto di connessioni e token](/tasselli-dotnet/0.40.0/en/connected-mail#product-authority-and-credentials)
prima di implementare queste porte. Le autorità con lifetime scoped
devono mantenere tale lifetime nei worker e negli host HTTP.

## Scegliere le policy TLS e di dimensionamento

STARTTLS obbligatorio è l'impostazione SMTP predefinita. Se in un
certificato interno fallisce solo il controllo di revoca, la policy
esplicita che esclude quel controllo è più restrittiva dell'accettazione
di qualsiasi certificato. L'accettazione non sicura dei certificati e
il trasporto in chiaro verso un relay richiedono abilitazioni distinte
e non causano downgrade opportunistici.
Vedi [policy dei certificati](/tasselli-dotnet/0.40.0/en/connected-mail#smtp-certificate-policy) e
[opzioni di compatibilità](/tasselli-dotnet/0.40.0/en/host-compatibility).

I limiti di rendering misurano i caratteri di sorgente, modello e output
e il lavoro di esecuzione. I limiti MIME misurano il messaggio finale,
inclusi header, codifica e byte delle parti multipart. Il provider può
imporre un limite più basso. Il SIZE annunciato da SMTP e il tetto
della richiesta codificata Graph sono verificati separatamente.
L'aumento di un limite di rendering lascia invariata la quota del
provider. I messaggi oltre i limiti vengono rifiutati senza divisione
o troncamento automatico. Consulta il
[riferimento sulla policy di dimensionamento](/tasselli-dotnet/0.40.0/en/connected-mail#rendering-and-message-size-policy)
per scegliere i limiti dell'host e delle singole connessioni.

## Allegare file

Una mail porta fino a 10 allegati limitati, per valore o come
riferimento a una revisione di un record che il tuo prodotto conserva, da una
allowlist di media type (PDF, XML, testo semplice, CSV, PNG, JPEG, più i tipi che
aggiungi). Gli allegati contano nei limiti MIME sopra, quindi aumenta
`MaximumMimeBytes` insieme a `MailAttachmentOptions.MaximumTotalBytes`
(`AddTasselliMailAttachments` fa fallire l'avvio quando il secondo non entra nel
primo). Una mail Microsoft Graph oltre il limite di 4.000.000 byte per richiesta
richiede il flusso `LargeMessages`, da attivare esplicitamente, o per una casella
[collegata con il consenso](/tasselli-dotnet/0.40.0/en/connecting-mailboxes#large-and-small-messages) un
consenso che lo permetta, e il permesso
`Mail.ReadWrite`, limitato alle caselle mittenti. Il contenuto di un allegato resta
una tua responsabilità: vedi [allegati](/tasselli-dotnet/0.40.0/en/connected-mail#attachments) e [mail
grandi con Graph](/tasselli-dotnet/0.40.0/en/connected-mail#large-mail-over-microsoft-graph).

## Inviare da un flusso di lavoro persistente del prodotto

Salva in modo atomico la modifica di business e l'intento nell'outbox.
Un worker acquisisce quindi un lease sull'elemento, risolve l'autorità
corrente, esegue il rendering se necessario e invia fuori da quella
transazione del database. Salva l'esito prima di avanzare nella coda.
Lo fanno `AddTasselliMailOutbox` e
`AddTasselliMailOutboxDispatcher`; consulta
[l'outbox](/tasselli-dotnet/0.40.0/en/background-work#persist-before-delivery). Con un database per
tenant, `AddTasselliTenantMailOutboxDispatcher` invia l'outbox di ogni database dei
tenant (vedi il [dispatcher per
tenant](/tasselli-dotnet/0.40.0/en/background-work#dispatch-the-outbox-of-every-tenant-database)) e
un'autorità di connessione riceve allora l'indice del database di ciascuna
connessione.

L'accettazione SMTP o Graph HTTP 202 indica che il provider ha
accettato il messaggio per elaborarlo. Il recapito nella casella di
destinazione è un esito distinto. Una disconnessione dopo l'invio
può produrre `UnknownOutcome`. Conserva l'incertezza ed evita di
rispedire alla cieca. Rispetta Retry-After e la policy di riconciliazione
e idempotenza del prodotto. Un MessageId stabile supporta la
correlazione, senza garantire la deduplicazione presso il provider.

Leggere una casella è separato dall'invio. Tasselli ha un lettore per
Microsoft 365 e uno per IMAP, con gli allegati; il job di importazione e l'archivio dei
messaggi spettano alla tua applicazione. Vedi
[leggere una casella collegata](/tasselli-dotnet/0.40.0/en/reading-mailboxes). Un invio riuscito non dimostra
che una casella si possa leggere.

Prosegui con [contratto completo per la posta](/tasselli-dotnet/0.40.0/en/connected-mail),
[esecuzione in background](/tasselli-dotnet/0.40.0/en/background-work),
[API MailKit](/tasselli-dotnet/0.40.0/en/api.tasselli.mailing.mailkit) o
[API Graph](/tasselli-dotnet/0.40.0/en/api.tasselli.mailing.microsoftgraph).
