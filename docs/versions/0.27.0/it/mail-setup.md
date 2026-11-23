# Configurare la posta in uscita

Scegli SMTP, Microsoft Graph o la Gmail API, proteggi i segreti a runtime e distingui
l'accettazione del provider dal recapito. Foundation fornisce gli adattatori di
invio e, dalla 0.24.0, una outbox con nuovi tentativi, un registro degli invii e
anteprime oscurate. L'applicazione gestisce campagne, liste, frequenza di invio
e consenso dei destinatari.

## Scegliere il modello di connessione

| Situazione | Percorso | Cosa configurare |
| --- | --- | --- |
| Un mittente SMTP gestito dalla distribuzione | `AddFabricatorsMail` e `IMailTransport` | Impostazioni SMTP attendibili dell'host e uso autorizzato della posta di sistema |
| Clienti che configurano il proprio SMTP | `AddFabricatorsConnectedSmtp` e `IConnectedMailTransport` | Autorità corrente della connessione e fonte delle impostazioni a runtime |
| Casella Microsoft 365, anche condivisa | `AddFabricatorsGraphMail` e `IConnectedMailTransport` | Casella esatta selezionata, autorizzazione OAuth approvata e fonte dei token |
| Una casella di sistema Microsoft 365 (dalla 0.22.0) | `AddFoundationGraphSystemMail` e `IMailTransport` | Certificato dell'app Entra, ambito RBAC di Exchange e mittenti consentiti |
| Una casella di sistema Google Workspace (dalla 0.22.0) | `AddFoundationGoogleSystemMail` e `IMailTransport` | Chiave del service account, delega a livello di dominio `gmail.send` e mittenti consentiti |
| Testo o HTML da dati verificati | Adattatore Scriban facoltativo | Template verificato, dati JSON e limiti di rendering |

Microsoft 365 può usare Graph con le autorizzazioni applicative o
delegate approvate per la casella, senza un relay. L'accesso utente
tramite Microsoft OIDC non concede automaticamente l'accesso alla
posta. L'invio Gmail/Workspace via SMTP OAuth richiede che il prodotto
implementi le autorizzazioni e i token Google corrispondenti. Dalla
0.22.0: mittenti di sistema solo applicazione per una casella Microsoft 365
o Google Workspace; [posta transazionale](/dotnet-foundation/0.27.0/en/transactional-mail) descrive la
configurazione del DNS e del tenant.

## Persistenza della configurazione delle connessioni

Per le connessioni a runtime, salva protocollo, casella, alias mittente
consentiti, titolarità, stato di abilitazione e revisione. Proteggi
password e token di rinnovo con
[protezione dei segreti e key ring EF](/dotnet-foundation/0.27.0/en/secret-protection).
Mantieni le chiavi leggibili tra repliche e riavvii, usando il
discriminatore applicativo e la policy di cifratura delle chiavi scelti.

Evita di serializzare un client MailKit autenticato o di tenere un
profilo SMTP mutabile di un tenant in un singleton.
`ISmtpConnectionSettingsSource` restituisce l'istantanea attendibile
per la connessione selezionata, aggiornabile senza riavviare l'host.
Usa il servizio di [verifica SMTP a runtime](/dotnet-foundation/0.27.0/en/secret-protection)
per controllare un profilo salvato o proposto prima di usarlo
nell'applicazione. La verifica non produce una ricevuta di recapito e
non autorizza a esporre la password in una risposta.

## Registrare autorità e invio

Registra solo gli adattatori necessari all'host. Il prodotto fornisce
`IMailConnectionAuthority`. Risolvi la connessione per il chiamante
corrente, poi riconvalida l'intera istantanea, la revisione e le
autorizzazioni correnti subito prima dell'invio in rete. L'ID opaco
della connessione serve solo da selettore.

Le connessioni OAuth richiedono anche `IMailAccessTokenSource`. Il lease
del token deve corrispondere a connessione, revisione e audience e
restare valido per la finestra di invio. Proteggi i token di rinnovo
persistenti, serializza i rinnovi tra repliche e gestisci esplicitamente
le autorizzazioni revocate. Foundation non fornisce un'interfaccia di
consenso, un archivio di rinnovo MSAL o un fallback automatico da OAuth
a password. La gestione esplicita di questi aspetti evita che
l'adattatore nasconda errori di perdita dei token.

Leggi il [contratto di connessioni e token](/dotnet-foundation/0.27.0/en/connected-mail#product-authority-and-credentials)
prima di implementare queste porte. Le autorità con lifetime scoped
devono mantenere tale lifetime nei worker e negli host HTTP.

## Scegliere le policy TLS e di dimensionamento

STARTTLS obbligatorio è l'impostazione SMTP predefinita. Se in un
certificato interno fallisce solo il controllo di revoca, la policy
esplicita che esclude quel controllo è più restrittiva dell'accettazione
di qualsiasi certificato. L'accettazione non sicura dei certificati e
il trasporto in chiaro verso un relay richiedono abilitazioni distinte
e non causano downgrade opportunistici.
Vedi [policy dei certificati](/dotnet-foundation/0.27.0/en/connected-mail#smtp-certificate-policy) e
[opzioni di compatibilità](/dotnet-foundation/0.27.0/en/host-compatibility).

I limiti di rendering misurano i caratteri di sorgente, modello e output
e il lavoro di esecuzione. I limiti MIME misurano il messaggio finale,
inclusi header, codifica e byte delle parti multipart. Il provider può
imporre un limite più basso. Il SIZE annunciato da SMTP e il tetto
della richiesta codificata Graph sono verificati separatamente.
L'aumento di un limite di rendering lascia invariata la quota del
provider. I messaggi oltre i limiti vengono rifiutati senza divisione
o troncamento automatico. Consulta il
[riferimento sulla policy di dimensionamento](/dotnet-foundation/0.27.0/en/connected-mail#rendering-and-message-size-policy)
per scegliere i limiti dell'host e delle singole connessioni.

## Inviare da un flusso di lavoro persistente del prodotto

Salva in modo atomico la modifica di business e l'intento nell'outbox.
Un worker acquisisce quindi un lease sull'elemento, risolve l'autorità
corrente, esegue il rendering se necessario e invia fuori da quella
transazione del database. Salva l'esito prima di avanzare nella coda.
Dalla 0.24.0 lo fanno `AddFoundationMailOutbox` e
`AddFoundationMailOutboxDispatcher`; consulta
[l'outbox](/dotnet-foundation/0.27.0/en/background-work#persist-before-delivery).

L'accettazione SMTP o Graph HTTP 202 indica che il provider ha
accettato il messaggio per elaborarlo. Il recapito nella casella di
destinazione è un esito distinto. Una disconnessione dopo l'invio
può produrre `UnknownOutcome`. Conserva l'incertezza ed evita di
rispedire alla cieca. Rispetta Retry-After e la policy di riconciliazione
e idempotenza del prodotto. Un MessageId stabile supporta la
correlazione, senza garantire la deduplicazione presso il provider.

Per la posta in arrivo esistono contratti di lettura, cartella e cursore.
Il polling Graph/IMAP, gli allegati e la sincronizzazione via webhook
richiedono implementazioni separate. Per configurare una casella come
«connessa per la lettura» occorre verificare il flusso di lettura.

Prosegui con [contratto completo per la posta](/dotnet-foundation/0.27.0/en/connected-mail),
[esecuzione in background](/dotnet-foundation/0.27.0/en/background-work),
[API MailKit](/dotnet-foundation/0.27.0/en/api.fabricators.mailing.mailkit) o
[API Graph](/dotnet-foundation/0.27.0/en/api.fabricators.mailing.microsoftgraph).
