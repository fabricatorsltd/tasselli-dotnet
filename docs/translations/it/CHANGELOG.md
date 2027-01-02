# Changelog

## 0.41.0 (2027-01-02)

- Aggiunto il pacchetto `Tasselli.Push`: `AddTasselliPush` e `IPushSender` mandano una push a
  un telefono tramite Apple (APNs) o Google (FCM HTTP v1), con le chiavi dell'host, un tempo
  massimo ed esiti espliciti. Non salva nulla e non aggiunge rotte. La guida è
  `sending-push`. Non è `AddTasselliApprovalPush`, che chiede a un waker o a un relay.
  Manda push anche a un browser (Web Push): una parte `Web` dell'app con una chiave VAPID
  (`VapidKeys`), `PushTarget.ForWeb` e `PushPlatform.Web`. Il payload è cifrato per il
  browser, e si chiamano solo indirizzi pubblici, o gli `AllowedHosts` che elenchi.
  Il pacchetto `Tasselli.Push.AspNetCore` ha `MapTasselliPushTestPage`, una pagina per
  provare una push a mano, solo nell'ambiente di sviluppo.
  Sopra c'è il pacchetto facoltativo `Tasselli.Push.EntityFrameworkCore`:
  `AddTasselliPushPhones<TContext>` tiene i telefoni dietro handle opachi sul context
  dell'host, con i destinatari sigillati da `IBinarySecretProtector` (`IPushPhones`,
  `IPushHandleSender`), limiti di invio in memoria o un `IPushLimiter` dell'host, e
  `AddTasselliPushPhoneSweep<TContext>` per i telefoni silenziosi o morti. Un host che lo
  usa chiama `ApplyTasselliPushPhones` e genera una migrazione.
- `AddTasselliCommittedActionLimiter<TContext>` registra `ICommittedActionLimiter`, i limiti
  di `IActionLimiter` confermati in una transazione propria, per i tentativi che contano
  anche quando l'azione fallisce.
- Un tipo di notifica può abilitare la push (`InboxChannel.Push`): il dispatcher manda
  titolo, testo, link e id a ogni dispositivo di una persona, nella sua lingua, con nuovi
  tentativi per ogni dispositivo, e la persona può spegnerla. L'host fornisce
  `IInboxPushDevices` e `IInboxPushSender`, chiama `ApplyTasselliNotificationPush` e genera
  una migrazione; `AddTasselliPushNotifications` è chi invia a telefoni e browser dietro
  handle. `PushTitleOnly` e `PushText` tengono i testi riservati fuori da uno schermo
  bloccato. Non cambia nulla per un host in cui nessun tipo abilita la push.
- Un host può ritirare tutte le notifiche che ha pubblicato su una cosa, come un ordine
  annullato: `InboxPublication.WithdrawalKey` la indica, e
  `INotificationWriter.WithdrawAsync` le ritira nella transazione dell'host. Spariscono da
  ogni inbox, e ciò che non era ancora partito non parte. Un host che lo usa chiama
  `ApplyTasselliNotificationWithdrawal` e genera una migrazione, che aggiunge una colonna
  nullable con un indice.
- `PushUrgent` segna un tipo di notifica la cui push aspetta la persona adesso, come la
  richiesta di approvare un accesso: chiede di superare una full immersion
  (`time-sensitive` su Apple, la chiave `urgent` nei dati altrove) e non aspetta dietro
  nessuna push ordinaria. `InboxPush.Urgent` lo dice a un tuo sender. Senza non cambia
  nulla.
- Una push già mandata viene tolta dal telefono quando la sua notifica viene ritirata o la
  persona la rimuove, per quanto il telefono lo permette. L'app deve gestire la chiave
  `remove` di una push silenziosa. Un tuo sender aggiunge `IInboxPushSender.RemoveAsync`;
  senza, la push resta. Per questo una push mandata tiene la sua persona per
  `PushRemovalWindow`, 7 giorni; zero spegne tutto. `PushKind.Background` manda una push
  qualsiasi che non mostra nulla.
- Una persona può rimuovere una notifica dalla propria inbox:
  `INotificationInbox.RemoveAsync` e `POST /notifications/{id}/remove`. Una obbligatoria va
  prima letta. Ogni host con `MapTasselliNotifications` ha la route. Non serve una
  migrazione.
- `AddTasselliCache` accetta una regola su chiave e tipo del valore: solo ciò che la regola
  indica va nella cache distribuita, il resto resta nella memoria dell'istanza, e una
  modifica avvisa comunque le altre. Una scrittura di un valore così cancella anche ciò che
  la cache distribuita aveva sotto la sua chiave. Senza regola non cambia nulla.
- `RemoveAsync` di `FusionCacheService` aspetta la cancellazione nella cache distribuita anche
  se l'host lascia quelle operazioni in background: prima la lettura seguente poteva
  riprendere il valore vecchio.
- Una persona che ha fatto l'accesso può collegare con il consenso i propri calendari
  Google o Microsoft 365. L'applicazione li legge, pubblica eventi in un calendario che
  Tasselli crea per la connessione, o tutte e due le cose:
  `AddTasselliCalendarProviders`, `AddTasselliCalendarConsent<TCompletion>`,
  `ICalendarReader`, `AddTasselliCalendarPublishing` con `ICalendarPublisher` e un
  `ICalendarConnectionAuthority` dell'host, che limita anche i calendari leggibili. La
  pubblicazione non tocca nessun altro calendario. La guida è `connecting-calendars`.
- Aggiunge i pacchetti `Tasselli.Calendars`, `Tasselli.Calendars.Google` e
  `Tasselli.Calendars.MicrosoftGraph`.
- `AddTasselliCalendarGrants<TContext>` con `ApplyTasselliCalendarGrants` aggiunge le
  tabelle `calendar_grants`, `calendar_revocations` e `calendar_publications`, con
  cancellazione e recupero dopo un ripristino (`CalendarDisconnected`). Serve una
  migrazione solo a un host che le usa.
- L'avvio rifiuta un provider di calendari con il client id di un provider di caselle, o
  dello stesso progetto Google Cloud, nello stesso processo.
- `AddTasselliSingleTenantDatabase` ha un overload con l'indice del database, per un
  processo che apre un solo database tra diversi. L'audit trail accetta allora solo le
  partizioni di azienda di quell'indice. Lancia un'eccezione se un router è già
  registrato. Non usarlo per spostare un database che lavora già con l'indice 0: i
  dati salvati portano l'indice.
- `AuditChainView` ha `CheckpointKeyId`, l'id della chiave che ha firmato l'ultimo
  checkpoint, e `IAuditChainReader.TotalAsync` dà le voci in attesa, la più vecchia e il
  sigillo più vecchio senza checkpoint di un database.
- Le chiamate firmate portano comandi: POST, PUT, PATCH
  e DELETE, senza body o con un JSON di 64 KiB al massimo, di cui il ricevente
  controlla il digest firmato prima del routing. Un ricevente li accetta solo dopo che
  ha impostato `MaximumCommandBytes`. Aggiorna i riceventi prima che un chiamante invii
  il primo.
- `RefuseRepeatedSignedCall` su un endpoint rifiuta la seconda copia di una richiesta
  firmata con un 409 `SignedCalls.Repeated`. Usa la tabella di
  `AddTasselliIdempotencyStore`, oppure un `ISignedCallRecorder` dell'applicazione.
- L'app che approva una richiesta del browser con la chiave del dispositivo può mostrare
  dove sembra essere il browser: registra un `IApproximateLocationResolver` sopra una tua
  fonte di geolocalizzazione. `location` nella risposta di `/device-key-approvals/open` è
  allora `{country, region, city, radiusKilometers, latitude, longitude}`, approssimativa
  e resa meno precisa, e senza resta null. `DeviceKeyApprovalOptions.LocationTimeout`
  limita l'attesa.
- `POST /device-key-approvals/pending` elenca le richieste che attendono la persona, così
  l'app non ha bisogno di un codice QR. Ogni host con `AddTasselliDeviceKeyApprovals` ha
  la route, e ogni avvio di un'approvazione scrive una riga in più in
  `authentication_challenges`.
- `AddTasselliApprovalPush` sveglia il telefono quando un browser avvia un'approvazione
  con la chiave del dispositivo, con un tuo `IApprovalWaker` o un relay in
  `ApprovalPushOptions.Relay`. Nessun relay ufficiale è ancora attivo, quindi non c'è un
  indirizzo predefinito e l'avvio fallisce senza uno dei due. L'app salva il suo handle
  con `POST /device-key-approvals/push`, le risposte di avvio acquisiscono `notified`, e
  "Non sono stato io" ferma i risvegli per un'ora. Un telefono è svegliato solo finché la
  sessione che ne ha salvato l'handle è viva, cosa a cui un host con un proprio
  `IInteractiveSessionStore` risponde in `FindLiveSessionsAsync`. Senza la chiamata nulla di questo c'è,
  salvo che un avvio accetta `push: false`.
- `GET /state` ha `mfa.recoveryReplacement: true` in una sessione di recupero che può
  sostituire un fattore perso (`AllowRecoveryFactorReplacement`), così un client può
  proporlo. In ogni altra sessione il membro non c'è.
- Una mail messa in coda prima che un host registri `AddTasselliSingleTenantDatabase`, cosa
  che `AddTasselliIdempotencyStore` e altri store fanno da soli, viene ancora inviata:
  l'outbox considera lo stesso database un contenuto senza indice e uno con indice 0. Prima
  l'elemento finiva `Failed` con `PayloadUnreadable`. Gli host che condividono un outbox
  devono avere tutti questa versione prima che uno registri uno di questi store. Un router
  su più database, o un altro indice, rifiuta ancora l'elemento: svuota l'outbox prima di
  aggiungerlo.
- `IIdempotencyFeature.Forget` libera la `Idempotency-Key` di una richiesta riuscita, come un
  202 per un lavoro che aspetta altro: una ripetizione esegue di nuovo l'operazione.
- Ogni rifiuto dell'header `Idempotency-Key` scrive una riga Information con il suo codice
  nella categoria `Tasselli.Idempotency`.
- `GET /state` ha `features.idempotencyKey: true` su un host con `AddTasselliIdempotency` e
  uno store. `features` compare allora anche senza la conferma dell'azione, con
  `actionConfirmation: false`: un client legge quel membro, non la presenza di `features`.
- La cancellazione di un soggetto elimina anche i limiti dei tentativi delle sue
  registrazioni di chiavi del dispositivo, approvazioni e risvegli.
- Breaking: un host che implementa `IAuditChainReader`, per esempio nei suoi test,
  deve aggiungere `TotalAsync`.
- `NotificationTypeBuilder.Defaults` ha un nuovo parametro facoltativo: ricompila il codice
  che lo chiama.

Un host che non usa nulla di questo non vede cambiamenti, salvo la route
`/device-key-approvals/pending` e la sua riga su un host con le approvazioni con la
chiave del dispositivo, e la route `/{id}/remove` accanto alle altre dell'inbox.

## 0.40.0 (2026-12-29)

- Con `AddTasselliTenantDatabases`, `AddTasselliDatabases` prende l'elenco dei
  tenant dall'ultima lettura del catalogo, è Degraded finché il catalogo non si
  riesce a leggere e Unhealthy quando l'elenco è più vecchio di
  `MaximumStaleness`, anche con `accountOnly`, e indica ogni database con
  unreachable, timeout, identity, schema o credential. Per ogni host, un database
  per cui il controllo non ha tempo conta come non controllato invece che
  irraggiungibile, il controllo successivo comincia da lì e il limite di un
  controllo segue il `TimeProvider` registrato.
- Il passaggio di `AuditRetentionService` continua con il database successivo
  quando la retention di uno fallisce. Registra l'indice e il tipo di errore di
  un tenant, e alla fine l'errore del database degli account. `RetireAsync` si
  ferma ancora al primo database che fallisce.
- La lettura dei testi di notifica inclusi nel pacchetto, condivisa da più
  pubblicazioni, non gira più dentro il tenant della prima.
- I pacchetti contengono la documentazione XML, quindi un editor o un assistente di
  programmazione mostra le descrizioni dei tipi e dei membri che ne hanno una. Il
  riferimento delle API guadagna le descrizioni di costruttori, campi e parametri che
  prima mancavano. Questa modifica non tocca l'API pubblica.
- L'analizzatore in `Tasselli.Authoring` contiene i simboli di debug. I simboli
  degli altri pacchetti erano già sul server dei simboli di nuget.org.
- Aggiunge `IRequestRefusalObserver`, che informa un host delle richieste di una
  sessione valida che `EvaluateEveryRequest` rifiuta: il soggetto, la sessione,
  l'endpoint, la decisione e se la risposta è 403 o 503. Viene chiamato al massimo una
  volta per sessione, endpoint, codice e motivo in un'ora su ogni nodo, con un
  conteggio, e non cambia mai la risposta. Un host che non ne registra uno non vede
  nessun cambiamento.
- Aggiunge `MailOutboxRejectedException`, che un `IMailOutboxRenderer` personalizzato
  genera per rifiutare un elemento dell'outbox in modo definitivo, per esempio per
  un limite per destinatario o un indirizzo bloccato. L'elemento termina `Failed`
  senza nuovi tentativi e senza interpellare il classificatore degli errori, e la
  riga, il registro degli invii e l'observer riportano il suo codice breve. Un
  elemento che potrebbe essere già stato recapitato termina ancora
  `UnknownOutcome`. Un renderer che non la genera non vede nessun cambiamento.
- Aggiunge `AddTasselliMailOutboxProtector`, che dà alla outbox della posta un
  `IBinarySecretProtector` proprio, per esempio su un key ring separato. Lo usano il
  writer, i dispatcher, le anteprime e la cancellazione della posta, mentre gli altri
  moduli mantengono quello registrato. Svuota la outbox prima del passaggio: un
  elemento scritto da un altro protettore termina `Failed` e la mail è persa. Un host
  che non lo chiama si comporta come prima. `EfMailOutbox`, `EfMailPreviewStore` e
  `MailOutboxDispatcher` prendono un nuovo parametro facoltativo nel costruttore, che
  rompe la compatibilità binaria: ricompila il codice che li costruisce.
- Aggiunge `MailOutboxOptions.Lanes`, opt-in, così un grande arretrato non ritarda più
  la posta urgente. Una `MailOutboxLane` riserva `Reserved` posti di ogni batch agli
  elementi degli app id o delle chiavi di template che indica; i posti che non le
  servono vanno all'altra posta, che ne conserva sempre alcuni propri. Funziona con il
  dispatcher singolo e con quello per tenant, non richiede migrazioni e vale per la
  posta già in coda. Un host che non imposta corsie invia le stesse query di prima.
- Aggiunge `AddTasselliTenantConnectionLimitCheck`, che aggiunge ogni database
  dell'`ITenantDatabaseRouter` al controllo opt-in del limite di connessioni, ognuno
  confrontato con il limite del proprio server. `ConnectionLimitOptions.Interval`
  ripete il controllo per i tenant aggiunti mentre l'host è in esecuzione, e un
  controllo ripetuto scrive nel log solo ciò che è cambiato. Senza la chiamata e
  senza `Interval` il controllo funziona come prima, a parte la correzione
  seguente.
- Breaking: un host non può più implementare `ITenantDatabaseRouter`, nemmeno nei
  suoi test. Ha membri interni, così il lavoro in background, la cancellazione, il
  sealing e la retention possono girare dentro il tenant del loro database. Un host
  con un solo database registra `AddTasselliSingleTenantDatabase` e non vede nessun
  cambiamento. Il router per un database per tenant arriva con l'isolamento dei
  tenant (RFC 0017).
- Corretti i nomi dei server nel controllo del limite di connessioni. Due elenchi di
  host scritti con un alias di `Host`, come `Server=a,b`, contavano come un solo
  server e potevano dare un avviso falso, e un server scritto con maiuscole e
  minuscole diverse contava come due.
- Aggiunto lo scope del tenant della RFC 0017, opt-in. `AddTasselliTenantScope`
  registra `ITenantScope`, il tenant dell'operazione in corso, e `UseTasselliTenant`
  esegue ogni endpoint marcato con `RequireTasselliTenant` dentro il tenant
  selezionato sulla sessione. Ogni richiesta interroga di nuovo `ISessionClaimsSource`
  e applica le regole MFA e di accesso del tenant, e una prova di step-up viene
  comunque riscattata una volta sola. `HttpContext.RunInTasselliTenantAsync` fa lo
  stesso per un tenant indicato dall'handler. Il lavoro che sopravvive al suo tenant
  non ne ha alcuno. Un host che non chiama questi metodi non vede cambiamenti.
- Aggiunto il pacchetto `Tasselli.Tenancy.Rows.EntityFrameworkCore`, opt-in, per un
  host le cui tabelle contengono le righe di molti tenant (RFC 0017). `IsTenantOwned`
  e `IsSharedByTenants` dichiarano ogni entità e `AddTasselliTenantRows` le protegge:
  una query restituisce le righe del tenant corrente, un salvataggio non scrive righe
  di un altro tenant e l'host non parte finché un'entità non è dichiarata o un mapping
  lascerebbe righe senza protezione. Senza `AddTasselliTenantRows` la prima query
  genera un'eccezione; un contesto che legge soltanto può chiamare
  `UseTasselliReadOnlyTenantRows`. `ITenantRows.RunAcrossTenantsAsync` esegue il
  lavoro destinato a tutti i tenant. Una tabella che ha già la colonna del tenant non
  richiede migrazioni. Un'entità di un tenant soggetta ad audit ha comunque bisogno di
  un proprio token di concorrenza per `DisconnectedUpdates.Reload`. Un host che non
  usa il pacchetto non vede cambiamenti.
- Aggiunto il pacchetto `Tasselli.Tenancy.Catalog.EntityFrameworkCore`, opt-in, per un
  host con un database per ogni tenant (RFC 0017). `AddTasselliTenantDatabases`
  registra il router basato su un catalogo nel database degli account e
  l'`IDbContextFactory` del contesto dei tenant, che apre il database del tenant in
  esecuzione e lancia un'eccezione fuori da un tenant. Prima che il lavoro di un tenant
  inizi, Tasselli controlla che il tenant sia attivo e che il suo database contenga
  l'identità indicata dal catalogo. I tenant noti continuano a funzionare per
  `MaximumStaleness` mentre il catalogo non si può leggere. L'host mappa il catalogo con
  `ApplyTasselliTenantCatalog` e la riga di identità con `ApplyTasselliTenantIdentity`,
  e genera entrambe le migrazioni. Un host che non usa il pacchetto non vede
  cambiamenti.
- Aggiunto `AddTasselliTenantProvisioning`, opt-in, a
  `Tasselli.Tenancy.Catalog.EntityFrameworkCore`: `ITenantProvisioning` crea, adotta,
  migra, sospende e ritira i database dei tenant, sostituisce e sigilla di nuovo le
  loro connessioni ed esegue un lavoro come un'importazione in un tenant sospeso (RFC
  0017). L'host scrive in `ITenantDatabaseHost` il codice che richiede un
  amministratore. Tasselli registra ogni passo, quindi una creazione prosegue dopo un
  processo interrotto, e controlla che un database appartenga al tenant prima di
  migrarlo. Usalo solo in un processo separato con un login che scrive il catalogo.
  Un'operazione rifiutata dice perché: `ErrorType` del suo risultato, o `Reason` di
  `TenantProvisioningException`. Un nuovo id diverso da uno noto solo per le maiuscole
  o per gli spazi finali è rifiutato con `IdInUse`. Con l'audit trail registrato, ogni
  modifica di un tenant aggiunge una voce nella stessa transazione. Un host che non lo
  chiama non vede cambiamenti.
- Aggiunge una prova di connessione per i provider di accesso di
  `AddTasselliExternalProviders`. Un amministratore fa un vero accesso presso il
  provider, anche mentre è disabilitato, e vede il nome, l'email e i metodi di accesso
  che ha inviato, oppure il motivo per cui è fallito. La prova non apre nessuna
  sessione, non collega nessun account e non conserva nessun token.
  `ExternalLoginBridge.BeginTestAsync` la avvia, e `ReadTest` legge il risultato nello
  stesso browser per cinque minuti. Per questo `IExternalProviderSource` deve restituire
  anche le definizioni disabilitate, che l'accesso continua a rifiutare. Un host che non
  chiama i due metodi non vede nessun cambiamento (RFC 0024).
- Aggiunge `TasselliOidcRegistration.PeekAsync`, che legge l'identità dietro un handle
  di registrazione e lascia l'handle utilizzabile. Un'applicazione può rifiutare una
  registrazione prima che la persona compili il modulo, e riscatta l'handle alla
  conferma come prima. L'`OidcRegistrationPreview` che restituisce non apre nessuna
  sessione. La consultazione non scrive nulla e rifiuta ciò che `RedeemAsync` rifiuta,
  con gli stessi codici. Un `ILoginContinuationStore` personalizzato non richiede
  modifiche se il suo `FindAsync` restituisce i valori correnti di `Attempts` e
  `ConsumedAt`. Un host che non lo chiama non vede nessun cambiamento (RFC 0027).
- Corretto l'esito di una mail quando il server SMTP non risponde entro
  `SmtpOptions.TimeoutMilliseconds`. Senza TLS, o prima del suo handshake, un timeout
  del genere non era riconosciuto: di default l'outbox lasciava la mail in
  `UnknownOutcome` dopo un solo tentativo, un avviso di sicurezza finiva in `Failed` e
  la verifica di una connessione lanciava una semplice `TimeoutException`. Un timeout
  prima di `MAIL FROM` ora è `Unavailable`, come una connessione rifiutata: l'outbox
  riprova, e dopo `MaxAttempts` la mail è `Failed`; per un avviso i tentativi
  continuano fino a `MaxDeliveryAge`; la verifica lancia
  `MailConnectionVerificationException`. Da `MAIL FROM` in poi l'esito è sconosciuto:
  di default l'outbox non invia di nuovo la mail, mentre i tentativi di un avviso
  continuano, quindi può arrivare molte volte, come già poteva con TLS. La causa è
  `Timeout` anche con TLS, dove era `Tls` o `Io`, quindi tre invii di fila di
  questo tipo ora mettono in pausa il mittente. `RequeueUnknownAsync` invia una mail
  rimasta indietro finché il suo contenuto è conservato, per
  `UnknownPayloadRetention`; se il server l'aveva già accettata, arriva due volte.
- Corretto l'esito di una richiesta il cui client chiude la connessione con un reset a
  metà del corpo. Dietro `UseTasselliExceptionHandler` poteva finire come eccezione non
  gestita, con stato 500 e un Error nei log, perché il server può segnalare il reset un
  istante prima di annullare `RequestAborted`. Ora il gestore aspetta l'annullamento, al
  massimo per un secondo, e la richiesta finisce come ogni altro abort del client:
  ASP.NET Core lo registra a livello Debug, con stato 499 se la risposta non era
  iniziata.
- Corretto `IBatchUpserter` sulle righe salvate con una colonna per cui l'entità non ha
  una proprietà. Ogni aggiornamento metteva a null, senza errori, una colonna shadow
  facoltativa, come una chiave esterna senza proprietà, e anche una colonna facoltativa
  mappata su un campo. Ora una colonna shadow mantiene il suo valore, e un campo prende
  quello in arrivo. I valori già persi non tornano: cerca i null in colonne del genere
  nelle tabelle che riempi in questo modo. Un'entità con un discriminatore, una colonna
  shadow obbligatoria o una colonna di sola lettura dopo l'inserimento, come il tenant
  di `IsTenantOwned`, si poteva inserire ma non aggiornare. Ora si può: una colonna di
  sola lettura mantiene il suo valore, e una riga in arrivo che ne porta un altro è
  rifiutata, senza scrivere nulla.
- Il sink email del rilevamento aspetta di più prima di ogni copia di un avviso o di un
  digest dall'esito sconosciuto: l'attesa raddoppia fino a un'ora, da un minuto per un
  avviso e da 5 minuti per un digest. Prima, un server che rispondeva sempre troppo tardi
  poteva ricevere più di cento copie dello stesso avviso in un giorno, e un digest ogni 5
  minuti.
- Il callback di un provider di accesso a runtime rifiuta l'accesso quando
  `IExternalProviderSource` o un altro archivio dell'host va in timeout, invece di
  rispondere 500, e accetta un accesso iniziato su un nodo con l'orologio avanti fino
  a 30 secondi. Il percorso di ritorno di un accesso può avere caratteri fuori da
  ASCII, come le lettere accentate: nel redirect sono codificati con il segno di
  percentuale, mentre prima Kestrel lo rifiutava ad accesso concluso.
- La verifica di una connessione SMTP senza TLS riesce quando il server ha accettato
  l'accesso e poi non risponde a `QUIT`.
- Corretti i fattori in base a cui viene valutato un accesso. Il secondo fattore
  richiesto, e se la nuova sessione deve configurarne uno, ora seguono i fattori
  dell'account stesso e non le colonne di riepilogo della sua riga.
- Corretto il sigillo dei contenuti dei webhook salvati: copre lo scope del messaggio,
  come dice la guida. I messaggi salvati da una versione precedente vengono consegnati
  finché dura la loro `Retention`. Nota di aggiornamento: ferma tutti i nodi vecchi
  prima di avviarne uno nuovo. Un nodo precedente, anche dopo un rollback, chiude la
  consegna di un messaggio salvato da questa versione come `Failed` con `Unreadable`.
  Finché il messaggio esiste e la sottoscrizione è attiva, `RedeliverAsync` lo invia
  di nuovo; un messaggio di prova o una challenge vanno rifatti con `SendTestAsync` o
  `SendChallengeAsync`.
- Corretto un avviso il cui conteggio è arrivato a 2.147.483.647: il conteggio si
  ferma lì e i segnali successivi vengono scritti.
- Aggiunto `ConnectedSmtpOptions.AllowAddress`, opt-in (RFC 0030), con cui l'host dice
  quali indirizzi può avere il server di una casella collegata, per le mail e per le
  verifiche della connessione. Lo imposta `AddTasselliConnectedSmtp(configure)`, che
  prende il posto della chiamata senza argomenti. Un server rifiutato fallisce con
  `InvalidConfiguration` prima di qualsiasi connessione. Con la regola non si scarica
  nulla per controllare un certificato: la revoca non viene controllata, nemmeno con
  `Strict`, e un server che non invia i suoi certificati intermedi viene rifiutato,
  tranne che con `InsecureAcceptAny`: controlla prima le connessioni che hai già.
  `ConnectedSmtpTransport` accetta un nuovo parametro facoltativo nel costruttore, che
  rompe la compatibilità binaria: ricompila il codice che lo costruisce. Un host che
  non imposta la regola non vede cambiamenti.
- Aggiunto `AccountResolution.Address` (RFC 0030), con cui un resolver degli account
  fornisce l'indirizzo salvato che corrisponde a un login. Il link di accesso via
  email lo riporta in `EmailLoginLink.Address`. Con un indirizzo non valido non parte
  nessun link e `tasselli.email_link.delivery_failures` lo conta.
  `EmailLoginLink.Login` è obsoleto: un mailer che lo legge riceve l'avviso CS0618, un
  errore dove gli avvisi sono errori. Invia a `link.Address` oppure, quando è null,
  all'indirizzo che conservi per `link.Subject`. `var (_, login, _, _) = link` non dà
  nessun avviso: cercalo a mano.
- Una verifica dell'audit riporta quante voci della catena aspettano il sigillo
  (`Waiting`) e da quando (`WaitingSince`; RFC 0030), anche nella risposta di `POST
  {prefix}/{stream}/verify`. Finché ce ne sono, una verifica senza `ToSequence`
  risponde `Unauthenticated`. Note di aggiornamento: un job che segnala in base a
  `IsValid` vede false mentre ci sono voci in attesa, e sempre per una vecchia catena
  chiusa con voci in coda. Termina l'intervallo a un checkpoint con `ToSequence`,
  oppure segnala in base agli altri problemi, a `UnsignedTail` e a un `WaitingSince`
  vecchio. Fai lo stesso con `toSequence` per lo stream `access` via route, dove lo
  step-up di chi chiama è una voce. Un tuo login di database che fa solo verifiche ha
  bisogno di `SELECT` su `audit_pending` o `access_pending`; i permessi documentati lo
  danno già all'applicazione e alla retention. Anche lo span `tasselli.audit.verify`
  conta questo problema.
- La verifica di un'esportazione dell'audit conta i valori decifrati che il file
  mostra, in `RevealedValues` e in `revealedValues` di `tasselli-audit --json` (RFC
  0030). Lo riporta anche la risposta della route di verifica, sempre a 0. L'output
  testuale dello strumento cambia: nomina i valori rivelati solo quando ce n'è almeno
  uno, non più per ogni esportazione fatta con `IncludeProtectedValues`.
- Aggiunto `GuardedHttpOptions.SuppressActivityHeaders`, opt-in (RFC 0026), con cui il
  client protetto non invia né il contesto di trace né il baggage. .NET non registra
  nemmeno lo span client di queste richieste; le metriche HTTP restano.
- Aggiunto `WebhookOptions.ResolveNamesAtUrlCheck`, acceso per impostazione
  predefinita (RFC 0026). Spento, un processo senza DNS può creare sottoscrizioni: il
  nome dell'host di un URL viene risolto e controllato solo a ogni consegna, che
  rifiuta gli stessi indirizzi di prima. Un nome sbagliato viene allora accettato:
  accendi insieme `VerifyEndpoints`.
- Aggiunto `WebhookOptions.PerGroupInFlight`, opt-in (RFC 0026), un limite alle consegne
  di webhook in corso di un gruppo di scope, come le applicazioni di un account, su tutti
  i nodi. Nodi che prendono nello stesso momento possono superarlo per poco tempo, come
  gli altri limiti. Un gruppo ha anche un solo turno tra gli altri. `IWebhookScopeGroups`
  mette uno scope nel suo gruppo. Un host che li usa chiama `ApplyTasselliWebhookGroups`,
  che aggiunge la tabella `webhook_scope_groups`, applica la migrazione, imposta i gruppi
  e poi l'opzione. Con la row-level security documentata, dai a entrambi i ruoli i loro
  diritti sulla tabella; il dispatcher la legge soltanto. Un host che non fa la chiamata
  non ha migrazioni e invia le stesse query.
- Aggiunta `ApplyTasselliMailTraceId`, opt-in (RFC 0026), una chiamata sul modello che
  aggiunge a `mail_outbox` la colonna nullable `TraceId` e il suo indice. Ogni mail
  accodata conserva allora il trace id W3C della sua richiesta, `MailOutboxFilter.TraceId`
  la trova e `MailOutboxEntry.TraceId` lo mostra. Nessuna mail contiene l'id, e la
  cancellazione lo azzera. Applica la migrazione prima del codice. Un host senza la
  chiamata non ha migrazioni, e non viene salvato nulla.
- Aggiunta `ApplyTasselliNotificationTraceId`, opt-in (RFC 0026), una chiamata sul modello
  che aggiunge a `notifications` la colonna nullable `TraceId` e il suo indice. Una
  notifica conserva allora il trace id W3C della richiesta che l'ha pubblicata, e una mail
  creata da essa prende lo stesso id quando la outbox ha la sua colonna. La mail di un
  digest non ne ha. La cancellazione azzera l'id sulle notifiche che conserva. Applica la
  migrazione prima del codice. Un host senza la chiamata non ha migrazioni, e non viene
  salvato nulla.
- Aggiunta `ApplyTasselliWebhookTraceId`, opt-in (RFC 0026), una chiamata sul modello che
  aggiunge a `webhook_messages` la colonna nullable `TraceId` e il suo indice. Un
  messaggio, un messaggio di prova e una challenge conservano allora il trace id W3C della
  loro richiesta, e `IWebhookTraceReader` trova le consegne di una richiesta dentro uno
  scope. Nessun ricevente vede l'id. Applica la migrazione prima del codice. Un host senza
  la chiamata non ha migrazioni, e non viene salvato nulla.
- Aggiunto `AddTasselliAuditChainReader`, che elenca le chain di audit di uno stream
  con il loro stato: l'ultima sequenza sigillata, le voci in attesa del sigillo,
  l'ultimo checkpoint e da quando ci sono voci che nessun checkpoint copre (RFC
  0026). Serve a una pagina per gli operatori dietro un tuo permesso: Tasselli non
  mappa nessuna route. Con la row-level security dagli il nuovo ruolo `audit_status`
  della guida; dove lo script della guida è già stato eseguito, la guida ha le
  istruzioni che aggiungono il ruolo alle policy esistenti. Un host che non lo chiama
  non vede cambiamenti.
- Aggiunti `AuditEntryQuery.ReasonCode`, e `reasonCode` sull'elenco delle voci di
  audit e sulla sua rivelazione, che trovano gli atti con un certo codice (RFC 0026).
  Un host che filtra per codice chiama `ApplyTasselliAuditReasonCodeIndex()` dopo
  `ApplyTasselliAuditTables` e genera una migrazione; senza l'indice il filtro è più
  lento, e un host che non lo chiama non ha bisogno di migrazioni. Note di
  aggiornamento: aggiorna ogni nodo prima che un client invii `reasonCode`, perché uno
  precedente lo ignora e risponde, o rivela, la pagina senza il filtro. Un tuo
  `IAuditEntryReader` deve applicarlo da sé.
- `AddTasselliValidation` accetta opzioni. Con `NameFields = true` l'errore di un
  validatore porta il campo a cui appartiene, come `lines[0].postalCode`, così un modulo può
  mostrarlo al posto giusto. Senza, la risposta resta com'è (RFC 0029).
- Aggiunge `ExternalProviderDefinition.UseOwnCallback`, opt-in: un provider di
  `AddTasselliExternalProviders` risponde su un indirizzo di ritorno proprio, che
  `ExternalLoginBridge.CallbackPathFor` restituisce, e una risposta che arriva su un
  altro indirizzo è rifiutata prima di usare il suo codice. Usala per ogni definizione
  nuova, soprattutto per quelle fornite da altri. Per un provider in uso, registra
  l'indirizzo proprio, attiva l'opzione e poi rimuovi l'indirizzo condiviso presso il
  provider: finché non lo fai, la protezione non c'è. Un sito sul Kit SvelteKit richiede
  il Kit 0.10.0, con `oidcOwnCallback` montato prima di attivare l'opzione, e un altro
  BFF deve inoltrare il nuovo percorso. Una definizione che non imposta l'opzione
  mantiene il suo indirizzo e il suo fingerprint. Per ogni host che chiama
  `UseTasselliExternalLoginCallbacks`, una richiesta a `/auth/external/return/` seguito
  da 64 caratteri esadecimali minuscoli ora riceve il rifiuto della callback, mentre
  prima rispondeva l'host, di solito con 404 (RFC 0031).
- Corretto il `redirect_uri` di un provider OAuth 2 dietro `UseTasselliOidcBff` con un
  `PublicPathBase`, in un host che non chiama `UseAuthentication` dopo. All'indirizzo
  mancava il path base, quindi non era quello che la guida dice di registrare. Se hai
  registrato l'indirizzo senza path base per far funzionare un accesso di questo tipo,
  aggiungi quello giusto presso il provider prima di aggiornare.
- Aggiunta la verifica in background di una chain di audit lunga (RFC 0032):
  `AddTasselliAuditVerifications<TContext>` e `MapTasselliAuditVerifications` danno
  `POST /audit/{stream}/verifications`, che risponde `202 Accepted`, e le route per
  leggerla ed eliminarla. Un worker fa il controllo e chi l'ha avviato legge il report per
  24 ore, con i primi 1.000 problemi e `issueCounts`.
  `AuditVerificationOptions.MaximumIssues` applica lo stesso taglio a una verifica dal tuo
  codice. Note di aggiornamento: un host che la adotta chiama
  `ApplyTasselliAuditVerifications` e genera una migrazione; un host che non la adotta non
  vede cambiamenti.
- Sostituiti i contratti per la lettura di una casella (RFC 0020). `IMailboxReader`
  ora apre anche un messaggio, i suoi allegati e la sua forma originale, e
  `AddTasselliMailboxReader` lo registra sopra i servizi `IMailboxProviderReader`
  dell'host. La lettura richiede la cartella nel nuovo
  `MailConnection.ReadableFolders`, vuoto come valore predefinito, e l'elenco delle
  cartelle richiede il nuovo `MailCapability.ListFolders`.
  `AddTasselliImapMailboxReader` aggiunge il reader per i server IMAP: con TLS o con
  STARTTLS obbligatorio, solo verso indirizzi pubblici se l'host non dice altro, senza
  alcuna modifica alla casella e con limiti su tutto ciò che il server invia. La guida
  "Leggere una casella collegata" mostra un job di importazione.
  `AddTasselliGraphMailboxReader` aggiunge il reader per Microsoft 365, per una
  connessione con il permesso dell'applicazione. Note di aggiornamento: riguarda solo un
  host che ha scritto un proprio reader. `IncomingMail` non c'è più, `MailboxReadRequest`,
  `MailboxReadCursor`, `MailboxReadPage`, `MailboxItemKey` e `IMailboxReader` hanno
  una nuova forma, e un cursore salvato non è più valido. Un host che invia soltanto
  non vede cambiamenti.
- Aggiunge il recupero dopo un ripristino (RFC 0021), nei nuovi pacchetti
  `Tasselli.Recovery` e `Tasselli.Recovery.EntityFrameworkCore`. Un comando del tuo
  host chiama `IRecoveryRunner`, che chiude le sessioni e i link tornati indietro,
  trattiene la posta che forse è già stata inviata, ripete cancellazioni e revoche da
  una `IRecoveryHistory` che tieni fuori dal database e registra un evento di audit, e
  nessun host parte su un database indietro rispetto alla sua generazione. Non fa
  backup e lavora su un solo database. Note di aggiornamento: un host che lo adotta
  chiama `AddTasselliRecovery` in ogni processo, con una history o `WithoutHistory`,
  imposta `Environment` e `Generation`, chiama `ApplyTasselliRecovery`, genera una
  migrazione e aggiunge il comando; un host che non registra nulla non vede
  cambiamenti, nessuna tabella nuova e nessun controllo all'avvio. Vedi la guida
  `recovery-after-restore`.
- Un health check, `AddTasselliBackups` in `Tasselli.Recovery`, segnala un backup o
  una prova di ripristino troppo vecchi (RFC 0021).
- Un controllo dei file, `AddTasselliFileCheck`, segnala i file referenziati che
  mancano e quelli conservati a cui nulla fa riferimento, e non cancella mai (RFC
  0021).
- Il report di cancellazione conta come `Unreadable` i grant dei provider che conserva
  perché la chiave di hash degli account del loro store non si legge o manca (RFC
  0021). Nota di aggiornamento: nulla da cambiare; un tuo controllo che legge
  `Unreadable` ora vede queste righe.
- Invia dalla casella Gmail di una persona che ha dato il consenso (RFC 0022).
  `AddTasselliConnectedGmail` in `Tasselli.Mailing.Google` aggiunge il trasporto per
  il nuovo `MailProvider.Gmail`, con i limiti, gli allegati e gli errori del mittente
  di sistema. Il token per il nuovo `MailTokenAudience.Gmail`, con lo scope
  `gmail.send`, viene da un consenso (sotto) o da una fonte dell'host. Una fonte dei
  token con una cache può implementare la nuova `IRefusedTokenSource` di
  `Tasselli.Mailing`, e un 401 di Gmail o Graph le consegna il token rifiutato. Note
  di aggiornamento: un host che non lo registra non vede cambiamenti; una tua
  espressione `switch` su `MailProvider` o `MailTokenAudience` senza un caso
  predefinito riceve un avviso del compilatore.
- La posta in coda può aspettare una persona (RFC 0022): quando una fonte dei token
  imposta `MailSubmissionException.Hold`, il classificatore predefinito riprova la
  mail ogni 15 minuti, oppure ogni `MaxRetryAfter` se è più breve, senza consumare
  tentativi, e solo il primo di questi viene registrato nel log. Un classificatore dell'host fa lo stesso con
  `MailFailureVerdict.SpendsAttempt = false`. Una fonte dei token può consentire o
  rifiutare la posta grande di Graph per ogni connessione con
  `AllowsLargeMessagesAsync`; senza risposta decide `GraphMailOptions.LargeMessages`,
  come prima. Con `LargeMessages` attivo, un file di poco inferiore a 3 MiB, che
  falliva sempre, ora viene caricato; se Graph lo rifiuta, la bozza viene rimossa e la
  mail fallisce con `MessageTooLarge`. Per quella mail ora servono prima un token e
  una bozza.
- Le caselle collegate da una persona con il consenso possono inviare (RFC 0022):
  `AddTasselliMailboxProviders` indica i client Microsoft e Google per le caselle, e
  `AddTasselliMailboxTokens` trasforma un consenso salvato in access token per i
  trasporti Graph e Gmail. Li rinnova su più nodi senza lock e segna un consenso come
  terminato quando lo dice il provider; la posta in coda aspetta allora fino a tre
  giorni (`HoldQueuedMail`). Funziona con `AddTasselliGraphConnectionTokens` in
  qualsiasi ordine. L'avvio rifiuta un provider di caselle con l'id o il client id di
  un provider di accesso. Un host con un proprio `IMailboxGrantStore` rinnova e revoca
  con `MailboxGrants`.
- I consensi delle caselle collegate si possono salvare con EF Core (RFC 0022):
  `AddTasselliMailboxGrants<TContext>()` con `ApplyTasselliMailboxGrants()` aggiunge
  le tabelle `mailbox_grants` e `mailbox_revocations`, per cui l'host genera una
  migrazione. `IMailboxGrantWriter` salva o rimuove un consenso nella transazione
  dell'host. Un passaggio in background revoca presso il provider i consensi delle
  caselle scollegate e rinnova quelli che nessuno usa da 30 giorni (`RenewIdleAfter`),
  e un partecipante alla cancellazione di un interessato, `tasselli.mailbox-grants`,
  chiude i consensi dati da una persona. Funziona su ogni database di un
  `ITenantDatabaseRouter`. Un host che non lo chiama non vede cambiamenti.
- Una persona che ha fatto l'accesso può collegare una casella Microsoft 365 o Gmail
  con il consenso (RFC 0022): `AddTasselliMailboxConsent<TCompletion>()`, dopo
  `AddTasselliMailboxProviders`, aggiunge `MailboxConsentFlow` e la callback
  `/auth/oidc/callback/{id}` di ogni provider di caselle. L'host mappa due route POST
  che chiamano `BeginAsync` e `FinishAsync`, decide chi può collegare quale casella e
  la salva nel suo `IMailboxConsentCompletion`. La persona ha bisogno di un accesso
  recente, possono concludere solo il browser, la persona e la sessione che hanno
  iniziato, e una casella collegata accetta di nuovo solo lo stesso account. Gli
  account Microsoft personali sono rifiutati. Con Microsoft il consenso può coprire
  anche la lettura (`MailCapability.Read`), per `AddTasselliGraphMailboxReader`, e una
  casella condivisa su cui la persona ha diritti
  (`MailboxConsentRequest.SharedMailbox`), che la conclusione apre una volta prima di
  salvare. Il reader chiede al nuovo `IMailAccessTokenSource.AllowsAsync` se il consenso
  copre la lettura; una fonte dell'host non deve cambiare, e una che passa le richieste a
  un'altra passa anche questa. Un host che non lo chiama non vede cambiamenti. Vedi la
  guida `connecting-mailboxes`.
- `GET /auth/identity/state` dice quando la sessione finisce davvero: `session.endsAt`
  è il primo istante in cui l'host la rifiuta qualunque cosa faccia il client (la
  scadenza assoluta, la scadenza di una restrizione o l'età massima dell'accesso), e
  `serverTime` è l'ora del server. Una sessione inattiva può comunque finire prima.
  Note di aggiornamento: nulla da cambiare, la versione dello stato resta 2; un client
  che rifiuta i membri sconosciuti deve accettare questi due, e un host che costruisce
  da sé `AuthenticationStateV2` imposta `EndsAt` e `ServerTime`.
- Il recupero dopo un ripristino comprende le caselle collegate con il consenso (RFC
  0022): `AddTasselliMailboxGrants` aggiunge i passi `tasselli.mailbox-grants.keys` e
  `tasselli.mailbox-grants`. Un host con una history restituisce `MailboxDisconnected`
  per ogni casella scollegata, o a cui è stato tolto un permesso (messaggi grandi o
  lettura), dopo il punto
  di ripristino; il suo consenso viene chiuso di nuovo e revocato dopo l'avvio. Senza
  history tutti i consensi restano, e il report li conta e dice cosa controllare prima
  dell'avvio. Una copia elimina entrambe le tabelle senza chiavi e senza chiamare un
  provider. `AcceptIncompleteErasures` accetta anche le revoche delle caselle che
  aspettano il loro provider. Un host che non collega caselle non vede cambiamenti.
- La cancellazione di un soggetto conserva un grant di un provider, riporta `Partial` e
  chiede di essere ripetuta quando l'archivio delle chiavi non risponde durante la
  lettura del grant. Prima lo eliminava come abbandonato, e nessuno poteva più revocarlo.
- Un errore dell'host mentre un trasporto collegato prepara una mail vale ora come
  `Unavailable`, quindi la outbox ritenta la mail. Riguarda la
  `IMailConnectionAuthority`, la sorgente delle impostazioni SMTP e quella dei token,
  per Microsoft Graph, Gmail e SMTP, e una cancellazione mentre vengono interrogate.
  Prima, un database che non rispondeva in quel momento lasciava la mail in
  `UnknownOutcome`, anche se non era mai partita. Note di aggiornamento: nessuna
  modifica da fare; il codice che chiama direttamente `IConnectedMailTransport` o un
  trasporto collegato e lì intercetta le proprie eccezioni o una
  `OperationCanceledException` riceve ora una `MailSubmissionException`, e così un
  `IMailFailureClassifier` dell'host.
- Chi collega un account Google o Microsoft ora lo sceglie: un avvio con
  `OidcLoginPurpose.Link` invia `prompt=select_account`, quindi su un computer
  condiviso la persona vede quale account collega. `OidcBeginOptions.ChooseAccount`,
  in un nuovo overload di `OidcLoginBridge.BeginAsync` e
  `ExternalLoginBridge.BeginAsync`, chiede la stessa pagina per un accesso, o la
  toglie da un collegamento. `OidcProvider.SupportsAccountChoice` dice quali provider
  fissi la offrono; Apple no. Un provider runtime la chiede solo quando la sua
  definizione imposta il nuovo `SupportsAccountChoice`, per OIDC e OAuth. Note di
  aggiornamento: il collegamento mostra una pagina in più presso Google e Microsoft;
  passa `ChooseAccount = false` per lasciarlo com'era. Dopo un collegamento mostra
  quale account è stato collegato e un modo per annullarlo. Un host senza
  collegamenti, e una definizione runtime che non imposta il flag, non vedono
  cambiamenti.
- Un account che cambia indirizzo conferma quello nuovo separatamente da quello
  attuale. `EmailConfirmationService` prende un `EmailConfirmationReason` nella
  richiesta, in `ConfirmCodeAsync`, in `ConfirmLinkAsync` con un soggetto e in
  `RevokeAsync`, e il messaggio e un risultato confermato lo riportano. `NewAddress`
  ha i propri limiti, `NewAddressAccountLimits` (5 all'ora e 10 al giorno) e
  `NewAddressLimits` (3 all'ora e 5 al giorno), i propri scopi monouso e i propri
  eventi di audit, `Authentication.EmailChangeConfirmed` e
  `Authentication.EmailChangeConfirmationExhausted`. Una richiesta revoca solo la
  conferma aperta del proprio motivo, un link o un codice di un motivo è `Invalid` per
  l'altro, e un indirizzo nuovo confermato revoca le conferme aperte di quello
  attuale. Le route di `MapTasselliEmailConfirmation` confermano un indirizzo nuovo
  quando l'`IEmailConfirmationTarget` imposta `SupportsNewAddress` e implementa
  `PendingAsync` e `ConfirmedAsync` con un motivo; le loro richieste e risposte
  restano le stesse. La cancellazione di un soggetto elimina le righe dei limiti di
  entrambi i motivi. Vedi la guida `one-time-intents`. Note di aggiornamento: un host
  che non cambia nulla non vede cambiamenti, e le chiamate senza motivo valgono
  `CurrentAddress`, tranne `RevokeAsync(subject)`, che le revoca entrambe. Un
  `default` letterale come ultimo argomento è ancora il token di annullamento. Quando
  sposti il cambio di indirizzo su `NewAddress`:
  - I link e i codici inviati prima sono per `CurrentAddress`: rispondono `Invalid` a
    una chiamata che aspetta `NewAddress`, e le route li accettano e passano
    `CurrentAddress` con l'indirizzo nuovo. Per la durata di `LinkLifetime`, confronta
    l'indirizzo sia con quello attuale sia con quello in attesa, e non decidere in
    base al solo motivo.
  - I nuovi limiti partono dai valori predefiniti: se hai cambiato `AccountLimits` o
    `AddressLimits`, imposta anche la nuova coppia.
  - `RevokeForSubjectAsync(subject, EmailConfirmationService.Purpose)` non raggiunge
    le conferme di un indirizzo nuovo: usa `RevokeAsync(subject)`.
  - Passa nei `Logins` della cancellazione di un soggetto anche un indirizzo nuovo in
    attesa di conferma.
- `DELETE /auth/identity/factors/{factorId}` risponde 409
  `Authentication.LastLoginMethod` quando toglierebbe l'ultima passkey a una persona
  senza password e senza provider collegati, come la route di scollegamento fa già per
  l'ultimo provider. Vale in un host con il login con passkey che registra
  `ILoginProviderLinks` e non usa il login con link via email. La nuova porta
  `IOtherLoginMethods` indica a Tasselli altri modi di accedere; entrambe le route la
  interrogano, e con essa il controllo copre ogni host con il login con passkey. Un
  host che chiama il servizio passa la propria risposta al nuovo overload di
  `StrongAuthenticationService.RemoveFactorAsync`. Note di aggiornamento:
  un'applicazione in cui le persone accedono in un modo che Tasselli non conosce
  registra la porta con `services.AddScoped<IOtherLoginMethods, YourLoginMethods>()`;
  da quel momento la route di scollegamento conta una password o una passkey solo
  mentre il suo login è attivo. Un client mostra un testo per il 409: aggiungi prima
  un altro modo di accedere. Vedi la guida `identity-http`.
- `MapTasselliOpenApi` può pubblicare documenti OpenAPI scritti a mano.
  `OpenApiEndpointOptions.Documents` li prende in JSON o YAML, e vengono serviti byte per
  byte al posto del documento generato. `AllowAnonymous` pubblica documenti e pagina per
  tutti, anche in produzione. `IsolatedPage` tiene la pagina sulla sua sola origine, con
  una `Content-Security-Policy` e un nonce, e senza font remoti, telemetria o assistente.
  `TestRequests = false` nasconde le richieste di prova. Tutto è spento per impostazione
  predefinita: un host che non cambia nulla pubblica lo stesso documento e la stessa
  pagina. Vedi `host-compatibility`.
- `StrongAuthenticationException.ClientError` traduce
  `Authentication.MethodUnavailable`, `Authentication.ClientRejected` e
  `Authentication.CsrfRejected` in un 403, come rispondono le route di Tasselli. Con
  `UseTasselliExceptionHandler` una route dell'host che ne lascia passare uno, come
  una route di registrazione esterna, risponde 403 invece di 500, e non ha bisogno di
  un filtro proprio. Un host che intercetta da sé questi codici non vede differenze.
- `MapTasselliImpersonation` mappa anche `POST /impersonation/{browser|native}/end`,
  un'uscita con un nome per il membro dello staff. Termina l'impersonificazione della
  sessione chiamante con le righe di audit, l'evento e la fine della sessione di una
  revoca, cancella i cookie del browser e risponde `{ "signInRequired": true }`. Il
  membro dello staff accede di nuovo: la sua sessione è stata revocata all'avvio e non
  viene restituita. Ogni altra sessione riceve 409 `Impersonation.NotActive` e resta
  connessa. Il logout funziona come prima.
- Con `AddTasselliAccess`, `TasselliOidcRegistration.RedeemAsync` e `PeekAsync`
  interrogano prima la policy di accesso. Quando non fa accedere nessuno
  dall'indirizzo della richiesta sollevano `Authentication.InvalidProof`, e
  `Authentication.AccessPolicyUnavailable` quando non si può leggere; l'handle resta
  utilizzabile e l'applicazione non crea alcun account. Prima il rifiuto arrivava da
  `ContinueLoginAsync`, dopo l'account. Quella chiamata valuta ancora le regole che
  indicano dei ruoli. Un tuo `IAccessPolicyEvaluator` riceve qui una richiesta `Login`
  senza soggetto. Un host senza accesso condizionale non vede differenze.
- `AuditModelSnapshot.Describe` accetta anche un solo tipo di entità e restituisce il
  blocco di quel record, per un test che ne fissa uno solo. L'intero modello viene
  comunque controllato.
- `AddTasselliModuleDbContext<TContext>(key)` registra una factory dei context dei moduli
  per ognuno dei diversi context di un container; un modulo la chiede con
  `[FromKeyedServices(key)] IModuleDbContextFactory`. La registrazione senza chiave
  accetta ancora un solo context. Vedi la guida `module-persistence`.
- `ReloadWithoutConcurrencyToken()` in `IsAuditedRecord` accetta un solo record
  sottoposto ad audit che non ha un concurrency token con `DisconnectedUpdates.Reload`. I
  suoi vecchi valori si leggono dal database come prima, e una modifica concorrente non
  si nota. Ogni altro record ha ancora bisogno di un token. Vedi la guida `audit-trail`.
- Webhook: `IWebhookSubscriptions.CreateAsync` ha un overload con una chiave di
  richiesta, per chi può chiedere due volte. La stessa chiave con lo stesso contenuto
  restituisce la sottoscrizione esistente, senza un nuovo segreto; la stessa chiave
  con un altro contenuto risponde `Webhooks.Conflict`. Non serve una migrazione, e le
  creazioni senza chiave funzionano come prima. Un host con un proprio
  `IWebhookSubscriptions` compila senza modifiche, e lì l'overload solleva
  `NotSupportedException`.
- La riga di log di un tentativo fallito della outbox della posta finisce con il tipo
  dell'errore, anche all'ultimo tentativo. Quando è il codice dell'host a fallire
  prima di un invio, è il tipo dell'eccezione originale, che la nuova
  `MailSubmissionException.HostErrorType` porta con sé; un messaggio non viene mai
  scritto nel log. Una sorgente di token che restituisce null vale ora come
  `Unavailable` anche per Microsoft Graph e Gmail, come per SMTP: nulla è partito,
  quindi la outbox ritenta la mail. Note di aggiornamento: adatta un filtro dei log
  che confronta tutta la riga.
- SMTP: una connessione persa o un timeout prima che il server abbia chiesto il
  contenuto della mail, per esempio a `MAIL FROM` o `RCPT TO`, vale ora `Unavailable`
  e non più `UnknownOutcome`: nulla è partito, quindi la outbox ritenta la mail. Un
  server che a quel punto chiede l'accesso dà `AuthenticationRequired`. Anche un
  annullamento prima del contenuto, come il `SubmitTimeout` della outbox, è
  `Unavailable`. Note di aggiornamento: il codice che annulla un proprio `SubmitAsync`
  via SMTP riceve lì una `MailSubmissionException`; `VerifyConnectionAsync` solleva
  ancora l'annullamento.
- Audit: una verifica il cui `ToSequence` viene prima del suo `FromSequence` è
  rifiutata, con 400 sulle route di verifica e con una `ArgumentException` da
  `VerifySourceAsync`. Note di aggiornamento: chi chiede `ToSequence` 0 su una chain
  vuota lo omette.
- Health check: `AddTasselliDbContext<TContext>` controlla il database di un contesto
  EF registrato, per un database che il router dei database dei tenant non conosce. Ha
  il tag `ready` e un timeout di 5 secondi, come `AddTasselliDatabases`. Spento finché
  non lo aggiungi. Note di aggiornamento: nessuna modifica da fare.
- Outbox della posta: quando una modifica aggiunta da un `IMailOutboxObserver` non si
  può salvare, l'elemento raggiunge il suo stato finale e l'observer viene richiamato
  più tardi, come quando solleva un'eccezione. Note di aggiornamento: nessuna modifica
  da fare.
- Gli endpoint di scrittura possono eseguire una richiesta una volta sola con l'header
  `Idempotency-Key`. `AcceptTasselliIdempotencyKey("orders.create")` su un endpoint
  minimal API dà a una ripetizione la risposta registrata, rifiuta la chiave per
  un'altra richiesta con 422 `Idempotency.KeyReused` e risponde 409
  `Idempotency.InProgress` mentre la prima è in corso. Una risposta registrata va solo
  allo stesso chiamante, nello stesso tenant e per la stessa operazione, ed è cifrata.
  Viene registrato solo un 2xx o un 3xx, e non una risposta a cui l'endpoint aggiunge
  un cookie o `Cache-Control: no-store`. Quando il processo muore tra la tua modifica
  e la registrazione, una ripetizione esegue di nuovo l'operazione dopo `Lease`: salva
  `IIdempotencyFeature.Id` con la modifica per escluderlo. Note di aggiornamento:
  niente cambia per un host che non marca nessun endpoint. Per usarla, chiama
  `AddTasselliIdempotency` e `AddTasselliIdempotencyStore<TContext>`, applica
  `ApplyTasselliIdempotency` nel modello, anche in quello dei database dei tenant, e
  genera la migrazione di `idempotency_requests`. Vedi la guida `idempotency-key`.
- Aggiunto `AddTasselliSignedCallReceiver` in `Tasselli.Authentication.AspNetCore` per
  un servizio che gli altri servizi del prodotto chiamano (RFC 0025). Il chiamante
  firma la richiesta con la sua chiave privata, e il ricevente la controlla con un
  file di chiavi pubbliche, che rilegge ogni minuto. L'intero host risponde 401 prima
  del routing a ogni richiesta senza una firma valida, tranne i GET e HEAD di
  `OpenPaths`. `RequireSignedCall` indica i chiamanti di un endpoint, e l'avvio si
  ferma per un endpoint che non lo ha. `GetSignedCall` restituisce il chiamante, la
  persona e l'account, e `GetSignedCallContext` un piccolo record tipizzato del
  prodotto. Sono accettati solo GET e HEAD. `AddTasselliAuditSignedCallActor` rende la
  persona l'attore di audit. Un host che non chiama questi metodi non vede
  cambiamenti. Vedi la guida `signed-calls`.
- Aggiunge il lato che chiama delle chiamate firmate tra servizi, su richiesta (RFC
  0025). `AddTasselliSignedCallSigner` dà a un servizio un nome e una chiave privata,
  e `AddTasselliSignedCallClient` aggiunge un client di `IHttpClientFactory` che firma
  ogni tentativo di un `GET` o `HEAD` per la persona di `SignFor`, che
  `GetSignedCallPerson` prende dalla sessione Tasselli. Non invia nulla per una
  richiesta senza persona, verso un altro indirizzo o con credenziali, non segue
  redirect e lancia `SignedCallException` per un 401. `TrustedRootsFile` sostituisce
  le radici di sistema, e chiave e radici vengono rilette ogni minuto senza riavvio.
  In un'impersonificazione `GetSignedCallPerson` risponde `Impersonation.ActorRefused`
  con l'azione `tasselli.signed-call`. `SignedCallTestClient` chiama un ricevente dai
  tuoi test. Vedi la guida `signed-calls`.
- Aggiunto il pacchetto `Tasselli.Workflows`, la prima parte dei workflow disegnati a
  runtime (RFC 0023): la definizione di stati e transizioni con il controllo dei suoi
  problemi, le condizioni, e i contratti `IWorkflowRoles`, `IWorkflowVariants`,
  `IWorkflowAccess` e `IWorkflowManagement`. La registrazione e lo store sono in
  `Tasselli.Workflows.EntityFrameworkCore`.
- `ValidationError` ha un costruttore con codice e descrizione, per un 422 con un codice
  diverso da `Validation.General`.
- Una notifica può portare i propri testi (RFC 0023). Un tipo registrato con
  `PublisherTexts()` al posto di `Catalog(...)` non ha chiavi di catalogo, e ogni sua
  `InboxPublication` porta titolo e testo per lingua in `Texts`, uno dei quali nel locale
  predefinito. I limiti dei testi, le preferenze, i digest, il realtime e la mail sono
  quelli di ogni tipo. Una pubblicazione senza testi per un tipo del genere, o con testi
  per un tipo con un catalogo, lancia `ArgumentException`. Nessuna tabella cambia, e i
  tipi con un catalogo si comportano come prima. Su un tipo del genere le proprietà di
  catalogo di `NotificationType` sono stringhe vuote e `PublisherTexts` è true. Vedi la
  guida `notifications`.
- Aggiunto il pacchetto `Tasselli.Workflows.EntityFrameworkCore`: i workflow disegnati
  a runtime muovono le entità di un host (RFC 0023). `AddTasselliWorkflows` dichiara
  le entità e ciò che una definizione può usare, `AddTasselliWorkflowStore<TContext>`
  registra lo store, e `IWorkflows` mostra le transizioni di un'entità e le fa nel
  contesto di chi chiama. Una mossa viene salvata con tutto il resto di quel contesto,
  e di due mosse nello stesso momento una riceve `Workflows.Changed`. Un salvataggio
  che imposta uno stato senza il suo workflow lancia un'eccezione, e così il
  salvataggio di una mossa dove un salvataggio fallito potrebbe lasciare delle righe:
  in una transazione con `Database.AutoSavepointsEnabled` spento o, su SQL Server,
  `MultipleActiveResultSets` acceso, in un `TransactionScope`, dopo
  `Database.EnlistTransaction` e con `AutoTransactionBehavior.Never`. `SeedAsync`
  pubblica la prima versione, e `IWorkflowManagement` contiene le bozze, i loro
  problemi, la pubblicazione e le versioni precedenti. Il nuovo pacchetto
  `Tasselli.Workflows.AspNetCore` dà lo stesso a un editor via HTTP:
  `MapTasselliWorkflows` mappa le route, che hanno bisogno di un `IWorkflowAccess`
  dell'host, e restituisce la route `Publish` per uno step-up o una conferma. Con
  l'audit trail registrato, un seed, una pubblicazione e `RemoveScopeAsync` scrivono
  una voce e hanno bisogno di un attore, quindi un job apre `IAuditScope.RunAs`; un
  resolver delle partizioni di audit riceve `Scope`, `Kind` e `Variant` come valori.
  Una transizione può anche notificare persone e ruoli, inviare una mail a un
  indirizzo dell'entità e pubblicare un webhook, quando il tipo dichiara
  `Notifications`, `Mail` o `Webhook` e l'host ha registrato quella funzione; ciò che
  aggiunge viene salvato con la mossa o per niente. La persona che ha fatto la mossa
  non riceve nulla, e un destinatario vuoto, o con un indirizzo che la outbox della
  posta rifiuta, viene saltato e contato in `tasselli.workflows.recipients.skipped`.
  Un effetto di notifica avvisa al massimo 1.000 persone, tra cui un ruolo non conta,
  e una mossa con più persone fallisce; le notifiche di una mossa non consumano
  `NotificationOptions.PublishBudget` e passano dal writer di Tasselli: un
  `INotificationWriter` che l'host ha sostituito o decorato non le vede. Con l'audit
  trail ogni mossa, avvio e collocazione aggiunge una voce con gli stati, la
  transizione, la versione e ciò che l'ha ammessa; il contesto deve mappare le tabelle
  dell'audit. Un'entità la cui chiave è creata dal database non riceve questa voce
  prima del primo salvataggio, ma solo quella catturata se è un record sottoposto ad
  audit. Un host che non registra nulla non vede cambiamenti. Note di aggiornamento,
  per un host che lo usa: mappa le tabelle `workflows` e `workflow_versions` con
  `ApplyTasselliWorkflows` e ogni stato con `HasWorkflowState`, e genera la
  migrazione. Lo stato diventa un token di concorrenza, quindi ogni altro salvataggio
  dell'entità può incontrare `DbUpdateConcurrencyException`. Chiama
  `AddTasselliWorkflowStore` prima di `AddTasselliTenantRows`.
- `InteractiveSessionOptions.MaximumSessions` conta le sessioni attive di una persona
  in una sola applicazione, non in tutte. Note di aggiornamento: nessuna modifica da
  fare.
- Un refresh token già usato viene riconosciuto fino alla fine della sua sessione, non
  solo per il suo tempo di inattività. Note di aggiornamento: la sua riga resta
  altrettanto, quindi la tabella dei token di sessione cresce.
- Di più impersonificazioni avviate insieme da una sessione dello staff ne parte una,
  e le altre rispondono 401 `Authentication.InvalidSession`. Note di aggiornamento:
  nessuna modifica da fare.
- Il controllo antiforgery copre gli endpoint autorizzati solo da un attributo
  `IAuthorizationRequirementData`. Note di aggiornamento: le loro scritture richiedono
  il token, oppure `DisableAntiforgery`.
- Le quattro scritture di `MapTasselliNotifications` rispondono 409
  `Impersonation.ActorRefused` in un'impersonificazione dello staff. Note di
  aggiornamento: nascondile lì; le letture funzionano.
- `CredentialActor.Impersonator` nomina il membro dello staff, e
  `CredentialService.IssueAsync` risponde allora 409. Note di aggiornamento: impostalo
  dove permetti l'impersonificazione.
- `ApiKeyRecord.Revoke` accetta un istante precedente alla creazione della chiave, da
  un nodo con l'orologio indietro, e registra la creazione. Note di aggiornamento:
  nessuna modifica da fare.
- La conferma delle azioni segnala un ticket rifiutato una volta all'ora per persona e
  azione su ogni nodo, e ne scrive la riga di audit una volta all'ora per sessione e
  ticket. Note di aggiornamento: nessuna modifica da fare.
- Una frase di conferma digitata si confronta senza i caratteri che nessuno vede, come
  quelli a larghezza zero e i trattini morbidi. Note di aggiornamento: nessuna
  modifica da fare.
- Un id di webhook con una parte dopo un punto che si legge come un tempo unix, come
  `order.1799999990`, non viene né firmato né accettato. Nota di aggiornamento: un
  host o un mittente che crea id così ne cambia la forma; quelli di Tasselli non sono
  coinvolti.
- Il client HTTP protetto rifiuta sempre gli indirizzi di servizi cloud 168.63.129.16,
  fd00:ec2::/32, fd20:ce::254 e fd00:c1::a9fe:a9fe, e prova l'indirizzo successivo
  quando il sistema non ha la famiglia di uno.
- Webhook: gli scope si dividono una pagina piena della distribuzione, il controllo di
  un URL rinuncia a un nome dopo 5 secondi senza risposta, e una richiesta di gestione
  che non è UTF-8 risponde 400.
- Le regole di accesso, i webhook e le notifiche confrontano in modo esatto il tenant
  o lo scope di una riga salvata. Una scrittura che incontra la riga di un id diverso
  solo per maiuscole o spazi finali fallisce, e così una lettura delle regole di
  accesso o delle impostazioni di notifica; `PurgeScopeAsync` elimina solo il suo
  scope esatto. Nota di aggiornamento: controlla che gli id di tenant e gli scope
  salvati abbiano la forma esatta che l'host invia.
- Dopo una lettura fallita della regola di accesso di un tenant, le sue richieste
  ricevono la stessa risposta per 2 secondi prima che lo store venga riletto.
- L'oggetto generato di una mail più lungo di 500 caratteri viene tagliato invece di
  far fallire l'invio. `LocalizedMailTemplates.MaximumSubjectLength` è 500, il limite
  di ogni trasporto.
- Aggiunti `SealMailPassword` e `OpenMailPassword`, a scelta: una password SMTP o IMAP
  salvata si usa solo per il server per cui è stata salvata. Sigilla una volta ognuna
  di quelle già salvate (vedi la guida alla posta in uscita).
- Una mail che non rispetta le regole di una mail è `Rejected`, e il suo elemento
  dell'outbox `Failed`. Note di aggiornamento: `SubmitAsync` dei nostri trasporti
  lanciava `ArgumentException`.
- Ogni a capo nel testo e nell'HTML di una mail viene inviato come CR LF.
- Con `TemplateOutputKind.Html`, ai caratteri `&`, `<`, `>`, `"` e `'` nei nomi dei
  campi si applica l'escape come ai valori, quando un template li stampa. Note di
  aggiornamento: togli `html.escape` da un nome, e confrontane uno con `&amp;`.
- Un indirizzo nuovo confermato revoca anche i link di accesso e di reset inviati
  prima. Chiama anche `RevokeForSubjectAsync(subject)`, dopo che il tuo codice ha
  cambiato l'indirizzo.
- Una richiesta di un link di reset o di accesso conta sul limite della rete anche
  quando il login non può esistere, per esempio se è vuoto, e può allora rispondere
  429.
- Un login, un cambio o una riautenticazione con password rifiutati perché ogni
  verifica è occupata restituiscono i tentativi, tranne quello della rete.
- Un accesso con un provider fisso prosegue quando il nodo che lo ha iniziato ha
  l'orologio avanti fino a 30 secondi. Note di aggiornamento: un tuo
  `IOidcLoginIntentStore` riceve una seconda `TryConsumeAsync` per lo stesso intento,
  con `now` avanti di 30 secondi, ogni volta che la prima non ne trova: non contare lì i
  tentativi e non registrare `now`.
- Aggiunta `PasswordCredentialOptions.ResetRequiresPassword`, da attivare: un account
  senza password, come uno che accede solo con una passkey, non riceve link di reset.
- `Email.Create` rifiuta i caratteri di controllo e invisibili, un a capo finale e
  `<>,;`. Nota di aggiornamento: cerca indirizzi salvati che li contengono se li leggi
  con `Email`.
- Nota di aggiornamento: un driver OAuth 2 con `AllowPkceDisabled` ferma l'avvio.
  Toglilo e imposta `UsePkce = true`. Il binding cambia: vedi la guida dei provider a
  runtime.
- Un accesso rifiutato tramite un provider a runtime scrive nei log il provider, il
  tenant e un motivo fisso, mai ciò che il provider ha inviato.
- La callback di un provider fisso legge al massimo 32 KiB di un corpo, anche quando
  la richiesta non ne indica la lunghezza.
- La guida delle app native lega l'attestazione di una chiave del dispositivo alla sua
  chiave pubblica. Se il tuo verificatore segue la guida, cambia lui e l'app: nel
  frattempo può accettare entrambe le forme.
- Aggiornamento: l'audit trail rifiuta un interceptor che salva prima delle voci di
  chiavi generate, e un valore owned senza proprietario (`Audit.DisconnectedUpdate`).
- Un CSV dell'audit salta solo voci sotto un ritiro verificato e segna ogni formula.
  Nota di aggiornamento: `AuditChainVerifier.VerifyAsync` segnala voci non firmate.
- Il recupero dopo un ripristino dice quanti eventi ha la history e quanto è recente,
  e avvisa quando finisce molto prima dell'arresto (RFC 0021).
- `EfUpsertMap.Owner` rifiuta un batch la cui chiave trova una riga di un altro, e
  `EfRepositoryBase.AddAsync` restituisce un'entità salvata se un handler fallisce.
- Un host con un certificato per le chiavi avvisa all'avvio, e `AddTasselliKeyRing` è
  `Degraded`, finché la chiave corrente è archiviata in chiaro.
- I `RequiredScopes` di uno strumento MCP sono controllati quando il binder imposta
  `McpCaller.GrantedScopes`. Note di aggiornamento: senza, il controllo resta tuo.
- La pagina delle API risponde 404 per un documento non pubblicato. Note di
  aggiornamento: nessuna modifica da fare.
- Una sessione tiene al massimo 200 connessioni agli hub in un processo e una persona
  1000. Note di aggiornamento: se serve alza `MaximumConnectionsPerSession` e
  `MaximumConnectionsPerPerson`.
- La posta delle notifiche obbligatorie parte prima del resto di un gruppo numeroso;
  `MandatoryTemplateKey` permette a una corsia dell'outbox di nominarla. Note di
  aggiornamento: nessuna modifica da fare.
- Un digest tralascia un tipo disattivato nel frattempo e chiede al nuovo
  `IInboxAccess.VisibleDigestItemsAsync`. Note di aggiornamento: nessuna modifica.
- La cancellazione delle notifiche e delle anteprime di posta trova un nome anche nella
  forma che salvano, senza i caratteri che nessuno vede. Note di aggiornamento: nessuna modifica da fare.
- La presenza legge al massimo due voci di ogni persona per una risorsa. Note di
  aggiornamento: fai lo stesso in un tuo `IPresenceStore`.
- Una sessione con restrizioni risponde 404 sulle route della presenza, anche sotto un
  gruppo con `AllowRestrictedSession()`. Note di aggiornamento: nessuna modifica.
- La memoria d'uso torna a `MaximumEntriesPerScope` dopo ogni inserimento. Note di
  aggiornamento: fai lo stesso nel `TrimAsync` di un tuo `IUsageStore`.
- Un corpo JSON con mezzo carattere risponde 400 in presenza, notifiche, ricerca,
  uso e webhook. Note di aggiornamento: nessuna modifica da fare.
- Un segnale più grave del primo della sua ora genera un avviso proprio, e uno che
  nomina solo un account è raggruppato per account. Note di aggiornamento: aspettati
  più avvisi.
- Ogni sink degli avvisi è servito per conto suo, prima gli avvisi più gravi. Note di
  aggiornamento: nessuna modifica da fare.
- Un'esercitazione di sicurezza fallisce quando non può creare i suoi decoy o nessun
  passo è riuscito. Note di aggiornamento: una pipeline che esegue `tasselli-drill`
  può ora vedere il codice di uscita 1.
- L'emissione di una chiave API tiene aperta una sola connessione, quindi a SQL Server
  fuori da Windows non serve mai una transazione distribuita. Note di aggiornamento:
  nessuna modifica da fare.
- Aggiunto `AddTasselliTenantDatabaseSource`, opt-in, per un host con un database per
  ogni tenant che tiene un proprio elenco dei tenant e apre i propri contesti (RFC
  0017). Scrive `ITenantDatabaseSource`, e Tasselli ci fa girare sopra il router: ogni
  lettura dell'elenco è controllata, il lavoro gira nel contesto del suo tenant e
  un'apertura rifiutata ferma un solo database fino alla passata successiva.
  `Tasselli.Tenancy.EntityFrameworkCore` ora fa riferimento a `Tasselli.Application`.
  Note di aggiornamento: un host che aveva un proprio `ITenantDatabaseRouter` sposta
  nella fonte le sue query e il codice che apre, tiene nell'elenco i tenant sospesi,
  aggiunge i suggerimenti di lavoro ai propri contesti e mantiene i suoi indici; un host
  che non lo chiama non cambia nulla.
- `IWorkflowWriter` pubblica un workflow e ne fa il seed nel contesto e nella
  transazione aperta del chiamante (RFC 0023), così un nuovo tenant e il suo workflow
  hanno un solo commit. Salva prima le modifiche in sospeso del contesto, e una corsa
  persa è un errore. Vedi la guida `workflows`. Note di aggiornamento: nessuna
  modifica da fare.
- `WorkflowException.UnmetConditions` dice quali condizioni di una transizione non
  sono soddisfatte: percorso, campo e operatore, mai un valore (RFC 0023). La risposta
  HTTP resta com'è. Note di aggiornamento: nessuna modifica da fare.
- Una transizione di un workflow può dire con `override` chi può farla anche se le sue
  condizioni non sono soddisfatte, scrivendo un motivo (RFC 0023).
  `IWorkflows.MoveAsync` ha un overload con il motivo,
  `WorkflowTransitionView.CanOverride` dice chi può superarle, e il motivo è conservato
  nella voce di audit della mossa, oppure la mossa è rifiutata. Richiede l'audit trail:
  senza, una definizione del genere non viene pubblicata. Vedi la guida `workflows`.
  Note di aggiornamento: nessuna modifica da fare; una tua classe che implementa
  `IWorkflows` aggiunge l'overload.
- Un link di accesso o di reset richiesto funziona solo finché il suo login risolve
  all'account; un link di reset ora conserva il login digitato. Nota di aggiornamento:
  il resolver deve trovarlo anche all'uso.
- In una frase di conferma digitata ogni sequenza di spazi, compreso lo spazio non
  separabile, conta come un solo spazio normale da entrambi i lati. Note di
  aggiornamento: nessuna modifica da fare.
- `Email.Create` rifiuta anche `():"\`, una seconda `@` e altri caratteri invisibili.
  Nota di aggiornamento: cerca gli indirizzi salvati che li contengono, se li leggi
  con esso.
- Una riga dell'elenco dei tenant dell'host che viola una regola resta esclusa e le
  altre continuano a funzionare (RFC 0017). Il suo tenant riceve
  `TenantUnavailableException`, l'health check è Degraded, e una cancellazione riporta
  il suo database come `Failed`. Note di aggiornamento: nessuna modifica da fare;
  metti un vincolo di unicità sull'indice e uno sull'id in minuscolo.
- I segnali di sicurezza che nominano solo un account generano, per regola e per ora,
  al massimo un decimo degli avvisi della loro gravità, e altrettanti avvisi di
  aggiornamento, poi un riepilogo. Note di aggiornamento: nessuna modifica da fare; ogni
  segnale viene comunque salvato.
- Un upsert scrive un avviso, una volta per tipo di entità e di chiave, quando
  l'entità ha un `TenantId`, la chiave non lo nomina e `EfUpsertMap.Owner` non è
  impostato. Vedi la guida `tenant-isolation`. Note di aggiornamento: imposta `Owner`
  dove compare l'avviso.
- Un inbox confronta in modo esatto le chiavi dei gruppi del lettore, anche su un
  database che ignora le maiuscole. Note di aggiornamento: nessuna modifica da fare se
  `IInboxAccess` restituisce la chiave di un gruppo come è stata pubblicata.
- Dopo un salvataggio che non ha accettato le sue modifiche, ogni altro salvataggio di
  un contesto con audit in quella transazione è rifiutato quando un record ha una
  chiave generata dal database. Note di aggiornamento: annulla quella transazione
  invece di salvare di nuovo.
- Una frase di conferma con un noncarattere Unicode non genera più un errore: il carattere
  viene tralasciato da entrambi i lati. Note di aggiornamento: nessuna modifica da fare.
- L'avvio fallisce quando `AddTasselliIdentity` annullerebbe un'impostazione delle password
  fatta prima. Note di aggiornamento: sposta le impostazioni indicate dall'errore in
  `TasselliIdentityOptions.Password`.
- Una connessione a un hub aperta con una chiave API si chiude entro
  `ReauthenticationInterval` dalla fine della chiave, 60 secondi per impostazione
  predefinita, e alla sua scadenza su un hub mappato con `MapTasselliRealtime`.
  `CredentialIdentity` e `ApiKeyIdentity` hanno `ExpiresAt`. Note di aggiornamento: un tuo
  controllo di ammissione viene eseguito di nuovo per ogni connessione aperta.
  Restituisci `Unavailable` quando non può rispondere: un `AdmitAsync` che genera
  un'eccezione chiude la connessione.
- Le route di Tasselli con una policy di rate limiting registrano un avviso, una volta per
  policy, quando vengono servite senza `UseRateLimiter`. Note di aggiornamento: chiamalo
  dopo `UseRouting`.
- Crea una sottoscrizione webhook su SQL Server senza errori quando più creazioni
  avvengono insieme: la lettura della nuova sottoscrizione ora fa parte del tentativo
  che Tasselli ripete dopo un deadlock.
- La modifica, l'attivazione e la disattivazione di un'iscrizione webhook leggono il
  risultato prima del commit: se quella lettura fallisce non cambia nulla e la chiamata si
  può ripetere.
- Su SQL Server la creazione di un'iscrizione webhook e l'aggiunta di una chiave API non
  lasciano più la connessione del pool a `SERIALIZABLE`, dove le letture successive
  dell'host potevano tenere più lock del necessario.
- Su PostgreSQL le chiavi API create nello stesso momento per un consumatore non falliscono
  più con un errore del database: quelle che perdono aspettano un momento, vengono ritentate
  e ricevono `ApiKeys.ActiveKeyLimitReached` quando non c'è più posto. Se perdono tutti i
  tentativi, `IApiKeyManager.IssueAsync` non crea nulla e risponde con il nuovo conflitto
  `ApiKeys.IssuedConcurrently`: basta riprovare. Dentro un `TransactionScope` dell'host
  l'errore arriva ancora all'host, che ripete la propria transazione.
- Le iscrizioni webhook create nello stesso momento in uno scope aspettano un momento prima
  di essere ritentate: `Webhooks.Conflict` è più raro, anche per le chiamate che ripetono la
  stessa chiave di richiesta.
- `Tasselli.Documentation` risolve e controlla un link il cui testo continua sulla riga
  successiva; prima la pagina conservava `doc:` come indirizzo. Note di aggiornamento: un
  bundle con un link sbagliato di questo tipo ora viene rifiutato.

## 0.39.2 (2026-12-24)

L'aggiornamento dalla 0.39.1 non richiede migrazioni. Leggi prima le note di
aggiornamento: un host con un errore nelle regole dell'audit, o con `Keys` o
`Validator` accanto a un `IApiKeyResolver`, non si avvia più.

- Sicurezza: `Protect` ed `Exclude` nell'audit trail valgono per tutto ciò che una voce
  salva sotto la loro proprietà: i campi di un tipo owned o complesso e gli elementi di
  una collezione owned, che venivano salvati in chiaro. Le regole di un tipo base
  valgono per i tipi derivati, e fra due regole vince la più severa. Le voci già scritte
  mantengono i loro valori: cerca in `audit_entries.Payload` i campi il cui nome inizia
  con il percorso di una regola più `.` o `[` e che non hanno `capture`.
- Note di aggiornamento per le regole dell'audit: `AddTasselliAuditTrail` ora controlla
  il modello all'avvio dell'host, e un errore che solo il primo salvataggio mostrava
  ferma l'avvio. Una regola che non copre nessun campo salvato, o che copre una chiave
  fatta di un testo, una data o un enum, è rifiutata. Una regola `Protect` senza un
  `ISecretProtector` è un avviso. Un host che sigilla soltanto ha bisogno dello stesso
  `DisconnectedUpdates` degli host che salvano. Il controllo gira quando i servizi
  ospitati sono partiti e costruisce il modello, quindi l'avvio può durare fino a 10
  secondi in più, e le voci con più campi cifrati sono più grandi.
  `AuditModelSnapshot.Describe` mostra una regola rifiutata in un test, prima del
  deploy.
- Sicurezza: limita i codici TOTP di uno step-up, di una conferma di azione e di una
  modifica dell'account per sessione e per soggetto, con i valori di
  `SecondFactorPairLimit` e `SecondFactorSubjectLimits`. Oltre il limite la risposta è
  429 `Authentication.AttemptsExceeded` con `Retry-After`. Un host senza un
  `IAuthenticationAttemptLimiter` non ha limiti e scrive un avviso nel log all'avvio.
- Sicurezza: una conferma dell'email non vale più quando cambiano le credenziali del suo
  account, come un link di reset. Una inviata prima dell'aggiornamento risponde
  `Invalid` per un account che ha impostato una password o cambiato un fattore: l'utente
  ne chiede una nuova. In una registrazione, inviala dopo aver impostato la password.
- Sicurezza: limita gli accessi con password per account oltre che per login, con i
  valori di `LoginNameLimits`, così più login dello stesso account non si sommano più.
  Mentre l'account è al limite, la sua password corretta riceve la risposta di una
  sbagliata.
- Sicurezza: il login esterno a runtime rifiuta una risposta il cui `iss` non è
  esattamente l'issuer del provider, barra finale compresa, o che non ne ha uno quando
  il documento di discovery lo annuncia. Un proxy che toglie `iss` dal callback
  interrompe l'accesso con questi provider, tra cui Google.
- Sicurezza: uno schema di chiavi API che imposta `Keys` o `Validator` accanto a un
  `IApiKeyResolver` registrato li ignorava e accettava ogni chiave del registro. Ora
  l'host non si avvia: rimuovili dallo schema indicato dal messaggio e richiedi uno
  scope o un ruolo sui suoi endpoint.
- Corretto il sealer dell'audit quando una chain fallisce: prosegue con le altre chain
  ed esegue la manutenzione, e il log nomina la chain. Le righe in attesa che non
  corrispondono a nessuna voce sono eliminate qualunque sia la loro data, quindi la
  prima esecuzione può far crescere `tasselli.audit.pending_rejected`. Una chain che ha
  sigilli o checkpoint e ha perso la riga della testa fallisce finché la riga non è
  ripristinata: il sealer non la crea più di nuovo.
- Aggiunge il gauge `tasselli.audit.oldest_pending_age`, da quanto tempo la voce di
  audit più vecchia attende il suo sigillo. Sposta su di esso un allarme basato su
  `tasselli.audit.seal_lag`, che non registra nulla mentre il sealer è fermo.
- La verifica di una chain di audit senza voci risponde `Unauthenticated` invece di
  valida. Un controllo di `IsValid` su una partizione ancora vuota ora fallisce.
- La verifica di un file di audit esportato segnala `ContentAltered` per righe, membri e
  valori rivelati che nessun hash e nessuna firma coprono. Un file modificato a mano
  dopo l'esportazione ora fallisce.
- I contratti e le guide dicono che un link di accesso va all'indirizzo salvato per
  `Subject`, mai al `Login` digitato, e che `PostLoginContext.EmailLinkLogin` è quel
  testo digitato e non prova nessun indirizzo. Controlla il tuo mailer, il tuo resolver
  e un hook dopo l'accesso che segna un indirizzo come verificato.
- Corrette le mail degli avvisi critici, che altri avvisi potevano trattenere: hanno un
  conteggio orario proprio. Un nodo invia fino al doppio di `MaxMailsPerHour`. Un solo
  decoy può generare dieci avvisi critici in un'ora, quindi imposta un limite più alto.
- Salva un solo segnale per rete del client e ora per una credenziale decoy e per
  l'header di azione atteso, così una richiesta ripetuta non riempie più la coda. Il
  conteggio di questi avvisi non cresce più con le ripetizioni.
- Corretta la cancellazione della posta di un soggetto: svuota anche l'oggetto
  renderizzato nel registro degli invii, e `CorrelationKey`, `Context`, `SupersedeKey` e
  `DeduplicationKey` della posta che conserva, nelle colonne che l'host mappa. Le righe
  cancellate da una versione precedente li mantengono fino alla retention: trovale con
  il destinatario `erased@erased.invalid`.
- Corretta una mail che falliva per un carattere di controllo o invisibile in un valore
  del suo oggetto: il carattere diventa uno spazio.
- Le guide dicono che cosa controllare prima di connettersi al server di posta di un
  cliente, chi può modificare un template di mail e come mostrarne un'anteprima con un
  limite di tempo.
- Corretto il nuovo tentativo di un webhook quando un endpoint risponde `Retry-After`,
  che poteva accorciare l'attesa: vale la più lunga delle due, fino a un'ora. La pausa
  di una sottoscrizione cresce con i suoi fallimenti di fila, e dopo una pausa partono
  prima le consegne con meno tentativi, così un endpoint che rifiuta alcuni eventi
  riceve comunque gli altri.
- Note di aggiornamento per i tentativi dei webhook: un fallimento non riscrive più la
  scadenza delle consegne che attendono, quindi `oldest_age` può salire di colpo quando
  un endpoint torna a rispondere dopo un lungo guasto. Un endpoint che rifiuta alcuni
  eventi ne riceve più tentativi. I tentativi in corso insieme contano come un solo
  fallimento, quindi con un `DisableAfter` breve una sottoscrizione può essere
  disabilitata più tardi, mai prima.
- Corretto `IBatchUpserter` per una chiave di più colonne, che non si poteva tradurre in
  SQL. Una tabella condivisa fra tenant ha bisogno del tenant in `KeySelectorExpr`:
  `scope` limita le righe lette per prime, non le righe che una chiave può trovare,
  quindi una chiave senza il tenant aggiorna ancora la riga di un altro tenant. Una
  chiave confrontata per riferimento, cioè un array o una classe che non ridefinisce
  `Equals`, come un id tipizzato che ne è privo, è rifiutata prima di ogni scrittura,
  anche come parte della chiave. Un'importazione con una chiave simile finora inseriva
  soltanto righe.
- Interrompe il rendering di una mail in coda dopo 30 secondi, e un'espressione regolare
  di un template dopo uno: l'elemento termina `Failed` con `RenderFailed`. Un errore di
  database, di timeout o di I/O del renderer viene ancora ritentato. La posta con la
  stessa variante lenta, o con lo stesso `Context` quando il renderer non indica una
  variante, resta `Pending` senza consumare un tentativo per un minuto, poi per il
  doppio ogni volta, fino a un'ora. Dopo un rendering di oltre cinque secondi attende un
  minuto. Ogni altro testo non attende mai.
- Note di aggiornamento per il renderer della posta: la outbox prosegue senza un
  renderer che ignora il suo token, e quattro testi così fermano il rendering del loro
  mittente, sedici quello del nodo. Un renderer che impiega sempre più di cinque secondi
  scende a circa `Parallelism` mail al minuto per ogni variante o `Context`. Un renderer
  può essere chiamato di nuovo per un elemento che ha atteso. Il renderer e il locale
  resolver hanno uno scope dei servizi tutto loro, non più condiviso con il trasporto.
  Le ricerche in un template non seguono più la cultura; `array.sort` la segue ancora.
  Nessun rendering inizia dopo l'arresto dell'host.
- I mittenti della posta si alternano in un batch, e un mittente i cui invii scadono tre
  volte di fila è messo in pausa, così il server di un cliente non ritarda più gli
  altri. L'ordine all'interno di un batch cambia.
- Ogni scope dei webhook con consegne dovute ha il suo turno entro un giro, e un
  controllo di consegna che fallisce ritarda solo il proprio scope, per al massimo 10
  minuti.
- Azzera la copia in chiaro che `DataProtectionSecretProtector` crea per proteggere i
  segreti binari, anche quando la protezione fallisce, e un segreto binario decifrato
  che rifiuta perché supera il limite del chiamante.

## 0.39.1 (2026-12-23)

L'aggiornamento dalla 0.39.0 non richiede modifiche nell'host né migrazioni.

- Corretto un uso registrato che su SQL Server rispondeva `Usage.Unavailable` pur
  essendo stato salvato. Quando una persona usava più elementi nello stesso momento
  e lo scope era a `MaximumEntriesPerScope`, due riduzioni potevano bloccarsi a
  vicenda e una richiesta falliva. Ora la riduzione rifiutata viene lasciata al
  prossimo uso che aggiunge un elemento.
- Corretti la coda della posta e gli avvisi di sicurezza dopo un deadlock di SQL
  Server su un host senza una execution strategy che ritenta. Una presa in carico
  in deadlock chiudeva l'intero giro, e una scrittura in deadlock dopo l'invio non
  veniva ritentata: la mail poteva finire come `Unknown` pur essendo stata
  accettata, e l'avviso poteva essere consegnato due volte. Ora si perde solo quella
  riga e la scrittura viene ritentata, come il salvataggio in deadlock dei segnali di
  sicurezza.

## 0.39.0 (2026-12-23)

- Aggiunge i token opachi legati a un record tipizzato (#31).
  `OpaqueTokenProtector<T>` in `Tasselli.Security.DataProtection` emette un token
  cifrato e adatto agli URL con uno scopo, una versione, una scadenza di al massimo
  365 giorni e un `OpaqueTokenBinding` al suo proprietario, e lo legge come `Valid`,
  `Expired` o un solo `Invalid` generico. `ProtectedCursor<T>` lo usa per il cursore
  di una `CursorRequest`; un cursore scaduto fallisce con
  `Pagination.CursorExpired`. I token non sono monouso e non si possono revocare uno
  per uno. I link di disiscrizione e il cursore delle voci di audit mantengono i
  propri formati, e un host che non usa i nuovi tipi non vede nessun cambiamento.
- Aggiunge `AddTasselliGraphConnectionTokens`, una fonte opt-in di token Microsoft
  Graph solo applicazione per ogni connessione di posta (RFC 0019). L'host apre la
  credenziale di una connessione con `IGraphConnectionCredentials`; Tasselli
  richiede, tiene in cache e rinnova il token, con chiave database, connessione e
  revisione. L'host deve aumentare la revisione quando cambia la credenziale.
  `GraphConnectionTokenCache.Forget` elimina il token di una casella disconnessa. Un
  host che non lo registra non vede nessun cambiamento.
- Aggiunge `AddTasselliGraphConnectionVerifier`, un controllo opt-in delle
  connessioni Graph solo applicazione che non invia posta, e
  `MailConnectionVerification.Scope`, che dice che cosa ha confermato un controllo.
  `Credentials` non significa che l'applicazione possa inviare dalla casella. Il
  controllo SMTP lo imposta quando si è autenticato.
- Aggiunge le varianti dei template di posta, opt-in (RFC 0019). Un host passa un
  `MailTemplateVariant` quando esegue il rendering e risponde con i propri testi
  tramite `IMailTemplateVariants`, registrato con `AddTasselliMailTemplateVariants`;
  dove non ne ha, si usa il template comune. Tasselli non interpreta il valore e lo
  mette nella chiave della cache. Nell'outbox un `IMailOutboxVariantResolver`
  facoltativo sceglie la variante di un elemento. Nessuna tabella cambia, e un
  rendering senza variante funziona come prima.
- Aggiunge l'approvazione con la chiave del dispositivo (#48): una persona il cui
  fattore è una chiave del dispositivo completa un accesso, una verifica
  rafforzata, una conferma di azione o una modifica dell'account avviati nel
  browser dall'app nativa, che scansiona un codice QR, riceve un numero di due
  cifre e firma con la propria chiave, mentre il browser interroga il server. È
  il metodo `deviceKeyApproval`, registrato con
  `AddTasselliDeviceKeyApprovals`, disattivato per impostazione predefinita e
  consentito per soggetto o tenant da `AllowedFactors` con sia `DeviceKey` sia
  `DeviceKeyApproval`. È MultiFactor, mai resistente al phishing, e può essere
  inoltrata in tempo reale da un attaccante. Richiede `AddTasselliDeviceKeys` e
  `AccountChange.Mode = FreshFactor`, e finché è registrata nessun soggetto o
  tenant ottiene la modalità `Session`. Aggiunge due route di verifica
  rafforzata, due di login del browser e quattro dell'app, i codici
  `Authentication.ApprovalMismatch`, `ApprovalRefused` e `ApprovalExpired`, tre
  segnali `tasselli.device-key-approval.*` e due contatori
  `tasselli.device_key_approval.*`. Nessuna tabella e nessuna migrazione. Un
  host che non la registra non vede nessun cambiamento (RFC 0011).
- Note di aggiornamento per l'approvazione con la chiave del dispositivo:
  `StrongAuthenticationMethods` acquisisce `DeviceKeyApproval` (32) e
  `AuthenticationPurpose` acquisisce `DeviceKeyApproval`.
  `IStrongAuthenticationStore` acquisisce `UpdateChallengeAsync`, che uno store
  dell'host deve implementare prima di registrare le approvazioni. Una
  `IStrongAuthenticationAuthority` personalizzata che costruisce le proprie
  policy deve includere `DeviceKeyApproval` nei metodi di login e di verifica
  rafforzata del browser, altrimenti l'approvazione risponde
  `MethodUnavailable`. `factorElsewhere` non viene più impostato su un browser
  dove l'approvazione è consentita. Abilita il metodo solo con un front end che
  lo conosce già: uno che scarta un metodo sconosciuto lascia senza niente da
  fare una persona che ha solo quel metodo. Quando solo una regola di tenant
  chiede l'MFA a una persona con la sola chiave del dispositivo, il login del
  browser non chiede l'approvazione: vedi la guida all'autenticazione forte
  (RFC 0011).
- Aggiunge `TasselliAccessOptions.EvaluateEveryRequest`, disattivato per
  impostazione predefinita (RFC 0002). I blocchi di sorgente, gli elenchi di paesi
  dell'host e le regole dell'host del punto `Refresh` si applicano allora a ogni
  richiesta che una sessione Tasselli autentica, quindi una sessione o un access
  token rubati vengono rifiutati subito fuori dalla zona. Una richiesta rifiutata
  risponde 403 `Authentication.AccessDenied` e nulla viene revocato; una policy che
  non si può leggere risponde 503. L'uscita resta raggiungibile. Le regole dei tenant
  e le credenziali API non ne fanno parte. Chi cambia rete viene rifiutato finché non
  rientra: leggi prima i costi nella guida all'accesso condizionale. Nessuna tabella
  cambia, e un host che non imposta l'opzione non vede nessun cambiamento.
- Corretto: un deadlock su SQL Server tra `EfActionLimiter.PurgeAsync` e le
  acquisizioni delle stesse chiavi scadute, che poteva far fallire un tentativo,
  per esempio un login, con un errore del database. La pulizia ora elimina una
  riga per istruzione, quindi un arretrato grande richiede più tempo.
- Sicurezza: il client HTTP protetto, i webhook in uscita e il client dei provider
  esterni configurati a runtime non scaricano più un certificato intermedio mancante.
  Su Linux, e dove la piattaforma lo fa, l'URL lo sceglieva il certificato del server
  e la richiesta non passava dalla regola degli indirizzi, quindi un server poteva far
  inviare all'host una richiesta GET in HTTP semplice a un indirizzo interno. Nota di
  aggiornamento: un server che non invia i suoi certificati intermedi ora viene
  rifiutato.
- Aggiunge `GuardedHttpOptions.ExclusiveTrustedRoots` (#38): i certificati radice di
  un'autorità di certificazione privata di cui si fida un singolo client protetto.
  Per quel client sostituiscono le radici di sistema. Nome dell'host, date e uso
  vengono comunque controllati, il server deve inviare i suoi intermedi e la regola
  degli indirizzi non cambia. Un client senza l'opzione non vede nessun cambiamento
  (RFC 0012).
- Aggiunge `GuardedHttpTestClient` (#40), che crea il client protetto per i test di un
  prodotto. Risolve solo i nomi che il test elenca e si connette solo a una porta di
  127.0.0.1, con ogni regola attiva. Nessuna opzione o registrazione lo seleziona
  (RFC 0012).
- Nuovo: `AddTasselliIdentityCleanup`, una pulizia in background facoltativa di
  continuazioni di login, intenti monouso, intenti di login dei provider e limiti
  delle azioni scaduti, dagli store registrati dall'host.
  `IdentityCleanupOptions.Interval` è di 15 minuti se non lo cambi. Gli intenti
  monouso vengono eliminati `OneTimeIntentRetention` dopo la scadenza, un giorno se
  non lo cambi. Uno store che fallisce viene
  contato in `tasselli.identity_cleanup.failures` e gli altri vengono puliti
  comunque. Un host che chiama `PurgeAsync` da sé non deve cambiare nulla.
- Corretto: un possibile deadlock tra `EfOneTimeIntentStore.PurgeAsync` e una nuova
  conferma email di una persona la cui ultima era scaduta. La pulizia ora elimina
  una riga per istruzione.
- Corretto: lo stesso possibile deadlock su SQL Server tra `PruneSessionsAsync` e il
  rinnovo di una challenge scaduta, che fanno solo le approvazioni con la chiave del
  dispositivo. La pulizia inoltre non elimina più una challenge rinnovata dopo la
  lettura di quelle scadute.
- Aggiunge `AddTasselliWebhookQueueMetrics`, gauge opt-in della coda dei webhook in
  uscita: consegne per stato (`due`, `later`, `leased`), da quanto aspetta la più
  vecchia già scaduta, messaggi non ancora distribuiti e la loro età, e
  sottoscrizioni per stato e motivo. Un campionatore legge ogni database a
  intervalli, un minuto se non configurato, e i gauge non riportano nulla quando
  l'ultimo campione è troppo vecchio. Ogni nodo riporta la stessa coda, quindi
  aggrega con `max`. Nessuna tabella o indice cambia, e un host che non lo registra
  non vede nessun cambiamento.
- Aggiunge il pacchetto `Tasselli.Testing`, solo per i progetti di test (#36):
  `ManualClock`, gli attributi `PostgresFact` e `SqlServerFact`, che saltano un
  test quando `TASSELLI_TEST_POSTGRES` o `TASSELLI_TEST_SQLSERVER` non è
  impostata, e `TestDatabase`, che crea un nome di database unico e la sua stringa
  di connessione. Dipende da `xunit.extensibility.core` 2.9.3 e da nessun provider
  di database, e non funziona con xunit v3. Nessun altro pacchetto dipende da
  questo. L'helper per i deadlock della issue non è incluso, perché richiede EF
  Core.
- Documentata la row-level security su PostgreSQL per le tabelle dei webhook: i
  ruoli dell'applicazione, del processo che consegna e delle receipt in
  ingresso, i loro diritti e le loro policy, e come l'applicazione imposta lo
  scope. È facoltativa e non cambia il codice. Una cancellazione del soggetto va
  allora eseguita con il ruolo del processo di consegna: con quello
  dell'applicazione riporta `Done` ed elimina troppe poche righe, o nessuna.
- Corretto: `dotnet ef migrations add` e `dotnet ef dbcontext optimize` fallivano su
  un modello che chiama `IsAuditedRecord`. Lo snapshot del modello riceve un
  marcatore fisso per ogni tipo sottoposto ad audit e nessuna operazione di
  migrazione, quindi una condizione `!EF.IsDesignTime` attorno alla chiamata si può
  togliere. Un modello compilato continua a non poter contenere le impostazioni di
  audit: ogni `SaveChanges` che lo usa lancia `InvalidOperationException`.

## 0.38.0 (2026-12-22)

- Richiede EF Core e i pacchetti .NET 10.0.16. In EF Core 10.0.15 una delle
  prime query dopo un avvio può fallire con "The model must be finalized"
  quando due richieste arrivano insieme (dotnet/efcore#39214).
- Aggiorna le altre dipendenze: FusionCache 2.10.0, MailKit e MimeKit 5.2.0,
  Scriban 7.7.0, Microsoft.IdentityModel.Validators 8.25.0, OpenTelemetry
  1.22.0, Serilog.Sinks.Console 6.1.2 e Serilog.Formatting.Compact 3.1.0.
- Aggiunge due health check opt-in (#33): `AddTasselliDatabases` si connette a
  ogni database dell'`ITenantDatabaseRouter` registrato, e `AddTasselliKeyRing`
  legge le chiavi di Data Protection e decifra quella corrente. Un solo
  database di tenant irraggiungibile dà Degraded, non Unhealthy.
  `Tasselli.Tenancy.EntityFrameworkCore` e `Tasselli.Security.DataProtection`
  ora dipendono da `Microsoft.Extensions.Diagnostics.HealthChecks`.
- Aggiunge `AddTasselliConnectionLimitCheck<TContext>`, un controllo opt-in che
  all'avvio confronta una volta le connessioni che i pool di tutte le istanze
  possono aprire con il limite del server, e scrive un warning nel log quando
  possono superarlo. Legge il limite da PostgreSQL; gli altri provider
  richiedono `ServerConnectionLimit`. Un host che non lo registra non vede
  nessun cambiamento.
- Corretto: un problema delle sessioni elevate con una chiave del dispositivo
  (presente dalla 0.35.0). Lo store salvava l'elevazione ma si rifiutava di
  rileggerla, quindi ogni richiesta, refresh e logout successivo di quella
  sessione falliva. Dopo l'aggiornamento le sessioni già elevate in questo modo
  sono di nuovo leggibili.
- Corretto: un problema dello store dei segnali e dello store dei webhook con
  una strategia di esecuzione con nuovi tentativi (`EnableRetryOnFailure` su
  Npgsql o SQL Server). Lo svuotamento dei segnali, la chiusura della finestra
  di un alert, il fan-out dei webhook, la marcatura di un tentativo, la
  disabilitazione automatica, i messaggi di test, la riconsegna, il recupero e
  ogni modifica di una sottoscrizione aprivano la loro transazione fuori dalla
  strategia, che la rifiuta, quindi ognuna di queste operazioni falliva. Ora
  girano dentro `CreateExecutionStrategy()`, e un nuovo tentativo riparte da un
  tracker svuotato. Con una strategia con nuovi tentativi, un commit la cui
  conferma va persa viene eseguito di nuovo, come un commit di sessione: una
  rotazione dei segreti può lasciare un segreto in più, che scade con la
  sovrapposizione, e un'eliminazione può rispondere `Webhooks.NotFound`.
- Un login con password tramite la route di login di Tasselli invia meno
  comandi al database. L'action limiter blocca ogni riga una sola volta, senza
  bloccare di nuovo una riga che ha appena inserito, legge le righe bloccate
  con una sola query e le scrive con un solo `SaveChanges`; EF non aggiunge più
  i suoi savepoint dentro le transazioni che Tasselli apre; un commit che
  mantiene gli id delle passkey e delle chiavi del dispositivo dell'account non
  tocca l'indice delle credenziali; e il flusso di login riusa la lettura
  dell'account fatta dal controllo della password e costruisce la continuazione
  riservata invece di rileggerla. Su SQLite, una password corretta con le sue
  righe di limite già presenti richiede 28 comandi invece di 41 e 8 comandi di
  transazione invece di 12, e una prima password sbagliata 15 e 6 invece di 23
  e 14. Un provider che raggruppa le istruzioni in batch invia le scritture dei
  limiti in un unico batch. Una password sbagliata e un login sconosciuto
  inviano ancora comandi identici tra loro. `EfActionLimiter` ora scrive
  tramite `SaveChanges` sul contesto che riceve, quindi gli override di
  `SaveChanges` e gli interceptor di quel contesto vengono eseguiti a ogni
  acquisizione. `IStrongAuthenticationStore.TryCommitAsync` documenta che un
  commit che modifica un fattore deve aumentare `CredentialVersion`.
- La route di login con password di Tasselli non salva nessuna continuazione di
  login quando la sola password basta per accedere, perché la route non ne ha
  mai restituito il token. Questo risparmia tre comandi, ciascuno con il
  proprio commit, già compresi nei conteggi qui sopra.
  `LoginFlowService.StartAsync` chiamato da un host ne salva ancora una. Con
  `EfAuthenticationAttemptLimiter` su un database diverso da SQLite, la route
  restituisce il tentativo per il nome di login in parallelo al resto del login
  e lo attende prima di rispondere. Un login usa quindi per un momento una
  seconda connessione del pool, perciò i contesti dell'`IDbContextFactory` non
  devono condividere una connessione né uno stato di richiesta che non sia
  sicuro per l'uso concorrente. L'`IAuthenticationAttemptLimiter` proprio di un
  host viene atteso in linea come prima.
- `AddTasselliCache` usa l'`IFusionCache` predefinita che l'host ha registrato
  con `AddFusionCache` e ne aggiunge una locale solo quando non ce n'è nessuna.
  Prima, un host che registrava prima la propria cache perdeva la sua
  configurazione (durata predefinita, cache distribuita, backplane) senza un
  errore.
- Una chain che l'audit sealer si rifiuta di firmare non lascia più senza firma
  le altre chain: la scansione la salta e prosegue con le chain successive, e
  un rifiuto in una sorgente passata a `SealAsync` o `CheckpointAsync` non
  trattiene più lo stesso id di chain di un altro database. Una chain di questo
  tipo viene verificata di nuovo a ogni chiamata.
- Un logout la cui sessione nel frattempo è stata eliminata dalla pulizia o
  terminata da un'altra richiesta riesce e cancella i cookie del browser invece
  di rispondere 500 o 401, e con lo store EF non segnala una seconda volta la
  fine di un'impersonificazione. Una sessione terminata nel frattempo che prova
  a terminarne un'altra viene rifiutata con `Authentication.InvalidSession`.
  `PruneSessionsAsync` ricontrolla la scadenza quando elimina, quindi conserva
  una sessione che un refresh ha appena prolungato.
- Una richiesta autenticata con la sorgente del principal predefinita e gli
  store EF invia una sola query di Tasselli invece di due: la query della
  sessione legge anche il riepilogo dei fattori dell'account. Ogni richiesta
  legge ancora lo store, quindi una revoca, un blocco o una modifica dei
  fattori si applica alla richiesta successiva. Un refresh di sessione invia
  tre comandi in meno: 5 invece di 8 su un provider che raggruppa le scritture
  in batch, 8 invece di 11 su SQLite. Un logout ne invia uno in meno.
- Un secondo fattore, una verifica rafforzata con passkey, una chiave del
  dispositivo e il riscatto di una prova non controllano più l'indice delle
  credenziali quando gli id delle passkey e delle chiavi del dispositivo
  dell'account restano gli stessi. Un login con passkey discoverable trova il
  suo account con una sola query, e un link di reimpostazione della password o
  di login via email viene letto una sola volta.
- `PruneSessionsAsync` cancella, insieme alla risposta salvata, la finestra di
  ripetizione di un refresh token già usato, quindi i passaggi successivi non
  lo percorrono più. Un refresh ricava allora la finestra dall'uso del token:
  una ripetizione al suo interno viene rifiutata e la sessione resta, e un
  riutilizzo dopo la finestra revoca ancora la sessione.
- `EfActionLimiter.PurgeAsync` ed `EfOneTimeIntentStore.PurgeAsync` eliminano
  in batch di 500; un annullamento conserva i batch già eliminati. Le pulizie
  di sessioni, contesti di accesso e sorgenti di accesso non inviano nessuna
  istruzione per un batch vuoto.
- `PasswordCredentialService.HasPasswordAsync` con lo store EF non decifra più
  l'hash, quindi lì un hash salvato che non si può decifrare conta come una
  password invece di fallire. Lo scollegamento di un provider di login lo legge
  ancora.
- Una scrittura della policy di accesso di un tenant si applica subito sul nodo
  che l'ha ricevuta, invece che dopo un massimo di 30 secondi. Gli altri nodi
  si allineano ancora entro 30 secondi, e una sorgente di zone che fallisce
  conserva ancora l'ultimo snapshot valido.
- `AuditSealerOptions.CheckpointScanInterval` (5 minuti per impostazione
  predefinita): gli audit sealer in hosting cercano nei target di sigillatura
  registrati le chain inattive che devono ricevere un checkpoint una volta per
  intervallo invece che a ogni polling, quindi il checkpoint di una chain
  tranquilla può arrivare fino a quel tempo più tardi. Una scansione prende
  `ChainsPerPass` chain per polling e prosegue al polling successivo finché una
  pagina piena ha firmato o rifiutato una chain; la scansione di un database di
  tenant, che prendeva una pagina per intervallo, fa lo stesso. Una scansione
  che fallisce viene rieseguita dopo `PollInterval`, un ritardo che raddoppia
  fino a `CheckpointScanInterval`, e un target di sigillatura che fallisce non
  ferma più gli altri target dello stesso passaggio.
- L'interceptor di salvataggio dell'audit rileva le modifiche una sola volta e,
  in un salvataggio, interroga la guardia del database, il controllo di
  corrispondenza del contesto e la policy di cattura una sola volta per
  partizione. Il sealer rilegge la testa e l'ultimo checkpoint di una chain
  solo quando ne è dovuto uno.
- Il dispatcher degli alert di sicurezza fa polling meno spesso quando non ha
  nulla da consegnare: l'attesa parte da 1 secondo e raddoppia fino a 15
  secondi, oppure termina al prossimo nuovo tentativo o alla prossima scadenza
  di un lease quando arriva prima. Un alert di cui lo stesso nodo fa commit lo
  risveglia subito; uno di cui fa commit un altro nodo aspetta al massimo 15
  secondi.
- Webhook: una presa smette di leggere gli scope quando un numero sufficiente
  di essi ha righe, e gli scope lasciati fuori passano per primi in un
  passaggio successivo; una consegna carica la sua sottoscrizione e il suo
  messaggio con una sola lettura, e un tentativo fallito imposta la pausa nella
  stessa istruzione dei suoi contatori; un passaggio di fan-out legge una sola
  volta le sottoscrizioni dei suoi messaggi e marca senza una transazione un
  messaggio che non ha consegne da aggiungere. La manutenzione termina anche le
  consegne in sospeso di una sottoscrizione che non esiste più. Una
  sottoscrizione creata mentre un passaggio è in corso può perdere un messaggio
  di quel passaggio; una chiamata a `RecoverAsync` può aggiungerlo.
- Il fan-out della posta delle notifiche scrive ogni batch di massimo 50
  destinatari nell'outbox della posta EF in una sola transazione, con una sola
  lettura dei marcatori di deduplicazione. Quando un batch fallisce per
  qualsiasi motivo diverso dall'annullamento, i suoi destinatari vengono
  accodati uno per uno, e i marcatori sistemano un batch di cui il commit era
  invece riuscito. Con il tuo `IMailOutbox` o `IMailOutboxWriter`, ogni
  destinatario viene ancora accodato e marcato prima del successivo.
- I dispatcher in hosting dell'outbox della posta cercano i lease scaduti e gli
  invii scaduti ogni 30 secondi per database invece che a ogni polling, quindi
  un recupero può iniziare fino a 30 secondi dopo il polling successivo. Finché
  resta un arretrato di righe scadute, cercano di nuovo a ogni batch, e i lease
  scaduti vengono presi prima degli elementi in attesa. Una ricerca fallita
  viene ritentata al polling successivo, poi ogni 30 secondi finché continua a
  fallire. `DispatchOnceAsync` cerca sempre.
- Le notifiche inviano meno comandi: un tipo obbligatorio non legge preferenze
  né impostazioni del digest, una pagina di elenco e una marcatura come letta
  prendono il flag di lettura dalla stessa query della pagina, e i digest
  dovuti vengono presi con una sola lettura dei candidati per batch di 20. La
  retention salta le eliminazioni delle righe figlie quando nessuna notifica è
  scaduta, ed elimina le righe di lettura coperte da un watermark di "segna
  tutto come letto" una volta al giorno per database e nodo invece che a ogni
  manutenzione.
- `NotificationCatalogCache` contiene al massimo 1.024 voci e scarta per prime
  quelle inattive. Una voce scartata non ha un ultimo snapshot valido da
  servire se poi la sua sorgente fallisce.
- Lo snapshot delle chiavi API carica solo le chiavi non revocate dei consumer
  abilitati, e un primo join di presenza legge una sola volta le righe della
  sua sessione. Gli elenchi `IN` di massimo 256 valori vengono completati fino
  a una potenza di due nelle query della inbox e dell'outbox della posta, così
  una sola forma di query serve qualsiasi numero di valori.
- EF non aggiunge più i suoi savepoint dentro le transazioni aperte dagli store
  di audit, catena di accesso, account, sessioni, rilevamento, webhook, outbox
  della posta e notifiche. Restano dove il codice dell'host riceve il contesto:
  il tuo `IMailOutboxWriter`, una chiamata a `IMailOutboxObserver` e una
  scrittura di password con un `IPasswordWriteParticipant`. Un contesto
  dell'host che ha disattivato `AutoSavepointsEnabled` lo mantiene disattivato.
- `ChangeFeedPage<T>.FromWindow` ha un overload con `reachedCursor` e
  `stoppedBeforeHead`, per una lettura che si ferma prima della testa del feed,
  per esempio perché limita le righe che scandisce: una pagina corta o vuota
  continua allora dalla posizione raggiunta con `HasMore` true. Una pagina
  interrotta che non sposta il cursore lancia un'eccezione. L'overload
  esistente non cambia.
- `WebhookStoreOptions.Dispatch` (true per impostazione predefinita) spegne il
  dispatcher dei webhook in un processo che si limita a pubblicare e gestire i
  webhook. Con false, la pubblicazione, `IWebhookSubscriptions` e la
  cancellazione del soggetto funzionano come prima, e il processo non prende,
  non invia e non fa manutenzione di nulla, non esegue query di polling e non
  costruisce nessun client HTTP. Un altro processo sugli stessi database deve
  fare il dispatch; trova le righe al suo polling successivo, entro il suo
  `IdleInterval`. Il valore viene letto una sola volta, quando i servizi dei
  webhook vengono risolti per la prima volta.
- Webhook: `IWebhookSecretResealer.ResealAsync(scope)` sigilla di nuovo con il
  protector corrente i segreti di firma salvati di uno scope, così un host può
  ritirare una chiave del protector senza ruotare i segreti che i suoi
  destinatari conservano. Restituisce quanti segreti sono stati risigillati e
  quanti non si sono aperti, si può ripetere, e scrive una voce di audit
  `webhooks.secrets-resealed` per ogni sottoscrizione modificata. I payload e
  gli estratti delle risposte non vengono risigillati: conserva la vecchia
  chiave per `Retention` più `MaximumAge`, come descrive la guida ai webhook in
  uscita, e finché servono i valori di audit, i grant dei provider o la posta
  in coda sigillati con essa.
- Una consegna di webhook il cui nodo non riesce a raggiungere lo store delle
  chiavi di Data Protection aspetta il suo lease e viene ritentata, come
  documentato. Prima terminava definitivamente come `Unreadable`, perché Data
  Protection segnala quel guasto con il tipo di eccezione di un valore
  danneggiato.
- `ApiKeyAuthenticationOptions.EvaluateAdmissionAsync`, null per impostazione
  predefinita, è un hook di ammissione che restituisce un `ApiKeyAdmission`:
  `Admitted`, `Refused` o `Unavailable(retryAfter)`. Quando il controllo non è
  disponibile, lancia un'eccezione o va in timeout, la richiesta non viene
  autenticata e la sua challenge risponde 503 con `Retry-After` e
  `Authentication.ApiKeyCheckUnavailable` invece di 401, anche sugli endpoint
  `WithTasselliDenials()`, così un client ritenta invece di considerare
  revocata la sua chiave. Una chiave sconosciuta mantiene il suo 401 e non
  arriva mai all'hook. `AdmitAsync` non cambia; impostarli entrambi fa fallire
  la validazione delle opzioni. Su un endpoint MCP la metrica dei rifiuti conta
  ancora una richiesta di questo tipo come `unauthenticated`.
- Modifica allo schema: `notification_reads` acquisisce un indice su
  `NotificationId`, necessario alla pulizia delle notifiche scadute, e
  `audit_entries` perde tre indici che nessuna query di Tasselli usava:
  (EntityType, EntityKey, RecordedUtcTicks), (PerformedByKey, RecordedUtcTicks)
  e TransactionId. Genera la tua migrazione; sulle tabelle grandi crea l'indice
  online o in modo concorrente. Se le tue query usano uno dei tre, aggiungilo
  al tuo modello prima di generare la migrazione, come mostra la guida
  all'audit trail.
- I template di posta salvati prendono per impostazione predefinita i loro
  sorgenti dall'`ICacheService` registrato, come quello di `AddTasselliCache`.
  Le voci hanno come chiave la revisione e ogni rendering chiede ancora al
  database quella corrente, quindi una modifica fatta tramite lo store si
  applica subito su ogni istanza. Se modifichi i sorgenti con il tuo SQL,
  imposta anche la nuova `Revision`, altrimenti viene inviata una copia in
  cache del vecchio testo finché non scade. Un host senza un `ICacheService`
  non vede nessun cambiamento. `AddTasselliMailTemplateStore` ha un overload
  con `MailTemplateStoreOptions`: `Cache` disattiva la cache, `CacheDuration`
  (1 ora) ne limita la durata.
- `AddTasselliSessionPruning` elimina in background le sessioni, i token e le
  challenge scaduti, ogni 15 minuti per impostazione predefinita. È opt-in: un
  host che non lo chiama continua a pianificare `PruneSessionsAsync`.
- `PruneSessionsAsync` trova le sessioni la cui finestra di inattività è
  terminata tramite i loro token scaduti invece di scandire la tabella delle
  sessioni. Non richiede nessun nuovo indice.
- Nota di aggiornamento: un `AuditSealer` inattivo rallenta da un passaggio al
  secondo a uno ogni 5 secondi, quindi una nuova voce di audit può restare non
  sigillata fino a 5 secondi. Imposta il nuovo
  `AuditSealerOptions.IdleInterval` a `PollInterval` per mantenere il ritmo
  precedente; un valore inferiore a `PollInterval` fallisce all'avvio. Anche i
  target di sigillatura registrati di `AuditTenantSealer` rallentano a 5
  secondi, o al suo `IdleInterval` quando è più breve. Quando è inattivo,
  ciascun sealer cerca i checkpoint dovuti dei suoi target al massimo una volta
  per attesa, anche quando `CheckpointScanInterval` è più breve.
- La firma dei webhook e la verifica del receiver non copiano più il body. Le
  chiavi di firma decodificate per una consegna, un segreto importato o una
  configurazione del receiver rifiutata vengono cancellate dopo l'uso. Il
  receiver legge un body in un buffer che cresce solo man mano che arrivano i
  byte, mai in base alla sola lunghezza dichiarata.
- La pubblicazione di un webhook scrive il suo payload una sola volta invece di
  tre, e un fan-out confronta l'elenco dei tipi di una sottoscrizione senza
  dividerlo. I byte del payload e il limite dei dati non cambiano.
- I checkpoint, la verifica e la sigillatura dell'audit usano molta meno
  memoria sulle voci grandi. Gli hash non cambiano.
- La posta Microsoft Graph viene codificata in un solo buffer, e una bozza
  grande non scrive più il messaggio una volta per file. I limiti dei modelli
  dei template, le immagini inline, gli svuotamenti dei segnali quando non c'è
  attività, i controlli di presenza e le pulizie delle sessioni allocano meno.
- Le letture di sessione, account, password e refresh token degli store EF
  vengono compilate una sola volta per modello EF. Su SQLite una richiesta
  autenticata alloca circa 47 KB in meno nella sua autenticazione di sessione.
  `ReadAsync` dello store degli account lancia direttamente
  `Authentication.InvalidInput` per un soggetto non valido, non dentro
  l'`InvalidOperationException` di EF.
- I body JSON delle route di sessione e di identità vengono letti in un buffer
  dimensionato sulla lunghezza dichiarata e cancellato dopo l'uso; il limite di
  dimensione conta ancora i byte letti. `Argon2idPasswordHasher.Hash` cancella
  i byte della password che ha codificato.
- I limiti di dimensione di MCP contano i caratteri senza costruire stringhe, e
  una ricerca di tool riusa il testo di ricerca e la lunghezza del descrittore
  di ogni tool. I limiti e l'autorizzazione non cambiano.
- L'hashing di token, soggetti e chiavi API usa buffer sullo stack che vengono
  cancellati, e i purpose fissi dei cookie di sessione conservano il loro
  protector di Data Protection, quindi a un tuo `IDataProtectionProvider`
  vengono chiesti una sola volta per processo, non a ogni chiamata. Gli hash e
  i cookie salvati restano validi.
- `FusionCacheService` riusa le opzioni di voce della sua ultima durata, quindi
  una modifica fatta a `DefaultEntryOptions` dopo la prima chiamata può non
  applicarsi a una durata già in uso.
- Webhook: un host può decidere di nuovo subito prima di ogni tentativo con un
  `IWebhookDeliveryGate`, un singleton che registra. `Send` lascia partire il
  tentativo, `Skip` termina la consegna con il nuovo motivo di fine `Refused`, e
  `Disable` disabilita anche la sottoscrizione con il nuovo motivo `Host`. Un
  gate che lancia un'eccezione, impiega più di 5 secondi o risponde un valore
  non definito non invia nulla, e la consegna è valutata di nuovo dopo il suo
  lease, fino a `MaximumAge`. `WebhookOptions.DisableOnStatus`, null per
  impostazione predefinita, indica le risposte che disabilitano subito una
  sottoscrizione, con il nuovo motivo `Rejected`, oppure `Gone` per un 410.
  Entrambi avvisano `IWebhookSubscriptionObserver`, aggiungono
  `webhooks.subscription-auto-disabled` all'audit e sono contati nelle metriche
  dei webhook, con la nuova `tasselli.webhooks.gate{decision}`. Un host che non
  usa nessuno dei due non nota cambiamenti, e nessuno dei due aggiunge modifiche
  allo schema (resta necessaria la migrazione di `VerifiedUtcTicks` descritta
  sotto); il codice con uno switch su `WebhookDisableReason` o
  `WebhookDeliveryEndReason` deve gestire i nuovi valori, che i client delle
  route vedono come `host`, `rejected` e `refused` (RFC 0015).
- Webhook: `CollapsePending()` su un tipo dichiarato serve ai segnali che dicono
  solo che qualcosa è cambiato. Quando il primo tentativo di una consegna riceve
  un 2xx, fino a 1.000 consegne del tipo che già aspettavano per la stessa
  sottoscrizione terminano senza una richiesta, `Delivered` con il nuovo motivo
  di fine `Collapsed`. I loro payload non sono mai inviati. Limita le richieste,
  non le righe: ogni messaggio scrive comunque le sue consegne. Usalo solo
  quando ogni consumatore ha una sola sottoscrizione per il tipo o deduplica per
  sottoscrizione, perché un `webhook-id` è lo stesso per ogni sottoscrizione;
  altrimenti un segnale può andare perso. Un tipo senza questa impostazione
  esegue le stesse query di prima, e l'impostazione non aggiunge modifiche allo
  schema. I client delle route vedono `collapsed`, su consegne che sono
  `delivered` (RFC 0015).
- Webhook: `WebhookOptions.VerifyEndpoints`, disattivata per impostazione
  predefinita, invia eventi solo a un endpoint che ha restituito una challenge
  firmata. Le nuove sottoscrizioni, e quelle abilitate il cui URL cambia, sono
  allora `Unverified`, un nuovo stato, e ricevono solo la challenge inviata da
  `IWebhookVerification.SendChallengeAsync` o dalla nuova route `POST
  {prefix}/subscriptions/{id}/verify`. Le sottoscrizioni già abilitate restano
  abilitate. Un messaggio di prova prima della verifica risponde il nuovo
  `Webhooks.NotVerified`, e un 2xx senza la challenge restituita la termina con
  il nuovo motivo di fine `Unconfirmed`. Migrazione: ogni host che mappa le
  tabelle dei webhook, anche con l'opzione disattivata, ne genera una per la
  colonna nullable `webhook_subscriptions.VerifiedUtcTicks`, e la applica prima
  che la nuova versione si avvii. Il codice con uno switch su
  `WebhookSubscriptionState` o `WebhookDeliveryEndReason` deve gestire i nuovi
  valori. Con l'opzione attiva, i client delle route vedono lo stato
  `unverified`, il motivo `unconfirmed` e `verifiedAt`; aggiorna una pagina che
  mostra le sottoscrizioni prima di attivarla (RFC 0015).
- `MapTasselliWebhooks` ora legge `WebhookOptions` durante la mappatura, quindi
  opzioni non valide lanciano un'eccezione lì invece che all'avvio (RFC 0015).
- Corretto: un problema degli observer del contesto di accesso con una factory
  di contesti in pool. In un host con `AddPooledDbContextFactory` e un
  `IAccessContextObserver`, l'evento di un salvataggio fallito o ritentato
  restava sul contesto in pool, e un observer poteva riceverlo con una
  richiesta successiva, con la chiave dell'account e i dati del client della
  prima. Ora un evento non raggiunge nessun observer dopo il termine del lease
  del contesto che l'ha scritto. Gli host con una factory di contesti senza
  pool, o senza un observer, non erano interessati.
- Corretto: un problema degli interruttori di cattura con una factory di
  contesti in pool. Un interruttore scritto con `IAuditCaptureSwitch` in una
  transazione di cui non è mai stato fatto commit restava in sospeso sul
  contesto in pool, quindi un salvataggio successivo poteva registrare un tipo
  la cui cattura è disattivata. Nessuna voce è andata persa.
- I simboli dei pacchetti contengono percorsi dei sorgenti normalizzati, così
  un debugger trova i sorgenti tramite SourceLink.
- Documentazione: una guida per eseguire Tasselli in produzione, con
  impostazioni di runtime, memoria del container, modalità non supportate,
  limiti di connessione, contesti in pool, timeout dei comandi e nuovi
  tentativi.
- I pacchetti `Tasselli.Authentication.AspNetCore`,
  `Tasselli.Detection.AspNetCore`, `Tasselli.Notifications.AspNetCore`,
  `Tasselli.Presence.AspNetCore`, `Tasselli.Search.AspNetCore` e
  `Tasselli.Webhooks.AspNetCore` contengono codice delle route generato in fase
  di build invece che all'avvio. In un host di test con 140 endpoint l'avvio è
  sceso da 236 a 207 ms e la prima risposta da 74 a 31 ms. Le route, le
  risposte e il documento OpenAPI sono gli stessi, e un host non ha bisogno di
  nuove impostazioni.
- Nota di aggiornamento: un host che mappa route di quei sei pacchetti e
  imposta `TypeInfoResolver = null` nelle sue opzioni JSON HTTP non si avvia
  più. Lascia il valore predefinito, oppure imposta un
  `DefaultJsonTypeInfoResolver` o un `JsonSerializerContext` generato dal
  sorgente.
- Nota di aggiornamento: un servizio mancante di una route di quei sei
  pacchetti ora ferma sempre l'host all'avvio, con un errore che indica il
  servizio o la registrazione da aggiungere. Prima, un host si avviava senza
  alcuni di essi, per esempio `CredentialService`, `LoginFlowService`,
  `PasswordCredentialService`, `PasswordResetService`, `EmailLinkLoginService`,
  `ISecurityDrill`, `DrillLoopback` o, per la route delle client credentials,
  `TimeProvider`, e le route che ne hanno bisogno fallivano quando venivano
  chiamate. I metodi `Add` di Tasselli li registrano tutti.
- `Argon2idPasswordHasher` calcola Argon2id con libsodium invece che con una
  libreria gestita. Un controllo della password richiede meno CPU e quasi
  nessuna memoria gestita. I parametri e gli hash che scrive non cambiano, e un
  rollback non richiede nulla (RFC 0016).
- Breaking: `Argon2idPasswordHasher` funziona solo su Linux (glibc o musl; x64,
  arm64, arm), macOS (x64, arm64) e Windows (x64, x86, arm64). Su qualsiasi
  altra piattaforma registra il tuo `IPasswordHasher` invece di
  `Argon2idPasswordHasher` (RFC 0016).
- Breaking: `Argon2idPasswordHasher.Verify` risponde `Failed` per ogni valore
  che `IsSupportedHash` rifiuta. Accetta argon2id e argon2i alla versione 19, m
  da 4096 a 77824 KiB, t e p da 1 a 4, un salt di almeno 8 byte, un hash da 16
  a 64 byte e al massimo 512 caratteri. Prima, hash come m=1024, m=80000 o t=5
  venivano verificati quando un host chiamava `Verify` direttamente. Se lo fai,
  esegui `IsSupportedHash` sui tuoi valori salvati prima di aggiornare, e
  reimposta o verifica in altro modo quelli rifiutati (RFC 0016).
- Breaking: `IsSupportedHash` rifiuta una stringa Argon2 con un parametro
  `data=`, che la versione precedente accetta, e una con caratteri non ASCII.
  Se conservi gli hash in una tua tabella, cerca `,data=` al suo interno prima
  di aggiornare. Le righe di Tasselli sono cifrate e non si possono cercare:
  dopo l'aggiornamento il contatore
  `tasselli.password_login.unsupported_hashes` conta i controlli della password
  degli account con un hash di questo tipo, che richiedono una reimpostazione
  della password (RFC 0016).
- Cambio di comportamento: `MaximumConcurrentVerifications` ha come valore
  predefinito il minore tra il numero di processori e il numero di controlli
  che stanno in un ottavo della memoria riportata da .NET, con 19 MiB per
  controllo o con la memoria di `DummyHash` quando è maggiore. Un container
  piccolo con molti processori esegue meno controlli alla volta. Un valore che
  imposti viene mantenuto, con un warning all'avvio quando non ci sta (RFC
  0016).
- Nota di aggiornamento: i controlli della password usano memoria nativa, che
  il limite dello heap di .NET non conta. Lascia fuori dallo heap
  `MaximumConcurrentVerifications` volte 19 MiB del container, oppure 76 MiB
  ciascuno finché restano hash importati al tetto di memoria (RFC 0016).
- Nota di aggiornamento: su Windows, installa Microsoft Visual C++
  Redistributable, altrimenti l'hasher non può caricare libsodium (RFC 0016).
- Nota di aggiornamento: una pubblicazione single-file lascia libsodium accanto
  all'eseguibile. Distribuisci entrambi, oppure imposta
  `IncludeNativeLibrariesForSelfExtract` (RFC 0016).
- Nota di aggiornamento: un host che usa anche NSec 25.4 riceve il warning di
  restore NU1608, un errore dove i warning sono errori, perché NSec 25.4
  consente solo libsodium 1.0.20.x. Passa a NSec 26.4 o successivo (RFC 0016).
- Nota di aggiornamento: un host che usa `Argon2idPasswordHasher` senza
  `AddTasselliPasswords` scopre che libsodium manca al primo login, non
  all'avvio. Chiama `Hash` una volta all'avvio per scoprirlo prima (RFC 0016).
- Breaking: `IMailboxReader.ListFoldersAsync`, `MailboxReadRequest` e
  `MailboxReadCursor` prendono l'indice del database della connessione dopo il
  suo id, perché un id di connessione è univoco solo all'interno del suo
  database. Passa null su un host senza database di tenant. Tasselli non
  fornisce nessun reader, quindi deve cambiare solo un host con una propria
  implementazione.
- Le release stabili vengono pubblicate solo su nuget.org. GitHub Packages, che
  riceveva anche ogni versione stabile fino alla 0.37.0, riceve solo le
  prerelease. Un progetto che ripristina pacchetti stabili da GitHub Packages
  deve mappare `Tasselli.*` su nuget.org.

## 0.37.0 (2026-12-21)

- Ricerca e memoria d'uso (RFC 0007), entrambe opt-in. `AddTasselliSearch`
  invia una query in parallelo ai provider che il prodotto registra con
  `AddTasselliSearchProvider`, interroga solo i provider che la persona può
  usare nel `WorkScope` corrente (id di permesso dal `PermissionCatalog`,
  eventualmente ristretti per richiesta da `ISearchProviderAvailability`),
  interrompe ogni provider al suo timeout e la richiesta a `Deadline`, contata
  dall'inizio della richiesta, e unisce i risultati in un unico elenco ordinato
  con `incomplete` e `truncated`. Quando alla distribuzione non resta tempo,
  ogni provider abilitato finisce in `incomplete` e nessuno viene chiamato.
  Ogni provider gira in uno scope DI proprio, inizializzato da
  `ISearchProviderScopeInitializer`. Gli interpreti registrati con
  `AddTasselliSearchInterpreter` trasformano pattern della query in filtri
  tipizzati (`SearchIdentifierFilter`, `SearchAmountFilter`,
  `SearchDateRangeFilter`) prima della distribuzione. Un bulkhead e un breaker
  per provider limitano le chiamate che ignorano il loro token. I risultati
  sono validati (tipo dichiarato, id surrogato, link relativo, punteggio) e la
  query, i filtri e i titoli non arrivano mai in uno span, in un log o in una
  metrica. `SearchOptions` segue il ricaricamento della configurazione tramite
  uno snapshot validato. `SearchPatterns` e `SearchText` aiutano i provider a
  confrontare testo su qualsiasi database. `IWorkScopeSource` e `WorkScope`
  (`Tasselli.Application.Scoping`) sono l'unica porta di scope condivisa da
  ricerca e uso.
- `MapTasselliSearch` nel nuovo pacchetto `Tasselli.Search.AspNetCore`
  (RFC 0007): `POST {prefix}` con `{ query, limit? }`, un limite del corpo
  derivato da `MaximumQueryLength`, `no-store`, e `Search.InvalidInput` (400),
  `Search.Forbidden` (403) e `Search.Unavailable` (503, il nuovo
  `SearchUnavailableError`). La policy di rate limit è obbligatoria e deve
  essere partizionata per sessione o soggetto.
- Le route di ricerca e di uso rispondono 403 (`Search.Forbidden`,
  `Usage.Forbidden`) a una sessione con restrizioni anche sotto un gruppo
  dell'host con `AllowRestrictedSession()`, e `UsageCallers.From` e
  `SearchCallers.From` restituiscono null per una di esse (RFC 0007).
- `SearchKeys.IsText` rifiuta anche U+061C, U+200E e U+200F, quindi un
  risultato di ricerca o un elemento d'uso il cui titolo o sottotitolo ne
  contiene uno viene scartato, come già uno con un altro controllo
  bidirezionale (RFC 0007).
- Memoria d'uso (RFC 0007): `AddTasselliUsage`, `AddTasselliUsageStore<TContext>`
  (o `AddTasselliUsageMemoryStore` per una sola istanza, senza partecipante di
  cancellazione) e `IUsageItemResolver` conservano una riga aggregata per
  persona, scope ed elemento con un punteggio frecency, senza titoli e senza
  registro di eventi. Ogni lettura ricontrolla ogni elemento con il resolver e
  fallisce in chiusura, e lo stesso vale per una risoluzione con un elenco da
  dimenticare null. Le righe scadono dopo 90 giorni, la persona può
  dimenticarle o disattivare la funzione, e le sessioni di impersonificazione
  non scrivono e non leggono nulla; `GET {prefix}/settings` risponde 409
  `Impersonation.ActorRefused` in una sessione di impersonificazione, come una
  modifica delle impostazioni. `UsageEntryConfiguration` e
  `UsageOptOutConfiguration` mappano `usage_entries` e `usage_opt_outs`; le
  voci hanno chiave su `ItemKey`, lo SHA-256 esadecimale minuscolo dell'id
  dell'elemento, così id che differiscono solo per le maiuscole restano
  distinti su ogni database, e il taglio al limite non scende mai sotto il
  limite con scritture concorrenti. L'host genera la propria migrazione.
  `AddTasselliUsageStore<TContext>` registra anche lo stage d'uso della
  cancellazione del soggetto, che elimina le righe della persona allo stage
  `Product` e chiede una riesecuzione dopo `ErasureRerunAfter` (2 minuti);
  `AddTasselliUsageErasure<TContext>` resta e, chiamato anche lui, non cambia
  nulla. `IUsageStore.RemoveTenantAsync` percorre i soggetti del tenant con un
  cursore e `RemoveItemAsync` elimina un elemento da ogni memoria di un
  tenant, per la rimozione di un tenant e la cancellazione del record di una
  terza persona. `MapTasselliUsage` serve
  `events`, `frequent`, `recent`, `forget` e `settings`; `UsageCallers.From`
  costruisce il chiamante con il flag di impersonificazione. Nuovo
  `UsageUnavailableError` (503).
- Nuovi meter `Tasselli.Search` e `Tasselli.Usage` e activity source
  `Tasselli.Search`, aggiunti ai nomi di telemetria di Tasselli;
  `tasselli.usage.refusals` conta ogni rifiuto una sola volta con il motivo
  `invalid`, `forbidden`, `impersonated` o `unavailable` (RFC 0007).
- Documentazione: la guida a ricerca e memoria d'uso, e le sue righe nelle
  guide alla cancellazione del soggetto e all'osservabilità (RFC 0007).
- Webhook in uscita (RFC 0013), spenti per impostazione predefinita:
  `AddTasselliWebhooks`, `AddTasselliWebhookStore<TContext>` e
  `MapTasselliWebhooks` nei nuovi pacchetti `Tasselli.Webhooks`,
  `Tasselli.Webhooks.EntityFrameworkCore` (che dipende da
  `Tasselli.Auditing.EntityFrameworkCore`) e `Tasselli.Webhooks.AspNetCore`.
  Un host dichiara i tipi di evento e pubblica dentro la propria transazione
  (`IWebhookWriter`, `IWebhookPublisher`); il dispatcher distribuisce ogni
  messaggio alle sottoscrizioni dello scope e lo consegna tramite il client
  protetto, firmato nel layout Standard Webhooks e senza header di trace
  context, con ogni risposta non 2xx ritentata fino a 72 ore con backoff a
  jitter uniforme, una pausa salvata per sottoscrizione, limiti di consegne in
  corso per scope e sottoscrizione e rotazione tra gli scope. Un passaggio
  prende solo quanto consentono gli slot di invio liberi del suo database
  (`Parallelism`) e non aspetta gli invii che avvia, quindi l'endpoint lento
  di un tenant occupa solo i propri slot e mai la presa successiva; uno slot
  che si libera va prima agli scope con meno consegne in corso. Un nodo invia
  al massimo `DatabaseParallelism` per `Parallelism` consegne alla volta sui
  suoi database, e un database rifiutato per quel limite viene risvegliato
  quando si libera uno slot; un database i cui invii terminano viene ripassato
  quando è libera almeno metà di `Parallelism`, quindi gli slot liberati sono
  presi insieme. `BatchSize` limita gli scope che una presa legge e le righe
  che prende; gli slot liberi di solito ne prendono meno. Il mittente
  tiene fino a 256 connessioni per host (il default del client protetto è 4),
  quindi i tenant i cui endpoint condividono un host non si mettono in coda
  l'uno dietro l'altro entro il timeout. Una riga che fallisce non blocca mai
  le altre. Una consegna il cui payload, o
  ogni segreto attivo, non si può aprire termina `Failed` con il motivo
  `Unreadable`. `modelBuilder.ApplyTasselliWebhooks(schema?)` mappa le sei
  tabelle `webhook_subscriptions`, `webhook_secrets`, `webhook_messages`,
  `webhook_message_subjects`, `webhook_deliveries` e `webhook_attempts`;
  i messaggi sono univoci su `SourceKeyHash`, lo SHA-256 esadecimale minuscolo
  della chiave di origine, quindi chiavi che differiscono solo per maiuscole e
  minuscole restano distinte su ogni database. Applicalo e genera la tua
  migrazione, Tasselli non ne fornisce. Un host che
  non lo registra non vede nessun cambiamento.
- Gestione dei webhook (RFC 0013): `IWebhookSubscriptions` crea, modifica,
  abilita, disabilita ed elimina le sottoscrizioni, mostra ogni segreto di firma
  una sola volta e lo conserva sigillato, ruota e fa scadere i segreti, mette in
  coda un messaggio di test, pagina il log delle consegne, riconsegna e recupera
  le consegne fallite o mancanti da una data. Un cambio di URL termina ciò che
  era indirizzato al vecchio URL e azzera la pausa, il conteggio dei fallimenti
  e la serie di 410; il recupero oltre il cambio è un'operazione separata. Il
  recupero fa commit in batch di 500 messaggi, ciascuno con la propria voce di
  audit, fino a 10.000 messaggi per chiamata; una chiamata che si ferma a metà
  conserva i batch già confermati e la chiamata successiva riprende da lì.
  `WebhookSubscriptionRequest` e `WebhookDestination` stampano un `ToString`
  oscurato, perché il loro URL può contenere il token di un tenant.
- Limiti della gestione dei webhook (RFC 0013): un messaggio di test aspetta
  la fine della pausa della sottoscrizione come ogni consegna ed è rifiutato
  con `Webhooks.TestPending` finché un altro è in attesa o meno di un minuto
  dopo l'ultimo; le richieste di test concorrenti sono serializzate sulla
  riga della sottoscrizione. Una creazione conta e inserisce in un'unica
  transazione serializable, quindi creazioni concorrenti non superano mai
  `MaximumSubscriptionsPerScope`; una creazione che continua a perdere
  contro altre concorrenti risponde `Webhooks.Conflict`. La riconsegna è
  rifiutata con `Webhooks.NotRedeliverable` quando la sottoscrizione non
  seleziona più il tipo del messaggio o lo scope non può più vederlo. La
  descrizione di una sottoscrizione rifiuta i caratteri di formato (Cf),
  come override e isolate bidirezionali, con `Webhooks.Invalid`; questo
  include U+200D, quindi anche le emoji unite da un zero-width joiner sono
  rifiutate in una descrizione (il BFF del Kit le rifiuta già).
- `MapTasselliWebhooks` (RFC 0013) mappa le route dei tenant con la policy di
  autorizzazione dell'host e `IWebhookAccess`; il gruppo `Changes` contiene le
  route che possono mandare dati in un posto nuovo, per la conferma dell'host.
  Un corpo, un cursore, un filtro o una sovrapposizione malformati rispondono
  `Webhooks.Invalid` (400). Anche un corpo con una proprietà ripetuta è
  malformato. Sono inclusi voci di audit, i segnali di rilevamento
  `tasselli.webhook.address-refused` e `tasselli.webhook.url-refused`, il cui
  dettaglio riporta l'id della sottoscrizione quando c'è, e un meter
  `Tasselli.Webhooks`, aggiunto ai nomi di telemetria di Tasselli.
- Conferma RFC 0001 sulle modifiche dei webhook (RFC 0013): `WebhookRoutes`
  espone anche `Create`, `Update`, `RotateSecret` e `RecoverAcrossUrlChange`,
  così ognuna prende il proprio nome di azione; un solo nome sul gruppo
  `Changes` è rifiutato dal controllo dei nomi unici. Quegli handler prendono
  per primo `WebhookWriteInput`, che `Describe` lega (scope e corpo così come
  inviati) e il cui `ResolveAsync` ripete i controlli di scope e accesso delle
  route, e spendono il ticket dopo i propri controlli e prima dell'effetto. Lo
  spendono attraverso il nuovo `ITasselliActionTicketFeature` in
  `Tasselli.Kernel.AspNetCore`, che il filtro di conferma imposta, così il
  pacchetto dei webhook non riferisce i pacchetti di autenticazione. Un rifiuto
  del servizio dopo il consumo spende comunque il ticket: il client avvia una
  nuova conferma e non lo invia mai più. Una route
  senza azione non cambia; `RequireTasselliAssurance` su `Changes` resta
  l'alternativa per tutto il gruppo.
- La cancellazione del soggetto (RFC 0013) elimina i messaggi che nominano il
  soggetto in `SubjectKeys`, con le loro consegne e i loro tentativi, in ogni
  database del router (partecipante `tasselli.webhooks`), e oscura gli autori
  delle sottoscrizioni.
- Documentazione: la guida ai webhook in uscita, e le sue righe nelle guide
  alla cancellazione del soggetto, all'osservabilità e al rilevamento delle
  intrusioni (RFC 0013).
- Documentazione: la guida ai webhook in uscita dice che l'estratto della
  risposta è un canale di lettura verso la destinazione, visibile a chiunque
  gestisca lo scope; le guide al client HTTP protetto e ai webhook in uscita
  dicono che `AllowPrivate` può aprire un indirizzo di metadati del cloud e
  consigliano di vietare `fd00:ec2::254/128` e `100.100.100.200/32` in
  `DeniedNetworks`.
- `GuardedHttpOptions.DeniedNetworks` (reti CIDR, `System.Net.IPNetwork`) e
  `GuardedHttpOptions.DenyAddress` rifiutano altri indirizzi oltre alla regola
  degli indirizzi, come l'indirizzo pubblico di uscita dell'host. Sono
  controllati dove lo è la regola, su un host IP letterale e su ogni indirizzo
  risolto alla connessione, quindi una seconda risoluzione non può aggirarli, e
  un indirizzo vietato è rifiutato come uno non pubblico (`Url` o
  `NonPublicAddress`). Gli indirizzi mappati su IPv4 sono letti come IPv4, una
  callback che lancia un'eccezione rifiuta, e i divieti non ammettono mai un
  indirizzo che la regola rifiuta. `Create` rifiuta un elenco predefinito non
  inizializzato, una voce di default o `0.0.0.0/0`, che le è uguale, e un
  prefisso IPv4 mappato. `WebhookOptions` ha le stesse due
  opzioni, applicate al controllo dell'URL alla creazione e al cambio e a ogni
  consegna. Gli host che non impostano nessuna delle due non vedono cambiamenti.
- `ObservabilityOptions.RedactOutboundHttpDestinations`, disattivata per
  impostazione predefinita, toglie la destinazione dalla telemetria HttpClient
  in uscita: `server.address`, `server.port`, `network.peer.address` e
  `network.peer.port` dagli span client di `System.Net.Http`, il messaggio e lo
  stack trace dell'evento di eccezione di una richiesta fallita (resta
  `exception.type`), ogni tag delle metriche di `System.Net.Http` fuori da una
  lista fissa di tag consentiti, e le metriche di `System.Net.NameResolution`.
  `KeepOutboundHttpMetricTags` aggiunge chiavi a quella lista, come i tag
  aggiunti con l'arricchimento delle metriche di HttpClient, e la registrazione
  vi rifiuta una chiave di destinazione.
  Consigliata per gli host che chiamano URL scelti da tenant o clienti, come i
  webhook in uscita; vedi la guida all'osservabilità.
- Breaking: le metriche i cui tag vengono tolti dalle view di Tasselli
  (`System.Net.Http` e `System.Net.NameResolution` con
  `RedactOutboundHttpDestinations`, i meter dei driver di database e il meter
  dell'SDK MCP) sono esportate, con l'esportazione OTLP delle metriche accesa,
  da un secondo meter provider con gli exemplar spenti, perché un exemplar
  porta come attributi filtrati i tag che una view toglie, come
  `server.address`. Ha le view di Tasselli e l'intervallo di esportazione e
  legge endpoint, protocollo e header OTLP e gli attributi della resource
  dall'ambiente o dalla configurazione. Le view dell'host, le opzioni
  dell'exporter impostate nel codice o in DI (`ConfigureOtlpExporter`,
  `services.Configure<OtlpExporterOptions>`) e i resource detector raggiungono
  solo il provider principale, quindi gli header di autenticazione OTLP
  impostati in DI non vengono inviati con le sue esportazioni. Viene svuotato e
  rilasciato quando l'host rilascia il provider principale; `ForceFlush` sul
  provider principale non lo raggiunge. Intanto il provider principale scarta
  quei meter: un reader o un exporter che un host vi aggiunge non li riceve
  più, e un'iscrizione dell'host a essi lì non viene esportata una seconda
  volta. Con l'esportazione OTLP delle metriche spenta il secondo provider non
  esiste, Tasselli non si iscrive a quei meter e un'iscrizione dell'host è
  filtrata dalle view. Ogni altra metrica segue `OTEL_METRICS_EXEMPLAR_FILTER`
  o il `SetExemplarFilter` dell'host, come prima. La guida all'osservabilità
  elenca l'iscrizione dell'host a uno di quei meter con l'esportazione spenta,
  una view solo sui bucket di uno strumento di `System.Net.Http`, le chiavi di
  `KeepOutboundHttpMetricTags` che portano l'host con un altro nome e chi si
  iscrive a `DiagnosticListener` tra i casi in cui la rimozione non protegge.
- Verifica dei webhook in ingresso (RFC 0014), disattivata per impostazione
  predefinita. `WebhookScheme` contiene `Standard`, verificato con
  `StandardWebhookSigner.Verify`, e `Hmac`, il formato proprio di un provider
  impostato su `HmacWebhookScheme`: il layout `Separate` o `Combined`
  (`t=...,v1=...`), esadecimale o base64, HMAC-SHA256 o HMAC-SHA512 (SHA-1 non
  è offerto) e il contenuto firmato `Body`, `TimestampDotBody` o
  `IdDotTimestampDotBody`. Il MAC di ogni chiave viene confrontato in tempo
  costante con ogni candidata prima di giudicare il timestamp; i timestamp sono
  solo cifre, e `Combined` legge al massimo 16 coppie. `WebhookReceiverKeys`
  porta le chiavi e la partizione delle receipt di una richiesta e non scrive
  nessuna chiave in `ToString()`. `WebhookReceiverOptions` in
  `Tasselli.Webhooks.AspNetCore` (`Secrets` o `SecretsAsync`, `Tolerance`,
  `ReplayWindow`, `ProcessingLease`, `MaximumBodyBytes`) viene validato
  all'avvio, che rifiuta un timestamp o un id che il formato non firma.
  Documentazione: la guida alla ricezione dei webhook (RFC 0014).
- `AddTasselliWebhookReceiver(name, configure)` e
  `RequireWebhookSignature(name)` verificano le richieste di un
  endpoint prima che legga i suoi parametri: 413 con una lunghezza dichiarata
  oltre `MaximumBodyBytes` e con un body letto oltre il limite, poi un'unica
  risposta, 401 `Webhooks.InvalidSignature` senza dettagli, per chiavi
  sconosciute e ogni errore di firma. Il model binding legge i byte
  verificati. Ogni messaggio viene eseguito una volta per receiver, partizione
  e id (lo SHA-256 del body per uno schema senza id): un duplicato elaborato
  risponde 200 senza l'handler, un lease attivo 409 `Webhooks.InProgress` con
  `Retry-After: 5`, e un errore dello store 503 senza l'handler. Un 2xx segna
  la receipt come elaborata per `ReplayWindow`; un'eccezione o un altro status
  la elimina, ed entrambe le operazioni sono condizionate dal token del lease.
  L'handler trova il messaggio in `IWebhookReceiptFeature`. Senza il receiver
  dichiarato o uno store delle receipt, gli endpoint falliscono quando vengono
  costruiti la prima volta, di solito alla prima richiesta (RFC 0014).
- Store delle receipt: `AddTasselliWebhookReceipts<TContext>()`
  sulla `IDbContextFactory<TContext>` dell'host, senza il router dei tenant,
  con una pulizia oraria in pagine da 1.000, e
  `AddTasselliWebhookMemoryReceipts()` solo per Development.
  `modelBuilder.ApplyTasselliWebhookReceipts(schema?)` mappa
  `webhook_receipts`, con chiave lo SHA-256 esadecimale minuscolo di receiver,
  partizione e id, così gli id che differiscono solo per maiuscole e minuscole
  restano separati su ogni database; `ApplyTasselliWebhooks` non la mappa.
  Applicala e genera la tua migrazione, Tasselli non ne fornisce nessuna.
  `IWebhookReceiptStore`, `WebhookReceiptKey` e `WebhookReceiptClaim`
  permettono a un host di usare un proprio store (RFC 0014).
- Regole di rilevamento `tasselli.webhook.receiver.signature-invalid` e
  `tasselli.webhook.receiver.stale` (Low), e il contatore
  `tasselli.webhooks.receiver.requests{outcome}` sul meter
  `Tasselli.Webhooks`, i cui tag non portano partizione, id o indirizzo
  (RFC 0014).
- Documentazione: le sezioni su replay, lease e store della guida alla
  ricezione dei webhook, e le sue righe nella guida al rilevamento delle
  intrusioni e nelle regole di persistenza (RFC 0014).
- Il receiver dei webhook in ingresso legge il body, fino a
  `MaximumBodyBytes`, prima di chiamare `SecretsAsync`, quindi un body troppo
  grande risponde 413 sia per una partizione nota sia per una sconosciuta e lo
  status non dice più se una partizione esiste. Un tenant sconosciuto ora
  costa una lettura del body fino al limite (RFC 0014).
- Una partizione fuori dalla sua grammatica restituita da `SecretsAsync`, come
  un valore grezzo della route con uno spazio finale, risponde lo stesso 401
  delle chiavi sconosciute ed è contata `unknown-keys`, invece di un 500 con
  un'eccezione nei log a ogni richiesta (RFC 0014).
- La regola `tasselli.webhook.receiver.stale` è tenuta a parte dalle chiavi
  per origine di `signature-invalid`, quindi richieste contraffatte da molte
  reti non possono più riempire la mappa da 4.096 chiavi e silenziarla
  (RFC 0014).
- L'avvio rifiuta una `ReplayWindow` inferiore al doppio di `Tolerance` più
  1 minuto, e una voce di `Secrets` statici di uno schema HMAC inferiore a
  24 byte UTF-8 (RFC 0014).
- Documentazione: la partizione di un webhook è l'id canonico restituito dalla
  ricerca, mai il valore grezzo della route, con un insieme di chiavi per
  partizione, e l'handler controlla il tenant del payload rispetto a
  `receipt.Partition`; la deduplicazione lato host usa come chiave la
  partizione e l'id insieme; le receipt per partizione si limitano con un
  limiter nell'handler (RFC 0014).
- Breaking: `AddTasselliObservability` rifiuta anche un `OtlpEndpoint` e un
  valore di `OTEL_EXPORTER_OTLP_ENDPOINT` o
  `OTEL_EXPORTER_OTLP_<SIGNAL>_ENDPOINT` con informazioni utente, una query o un
  frammento, anche un `?` o un `#` vuoto, così una credenziale non può viaggiare
  nell'endpoint e il percorso del segnale resta intatto. Un valore simile ora
  ferma l'avvio con la `ArgumentException` già esistente; invia le credenziali
  con `OTEL_EXPORTER_OTLP_HEADERS` (#34).
- `GuardedHttpOptions.AllowSingleLabelNames`, spento per impostazione
  predefinita, accetta un nome host a etichetta singola come il nome di un
  servizio in un container o in staging. `Create` lo rifiuta senza
  `PrivateNetwork = AllowPrivate`; `localhost`, `local` e `internal` restano
  rifiutati, e ogni indirizzo risolto passa comunque la regola degli indirizzi
  e i divieti alla connessione. I webhook non lo espongono (#39).
- `ApiKeyAuthenticationOptions.AdmitAsync`, null per impostazione predefinita,
  viene eseguito dopo che una chiave corrisponde (tramite lo snapshot,
  `Validator` o `Keys`) con la richiesta, il principal e il token di
  annullamento della richiesta, e può rifiutare la richiesta, per i prodotti
  che ricontrollano il client o la credenziale a ogni richiesta. `false` o
  un'eccezione falliscono come una chiave sconosciuta, con lo stesso 401, e di
  un'eccezione viene registrato solo il tipo. Documentazione: la sezione sulle
  chiavi API della guida alla sicurezza delle richieste (#35).
- `ConditionalRequests.CheckIfMatch` in `Tasselli.Kernel.AspNetCore`
  confronta l'intestazione `If-Match` di una scrittura con l'ETag corrente
  della risorsa (RFC 9110): `*` corrisponde a qualsiasi risorsa esistente, i
  tag si confrontano in modo forte quindi un tag debole non corrisponde mai,
  un'intestazione mancante risponde 428 quando è richiesta e nessuna
  corrispondenza 412. `SetEntityTag` scrive l'ETag forte. Nuovi
  `PreconditionRequiredError` (`Precondition.Required`, 428) e
  `PreconditionFailedError` (`Precondition.Failed`, 412) nell'envelope di
  errore di Tasselli. Gli endpoint che non lo chiamano non vedono nessun
  cambiamento (#30).
- Documentazione: la guida alle scritture condizionali (#30).
- `ChangeFeedPage<T>` in `Tasselli.Kernel.Common.Pagination` per i feed di
  modifiche: `NextCursor` è sempre presente, `HasMore` è true solo quando la
  finestra conteneva la riga aggiuntiva, e una pagina corta o vuota continua
  dal `headCursor` passato dal chiamante, quindi anche una pagina vuota
  avanza. `CursorPage<T>` resta invariato (#37).
- Documentazione: la sezione sui feed di modifiche della guida alla
  paginazione, e la sua copia in italiano (#37).
- Zone di rete per tenant: un id di tenant con un carattere di controllo, un
  separatore di riga o di paragrafo (U+2028, U+2029) o un carattere di formato
  (Cf, come un controllo bidirezionale, uno spazio a larghezza zero o un
  carattere tag) ora viene rifiutato come ogni id non valido, quindi non può
  più falsificare o nascondere una voce in un log testuale. Le scritture lo
  rifiutano con `Authentication.InvalidAccessRule`, e le letture non
  restituiscono alcuno snapshot, quindi i punti di zona del tenant falliscono
  in modo chiuso con 503.
- La conferma delle azioni confronta la frase digitata senza gli embedding,
  gli override e gli isolate bidirezionali (da U+202A a U+202E, da U+2066 a
  U+2069) su entrambi i lati, come la mostra il Kit. Una frase del resolver,
  come un nome visualizzato con un override da destra a sinistra, veniva
  mostrata riordinata e non si poteva digitare; le lettere e il loro ordine
  devono comunque coincidere.
- Nota di aggiornamento: `Tasselli.Webhooks` usa membri interni di
  `Tasselli.Kernel`, `Tasselli.Webhooks.AspNetCore` usa membri interni di
  `Tasselli.Webhooks`, e `Tasselli.Webhooks.EntityFrameworkCore` e
  `Tasselli.Search.AspNetCore` usano membri interni di `Tasselli.Application`.
  Tienili, insieme a `Tasselli.Webhooks.AspNetCore` e a ogni altro pacchetto
  Tasselli, sulla stessa versione: un insieme misto può fallire a runtime per
  un membro mancante.
- Nota di aggiornamento: prima di aggiornare, quando sei ancora sulla release
  precedente, cerca gli id di tenant con questi caratteri in
  `authentication_network_zones` e `authentication_access_rules`, elimina le
  loro zone e regole con `DeleteZoneAsync` e `DeleteRuleAsync` dello store
  delle policy di accesso (o con le route che li chiamano), che registra la
  modifica nell'audit, e rimettile sotto l'id reale del tenant. Dopo
  l'aggiornamento i metodi dello store che scrivono o eliminano zone e regole
  di un tenant rifiutano l'id, quindi quelle righe non si possono più
  modificare o rimuovere tramite Tasselli.
- Nota di aggiornamento: con l'esportazione OTLP delle metriche accesa, un
  reader che aggiungi al meter provider principale, come Prometheus, non riceve
  più `System.Net.Http` e `System.Net.NameResolution` (con
  `RedactOutboundHttpDestinations`), i meter dei driver di database né il meter
  dell'SDK MCP, e una tua iscrizione a essi sul provider principale viene
  scartata, a meno che una tua view corrisponda anche allo strumento (come i
  bucket dell'istogramma di `http.client.request.duration`), che crea comunque
  lì un suo stream con tutti i tag; rimuovi quella view o togline i bucket.
  Imposta gli header di autenticazione OTLP nell'ambiente o nella configurazione
  (`OTEL_EXPORTER_OTLP_HEADERS`), non nel codice o in DI, così anche le
  esportazioni di quei meter li portano.

## 0.36.0 (2026-12-19)

- Conservazione e revoca dei token dei provider (RFC 0009), spente per
  impostazione predefinita. `OidcProvider.TokenRetention` e
  `ExternalProviderDriver.TokenRetention` (`None`, `Revocation`, `ApiAccess`)
  passano i token di refresh e di accesso del provider agli
  `IProviderTokenSink` registrati dopo un login o un collegamento completato,
  mai in una riautenticazione. Tasselli non conserva nulla, a meno che non
  sia registrato lo store dei grant qui sotto, e i token non arrivano mai nel ticket, in un cookie, in un log o in una metrica. `ProviderTokens` li espone solo tramite
  `RevealRefreshToken()` e `RevealAccessToken()`, quindi serializzarlo o destrutturarlo
  in un log non scrive alcun token. Ogni sink gira con un proprio budget di 10 secondi,
  non sulla cancellazione della richiesta, così un client che si disconnette dopo il
  login non perde il grant. Un secondo `ProviderTokenSubject.Set` diverso nella stessa
  richiesta lancia un'eccezione e lascia i token senza soggetto; nel percorso di
  identità di Tasselli il conflitto viene registrato nel log e il login si completa. Una
  completion del prodotto indica il soggetto locale con
  `ProviderTokenSubject`. Un provider Google con conservazione chiede
  `access_type=offline`; `OidcProvider.ForceRefreshToken` aggiunge
  `prompt=consent`. L'avvio fallisce quando un provider conserva i token e
  nessun sink è registrato.
- `IProviderTokenRevocation`, registrato da `AddTasselliOidc` e
  `AddTasselliExternalProviders`, revoca un token conservato e risponde
  `Revoked`, `AlreadyInvalid`, `Unsupported`, `Rejected` o `Unavailable`.
  Apple e Google usano endpoint RFC 7009 fissati, Microsoft risponde
  `Unsupported`, i driver runtime usano un endpoint di revoca che elencano
  (`RevocationEndpoints`, `RevocationOrigins`, `RevocationAuthentication`,
  con il nuovo `ExternalClientAuthentication.None`), e ogni provider può
  usare un `IProviderTokenRevocationAdapter` registrato per chiave. Apple
  risponde 200 anche per un token inviato con il client id sbagliato, quindi
  il client id conservato deve essere quello che lo ha emesso.
- Login nativo con Apple e Google: `OidcNativeTokenExchange.AuthorizationCode`
  e `OidcNativeClient.CodeRedemptionClientId` permettono a Tasselli di
  scambiare il codice di autorizzazione dell'app dopo che il login è
  completato, validare l'ID token restituito rispetto al login (stesso
  issuer e soggetto; nonce obbligatorio per Apple, verificato se presente
  per Google) e passarne i token ai sink. Uno scambio fallito non fa mai
  fallire il login. Lo scambio ha un proprio budget di 10 secondi e si
  completa anche se l'app si disconnette; vengono chiamati solo gli endpoint token
  fissati di Apple e Google. Un codice Google si scambia con il client id web e il
  suo secret esistente, senza `redirect_uri`; con la conservazione
  `Revocation`, il codice di un utente che ritorna senza refresh token conta
  `no-token`. L'avvio rifiuta `CodeRedemptionClientId` per Microsoft, e per
  Google quando non è il `ClientId` del provider.
- `IOidcClientSecretSource.GetAsync(providerId, oauthClientId, ct)` e
  `OidcClientSecretOptions.ClientSecretsByClient` forniscono il secret di un
  client diverso da `OidcProvider.ClientId`, come un bundle id Apple. Il
  membro predefinito lancia `NotSupportedException`.
- Regole di rilevamento `tasselli.provider-token.revocation-rejected` (Medium)
  e `tasselli.provider-token.subject-mismatch` (High); contatori
  `tasselli.provider_tokens.captures` e `tasselli.provider_tokens.revocations`
  sul meter `Tasselli.Authentication`.
- Store dei grant dei provider (RFC 0009, seconda fase), un secondo opt-in:
  `AddTasselliProviderGrantStore<TContext>` conserva il refresh token (o un
  access token che non scade) di ogni login e collegamento completato nella
  nuova tabella `provider_grants`, una riga per account e client id OAuth,
  cifrata con l'`ISecretProtector` dell'host e associata al soggetto locale.
  Applica `ProviderGrantConfiguration` e genera la tua migrazione; Tasselli non
  ne fornisce. È un `IProviderTokenSink` e registra il partecipante alla
  cancellazione `tasselli.provider-grants`, che revoca ed elimina i grant del
  soggetto: un provider che rifiuta o non è raggiungibile lascia una
  cancellazione `Partial` con `RerunAfter`, da rieseguire con lo stesso
  `ErasureId`, a meno che `DeleteUnrevokedOnErasure` elimini la riga come
  abbandonata. La route di scollegamento mette in coda la revoca, e un pruner in
  hosting registrato da `AddTasselliIdentity` la ritenta con backoff fino a
  `MaximumUnlinkAttempts` e revoca i grant di Login che restano non associati per
  `UnboundLifetime`. Un completamento di Link deve chiamare
  `ProviderTokenSubject.Set`, altrimenti i suoi token non vengono conservati.
  Novità: `IProviderGrantStore`, `ProviderGrantStoreOptions`,
  `SecurityEvent.ProviderId` (impostato su `LoginProviderUnlinked`), i codici di
  audit `Authentication.ProviderGrantStored`, `.ProviderGrantRevoked`,
  `.ProviderGrantRevocationFailed` e `.ProviderGrantAbandoned`, il segnale
  `tasselli.provider-token.abandoned` (Medium) e i contatori
  `tasselli.provider_grants.pending` e `tasselli.provider_grants.unbound_link`.
  `provider_grants` contiene anche una riga chiave per authority, la chiave HMAC
  della ricerca dell'account cifrata con `ISecretProtector`; non cancellarla.
  Finché restano righe di grant e la riga chiave manca o non si legge, lo store
  non crea una nuova chiave e fallisce in modo chiuso: un login non conserva
  nulla, il pruner non tocca righe e una cancellazione mantiene ogni riga con
  `RerunAfter`; ripristina la riga chiave da un backup.
  `ProviderGrantRecord.Version` è un token di concorrenza che avanza a ogni
  login, sostituzione, associazione e messa in coda per la revoca, quindi
  scritture concorrenti sullo stesso grant non si sovrascrivono;
  `ReplaceAsync` rilegge una riga modificata nel frattempo e lancia
  `DbUpdateConcurrencyException` dopo cinque conflitti di seguito.
  Quando l'identità di Tasselli accede con un provider esterno, l'avvio fallisce se
  `UnboundLifetime` non supera di almeno cinque minuti
  `TasselliIdentityOptions.OidcRegistrationLifetime`. Un'associazione che passa una
  riga a un soggetto scrive `Authentication.ProviderGrantStored` per quel soggetto.
  `DeleteUnrevokedOnErasure` non elimina le righe mantenute finché la riga chiave non si
  legge. Gli errori per una riga chiave illeggibile finiscono nel log una volta l'ora,
  quelli per righe illeggibili una volta per provider e ora, e un login i cui token non
  si possono conservare per questo motivo registra un avviso.
  Un host che non la chiama non vede alcun cambiamento.
- Fattore recente per le modifiche dell'account (RFC 0010), spento per
  impostazione predefinita. `TasselliIdentityOptions.AccountChange`
  (`TasselliAccountChangeOptions`: `Mode`, `RemovalLevel`, `MaximumAge`,
  `RecentFactorCooldown`, `SignalAfter`), e `MfaPolicy.AccountChange` per soggetto o
  tenant. In `AccountChangeMode.FreshFactor` un cambio di password, la registrazione
  o la rimozione di un fattore e nuovi codici di recupero di un soggetto con un
  fattore richiedono una prova di modifica dell'account: una verifica rafforzata
  avviata con `purpose: "accountChange"` su `/step-up/totp`, `/step-up/passkey` o
  `/step-up/device-key`, inviata nell'header di verifica rafforzata e consumata da
  quell'unica modifica, entro `MaximumAge` (5 minuti, mai più di `StepUpMaximumAge`).
  La sessione, una finestra di elevazione e una sessione ricordata non contano mai, e
  l'avvio di una registrazione registra la prova per il suo completamento. Con
  `AccountChangeRemovalLevel.MatchRemoved`, il valore predefinito, rimuovere una
  passkey con verifica dell'utente richiede la prova di una passkey. Una modifica
  rifiutata risponde 401 `Authentication.AccountChangeProofRequired`
  (`AccountChangeProofRequiredError`, con `level` e `methods`). Ogni altro
  consumatore (`AcceptTasselliStepUp`, `RequireTasselliAssurance`, `/elevate`, la
  verifica delle azioni e il punto di verifica rafforzata dell'accesso) rifiuta una
  prova di modifica dell'account senza consumarla con 400
  `Authentication.InvalidProof`, e le route di modifica dell'account rifiutano allo
  stesso modo una prova senza lo scopo. `POST /password` legge l'header di verifica
  rafforzata solo in questa modalità. `/reauthentication/password` e le route di
  completamento della riautenticazione esterna accettano lo stesso `purpose` ed
  emettono una prova di modifica dell'account Primary; per un soggetto in modalità
  `Session` il membro è 400 `Authentication.InvalidInput`, come prima. Una sessione
  `PasswordChangeRequired` può usare le route di verifica rafforzata solo per questo
  scopo: quando `RepairKinds` ammette quel tipo e `SetupKinds` non è vuota, lo schema
  di sessione la lascia arrivare a quelle route solo per un soggetto `FreshFactor`, e il
  loro filtro risponde a ogni altro uso con lo stesso envelope 403
  `Authentication.SessionRestricted`, prima del corpo o di una regola di accesso; per
  ogni altro soggetto lo schema la rifiuta come prima, e i tipi dichiarati dalle route
  non cambiano. `/state` acquisisce `accountChange: {mode,
  removalLevel, maximumAgeSeconds}` in questa modalità. Uno
  `StrongAuthenticationService` che l'host risolve da sé applica la modalità qualunque
  sia la sua autorità: `AddTasselliIdentityPolicy` ora registra
  `AuthenticationActorScope` con le regole di modifica dell'account, sostituendo una
  registrazione precedente; uno scope dell'host registrato dopo `AddTasselliIdentity`
  perde le regole, e allora l'avvio fallisce quando le opzioni dell'host dicono
  `FreshFactor` e l'autorità non è `TasselliHttpAuthenticationAuthority`. Una sessione
  Recovery entrata prima dell'emissione dei codici di recupero attuali non rimuove
  alcun fattore (403 `Authentication.SessionRestricted`), e la rimozione dell'ultimo
  fattore cancella la provenienza dei codici insieme a loro.
- Periodo di attesa dei fattori recenti (RFC 0010): per `RecentFactorCooldown` (24
  ore; da 1 ora a 7 giorni, oppure Zero per disattivarlo) la prova di un fattore
  registrato tramite una prova più debole non può rimuovere un fattore più forte. Una
  catena di registrazioni mantiene il livello e l'inizio del primo anello, e i nuovi
  codici di recupero portano la provenienza della prova che li ha emessi; la
  rimozione risponde 409 `Authentication.RecentFactorCooldown`
  (`RecentFactorCooldownError`, con `availableAt`). Nuovi: `EnrollmentAssurance` e
  `CooldownStartsAt` su `TotpCredential`, `PasskeyCredential` e `DeviceKeyCredential`;
  `AuthenticationAccount.RecoveryIssuedAt`, `RecoveryIssueAssurance` e
  `RecoveryCooldownStartsAt`; `AuthenticationCompletion.AccountChange` e `FactorId`;
  `AuthenticationChallenge.AccountChange`; `ChallengeStepUp.AccountChange` e
  `FactorId`. Il riscatto di una prova di modifica dell'account scrive il codice di
  audit `Authentication.AccountChangeProofTotp`, `...Passkey`, `...DeviceKey`,
  `...Primary` o `...Recovery`; il segnale `tasselli.account-change.refused` (Low, una
  volta per soggetto e ora) segnala una modifica senza alcuna prova quando
  `SignalAfter` è raggiunto; il contatore
  `tasselli.account_change.checks{operation,outcome}` è sul meter
  `Tasselli.Authentication`.
- Audit trail sotto row-level security forzata (#19), spento per impostazione
  predefinita. `AuditSealerOptions.RequireSealerContextFactory` fa fallire l'avvio
  quando `AddTasselliAuditSealer` non ha ricevuto una `sealerContextFactory`, o ne ha
  ricevuta una che restituisce null, invece di sigillare con la factory
  dell'applicazione e un warning. Un nuovo overload di `AddTasselliAuditSealer`
  accetta una `maintenanceContextFactory` per il conteggio degli orfani e la rimessa
  in coda di `AuditTrailMaintenance<TContext>`, compresa la manutenzione ospitata;
  senza, girano sulla factory dell'applicazione come prima, e sotto una policy per
  tenant contano meno orfani senza alcun errore. La guida dell'audit acquisisce una
  sezione "Row-level security": i principal del sealer, della retention e della
  manutenzione devono vedere ogni chain; uno script PostgreSQL che forza la row-level
  security sulle sei tabelle di audit con una policy per tenant a corrispondenza
  esatta su `ChainId` (e una variante per le classi di retention solo per le
  partizioni di azienda), con il tenant impostato per transazione tramite
  `set_config(..., true)`; come `BeginPartition` e gli scope cross-partition
  incontrano una policy `WITH CHECK`; le policy aperte per ruolo al posto di
  `BYPASSRLS`; e una nota non verificata per SQL Server. I test PostgreSQL di
  Tasselli eseguono lo script, poi scrivono, sigillano, rimettono in coda e ritirano
  con esso. L'overload esistente mantiene la sua firma, quindi non serve
  ricompilare nulla.
- `StandardWebhookSigner` e `WebhookVerification` in `Tasselli.Kernel`
  (namespace `Tasselli.Kernel.Webhooks`) firmano e verificano i messaggi Standard
  Webhooks `v1`: `GenerateSecret` (32 byte), `TryParseSecret` (da 24 a 64 byte,
  l'intervallo della specifica), `Sign`, `SignatureHeader` per da 1 a 3 chiavi, e `Verify`, che confronta il MAC in tempo costante prima di
  giudicare il timestamp, così `OutsideTolerance` indica un messaggio autenticato.
  `Valid`, `MissingHeader`, `Malformed` (un id oltre i 256 caratteri, un timestamp
  che non è fatto di sole cifre, un header oltre 8 KiB o con più di 16 voci),
  `NoMatch` e `OutsideTolerance`; la tolleranza va da 1 secondo a 1 ora, in secondi interi, e una
  chiave vuota lancia `ArgumentException`. Il sink
  webhook del rilevamento ora firma con esso, mantiene la propria regola (almeno 32
  byte, nessun massimo) e invia gli stessi byte di prima. Un host che non lo chiama non vede nessun cambiamento (RFC 0012).
- `GuardedHttpClientFactory.Create(GuardedHttpOptions)` in `Tasselli.Kernel` (namespace
  `Tasselli.Kernel.Net`) crea un `HttpClient` per URL scelti da tenant o clienti.
  Rifiuta ogni indirizzo dei registri IANA a uso speciale, il multicast e l'intervallo
  riservato (`GuardedHttpClientFactory.IsPublicAddress`), per gli IP letterali prima
  della rete e per ogni indirizzo risolto alla connessione, e si connette all'indirizzo
  che ha controllato; un nome con una qualsiasi risposta rifiutata è rifiutato. Non
  segue mai un redirect (un `3xx` viene restituito), non usa mai un proxy, accetta
  `https` sulle porte 443 e 8443 per impostazione predefinita, prova al massimo
  `MaximumCandidates` indirizzi ciascuno con il proprio timeout di connessione, e legge
  al massimo `MaximumResponseBytes` di un corpo (`Truncate` o `Fail`).
  `GuardedDestinations.AllowList` interroga `AllowAsync` per ogni richiesta, e
  `GuardedPrivateNetwork.AllowPrivate` apre solo i blocchi a uso privato, condivisi e
  unique-local. Ogni rifiuto lancia `GuardedDestinationException` con un unico
  messaggio; il suo `Reason` è per i log, mai per un tenant. Un `Send` sincrono lancia
  `NotSupportedException`. Un host che non lo chiama non vede nessun cambiamento
  (RFC 0012).
- Il client OpenID Connect (`ExternalHttpClientFactory`) si connette tramite il nucleo
  di connessione del client protetto, con le stesse eccezioni, messaggi, errori DNS e
  tempi, e `ExternalHttpClientFactory.IsPublicAddress` ora applica
  `GuardedHttpClientFactory.IsPublicAddress`. Un endpoint di provider in
  192.31.196.0/24, 192.52.193.0/24, 192.88.99.0/24, 192.175.48.0/24, 2001::/23 (oltre a
  2001::/32, già rifiutato) o 2620:4f:8000::/48 ora è rifiutato (RFC 0012).
- Corretto: `EfStrongAuthenticationStore.PruneSessionsAsync` elimina anche le
  challenge di autenticazione forte scadute, consumate o no, fino a `batchSize`
  per chiamata, così `authentication_challenges` non cresce più senza limite.
  Gli host che già pianificano `PruneSessionsAsync` non devono cambiare nulla;
  un contesto che non mappa le challenge pulisce solo le sessioni. Un host che
  usa l'autenticazione forte senza sessioni interattive non chiama mai
  `PruneSessionsAsync`, quindi la sua tabella delle challenge continua a
  crescere.
- Corretto: `ExternalHttpClientFactory.IsPublicAddress` rifiuta anche gli
  assegnamenti di protocollo IETF `192.0.0.0/24` e gli intervalli di
  documentazione `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
  `2001:db8::/32` e `3fff::/20`, quindi il client OpenID Connect non vi si connette più.
- Rimossi: `ConfirmationMode` e `RequireAuthConfirmationError`, obsoleti dalla
  0.34.0; in Tasselli nulla li emetteva o li controllava, e `Error` non dichiara più
  `RequireAuthConfirmationError` come tipo derivato. `ErrorType.RequireAuthConfirmation`
  resta e trasporta `ActionConfirmationRequiredError`. Un host che li usa ancora non
  compila più: dichiara `RequireTasselliActionConfirmation` sull'endpoint e porta i
  client che riprovavano con `X-Auth-Confirmation` e i membri `actionToken` e `mode`
  alla challenge di conferma dell'azione.
- Rimossi: `IExternalAccountLinks`, obsoleta dalla 0.26.0, e il costruttore di
  `AuthenticationStateService` che la riceveva; il costruttore rimasto non ha più
  il parametro `links`. Un host che la implementa ancora non compila più:
  implementa e registra `ILoginProviderLinks`, il cui `ListLinkedProvidersAsync`
  ha la stessa forma. Un host che registrava solo la vecchia porta riceve
  `reauthentication.providers` vuoto in `/state` finché non lo fa.
- Note di aggiornamento: nulla cambia finché `TokenRetention` è `None` e nessuno
  store dei grant è registrato;
  l'impronta di un provider runtime resta quella della 0.35.0 finché i nuovi
  membri di revoca non sono impostati. L'avvio fallisce quando l'id di un
  provider fisso coincide con l'id di un driver di login esterno e uno dei
  due conserva i token o ha un adapter di revoca registrato per chiave.
  Attivare la conservazione su un provider Google esistente non cattura
  alcun refresh token per chi aveva già dato il consenso, finché non lo dà
  di nuovo.
  La RFC 0010 non cambia alcuna risposta né alcun dato salvato in modalità `Session`,
  quella predefinita, e il middleware dell'host vede le stesse richieste di prima. Per
  un soggetto `FreshFactor` una sessione `PasswordChangeRequired` ora raggiunge gli
  endpoint di verifica rafforzata, quindi il middleware dopo l'autorizzazione vede
  quelle richieste. Registra un `AuthenticationActorScope` personalizzato prima di
  `AddTasselliIdentity`, altrimenti quello di Tasselli, che porta le regole di modifica
  dell'account, viene sostituito. Non
  richiede migrazioni: i nuovi membri vivono nei payload protetti, e una
  credenziale, un set di codici di recupero o un completamento scritti senza di essi
  non hanno provenienza e contano come vecchi. Un `IStrongAuthenticationStore`
  personalizzato che non conserva interi i record di account e challenge deve
  salvare i nuovi membri; un `IInteractiveSessionStore` personalizzato che
  implementa `ElevateSessionAsync` deve ignorare un completamento con `AccountChange`
  impostato. In modalità `FreshFactor` ogni client che cambia la password o i
  fattori deve inviare una prova di modifica dell'account, quindi abbina la modalità
  a un Kit che lo fa.

## 0.35.0 (2026-12-15)

- **Modifica incompatibile:** `ObservabilityOptions.OtlpEndpoint` ora è un URI
  di base con il significato di `OTEL_EXPORTER_OTLP_ENDPOINT`. Con
  `HttpProtobuf` Tasselli aggiunge `v1/traces`, `v1/metrics` e `v1/logs`; con
  `Grpc` usa l'URI così com'è. Elimina dall'opzione il percorso del segnale,
  come `/v1/traces`, altrimenti ogni segnale viene inviato a un percorso
  raddoppiato (RFC 0005).
- `AddTasselliObservability` legge le variabili standard `OTEL_*` dalla
  configurazione del builder, una sola volta, alla chiamata. Per ogni
  segnale, `OTEL_SDK_DISABLED=true` o `OTEL_<SIGNAL>_EXPORTER=none` prevale su
  tutto, poi `OtlpEndpoint`, poi `OTEL_EXPORTER_OTLP_<SIGNAL>_ENDPOINT`
  (usata così com'è) e `OTEL_EXPORTER_OTLP_ENDPOINT`. Un host che imposta una
  di queste variabili ora esporta quel segnale; un endpoint non valido ferma
  l'avvio. `ServiceName` ripiega su `OTEL_SERVICE_NAME`. Ogni segnale scrive
  un evento all'avvio con la fonte e l'host. Un endpoint in `http` verso un host
  che non è loopback scrive un Warning per host e porta, perché
  `OTEL_EXPORTER_OTLP_HEADERS` gli arrivano in chiaro (RFC 0005).
- Nuove opzioni `IncludeRuntimeMetrics`, `IncludeDatabaseTraces`,
  `IncludeDatabaseMetrics`, `DatabaseProviders`, `AdditionalDatabaseSources`,
  `AdditionalDatabaseMeters` e `IncludeFormattedMessage`, tutte disattivate per
  impostazione predefinita (RFC 0005). I nomi dei driver aggiuntivi sono nomi
  interi, confrontati senza distinguere maiuscole e minuscole come fa
  OpenTelemetry: un nome con `*` o `?` ferma l'avvio.
- `DatabaseActivityInterceptor`, `AddTasselliDatabaseTracing<TContext>()` e
  `UseTasselliDatabaseTracing()` in `Tasselli.Observability.EntityFrameworkCore`
  registrano uno span `Tasselli.Database` per comando, senza testo SQL e senza
  parametri, anche se uno dei due metodi viene chiamato due volte, l'host
  aggiunge una propria istanza o un altro interceptor sostituisce il comando.
  Gli span del driver vi si annidano con qualsiasi numero di interceptor. Uno
  span il cui comando non arriva all'esecuzione si chiude con `error.type`
  `abandoned` (RFC 0005).
- Gli span e le metriche dei driver Npgsql e SqlClient vengono filtrati su una
  lista di tag consentiti prima dell'esportazione; gli span falliti del driver
  non vengono esportati (RFC 0005).
- Nuova dipendenza `OpenTelemetry.Instrumentation.SqlClient` 1.21.0 in
  `Tasselli.Observability` (RFC 0005).
- Ogni meter e ogni sorgente di activity di Tasselli ora è sottoscritto, e un
  test fallisce quando uno non lo è. Gli host che già esportano ricevono le
  serie di metriche dei meter `Tasselli.Auditing`, `Tasselli.Authentication`,
  `Tasselli.Detection`, `Tasselli.Notifications`, `Tasselli.Realtime` e
  `Tasselli.Mcp`, e il meter e la sorgente `Experimental.ModelContextProtocol`
  dell'SDK MCP (RFC 0005, #1). Un processore di span e una view delle metriche
  tolgono dalla telemetria dell'SDK i nomi di strumenti, prompt e risorse
  inviati dal chiamante, gli id delle richieste e il testo degli errori; le
  metriche dell'SDK perdono `mcp.method.name`, `gen_ai.tool.name` e
  `mcp.protocol.version`; gli span dell'SDK tengono `mcp.protocol.version` solo
  per una versione supportata da ModelContextProtocol 2.4.0, altrimenti `_OTHER`
  (#1).
- Nuovi span sempre attivi per accesso, refresh, verifica rafforzata e
  cancellazione, sigillatura, checkpoint e verifica dell'audit, pubblicazione
  delle notifiche, consegna realtime e fan-out della posta, connessione,
  controllo e fine sessione realtime. I tag sono consentiti da una lista e non
  contengono dati personali (#1).
- MCP: ogni rifiuto lascia uno span in errore, una metrica e un log Warning.
  Nuovi span `tasselli.mcp.catalog.search` e `tasselli.mcp.transport`, nuovi
  strumenti `tasselli.mcp.tool.calls`, `tasselli.mcp.tool.call.duration`,
  `tasselli.mcp.tool.result.size`, `tasselli.mcp.refusals`,
  `tasselli.mcp.catalog.searches` e `tasselli.mcp.transport.requests`, e un tag
  per il tipo di chiamante. `AddTasselliMcpHttp` registra anche le risposte 401
  e 403 con un decoratore di `IPolicyEvaluator`, scrive un Warning all'avvio
  quando un `IPolicyEvaluator` dell'host registrato dopo lo sostituisce, e
  conta come `cancelled` una richiesta interrotta dal client. `error.type` è il
  nome del tipo di eccezione senza namespace (#1).
- Ridenominazioni MCP: lo span `mcp.tool.call` ora è `execute_tool {tool}` e il
  tag `mcp.tool.name` ora è `gen_ai.tool.name`. Aggiorna le query sulle tracce
  e i dashboard (#1).
- Cambio di comportamento: `MapTasselliMcp` rimuove `traceparent`,
  `tracestate`, `baggage`, `Correlation-Context` e `Request-Id` da
  `params._meta` prima che l'SDK MCP legga la richiesta, quindi un chiamante
  non si unisce più alle tracce del server, né le campiona o le etichetta,
  attraverso `params._meta`; gli header HTTP seguono la policy di fiducia della
  correlazione delle richieste quando l'host la registra
  (`AddTasselliRequestCorrelation` o `AddTasselliHttpDiagnostics`), altrimenti
  il propagatore predefinito di ASP.NET Core accetta `traceparent` e `baggage`
  del chiamante. Lo span dell'SDK si annida sotto `tasselli.mcp.transport`. Il
  nuovo overload `MapTasselliMcp(route, policy, trustCallerTraceContext: true)`
  mantiene la traccia del chiamante (#1).
- L'export OTLP dei log mantiene solo categoria, livello, id dell'evento e id
  di traccia dei log dell'SDK MCP (categorie `ModelContextProtocol*`): corpo,
  messaggio formattato, attributi ed eccezione contengono il nome del client,
  il metodo e il nome dello strumento scelti dal chiamante. La console e gli
  altri sink Serilog non cambiano (#1).
- Senza `AddTasselliHttpDiagnostics`, gli span sotto l'activity di richiesta
  che ASP.NET Core avvia fuori da OpenTelemetry non venivano mai campionati,
  quindi gli host web non esportavano span di flusso né MCP. Ora quell'activity
  conta come radice per `TraceSamplingRatio`; quando prosegue il
  `traceparent` di un chiamante, decidono ancora i suoi flag. Gli host con la
  diagnostica HTTP non cambiano (#1).
- Documentazione: le guide su osservabilità e MCP, una configurazione
  dell'OpenTelemetry Collector, regole di allarme Prometheus e un dashboard
  Grafana in `docs/assets/observability` (#1).
- Presenza sui documenti: `AddTasselliPresence` registra `IPresence`, uno sweep su ogni
  istanza e un canale di fine sessione, con `AddTasselliPresenceStore<TContext>` (EF
  Core, su `AddDbContextFactory`) o `AddTasselliPresenceMemoryStore` (una sola istanza)
  come store e i tuoi `IPresenceAuthorizer` e `IPresenceScopeSource`. Il nuovo pacchetto
  `Tasselli.Presence.AspNetCore` mappa `MapTasselliPresence` (route di beat, uscita e
  lettura) dietro una policy di autorizzazione e una policy di rate limit che deve essere
  partizionata per sessione o soggetto, e `MapTasselliPresenceHub` con `Watch`, `Unwatch`
  e avvisi `changed` privi di contenuto (`AddTasselliPresenceHub`). Una sessione osserva
  su al massimo `MaximumResourcesPerSession` connessioni hub di un'istanza: un `Watch` in
  più lancia `Presence.Unavailable` prima che girino la fonte dello scope e
  l'autorizzatore. Il controllo periodico toglie un'osservazione e invia `denied` quando
  l'autorizzatore rifiuta, o dopo tre controlli di fila in cui lancia un'eccezione, va in
  timeout o risponde con un accesso non valido. L'autorizzatore dà a
  ogni chiamante un gruppo di presenza e i gruppi che può vedere, così voci e avvisi di
  altri gruppi non lasciano mai il server. L'host deve generare una migrazione per la
  nuova tabella `presence_entries` e applicare `PresenceEntryConfiguration` nel proprio
  contesto. Un host che non registra la presenza non vede nessun cambiamento. (RFC 0003)
- `PresenceUnavailableError` (`Presence.Unavailable`) nel Kernel: un sorgente dello
  scope, un autorizzatore o uno store che fallisce o va in timeout risponde 503 tramite
  `ToApiResult` e `UseTasselliExceptionHandler`, accanto a `AccessPolicyUnavailableError`.
  (RFC 0003)
- `ISessionEndCleanup`, un marcatore per un canale di fine sessione che rimuove dati
  conservati e non chiude nessuna connessione dell'hub. Il controllo di avvio realtime
  ignora questi canali, quindi `RequireDistributedChannel` e l'avviso di solo canale
  locale si comportano come prima quando accanto a quello locale c'è solo un canale di
  pulizia. (RFC 0003)

- Allegati alla posta: `OutgoingMail.Attachments` e `MailOutboxItem.Attachments` accettano
  fino a 10 record `MailAttachment`, creati con `MailAttachment.FromContent` (i byte viaggiano
  con la mail) o `MailAttachment.FromReference` (un `MailAttachmentReference` con tipo, id del
  record, revisione, lunghezza e SHA-256 che indica una revisione conservata). Un file viene
  inviato con `Content-Disposition: attachment` in una radice `multipart/mixed`, codificato in
  base64, dopo l'albero del corpo attuale; una mail senza allegati mantiene il proprio MIME
  byte per byte. La allowlist predefinita è `application/pdf`, `application/xml`, `text/xml`,
  `text/plain`, `text/csv`, `image/png` e `image/jpeg`, ciascuno legato alle proprie
  estensioni, e PDF, PNG e JPEG vengono controllati sulla firma.
  `MailAttachmentOptions.AdditionalMediaTypes` aggiunge tipi con le loro estensioni; l'avvio
  fallisce per un tipo con parametri o per `text/html`, `application/xhtml+xml`,
  `image/svg+xml`, `application/javascript`, `text/javascript`, `message/*`, `multipart/*` e
  `application/octet-stream`. Il nome di un file ha da 1 a 120 caratteri, termina con
  un'estensione del suo tipo, è unico nella mail senza distinzione tra maiuscole e
  minuscole e rifiuta caratteri di controllo, di formato, separatori, a uso privato e
  surrogati, noncaratteri, caratteri di percorso, un punto o uno spazio iniziale o finale e
  nomi di dispositivo riservati; un nome non ASCII viene scritto con la codifica RFC 2231. I
  limiti sono 10 file, 150.000.000 byte per file e `MaximumTotalBytes` (6 MiB per impostazione
  predefinita) in totale, controllati prima di qualsiasi richiesta di token, e il MIME
  completo deve comunque entrare in `MaximumMimeBytes` e nei limiti del provider
  (`MessageTooLarge`). `AddTasselliMailAttachments` configura le opzioni e fa fallire
  l'avvio quando la dimensione in base64 di `MaximumTotalBytes` supera `MaximumMimeBytes` di
  un trasporto SMTP, Graph o Gmail registrato. La allowlist non rende un file innocuo: una
  formula CSV, uno script in un file XML aperto in un browser o JavaScript in un PDF restano
  responsabilità del prodotto, come spiega la guida. Nessuna modifica allo schema.
  Migrazione: un `IMailTransport` o un `IMailConnectionTransport` personalizzato che compone
  da sé il MIME deve aggiungere `OutgoingMail.Attachments` (`MailTransportAttachments`,
  `MailMessageComposer.Create(mail, policy)`) oppure rifiutare una mail che li contiene;
  altrimenti i file vengono scartati senza avviso. `SmtpMailTransport`,
  `ConnectedSmtpTransport`, `GraphMailTransport`, `GraphSystemMailTransport` e
  `GoogleSystemMailTransport` prendono nuovi parametri facoltativi nel costruttore, il che
  rompe la compatibilità binaria: ricompila il codice che li costruisce. (RFC 0004)
- Allegati per riferimento: l'host registra un `IMailAttachmentSource`, il cui
  `OpenAsync(MailAttachmentRequest, ct)` restituisce i byte di una revisione nel database
  indicato da `MailAttachmentRequest.DatabaseIndex`, oppure null. Tasselli legge al massimo la
  lunghezza fissata in un unico buffer, confronta lunghezza e SHA-256 e fallisce con una
  `MailAttachmentException` (`Missing`, `Mismatch`, `TooLarge`, `NotAllowed` o `Unavailable`)
  invece di inviare altri byte. L'outbox risolve i riferimenti a ogni tentativo, dopo il
  rendering e prima che l'elemento passi a `Submitting`, quindi un nuovo tentativo, un reinvio
  e una rimessa in coda inviano i byte fissati all'accodamento oppure nulla. Il classificatore
  predefinito aggiunge i motivi `AttachmentNotAllowed`, `AttachmentMissing`,
  `AttachmentMismatch`, `AttachmentTooLarge` e `AttachmentUnavailable`: una revisione mancante
  viene ritentata una volta al primo tentativo, poi fallisce, e una fonte che genera un errore
  o supera `MailAttachmentOptions.SourceTimeout` (30 secondi) viene ritentata. I byte
  referenziati sono tenuti in memoria entro `MailAttachmentOptions.MaximumInFlightBytes`
  (256 MiB) per nodo, condiviso da entrambi i dispatcher e dagli invii diretti: un elemento
  riserva in un solo passo tutta la sua lunghezza, attende in ordine, e un elemento del
  dispatcher che attende metà del lease rimasto torna a `Pending` senza consumare un
  tentativo, mentre un invio diretto fallisce con `MailFailure.Unavailable`. Il picco reale
  per elemento è più alto della sua riserva: la composizione del MIME aggiunge copie base64,
  circa tre volte i byte degli allegati in tutto.
  `MailTransportAttachments.ResolveAsync` e la `MailAttachmentResolution` eliminabile sono il
  passo che ogni adattatore esegue, e `MailMessageComposer.Create(mail, policy)` rifiuta un
  riferimento. (RFC 0004)
- Versione 2 del payload dell'outbox: ogni nuovo elemento dell'outbox viene salvato in un
  secondo formato di busta che registra il database in cui è stato scritto e contiene gli
  allegati. Un dispatcher rifiuta un payload il cui database differisce da quello in cui ha
  letto la riga (`PayloadUnreadable`). Gli elementi messi in coda prima dell'aggiornamento
  nel primo formato vengono ancora letti e inviati. Con un `ITenantDatabaseRouter`
  registrato, il writer rifiuta qualsiasi elemento scritto in un contesto che il router non
  conosce (`InvalidOperationException`), con o senza allegati. La cancellazione conserva gli
  allegati della posta in coda di altri destinatari quando rimuove il soggetto dalle loro
  liste di copia, ed eliminare o oscurare una riga ne rimuove i byte per valore. (RFC 0004)
- Mail grandi con Microsoft Graph: `GraphMailOptions.LargeMessages` (disattivato per
  impostazione predefinita) invia come bozza nella casella mittente una mail il cui MIME in
  base64 supera `MaximumRequestBytes`, aggiunge i suoi file grandi a intervalli di
  `UploadChunkBytes` (un multiplo di 327.680, 3.932.160 per impostazione predefinita)
  tramite sessioni di caricamento fino a 150 MB per file, e invia la bozza, per il trasporto
  connesso e per il mittente solo applicazione. Il flusso richiede `Mail.ReadWrite` oltre a
  `Mail.Send`, e un permesso applicativo con quel nome raggiunge ogni casella della
  directory: limitalo alle caselle mittenti con Exchange RBAC for Applications o con una
  Application Access Policy. `LargeMessages` richiede `MaximumRequestBytes` di almeno
  4.000.000. Un primo passo elimina le bozze dei tentativi precedenti e cerca lo stesso
  Message-ID in Posta inviata, un controllo al meglio che restituisce un'accettazione senza
  inviare di nuovo; ogni errore prima della chiamata di invio è `Unavailable` o la mappatura
  consueta, con la bozza eliminata, e solo la chiamata di invio può terminare in
  `UnknownOutcome`. La connessione viene ammessa di nuovo dopo i caricamenti, subito prima
  della chiamata di invio, così una connessione disattivata o revocata durante i caricamenti
  non invia nulla. Un file che non entra né in una richiesta né in una sessione di
  caricamento (sotto 3 MiB) fallisce con `MessageTooLarge`. L'URL di caricamento
  preautenticato è accettato solo su `outlook.office.com` e `outlook.office365.com`, non
  riceve header `Authorization` né redirect, e un host non deve impostare
  `System.Net.Http.DisableUriRedaction`. Una bozza la cui eliminazione è fallita resta nella
  casella; la guida mostra come trovarla. Il comportamento di Message-ID, filtro e Bcc delle
  bozze Graph viene verificato contro un tenant di prova prima di una release, non dai test
  automatici. (RFC 0004)
- Outbox della posta per tenant: `AddTasselliTenantMailOutboxDispatcher<TContext>` registra
  un dispatcher ospitato che esegue una passata su ogni database dell'`ITenantDatabaseRouter`
  con `TenantDatabasePasses`, un batch limitato per passata, così un tenant molto attivo non
  fa attendere gli altri, con `MailOutboxTenantDispatcherOptions.DatabaseParallelism` (4) e
  `IdleInterval` (30 secondi) accanto alle `MailOutboxOptions` che riusa. Collega un
  suggerimento di lavoro a `TContext` (`AddTasselliTenantMailOutboxWorkHint<TOtherContext>` e
  `MailOutboxWorkHintForwarder` coprono altri contesti), tiene le pause dei mittenti per
  database e mittente (una pausa per il trasporto di sistema è condivisa), esegue la
  manutenzione di ogni database con la propria pianificazione, salta un database che non
  mappa l'outbox o la cui passata fallisce, e registra `ITenantMailOutbox.For(TenantDatabase)`
  per accodare fuori da una richiesta di tenant. L'avvio fallisce quando è registrato anche
  `AddTasselliMailOutboxDispatcher`. `MailOutboxEntry.DatabaseIndex`, `MailFailureContext.DatabaseIndex` e
  `MailDispatchContext.DatabaseIndex` danno a renderer, risolutore di locale, classificatore e
  observer il database dell'elemento. Nessuna modifica a tabelle o colonne: applica
  `MailOutboxConfiguration` e `MailOutboxMarkerConfiguration` al contesto del tenant che il
  dispatcher apre. (RFC 0004)
- Cancellazione della posta per tenant: `AddTasselliTenantMailErasure()` esegue la fase di
  posta della cancellazione del soggetto su ogni database del router e riporta una voce per
  database, `mail:<index>`, sotto il partecipante `tasselli.mail`; un database che fallisce
  viene riportato `Failed` e il successivo viene eseguito comunque. L'avvio fallisce quando è
  registrato anche `AddTasselliMailErasure<TContext>`, e quando
  `AddTasselliTenantMailOutboxDispatcher<TContext>` è registrato con
  `AddTasselliMailErasure<TContext>`, che cancellerebbe un solo database. (RFC 0004)
- Meter della posta: il meter `Tasselli.Mailing` pubblica i contatori
  `tasselli.mail.outbox.claimed`, `tasselli.mail.outbox.completed` (tag `state`),
  `tasselli.mail.outbox.sender_paused`, `tasselli.mail.attachments.resolved`,
  `tasselli.mail.attachments.failed` (tag `reason`), `tasselli.mail.graph.large_messages`
  (tag `outcome`) e `tasselli.mail.graph.drafts_deleted`, e l'istogramma
  `tasselli.mail.attachments.bytes`. Nessun tag contiene un indice di database, tenant,
  mittente, indirizzo, riferimento o nome di file. `AddTasselliObservability` sottoscrive il
  meter. (RFC 0004)
- Breaking: `IMailConnectionAuthority.ResolveAsync`, `IConnectedMailTransport.SubmitAsync` e
  `IConnectedMailConnectionVerifier.VerifyAsync` prendono un `short? databaseIndex` subito
  dopo l'ID di connessione, perché un ID di connessione è unico solo nel suo database. Un
  nuovo `MailConnection.DatabaseIndex` porta il database in cui l'autorità ha letto la
  connessione, e il trasporto connesso e il verificatore rifiutano una connessione il cui
  indice differisce da quello richiesto con `MailFailure.InvalidConfiguration` (il
  verificatore genera `MailConnectionVerificationException`). Migrazione: ogni autorità
  aggiunge il parametro e imposta `MailConnection.DatabaseIndex` sul `databaseIndex` ricevuto
  (null resta null). Un host con un router cerca l'ID solo nel database indicato. Anche un
  host con `AddTasselliSingleTenantDatabase` ha un router, quindi il suo dispatcher
  dell'outbox passa 0: lì un'autorità che lascia `DatabaseIndex` a null fa fallire ogni
  invio connesso dell'outbox, e il classificatore predefinito lo ritenta fino a
  `MaxAttempts`, quindi correggila per prima. Un `IConnectedMailTransport` o un verificatore personalizzato aggiunge
  il parametro e lo passa. Il dispatcher per tenant passa l'indice del database che legge, il
  dispatcher a database singolo `router.AccountDatabase.Index` (null senza router) e un invio
  diretto il valore che indichi. (RFC 0004)
- Breaking: il costruttore di `MailAccessToken` prende `short? databaseIndex` dopo l'ID di
  connessione, e `MailMessageComposer.RequireToken` rifiuta con `InvalidConfiguration` un
  token il cui `DatabaseIndex` differisce da quello della connessione. Migrazione: una fonte
  dei token passa il `DatabaseIndex` della connessione nel token e usa come chiave della
  cache `(DatabaseIndex, ConnectionId, ConnectionRevision)`; una cache con chiave il solo ID
  di connessione consegna il token di un tenant a un altro appena gli ID si ripetono tra
  database. (RFC 0004)
- Breaking: `MailOutboxOptions.Lease` ha come valore predefinito 10 minuti invece di 5, e la
  convalida richiede `Lease >= 2 * SubmitTimeout + 10 * MailAttachmentOptions.SourceTimeout +
  MaxClockSkew`, cioè 7,5 minuti con i valori predefiniti. L'attesa della memoria degli
  allegati dura fino a metà del lease rimasto e le letture la seguono, quindi anche con il
  `Lease` minimo valido una fonte lenta può far scadere il lease prima di `Submitting`: nulla
  viene inviato due volte, ma il tentativo è consumato. Migrazione: un host che imposta
  `Lease` sotto quel valore non supera l'avvio; aumentalo, oppure riduci `SourceTimeout` (da
  1 secondo a 5 minuti), e aumenta `Lease` quando le fonti sono lente. Un host che invia file da 150 MB aumenta anche `SubmitTimeout` e `Lease`.
  (RFC 0004)

- Fattore chiave del dispositivo per le app native: `StrongAuthenticationMethods.DeviceKey` (16)
  è una chiave P-256 che un'app iOS o Android crea nel Secure Enclave o nell'Android Keystore,
  registra da una sessione nativa fresca e usa poi per firmare un messaggio fisso di nove righe
  (`tasselli-device-key/1`, ES256, ASN.1 DER). Una firma verificata emette la stessa prova
  monouso di un codice TOTP, a livello MultiFactor, quindi `X-Tasselli-Step-Up`,
  `RequireTasselliAssurance` e i ticket di conferma di azione funzionano senza modifiche. Non è mai
  PhishingResistant e non è mai un accesso a sé stante. `AddTasselliDeviceKeys` registra
  `DeviceKeyOptions` (`Clients`, `MaximumPerSubject` 5, `AllowLoginSecondFactor`, `Attestation`,
  `MaximumAttestationBytes`, `EnrollmentLimit`) e `MapTasselliIdentity` mappa
  `POST /factors/device-keys/enrollment`, `.../enrollment/complete`, `/step-up/device-key` e
  `/step-up/device-key/complete` per una sessione nativa di un client elencato. Le chiavi stanno nel
  payload protetto dell'account; l'host genera una migrazione per la colonna annullabile
  `DeviceKeyCount` di `authentication_accounts`, e una riga scritta prima risulta con zero chiavi.
  Un host che non la registra non vede altre modifiche. La guida all'app nativa descrive il
  messaggio, gli esempi Swift e Kotlin e gli errori. (RFC 0006)
- Una chiave conta per la gestione dei fattori su ogni client, e per la verifica rafforzata, la
  sfida di azione, il login e la conformità MFA solo sul client nativo che la possiede, e per la
  conformità solo quando gli `AllowedFactors` del soggetto includono `DeviceKey`.
  `Mfa.AllowedFactors` accetta `DeviceKey`; il valore predefinito resta `Totp | Passkey`. Una prima
  chiave con MFA richiesta emette codici di recupero nello stesso completamento e risponde 409
  `Authentication.RecoveryUnavailable` quando le sessioni di recupero o la sostituzione dei fattori
  sono spente, e un host che imposta `Mfa.Required` o `RequiredRoles` con `DeviceKey` ammesso
  richiede `AllowRecoverySessions` e `AllowRecoveryFactorReplacement`, altrimenti l'avvio fallisce.
  `replaces` rimuove una chiave dello stesso client nel commit che aggiunge la sua sostituta. Una
  registrazione di bootstrap (un soggetto senza fattori) richiede `DeviceKey` in `AllowedFactors` e
  il valutatore delle policy di identità; senza uno dei due risponde 403
  `Authentication.MethodUnavailable`. (RFC 0006)
- Conferma di azione: una challenge elenca `deviceKey` in `methods` per una sessione del client che
  possiede una chiave. `POST /step-up/device-key` prende `actionChallengeId` e la prova che emette
  porta `AuthenticationCompletion.ActionChallengeId`: `POST /action-confirmations/verify` accetta
  una prova con chiave del dispositivo solo per quella challenge e rifiuta una prova non legata con
  400 `Authentication.InvalidProof` senza consumarla, e ogni altro riscatto rifiuta allo stesso modo
  una prova legata (`/elevate` con lo store EF compreso). Il ticket e il suo dettaglio di audit
  registrano il metodo `deviceKey`. `RedeemStepUpAsync` acquisisce un `actionChallengeId`
  facoltativo. (RFC 0006)
- Login su questo dispositivo: il corpo del login nativo con password prende un id di chiave
  `deviceKey` facoltativo. Con `AllowLoginSecondFactor`, un soggetto che possiede quella chiave sul
  client del login ottiene `secondFactorRequired` con `deviceKey` per primo; una chiave sconosciuta o
  assente viene ignorata. Le route sono `POST /login/native/second-factor/device-key` e
  `.../complete`. Quando l'MFA è richiesta e la chiave è l'unico fattore ammesso del soggetto
  (regola globale, di ruolo, di tenant o `RequireMultiFactor` della RFC 0002), il client proprietario
  deve firmare o usare un codice di recupero, qualunque cosa dica l'opzione; ogni altro client
  ottiene una sessione SetupRequired o 403 `Authentication.MfaSetupRequired` con
  `factorElsewhere: true`, anche nel corpo piatto della route `/login` di sessione, in `/state` come
  `mfa.factorElsewhere` e dal filtro di azione quando l'MFA non è richiesta. Una chiave del
  dispositivo non offre né emette mai un fattore ricordato, e una concessione ricordata di un altro
  tipo non sostituisce mai una chiave richiesta. Nuovo errore del Kernel `MfaSetupRequiredError`.
  (RFC 0006)
- Wire: `factors.deviceKeys` di `/state` conta le chiavi del soggetto su ogni client e
  `stepUp.methods` elenca `deviceKey` per una sessione di un client proprietario. `GET /factors`
  elenca una chiave come `method: "deviceKey"` con `clientId` e `attestation`, e `PATCH` e
  `DELETE /factors/{id}` accettano l'id di una chiave. Nuovi codici:
  `Authentication.AttestationRejected` (400), `Authentication.AttestationUnavailable` (503),
  `Authentication.RecoveryUnavailable` (409) e `Authentication.ActionChallengeExpired` (409) sulle
  route di identità. Il corpo del completamento della registrazione è limitato a 4 KB più la
  lunghezza base64url di `MaximumAttestationBytes`. Nessun valore delle chiavi del dispositivo
  raggiunge una sessione browser. (RFC 0006)
- Attestazione: `DeviceKeyAttestationMode` (`None`, `Optional`, `Required`) e la porta dell'host
  `IDeviceKeyAttestationVerifier` ricevono la chiave, il messaggio di registrazione e l'evidenza
  che un client invia; Tasselli non ne interpreta nulla. Un verdetto negativo rifiuta la
  registrazione, e un verificatore che lancia un'eccezione, supera i 10 secondi o restituisce un
  verdetto non valido risponde 503, non registra nulla e viene registrato nell'audit e segnalato.
  (RFC 0006)
- Audit, segnali e contatori: verifica rafforzata, azione e login con una chiave scrivono
  `Authentication.DeviceKeyVerified` invece di `Authentication.Verified`; la registrazione scrive
  `Authentication.DeviceKeyEnrolled` o `Authentication.RecoveryDeviceKeyEnrolled`, e un'attestazione
  rifiutata `Authentication.DeviceKeyAttestationRejected`, un errore del verificatore
  `Authentication.DeviceKeyAttestationUnavailable`. I segnali
  `tasselli.device-key.signature` (Medium), `tasselli.device-key.foreign` (High) e
  `tasselli.device-key.attestation` (Medium) e `tasselli.device-key.attestation-unavailable` (Low)
  sono emessi al massimo una volta per soggetto, regola e
  ora per processo, e i contatori `tasselli.device_key.enrollments` (`outcome`) e
  `tasselli.device_key.verifications` (`purpose`, `outcome`) si uniscono al meter
  `Tasselli.Authentication`. I contatori non portano id di chiave, soggetto o client; i segnali
  portano la chiave del soggetto e nessun id di chiave, client o indirizzo.
  `IStrongAuthenticationStore` acquisisce il metodo predefinito `HoldsDeviceKeyAsync`, che legge
  solo il segnale di chiave estranea: uno store personalizzato mantiene il valore predefinito
  `false` e non emette mai il segnale di chiave estranea per la chiave di un altro account, e una
  ricerca che solleva un'eccezione non emette alcun segnale e lascia invariato il rifiuto. (RFC 0006)
- Breaking: `FactorResetScope.All` passa da 7 a 15 perché `FactorResetScope.DeviceKeys` vale 8, quindi
  un reset attendibile dei fattori con `All` ora rimuove anche le chiavi del dispositivo.
  Migrazione: passa `Totp | Passkeys | Recovery` dove un reset deve mantenere le chiavi. Le costanti
  enum vengono compilate nel chiamante, quindi un host o un pacchetto di amministrazione compilato
  sulla 0.34 va ricompilato, non basta aggiornare il pacchetto: una build vecchia passa ancora 7
  per `All` e il suo reset mantiene le chiavi del dispositivo. (RFC 0006)
- Breaking: il record posizionale `AuthenticationFactorsStateV2` acquisisce `DeviceKeys`, quindi il suo
  costruttore cambia. Migrazione: passa il conteggio dove il record viene costruito. (RFC 0006)
- Breaking: `ISessionPrincipalSource` acquisisce un overload di `ResolveAsync` che prende l'id del
  client nativo, un metodo predefinito che chiama il vecchio. Migrazione: una sorgente
  personalizzata che giudica l'MFA lo sovrascrive; una che non lo fa ignora le chiavi del
  dispositivo, il che si chiude in modo sicuro. (RFC 0006)
- Breaking: il nome del metodo di una verifica di azione ora può essere `deviceKey`. Migrazione: un
  `IActionConfirmationStore` personalizzato che convalida `ActionVerification.Method` con
  `[a-z0-9.-]` accetta `[A-Za-z0-9.-]`. (RFC 0006)
- Migrazione: `StrongAuthenticationMethods` ha un valore nuovo, quindi il codice che fa uno switch
  su di esso ha bisogno di un case; `AuthenticationFactorState`, `AuthenticationFactor`,
  `AuthenticationFactorSummary` e `AuthenticationActor` acquisiscono membri (`DeviceKeyCount`,
  `ClientId`), e un `IStrongAuthenticationStore` dell'host che non implementa i riepiloghi continua a
  funzionare tramite il ripiego sul payload; un `IStrongAuthenticationAuthority` personalizzato che
  costruisce policy proprie aggiunge `DeviceKey` ai suoi metodi di verifica rafforzata e imposta
  `AuthenticationActor.ClientId`, altrimenti le chiavi del dispositivo rispondono
  `Authentication.MethodUnavailable` su quell'host. (RFC 0006)
- Note sui casi limite: un soggetto bloccato il cui unico fattore è una chiave del client del login
  viene informato del blocco dopo che la chiave ha firmato; il callback OIDC differito non ha un
  client nativo, quindi un `Deny` per un soggetto il cui unico fattore è una chiave lo termina come
  login rifiutato; sotto una regola `RequireMultiFactor` della RFC 0002 una sessione con codice di
  recupero viene revocata al refresh successivo, come per i soggetti con TOTP, quindi la chiave
  sostitutiva si registra da essa. (RFC 0006)
- Documentazione: una sezione sulla chiave del dispositivo nella guida all'app nativa con esempi
  Swift e Kotlin, le route nella guida all'identità, i contratti e i codici di audit nella guida
  all'autenticazione forte, e i segnali e i contatori nelle guide al rilevamento delle intrusioni e
  all'osservabilità. (RFC 0006)

## 0.34.0 (2026-12-14)

- Rinominare un fattore: `PATCH /factors/{factorId}` con `{name}` e
  `StrongAuthenticationService.RenameFactorAsync`. Basta una sessione valida,
  senza verifica rafforzata, perché il nome non concede nulla;
  un'impersonificazione viene rifiutata, e la route rifiuta anche una sessione
  limitata. Scrive il
  codice di audit `Authentication.FactorRenamed`, non chiude sessioni e non
  avvisa nessuno. La policy CORS di identità ora consente `PATCH`. La route viene mappata solo con un
  `IAuthenticationAttemptLimiter` e consente `TasselliIdentityOptions.FactorRenameLimit`
  rinomine per soggetto, 20 all'ora per impostazione predefinita, poi risponde 429
  `Authentication.AttemptsExceeded`; senza un limitatore il suo `PATCH` risponde 405.
  `RenameFactorAsync` non ha limiti: un host che lo chiama da un proprio
  endpoint lo limita da sé. La cancellazione del soggetto elimina le nuove righe
  del limite.
- `GET /factors` e `AuthenticationFactor` riportano `lastUsedAt`: quando una
  passkey o l'app di autenticazione ha completato l'ultima volta un accesso o
  una verifica rafforzata, null finché non lo fa dopo l'aggiornamento. Nessuna
  modifica allo schema. Finché girano ancora nodi della versione precedente, ogni
  loro scrittura su un account ne cancella gli istanti, e così fa un rollback.
- Conferma delle azioni: `RequireTasselliActionConfirmation` su un endpoint minimal API
  chiede alla persona di digitare una frase, di autenticarsi di nuovo o entrambe le
  cose prima che la richiesta abbia effetto. Senza un ticket valido l'endpoint risponde
  con una challenge 403 no-store (`ActionConfirmationRequiredError`,
  `Authentication.ActionConfirmationRequired`, tipo di errore 5);
  `POST /action-confirmations/verify` trasforma la challenge in un ticket monouso legato
  a utente, sessione, contesto, tenant, azione, target, payload e chiave
  dell'operazione; l'handler lo consuma con `ConsumeTasselliActionTicketAsync` nella
  propria transazione, e una risposta persa viene riconosciuta come 409
  `Authentication.ActionAlreadyCompleted`. Si registra con
  `AddTasselliActionConfirmation` e `AddTasselliActionConfirmationStore<TContext>`,
  si mette `UseTasselliActionConfirmation` dopo il routing e si mappano
  `ActionConfirmationConfiguration`, `AuthenticationAuditConfiguration` e
  `AuthenticationAuditActionConfiguration` nel tuo contesto (e l'ultima anche nel contesto di
  identità della catena di accesso): l'host genera da sé la migrazione per due tabelle
  nuove. Il wrapper di assurance si fa da parte su un endpoint così, che non riscatta mai
  `X-Tasselli-Step-Up`, e `AcceptTasselliStepUp` su di esso fa fallire l'avvio. La policy
  CORS di identità consente gli header del ticket e della chiave dell'operazione,
  `GET /state` riporta `features.actionConfirmation` quando la pipeline è pronta,
  l'impersonificazione viene rifiutata con il nuovo
  `ImpersonationActions.ActionConfirmation`, e la cancellazione del soggetto elimina le
  nuove righe di conferma. I nuovi codici di audit, sette segnali `tasselli.action.*`
  e tre contatori `tasselli.action.*` sul meter `Tasselli.Authentication` sono elencati
  nella guida. Gli hash e le esportazioni sigillati prima della 0.34.0 non cambiano.
- `ConfirmationMode` e `RequireAuthConfirmationError` sono obsoleti e verranno
  rimossi nella 0.36.0; in Tasselli nulla li emetteva o li controllava. Tasselli compila
  con gli avvisi come errori, quindi un host che li usa e fa lo stesso non compila finché
  non migra a `RequireTasselliActionConfirmation` o non sopprime CS0618.
  `ErrorType.RequireAuthConfirmation` (5) resta e porta la nuova challenge.
- Migrazione da `RequireAuthConfirmationError`: dichiara l'azione con
  `RequireTasselliActionConfirmation` e smetti di restituire il vecchio errore. Un client
  che decide in base a `error.type` continua a funzionare, ma il codice passa da
  `Auth.ConfirmationRequired` a `Authentication.ActionConfirmationRequired`, e i membri
  `actionToken`, `expiresInSeconds` e `mode` lasciano il posto ai membri della challenge
  di `ActionConfirmationRequiredError`.
- Accesso condizionale: `AddTasselliAccess` registra una policy di accesso che aggiunge
  passaggi in più in base a dove arriva una richiesta, e `AddTasselliAccessStore<TContext>`
  registra il suo store Entity Framework. Dichiari `TasselliAccessOptions.AddressSource`
  (`ClientAddressSource.SocketPeer` o `BffAuthenticated`, con `BffPeers`; nessun valore
  predefinito, e senza di esso l'avvio fallisce), definisci `HostZones` e `HostRules`, e la
  policy gira a login, refresh, ingresso nel tenant e verifica rafforzata. Le regole
  aggiungono solo attrito: `RequireMultiFactor`, `RequireFreshStepUp` o `Deny`, mai
  un'attenuazione (quelle qui sotto sono opzioni separate). Un gate installato all'inizio della pipeline risolve una volta per
  richiesta l'indirizzo del client e non rifiuta nulla: ogni route risponde nella propria
  forma. `AutoInstallGate = false` lascia a te `UseTasselliAccessGate` e un `UseRouting`
  esplicito. L'avvio fallisce se la sorgente dell'indirizzo non è dichiarata, se
  `BffAuthenticated` non ha `BffPeers` o l'inoltro, se `SocketPeer` incontra l'inoltro, se
  `ASPNETCORE_FORWARDEDHEADERS_ENABLED` è attivo, se `InfrastructureNetworks` o `BffPeers`
  è più ampio di IPv4 `/8` o IPv6 `/32`, se la policy non è valida, senza un
  `IAccessPolicyStore`, se una lista di paesi non ha un `ICountryResolver`, se un filtro
  marcato `IRequestCorrelationStartupFilter` è registrato dopo, se `CredentialService` non
  ha la copertura (chiamalo dopo `AddTasselliCredentials`) e se il contesto dello store non
  mappa `AuthenticationAuditAccessConfiguration`. Una richiesta che porta `X-Original-For`
  risponde 503 a ogni punto: il BFF deve rimuoverlo. Un gate in ritardo o mancante risponde
  503 e solleva `tasselli.access.gate.late` o `tasselli.access.gate.missing`. (RFC 0002)
- Zone, regole e blocchi: `NetworkZone`, `TenantNetworkZone`, `AccessRule`, `AccessPoint`,
  `AccessOutcome`, `ZoneCondition`, `AccessDecision`, `AccessRequest`,
  `IAccessPolicyEvaluator` e `IAccessPolicyStore` in `Tasselli.Authentication.Access`. Vince
  l'esito più forte, qualunque sia l'ordine delle regole, e un tenant non può scavalcare un
  `Deny` dell'host. Le zone sono almeno IPv4 `/16` e IPv6 `/48` (`AllowWideZones` arriva a
  `/8` e `/32`), gli intervalli privati richiedono `AllowPrivateRanges`, e sono ammesse al
  massimo 32 zone dell'host, 16 zone per tenant, 64 regole dell'host e 32 per tenant. I
  blocchi di origine rifiutano una rete su ogni route senza sessione, al login e al refresh
  prima di leggere qualsiasi credenziale: gli `StandingBlocks` cambiano con il deploy senza
  limite di numero, i blocchi runtime (`PUT /access/blocks/{id}`) scadono entro 90 giorni
  salvo `Permanent`, al massimo 256 in vigore; `AccessBlockSet.RuntimeCount` conta solo
  quelli, e un blocco scaduto esce dall'insieme in memoria al refresh successivo mentre la
  sua riga resta fino alla pulizia. Un blocco al refresh risponde 401
  `Authentication.InvalidSession` e non revoca nulla. (RFC 0002)
- Zone e paesi dei tenant: `AllowTenantZones` permette all'amministratore di un tenant di
  tenere zone, zone di rifiuto, regole e liste di paesi, scritte tramite route che chiamano
  il tuo `AuthorizeTenantAdmin`. Un prodotto che possiede già le reti dei propri tenant
  registra un `IAccessZoneSource` al posto dello store per le zone. Le zone dell'host sono
  invisibili ai tenant salvo `TenantReferable`. `CountryConditions` e `ICountryResolver`
  aggiungono una lista di paesi da rifiutare o una lista di soli paesi ammessi; una
  risoluzione fallita con `AllowOnlyCountries` risponde 503 e non revoca nulla, e nessun
  paese è un rifiuto. I paesi non concedono mai `Allow`. (RFC 0002)
- Punti di accesso: ogni route senza sessione legge la decisione del gate prima del corpo e
  risponde ciò che dà a una credenziale sbagliata. Un `Deny` al login segue il fattore, e
  per un soggetto senza fattore sembra una password sbagliata, con la stessa spesa nei
  limiti di tentativi e nessuna riga `Authentication.PasswordRejected`. Il refresh valuta la
  policy prima che il token ruoti: un `Deny` dell'host revoca la famiglia con il nuovo
  `SessionEndReasons.AccessPolicy` e risponde 401 `Authentication.InvalidSession`, un fattore
  dell'host su una sessione Primary risponde 401 `Authentication.MfaLoginRequired`, un esito
  del tenant azzera il contesto selezionato, e una policy illeggibile risponde 503 senza
  revocare nulla. `ReevaluateOnRefresh` è attivo per impostazione predefinita. `/elevate`,
  l'emissione di prove di verifica rafforzata e di riautenticazione, il wrapper di
  assurance, la conferma delle azioni (challenge e verifica) e l'avvio
  dell'impersonificazione rispondono a un `Deny` con 403 `Authentication.AccessDenied`
  prima che una prova venga riscattata. (RFC 0002)
- Un esito sul fattore a un endpoint alza una soglia minima che ogni controllo di assurance
  successivo della richiesta rispetta, gestione dei fattori inclusa: `DELETE /factors/{id}` e
  `POST /factors/recovery-codes` richiedono il livello e l'età chiesti dalla regola, quindi
  con una regola sul fattore una sessione avviata con un codice di recupero non può
  sostituire un fattore perso da fuori dalle zone, mentre un soggetto senza fattori può
  sempre registrare il primo. `RequireTasselliAssurance` ottiene un overload con un
  selettore del tenant, `RequireTasselliTenantMfaAsync` valuta le regole del tenant e
  riscatta da sé una prova `X-Tasselli-Step-Up` su un endpoint senza le convenzioni di
  assurance quando una regola `StepUp` corrisponde, `AccessGateFeature` con `GetAccessGate`,
  `LookupAccessGate` e `RequireAccessGate` espongono il gate. (RFC 0002)
- Personal access token: per un utente coperto da una regola `Deny` dell'host basata sulle
  zone, `CredentialService.IssueAsync` rifiuta `CredentialNetworkMode.Unrestricted` e ogni
  rete di `AllowList` fuori dalle zone ammesse con `Credentials.InvalidNetworkPolicy`.
  `AddTasselliAccess` sostituisce la registrazione di `CredentialService` con una factory, e
  `CredentialService` ottiene un costruttore che accetta un `IAccessCoverage` e la sorgente
  dei fatti. I token emessi prima continuano a funzionare fino alla scadenza. (RFC 0002)
- Amministrazione: `MapTasselliAccess` mappa `/access/zones`, `/access/rules`,
  `/access/countries`, `/access/blocks` e `POST /access/zones/test` dietro un'autenticazione
  MultiFactor non più vecchia di 5 minuti, con i predicati `AuthorizeTenantAdmin` e
  `AuthorizeHostAdmin` delle opzioni (la mappatura fallisce senza quello che serve a una
  route). Chi `AuthorizeHostAdmin` ammette anche è soggetto alle sole regole dell'host sulle
  route dei tenant e su quelle dell'host, così una regola di tenant non può chiudere fuori
  l'host. La route di
  prova delle zone consente `ZoneTestLimit` (30 al minuto) per soggetto. La policy CORS di
  identità consente `PUT`, e l'impersonificazione viene rifiutata con il nuovo
  `ImpersonationActions.AccessAdministration`. (RFC 0002)
- `GET /state` riporta `access`, `{ zone, reason }`, quando l'accesso è registrato: la zona
  dell'host dell'indirizzo della richiesta e, con `?tenantId=`, il motivo per cui un tenant
  rifiuta la sessione. Nessuna rete viene mai inviata. Errori:
  `Authentication.AccessPolicyUnavailable` (503, `AccessPolicyUnavailableError`),
  `Authentication.InvalidNetworkZone` e `Authentication.InvalidAccessRule` (400).
  `BffClientIpFeature` ottiene `Peer` e `AuditCanonicalWriter` ottiene `TaggedHash`. (RFC 0002)
- Audit: `Authentication.AccessEvaluated` per ogni decisione di login, refresh, verifica
  rafforzata e ingresso nel tenant che non è `Allow` (una decisione che non rifiuta nulla
  viene scritta una volta per punto, sessione, tenant ed esito all'ora), righe orarie per le
  richieste bloccate o respinte per paese senza soggetto, `Authentication.NetworkZoneChanged`,
  `Authentication.AccessRuleChanged`, `Authentication.SourceBlockAdded`,
  `Authentication.SourceBlockRemoved` e un `Authentication.StandingBlocksSnapshot`
  giornaliero. Il dettaglio va in `authentication_audit_access` ed entra nell'hash della
  catena con un tag proprio solo quando presente, quindi gli hash e le esportazioni sigillati
  prima della 0.34.0 non cambiano. Le partizioni di origine vanno in
  `authentication_audit_access_sources`, fuori dall'hash, solo con `CaptureIpAddress`. (RFC 0002)
- Rilevamento e metriche: i segnali `tasselli.access.deny`, `.zone.widened`,
  `.address.unknown`, `.address.dominant`, `.block.hit`, `.block.standing`,
  `.block.permanent`, `.country.denied`, `.gate.late`, `.gate.missing` e `.zone.dangling`, e i
  contatori `tasselli.access.decisions`, `.unknown_address`, `.zone_store.errors`,
  `.block.hits`, `.country.denials`, `.country.unknown`, `.audit.errors` e
  `.refusals.dropped` sul meter `Tasselli.Authentication`. (RFC 0002)
- Quattro tabelle nuove, che l'host migra: `authentication_network_zones`,
  `authentication_access_rules`, `authentication_audit_access` e
  `authentication_audit_access_sources`. Tasselli non include migrazioni: applica
  `NetworkZoneConfiguration`, `AccessRuleConfiguration`,
  `AuthenticationAuditAccessConfiguration` e, con `CaptureIpAddress`,
  `AuthenticationAuditAccessSourceConfiguration` (e la prima e la terza anche nel contesto di
  identità della catena di accesso) al tuo contesto, genera la migrazione e distribuiscila
  con il nuovo codice; finché le tabelle non esistono, le route senza sessione rispondono 503
  dopo 5 minuti. Concedi al principal dell'applicazione `INSERT` e `SELECT` sulle due tabelle
  di audit e al sealer `SELECT` su `authentication_audit_access` (vedi la guida dell'audit
  trail). La cancellazione del soggetto elimina le righe del limite `access.zone-test.subject`
  e azzera la chiave autore di un blocco runtime. Non cambia nulla per un host che non
  chiama `AddTasselliAccess`. (RFC 0002)
- Fattore ricordato: `TasselliAccessOptions.RememberedFactor` (`RememberedFactorOptions`:
  `AcknowledgeWeakerLogin`, `Zones`, `Lifetime`, `ExcludedRoles`, `MaximumPerSubject`)
  permette a un dispositivo che ha completato un TOTP o una passkey dentro una zona
  elencata dell'host di saltare il secondo fattore al successivo login primario da quella
  zona. È disattivato per impostazione predefinita e più debole di proposito, quindi
  richiede la conferma esplicita. Il client lo chiede con `rememberFactor: true` nella
  richiesta del secondo fattore TOTP o passkey (`LoginStart.RememberFactor`; mai dopo un
  codice di recupero) e la risposta del secondo fattore lo offre con
  `rememberFactorOffered` e `rememberFactorScope` (`LoginStep.RememberFactorOffered`,
  `RememberFactorScope`) ogni volta che l'indirizzo è dentro una zona elencata, qualunque
  siano l'esito dell'accesso e i ruoli del soggetto, che solo l'emissione controlla,
  quindi l'offerta non rivela né l'uno né gli altri prima che esista una sessione. Il segreto è fatto di 32 byte casuali di cui si conserva solo lo
  SHA-256, e si mostra una volta sola: nel cookie `{CookiePrefix}rf`
  (`SessionHttpTransport.RememberedFactorCookie`, `HttpOnly`, `Secure`, `SameSite=Strict`,
  `Max-Age` pari a ciò che resta) sul profilo browser, e in
  `rememberedFactor: { token, expiresAt }` (`LoginStep.RememberedFactor`) su quello nativo.
  Un login primario (password, link via email, OIDC) lo presenta in quel cookie o
  nell'header `X-Tasselli-Remembered-Factor` (`SessionHttpTransport.RememberedFactorHeader`,
  `LoginStart.RememberedFactor`), e `useRememberedFactor: false`
  (`LoginStart.UseRememberedFactor`) lo esclude. Una concessione ammette un login solo per
  lo stesso account, non scaduta né revocata, con i `SecurityVersion` e `CredentialVersion`
  attuali dell'account, dentro la sua zona con le reti della zona invariate, con un esito
  `Allow`, senza ruoli esclusi e senza login Recovery; altrimenti il secondo fattore viene
  chiesto come prima, con la stessa risposta. La sessione è MultiFactor con il metodo del
  fattore, autenticata al più vecchio dei due istanti, non soddisfa mai una prova di
  verifica rafforzata né una verifica di azione, non tocca `lastUsedAt` e termina con la
  sua concessione. (RFC 0002)
- Qualsiasi rete: `RememberedFactorOptions.AnyNetwork`, con la propria
  `AcknowledgeAnyNetworkLogin`, ricorda anche un dispositivo il cui login non era dentro
  una zona elencata ("fidati di questo browser"). Quella concessione non registra alcuna
  zona, vale da qualsiasi indirizzo, e `Zones` può essere vuoto; un login dentro una zona
  elencata riceve comunque la concessione legata alla zona. L'offerta indica quale in
  `rememberFactorScope`, `"zone"` o `"anyNetwork"`. Una regola che chiede un fattore
  vince comunque. Un segreto rubato di questo tipo funziona da qualsiasi luogo finché la
  concessione non scade, al massimo 30 giorni, o non viene revocata, quindi per chi usa
  molte reti preferisci le passkey. (RFC 0002)
- Modello del fattore ricordato: `IRememberedFactorStore`, `RememberedFactorGrant`,
  `RememberedFactorIssue` e `RememberedFactorRejection` in `Tasselli.Authentication.Access`;
  `AddTasselliAccessStore<TContext>` registra lo store EF. `SessionAuthentication` e
  `AuthenticationCompletion` ottengono i membri init `RememberedFactorId`,
  `RememberedFactorZoneId` e `RememberedFactorZoneFingerprint`, e il completamento
  `RememberedFactorExpiresAt`, conservati dentro l'autenticazione protetta, quindi nessuna
  colonna cambia e un ritorno alla 0.33 li scarta. Un nodo che esegue la 0.33 tratta una
  sessione ricordata come MultiFactor completa: attiva l'opzione solo quando ogni nodo
  esegue la 0.34.0. (RFC 0002)
- Fattore ricordato al refresh: una sessione ammessa da una concessione viene controllata
  rispetto alla sua concessione a ogni refresh, anche con `ReevaluateOnRefresh`
  disattivato e anche dopo che l'opzione è stata disattivata, cosa che termina ogni
  sessione ricordata. La famiglia viene revocata e la risposta è 401
  `Authentication.MfaLoginRequired` quando la concessione è revocata, eliminata, scaduta o
  di un altro soggetto, quando una versione dell'account è cambiata, quando la sua zona non
  è più elencata o è stata modificata, quando un ruolo è ora escluso, quando l'opzione di
  una concessione any-network è disattivata, e quando una sessione legata a una zona fa
  refresh da fuori dalla sua zona, cosa che solleva anche
  `tasselli.access.remembered.outside`. La scadenza assoluta di una sessione è limitata a
  quella della sua concessione. Un esito dell'host diverso da `Allow` la termina, e uno del
  tenant la fa contare come Primary per quella richiesta. (RFC 0002)
- Adesione del tenant: `AllowTenantRelaxation` (richiede `AllowTenantZones`) permette a un
  tenant di accettare le attenuazioni dell'host tramite `GET` e
  `PUT /access/tenant-settings?tenantId=` con `{ acceptRelaxations }`, dietro MultiFactor
  entro 5 minuti e il tuo `AuthorizeTenantAdmin`; un membro mancante è 400 e scrivere il
  valore già memorizzato non cambia nulla e non scrive righe di audit. È memorizzata come riga riservata
  `:settings` di `authentication_access_rules` (scritta solo mentre è true, mai elencata,
  mai contata nelle 32 regole), sottoposta ad audit come `Authentication.AccessRuleChanged`,
  e solleva `tasselli.access.zone.widened` quando si attiva. In un tenant che non ha
  accettato, una sessione ricordata conta come Primary per `RequireTasselliTenantMfaAsync`,
  l'ingresso nel tenant, le soglie di verifica rafforzata del tenant e il controllo del
  tenant al refresh, e `ZoneStepUp` non allunga la sua verifica rafforzata.
  `AccessTenantPolicy` ottiene `AcceptRelaxations`, `AccessTenantSnapshot` ottiene
  `AcceptRelaxations` e `RelaxationsApply`, e `IAccessPolicyStore` ottiene
  `GetTenantSettingsAsync` e `PutTenantSettingsAsync`, quindi uno store personalizzato
  implementa entrambi. (RFC 0002)
- Verifica rafforzata più lunga dentro una zona: `TasselliAccessOptions.ZoneStepUp`
  (`ZoneStepUpOptions`: `AcknowledgeWeakerStepUp`, `Zones`, `MaximumAge`, oltre
  `StepUpMaximumAge` e al massimo 1 giorno) fa accettare a un controllo di verifica
  rafforzata un'autenticazione più vecchia, fino a `MaximumAge`, per due soli istanti:
  l'istante di autenticazione della sessione e l'inizio di una finestra di elevazione,
  ciascuno registrato con la zona in cui è avvenuto (`SessionAuthentication.StepUpZoneId`,
  `SessionElevation.ZoneId`, `SessionStart.StepUpZoneId`,
  `SessionElevationRequest.StepUpZoneId`) e usato solo da una richiesta dentro la stessa
  zona elencata. Alza un tetto, mai un'età che un endpoint dichiara, e non si applica mai
  all'età di un'azione, a `TicketLifetime`, alla gestione dei fattori, alla rigenerazione
  dei codici di recupero, all'avvio di un'impersonificazione, a un endpoint che accetta
  solo una prova, a una sessione ricordata, di recupero o di impersonificazione, a una
  sessione avviata dal `/login` di sessione con una prova, a un tenant che non ha
  accettato, né a una richiesta le cui decisioni di accesso non sono tutte `Allow`. L'id
  della zona è registrato senza impronta. Un controllo che passa solo grazie all'età più
  lunga scrive una riga `Authentication.AccessEvaluated` con esito `allow`, al massimo una
  volta per sessione e tenant per ora e per nodo. (RFC 0002)
- Dimenticare i dispositivi ricordati: `DELETE /remembered-factors` revoca solo la
  concessione che il dispositivo presenta, senza un fattore recente, e
  `DELETE /remembered-factors/all` revoca ogni concessione dell'utente dietro MultiFactor
  entro 5 minuti e le sole regole dell'host. Entrambe rispondono `{ revoked }`, fanno
  scadere il cookie `rf`, vengono rifiutate in impersonificazione con
  `ImpersonationActions.AccessAdministration` e sono mappate da `MapTasselliIdentity` solo
  con `RememberedFactor`. `POST /revoke-all` e `InvalidateSubjectAsync` ora revocano anche
  ogni concessione ancora valida del soggetto nella stessa transazione, e
  `POST /revoke-others` revoca ogni concessione tranne quella che il dispositivo
  richiedente presenta. `InteractiveSessionService.RevokeOtherSessionsAsync`, che non
  conosce alcun dispositivo, le revoca tutte, anche quella del chiamante. L'eliminazione al
  raggiungimento di `MaximumPerSubject` scrive una riga
  `Authentication.RememberedFactorRevoked` per concessione. (RFC 0002)
- `GET /state` riporta `access.rememberedFactor`, `{ active, expiresAt, scope }`, solo con
  `RememberedFactor`, e `access.relaxations`, l'elenco di `rememberedFactor` e
  `zoneStepUp` che si applicherebbero alla sessione al suo indirizzo adesso, con una delle
  due opzioni impostata; mai un segreto, un id di zona o una rete. La policy CORS di
  identità ammette `X-Tasselli-Remembered-Factor` solo con `RememberedFactor`.
  `AuthenticationStateV2` resta alla versione 2. (RFC 0002)
- L'avvio fallisce quando `AllowTenantRelaxation` è attivo senza `AllowTenantZones`; quando
  `RememberedFactor` non ha `AcknowledgeWeakerLogin`, non ha né zone né `AnyNetwork`,
  imposta `AnyNetwork` senza `AcknowledgeAnyNetworkLogin`, ha un `Lifetime` fuori da 1 ora
  a 30 giorni o oltre `SessionMaximumAuthenticationAge`, ha un `MaximumPerSubject` fuori
  da 1 a 20, `ExcludedRoles` non validi o nessun `IRememberedFactorStore`; quando
  `ZoneStepUp` non ha `AcknowledgeWeakerStepUp`, non ha zone o ha un `MaximumAge` che non
  supera `StepUpMaximumAge` o supera 1 giorno; e quando una zona elencata per una delle
  due opzioni è sconosciuta, una zona di tenant, un blocco o ripetuta. Con
  `RememberedFactor`, `AddTasselliAccessStore` fallisce anche se il contesto non mappa
  `RememberedFactorConfiguration` e `AuthenticationAccountConfiguration` e il contesto
  dello store EF delle sessioni non mappa `RememberedFactorConfiguration` con lo stesso
  nome di tabella e lo stesso schema, sulla stessa origine dati e sullo stesso database, e
  `AuthenticationAuditAccessConfiguration`. (RFC 0002)
- Audit e segnali: `Authentication.RememberedFactorIssued`, `.Used`, `.Rejected` (motivo
  `expired`, `version`, `outsideZone` o `policy`) e `.Revoked`, tipi di dettaglio
  `remembered-issued`, `remembered-used`, `remembered-rejected` e `remembered-revoked` in
  `authentication_audit_access` con l'id della zona dell'host, null per una concessione
  any-network. Un `Allow` che ha usato un'attenuazione ora viene sottoposto ad audit. Il
  segnale `tasselli.access.remembered.outside` (`SecurityRules.AccessRememberedOutside`,
  Medium) sale quando una concessione è usata fuori dalla sua zona,
  `tasselli.access.zone.widened` sale anche quando un tenant attiva `acceptRelaxations`, e
  il contatore `tasselli.access.relaxations` conta `remembered_factor` e `zone_step_up` per
  `issued`, `used`, `rejected` e `revoked`. `tasselli.access.audit.errors` ottiene le
  operazioni `purge_remembered`, `remembered_issue` e `remembered_rejected`; una
  concessione o una riga di rifiuto che il login non riesce a scrivere viene contata e
  scritta nel log e non fa mai fallire il login. (RFC 0002)
- Aggiornamento: con `RememberedFactor` l'host migra una quinta tabella,
  `authentication_remembered_factors`. Tasselli non include migrazioni: applica
  `RememberedFactorConfiguration` e `AuthenticationAccountConfiguration` al contesto di
  `AddTasselliAccessStore`, `RememberedFactorConfiguration` e
  `AuthenticationAuditAccessConfiguration` al contesto dello store EF delle sessioni, che
  deve raggiungere la stessa tabella (stesso schema, stesso database e stessa stringa di
  connessione), genera la migrazione e distribuiscila con il nuovo codice. La tabella
  contiene l'hash di ogni segreto, mai il segreto; il lavoro ospitato degli accessi elimina
  le righe 30 giorni dopo che sono scadute o state revocate, e la cancellazione del
  soggetto le elimina. Gli host che avvolgono lo store EF delle sessioni con un decorator,
  o che registrano header e cookie HTTP, leggano le note operative della guida. Disattiva
  `RememberedFactor` e lascia che le sessioni facciano il refresh, oppure revoca tutte le
  sessioni, prima di rimuovere `AddTasselliAccess`: senza di esso nulla controlla una
  sessione ricordata, che allora vive come MultiFactor completa finché la sua concessione
  non sarebbe scaduta. Non cambia nulla per un host che non imposta né `RememberedFactor`
  né `ZoneStepUp` né `AllowTenantRelaxation`: nessuna tabella, route, header, voce CORS,
  membro di risposta o errore all'avvio, e gli input facoltativi `rememberFactor` e
  `useRememberedFactor` sono accettati e ignorati. (RFC 0002)
- Sicurezza: un codice TOTP viene accettato solo nel suo intervallo di 30 secondi e,
  per un codice cambiato mentre veniva digitato, nei primi 10 secondi dell'intervallo
  successivo. Un codice di un intervallo non ancora iniziato viene rifiutato, mentre
  prima era accettato con un intervallo di anticipo, e l'intervallo precedente viene
  rifiutato dal decimo secondo in poi. Un'app di autenticazione con l'orologio in
  anticipo deve sincronizzarlo. Nessuna modifica di API o di schema.
- Correzione: un segreto TOTP salvato che non è Base32 valido faceva fallire con un
  errore del server ogni accesso e ogni verifica rafforzata TOTP di quell'account.
  Ora non verifica nessun codice, quindi la persona riceve la risposta del codice
  errato e può ancora usare un codice di recupero, e ogni verifica di questo tipo
  viene contata in `tasselli.authentication.undecodable_totp_secrets` sul meter
  `Tasselli.Authentication`. Lettere minuscole, spazi e padding `=` finale, frequenti
  nei segreti importati, ora sono accettati come la stessa chiave, e lo è anche un
  segreto la cui lunghezza non è un multiplo di 8 caratteri (per esempio 20): i bit
  dopo l'ultimo byte intero vengono ignorati, come li ignorano le app di
  autenticazione, dove prima dei bit diversi da zero facevano rifiutare il segreto.
  Tasselli scrive solo i segreti che genera, sempre in forma canonica; un host che
  importa segreti nel proprio store deve controllarli prima di scriverli.
- Correzione: `POST /action-confirmations/verify` accetta un body che omette `phrase`,
  come la guida della conferma delle azioni ha sempre detto, per una challenge che chiede
  solo una presa d'atto. Il body veniva rifiutato se non portava un `phrase: null`
  esplicito; ora la frase vale null per impostazione predefinita.
- Correzione: `MapTasselliIdentity` fa fallire l'avvio quando
  `StrongAuthenticationOptions.Methods` contiene `Passkey` e nessun `IPasskeyVerifier`
  è registrato, dove ogni route delle passkey rispondeva 500. Aggiornamento: chiamare
  `AddNativePasskeys` o registrare un verificatore, oppure togliere `Passkey` da
  `Methods`.
- Cambio di comportamento: un'autenticazione troppo vecchia per un requisito di
  endpoint, per `RequireCurrentAssuranceAsync` o per la gestione dei fattori risponde
  401 `Authentication.StepUpRequired` quando l'account ha un TOTP o una passkey che la
  verifica rafforzata accetta e la policy di verifica rafforzata consente di avviarla
  dalla sessione esistente, perché la risolve una prova TOTP o passkey. Rispondeva
  `Authentication.ReauthenticationRequired`, che ora significa che la risolvono solo
  una riautenticazione con password o provider, oppure un nuovo login: un account
  senza un fattore del genere, una prima registrazione di un fattore, una policy
  senza `AllowStepUpFromExistingSession`, o una sessione di impersonificazione. Il completamento del login, la verifica
  rafforzata Primary e la policy di sessione non cambiano.
- Correzione: il 400 `Authentication.InvalidInput` di un endpoint con conferma
  dell'azione indica nella descrizione il formato della chiave dell'operazione, da 16
  a 128 caratteri tra `A-Z`, `a-z`, `0-9`, `_` e `-`.
- Cambio di comportamento: una prova di verifica rafforzata che supera ogni controllo
  (emessa per questa sessione, non scaduta, non usata, emessa per la verifica
  rafforzata) ma è sotto il livello che la richiesta chiede, o sotto la garanzia della
  sessione stessa, viene consumata una sola volta per richiesta, e la richiesta
  riceve la risposta che riceve senza prova, di solito 401
  `Authentication.StepUpRequired`, dove rispondeva 400 `Authentication.InvalidProof` e
  non veniva consumata. Vale ovunque Tasselli legge l'header di verifica rafforzata:
  `RequireTasselliAssurance`, `AcceptTasselliStepUp`, `RequireTasselliTenantMfaAsync`,
  le route di revoca delle sessioni e `POST /action-confirmations/verify`. Ogni altra
  prova rifiutata risponde ancora 400 `Authentication.InvalidProof`, allo stesso modo.
  `StrongAuthenticationService.RedeemAsync` non cambia.

## 0.33.3 (2026-12-11)

- `NativePasskeyOptions.BrowserAndroidOrigins`: un elenco facoltativo, a
  confronto esatto, di origini `android:apk-key-hash:` che anche le sessioni
  browser e BFF accettano, per un'app Android che mostra il sito in una
  WebView. Vale per accesso con passkey, secondo fattore, step-up e
  registrazione. Vuoto per impostazione predefinita, e allora nulla cambia; una
  voce malformata ferma l'host all'avvio.

## 0.33.2 (2026-12-11)

- La riautenticazione con provider può accettare una sessione recente del
  provider, per provider e solo su scelta esplicita:
  `OidcProvider.ReauthenticationFreshness = RecentSession` con
  `ReauthenticationMaximumSessionAge` (da 1 minuto a `StepUpMaximumAge`,
  verificato all'avvio) accetta un `auth_time` entro quella durata, anche
  precedente all'avvio, e chiede al provider solo l'`auth_time` essenziale,
  senza `prompt=login` né `max_age=0`. È per i provider che non supportano la
  riautenticazione forzata, come Google, ed è più debole di un nuovo accesso o
  di una verifica rafforzata con password, passkey o TOTP; all'avvio viene
  registrato un avviso per ogni provider di questo tipo. `auth_time` resta
  obbligatorio e `iat` non lo sostituisce mai. La prova è marcata:
  `RecentProviderSession` sul completamento e su `VerifiedAuthentication`,
  `ValidatedOidcReauthentication.Freshness` e il codice di audit
  `Authentication.VerifiedRecentSession`. Un host con una propria
  `IOidcReauthenticationAuthority` passa la freschezza al nuovo overload di
  `CompletePrimaryStepUpAsync` con `recentProviderSession`. La `FreshLogin`
  predefinita mantiene il comportamento della 0.33.1, e le sue prove mantengono
  la forma salvata della 0.33.1. Nessuna modifica allo schema.
- Correzione della pagina dell'HTTP di identità, che diceva che Google rispetta
  `max_age`: Google invia `auth_time` solo con l'impostazione Session age
  claims di un'app verificata in produzione e non gli si può chiedere un nuovo
  accesso, quindi la `FreshLogin` predefinita lo rifiuta sempre. La pagina ora descrive le due
  modalità di freschezza, la configurazione di Google e il claim `auth_time` di
  Microsoft Entra ID per `FreshLogin`.

- Correzione del riempimento delle risposte alle richieste di reset della
  password, di link per email e di conferma email. Il riempimento terminava su
  un tick di timer, quindi la durata totale conservava il tempo di lavoro della
  richiesta modulo il tick (circa 1 ms su Linux e macOS, circa 15,6 ms per
  impostazione predefinita su Windows). Su tutte e tre le richieste, una che
  salta l'intent e la mail (un login sconosciuto, un limite pieno, o un
  account decoy nel reset e nel link per email) si poteva distinguere dai
  tempi da una che la invia, permettendo di enumerare gli account. Ora il
  riempimento ferma il timer con un margine di anticipo fisso (4 ms; 20 ms su
  Windows, un tick predefinito in più) e attende il resto con una breve
  attesa attiva, così termina al minimo e non su un tick di timer, a meno che
  il lavoro duri di più o che una macchina carica lo risvegli oltre il
  margine. Non termina più prima del minimo. Misurato su macOS; su Windows il
  margine deriva dal tick predefinito e non è stato misurato. Nessuna modifica
  alle opzioni o allo schema.

- I test di integrazione sono divisi in un progetto di test per area, così
  ogni pacchetto è coperto dalle suite che lo usano e la soluzione le esegue
  in parallelo; `verify --platform-tests`, `postgres` e `sqlserver` eseguono
  ogni progetto che contiene questi test. Nessuna modifica alle API o al
  comportamento; gli assembly pubblicati ora concedono `InternalsVisibleTo` ai
  nuovi progetti di test.

- Correzione della verifica dei codici di recupero: un codice malformato
  (lunghezza errata, un carattere non esadecimale, vuoto o oltre 128
  caratteri) rispondeva `InvalidProof` senza registrare il tentativo fallito,
  e la sfida restava inutilizzabile. Ora conta come tentativo fallito e la
  sfida si può ritentare, come con un codice TOTP errato. Un codice vuoto è
  `InvalidProof` invece di `InvalidInput`.

- Correzione di `Totp.Compute`: un valore di `digits` fuori da 6 a 8 lanciava
  una `ArgumentOutOfRangeException` con `ParamName` uguale a `step`. Ora
  indica `digits`; uno step negativo indica ancora `step`.

- Correzione di `TenantDatabaseWorkHintInterceptor`: una transazione
  eliminata senza commit non solleva alcun evento di rollback, quindi il suo
  hint in sospeso restava e il salvataggio successivo fuori da una
  transazione, o il commit successivo, sullo stesso contesto segnalava righe
  mai confermate. Ora l'hint appartiene alla transazione che ha salvato le
  righe e viene inviato solo quando quella transazione fa commit.

- Correzione di `LoginFlowService.StartDeferredAsync`: un `AccountResolution`
  con uno stato che non è un `AccountResolutionStatus` definito era trattato
  come attivo e avviava il login. Ora è rifiutato con
  `Authentication.InvalidInput`. Il login OIDC integrato lo rifiutava già
  prima della chiamata.

- Correzione del wrapper di assurance su un rifiuto di impersonazione che
  l'autorità o lo store dell'host sollevano tramite il costruttore pubblico di
  `StrongAuthenticationException`: rispondeva 409 senza oggetto di errore, e
  un `WriteDenial` personalizzato riceveva `null` come errore. Ora risponde
  con lo stesso rifiuto `Impersonation.ActorRefused` del wrapper.

- Una richiesta di link via email o di reset della password che dura
  esattamente la durata minima non registra più uno sforamento:
  `tasselli.email_link.overruns` e `tasselli.password_reset.overruns` contano
  solo le richieste che durano di più.

- Il pacchetto transitivo `Microsoft.Bcl.Cryptography` della dipendenza
  OpenID Connect è fissato alla versione corretta 10.0.16 (CVE-2026-128145).

- Nei percorsi honeypot una sequenza di barre conta come una sola, così una
  sonda come `//.env` o `//wp-admin/` è un hit; una barra codificata (`%2F`,
  che il server lascia codificata nel percorso della richiesta) conta come
  una barra, così anche `/.env%2F` è un hit. Anche un percorso configurato
  con barre ripetute o codificate viene normalizzato: se ora indica un
  endpoint mappato, l'avvio fallisce.

- Il rifiuto del mail sink per un dominio mittente troppo lungo ora indica il
  limite di 180 caratteri; prima il messaggio citava solo i caratteri
  ammessi.

- Anche `EfInteractiveSessionStore.ElevateSessionAsync` rifiuta l'elevazione
  di una sessione di impersonificazione con `Impersonation.ActorRefused`, come
  già faceva `InteractiveSessionService.ElevateAsync`: una chiamata diretta
  allo store poteva aprire una finestra oltre il limite assoluto
  dell'impersonificazione.

## 0.33.1 (2026-12-04)

- Correzione del `returnPath` della riautenticazione con provider: può avere
  una query, così una verifica rafforzata torna alla pagina che l'ha chiesta.
  Il percorso resta locale: al massimo 512 caratteri, nessuno schema, nessun
  `//` o `\`, nessun `#`, nessun carattere di controllo, nessun `%` prima della
  query, solo caratteri della query di RFC 3986 dopo, e nessuna codifica di
  `/`, `\`, `%` o di un carattere di controllo. Lo controllano la route di
  avvio e il bridge OIDC, e il bridge di nuovo sul contesto salvato al
  callback. Ogni altro flusso OIDC rifiuta ancora una query.
- Correzione della riautenticazione con provider per collegamenti e token
  Google con l'issuer senza schema `accounts.google.com`, che Google documenta
  accanto a `https://accounts.google.com`: il profilo Google accetta entrambi
  negli ID token, e il bridge e l'authority di riautenticazione li confrontano
  come quello https. Solo queste due stringhe esatte sono equivalenti.
- Una riautenticazione con provider rifiutata perché l'ID token non ha
  `auth_time` ora registra un avviso che nomina il provider e il claim. Il
  requisito non cambia. La pagina dell'HTTP di identità descrive come
  aggiungere `auth_time` come claim facoltativo in Microsoft Entra ID.
- Correzione di `UseBffClientIp` registrato due volte: la seconda esecuzione
  trovava l'header del segreto già rimosso e sostituiva `BffClientIpFeature`
  con una senza `AuthenticatedAddress`, mentre `RemoteIpAddress` teneva
  l'indirizzo inoltrato. Una richiesta che ha già la feature la mantiene;
  l'header del segreto viene comunque rimosso, anche con una feature impostata
  dal codice dell'host prima del middleware.

## 0.33.0 (2026-12-03)

- Breaking: un'esecuzione di cancellazione del soggetto è `Incomplete` finché è
  dovuta una ripetizione per la detection e quando `AccountRecreated` è vero;
  prima entrambi i casi rispondevano `Completed`. È nuovo
  `SubjectErasureReport.RerunAfter`: il `RerunAfter` più lungo tra gli store.
  La fase di detection conta il suo ritardo dall'evento di cancellazione, così
  una ripetizione con lo stesso `ErasureId` dopo `FlushInterval` non
  restituisce `RerunAfter` e completa, mentre una precedente restituisce il
  tempo che manca; prima ogni ripetizione ne chiedeva un'altra, e un host che
  la seguiva non si fermava mai.
- Breaking: uno store dichiarato che un partecipante di prodotto omette dal suo
  risultato viene riportato `Failed` con il nuovo `Erasure.StoreNotReported` e
  l'esecuzione resta `Incomplete`; prima veniva completato come `Done`.
  Restituisci una voce per ogni store dichiarato a ogni esecuzione, zeri
  compresi.
- Breaking: `AddTasselliDetectionErasure<TContext>` lancia
  `InvalidOperationException` quando `AddTasselliSecurityAlerts` non è
  registrato prima o usa un altro contesto; una fase di detection su un
  contesto senza segnali riportava `Done`.
- Breaking: la fase di identità della cancellazione del soggetto non elimina
  più i limiti di tentativi con chiave sul login di un login che
  `IAuthenticationAccountResolver` ora associa a un altro account (un
  indirizzo riassegnato non azzera più il limitatore di quella persona). Questi
  login, e quelli che il resolver non è riuscito a controllare, sono contati
  una volta per login normalizzato nel nuovo
  `SubjectErasureReport.LoginsSkipped`. Un resolver che lancia un'eccezione ora
  lascia `action_limits` `Partial` e l'esecuzione `Incomplete` invece di
  `Completed`. `ILegacySubjectEraser` ora salta ogni login che il resolver
  associa all'account sostitutivo, così il login attuale di un soggetto
  registrato di nuovo conserva i suoi limiti. Gli host senza resolver non
  cambiano.
- Breaking: `MailOutboxConfiguration` mappa una nuova colonna
  `SubjectKey` nullable (64 caratteri) su `mail_outbox` con un indice non
  filtrato. Genera e applica la migrazione prima del deploy; contiene un
  `AddColumn` e un `CreateIndex` su SQLite, PostgreSQL e SQL Server. Senza di
  essa falliscono ogni accodamento e la cancellazione della posta. Un host che
  non può ancora aggiungere la colonna chiama `Ignore(r => r.SubjectKey)`
  nell'hook `customize` e mantiene la cancellazione solo per grafia.
- Cambio di comportamento: un testo di anteprima di 1 o 2 caratteri nella
  cancellazione del soggetto viene saltato invece di rifiutare l'intera
  richiesta, e contato nel nuovo `SubjectErasureReport.PreviewTextsSkipped`;
  gli altri limiti della richiesta non cambiano. La lunghezza conta le unità di
  codice UTF-16, quindi viene saltato anche un nome di due ideogrammi o una
  singola emoji, e un'esecuzione con testi saltati risponde comunque
  `Completed`: controlla il conteggio e maschera tu quei nomi.
- Cambio di comportamento: un'esecuzione su un decoy della fase di posta non
  conta più la posta del decoy stesso: le righe in volo o con un'anteprima non
  decifrabile riportavano `Pending` o `Unreadable`, e così distinguevano il
  decoy da un soggetto senza nulla da cancellare.
- Cambio di comportamento: la retention dell'audit sceglie l'interruttore di
  cattura da mantenere come fa `ChainAuditCapturePolicy`: raggruppa gli
  interruttori per pattern analizzato anziché per chiave grezza dell'entità, e
  contano solo gli interruttori di cui la policy si fida (formato di payload
  corrente, hash del contenuto corrispondente, un "off" con la sua riga pending
  o di sigillo). Un interruttore più recente che la policy ignora non permette
  più alla retention di ritirare quello che la policy usa, e un interruttore
  non affidabile datato più avanti non ferma più un'esecuzione.
- `MailOutboxItem.Subject` indica l'account a cui è destinata una posta;
  l'outbox ne salva solo la chiave di account. La fase di posta della
  cancellazione del soggetto trova ogni riga con la chiave del soggetto
  qualunque sia la grafia del destinatario, con le sue righe del log delle
  consegne (tramite `OutboxItemId`) e la sua anteprima, e rimuove la chiave
  quando oscura la riga. Una riga di outbox con la chiave di un altro soggetto
  non viene mai eliminata né oscurata per grafia; le sue righe del log delle
  consegne vengono conservate solo finché la riga di outbox esiste e il log
  mappa `OutboxItemId`, altrimenti vengono oscurate per grafia come prima. Le
  righe senza chiave mantengono il confronto per grafia. La posta delle
  notifiche e dei digest porta il soggetto; impostalo sulla posta che accodi
  tu. `SubjectErasureStoreReport` aggiunge `MatchedBySubjectKey`,
  `MatchedByText` e `Protected`, che conta le righe a una grafia indicata che
  appartengono a un altro soggetto.
- `SubjectErasureOptions.StopProductsAfterFailure`, disattivata per
  impostazione predefinita, ferma i partecipanti `Product` non ancora eseguiti
  dopo il primo partecipante con uno store `Failed`. I loro store sono
  `Skipped` con il nuovo `Erasure.ParticipantNotRun`, l'esecuzione è
  `Incomplete` e una ripetizione con lo stesso `ErasureId` li esegue; gli store
  di Tasselli, la fase di identità e il secondo passaggio di notifiche e posta
  vengono sempre eseguiti.
- `SubjectErasureContext.EarlierStores` contiene i report degli store
  dell'esecuzione prima della chiamata di un partecipante, nell'ordine del
  report.
- La guida alla cancellazione del soggetto passa dalla pagina dell'access
  context a una pagina propria, "Cancellare un interessato", con i limiti della
  richiesta, la cancellazione a blocchi con un solo `ErasureId`, la tabella
  degli stati, la regola della ripetizione, l'ordine di fasi e partecipanti e
  l'avviso sulla grafia degli indirizzi di posta.
- Gli utenti che accedono solo tramite provider possono riautenticarsi presso il
  loro provider OIDC e ottenere una prova di verifica rafforzata Primary, così
  la registrazione di un TOTP o di una passkey porta la loro sessione a
  MultiFactor invece di rispondere `signInAgainForMfa`.
  `AddTasselliIdentityOidcReauthentication(challenge)` registra
  `TasselliOidcReauthenticationAuthority` come `IOidcReauthenticationAuthority`
  a meno che l'host non abbia registrato la propria, e `MapTasselliIdentity`
  mappa poi `POST /reauthentication/external/{providerId}/begin`
  (`{returnPath}`, risponde `{authorizationUrl}`) e
  `POST /reauthentication/external/complete` (risponde
  `{proof, assurance, expiresAt}`). Il delegato challenge avvia il redirect
  verso il provider, per esempio con `OidcLoginBridge.BeginAsync`. Sono offerti
  solo i provider con `SupportsReauthentication` a cui il soggetto è collegato;
  l'issuer e il subject attesi vengono dal collegamento salvato, il contesto
  lega la sessione, il suo client e le versioni dell'account lette all'avvio, il
  callback registra un passaggio monouso (un intent monouso e il cookie
  sigillato `__Host-tasselli-reauthentication`) e la prova porta l'`auth_time`
  del provider. Le sessioni native usano l'overload con `beginNative` e
  `completeNative`: l'avvio legge `{clientId}` e risponde la challenge dell'SDK
  `{challengeId, nonce, expiresAt}`, legata al client della sessione nativa, e
  `POST /reauthentication/external/{providerId}/native/complete` valida il token
  dell'SDK e risponde la prova nella stessa richiesta autenticata dal token.
  `returnPath` deve essere un percorso locale. L'avvio dell'applicazione
  fallisce quando l'`ILoginProviderLinks` mantiene il `FindLinkAsync`
  predefinito. La route di avvio usa i nuovi limiti `external.reauth` ed
  `external.network`, come ogni completamento nativo. Richiede un
  `IOneTimeIntentStore`.
- `ILoginProviderLinks.FindLinkAsync(subject, providerId)` restituisce il
  `LoginProviderLink(Issuer, ExternalSubject)` salvato di un soggetto, oppure
  null senza collegamento o con più di uno. L'implementazione predefinita lancia
  `NotSupportedException`; implementalo per usare la riautenticazione tramite
  provider.

### Aggiornamento alla 0.33.0

- Genera e applica la migrazione di `mail_outbox` prima del deploy: un
  `AddColumn` per la colonna nullable `SubjectKey` e un `CreateIndex`. Senza di
  essa falliscono ogni accodamento e la cancellazione della posta. Un host che
  non può ancora aggiungere la colonna chiama `Ignore(r => r.SubjectKey)`
  nell'hook `customize` e mantiene la cancellazione della posta solo per
  grafia.
- Registra `AddTasselliSecurityAlerts` sullo stesso contesto prima di
  `AddTasselliDetectionErasure<TContext>`: altrimenti la registrazione ora
  lancia un'eccezione.
- Gli host che leggono lo stato della cancellazione del soggetto trattano
  `Incomplete` come non concluso: un'esecuzione è `Incomplete` finché è dovuta
  una ripetizione per la detection (ripeti con lo stesso `ErasureId` dopo
  `RerunAfter`), quando `AccountRecreated` è vero, quando un partecipante di
  prodotto omette uno store dichiarato dal suo risultato
  (`Erasure.StoreNotReported`) e quando l'`IAuthenticationAccountResolver`
  lancia un'eccezione. I partecipanti di prodotto restituiscono una voce per
  ogni store dichiarato a ogni esecuzione, zeri compresi.
- Anche un'esecuzione `Completed` può lasciare dati che l'host deve gestire:
  controlla `PreviewTextsSkipped` (testi di anteprima di 1 o 2 caratteri,
  maschera tu quei nomi), `LoginsSkipped` (login che il resolver associa a un
  altro account o che non è riuscito a controllare) e `Protected` di ogni store
  (righe a una grafia indicata che appartengono a un altro soggetto).
- Imposta `MailOutboxItem.Subject` sulla posta che accodi tu, così la
  cancellazione della posta la trova con la chiave del soggetto; la posta
  senza di esso mantiene il confronto per grafia.
- Gli host che adottano la riautenticazione tramite provider implementano
  `ILoginProviderLinks.FindLinkAsync` e registrano un `IOneTimeIntentStore`:
  `AddTasselliIdentityOidcReauthentication` fa fallire l'avvio con una porta che
  mantiene il `FindLinkAsync` predefinito. Gli host che non lo registrano non
  vedono cambiamenti.

## 0.32.0 (2026-12-03)

- Breaking per i client nativi: una registrazione di un fattore completata con
  una prova primaria recente ora sostituisce i token di accesso e di refresh
  della sessione. Un client nativo deve salvare `accessToken` e `refreshToken`
  di quella risposta di registrazione; uno che li ignora resta con token che non
  funzionano più e deve accedere di nuovo. `POST
  /factors/totp/enrollment/complete` e `/factors/passkeys/enrollment/complete`
  portano una sessione Primary a MultiFactor, come farebbe un nuovo login con il
  primo fattore e il nuovo fattore, sia con MFA richiesta sia facoltativa,
  quando la registrazione porta una prova di verifica rafforzata di metodo
  Primary: la `proof` di `POST /reauthentication/password` o una emessa da
  `CompletePrimaryStepUpAsync`, inviata nell'header di verifica rafforzata con
  l'avvio della registrazione (registrata sulla challenge) o con il
  completamento, emessa per questa sessione (il suo binding e il suo id di
  sessione) ed entro `StepUpMaximumAge`. La sola sessione, o una che dimostra
  solo un secondo fattore, non viene mai innalzata, quindi una sessione rubata
  mentre è recente non ottiene MultiFactor. La sessione mantiene il suo id, il
  metodo del primo fattore e il suo istante di autenticazione, quindi un accesso
  o una password recenti sono ancora richiesti dove lo erano. Ogni token di
  accesso e di refresh emesso prima dell'innalzamento smette di funzionare (un
  vecchio token di refresh viene rifiutato senza la revoca per riuso), e la
  risposta contiene le nuove credenziali nella forma del login con
  `signInAgainForMfa: false`: nuovi cookie e `csrfToken` sul profilo browser,
  `accessToken`, `refreshToken` e il resto del grant sul profilo nativo. Senza
  la prova, o per una sessione con restrizioni, Recovery, MultiFactor o di
  impersonificazione, o modificata in modo concorrente, la registrazione riesce
  con `{signInAgainForMfa}` come prima. La rimozione di SetupRequired non cambia
  e avviene prima. Lo store scrive un audit
  `Authentication.SessionAssuranceRaised` e gli observer ricevono il nuovo
  `SecurityEventKind.SessionAssuranceRaised` con il fattore registrato come
  `Method`. `VerifiedAuthentication` e `ChallengeStepUp` ottengono `Method` e
  `SessionId`, e `AuthenticationCompletion` ottiene `SessionId`. Nuovo membro
  predefinito `IInteractiveSessionStore.RaiseSessionAssuranceAsync`, che uno
  store di terze parti lascia sollevare `NotSupportedException` per mantenere il
  comportamento precedente; lo store EF lo implementa senza modifiche allo
  schema.
- Cambio di comportamento: le connessioni degli hub ora si chiudono alla
  revoca, sull'hub di `AddTasselliRealtime<THub>` e sull'hub delle notifiche
  (un hub mappato solo con `MapTasselliRealtime` mantiene la chiusura alla
  scadenza). `AddTasselliRealtime` registra ogni connessione TasselliSession in
  un `RealtimeConnectionRegistry` e i servizi Tasselli pubblicano un
  `SessionEnd` verso ogni `ISessionEndChannel` dopo ogni scrittura confermata
  che termina sessioni (logout, revoche, invalidazione, impersonazione, replay
  del refresh, scritture di password e fattori, reset dei fattori,
  cancellazione, innalzamento alla registrazione), quindi le connessioni
  corrispondenti vengono interrotte subito. Una riautenticazione periodica
  (ogni 60 secondi per impostazione predefinita, `Full` o `StoreOnly`) limita
  una fine non consegnata. È attiva per impostazione predefinita in modalità
  `Full`, quindi un host esistente chiama di nuovo la sua sorgente del
  principal una volta al minuto per connessione; `StoreOnly` legge solo la riga
  della sessione, e un intervallo null la disattiva. `LocalSessionEndChannel`
  copre un solo processo;
  più processi dell'hub richiedono un canale distribuito e
  `RequireDistributedChannel` fa fallire l'avvio senza. Nuovi overload dei
  costruttori accettano `IEnumerable<ISessionEndChannel>`; i costruttori
  esistenti restano e non pubblicano nulla, e una chiamata che passa un `null`
  letterale nella posizione del nuovo parametro continua a usarli (i nuovi
  overload hanno `OverloadResolutionPriority(-1)`). Le sessioni di
  impersonazione portano il nuovo `InteractiveSessionDefaults.ActorKeyClaim`
  (`tasselli:actor_key`, la chiave dell'account dello staff), quindi le loro
  connessioni si chiudono con le fini dell'account dello staff.
- Cambio di comportamento per gli host con un solo database: una scrittura di
  record di audit (lo stream `Records`) in una partizione che inizia con
  `s{cifre}.` ma non rispetta la grammatica delle aziende (`s1.archive`,
  `s0.legacy`) ora fallisce con `Audit.InvalidPartition` e la sua modifica di
  business viene annullata. La retention non sa collocare una chain del
  genere, quindi le sue voci verrebbero conservate oltre ogni periodo di
  retention. Nello stesso rilascio, scrivi i nuovi record in una partizione
  senza prefisso o in `s0.c-{companyKey}` (una chain mantiene il suo nome: l'id
  della chain entra nell'hash di ogni voce). Le chain già scritte restano
  leggibili, esportabili e verificabili, e la retention continua a registrare
  un avviso per esse a ogni passaggio.
- Cambio di comportamento per la verifica dell'audit di una chain ritirata: un
  intervallo che finisce prima dell'origine della chain (`toSequence` sotto
  `RetiredThrough`) ora riporta il nuovo tipo di problema
  `AuditVerificationIssueKind.RangeRetired` e non è valido, sulla route di
  verifica, da `VerifySourceAsync` e `VerifyBundleAsync`, e in
  `tasselli-audit verify` (stato `retired`, codice di uscita 1). Prima era
  valido senza alcuna voce controllata. Il problema da solo non conta su
  `tasselli.audit.verification_failures`. Un intervallo che finisce all'origine
  o dopo è invariato, quindi la ripresa della retention verifica ancora.
- Cambio di comportamento per export e verifica dell'audit: una richiesta ora
  passa solo quando il wrapper di assurance di Tasselli vi ha imposto un
  requisito. La nuova feature di richiesta `IAssuranceVerifiedFeature` (in
  `Tasselli.Application.Security.StrongAuthentication`) porta il requisito
  risultante ed è impostata solo dopo che `RequireTasselliAssurance` ha
  ammesso la richiesta. Un host la cui convenzione `RequireStepUp` dichiarava
  soltanto un `IAssuranceRequirementMetadata` di un proprio tipo prima passava
  e ora fa fallire ogni richiesta; usa `RequireTasselliAssurance`. Le route di
  rivelazione dell'audit verificano la stessa feature rispetto alla loro
  soglia `MultiFactor`.
- Cambio di comportamento: `AddTasselliAuditSealer` (il sealer a database
  singolo) ora rifiuta di avviarsi quando l'host registra un proprio
  `ITenantDatabaseRouter`: le sue partizioni indicano i database, quindi usa
  `AddTasselliAuditTenantSealer`. Il router integrato a database singolo si
  avvia ancora con esso.
- Aggiunto il pacchetto `Tasselli.Tenancy.EntityFrameworkCore` (namespace
  `Tasselli.Tenancy`), il contratto per i database dei tenant condiviso da
  notifiche e audit trail: `TenantDatabase` con un indice stabile e non
  negativo, `TenantDatabaseAccess` (`Application`, `Sealer`, `Retention`) e
  `ITenantDatabaseRouter`. `AddTasselliSingleTenantDatabase<TContext>()`
  registra il router integrato per un solo database (indice 0 per qualsiasi
  contesto); il suo ruolo di conservazione non ricade mai sul principal
  dell'applicazione. `RequireTenantDatabaseAccess` aggiunge un controllo che
  ferma l'host prima dell'avvio di qualsiasi servizio ospitato quando il router
  elenca un indice negativo o duplicato, omette il database dell'account o non
  ha un principal di conservazione richiesto. `TenantDatabasePasses` esegue
  passate in background per database con parallelismo, attesa crescente
  quando non c'è lavoro, salto dopo un errore e suggerimenti, e
  `TenantDatabaseWorkHintInterceptor<TRow>` suggerisce un database dopo il
  commit di righe `TRow`.
- Aggiunto il pacchetto `Tasselli.Notifications.AspNetCore`:
  `MapTasselliNotifications(prefix, authorizationPolicy, rateLimitPolicy)`
  mappa le route della inbox (elenco, conteggio dei non letti, segna come
  letta, segna tutte come lette, scope, preferenze e impostazioni del digest).
  Entrambi i nomi delle policy sono obbligatori; il mapping lancia
  un'eccezione senza di essi o senza `AddTasselliNotifications`.
- Aggiunti i contratti delle notifiche in `Tasselli.Application.Notifications`:
  le porte `IInboxAccess`, `IInboxCatalogScope` e `IInboxRecipientDirectory`,
  `InboxPublication` e `IInboxPublisher`, `NotificationOptions`, i codici di
  errore `Notifications.*` e le regole su chiavi di tipo, scope e parametri in
  `NotificationKeys`. `AddTasselliNotificationTypes` registra tipi e
  concessioni; l'host non si avvia se una chiave è registrata due volte o se un
  tipo non è coperto da alcuna concessione, e i prefissi `tasselli.` per i tipi
  e `tasselli:` per gli scope sono riservati. Store, dispatcher e route
  arrivano in questa stessa release; i tipi esistenti di `IRealtimePublisher`
  non cambiano.
- Aggiunti `InboxMessagePattern`, `InboxPluralRules` e i tipi collegati in
  `Tasselli.Application.Notifications`: un formatter di testo semplice per i
  testi delle notifiche con segnaposto con nome e selezione `plural` (`=N` e le
  categorie cardinali CLDR), apostrofi ICU `DOUBLE_OPTIONAL`, pulizia di valori
  e output e tagli su un confine di elemento di testo. Le regole dei plurali
  per ar, cs, de, en, es, fr, hr, it, nl, pl, pt, ro, ru, sk, sl e uk
  provengono da una tabella generata da CLDR 49 con
  `tools/Tasselli.Notifications.Cldr.Tool`; un prodotto registra altri locale
  con `InboxPluralRules.With`. Il formatter non ha persistenza e nulla da
  migrare. La sintassi e la regola per i traduttori su `l''{name}` sono nella
  pagina sulla presentazione.
- Aggiunto lo store delle notifiche in `Tasselli.Infrastructure.Notifications`:
  `AddTasselliNotifications<TContext>()`, le undici tabelle con configurazioni
  `(schema, table, customize)` e `ApplyTasselliNotifications`,
  `INotificationWriter` (preparazione fuori dalla transazione, pubblicazione
  al suo interno), `IInboxPublisher`, la cache degli snapshot dei cataloghi
  con l'ultimo snapshot valido in caso di interruzione, i testi nei locale dei
  destinatari con una catena di ripiego in cui solo il pattern di base del
  locale predefinito può far fallire una pubblicazione, la guardia dello store
  (`Notifications.WrongStore`) e `INotificationInbox` con la visibilità da
  `JoinedAt`, un cursore keyset per database, l'unione con lo scope
  dell'account, la lettura singola, i watermark di "segna tutto come letto",
  le preferenze e le impostazioni del digest. Nuovi membri di
  `NotificationOptions`: locale, autorità del catalogo, durata e timeout della
  cache, `MaxGroupRecipients` (predefinito 10 000, da 1 a 1 000 000,
  verificato all'avvio) e un `PublishBudget` facoltativo per app publisher,
  disattivato per impostazione predefinita, che lancia `ActionLimit.Exceeded`
  prima di aggiungere qualsiasi cosa. `NotificationException` associa i codici
  a 404, 409, 400 e 429. Il writer rifiuta i tipi `tasselli.` e gli scope
  `tasselli:` e `Grant` rifiuta l'app publisher `tasselli`; gli avvisi di
  Tasselli non consumano mai il budget di pubblicazione, che è per app
  publisher. Le chiavi delle notifiche rifiutano i surrogati spaiati.
- Aggiunge il dispatcher delle notifiche in
  `Tasselli.Infrastructure.Notifications`:
  `AddTasselliNotificationDispatcher<TContext>()` con
  `NotificationDispatcherOptions`, un passaggio per database del router su
  `TenantDatabasePasses` e un segnale di lavoro sulle righe di consegna. Gli
  avvisi realtime vengono presi con un'istruzione controllata ciascuno e
  inviati al massimo una volta tramite la nuova porta `IInboxRealtimeChannel`
  come `InboxNotice`, il cui unico valore per il client è un `V` casuale.
  L'espansione della posta prende in lease una consegna, espande pagine di 200
  fuori da ogni transazione, salta i soggetti con Off o digest spento, rinnova
  il lease a ogni gruppo di 50 e accoda con chiavi di deduplicazione `tn:`,
  così un lease perso non invia mai due volte la stessa mail purché i marker
  dell'outbox siano mappati (senza, l'accodamento lancia un'eccezione); dopo
  6 tentativi, o con un cursore che non finisce mai, è Failed e lo snapshot
  dell'indirizzo e il cursore vengono cancellati. I destinatari del digest
  ricevono la mail dal digest, non dall'espansione.
  `AddTasselliNotificationWorkHint<TOtherContext>()` e il
  `NotificationWorkHintForwarder` pubblico segnalano un database il cui
  contesto è di un altro tipo. La
  conservazione elimina le notifiche scadute, le righe realtime concluse, i
  digest, i target di disiscrizione e le letture sotto un watermark.
  `NotificationMailTemplates.Packaged` include `tasselli.notification` in en e
  it. Le consegne di posta di un singolo soggetto memorizzano il soggetto nel
  cursore.
- Aggiunto il digest delle notifiche al dispatcher: i destinatari Daily e
  Weekly ricevono una mail per periodo all'ora del loro digest (e nel giorno
  ISO della settimana) nel fuso orario restituito dalla directory; un'ora che
  cade nel salto dell'ora legale passa al primo minuto valido e un'ora
  ripetuta prende la prima. Una pagina dell'espansione inserisce le righe di
  digest mancanti in una transazione breve, ogni blocco di al massimo 50 sotto
  un savepoint e un savepoint per riga dopo un conflitto, poi
  aggancia i suoi destinatari del digest in ordine crescente di chiave del
  soggetto con un aggiornamento controllato di `item_count` che riesce solo
  finché il digest è Pending; un periodo preso in carico o concluso passa al
  successivo, e dopo tre periodi l'elemento viene inviato subito. Un digest
  arrivato al suo istante viene preso in carico prima di leggerne gli
  elementi, scarta quelli letti e scaduti, tiene quelli che
  `VisibleItemsAsync` consente e viene inviato una sola volta con il nuovo
  template `NotificationMailTemplates.DigestKey`
  (`tasselli.notification-digest`, en e it, al massimo 50 elementi e il
  conteggio dei restanti) e una chiave di deduplicazione `td:`; il digest e
  le sue righe di destinatario si chiudono in una transazione.
  `notification_digests` acquista le colonne nullable `SubjectAuthority` e
  `SubjectUserId`, che l'invio passa alle porte e la fine del digest
  cancella; la 0.31.0 non ha tabelle delle notifiche, ma un database di
  sviluppo creato da una pre-release della 0.32 ha bisogno delle due colonne.
- Aggiunta la disiscrizione con un clic (RFC 8058) per la posta delle
  notifiche: la posta di un tipo non obbligatorio, immediata o di digest,
  porta `List-Unsubscribe` e `List-Unsubscribe-Post` con un URL https fatto
  di `PublicUnsubscribeOrigin` (o `PublicOrigin`), il nuovo `UnsubscribePath`
  (predefinito `/notifications/unsubscribe/`) e un token; la posta
  obbligatoria non porta nessuno dei due.
  `MapTasselliNotificationUnsubscribe(pattern, rateLimitPolicy)` in
  `Tasselli.Notifications.AspNetCore` mappa una route anonima, con rate
  limiting e senza antiforgery: una POST `application/x-www-form-urlencoded` o
  `multipart/form-data` di al massimo 8 KiB con `List-Unsubscribe=One-Click`
  spegne il target e ogni POST risponde lo stesso 200 vuoto; una GET non cambia
  nulla e risponde 303 verso il nuovo `NotificationOptions.PreferencesUrl` o
  404. Il token è `u1.` + base64url di id della chiave, indice dello store, id
  del target e istante di emissione + `.` + base64url del suo HMAC-SHA256,
  firmato dalla prima delle nuove `NotificationOptions.UnsubscribeKeys` e
  verificato da tutte; vale per `UnsubscribeTokenLifetime` (180 giorni, da 7 a
  365). Un token di tipo imposta a Off la posta di quel tipo nello scope e un
  token di digest spegne l'interruttore del digest dello scope, ognuno
  ignorato quando il soggetto ha cambiato quella scelta dopo l'emissione del
  token. Le righe target vengono scritte una volta per lotto ed estese circa
  ogni 30 giorni, così un link sopravvive alla conservazione delle notifiche.
  L'avvio fallisce senza una chiave, e il dispatcher senza un'origine di
  disiscrizione, quando un tipo non obbligatorio consente la posta. Nuovi
  `INotificationUnsubscriber`, `NotificationUnsubscribeKey` e
  `NotificationUnsubscribeOutcome` in `Tasselli.Application.Notifications`. Il
  percorso contiene il token: oscuralo nei log del proxy e di hosting. Un
  digest il cui interruttore è spento al momento dell'invio ora è Skipped,
  così una disiscrizione ferma anche il digest in attesa. La cancellazione del
  soggetto elimina i target di disiscrizione prima delle altre righe delle
  notifiche.
- Aggiunto l'hub delle notifiche a `Tasselli.Notifications.AspNetCore`:
  `AddTasselliNotificationHub`, `MapTasselliNotificationHub(route, policy)` e
  `TasselliNotificationHub` con `Watch(scope)`, una chiamata ogni 2 secondi,
  che entra nei gruppi del soggetto, dello scope dell'account e del lettore
  nominati dal nuovo `InboxRealtimeGroups`; i rifiuti arrivano al client come
  `HubException: Notifications.Denied` o `Notifications.Unavailable`.
- `AddTasselliNotificationHub` registra l'`IInboxRealtimeChannel` con cui il
  dispatcher delle notifiche invia, a meno che l'host non ne abbia registrato
  uno proprio prima, o lo sostituisca con `AddSingleton`: `inbox` con `{ v }` al gruppo dell'hub che `Watch` apre per lo scope
  e i destinatari della notifica, così gli avvisi inviati raggiungono solo chi
  osserva quello scope.
- Aggiunte le notifiche di sicurezza di Tasselli:
  `AddTasselliSecurityNotifications()` in
  `Tasselli.Infrastructure.Notifications`, con `SecurityNotificationTypes` e
  `SecurityNotificationOptions` in `Tasselli.Application.Notifications`. Un
  `IPostLoginHook` e un `ISecurityEventObserver` pubblicano undici tipi al
  soggetto in `tasselli:account`: signed-in (solo in-app salvo
  `SignedInMail`), password cambiata, reimpostata e reimpostazione emessa,
  fattore aggiunto e rimosso, codici di recupero rigenerati, fattori
  reimpostati e provider di accesso scollegato (obbligatori, in-app e posta
  salvo `Mail` a false) e, con `ImpersonationNotices`, inizio e fine
  dell'impersonificazione (opt-in, in-app, modificabili; la loro preferenza è
  salvata una volta nello store dell'account e l'elenco delle preferenze li
  mostra in ogni scope). I testi vengono da un catalogo incluso dell'app
  `tasselli` in en e it, letto con tenant null e sovrascrivibile nel catalogo
  base dell'operatore. Ogni avviso usa un token proprio entro
  `PublishTimeout` (2 secondi) e i fallimenti sono contati su
  `tasselli.notifications.security.failed`; hook ed eventi ripetuti sono
  duplicati. La consegna di posta conserva come snapshot l'indirizzo della
  directory letto alla pubblicazione, e un avviso pubblicato senza indirizzo
  non viene inviato per posta. Al massimo 64 pubblicazioni sono in sospeso
  insieme; un avviso oltre il limite viene scartato e contato. I testi di
  sicurezza attendono la sorgente del catalogo al massimo 250 ms (o un quarto
  di `PublishTimeout`); il controllo all'avvio attende fino a
  `CatalogTimeout`, così verifica l'override dell'operatore. Un `DefaultLocale` diverso da en o it fa
  fallire l'avvio, a meno che l'operatore non fornisca ogni chiave di
  sicurezza nel catalogo base di quella lingua. Nessun flusso di
  autenticazione cambia.
- Cambio di comportamento per l'export dell'audit con `protected=true`: ora
  rispetta la soglia minima della rivelazione. Lo step-up imposto
  (`IAssuranceVerifiedFeature`) deve essere almeno `MultiFactor` entro 15
  minuti, altrimenti l'export risponde 403
  `Audit.ProtectedExportStepUpTooWeak`; una sessione di impersonificazione
  viene rifiutata con 409 `Impersonation.ActorRefused` (azione
  `tasselli.audit-export`) anche quando le route consentono
  l'impersonificazione. Gli export senza `protected` mantengono lo step-up
  dell'host. Gli export protetti sono disattivati finché l'host non indica
  una policy di rate limiting nella nuova `ProtectedExportRateLimitPolicy`:
  senza di essa, `protected=true` risponde 403
  `Audit.ProtectedExportUnavailable` e gli export semplici funzionano come
  prima, quindi un host che esporta solo catene semplici non cambia nulla.
  Una volta indicata, la policy si applica a ogni export, quindi per limitare
  solo gli export protetti limita ogni export che porta il parametro
  `protected` (`Request.Query.ContainsKey("protected")`): la route ne
  interpreta il valore senza distinguere maiuscole e minuscole. Un host il
  cui `RequireStepUp` chiede meno di `MultiFactor` entro 15 minuti non può
  più esportare valori protetti finché non lo alza, e così alza anche gli
  export semplici.
- Aggiunta la fase delle notifiche della cancellazione del soggetto:
  `AddTasselliNotificationErasure()` e `SubjectErasureStage.Notifications`
  (150), eseguita dopo il primo passaggio della posta e di nuovo dopo la fase di
  identità in ogni database elencato dal router, compreso il database
  dell'account. Le notifiche indirizzate al
  soggetto vengono eliminate con tutto ciò che ne dipende; quelle che ha
  scritto o che lo menzionano restano, con l'autore rimosso, `MailAddresses` e
  `PreviewTexts` sostituiti in titoli e testi, il link conservato e i
  parametri svuotati (così anche le notifiche
  `tasselli:account` la cui chiave sorgente nomina il soggetto come staff che
  impersona, con la sua chiave dell'account o lo SHA-256 di un valore di
  `ActorKeys`, sostituita con un token casuale); gli snapshot dell'indirizzo delle
  consegne uguali a uno dei `MailAddresses` vengono rimossi; le sue letture, i
  watermark di lettura, le preferenze, le impostazioni del digest, i digest, le
  righe dei destinatari e i target di disiscrizione vengono eliminati. Il
  report contiene una voce `notifications:<index>` per database, e un database
  che fallisce lascia l'esecuzione `Incomplete` per una nuova esecuzione con lo
  stesso `ErasureId`.
- Documentate le notifiche con un database per tenant: il router dell'host, un
  database dell'account con un altro tipo di contesto, il controllo dello store
  (un contesto che il router non sa collocare e lo scope dell'account su un
  database di tenant vengono rifiutati) e il cursore unito tra i database.
- Aggiungi chiavi stabili dei campi di audit e suggerimenti di
  visualizzazione: `Field(property, key, hint)` su `IsAuditedRecord` nomina un
  campo con una chiave invece del percorso della proprietà, e `AuditFieldHint`
  (`Text`, `Number`, `Decimal`, `Boolean`, `Date`, `DateTime`, `Enum<T>`,
  `Reference`) dice ai lettori come mostrarlo. `AuditFieldChange` ottiene
  `Format`, `OldLabel`, `NewLabel` e `ReferenceType`. Una voce con un campo
  con suggerimento è scritta nel formato di payload 2 (`PayloadVersion`
  2; `format`, `ref`, `oldLabel`, `newLabel`); tutte le altre voci restano nel
  formato 1, byte per byte, e le catene esistenti si verificano invariate.
  Adottare una chiave su un campo che ha voci ne cambia il nome e divide la
  sua storia. `AuditModelSnapshot.Describe(model)` restituisce come testo
  chiavi, acquisizioni, suggerimenti ed etichette enum controllate, per un
  test di snapshot.
- Aggiunti all'audit trail gli scope di partizione, la protezione del database
  e la cattura per azienda. `IAuditScope.BeginPartition(partition, authority)`
  (un membro predefinito che solleva `NotSupportedException`) manda ogni voce
  di un flusso in una partizione; `AuditScopeState` ottiene `Partition` e
  `PartitionAuthority`, `Begin` li mantiene, e l'autorità della partizione è
  l'`Authority` della voce quando non ne viene data un'altra. Al suo interno il
  resolver può rispondere solo `default` o quella partizione, un cambio della
  colonna dell'azienda fallisce ancora con `Audit.PartitionChanged`, e un
  attore `User` con un contesto di un'altra partizione viene rifiutato.
  `AuditPartitions.Company` e `TryParse` costruiscono e leggono
  `s{Index}.c-{companyKey}[.{retentionClass}]`. Con un `ITenantDatabaseRouter`
  diverso da quello singolo incluso, o con qualsiasi router quando è impostato
  `AuditPartitionOptions.PrefixedPartitionsOnly`, ogni scrittura deve usare
  questa grammatica e nominare il database a cui il contesto è connesso,
  altrimenti `Audit.InvalidPartition` e non viene aggiunto nulla; le partizioni
  senza prefisso, `default` compresa, sono rifiutate dal primo rilascio, senza
  impostazioni che le ammettano. Gli host con un solo database (nessun router, o
  quello incluso senza quella scelta) mantengono le loro partizioni senza
  prefisso e non eseguono la protezione del database, ma rifiutano una
  partizione di azienda di un altro indice e una partizione con prefisso fuori
  dalla grammatica delle aziende. Nota di aggiornamento: il sealer dei tenant tratta una chain
  precedente alla 0.32 con un nome come `s<n>.x` (con prefisso, fuori dalla
  grammatica delle aziende) come estranea e non la sigilla mai. Il nome di una
  partizione non si può cambiare (l'id della chain entra nell'hash di ogni
  voce): esporta una tale chain sulla 0.32, smetti di scriverci e scrivi le
  nuove voci nelle partizioni delle aziende prima di adottare il sealer dei
  tenant. `IAuditCapturePolicy`
  decide per partizione e tipo di
  entità se una voce viene scritta (le voci saltate si contano su
  `tasselli.audit.capture_skipped`); `AddTasselliChainCapturePolicy()`
  registra `ChainAuditCapturePolicy`, che segue le voci di interruttore
  `tasselli.audit-capture` scritte da `IAuditCaptureSwitch` nella chain
  dell'azienda (un interruttore richiede un'autorità; le righe illeggibili,
  datate avanti, alterate o "off" senza registrazioni sono ignorate e contate
  su `tasselli.audit.capture_switches_ignored`; in cache vanno solo le
  risposte "on"). `Tasselli.Auditing.EntityFrameworkCore` e `Tasselli.Infrastructure`
  ora referenziano `Tasselli.Tenancy.EntityFrameworkCore`.
- Aggiunti `AddTasselliAuditTenantSealer<TContext>()` e `AuditTenantSealer`,
  che sigillano le chain di audit di ogni database di un
  `ITenantDatabaseRouter` tramite il suo ruolo `Sealer`, con manutenzione per
  database e un suggerimento di lavoro su `TContext`. Una chain il cui
  prefisso `s{Index}.` indica un altro database non viene sigillata e viene
  contata su `tasselli.audit.foreign_chains`. Le chain legacy senza prefisso
  come `Records:default` vengono sigillate, poi chiuse con un checkpoint
  finale ancorato dopo `OrphanAge` senza attività; una chain chiusa non riceve
  altri sigilli (`tasselli.audit.closed_chain_pending`) e il proprietario di
  lease `tasselli:closed` è riservato. L'host deve impostare
  `PrefixedPartitionsOnly` per dichiarare che nessun nodo scrive più
  partizioni senza prefisso. Il nuovo metodo di interfaccia predefinito
  `IAuditCheckpointAnchor.AnchorAsync(checkpoint, databaseIndex, ...)` riceve
  l'indice del database del checkpoint finale di una chain legacy. `EfRecordsChainSource`
  ottiene un costruttore che apre i contesti tramite un delegato, e i rifiuti
  dei checkpoint sono tenuti per database e chain. Nessuna modifica allo
  schema o agli hash: le chain esistenti si verificano come prima.
- Export e verifica dell'audit raggiungono i database dei tenant.
  `AddTasselliAuditExport` registra `IAuditChainSources` (in
  `Tasselli.Auditing`): dove lo scrittore richiede partizioni con prefisso (un
  `ITenantDatabaseRouter` dell'host, o qualsiasi router con
  `PrefixedPartitionsOnly` del nuovo tipo pubblico di opzioni
  `AuditPartitionOptions` in `Tasselli.Auditing.EntityFrameworkCore`,
  impostato anche da `AuditTenantSealerOptions.PrefixedPartitionsOnly`), una
  chain Records viene letta tramite il router dal database indicato dal
  prefisso `s{Index}.` della sua partizione, aperto come principal
  applicativo, quindi non serve alcun `IDbContextFactory<TContext>`, e
  l'`IAuditChainSource` Records di `AddTasselliAuditTrail` ora si risolve anche
  senza. L'host rifiuta di avviarsi con questa scelta e senza router. Altrove
  (nessun router, o quello incluso senza la scelta) rispondono le sorgenti
  registrate, come prima, salvo che una partizione di azienda che indica un
  indice diverso da 0 risponde 404 invece di essere letta dall'unico database.
  Una
  chain legacy senza prefisso si raggiunge solo indicando il database:
  `IAuditChainSources.ForDatabaseAsync`, `AuditExportRequest.Database` o
  l'estensione `ExportAsync(output, TenantDatabase, request)`, e sulle route il
  parametro di query `database`, solo per gli amministratori, che richiede il
  nuovo `AuditExportRouteOptions.LegacyChainPermission` facoltativo oltre al
  permesso di export o di verifica. `AuditExporter` ottiene un parametro
  facoltativo `IAuditChainSources` nel costruttore, che ne cambia la firma
  binaria: ricompila il codice che costruisce `AuditExporter`. Il recorder delle ispezioni
  degli accessi accetta anche `Audit.Revealed`, `Audit.Viewed` e
  `Audit.Retired` (nuove costanti di `AuditInspection`); nessun contenuto
  sottoposto a hash cambia e non c'è nulla da migrare.
- Un accesso a una chain legacy registra il database letto:
  `AuditInspection.Database` e `AccessInspectionDetails.Database` (inclusi nel
  digest dell'ispezione e nel JSON dell'evento solo quando valorizzati, salvati
  come `{chainId}@{indice}` nella colonna della chain esistente, senza
  migrazione), e un'etichetta `database` nel manifest dell'export. Una riga di
  ispezione scritta a mano prima della 0.32 la cui colonna della chain finisce
  con `@<cifre>` dopo un id di chain valido ora si legge come se nominasse un
  database. Ispezioni e
  bundle senza database restano identici byte per byte a prima. Un'ispezione
  con un database lo aggiunge al digest sottoposto a hash, quindi lo strumento
  0.31 dichiara BROKEN (`ContentMismatch`) un bundle della chain degli accessi
  che ne contiene una: verifica questi bundle con lo strumento 0.32, e dopo il
  primo accesso a una chain legacy non tornare alla 0.31 né eseguire insieme
  sealer degli accessi 0.31 e 0.32. Il recorder
  delle ispezioni ora rifiuta con `Audit.InvalidPartition` un id di chain che
  non si interpreta.
- Aggiunta l'API di lettura dell'audit. `AuditPayload.Read` analizza i payload
  memorizzati di formato 1 e 2 senza i valori Protected o Excluded.
  `IAuditEntryReader`, `AuditEntryQuery`, `AuditEntryView`, `AuditEntryPage`,
  `AuditEntryOrder`, `IAuditReadAccess` e `AuditReader` (in
  `Tasselli.Auditing`) paginano la chain Records di una partizione dalla più
  recente per tempo di registrazione o per sequenza di sigillatura, con un
  cursore opaco legato alla sua query, un tipo di entità o un prefisso `app.`,
  chiave di entità, azione e intervallo di tempo;
  `AddTasselliAuditEntryReader<TContext>()` registra il lettore EF, che segue
  la regola dell'export per i database dei tenant. `MapTasselliAuditEntries`
  (in `Tasselli.Auditing.AspNetCore`) mappa `GET {prefix}/records/entries`,
  `/{id}` e le loro forme `/reveal` dietro `ReadPermission`,
  `IAuditReadAccess` (null risponde 404) e `ReadRateLimitPolicy`; le
  rivelazioni aggiungono `RevealPermission`, `MayReveal`, uno step-up recente
  di almeno `MultiFactor` entro `RevealMaximumAge` (5 minuti per impostazione
  predefinita, al massimo 15, verificato alla mappatura e a ogni richiesta),
  `RevealRateLimitPolicy`, rifiutano l'impersonificazione, servono al massimo
  20 voci e registrano `Audit.Revealed` prima del corpo (503 quando fallisce).
  `RecordViews` (disattivato per impostazione predefinita) registra
  `Audit.Viewed`. Migrazione: `audit_entries` ottiene l'indice `(ChainId,
  EntityType, EntityKey, RecordedUtcTicks, Id)` e `(ChainId,
  RecordedUtcTicks)` diventa `(ChainId, RecordedUtcTicks, Id)`; `Format` di
  `authentication_audit_inspection` passa da 16 a 80 caratteri. Nessun
  contenuto sottoposto a hash cambia.
- Aggiunta la retention dell'audit per checkpoint. `AddTasselliAuditRetention`
  e `AuditRetention` ritirano le posizioni di una chain Records fino a un
  checkpoint firmato più vecchio del periodo di retention della classe della
  chain (`AuditRetentionOptions.Classes`, `""` per le partizioni senza classe,
  `r2` per `s12.c-acme.r2`). Un'esecuzione completa prima un ritiro interrotto,
  verifica l'intervallo, registra `Audit.Retired` nella chain di accesso, attende
  fino ad `AttestationTimeout` il sigillo di quell'evento da parte del sealer di
  accesso e ne usa l'ora come `RetiredUtcTicks`, firma il ritiro con una chiave
  di retention separata (`AuditRetentionOptions.Signing`, codifica `retirement`
  propria, mai una chiave di checkpoint), lo salva nella nuova tabella
  `audit_retirements` (`ApplyTasselliAuditRetirements`, unica per chain e
  sequenza; i consumer generano una migration), lo ancora con il nuovo membro
  predefinito `IAuditCheckpointAnchor.AnchorRetirementAsync` e cancella le
  righe ritirate a blocchi idempotenti. Un'esecuzione con un'ora di sigillo
  precedente al checkpoint più la retention minima della classe, o che va in
  timeout, viene rifiutata e contata su `tasselli.audit.retirements_refused`.
  Un'esecuzione si ferma sotto l'ultimo interruttore di cattura di ogni pattern
  non datato più di due minuti avanti (e ogni interruttore nei due minuti
  precedenti o datato più avanti), così un interruttore ritirato
  non riattiva mai la cattura; registrare di nuovo lo stesso interruttore
  permette alla retention di superarlo.
  L'host di retention registra solo sorgente e recorder della chain di accesso
  (nuovo `AddTasselliAccessChainRecorder`) e non si avvia senza di essi, senza un
  principal di retention, con un firmatario di checkpoint o un sealer qualsiasi
  nello stesso container, o con una chiave di retention che condivide id o
  chiave pubblica con una chiave di checkpoint nota. Il verificatore fa partire una chain ritirata dall'origine firmata
  (nuovi membri predefiniti `IAuditChainSource.ReadOriginAsync`, `FindSealAsync`
  e `CountSealedAsync`), segnala `RetirementInvalid` e `RetirementUnattested` e
  riporta `RetiredThrough`, `RetirementPending` e `AnchorsRetired`;
  `AuditVerificationKeys` aggiunge `RetentionKeys` e `MinimumRetention`,
  `AuditExportOptions` le stesse due impostazioni, e la route di verifica le usa
  insieme alla chain di accesso. Le esportazioni di una chain ritirata scrivono
  il ritiro come `origin` del manifest; in un bundle solo una ricevuta di ancora
  con marca temporale, letta da un `IAuditReceiptTime` dell'host, attesta l'ora
  del ritiro. `tasselli-audit verify` accetta `--retention-keys` e
  `--minimum-retention <classe>=<giorni>d` e rifiuta senza di essi un bundle con
  un'origine. Lo strumento 0.31 ignora `origin` e dichiara valido un tale
  bundle come esportazione parziale ogni volta che le voci conservate sono
  integre, senza controllare il ritiro: verificare i
  bundle ritirati con lo strumento 0.32. I permessi documentati aggiungono il
  principal di retention, `SELECT` su `audit_retirements` per l'applicazione e
  il sealer e il `SELECT` mancante del sealer su
  `authentication_audit_inspection`; lo script PostgreSQL ora gira nei test.
  `AuditInspection.EventId`, solo per la retention, dà l'id all'evento
  `Audit.Retired` registrato. Chain e hash esistenti non cambiano. Una verifica
  VALID copre solo `[FromSequence, to]`: un giudizio su una chain ritirata
  richiede `RetiredThrough` con l'ora attestata, da una ricevuta con marca
  temporale o da una verifica dal database. I controlli sul ritiro di un bundle
  rilevano un'origine modificata, non un'origine rimossa: il manifest non è
  firmato, quindi un bundle senza `origin` si verifica come un'esportazione
  parziale dal suo `FromSequence`.

### Aggiornamento alla 0.32.0

- I client nativi che completano la registrazione di un fattore con una prova
  primaria di verifica rafforzata devono salvare `accessToken` e `refreshToken`
  di quella risposta; i token che avevano smettono di funzionare. I client che
  non inviano la prova non vedono cambiamenti.
- Gli host che eseguono l'hub in più di un processo registrano un
  `ISessionEndChannel` distribuito: `LocalSessionEndChannel` chiude le
  connessioni solo nel proprio processo. Imposta `RequireDistributedChannel`
  per far fallire l'avvio senza.
- Le route di export e verifica dell'audit, e ogni convenzione di verifica
  rafforzata dell'host davanti a esse, usano `RequireTasselliAssurance`: i
  metadati di assurance di un tipo proprio dell'host ora fanno fallire ogni
  richiesta.
- Genera e applica le migrazioni dell'audit prima della distribuzione: i nuovi
  indici di `audit_entries`, il `Format` più ampio di
  `authentication_audit_inspection` e, per gli host che mappano
  `ApplyTasselliAuditRetirements`, la tabella `audit_retirements`. Applica la
  migrazione dell'identità prima di mappare le route di reveal o di attivare
  `RecordViews`.
- Applica i nuovi grant: `SELECT` su `audit_retirements` per i principal
  dell'applicazione e del sealer, il principal di retention se ritiri voci, e
  `SELECT` su `authentication_audit_inspection` per il principal del sealer.
- Gli host con un database per tenant procedono in quest'ordine. Prima, sulla
  0.32.0 e prima di registrare un proprio router o di impostare
  `PrefixedPartitionsOnly`, esportano ogni partizione con prefisso fuori dalla
  grammatica delle aziende (come `s1.legacy`): dopo, export e verifica non la
  raggiungono e il sealer per tenant non la sigilla mai, quindi smettono di
  scriverci. Poi, in un'unica distribuzione, perché ogni parte senza le altre
  rompe l'host: registrano un `ITenantDatabaseRouter` il cui `AllAsync` elenca
  ogni database dei tenant e l'`AccountDatabase` e il cui `ForIndexAsync`
  risponde per ogni indice elencato, altrimenti l'host non si avvia; portano
  ogni partizione a `s{Index}.c-{company}`, perché una scrittura in `default` o
  in un'altra partizione senza prefisso ora fallisce con
  `Audit.InvalidPartition` e annulla la sua modifica di business; sostituiscono
  `AddTasselliAuditSealer` con `AddTasselliAuditTenantSealer`
  (`AddTasselliAuditSealer` rifiuta di avviarsi accanto a un router dell'host) e
  impostano `PrefixedPartitionsOnly`, tramite `AuditPartitionOptions` anche su
  ogni nodo che legge il change log o esporta senza sigillare. Il sealer per
  tenant poi sigilla e chiude le vecchie chain senza prefisso quando sono ferme
  da `OrphanAge`; le voci scritte in una di esse dopo la chiusura non vengono
  mai sigillate, e il parametro `database` le raggiunge. Aggiungono per ultimi
  l'host di retention, le sue chiavi e il suo principal, dopo che le chain sono
  verificate sulla 0.32.0.
- Gli host con un solo database che scrivono record di audit in una partizione
  `s{cifre}.x` fuori dalla grammatica delle aziende scrivono i nuovi record in
  una partizione senza prefisso o in `s0.c-{companyKey}` nello stesso rilascio:
  queste scritture ora falliscono. La vecchia chain mantiene il suo nome e resta
  leggibile, esportabile e verificabile.
- Gli host che esportano valori protetti impostano
  `ProtectedExportRateLimitPolicy` e portano la verifica rafforzata dell'export
  almeno a `MultiFactor` entro 15 minuti; fino ad allora `protected=true`
  risponde 403. Gli export semplici non richiedono nulla.
- Verifica i bundle di chain ritirate, e i bundle della chain degli accessi
  che contengono un'ispezione di una chain legacy, con lo strumento
  `tasselli-audit` 0.32: lo strumento 0.31 ignora `origin` e dichiara valido un
  bundle parzialmente ritirato ogni volta che le voci conservate sono integre,
  senza controllare il ritiro, e dichiara BROKEN un bundle della chain degli
  accessi con un'ispezione di una chain legacy. Dopo il primo accesso a una
  chain legacy non tornare alla 0.31 né eseguire insieme sealer degli accessi
  0.31 e 0.32.
- Gli host che adottano le notifiche mappano le tabelle delle notifiche e
  generano la migrazione in ogni database che contiene notifiche
  (`docs/translations/it/notifications.md`, "Prima di andare in produzione").
  Un database di sviluppo creato da una pre-release della 0.32 ha bisogno anche
  delle due nuove colonne di `notification_digests`.
- Un `IAuditScope` personalizzato lancia `NotSupportedException` da
  `BeginPartition` finché non lo implementa, e un `IInteractiveSessionStore` di
  terze parti mantiene il comportamento precedente alla registrazione finché
  non implementa `RaiseSessionAssuranceAsync`.

## 0.31.0 (2026-12-02)

- Breaking: `OidcProvider.Scopes` usa per impostazione predefinita
  `openid email profile` per i profili Google e Microsoft. Entrambi inviano il
  claim `name` solo con `profile`, e Google invia `picture` solo con esso
  (Microsoft non lo invia); con il precedente valore predefinito `openid email`
  `OidcExternalIdentity.DisplayName` era sempre null per questi provider, e
  `PictureUrl` per Google. Apple mantiene `openid email`: non ha uno scope
  `profile`, e il suo nome arriva solo nel campo `user` non firmato del primo
  accesso, che Tasselli ignora. Uno `Scopes` esplicito sostituisce ancora
  esattamente il valore predefinito. Il valore predefinito segue il profilo
  passato al costruttore; un successivo `with { Profile = ... }` mantiene il
  valore predefinito precedente. Dopo l'aggiornamento le schermate di consenso
  di Google e Microsoft per login web, collegamento e riautenticazione chiedono
  anche il profilo di base. Per mantenere la richiesta precedente, imposta
  `Scopes = ["openid", "email"]` su quei provider. Il consenso degli SDK nativi
  si configura separatamente e non cambia.

## 0.30.0 (2026-12-01)

- Aggiunta della conferma email tramite link vincolato al soggetto e codici
  raggruppati di sei caratteri (numerici o alfanumerici maiuscoli). Gli host
  possono registrare le route di richiesta e riscatto protette dalla sessione
  con `MapTasselliEmailConfirmation`. La modalità con codice richiede una chiave
  dedicata, limita i tentativi e sostituisce la challenge precedente al reinvio.
  Richieste concorrenti lasciano aperta una sola conferma, e un link di un altro
  account risponde `Invalid` che sia attivo, scaduto o consumato.
- Aggiunta del membro predefinito `IOneTimeIntentStore.ReplaceForSubjectAsync`,
  che aggiunge un intento ed elimina quello aggiunto dalla sostituzione
  precedente per lo stesso soggetto e scopo, in un'unica transazione. La
  conferma email lo richiede; uno store di terze parti lancia
  `NotSupportedException` finché non lo implementa. Lo store EF lo implementa
  senza modifiche allo schema tramite una riga slot consumata per soggetto e
  famiglia di scopi in `one_time_intents`, raggiunta solo per chiave primaria,
  così su PostgreSQL e SQL Server le sostituzioni di soggetti diversi non si
  attendono mai a vicenda. Senza una strategia di esecuzione con nuovi tentativi
  una sostituzione ripete fino a tre volte un errore del provider, come un
  deadlock di SQL Server con una revoca dello stesso soggetto. Lo slot viene
  eliminato con l'ultima conferma e contato dalla cancellazione
  dell'interessato.
- Correzione del limitatore di azioni su SQL Server: l'errore di inserimento di
  una vittima di deadlock non viene più nascosto dal rollback fallito al suo
  savepoint, così una strategia di esecuzione con nuovi tentativi lo ripete.
- Verifica: le suite di integrazione PostgreSQL girano anche su un SQL Server
  2022 reale in locale (116 su 116). `TASSELLI_TEST_SQLSERVER` indica un server
  usa e getta, il comando di build `sqlserver` esegue su di esso gli stessi test
  `Category=Postgres`, e un job CI `sqlserver` fa lo stesso con il container
  ufficiale di SQL Server 2022 sugli stessi trigger del job `postgres`; quel job
  non è ancora stato eseguito in CI. I comandi PostgreSQL e SQL Server ora
  falliscono quando il filtro dei test non seleziona nulla. Vedi lo stato delle
  funzionalità per il perimetro verificato.
- Aggiunto l'elenco delle sessioni: `GET /auth/session/browser/sessions` e
  `/auth/session/native/sessions` restituiscono `{ sessions: [...] }`, le
  sessioni attive del soggetto autenticato in questa applicazione (non
  revocate, entro la durata di inattività e quella assoluta, sulle versioni
  correnti dell'account), prima quella del chiamante con `current: true`, poi
  dalla più recente, al massimo 100. Ogni voce porta `id`, `profile`,
  `clientId`, `createdAt`, `lastRefreshedAt`, `absoluteExpiresAt`,
  `refreshExpiresAt`, `persistent`, `impersonation` e `loginInformation` (solo
  user agent, nome del dispositivo e versione del client; mai l'indirizzo IP o
  la posizione). Una sessione ristretta risponde 403
  `Authentication.SessionRestricted`; dentro un'impersonificazione risponde 409
  `Impersonation.ActorRefused` con la nuova azione
  `ImpersonationActions.SessionListing` (`tasselli.session-listing`). Non è
  richiesta alcuna verifica rafforzata; revocare una sessione elencata applica
  ancora `SessionRevocationPolicy`.
- API: `InteractiveSessionService.ListSessionsAsync`,
  `InteractiveSessionService.MaximumListedSessions`, `SessionListEntry` e
  `IInteractiveSessionStore.ListSessionsAsync`. Lo store EF la implementa senza
  modifiche allo schema; un altro store deve implementarla per servire la
  route, perché l'implementazione predefinita dell'interfaccia solleva
  `NotSupportedException`.
- Correzione della revoca delle sessioni oltre
  `SessionRevocationPolicy.MaximumAuthenticationAge`: `revoke/{sessionId}`,
  `revoke-others` e `revoke-all` si potevano superare solo con un nuovo
  accesso, perché non riscattavano alcuna prova di verifica rafforzata. Oltre
  l'età dell'accesso il client ora invia una prova di verifica rafforzata nuova
  per ogni revoca nell'header `X-Tasselli-Step-Up`. La prova viene dalle route
  di verifica rafforzata dell'identità ed è riscattata dalla route stessa
  (senza `AcceptTasselliStepUp`), una sola volta, legata alla sessione, dopo il
  controllo CSRF. Deve soddisfare sia la policy di verifica rafforzata sia
  l'assurance e l'età della policy di revoca, e viene consumata anche quando
  la revoca viene poi rifiutata. Una finestra di elevazione resta sempre
  esclusa per la revoca. Senza un accesso recente o una prova la risposta
  resta 401 `Authentication.StepUpRequired`; una prova non valida risponde 400
  `Authentication.InvalidProof`, e una prova riscattata nello stesso momento da
  un'altra richiesta risponde 409 `Authentication.Conflict`. API: overload di `RevokeAsync` e
  `RevokeOtherSessionsAsync` che accettano la `VerifiedAuthentication`
  riscattata.
- Aggiunto il login tramite Tasselli per i provider esterni runtime:
  `AddTasselliIdentityExternalLogin()` registra
  `TasselliExternalLoginCompletion` come `IExternalLoginCompletion` se l'host
  non ne ha registrato uno, e la callback `/auth/external/callback` termina
  nella stessa continuazione di login, risoluzione con `ILoginProviderLinks`,
  gestione dell'account bloccato e del secondo fattore, handle di
  registrazione e finish `POST /login/browser/oidc/complete` di un provider
  fisso, per qualsiasi driver OIDC o OAuth2. I contesti Link e Reauthenticate
  restano del prodotto e rispondono `Authentication.ExternalRejected`. Un
  completamento di prodotto delega i contesti Login con
  `TasselliExternalLogin.AuthorizeLogin` e
  `TasselliExternalLogin.CompleteLoginAsync`.
- API: `ExternalAccountNamespace` (protocollo, driver, tenant, provider,
  namespace del client) con il suo `LinkProviderId`, e
  `OidcExternalIdentity.ExternalAccount`. Un'identità runtime arriva a
  `ILoginProviderLinks` con `ProviderId` uguale a `LinkProviderId`
  (`external.` e uno SHA-256), così i collegamenti indicizzati per id del
  provider, issuer e subject separano tenant e namespace del client e non
  coincidono mai con l'id di un provider fisso; la rotazione li conserva. Mai
  collegare per email.
- Aggiunti `EfOidcLoginIntentStore` (`IOidcLoginIntentStore`) ed
  `EfExternalLoginIntentStore` (`IExternalLoginIntentStore`) con
  `AddTasselliOidcLoginIntentStore<TContext>()` e
  `AddTasselliExternalLoginIntentStore<TContext>()`: confronto ordinale esatto
  del binding del provider e del browser, poi un solo `UPDATE` condizionale,
  così un intento consumato o scaduto non viene mai restituito due volte,
  anche in concorrenza; `PurgeAsync` elimina le righe scadute.
- Aggiunti `ConfigurationOidcClientSecretSource` e
  `ConfigurationExternalProviderSecretSource` con
  `AddTasselliOidcClientSecrets(section)` e
  `AddTasselliExternalProviderSecrets(section)`: segreti per id di provider
  fisso, o per tenant, provider, namespace del client e revisione esatti senza
  fallback; un segreto mancante, vuoto o ambiguo fallisce in modo chiuso e
  nessun segreto finisce in un errore, in un log o in `ToString`. Apple
  richiede ancora una sorgente di prodotto che firmi il suo JWT.
- Schema: due nuove tabelle per gli host che le mappano,
  `authentication_oidc_login_intents` (`OidcLoginIntentConfiguration`) e
  `authentication_external_login_intents`
  (`ExternalLoginIntentConfiguration`). Genera una migrazione con gli
  strumenti EF dell'host; contiene solo le due operazioni `CreateTable` e i
  loro indici. Nessuna tabella esistente cambia.
- Breaking: la cancellazione del soggetto ora copre gli intenti di login OIDC e
  dei provider runtime, che contengono il soggetto di un contesto
  Reauthenticate, e riporta `authentication_oidc_login_intents` e
  `authentication_external_login_intents`. Ogni host che usa il login OIDC fisso
  o il login dei provider runtime insieme a `AddTasselliIdentityErasure`
  registra un `IOidcLoginIntentStore` o `IExternalLoginIntentStore` che Tasselli
  prima non forniva, quindi dopo l'aggiornamento ogni cancellazione termina
  `Incomplete`, con quelle tabelle `Failed` e `Erasure.StoreUnreachable`, come
  per gli intenti monouso: Tasselli non può cancellare righe in uno store che
  non raggiunge, e non può sapere se uno store di prodotto le contiene. Per
  tornare a cancellazioni complete:
  1. Applica `OidcLoginIntentConfiguration` (provider fissi) e
     `ExternalLoginIntentConfiguration` (provider runtime) nel contesto passato
     a `AddTasselliIdentityErasure<TContext>`.
  2. Sostituisci la registrazione dello store di prodotto con
     `AddTasselliOidcLoginIntentStore<TContext>()` e
     `AddTasselliExternalLoginIntentStore<TContext>()` su quel contesto, prima
     di ogni altra registrazione della porta.
  3. Genera e applica la migrazione con gli strumenti EF dell'host.
  4. Rilascia e svuota il vecchio store: gli intenti durano 5 minuti, quindi i
     login avviati prima del cambio falliscono una volta e ripartono. Poi
     rimuovi la vecchia tabella.
  Un host che tiene il proprio store ottiene `Incomplete` a ogni esecuzione,
  anche nei tentativi successivi, perché la tabella resta `StoreUnreachable`
  finché quello store è registrato: cancella a mano le righe del soggetto in
  quello store e registra di averlo fatto.
- Aggiunto `IExternalAccountAdmission`: subito prima che Tasselli emetta la
  sessione di un login con provider runtime (route di finish e secondo fattore)
  e quando un handle di registrazione viene riscattato, verifica che il
  provider sia ancora configurato e abilitato con lo stesso driver, protocollo
  e namespace del client. Altrimenti le route di finish e del secondo fattore
  rispondono 403 `Authentication.MethodUnavailable` e la continuazione termina,
  e `TasselliOidcRegistration.RedeemAsync` solleva
  `StrongAuthenticationException` con quel codice (lo stato lo sceglie la route
  del prodotto, 403 consigliato). Un `ILoginContinuationStore` di prodotto deve
  conservare `OidcExternalIdentity.ExternalAccount`, altrimenti il controllo
  viene saltato.
  `AddTasselliExternalProviders` registra l'implementazione predefinita su
  `IExternalProviderSource`; un host ne registra una propria prima per cambiare
  la regola.

## 0.29.1 (2026-11-27)

- Correzione della lettura dei token monouso: un token il cui selettore o
  segreto termina con un carattere base64url non canonico non solleva più
  `FormatException` da `OneTimeIntentService.TryParse`. Il completamento del
  reset della password e del login tramite link email rispondevano 500 per un
  link simile; ora rispondono lo stesso 400 `Authentication.InvalidProof` di un
  token sconosciuto, e un link valido resta riscattabile. `ConsumeAsync`,
  `IsWellFormed`, l'handle di registrazione OIDC e il token di continuazione
  del login sono coperti dalla stessa modifica. Il 500 non cambiava alcuno
  stato e non esponeva alcun segreto.
- Correzione delle route di prodotto che chiamano direttamente
  `OneTimeIntentService.ConsumeAsync` o `IsWellFormed`: non devono più
  intercettare `FormatException`; entrambi restituiscono `Invalid` o false per
  qualsiasi input.

## 0.29.0 (2026-11-26)

- Rinomina: il prodotto ora si chiama Tasselli, un prodotto di fabricators. Ogni
  pacchetto, namespace, tipo, metodo di estensione, strumento, nome sul wire e
  nome di telemetria che conteneva `Fabricators` o `Foundation` ora contiene
  `Tasselli`. I nuovi nomi sul wire valgono subito, senza un periodo in cui
  sono accettati entrambi. I nomi senza marchio restano: route come
  `/auth/identity`, codici di errore, `X-Api-Key`, `X-Bff-Secret`,
  `X-Session-CSRF` e le tabelle del database. La rinomina non cambia tabelle né
  colonne; l'unica modifica allo schema della 0.29.0 è l'indice degli intenti
  monouso (vedi Schema).
- Pacchetti: `Fabricators.<Nome>` ora è `Tasselli.<Nome>` per ogni libreria e
  strumento. Aggiorna `PackageReference`, `using` e i pattern di
  `packageSourceMapping` (`Tasselli.*`). Gli strumenti sono
  `Tasselli.Authoring.Tool` (`tasselli-source-check`),
  `Tasselli.Documentation.Tool` (`tasselli-docs`) e
  `Tasselli.Detection.Drill.Tool` (`tasselli-drill`, variabile della chiave
  `TASSELLI_DRILL_KEY`); l'esempio MCP per sviluppatori è `tasselli-mcp`. Il
  pacchetto di authoring importa `buildTransitive/Tasselli.Authoring.props` e
  `tasselli.globalconfig`. Gli id dei controlli sul sorgente sono `TAS0001` e
  `TAS0002`.
- Distribuzione: i pacchetti stabili di Tasselli sono pubblicati su nuget.org
  tramite Trusted Publishing, con i simboli dove disponibili. GitHub Packages
  distribuisce anche i pacchetti stabili e resta l'origine delle prerelease.
- API: `AddFoundation*`, `UseFoundation*`, `MapFoundation*`, `ApplyFoundation*`,
  `RequireFoundation*`, `AcceptFoundationStepUp`, `StampFoundationTimingPhase`,
  `WithFoundationDenials`, `AddFabricators*`, `UseFabricators*` e
  `MapFabricators*` ora sono `AddTasselli*`, `UseTasselli*`, `MapTasselli*` e
  così via. I tipi `Foundation<Nome>` e `IFoundation<Nome>` ora sono
  `Tasselli<Nome>` e `ITasselli<Nome>`; `FabricatorsClaimTypes` ora è
  `TasselliClaimTypes`.
- Rimossi gli alias `AddFabricatorsOpenApi`, `MapFabricatorsOpenApi` e
  `AddFabricatorsObservability`; usa `AddTasselliOpenApi`, `MapTasselliOpenApi`
  e `AddTasselliObservability`. `UseFoundationRequestDiagnostics`, vincolato al
  permesso, ora è `UseTasselliRequestDiagnostics`; la variante con policy e
  Development `UseFabricatorsRequestDiagnostics` ora è
  `UseTasselliRequestDiagnosticsWithPolicy`.
- Wire: intestazioni `X-Tasselli-Step-Up`, `X-Tasselli-TraceId` e
  `X-Tasselli-Trace-Secret`; User-Agent `Tasselli-Detection/<versione>` e
  `Tasselli-ExternalLogin/1.0`; prefissi dei cookie `__Host-tasselli-`,
  `__Host-tasselli.oidc.` e `__Host-tasselli.external.`; tipi di claim
  `tasselli:*`; `typ` dell'asserzione di sessione `tasselli-session+jwt`; il
  membro `tasselliVersion` degli export di audit e dei corpi dei webhook; tipo
  di webhook `tasselli.security.alert`; id delle regole
  `tasselli.alerts.suppressed` e `tasselli.drill.cap`; azioni di rifiuto
  dell'impersonificazione `tasselli.*`. I nomi delle regole sotto `tasselli.` e
  `fab.` restano riservati.
- Distribuzione: le sessioni del browser cadono alla distribuzione perché il
  prefisso dei cookie cambia, a meno che l'host imposti `CookiePrefix` al valore
  precedente; `StepUpHeader` si imposta allo stesso modo. I login in corso alla
  distribuzione falliscono una volta, e i token con i vecchi tipi di claim
  vengono rifiutati. Una finestra di deduplicazione degli avvisi riparte. Un
  host che mappa tipi record di Tasselli nel proprio contesto vede i nuovi nomi
  dei tipi nello snapshot del modello EF; aggiungi una migrazione e mantieni lo
  snapshot. La migrazione contiene l'indice degli intenti monouso quando il
  contesto mappa `OneTimeIntentConfiguration`, e nient'altro.
- Schemi e policy: `TasselliSession` e le sue policy CORS
  `TasselliSession.Browser`, `.Native`, `.Read` e `.Identity`;
  `TasselliCredential` e la policy di rate limit `TasselliCredentials`; la
  policy `TasselliDiagnosticsDisclosure`; schemi esterni e OIDC
  `tasselli.external*` e `tasselli.oidc.*`.
- Permesso: `foundation.diagnostics.read`, titolare `foundation`, ora è
  `tasselli.diagnostics.read`, titolare `tasselli`. Aggiorna i permessi salvati.
- Telemetria: meter e activity source `Tasselli.Authentication`,
  `Tasselli.Auditing`, `Tasselli.Detection`, `Tasselli.Observability` e
  `Tasselli.Mcp`; ogni strumento `fabricators.*` ora è `tasselli.*`, per
  esempio `tasselli.audit.entries`; categorie di log `Tasselli.Http`,
  `Tasselli.Detection.Honeypots` e le categorie dei tipi `Tasselli.*`. Aggiorna
  dashboard, regole di allerta e chiavi dei livelli di log.
- Invariati di proposito: le etichette di formato e i valori salvati
  precedenti alla rinomina, come il prefisso degli hash di audit, le etichette
  dei token di rilevamento, decoy, escrow e drill, gli scopi della protezione
  dei segreti e dell'autenticazione forte, gli scopi degli intenti monouso, le
  chiavi attore di audit e la radice delle chiavi di cache. Dati esistenti,
  catene di hash, file di escrow e link in sospeso continuano a funzionare. Gli
  scopi dei segreti non possono iniziare né con `foundation.` né con
  `tasselli.`.
- Build: la soluzione è `Tasselli.slnx` e il progetto di build
  `build/Tasselli.Build`. Le variabili dei test sono `TASSELLI_TEST_POSTGRES`,
  `TASSELLI_TEST_TIMING` e `TASSELLI_TEST_TIMING_RUNS`.
- Schema: `OneTimeIntentConfiguration` aggiunge un indice non univoco su
  `one_time_intents (Authority, UserId)` (`IX_one_time_intents_Authority_UserId`),
  usato da `RevokeForSubjectAsync` e dalla cancellazione dell'interessato. Ogni
  host che mappa `OneTimeIntentConfiguration` vede una modifica del modello in
  sospeso: genera una migrazione con i propri strumenti EF e applicala prima di
  distribuire la 0.29.0. La migrazione generata contiene esattamente un
  `CreateIndex` su `one_time_intents`; su una tabella PostgreSQL grande,
  modificala per creare l'indice in modo concorrente. Nessun'altra tabella o
  colonna cambia: gli id utente Guid, la cancellazione dell'interessato, i
  limiti di posta per account, i tag con slot e il partecipante alla scrittura
  della password usano le colonne esistenti.
- Modifica incompatibile: un utente è `AuthenticationSubject(Authority, Guid
  UserId)`. L'id utente è un Guid immutabile, mai `Guid.Empty`, e ogni
  riferimento a un utente passa da esso; nomi, username e indirizzi email sono
  solo attributi di ricerca. La chiave dell'account calcola l'hash del testo
  `"D"` minuscolo, quindi non cambia per un host il cui id utente della 0.28 era
  già testo Guid `"D"` minuscolo; qualsiasi altro testo dà una chiave nuova
  (l'utente accede di nuovo e registra di nuovo fattori e passkey; non c'è uno
  strumento di rimappatura). `AuthenticationFactorSummary.UserId` e
  `IStrongAuthenticationStore.ReadFactorSummariesAsync(authority, userIds)`
  usano Guid.
- Modifica incompatibile: lo stato di autenticazione è la versione 2
  (`AuthenticationStateV2` e i suoi record sostituiscono i record V1). `userId`
  e `actor.userId` sono testo Guid `"D"` minuscolo; un client che accetta solo
  la versione 1 deve cambiare. I corpi di login, refresh e `me` della sessione
  scrivono `userId` e `actor.userId` come testo `"D"` minuscolo qualunque siano
  le opzioni JSON dell'host. I corpi del login di sessione e dell'avvio di
  un'impersonificazione accettano `userId` come testo Guid (`"D"`, `"N"`, `"B"`,
  `"P"` o `"X"`, maiuscolo o minuscolo, senza spazi attorno) e altrimenti
  rispondono `Authentication.InvalidInput` (401 sulla route di login di
  sessione, 400 sull'avvio dell'impersonificazione). Il `sub` e l'`act.sub`
  dell'asserzione di sessione, il claim `tasselli:user_id` e
  `one_time_intents.UserId` portano il testo `"D"` minuscolo.
- Modifica incompatibile: una riga salvata il cui id utente non è esattamente
  testo Guid `"D"` minuscolo viene rifiutata, perché la revoca non la
  raggiunge: una sessione interattiva sigillata per quell'id risponde 401
  `Authentication.InvalidSession` su accesso e refresh, una riga legacy di
  `RefreshSessions` viene rifiutata al riscatto e una riga aperta di
  `one_time_intents` risulta scomparsa. Le sessioni degli utenti il cui id della
  0.28 era già testo `"D"` minuscolo continuano a funzionare. Elimina le altre
  righe legacy di sessione e di intento prima dell'aggiornamento.
- Modifica incompatibile: percorso legacy dei token. `UserIdentity.UserId`, i
  metodi di `IUserSessionStore`, `RefreshSessionRecord.UserId` e
  `UserSessionCounter.UserId` sono Guid, salvati come testo `"D"` minuscolo
  nelle colonne esistenti, quindi non richiedono migrazioni.
- Modifica incompatibile: `IDecoyAccountWriter.FormatUserId` è rimosso; gli id
  utente dei decoy vengono dall'`IUserIdGenerator` registrato con il momento di
  creazione pianificato. `DecoyEntry.UserId` e `RawSignal.SubjectUserId` sono
  `Guid?`; `DecoyExclusions.UserIds` contiene testo `"D"` minuscolo. Una voce
  del registro scritta prima della 0.29 il cui id utente non è un Guid si legge
  come un account senza id utente: una pianificata viene ripianificata con un
  id nuovo, una creata va ritirata prima dell'aggiornamento.
- Identità: `IUserIdGenerator` e `TasselliUserIds` (`New`, `Format`,
  `TryParse`, `Parse`, `Random` versione 4 predefinito, `TimeOrdered` versione
  7). `AddStrongAuthentication` e `AddTasselliDecoys` registrano
  `TasselliUserIds.Random` se l'host non ha registrato un proprio generatore.
  `AuthenticationRules.UserId(Guid)`. Il soggetto interno della registrazione
  OIDC è un Guid fisso al posto del testo "pending", quindi un handle di
  registrazione emesso prima dell'aggiornamento (dura minuti) non viene più
  riscattato.
- Cancellazione: `ISubjectEraser` (`AddTasselliSubjectErasure`,
  `AddTasselliIdentityErasure<TContext>`, `AddTasselliMailErasure<TContext>`,
  `AddTasselliDetectionErasure<TContext>`,
  `AddTasselliLegacySessionErasure<TContext>`,
  `AddTasselliSubjectErasureParticipant<T>`) cancella o oscura con una sola
  chiamata ciò che Tasselli conserva su un interessato e scrive un evento
  `Authentication.SubjectErased`. Eventi e catene di audit restano e continuano
  a verificarsi. Il report conta per store; ripetere con lo stesso `ErasureId`
  completa un'esecuzione incompleta senza un secondo evento. Un decoy non viene
  mai cancellato: l'esecuzione risponde come per un soggetto senza nulla da
  cancellare e solleva il segnale `decoy.erasure.attempt`; quando il catalogo
  dei decoy non può rispondere, l'esecuzione resta `Incomplete` e non tocca
  nulla. Prima di una cancellazione il soggetto deve essere sconosciuto al
  resolver degli account e alla sorgente del principal. Codici di errore
  `Erasure.InvalidRequest`, `Erasure.ParticipantFailed`, `Erasure.NotConfirmed`,
  `Erasure.NotLegacy` ed `Erasure.StoreUnreachable`; metriche
  `tasselli.erasure.runs`, `tasselli.erasure.gate_failures` e
  `tasselli.erasure.stage_failures`. Tasselli non mappa alcuna route per essa.
  `LegacyTokenUserId` deve essere uguale all'id utente del soggetto; qualsiasi
  altro valore viene rifiutato con `Erasure.InvalidRequest`, così una
  cancellazione non elimina mai il contatore delle sessioni legacy di un altro
  utente.
- Cancellazione: `ISubjectErasureGate` facoltativo
  (`AddTasselliSubjectErasureGate<T>`, `SubjectErasureOptions.GateTimeout`) per
  un prodotto che mette in coda le cancellazioni: un'esecuzione procede solo
  dopo una presa in carico confermata legata esattamente a soggetto ed
  `ErasureId`, altrimenti `Erasure.NotConfirmed`.
- Cancellazione: `ILegacySubjectEraser`
  (`AddTasselliLegacySubjectErasure<TContext>`, `ILegacySubjectErasureAuthorizer`
  obbligatorio) cancella, dal codice di migrazione del prodotto, le righe che un
  soggetto registrato di nuovo ha lasciato con il suo id utente testuale
  precedente alla 0.29, dopo le verifiche di identità e di tenant e senza
  scrivere nulla quando una verifica fallisce. Un testo Guid canonico risponde
  `Erasure.NotLegacy`.
- Cancellazione: la posta dell'interessato viene trovata con le grafie esatte
  dei destinatari indicate nella richiesta. Le righe non inviate vengono
  eliminate; quelle inviate o forse inviate restano fino alla loro
  conservazione con il destinatario sostituito da `erased@erased.invalid`, i
  payload rimossi e i testi di errore sostituiti da `erased:<ErasureId>`; le
  loro anteprime vengono anonimizzate; l'interessato viene tolto da Cc, Bcc e
  Reply-To della posta in coda di altre persone, che viene comunque inviata.
- Modifica incompatibile: `ISecuritySignalEraser.EraseSubjectAsync(subject,
  actorKeys, cancellationToken)` restituisce `SecuritySignalErasure` ed elimina
  i segnali di un soggetto reale (dopo aver oscurato le consegne dei loro
  avvisi) invece di risigillarli; i segnali del soggetto di un decoy vengono
  ancora solo oscurati. Lancia `Detection.DecoyCheckUnavailable` prima di
  qualsiasi scrittura quando il catalogo non può confermare il soggetto.
- Modifica incompatibile: `IDecoyCatalog` ha due nuovi membri,
  `FindAccountFreshAsync` e `FindAccountKeyFreshAsync` (`DecoyLookup`); gli host
  che lo implementano devono aggiungerli.
- Anteprime: `MailPreviewOptions.MaskPersonalData` vale true per impostazione
  predefinita. Le nuove anteprime mostrano il testo mascherato per i valori del
  modello sotto nomi di proprietà personali (`PersonalNameParts`) e per gli
  indirizzi dell'elemento. Le anteprime scritte prima dell'aggiornamento restano
  come sono fino alla scadenza. Imposta false per le anteprime della 0.28,
  sapendo che una cancellazione dovrà poi ripulirle.
- Password: le email di reimpostazione e di login via email sono limitate per
  account per impostazione predefinita.
  `PasswordCredentialOptions.ResetAccountLimits` e
  `TasselliEmailLinkOptions.AccountLimits` (chiavi `password.reset.account` ed
  `email-link.account`) valgono 10 all'ora e 30 al giorno, gli stessi valori dei
  limiti per login, quindi tutti i login di un account condividono un unico
  budget. Un account con un solo login non vede differenze; un account con più
  login, o un resolver che accetta varianti del login, riceve ora al massimo
  quella quantità di email in totale. Una chiave piena termina la richiesta in
  silenzio come un login sconosciuto; la risposta HTTP non cambia. Contatori
  `tasselli.password_reset.account_limited` e
  `tasselli.email_link.account_limited`. Imposta `[]` per disattivarlo. Un
  attacco mirato e prolungato che tiene piena la chiave dell'account limita
  anche il vero titolare fino alla fine della finestra (i link di
  reimpostazione generati dall'attacco funzionano comunque per il titolare; i
  link via email no); la reimpostazione emessa dallo staff non ha limiti. Evita
  un budget orario piccolo come 3 all'ora. Le righe vanno nella tabella
  esistente dei limiti di azione.
- Password (store EF): `IPasswordWriteParticipant<TContext>`, registrato con
  `AddTasselliPasswordWriteParticipant<TContext, TParticipant>()`, esegue codice
  del prodotto dentro la transazione di scrittura della password, con il lock
  dell'account e prima di `SaveChanges`, per ogni scrittura che salva un hash:
  `Set`, `Reset` (link self-service ed emessi dallo staff) e `Import`
  (compreso il riempimento `OnlyIfAbsent`), mai `Rehash`. Riceve un
  `PasswordWriteNotice`, mai l'hash. Un partecipante che lancia un'eccezione, o
  una sua riga che fallisce al `SaveChanges`, annulla le modifiche a password,
  account, audit e prodotto e produce `StrongAuthenticationException`
  `Authentication.PasswordWriteRefused` (409 tramite `ClientError` e le route di
  identità) con l'eccezione del partecipante come `InnerException`. Un errore
  transitorio ripetuto dalla strategia di esecuzione esegue di nuovo il
  partecipante su un nuovo contesto.
- Password: su `/password-reset/*/complete` una scrittura della password
  rifiutata risponde 409 `Authentication.PasswordWriteRefused`, non 400
  `Authentication.InvalidProof`; il link è già consumato, quindi i client
  chiedono un nuovo link. `PasswordResetService.CompleteAsync` documenta che
  ogni eccezione dopo il consumo del link lo lascia consumato e la password
  invariata.
- Modifica incompatibile: un `IAuthenticationAccountResolver` registrato per
  tipo o per istanza che ridefinisce solo uno tra `ResolveLoginAsync` e
  `ResolveSubjectAsync` fa ora fallire l'avvio (`OptionsValidationException` da
  `AddTasselliPasswords` e `AddTasselliIdentityPolicy`) invece di rispondere 500
  al primo uso.
- Modifica incompatibile: il costruttore di `EfStrongAuthenticationStore<TContext>`
  riceve un nono parametro facoltativo `passwordWriteParticipants`; il codice
  compilato contro la 0.28 che lo chiama va ricompilato.
  `StrongAuthenticationException` ha un nuovo costruttore `(string code,
  Exception? innerException)`.
- Identità: `TasselliIdentityOptions.AdmissionReads` (predefinito
  `PerRequest`). `Always` rilegge `IAuthenticationFactsSource.GetPrincipalAsync`
  a ogni ammissione di sessione e a ogni controllo di
  `TasselliAuthenticationPolicy`, così un soggetto che il prodotto disattiva
  durante la richiesta viene negato al controllo successivo. Registrare il
  valutatore come transient non è supportato.
- Sessioni: `SessionRestrictionPolicy.Policy`. Una restrizione del prodotto può
  indicare la policy di sessione del principal limitato; può solo rendere più
  severa quella delle opzioni, campo per campo, e una più permissiva o non
  valida nega l'ammissione. Viene risolta a ogni richiesta e refresh, mai
  salvata, e si applica alle sessioni di impersonificazione del soggetto
  limitato. Nessuna modifica di schema o di wire.
- Fattori: sostituzione facoltativa di un fattore dal livello Recovery.
  `TasselliIdentityOptions.AllowRecoveryFactorReplacement` e
  `MfaPolicy.AllowRecoveryFactorReplacement` (predefinito false, attivo solo
  finché `AllowRecoverySessions` è true) permettono a una sessione aperta con un
  codice di recupero di registrare un fattore e poi rimuoverne uno perso, o di
  sostituire in modo atomico l'unico TOTP. Una rimozione deve lasciare un
  fattore registrato dopo l'autenticazione di quella sessione (altrimenti 409
  `Authentication.FactorRequired`). Nuovi codici di audit
  `Authentication.RecoveryTotpEnrolled`,
  `Authentication.RecoveryPasskeyEnrolled`, `Authentication.RecoveryFactorRemoved`
  e `Authentication.RecoveryTotpReplaced`; `SecurityEvent.RecoveryReplacement`;
  `AuthenticationCommit.KeepSessionId`;
  `IStrongAuthenticationStore.SupportsRevokeOthers`. Una sostituzione completata
  revoca ogni altra sessione del soggetto nello stesso commit, anche con
  `FactorChangeEffect.Preserve`. Con l'opzione attiva, la password più un solo
  codice di recupero trapelato equivalgono alla presa completa dell'MFA;
  abilitala solo quando i codici di recupero sono protetti come un fattore
  completo.
- Modifica incompatibile: un `IStrongAuthenticationAuthority` dell'host che
  risponde `RequiredAssurance` Recovery per `EnrollFactor` o `RemoveFactor`
  riceve ora le regole e i codici di audit della sostituzione a livello Recovery
  descritti sopra. `EfStrongAuthenticationStore.SupportsRevokeOthers` è true
  solo quando il contesto mappa le sessioni interattive.
- Fattori: il `CreatedAt` di una passkey è l'ora del clock del servizio alla
  registrazione (stesso valore in produzione con `TimeProvider.System`).
- Route di identità: gli overload `MapTasselliIdentity(configure, prefix)` e
  `MapTasselliPasswordRoutes(configure, prefix)` accettano un
  `TasselliIdentityRouteOptions` i cui `RepairKinds` e `SetupKinds` scelgono le
  sessioni con restrizione che ogni route ammette. I valori predefiniti, e gli
  overload esistenti, ammettono gli stessi tipi di prima; `/state` ammette
  sempre ogni tipo; un tipo non definito o una lista null generano
  un'eccezione quando le route sono mappate. Una chiamata con un letterale
  `null` è ora ambigua in compilazione. La tabella delle route ora indica
  PasswordChangeRequired sulle route di riparazione delle credenziali, come il
  codice ammette dalla 0.26.0.
- Modifica incompatibile: le righe di segnale del rilevamento salvano un tag del
  soggetto con slot, HMAC di chiave del soggetto, bucket e uno slot casuale in
  [0, 8) con la sottochiave congelata `fab-detect/1/tag`, quindi il numero di
  righe di un tag del soggetto in un dump non ripete più i login falliti del
  soggetto; il tag di placement è casuale. La cancellazione e lo sweep dei decoy
  leggono ogni tag di slot e il tag unico della 0.28, quindi le righe più
  vecchie restano cancellabili e verificabili dallo sweep finché la loro
  conservazione non scade. Un nodo 0.28 non legge le nuove righe: una flotta
  mista 0.28 e 0.29 e un ritorno alla 0.28 non sono supportati. Nessuna
  modifica allo schema.
- Audit: il nuovo pacchetto `Tasselli.Auditing.Tool` installa `tasselli-audit`.
  `tasselli-audit verify <bundle> [--keys keys.json] [--checkpoints
  anchors.jsonl] [--json]` verifica offline un export JSON Lines con lo stesso
  `AuditChainVerifier`. Il codice di uscita 0 indica coerente e dimostrato da
  una chiave fidata, 1 indica problemi trovati (`Unauthenticated` è indicato
  come non manomissione), 2 indica un errore di uso o di input. Verifica solo
  gli stream `Records` e `Access` di un bundle; non c'è una modalità database.
- Analyzer: `Tasselli.Authoring` distribuisce `TAS0101`, un avviso su
  `ExecuteUpdate`, `ExecuteUpdateAsync`, `ExecuteDelete` ed
  `ExecuteDeleteAsync` su un insieme di un tipo `[AuditedRecord]`, perché quelle
  scritture saltano `SaveChanges` e quindi l'audit trail. Imposta
  `dotnet_diagnostic.TAS0101.severity = error` per far fallire la build. L'SQL
  grezzo non è controllato. `Microsoft.CodeAnalysis.CSharp` 4.8.0 è solo una
  dipendenza di build; nessun assembly Roslyn arriva a un consumer. Un progetto
  che esegue quelle chiamate su un insieme sottoposto ad audit riceve l'avviso
  all'aggiornamento.
- Sicurezza: nella 0.28 `AuditChainVerifier.VerifyBundleAsync` poteva riportare
  come valido un export con la coda rimossa: le voci che finivano prima del
  `toSequence` del manifest non erano segnalate, un checkpoint fidato oltre
  l'intervallo del manifest era ignorato, e un bundle senza voci era valido
  anche senza chiavi fidate. Ora i primi due casi riportano `Truncated` e un
  bundle senza voci non è mai valido. `POST /audit/{stream}/verify` con un
  `toSequence` esplicito riportava una coda cancellata come `Unauthenticated` e
  ignorava un checkpoint fidato oltre di esso; ora entrambi riportano
  `Truncated`. Verifica di nuovo ogni export o intervallo controllato con la
  0.28.
- Limite noto: intenti, limiti di azione e righe di access context che uno
  store registrato tiene fuori dal contesto della cancellazione di identità non
  vengono cancellati; la fase di identità li riporta `Failed` con
  `Erasure.StoreUnreachable` e l'esecuzione resta `Incomplete`. Il controllo
  accetta solo gli store EF di Tasselli su quel contesto, quindi un
  `IOneTimeIntentStore`, `IActionLimiter` o `IAccessContextStore` decorato
  risulta non raggiungibile a ogni esecuzione.
- Limite noto: una riga di posta trattenuta per un'anteprima non decifrabile
  viene eliminata dopo `CompletedRetention`; l'anteprima resta fino alla
  propria scadenza e nessuna esecuzione successiva la ritrova. Il confronto
  delle liste in copia toglie anche la voce di un altro destinatario il cui
  nome visualizzato contiene l'indirizzo dell'interessato.
- Limite noto: i tag con slot agiscono solo dentro un bucket, quindi un dump
  mostra ancora il numero di righe del bucket e il numero di tag distinti; il
  conteggio dei marker di deduplicazione ripete ancora i fallimenti di un decoy
  da una stessa sorgente.

### Aggiornamento alla 0.29.0

- Genera e applica la migrazione dell'indice degli intenti monouso (vedi
  Schema) prima della distribuzione, per ogni contesto che mappa
  `OneTimeIntentConfiguration`.
- Controlla ogni id utente della 0.28. Gli utenti il cui id è testo Guid `"D"`
  minuscolo mantengono chiavi dell'account, fattori, passkey e sessioni. Per
  qualsiasi altro testo, elimina le righe legacy di `RefreshSessions`,
  `UserSessionCounters` e le righe aperte di `one_time_intents` prima
  dell'aggiornamento, aspettati che quegli utenti accedano di nuovo e
  registrino di nuovo i fattori, e cancella le righe con le vecchie chiavi con
  `ILegacySubjectEraser` da un job di migrazione. Finché quelle righe non sono
  cancellate, `ProbeKeyRingAsync` conta ogni riga di account di questo tipo come
  fallita, e `BackfillFactorSummariesAsync` e `ClearFactorSummariesAsync`
  generano un'eccezione su ogni batch che ne contiene una.
- Ritira i decoy creati con un id utente che non è un Guid prima
  dell'aggiornamento.
- Aggiorna insieme tutti i nodi di rilevamento; non eseguire cancellazioni
  mentre gira un nodo 0.28. Il ritorno alla 0.28 non è supportato. Il
  cancellatore di un nodo 0.28 non vede i segnali salvati dai nodi 0.29, e il
  suo sweep rimette in coda quei tentativi come recuperati: un segnale
  recuperato non ha sorgente, quindi la sua chiave di deduplicazione è diversa
  da quella del segnale originale e genera un secondo avviso High per esca e
  per ora.
- I client che leggono lo stato di autenticazione devono accettare la versione
  2.
- Valuta i limiti di posta per account, le anteprime mascherate e il 409 su una
  scrittura della password rifiutata; ognuno è attivo per impostazione
  predefinita o cambia una risposta.
- Gli host che implementano `IDecoyCatalog` aggiungono i suoi due nuovi membri;
  gli host che chiamano `ISecuritySignalEraser.EraseSubjectAsync` passano alla
  nuova firma.
- Verifica di nuovo ogni export o intervallo di audit controllato con la 0.28.

## 0.28.0 (2026-11-24)

- Licenza: Foundation è ora rilasciata con la Mozilla Public License 2.0. Il
  repository contiene `LICENSE` e ogni pacchetto dichiara l'espressione di
  licenza `MPL-2.0`.
- Schema: nessuna modifica allo schema per gli host che non mappano nulla. Un
  host che mappa le tabelle di rilevamento genera una migrazione:
  `AddFoundationSecurityAlertTables` (`security_signals`,
  `security_alert_markers`, `security_alert_deliveries`) e
  `AddFoundationDecoyRegistryTable` (`security_decoy_registry`) sul contesto
  passato a `AddFoundationSecurityAlerts<TContext>`. Le entità di rilevamento
  sono interne, quindi un host non può interrogarle dal proprio modello.
- Aggiunti tre pacchetti facoltativi, `Fabricators.Detection`,
  `Fabricators.Detection.EntityFrameworkCore` e
  `Fabricators.Detection.AspNetCore`, e lo strumento dotnet
  `Fabricators.Detection.Drill.Tool` (`fab-drill`). Un host che non ne
  referenzia nessuno resta invariato.
- Aggiunti account esca e credenziali API esca con
  `AddFoundationDecoys<TIdentityContext>`. Il prodotto implementa
  `IDecoyAccountWriter` e `IDecoyPersonaSource`, e usa `IDecoyCatalog`
  (`GetExclusions`, `GetAllExclusions`) per tenere le esche fuori da elenchi,
  conteggi ed esportazioni. `IDecoyProvisioner` crea gli account
  (`EnsureAccountsAsync`), pianta le credenziali (`IssueCredentialAsync`,
  `RedisplayCredentialAsync`), ritira un'esca (`RetireAsync`), cambia la chiave
  del registro (`RekeyAsync`) ed esporta l'escrow (`ExportRegistryAsync`). Il
  registro è cifrato in `security_decoy_registry` con `DecoyOptions.Key`.
- Un'esca non ottiene mai una sessione. Una password corretta di un'esca riceve
  la stessa risposta di una errata (opzione A), su ogni percorso: login con
  password, secondo fattore, link via email, reimpostazione, passkey, OIDC,
  credenziale API e impersonazione. Una rete di sicurezza in
  `InteractiveSessionService` rifiuta e revoca ogni sessione per un soggetto
  esca che uno store o un hook abbia lasciato passare. Ogni rifiuto genera un
  segnale; `fabricators.authentication.decoy_revoke_failures` conta le sessioni
  che la rete di sicurezza non ha potuto revocare.
- Aggiunto il punto di osservazione dei tentativi:
  `IAuthenticationAttemptObserver` riceve un `AuthenticationAttempt` (`Method`,
  `Outcome`, `Subject`, `Decoy`, `DecoyEntryId`, `NetworkPartition`,
  `ActorKey`, `SecretMatched`) per le corrispondenze con esche.
  `AuthenticationAttemptMethod` e `AuthenticationAttemptOutcome` nominano i
  percorsi e gli esiti, incluso il nuovo `AuthenticationAttemptMethod.ResetComplete`
  per un link di reimpostazione riscattato. Un osservatore non deve fare I/O;
  uno che solleva un'eccezione viene ignorato e contato in
  `fabricators.authentication.attempt_observer_failures`.
- `CredentialService` e `InteractiveSessionService` ottengono nuovi overload
  pubblici del costruttore che accettano un `IDecoyCatalog` facoltativo e gli
  osservatori dei tentativi; i costruttori esistenti non cambiano e lasciano le
  esche disattivate. Gli altri servizi di autenticazione ricevono entrambi
  tramite dependency injection.
- Una reimpostazione dello staff emessa per un'esca (`IssueForSubjectAsync`) non
  invia alcun link né email.
- Aggiunte le rotte honeypot con `UseFoundationHoneypots` e `HoneypotOptions`:
  percorsi che nessuna rotta del prodotto serve (inclusi i prefissi `/wp-admin*`
  e `/phpmyadmin*`), soglia e finestra per sorgente, un riepilogo aggregato e
  la spesa facoltativa dei budget di login dietro `TrustedClientAddress`. Un
  endpoint mappato che coincide con un percorso honeypot fa fallire l'avvio o
  ogni richiesta.
- Aggiunto `LoginNetworkKeys`, l'helper pubblico che restituisce le chiavi di
  tentativo di rete usate dai percorsi di login per una partizione, registrato
  da `AddFoundationIdentity`.
- Aggiunti gli avvisi di sicurezza con `AddFoundationSecurityAlerts<TContext>` e
  `DetectionOptions`: una coda limitata e un archivio di segnali cifrato, limiti
  per sorgente, per placement e per esca, deduplicazione in un unico avviso
  aggiornato, `ISecurityAlertRouter` e un outbox di consegna durevole con un
  dispatcher che prende in carico le righe e riprova. `ISecuritySignalWriter.TryWrite`
  tronca il testo influenzabile da un attaccante a un confine UTF-8. La
  conservazione elimina i segnali vecchi e `ISecuritySignalEraser` rimuove i
  dati di una persona. Imposta `HostOptions.ShutdownTimeout` ad almeno 90
  secondi.
- Aggiunti due destinatari di avvisi. `AddWebhookSink` invia avvisi firmati con
  Standard Webhooks (segreti `whsec_`, fino a tre per la rotazione) con un
  client proprio fuori da `IHttpClientFactory`. `AddMailSink` invia tramite
  `IMailTransport`, mai tramite l'outbox della posta, e raccoglie gli avvisi
  oltre `MaxMailsPerHour` in un riepilogo orario.
- Aggiunta la scansione delle esche, che recupera da `authentication_audit` i
  tentativi di login su esche dopo un segnale perso, e
  `AddFoundationDetectionDatabases` per l'identità con un database per tenant. I
  recuperi sono contati in `fabricators.detection.sweep_recovered`.
- Aggiunta l'esercitazione di sicurezza solo per ambienti di test:
  `AddFoundationSecurityDrill` e `MapFoundationSecurityDrill`
  (`POST /security/drill`) attivano ogni regola esercitabile nella pipeline
  reale e riportano quali destinatari l'hanno consegnata.
  `AddFoundationSecurityDrill` non registra nulla e `MapFoundationSecurityDrill`
  solleva `Detection.DrillRefused` fuori dal cancello. `fab-drill run` chiama
  la rotta dalla CI.
- Aggiunto `DecoyRegistryEscrow.Decrypt` per recuperare il registro con la
  chiave privata di un destinatario dell'escrow quando la chiave delle esche è
  persa.
- Aggiunto il meter `Fabricators.Detection`: `fabricators.detection.signals`,
  `signals_dropped`, `alerts_suppressed`, `deliveries`, `delivery_lag`,
  `honeypot_hits`, `registry_reloads`, `sweep_recovered` e
  `retire_revocation_unsupported`. Aggiunti
  `fabricators.authentication.attempt_observer_failures` e
  `fabricators.authentication.decoy_revoke_failures` al meter
  `Fabricators.Authentication`. Nessun tag di metrica contiene una sorgente, un
  login, un soggetto o il nome di una regola esca.
- Flotte miste: un nodo 0.27 non conosce le esche, quindi durante un rilascio
  progressivo invia una vera mail di reset o di login a un indirizzo esca e
  concede una sessione a un'esca la cui password è stata violata. Il
  comportamento predefinito (`Crackable = false`,
  `DecoyDomainMode.OperatorDomains`) è sicuro in una flotta mista; `Crackable` e
  `DecoyDomainMode.TenantDomain` rifiutano di avviarsi finché
  `DecoyOptions.AllNodesConfirmed` non dichiara che ogni nodo esegue la 0.28 con
  le esche registrate. Impostarlo a torto riapre quel varco.

## 0.27.0 (2026-11-23)

- Schema: genera una migrazione prima di distribuire 0.27.0 solo se mappi le
  nuove tabelle di audit; ogni tabella ha una propria mappatura da attivare e
  gli host che non mappano nulla non vedono modifiche allo schema.
- Aggiunti `IAccountDisplayNameSource` e `AccountDisplayNames`, un'unica porta
  facoltativa che dà un nome all'account negli autenticatori. La registrazione
  di una passkey usa `Name` e `DisplayName` per l'entità utente WebAuthn (lo user
  handle resta la chiave del soggetto); l'URI di attivazione TOTP usa `Name` come
  parte account dell'etichetta `otpauth://`, con codifica percentuale, e torna
  allo `UserId` per un nome che contiene `:`. Entrambi i nomi vengono ripuliti
  dagli spazi, normalizzati in NFC e sostituiti dai valori predefiniti quando
  sono vuoti, superano 64 byte UTF-8 o contengono caratteri di controllo, di
  formato, a uso privato, non assegnati o surrogati isolati. Foundation risolve
  la sorgente dallo scope della richiesta, anche sulle route di identità; uno
  `StrongAuthenticationService` costruito a mano la riceve tramite un nuovo
  overload del costruttore. Senza registrazione, o con un risultato null, le
  opzioni delle passkey e l'URI TOTP non cambiano. Aggiunta
  `NativePasskeyOptions.RelyingPartyName` per il nome della relying party
  mostrato alla registrazione di una passkey.
- Un login OIDC la cui identità non è collegata a nessun account risponde 403
  `Authentication.AccountNotLinked` con un handle `registration` monouso e
  `registrationExpiresAt` (`AccountNotLinkedError`). Il prodotto lo riscatta una
  sola volta con `FoundationOidcRegistration.RedeemAsync` dallo stesso contesto
  client, crea e collega l'account, poi chiama `ContinueLoginAsync`, e
  `/login/browser/oidc/complete` avvia la sessione.
  `FoundationIdentityOptions.OidcRegistrationLifetime` vale 10 minuti per
  default (da 1 a 30) e non supera mai `StepUpMaximumAge` dopo il login presso il
  provider. Foundation non collega mai per email. Nessuna modifica di schema: gli
  handle sono salvati come continuazioni di login sotto un'unica riga account
  segnaposto (`foundation.oidc-registration`).
- `PasswordResetLink` acquisisce `Issuer` e `Context`, init-only, così un unico
  `IPasswordResetMailer` distingue un reset self-service da uno emesso dallo
  staff e riceve dati di prodotto per la mail. `PasswordResetIssuer.SelfService`
  è il valore predefinito; un link da `IssueForSubjectAsync` porta un emittente
  di tipo `PasswordResetIssuerKind.Staff` con la chiave dell'attore. I nuovi
  overload `RequestAsync(login, networkPartition, context)` e
  `IssueForSubjectAsync(subject, actorKey, revokeSessions, context)` passano un
  `IReadOnlyDictionary<string, string>` facoltativo solo al mailer: non viene
  mai salvato, mai inserito nel link o nel token, mai scritto nell'audit e mai
  registrato nei log. Al massimo 16 voci, chiavi da 1 a 64 caratteri, valori da
  0 a 256 e mai null (`PasswordResetLink.MaximumContext*`); oltre questi limiti
  la chiamata genera `ArgumentException` prima che il login venga cercato o che
  termini qualsiasi sessione. I valori non vengono filtrati, quindi un mailer che
  ne inserisce uno in un header della mail deve codificarlo. La route di
  richiesta del reset non passa alcun contesto. Le firme della 0.26 e il
  costruttore posizionale restano.
- Le impersonificazioni che uno store termina a cascata vengono riportate:
  `ImpersonationEnded` viene ora emesso dopo il commit, una volta per ogni
  sessione di impersonificazione terminata (destinatario come `Subject`, staff
  come `Actor`). Questo copre revoke-all e revoke-others dello staff, la revoca
  da parte del destinatario (per id, tutte o le altre), un'impostazione, un
  cambio, un reset o un'importazione sostitutiva della password dello staff con
  qualsiasi effetto sulle sessioni, un cambio self-service del destinatario che
  chiude le altre sessioni, un reset dello staff emesso con `revokeSessions` e il
  nuovo `InteractiveSessionService.InvalidateSubjectAsync`. Aggiunti
  `EndedImpersonation`, `PasswordWriteReport` e i membri predefiniti
  `IInteractiveSessionStore.RevokeSessionReportingAsync`,
  `RevokeOtherSessionsReportingAsync`, `InvalidateSubjectReportingAsync` e
  `IPasswordCredentialStore.WriteReportingAsync`. Le loro implementazioni
  predefinite chiamano il membro della 0.26 e non riportano nulla, quindi gli
  store di terze parti continuano a scrivere righe di audit senza eventi. Un host
  che chiama direttamente `InvalidateSubjectAsync` dello store non ottiene
  eventi; deve chiamare il metodo del servizio. La scrittura della password EF
  con `RevokeOthers` ora scrive anche righe `Authentication.ImpersonationEnded`
  per le impersonificazioni del soggetto che revoca.
- `EfLoginContinuationStore.PurgeAsync` elimina le continuazioni scadute a
  blocchi di 500 righe, ognuno con una propria istruzione, invece di un'unica
  istruzione per tutto l'arretrato; restituisce il totale e si ferma tra un
  blocco e l'altro in caso di annullamento. Imposta la dimensione da 1 a 1000
  con `PurgeBatchSize` o `AddFoundationLoginContinuationStore<TContext>(purgeBatchSize)`.
- Il completamento di un reset della password interroga
  `IAuthenticationAccountResolver.ResolveSubjectAsync` dopo aver consumato il
  link e risponde `PasswordResetStatus.Blocked` per un account bloccato,
  scrivendo una riga di audit `Authentication.LoginBlocked`, così un link
  self-service o dello staff emesso prima del blocco e presentato durante il
  blocco non imposta più una password e resta consumato dopo uno sblocco; un
  link che nessuno presenta durante il blocco torna valido dopo uno sblocco, a
  meno che l'host non lo revochi con
  `OneTimeIntentService.RevokeForSubjectAsync`. La route di reset risponde
  ancora 400 `Authentication.InvalidProof`. `PasswordResetService` ora rifiuta
  un resolver che sovrascrive solo uno tra `ResolveLoginAsync` e
  `ResolveSubjectAsync`.
- `OneTimeIntentService.RevokeForSubjectAsync(subject, purpose)` e
  `RevokeAsync(intentId)` eliminano gli intenti aperti non consumati, così non
  vengono mai riscattati. Uno scopo copre anche gli scopi che iniziano con esso
  seguito da un punto: `PasswordResetService.Purpose` (ora pubblico) revoca i
  link di reimpostazione self-service e dello staff, ed
  `EmailLinkLoginService.Purpose` (ora pubblico) revoca i link di accesso via
  email. Si appoggiano ai nuovi membri predefiniti di `IOneTimeIntentStore`
  `RevokeForSubjectAsync` e `TryRevokeAsync`, che lanciano
  `NotSupportedException` finché non vengono implementati; lo store EF li
  implementa entrambi su SQLite, PostgreSQL e SQL Server senza modifiche allo
  schema.
- `GET /auth/identity/password-policy` restituisce anche
  `minimumLengthWithSecondFactor`, la lunghezza minima che la policy dà a un
  soggetto con un secondo fattore (8 con le opzioni predefinite).
- Aggiunto un audit trail delle operazioni facoltativo (`Fabricators.Auditing`,
  `Fabricators.Auditing.EntityFrameworkCore`, `Fabricators.Auditing.AspNetCore`)
  per la sezione 11.10(e) della FDA 21 CFR Part 11: cattura delle modifiche
  tramite `SaveChanges` con ricaricamento o rifiuto di aggiornamenti ed
  eliminazioni di entità scollegate, tipi derivati tracciati con le impostazioni
  del tipo base, sigillatura differita in una catena di hash, checkpoint firmati
  ES256 con finestre di validità delle chiavi, verifica offline ed export JSON
  Lines e CSV. Le firme elettroniche non ne fanno parte.
- Aggiunto il contesto di accesso: IP, user agent, etichette del client e
  posizione a precisione ridotta con consenso, su richiesta, sugli eventi di
  autenticazione, con conservazione, cancellazione e storico per account propri;
  funziona anche senza l'audit trail. Gli eventi eseguiti dallo staff conservano
  i dati del client sotto la chiave del membro dello staff.
- Aggiunta una catena di accesso facoltativa che sigilla gli eventi di
  `authentication_audit` per partizione, con `BackfillAccessChainAsync` per le
  righe precedenti (prima di un limite, restituendo l'intervallo) e un'opzione
  per escludere gli eventi di refresh.
- Ogni export e ogni verifica dell'audit viene registrato come evento
  `Audit.Exported` o `Audit.Verified` nella catena di accesso della partizione
  ispezionata, con il nome della persona presente. Aggiunto
  `AddFoundationAuditSessionActor`, così le voci di audit indicano la persona
  presente e il soggetto impersonato.
- Aggiunte le route di export e verifica dell'audit, che richiedono permessi
  dell'host per partizione e un requisito di step-up; la verifica riceve la
  partizione nella query string e accetta fino a 256 checkpoint attendibili
  (ancorati).
- La verifica riporta `Unauthenticated` per le voci successive all'ultimo
  checkpoint verificato, quindi una verifica che va oltre non è valida fino al
  checkpoint successivo; la cancellazione dei checkpoint si rileva solo rispetto
  a un'ancora esterna. Il sealer rifiuta una testa che non discende dall'ultimo
  checkpoint firmato e attende prima di riprovare
  (`fabricators.audit.checkpoints_refused`,
  `fabricators.audit.checkpoints_skipped`).
- I login riconosciuti e poi rifiutati scrivono ora una riga in
  `authentication_audit` su ogni host, anche senza route o catene di audit
  mappate: `Authentication.EmailLinkRejected` per i link via email e
  `Authentication.ExternalLoginRejected` per i login OIDC, compreso ogni primo
  login di un'identità del provider non collegata. La riga viene scritta prima
  che l'errore venga restituito, quindi una scrittura fallita emerge come errore
  del database invece che come errore di login. La cancellazione di un contesto
  di accesso scrive `Authentication.AccessContextErased`.
- `ClientReportedLocation.ConsentReference` viene validato quando è impostato
  (al massimo 128 caratteri, nessun carattere di controllo).
  `Fabricators.Authentication.EntityFrameworkCore` ora dipende da
  `Fabricators.Auditing`.

## 0.26.0 (2026-11-23)

- Schema: genera e applica la migrazione 0.26.0 prima di distribuire 0.26.0. Le
  modifiche sono additive e nullable e i nodi 0.25 le ignorano, quindi la
  migrazione può essere eseguita mentre i nodi 0.25 sono ancora in servizio;
  senza di essa 0.26.0 fallisce alla prima query che materializza un account o
  una sessione. `authentication_accounts` aggiunge
  `PasswordChangeRequiredUtcTicks`; `one_time_intents` aggiunge `Login` (solo
  per i link di accesso via email, azzerato al consumo); `interactive_sessions`
  aggiunge
  `ContextKey`, `Persistent`, `ActorAccountKey`, `ActorSessionId`,
  `ActorSecurityVersion` e `ActorSessionVersion` e l'indice
  `(ActorAccountKey, RevokedUtcTicks)`; la nuova tabella
  `authentication_login_continuations` è mappata da
  `LoginContinuationConfiguration`.
- Rimossa `FoundationAssuranceOptions.LegacyStepUpHeader`. Viene letto, e
  ammesso nei preflight CORS, solo `StepUpHeader` (per impostazione predefinita
  `X-Fabricators-Step-Up`); una richiesta che porta solo `X-Identity-Step-Up` è
  trattata come priva di prova. Gli host che impostano la proprietà non
  compilano più e gli assembly compilati contro 0.25 che la impostano lanciano
  `MissingMethodException`. Porta i client su `X-Fabricators-Step-Up` prima di
  adottare 0.26.0.
- `StrongAuthenticationException.ClientError` mappa
  `Authentication.ReauthenticationRequired` (401), `Authentication.InvalidProof`
  (400) e `Authentication.Conflict` (409), e i nuovi codici
  `Authentication.AccountBlocked` (403), `Authentication.AccountNotLinked` (403)
  e `Authentication.LastLoginMethod` (409). Un'eccezione che arrivava a
  `UseFoundationExceptionHandler` con uno dei primi tre ora risponde con un
  `ResultEnvelope` 4xx invece di 500. Aggiunto `AccountBlockedError`,
  registrato per la serializzazione da `AddFoundationPasswords` e
  `AddFoundationIdentity`.
- Aggiunta `ILoginProviderLinks` e marcata obsoleta `IExternalAccountLinks`
  (rimossa in 0.28). `AuthenticationStateService` elenca i provider collegati
  da `ILoginProviderLinks` se registrata e da `IExternalAccountLinks` altrimenti,
  risolte a ogni richiesta; gli host che registrano solo la vecchia porta
  mantengono l'output di `/state`. Il costruttore 0.25 resta e il container usa
  quello nuovo.
- Aggiunta `IIdentityPolicyProvider`: la policy delle password e la policy MFA
  sono risolte a ogni controllo, una volta per soggetto per scope di richiesta,
  dal provider del prodotto. `AddFoundationPasswords` e
  `AddFoundationIdentityPolicy` registrano `OptionsIdentityPolicyProvider` se
  l'host non ha registrato il proprio, che in quel caso sostituisce del tutto le
  opzioni; quello predefinito legge `IOptionsMonitor`, quindi le opzioni legate
  alla configurazione si applicano al ricaricamento. Aggiunti
  `PasswordPolicyChecker`, le porte opzionali `IPasswordCandidateCheck`
  (eseguite in ordine di registrazione dopo la policy dichiarativa),
  `FoundationMfaOptions.AllowedFactors` (conta per la conformità solo un tipo di
  fattore ammesso) e i membri di `PasswordCredentialOptions`
  `MinimumLengthWithSecondFactor`, `MinimumCharacterClasses`, `Enforcement` e
  `ChangeSessionLifetime`. `AuthenticationPolicyEvaluator` riceve un
  costruttore che accetta il provider, `MfaPolicyAsync` e overload puri di
  `Evaluate` ed `EvaluateTenant` che accettano una `MfaPolicy`; gli overload
  0.25 valutano la policy del provider predefinito. Una policy non valida lancia
  `InvalidOperationException`; la scrittura di una password fallisce in modo
  chiuso quando il provider o un controllo del candidato lanciano un'eccezione.
- Cambio di comportamento: i soggetti con un secondo fattore ammesso possono
  impostare e reimpostare password da 8 caratteri
  (`MinimumLengthWithSecondFactor`, valore effettivo al massimo
  `MinimumLength`); i soggetti con sola password restano a 12. Imposta
  `MinimumLengthWithSecondFactor = MinimumLength` per mantenere la regola 0.25.
- Cambio di comportamento: la lunghezza della password conta i valori scalari
  Unicode, non le unità UTF-16, quindi una password che raggiunge il minimo solo
  con caratteri fuori dal piano di base può essere rifiutata all'impostazione o
  alla reimpostazione. Il login non cambia.
- Cambio di comportamento: `PasswordResetService.CompleteAsync` controlla la
  policy del soggetto del link dopo che il token ha trovato corrispondenza e
  prima di consumare il link. Un link che non corrisponde ora risponde `Invalid`
  prima che venga risolta qualsiasi policy, dove 0.25 rispondeva
  `PolicyRejected` per un token errato con una password corta; così non si può
  sondare la policy con token inventati.
- Cambio di comportamento: il commit di una prova o di una registrazione di
  fattore che perde la corsa sulla versione dell'account solo contro un'altra
  completion, un avvio di sessione o una scrittura di uso di un fattore viene
  ritentato (finché ogni nuovo tentativo segue un'altra scrittura riuscita, al
  massimo 32 tentativi entro 5 secondi, poi `Authentication.Conflict`),
  ricontrollando sull'account aggiornato lo step TOTP, il codice di recupero o
  il contatore della passkey consumati. Due login corretti simultanei dello
  stesso soggetto, compresi i primi login di un soggetto senza riga account, ora
  riescono entrambi. Una corsa con una scrittura di sicurezza (versione di
  sicurezza, di sessione o delle credenziali cambiata) non viene mai ritentata e
  non emette alcuna prova; una challenge consumata in parallelo risponde
  `Authentication.InvalidProof`.
- Aggiunti gli account noti ma bloccati: `IAuthenticationAccountResolver` riceve
  il membro predefinito `ResolveLoginAsync`, che restituisce
  `AccountResolution`, e `PasswordLoginStatus.Blocked` con
  `PasswordLoginResult.BlockedReason` e `HasSecondFactor`. Un account bloccato
  esegue le stesse letture e la stessa unica verifica di qualsiasi altro; una
  password errata risponde `Failed` e solo una corretta risponde `Blocked`,
  senza prova e senza rehash, restituendo il tentativo sul nome di login e
  scrivendo una riga di audit `Authentication.LoginBlocked`. Con
  `HasSecondFactor` impostato, non rivelare mai il blocco al client finché ogni
  fattore non è riuscito. `ILoginProviderLinks` riceve il membro predefinito
  `ResolveAsync` per il login OIDC di Foundation. Nota di aggiornamento:
  `IPasswordCredentialStore` riceve il membro predefinito
  `RecordLoginBlockedAsync`, che non scrive nulla, quindi uno store di terze
  parti non scrive righe `Authentication.LoginBlocked` finché non lo implementa.
- Aggiunto l'hook post-login: `IPostLoginHook`, `PostLoginContext` e lo
  scoped `LoginFlowScope`, che i flussi di login Foundation compilano e che un
  host che chiama direttamente `LoginWithInformationAsync` può compilare.
  `InteractiveSessionService` aggiunge un costruttore che riceve gli hook e lo
  scope; il costruttore 0.25 resta, `AddInteractiveSessions` registra
  `LoginFlowScope` e il container usa il nuovo costruttore. Gli hook girano in
  ordine di registrazione dopo ogni nuova sessione e mai su una richiesta
  rigiocata (`SessionGrant.Replayed`, mai salvato e escluso dall'uguaglianza
  del grant). Un hook che fallisce, anche se annullato dopo il commit della
  sessione, è contato su `fabricators.post_login.failures` e il login riesce.
  Nota di aggiornamento: l'esecuzione al massimo una volta per sessione
  richiede che lo store delle sessioni imposti `Replayed` nel ramo di replay,
  come fa lo store EF; con uno store di terze parti scritto per 0.25 gli hook
  rigirano su un login rigiocato, quindi rendili idempotenti per
  `Session.Id`.
- Aggiunti i login transitori: `SessionLoginOptions` e un overload di
  `LoginWithInformationAsync` che lo riceve, `SessionStart.Persistent`,
  `SessionState.Persistent` e `InteractiveSessionOptions.TransientAbsoluteLifetime`
  (12 ore, almeno 1 minuto; il valore effettivo è al massimo
  `AbsoluteLifetime`). Una sessione transitoria è limitata tramite
  `SessionStart.AbsoluteLifetime`, che lo store conservi o meno il flag, e i
  suoi cookie del browser sono scritti senza `Expires` al login e a ogni
  refresh. `/auth/session/{profile}/login` accetta un membro opzionale
  `persistent`; se omesso non cambia nulla. Usa i login transitori solo quando
  tutti i nodi eseguono 0.26.0: un refresh 0.25 scrive cookie persistenti.
- Aggiunta l'applicazione di `PasswordPolicyEnforcement.RequireChangeAtLogin`.
  Un login con password corretta ricontrolla la password con la policy del
  soggetto e registra il risultato sull'account tramite il nuovo
  `IPasswordCredentialStore.MarkComplianceAsync`, condizionato alla versione
  delle credenziali letta prima dell'hash, così il rehash dello stesso login
  non lo salta e un set concorrente vince. Un provider, un controllo candidato
  o uno store che falliscono lasciano passare il login
  (`fabricators.password_login.recheck_failures`); uno store senza il membro è
  contato su `fabricators.password_login.compliance_unsupported`.
  `FoundationSessionPrincipalSource` limita poi le sessioni del soggetto con il
  nuovo `SessionRestrictionKind.PasswordChangeRequired` per
  `ChangeSessionLifetime`, dopo la restrizione del prodotto e `SetupRequired`.
  Aggiunto `PasswordCredentialService.ChangePasswordAsync` (password attuale
  sotto i limiti di riautenticazione, una riga di audit
  `Authentication.PasswordChanged`) con `FactorChangeSessionEffect.RevokeOthers`,
  `PasswordWrite.KeepSessionId`, `PasswordWrite.SelfService` e
  `IPasswordCredentialStore.SupportsRevokeOthers`: lo store EF revoca le altre
  sessioni del soggetto nella transazione di scrittura; opzioni, policy
  dell'authority, `SetPasswordAsync` e `ImportAsync` rifiutano `RevokeOthers`.
  Un set, un reset o un import che cambia l'hash azzera il marcatore, e
  `AuthenticationFactorSummary` e `AuthenticationFactorState` aggiungono
  `PasswordChangeRequired`. Le route di riautenticazione con password, di
  elenco e di registrazione dei fattori ammettono anche le sessioni
  `PasswordChangeRequired`, e una registrazione rimuove una restrizione
  `SetupRequired` o `PasswordChangeRequired` salvata solo quando nessuna
  restrizione si applica più. Il valore predefinito resta `OnChange`, che non
  scrive marcatori e non produce il nuovo tipo. Rilascio: abilita
  `RequireChangeAtLogin` solo quando tutti i nodi eseguono 0.26.0. Un nodo 0.25
  rifiuta come non valide le sessioni con il nuovo tipo, e un set o un reset
  della password su un nodo 0.25 non azzera il marcatore, quindi i nodi 0.26
  continuano a limitare le sessioni del soggetto, compresi i login OIDC e
  passkey, finché un nodo 0.26 non scrive la password o il login con password
  successivo non la ricontrolla.
- Aggiunta la continuazione di login: `LoginEpoch`, `LoginContinuation`,
  `ILoginContinuationStore` con `EfLoginContinuationStore`
  (`AddFoundationLoginContinuationStore`, chiamato anche da
  `AddFoundationPasswordStore`) e lo scoped `LoginFlowService`, registrato da
  `AddFoundationIdentityPolicy` e risolto solo dalle route di login 0.26. Le
  versioni dell'account lette prima del fattore primario sono ricontrollate a
  ogni passo e nelle letture che marcano una challenge o emettono una prova;
  ogni continuazione ammette 5 tentativi e un solo consumo; un nuovo tentativo
  con lo stesso `requestId` dopo una risposta persa ottiene la stessa sessione,
  un secondo invio di un `requestId` ancora in corso risponde
  `Authentication.Conflict`, e dopo un codice errato lo stesso `requestId` può
  essere inviato di nuovo con quello corretto. Un soggetto bloccato con un secondo fattore riceve
  `Authentication.AccountBlocked` solo dopo che il fattore è riuscito. Nuovi
  membri di `FoundationIdentityOptions`: `ContinuationLifetime` (5 minuti se
  null, da 30 secondi a 15 minuti se impostato, il valore effettivo al massimo
  `StepUpMaximumAge`), `SecondFactorPairLimit` e `SecondFactorSubjectLimits`;
  un secondo fattore corretto restituisce i suoi tentativi per soggetto e per
  coppia. `PasswordLoginResult` aggiunge `Epoch`, e `Succeeded` porta ora anche
  `VerifiedAt` e `SecurityVersion`. Elimina le continuazioni scadute con
  `ILoginContinuationStore.PurgeAsync` dal job di pulizia.
- Aggiunte `MapFoundationLogin` e `MapFoundationPasswordRoutes`;
  `MapFoundationIdentity` continua a mappare solo le route 0.25.
  `MapFoundationLogin` mappa, per profilo, `POST
  /login/{browser|native}/password` e le route del secondo fattore
  (`/second-factor/totp`, `/recovery`, `/passkey` e `/passkey/complete`)
  tramite `VerifyLoginAsync` e `LoginFlowService`; una risposta di accesso è il
  grant di sessione con `status: "signedIn"` in testa, e la richiesta del
  secondo fattore è `status: "secondFactorRequired"` con `continuation`,
  `methods` e `expiresAt`. `MapFoundationPasswordRoutes` mappa `GET
  /password-policy` (anonima, `minimumLength`, `maximumLength`,
  `minimumCharacterClasses`), `POST /password` (cambio) e, con `ResetEnabled`,
  `POST /password-reset/{profile}/request` (202) e `/complete`. Ogni chiamata
  lancia `InvalidOperationException` al momento del mapping, indicando la
  registrazione mancante.
- Modifica di comportamento: `GET /auth/identity/state` aggiunge `password` (`changeRequired` e la
  `policy` del soggetto, omesso senza i servizi password) e
  `mfa.allowedFactors`. `AuthenticationStateService` riceve un
  `PasswordPolicyChecker` opzionale nel nuovo costruttore.
- Cambio di comportamento: sulle route di identità Foundation una password
  rifiutata risponde 422 con un `FieldValidationError` (`field` `newPassword`,
  il motivo in `description`, `max` se troppo lunga);
  `StrongAuthenticationException.ClientError` e `UseFoundationExceptionHandler`
  mantengono il corpo `Error.Validation` della 0.25. L'iscrizione di un tipo di
  fattore fuori da `Mfa.AllowedFactors` sulle route di iscrizione dell'identità
  risponde 403 `Authentication.MethodUnavailable`.
- Aggiunto l'accesso con link email: `EmailLinkLoginService`,
  `IEmailLinkLoginMailer`, `EmailLoginLink` e `FoundationIdentityOptions.EmailLink`
  (`Lifetime` 15 minuti, da 5 minuti a 1 ora; `SameClient` true; `PairLimit`,
  `LoginLimits` e `NetworkLimit`; `MinimumDuration` 400 ms, da 0 a 2 secondi).
  Con un `IEmailLinkLoginMailer` registrato, `MapFoundationLogin` mappa, per
  profilo, `POST /login/{browser|native}/email-link` (202 per ogni login,
  allungata fino a `MinimumDuration`; 429 solo per il limite di rete) e
  `/email-link/complete`, che esegue l'accesso o risponde con la richiesta del
  secondo fattore usando il token del link come `continuation`; ogni errore del
  link risponde 400 `Authentication.InvalidProof`. Con `SameClient` solo il
  contesto client che ha richiesto il link può riscattarlo, il che blocca il
  login CSRF tramite link inviati per email; un client di posta che apre un
  altro browser riceve `InvalidProof`. Un cambio di password o di fattore
  invalida i link in sospeso, e un nuovo tentativo con lo stesso link e lo
  stesso `requestId` dopo una risposta persa ottiene la stessa sessione.
  Richiede `LoginMethods.EmailLink`, che ora fallisce al momento del mapping
  senza un mailer. `PostLoginContext.EmailLinkLogin` riporta il login a cui è
  stato inviato il link, conservato nel nuovo `OneTimeIntent.Login` fino al
  consumo del link. Un link consumato da una richiesta concorrente non ancora
  conclusa risponde 409 `Authentication.Conflict`; reinvia con lo stesso
  `requestId`.
- Aggiunto l'accesso OIDC tramite Foundation per i browser:
  `AddFoundationIdentityOidcLogin` registra `FoundationOidcLoginCompletion`
  come `IOidcLoginCompletion` se l'host non ne ha registrato uno proprio, e
  `MapFoundationLogin` mappa allora `POST /login/browser/oidc/complete`. La
  route di avvio del prodotto passa `FoundationOidcLogin.CreateContext` (una
  XHR con `X-Session-CSRF`) a `OidcLoginBridge.BeginAsync`; il callback risolve
  l'identità tramite `ILoginProviderLinks.ResolveAsync` e imposta il cookie
  `{CookiePrefix}continuation`, legato al client di sessione dell'avvio, così il
  form POST cross-site di Apple funziona senza i cookie di sessione. La
  conclusione esegue l'accesso o risponde con la richiesta del secondo fattore;
  un soggetto non collegato risponde 403 `Authentication.AccountNotLinked`, uno
  bloccato 403 `Authentication.AccountBlocked` (dopo il fattore se ne ha uno), e
  un cookie mancante o estraneo 400 `Authentication.InvalidProof`. Una
  completion del prodotto chiama `FoundationOidcLogin.CompleteLoginAsync` per i
  contesti che non gestisce. L'avvio fallisce senza `AddFoundationIdentity`, un
  `ILoginProviderLinks` o un `ILoginContinuationStore`. `amr` e `acr` del
  provider non contano mai come MFA locale.
- Aggiunta `MapFoundationLoginProviders`: `DELETE /login-providers/{providerId}`
  scollega un provider esterno dopo uno step-up attuale tramite
  `ILoginProviderLinks.UnlinkAsync`. Quando il soggetto non ha password né
  passkey la porta deve rifiutare di rimuovere l'ultimo collegamento, con
  risposta 409 `Authentication.LastLoginMethod`. La chiamata lancia
  un'eccezione al momento del mapping senza un `ILoginProviderLinks`.
- Aggiunte le asserzioni di sessione per un BFF stateless. L'asserzione non
  autorizza mai una chiamata API: ogni richiesta API resta autenticata dal
  token di accesso opaco e dalla riga di sessione e autorizzata dal prodotto;
  un BFF usa l'asserzione solo per instradare, visualizzare e rifiutare in
  anticipo. `AddFoundationSessionAssertions` (opt-in, richiede
  `AddFoundationSessionHttp`) accetta da 0 a 4 chiavi P-256 in
  `SessionAssertionOptions.Keys` (la prima firma; un PEM non valido, una chiave
  non P-256 o un id di chiave errato fanno fallire l'avvio) ed emette un JWS
  ES256 compatto (`typ` `foundation-session+jwt`; claim `iss`, `aud`, `sub`,
  `auth`, `sid`, `iat`, `exp` = la scadenza del token di accesso, `asr`, `aat`
  e, se presenti, `rst`, `ctx`, `act`, `prd`) ovunque venga scritto un grant: i
  browser ricevono il cookie `{CookiePrefix}context` (cookie di sessione per un
  accesso transitorio), i grant nativi un membro `context`. Un'asserzione oltre
  3.800 byte codificati o un `ISessionClaimsSource` che fallisce non ne emette
  nessuna, elimina il cookie (il `context` nativo è null) ed è conteggiata su
  `fabricators.session_assertions.skipped`; l'accesso riesce comunque. Anche
  logout e revoke-all eliminano il cookie. `MapFoundationSessionContext` mappa
  `POST /session-context` (`{contextId}`, verificato con
  `ISessionClaimsSource.CanSelectContextAsync`, conservato in
  `interactive_sessions.ContextKey` e verificato di nuovo a ogni refresh),
  `GET /jwks` (`Cache-Control: public, max-age=300`, mai un membro privato) e
  `GET /session` (il payload come JSON più `expiresAt`, il ripiego di
  introspezione). Ruota le chiavi aggiungendo la nuova come seconda,
  attendendo almeno il tempo di cache del JWKS più l'eventuale cache delle
  chiavi del BFF, spostandola in prima posizione, attendendo `AccessLifetime` e
  poi rimuovendo la vecchia. Senza la registrazione ogni risposta di sessione
  mantiene il corpo e gli header `Set-Cookie` della 0.25.
- Aggiunta l'impersonificazione da parte dello staff
  (`FoundationIdentityOptions.Impersonation`, disattivata per impostazione
  predefinita; abilitala solo quando tutti i nodi eseguono 0.26.0, perché i
  nodi 0.25 ignorano le colonne dell'attore). `MapFoundationImpersonation`
  mappa `POST /impersonation/{browser|native}` (`{userId, reasonCode,
  requestId}`) per una sessione staff con un'autenticazione MultiFactor recente
  (`StartFreshness`), la cui policy MFA è soddisfatta e che
  l'`IImpersonationAuthorizer` del prodotto consente. Il grant sostituisce le
  credenziali del chiamante, la sessione staff è revocata nella stessa
  transazione (`IInteractiveSessionStore.StartImpersonationAsync`) e la
  sessione dura al massimo `MaximumLifetime`, non è mai persistente e non conta
  mai per `MaximumSessions`. Resta valida solo finché l'account staff mantiene
  le sue versioni di sicurezza e di sessione, il principal staff si risolve
  ancora e l'autorizzatore la consente di nuovo a ogni refresh (un grant
  rinnovato più breve la limita); anche revoke-others o revoke-all dello staff
  da qualsiasi dispositivo e ogni cambio password dello staff la terminano. La
  fine o la scadenza lasciano il client disconnesso. Al suo interno non si applicano le
  regole di configurazione MFA e di cambio password del target
  (`SessionPrincipal.RestrictionIsCredentialSetup`), si applica una
  restrizione del prodotto, l'MFA del tenant è valutata sui fattori dello
  staff, e step-up, gestione dei fattori, riautenticazione e cambio password,
  scollegamento, `/elevate`, revoke-all, revoke-others, avvii annidati e
  avvii di collegamento OIDC (`OidcLoginPurpose.Link`)
  rispondono 409 `Impersonation.ActorRefused` (`ImpersonationActions` nomina
  l'azione). Ogni controllo `RequireFoundationAssurance` e ogni chiamata a
  `StrongAuthenticationService.RequireCurrentAssuranceAsync` rispondono lo
  stesso 409 durante l'impersonificazione, a meno che l'endpoint non abbia il
  nuovo `AllowImpersonation()`. `AuthenticationActor` aggiunge `Impersonator`
  e `ImpersonationAllowed`; un'authority dell'host che costruisce gli attori da
  sé deve copiarli. `SessionState` aggiunge `Actor` e `ContextId`,
  `/auth/session/me`, i grant e `/state` aggiungono `actor` solo nelle sessioni
  di impersonificazione e `PostLoginContext.Actor` e `IdentityPolicyContext.Actor` (controllo MFA del
  tenant e `/state`) sono impostati.
  Le righe di audit `Authentication.ImpersonationStarted` e
  `Authentication.ImpersonationEnded` sono scritte su entrambi gli account e
  ogni riga scritta in una sessione di impersonificazione porta l'`ActorKey`
  dello staff.
- Aggiunto `PasswordResetService.IssueForSubjectAsync(subject, actorKey,
  revokeSessions = true)`, un reset della password emesso dallo staff per
  chiamanti fidati (nessuna route; il prodotto decide chi può reimpostare la
  password di chi, compresi staff in impersonificazione e destinatari staff o
  con più privilegi, e limita la frequenza del proprio strumento). Per
  impostazione predefinita termina ogni sessione del soggetto con
  `InvalidateSubjectAsync` legato all'attore, poi emette un link con lo scopo
  `foundation.password-reset.staff.` seguito da 32 caratteri esadecimali del
  digest della chiave dell'attore, scrive la riga di audit
  `Authentication.PasswordResetIssued` con la chiave dell'attore e consegna il
  link a `IPasswordResetMailer`. Il token non torna mai al chiamante;
  un'eccezione del mailer sì. `CompleteAsync` accetta questi link e scrive
  `Authentication.PasswordReset` con la chiave dell'attore che li ha emessi.
  `IPasswordCredentialStore` aggiunge `RecordEventAsync` e
  `FindResetIssuerAsync`, membri predefiniti che lanciano
  `NotSupportedException`; lo store EF li implementa entrambi. Richiede
  `ResetEnabled`. La password attuale continua a funzionare finché il reset
  non è completato; per un blocco immediato combinalo con
  `PasswordPolicyEnforcement.RequireChangeAtLogin` o revoca la credenziale
  nell'host. Le chiavi attore `foundation.password-reset` e
  `foundation.password-reset.staff` sono riservate. `InvalidateSubjectAsync`
  dello store EF ora scrive anche `Authentication.ImpersonationEnded` per le
  impersonificazioni del soggetto che revoca e termina ogni
  impersonificazione avviata dal soggetto come staff.
- Aggiunti `ISecurityEventObserver`, `SecurityEvent` e `SecurityEventKind`.
  Dopo il commit di una scrittura, nella richiesta, Foundation attende ogni
  observer registrato in ordine di registrazione e notifica `PasswordSet`,
  `PasswordReset`, `PasswordChanged`, `PasswordImportedReplace`,
  `PasswordResetIssued` (solo emissione dallo staff), `FactorEnrolled`,
  `FactorRemoved`, `RecoveryCodesRegenerated`, `FactorsReset`,
  `LoginProviderUnlinked`, `ImpersonationStarted` e `ImpersonationEnded`
  (logout o revoca della sessione di impersonazione, o fine al refresh o
  all'autenticazione; le fine a cascata scritte dallo store, come revoke-all
  dello staff o una scrittura di password dello staff, restano solo righe di
  audit in 0.26). Login, rehash,
  import `IfAbsent`, richieste di reset in self-service, scritture fallite e
  scadenza dell'impersonazione non notificano nulla. Un'eccezione di un
  observer viene ignorata e contata su `fabricators.security_events.failures`
  (meter `Fabricators.Authentication`); la riga `authentication_audit` resta il
  registro durevole. Gli eventi non contengono token, password o codici.
  `StrongAuthenticationService` ottiene un costruttore pubblico che accetta
  `IEnumerable<ISecurityEventObserver>` dopo l'`AuthenticationActorScope`;
  entrambi i costruttori 0.25 restano. Un host che registra una factory per
  `StrongAuthenticationService` non riceve eventi.
- Il login con passkey e il login con link via email rispondono agli account
  noti ma bloccati come il login con password e OIDC.
  `IAuthenticationAccountResolver` riceve il membro predefinito
  `ResolveSubjectAsync`, che risponde `Active`; sovrascrivilo per segnalare i
  soggetti bloccati al login con passkey individuabile, che risponde 403
  `Authentication.AccountBlocked` solo dopo un'asserzione che porterebbe
  all'accesso, senza prova e senza sessione, e altrimenti con la risposta di un
  soggetto attivo. Cambio di comportamento per un host il cui
  `ResolveLoginAsync` segnala account bloccati: le richieste di link via email
  ora passano da esso e inviano il link agli account bloccati come a quelli
  attivi, e il completamento risponde con il blocco dopo il link senza secondo
  fattore, o dopo il fattore se presente; con uno store di intenti che non
  conserva il login il completamento interroga `ResolveSubjectAsync`, quindi
  sovrascrivili entrambi. Un resolver che sovrascrive solo uno tra
  `ResolveLoginAsync` e `ResolveSubjectAsync` genera `InvalidOperationException`
  alla prima risoluzione di Foundation; sovrascrivili entrambi o nessuno.
  `ResolveSubjectAsync` deve nominare il soggetto che gli è stato chiesto, o
  l'accesso fallisce con un 500. Un link via email il cui login inviato ora
  risolve a un account diverso risponde `Authentication.InvalidProof`. Entrambi
  gli accessi scrivono una riga `Authentication.LoginBlocked` tramite il nuovo
  membro predefinito `IStrongAuthenticationStore.RecordLoginBlockedAsync`, che
  lo store EF implementa, quindi non serve alcun `IPasswordCredentialStore`. Un
  host il cui resolver non segnala mai `Blocked` non vede alcun cambiamento.
- Distribuzione: le asserzioni di sessione e la scelta del contesto sono sicure
  mentre girano ancora nodi 0.25.

## 0.25.0 (2026-11-22)

- Aggiunte le credenziali password. `AddFoundationPasswords` registra
  `PasswordCredentialService` e `IPasswordCredentialImporter`;
  `AddFoundationPasswordStore<TContext>` salva un hash per account nella nuova
  tabella `authentication_passwords`, cifrato con uno scopo legato alla chiave
  dell'account, e registra `EfAuthenticationAttemptLimiter`, che conta i
  tentativi in una transazione propria già confermata. `VerifyLoginAsync`
  restituisce `Succeeded` con una prova Login per
  `/auth/session/{profile}/login`, `SecondFactorRequired` senza prova, `Failed`
  o `Throttled`; login sconosciuti, password assenti, password errate e hash non
  supportati eseguono una sola verifica sull'hash salvato o su uno fittizio,
  fanno le stesse letture dello store e scrivono una riga di audit
  `Authentication.PasswordRejected`. Richiedono lo stesso tempo solo finché
  l'hash salvato ha i parametri di quello fittizio:
  `PasswordCredentialOptions.DummyHash` imposta l'hash fittizio, per esempio
  con i parametri degli hash importati, e deve superare `IsSupportedHash`. `ReauthenticateAsync` restituisce una prova
  StepUp di livello Primary. `SetPasswordAsync` incrementa la versione delle
  credenziali e, per impostazione predefinita, termina tutte le sessioni.
  `ImportAsync` salva così come sono gli hash esistenti accettati dall'hasher:
  un'importazione `IfAbsent` in uno slot vuoto non cambia alcuna versione. Un
  hash supportato ma più debole viene ricalcolato alla verifica riuscita
  successiva.
- Aggiunti i limiti di tentativi: coppia login e rete 10 ogni 15 minuti, nome
  di login 100 all'ora e 500 al giorno, rete 300 ogni 15 minuti,
  riautenticazione 10 al minuto e 200 al giorno per soggetto, e un tetto per
  processo ai calcoli di hash concorrenti (`MaximumConcurrentVerifications`, per
  impostazione predefinita il numero di processori). Ogni chiave viene presa
  prima della verifica e conta anche i successi, tranne la chiave del nome di
  login, che una password verificata restituisce tramite il nuovo
  `IAuthenticationAttemptLimiter.ReleaseAsync`, in modalità best effort, con gli
  errori contati su `fabricators.password_login.release_failures`. Una terza
  parte può comunque spendere fallimenti su un login e bloccarne il login con
  password, password corretta compresa, fino a un giorno. Una rete null o `"anonymous"` salta le
  chiavi di rete.
- Aggiunto `IPasswordHasher.IsSupportedHash` come metodo di interfaccia
  predefinito che genera `NotSupportedException`; `AddFoundationPasswords` lo
  verifica all'avvio. `Argon2idPasswordHasher` accetta argon2id e argon2i v19
  fino a quattro volte il proprio costo di memoria, con t e p fino a 4.
- Aggiunto `PasswordResetService` (solo servizio; le route arrivano nella
  0.26.0) e la porta `IPasswordResetMailer`, attivati da `ResetEnabled`.
  `RequestAsync` risponde allo stesso modo, e dura almeno
  `ResetMinimumDuration`, per login noti e sconosciuti, segnala solo il limite
  di rete e ignora gli errori di consegna; `CompleteAsync` riscatta un link
  `foundation.password-reset` monouso legato alla versione delle credenziali.
  Errori e superamenti del tempo minimo sono riportati sul meter
  `Fabricators.Authentication`, che `AddFoundationObservability` ora ascolta.
- Aggiunta la policy di identità di Foundation: `FoundationIdentityOptions`
  (MFA per regola globale, ruoli del soggetto, ruoli del tenant ed
  `EnforceFrom`; metodi di login, di verifica rafforzata e di riautenticazione;
  età della sessione, età della verifica rafforzata, durata dell'elevazione e
  limiti del login con passkey), la porta `IAuthenticationFactsSource`,
  `AuthenticationPolicyEvaluator`, `FoundationAuthenticationPolicy` a cui le
  authority dell'host possono delegare e `FoundationSessionPrincipalSource`, che
  emette sessioni SetupRequired ai soggetti che devono configurare un fattore.
  `RequireFoundationTenantMfaAsync` applica la regola del tenant dove il
  prodotto la chiama.
- Aggiunti `AddFoundationIdentity` e `MapFoundationIdentity`
  (`/auth/identity`): stato di autenticazione versione 1 su `/state`,
  riautenticazione con password, elenco, registrazione e rimozione dei fattori,
  codici di recupero, verifica rafforzata con TOTP e passkey e login con passkey
  solo individuabili per entrambi i profili. La registrazione di un fattore
  rimuove una restrizione SetupRequired di Foundation quando le regole sono
  soddisfatte. Le route di verifica rafforzata ammettono le sessioni
  SetupRequired ed EnrollmentOnly. Finché la restrizione è in vigore, le loro
  prove raggiungono solo le route che ammette; una volta rimossa, una prova non
  scaduta viene accettata come ogni altra. Una registrazione TOTP o passkey
  avviata con una prova di verifica rafforzata la registra sulla challenge
  (`AuthenticationChallenge.StepUp`, `ChallengeStepUp`), al massimo su una
  challenge per richiesta, e il completamento accetta quella prova al posto di
  una nuova o più debole finché la challenge, la sessione e le versioni di
  sicurezza e di sessione dell'account restano invariate; vale per ogni route
  che chiama i servizi di registrazione dietro `AcceptFoundationStepUp()`.
- Aggiunti i requisiti di garanzia degli endpoint:
  `RequireFoundationAssurance(level, maximumAge, allowElevation)` e
  `AcceptFoundationStepUp()` riscattano una prova inviata nell'header
  `X-Fabricators-Step-Up` dopo che l'autorizzazione ha ammesso la richiesta, una
  volta per richiesta. `FoundationAssuranceOptions.LegacyStepUpHeader` accetta
  un secondo nome di header, null per impostazione predefinita. Aggiunti
  `AssuranceRequirement`, gli overload
  `RequireCurrentAssuranceAsync(AssuranceRequirement, bool)` e
  `RedeemAsync(..., AssuranceRequirement)`, e `AuthenticationActorScope` con il
  punto di estensione `RunAsAsync` e la sovrapposizione della verifica
  rafforzata. `StrongAuthenticationService` ottiene un costruttore che riceve
  lo scope prima del verificatore di passkey opzionale, scelto da
  `AddStrongAuthentication`; il costruttore a 5 argomenti resta.
- Aggiunti i rifiuti su adesione: `WithFoundationDenials()` e
  `AddFoundationAuthorizationResults()` rispondono ai challenge e ai forbid di un
  endpoint con un `ResultEnvelope`. Aggiunti
  `FoundationAuthorizationFailureReason`,
  `IFoundationAuthenticationFailureFeature`, che lo schema FoundationSession ora
  imposta quando rifiuta una richiesta, e `FoundationDenialMetadata`.
- Aggiunto `IRetryAfterException` in Kernel: `UseFoundationExceptionHandler`
  invia `Retry-After` per un'eccezione che lo implementa e porta
  `RetryAfterSeconds` con un `RetryAfterError` 429 o 503.
  `StrongAuthenticationException` lo implementa.
- Aggiunti `IReauthenticationProviderCatalog`, registrato da `AddFoundationOidc`
  con i provider il cui `SupportsReauthentication` è true, e la porta di
  prodotto `IExternalAccountLinks`.
- Nuovi codici: `Authentication.InvalidCredentials` (400),
  `Authentication.PasswordPolicy` (422), `Authentication.AttemptsExceeded` (429
  con `Retry-After`), `Authentication.MfaLoginRequired` (401) e
  `Authentication.MfaSetupRequired` (403) sono mappati da
  `StrongAuthenticationException.ClientError`; `Authentication.AccessDenied`
  diventa 403 quando lo generano la policy di identità, il controllo del tenant
  o `/state` e resta non mappato altrove. I codici esistenti
  `Authentication.PrimaryRequired` (riautenticazione con password sotto
  Primary) e `Authentication.Unauthorized` (il codice delle chiavi API, ora
  anche per il wrapper del livello di garanzia senza sessione) sono restituiti
  come 401 dalle nuove route e dal wrapper. Nuovi eventi di audit:
  `Authentication.PasswordSet`, `PasswordReset`, `PasswordImported`,
  `PasswordRehashed` e `PasswordRejected`.
- Schema: nessuna modifica per un host che non aderisce a nulla. Un host che
  adotta le password aggiunge `authentication_passwords` tramite
  `AuthenticationPasswordConfiguration`, più `action_limits` e, con la
  reimpostazione, `one_time_intents` se non le ha ancora.

### Aggiornamento alla 0.25.0

- Un host che non chiama nessuna delle nuove registrazioni mantiene schema,
  output, policy e binari: il gestore dei rifiuti agisce solo sugli endpoint che
  aderiscono, `ClientError` aggiunge solo nuovi codici (vedi la voce successiva
  per un host che li genera da sé), `Retry-After` viene
  aggiunto solo per le eccezioni che portano `RetryAfterSeconds`, l'handler di
  sessione scrive gli stessi corpi e le route `/auth/session/*` mantengono la
  forma piatta `{code, traceId}`. `AddFoundationOidc` registra il catalogo dei
  provider, che legge solo lo stato di identità.
- Un host che genera una propria `StrongAuthenticationException` con
  `Authentication.InvalidCredentials`, `Authentication.PasswordPolicy`,
  `Authentication.AttemptsExceeded`, `Authentication.MfaLoginRequired` o
  `Authentication.MfaSetupRequired` dietro `UseFoundationExceptionHandler` ora
  riceve 400, 422, 429 (con `Retry-After`), 401 o 403 invece di 500.
- Per adottare le password: aggiungi `Primary` a
  `StrongAuthenticationOptions.Methods`, chiama `AddFoundationActionLimiter` e
  `AddFoundationPasswordStore`, registra un hasher che implementa
  `IsSupportedHash` (`Argon2idPasswordHasher` lo fa) e un
  `IAuthenticationAccountResolver`, applica `AuthenticationPasswordConfiguration`
  e genera la migrazione. Finché gli hash importati mantengono parametri
  precedenti, imposta `DummyHash` su un hash con quei parametri, così password
  errate e login sconosciuti richiedono lo stesso tempo. `AddFoundationIdentity`
  con le password fallisce all'avvio senza un `IPasswordCredentialStore` e un
  `IAuthenticationAttemptLimiter`. Fornisci l'IP del client tramite
  `UseBffClientIp` o gli header inoltrati, così le chiavi di rete si applicano.
- Per adottare le route di identità: implementa `IAuthenticationFactsSource`,
  registra ogni `ICorsPolicyProvider` e `IAuthorizationMiddlewareResultHandler`
  personalizzato prima di `AddFoundationIdentity`, costruisci gli attori
  dell'host con `SessionClient.Binding` e consenti `X-Fabricators-Step-Up` nella
  policy CORS degli endpoint del prodotto che lo accettano. Non aggiungere
  convenzioni di garanzia al gruppo restituito da `MapFoundationIdentity`: si
  applicano anche alle route anonime del login con passkey.
- Un `IStrongAuthenticationStore` dell'host deve conservare
  `AuthenticationChallenge.StepUp` come conserva `CredentialVersion`, sia in
  `ReadChallengeAsync` sia in `TryReserveAttemptAsync`. Uno store che lo perde
  ovunque disattiva solo la registrazione con una sola prova; uno che lo
  conserva in lettura ma lo perde nella prenotazione risponde a quel
  completamento 400 `Authentication.InvalidProof` e la registrazione riparte da
  capo. Lo store Entity Framework lo conserva nel payload protetto, senza
  modifiche allo schema.
- Client: distingui i nuovi codici. 401 `Authentication.MfaLoginRequired`
  significa accedere di nuovo con un secondo fattore, non eseguire una verifica
  rafforzata; un 429 porta `Retry-After`. Una richiesta complete del login con
  passkey non è ripetibile; dopo una risposta persa, ricomincia da begin.
- Attiva le regole MFA ed `ElevationLifetime` solo quando ogni nodo esegue la
  0.25.0. `LegacyStepUpHeader` vale per una sola release e viene rimosso nella
  0.26.0.
- Guide: `docs/translations/it/passwords.md`,
  `docs/translations/it/identity-http.md`,
  `docs/translations/it/authorization.md` ("Combina permesso e livello di
  garanzia"), `docs/translations/it/strong-authentication.md` ("Requisiti di
  garanzia degli endpoint e punto di estensione dell'attore"),
  `docs/translations/it/action-limits.md` ("Limiti usati da Foundation") e
  `docs/translations/it/one-time-intents.md` ("Link di reimpostazione della
  password").

## 0.24.0 (2026-11-19)

- Aggiunta l'elevazione della sessione: con `SessionPolicy.ElevationLifetime`
  impostato (da 1 a 15 minuti, null per impostazione predefinita),
  `InteractiveSessionService.ElevateAsync` e
  `POST /auth/session/{browser|native}/elevate` consumano una prova StepUp
  recente legata alla sessione (TOTP, passkey o `CompletePrimaryStepUpAsync`,
  mai un codice di recupero) e salvano una finestra che parte dall'ora di
  autenticazione della prova e termina dopo la durata o alla scadenza assoluta
  della sessione, a seconda di quale arriva prima, con un solo audit
  `Authentication.SessionElevated`. `SessionState.Elevation`,
  `AuthenticationActor.Elevation`, il claim indicativo
  `fabricators:elevated_until` ed `elevatedUntil`/`elevatedAssurance` nelle
  risposte di sessione la espongono. Il refresh la mantiene; una modifica dei
  fattori, una restrizione o una policy più restrittiva la eliminano. Una prova
  rifiutata su `/elevate` risponde 400 (`Authentication.InvalidProof` o
  `Authentication.InvalidInput`) e lascia la sessione invariata; un token CSRF
  mancante o una sessione scaduta restano 401.
- Modifica di comportamento: `/elevate` è mappata su ogni host che chiama
  `MapFoundationSessions` e risponde 403 `Authentication.ElevationUnavailable`
  finché l'elevazione non è configurata o lo store non la implementa.
- Modifica incompatibile per i consumer rigidi: l'oggetto di sessione
  restituito da login, refresh, `/elevate` e `/me` ottiene `elevatedUntil` ed
  `elevatedAssurance`, null quando non c'è una finestra aperta.
- Aggiunto `StrongAuthenticationService.RequireCurrentAssuranceAsync(bool
  acceptElevation)`. L'overload senza parametri accetta l'elevazione
  dell'attore quando il controllo sulla sessione fallisce e altrimenti genera
  l'errore di quel controllo. Gestione dei fattori, login, revoca e
  `RedeemAsync` non accettano mai un'elevazione.
- Aggiunto `IInteractiveSessionStore.ElevateSessionAsync` come metodo di
  interfaccia predefinito che genera `NotSupportedException`; `ElevateAsync` lo
  riporta come `Authentication.ElevationUnavailable`.
  `EfInteractiveSessionStore` lo implementa.
- Aggiunta una outbox persistente per la posta.
  `AddFoundationMailOutbox<TContext>` salva la mail nella transazione del
  chiamante (`IMailOutboxWriter.EnqueueAsync`) o in una propria
  (`IMailOutbox.EnqueueAndSaveAsync`). `AddFoundationMailOutboxDispatcher<TContext>`
  acquisisce gli elementi pronti con un'istruzione condizionale per riga su
  SQLite, PostgreSQL e SQL Server, genera ogni elemento una sola volta e lo
  invia tramite `IMailTransport` o `IConnectedMailTransport` con lo stesso
  Message-ID a ogni tentativo. Aggiunge marcatori di deduplicazione (mai
  eliminati se non si imposta `MarkerRetention`), chiavi di sostituzione, attese
  che raddoppiano con una componente casuale, una pausa per mittente su un 429,
  un SMTP 421 o un Retry-After, i punti di estensione `IMailFailureClassifier`,
  `IMailOutboxRenderer` e `IMailOutboxObserver`, `MaxObserverAttempts` (10 per
  impostazione predefinita) e `ResendUnknownOutcome` facoltativo, disattivato
  per impostazione predefinita. I payload sono cifrati con il nuovo
  `IBinarySecretProtector` e legati alle colonne di destinatario, mittente e
  sender, quindi una riga modificata nella tabella risulta `PayloadUnreadable`.
  `IMailOutbox.ProbeKeyRingAsync` verifica che i payload salvati si decifrino
  ancora.
- Dopo l'avvio dell'invio, un verdetto viene mantenuto solo quando l'errore è
  una `MailSubmissionException` il cui failure non è `UnknownOutcome`, quindi
  `Retry` e `Fail` valgono solo per errori che indicano con certezza che non è
  stato inviato nulla. Ogni altro errore, compresa una
  `OperationCanceledException` semplice, termina come `UnknownOutcome`, quindi
  un classificatore personalizzato non può causare un nuovo invio. Un verdetto
  non valido viene prima sostituito da quello del classificatore predefinito. Una sostituzione che arriva
  tra l'acquisizione e l'invio blocca l'invio, e l'arresto dell'host durante la
  generazione rilascia l'elemento invariato.
- Aggiunto il registro degli invii: `IMailDeliveryLog` registra una riga per
  ogni tentativo di invio (`Accepted`, `Failed` o `UnknownOutcome`), interroga
  dal più recente ed elimina in base all'età. `MailDeliveryLogConfiguration` e
  `MailOutboxMarkerConfiguration` accettano un hook `customize` ed espongono
  `TicksAsDateTimeOffset`, quindi una tabella esistente di registro o di
  marcatori può essere mappata così com'è.
- Aggiunte anteprime oscurate facoltative (`MailPreviewOptions`,
  `MailModelRedactor`, `IMailPreviewReader`), disattivate per impostazione
  predefinita. Il dispatcher genera di nuovo ogni mail accettata con i link e i
  membri dal nome segreto oscurati, rifiuta l'anteprima quando un valore
  oscurato o una sua parte token compare ancora, e salva il risultato cifrato
  per `RetentionDays` (30 per impostazione predefinita). Un membro di testo
  libero il cui nome non corrisponde a nessuna voce di `SecretNameParts` non
  viene oscurato.
- Aggiunti i layout dei template di posta: `MailTemplateContent.LayoutKey`
  indica una riga di layout della stessa app, generata attorno al template con
  `subject`, `text`, `body` e `data`. `LocalizedMailTemplates.ApplyLayoutAsync`
  avvolge parti generate altrove, e un `IMailLayoutImages` registrato dall'host
  fornisce le immagini fisse di un layout. Un `TextSource` null ricava il testo
  dall'HTML generato tramite `IMailTextDeriver`; `HtmlMailTextDeriver` è
  registrato da `AddFabricatorsMail`, `AddFabricatorsConnectedMail`,
  `AddFoundationGraphSystemMail` e `AddFoundationGoogleSystemMail`. Il JSON
  distribuito accetta `layout`, e `text` è facoltativo quando è presente
  `html`. Un contenuto senza layout e con un testo sorgente mantiene la
  revisione della 0.23.0.
- Aggiunto `PackagedMailTemplates.Combine(params PackagedMailTemplates[])`, che
  unisce pacchetti caricati da più assembly o directory, per esempio uno per
  modulo. Genera `InvalidDataException` quando la stessa terna (app, chiave,
  locale) compare più di una volta, confrontata senza distinzione tra maiuscole
  e minuscole, o quando i pacchetti contengono più di 16384 template in totale,
  e `ArgumentException` quando non riceve alcun pacchetto.
- Aggiunti `MailSubmission.Transport`, `MailSubmissionException.Transport`,
  `MailSubmissionException.WithTransport` e `MailTransportNames` (`smtp`,
  `graph`, `gmail`). Gli adattatori SMTP, Microsoft Graph e Gmail impostano il
  nome su ogni invio e su ogni errore e mantengono lo stack trace originale.
- Aggiunti `IBinarySecretProtector`, implementato da
  `DataProtectionSecretProtector`, per payload binari di al massimo 16 MiB, e
  `ILegacySecretReader` con `SecretProtectionOptions.LegacyReadPurposes`, che
  decifra dati salvati con purpose Data Protection grezzi prima che l'host
  adottasse Foundation. Il lettore viene registrato solo quando l'elenco non è
  vuoto, non cifra mai e rifiuta i purpose che iniziano con `foundation.`.
- Modifica di comportamento: un template o un layout mancante genera
  `MailTemplateNotFoundException`, che deriva da `InvalidOperationException`.
- Modifica di comportamento: `ScribanTemplateRenderer` segnala una generazione
  annullata come `OperationCanceledException` invece della
  `ScriptAbortException` di Scriban.
- Modifica incompatibile: `MailTemplateContent.TextSource`,
  `MailTemplateRecord.TextSource` e `LocalizedMail.Revision` ora accettano
  null; il codice compilato con i warning come errori riceve CS8602 dove li
  dereferenzia.
- Modifica dello schema per la posta: `mail_templates.TextSource` accetta null e
  `mail_templates` ottiene una colonna `LayoutKey` nullable di al massimo 128
  caratteri. Gli host che adottano la outbox aggiungono quattro tabelle tramite
  le sue configurazioni: `mail_outbox`, `mail_outbox_markers`,
  `mail_delivery_log` e `mail_previews`. L'elevazione della sessione non
  richiede modifiche allo schema: la finestra vive nella colonna protetta della
  sessione, e le sessioni scritte dalla 0.23.x si leggono senza finestra.

### Aggiornamento alla 0.24.0

- Schema: Foundation non distribuisce migrazioni. Applica la
  `MailTemplateConfiguration` aggiornata e genera una migrazione (su SQLite EF
  ricostruisce la tabella); per usare la outbox applica anche
  `MailOutboxConfiguration`, `MailOutboxMarkerConfiguration`,
  `MailDeliveryLogConfiguration` e `MailPreviewConfiguration` prima di
  generarla. In alternativa, una tabella esistente di registro degli invii o di
  marcatori può essere mappata così com'è con gli hook `customize`.
- Template di posta: introduci layout e testo ricavato in due passaggi. Un nodo
  0.23.0 invia un template con layout senza il suo layout e fallisce sulle righe
  con `TextSource` null, quindi non creare righe di questo tipo finché ogni
  nodo non esegue la 0.24.0. I test che verificano il tipo esatto
  `InvalidOperationException` per un template mancante devono attendersi
  `MailTemplateNotFoundException`. Nell'HTML di un layout stampa `subject`,
  `text` e `data.*` tramite `html.escape`; solo `body` va stampato senza escape.
- Outbox della posta: richiede un `IBinarySecretProtector`, che
  `AddFoundationDataProtection` registra; il renderer predefinito richiede
  `AddFoundationMailTemplates`, e `AddFoundationMailOutboxDispatcher` richiede
  `DefaultFrom`. Il dispatcher non annulla mai un invio avviato, quindi imposta
  `HostOptions.ShutdownTimeout` ad almeno `SubmitTimeout` più 30 secondi (il
  valore predefinito di .NET è 30 secondi e `SubmitTimeout` vale 60 per
  impostazione predefinita). Assegna al dispatcher un pool di connessioni
  proprio, per esempio tramite un tipo di contesto la cui stringa di
  connessione ha un `Application Name` distinto.
- Codice di posta personalizzato: un trasporto che genera una
  `OperationCanceledException` semplice per indicare "non inviata" deve invece
  generare `MailSubmissionException(MailFailure.Unavailable)`, altrimenti i suoi
  timeout terminano come `UnknownOutcome`, che per impostazione predefinita non
  viene reinviato. Un `Fail` o un `Retry` di un classificatore personalizzato
  dopo l'avvio dell'invio diventa `Unknown`, salvo che l'errore indichi con
  certezza un mancato invio. Un `IMailOutboxRenderer` personalizzato deve
  prendere ogni segreto dal modello che riceve.
- Anteprime: l'oscuramento copre i link e i membri il cui nome contiene una voce
  di `SecretNameParts`; un token in un membro di testo libero non viene né
  oscurato né cercato. Dai ai membri segreti un nome adatto oppure aggiungi il
  loro nome. La parte predefinita `pin` corrisponde anche a nomi come
  `Shipping`.
- Elevazione della sessione: i client che rifiutano i campi sconosciuti devono
  accettare `elevatedUntil` ed `elevatedAssurance`, e gli interceptor delle SPA
  devono trattare un 400 da `/elevate` come una prova rifiutata, non come una
  sessione scaduta. Per attivare l'elevazione imposta
  `SessionPolicy.ElevationLifetime` (5 minuti è un buon inizio) quando ogni nodo
  esegue la 0.24.0, perché un nodo 0.23.x ignora la finestra, e copia
  `SessionState.Elevation` nell'`AuthenticationActor` costruito dall'host,
  mantenendo `AuthenticatedAt` e `Assurance` della sessione. Dopo entrambi i
  passaggi ogni chiamata a `RequireCurrentAssuranceAsync` senza parametri passa
  con una finestra aperta: le azioni da proprietario gestite dall'host, come
  cambiare l'indirizzo email, aggiungere un amministratore, cambiare i dati di
  pagamento o trasferire la proprietà, devono chiamare
  `RequireCurrentAssuranceAsync(false)` o riscattare una propria prova con
  `RedeemAsync`. Non autorizzare mai con `fabricators:elevated_until`. Le
  implementazioni personalizzate di `IInteractiveSessionStore` continuano a
  compilare e riportano `ElevationUnavailable` finché non implementano
  `ElevateSessionAsync`.
- Guide: `docs/translations/it/strong-authentication.md` ("Elevazione della
  sessione"), `docs/content/background-work.md` ("Persist before delivery",
  compresi "Read and map the delivery log" e "Store redacted previews"),
  `docs/translations/it/mail-templates.md` ("Avvolgere la mail in un layout",
  "Ricavare il testo dall'HTML" e "Distribuire i template con l'applicazione"),
  `docs/secret-protection.md` ("Protect binary payloads" e "Read data
  protected before Foundation") e `docs/translations/it/transactional-mail.md`
  ("List-Unsubscribe tramite Microsoft 365": Exchange Online elimina
  `List-Unsubscribe-Post`, quindi la disiscrizione con un clic non è
  disponibile tramite Graph).

## 0.23.0 (2026-11-19)

- Aggiunto `OutgoingMail.ListUnsubscribe` con `MailListUnsubscribe(Uri Url)`, un
  `MailTo` facoltativo e `OneClick`. `MailMessageComposer.Create` scrive
  l'intestazione `List-Unsubscribe` della RFC 2369 e, con `OneClick`,
  l'intestazione `List-Unsubscribe-Post: List-Unsubscribe=One-Click` della RFC
  8058, per SMTP, Microsoft Graph e Gmail. L'URL deve essere `https` assoluto
  senza informazioni utente, di al massimo 512 caratteri; `MailTo` è una casella
  semplice di al massimo 320 caratteri, senza nome visualizzato né query. Un
  valore non valido genera `ArgumentException` alla composizione del messaggio,
  prima di qualsiasi invio. Che una firma DKIM copra le intestazioni dipende dal
  provider di invio.
- Aggiunti `PackagedMailTemplates.FromAssembly` e `FromFileProvider`, che
  caricano e convalidano i template di posta distribuiti come file JSON
  (formato 1, un file per app e locale, da 1 a 64 file di al massimo 4 MiB con
  da 1 a 256 template ciascuno) e generano `InvalidDataException` per un
  contenuto non valido o quando nessun file corrisponde. Aggiunto lo store di
  sola lettura `PackagedMailTemplateStore`, registrato con
  `AddFoundationPackagedMailTemplateStore`, che genera un'eccezione quando un
  `IMailTemplateStore` è già registrato.
- Aggiunto `EfMailTemplateStore.SyncAsync(templates, mode, now)`, che
  restituisce `MailTemplateSyncResult(Added, Updated, Unchanged, Conflicted)`.
  Entrambe le modalità aggiungono le righe mancanti per (app, chiave, locale)
  con un solo `SaveChanges`. `MailTemplateSyncMode.InsertMissing` mantiene ogni
  riga salvata, quindi le modifiche fatte con `SaveAsync` restano;
  `ReplaceChanged` sostituisce anche ogni riga con revisione diversa, modifiche
  comprese, con un aggiornamento condizionale che salta e conta come
  `Conflicted` una riga modificata o eliminata da una scrittura concorrente dopo
  la lettura. Le righe assenti dal pacchetto restano, ed eseguirlo di nuovo con
  lo stesso pacchetto non cambia nulla.
- Modifica di comportamento: una seconda chiamata a `AddFoundationMailTemplates`
  genera `InvalidOperationException` prima di registrare qualsiasi cosa. Prima
  venivano eseguite entrambe le callback di configurazione.
- Aggiunto `EfStrongAuthenticationStore.ProbeKeyRingAsync(sampleSize)`, che
  restituisce `FactorKeyRingProbe(Sampled, Failed)`, con una dimensione del
  campione da 1 a 1000 (`ArgumentOutOfRangeException` al di fuori): decifra i
  primi payload degli account in ordine di chiave, come fa il backfill, e conta
  come non decifrato un payload che non è base64url valido, così un host che
  punta alla directory delle chiavi sbagliata viene individuato prima di
  svuotare riepiloghi che non potrebbe ricalcolare.
- Modifica di comportamento: `ClearFactorSummariesAsync` decifra prima ogni
  batch e genera `InvalidOperationException`, con solo conteggi nel messaggio,
  senza svuotare nulla quando un payload non si decifra o non è base64url
  valido, anche in un'esecuzione ripresa da una chiave salvata. La verifica e lo
  svuotamento leggono le righe degli account in streaming, quindi in memoria c'è
  un solo payload protetto alla volta.
- Aggiunti `TranslationCatalogOptions` (`MaximumMessages` 5000,
  `MaximumKeyLength` 256, `MaximumMessageLength` 16384, `MaximumCatalogLength`
  1048576 e `MaximumComposedMessages` 5000, ciascuno sotto un limite massimo
  fisso) e l'overload `TranslationCatalogComposer.Compose(scope, app, tenant,
  options)`, che rifiuta con `ArgumentException` le opzioni fuori intervallo.
  L'overload esistente mantiene i valori predefiniti, che sono i limiti
  precedenti (1.048.576 caratteri di chiavi e valori per catalogo); per
  cataloghi più grandi passa opzioni con un `MaximumCatalogLength` più alto.
- Aggiunti `IZonedClock` e `ZonedClock` in `Fabricators.Kernel.Common`: `Today`,
  `StartOfDay` e la fine esclusiva `EndOfDay` in un unico fuso orario. Una
  mezzanotte saltata restituisce il primo istante valido e una mezzanotte
  ripetuta la prima occorrenza; un ritorno all'ora solare che attraversa la
  mezzanotte assegna la parte ripetuta alla data successiva.
  `StartOfDay(DateOnly.MinValue)` ed `EndOfDay(DateOnly.MaxValue)` generano
  `ArgumentOutOfRangeException`. Aggiunto `AddFoundationZonedClock(ianaZoneId)`
  in `Fabricators.Kernel.AspNetCore`, che risolve il fuso alla registrazione,
  registra un `IZonedClock` singleton che le intestazioni della richiesta non
  spostano mai, aggiunge `TimeProvider.System` se assente e genera
  `InvalidOperationException` quando un `IZonedClock` è già registrato.
  `AddFoundationPresentation` non registra alcun clock.
- Con `FoundationExceptionLogging.Redacted` o `None`, un'eccezione generata dopo
  l'avvio della risposta, o un errore del gestore di Foundation stesso, non
  raggiunge più ASP.NET Core o Kestrel, che la registravano per intero
  (`ExceptionHandlerMiddleware` eventi 1 e 3, Kestrel evento 13). Modifica di
  comportamento in queste modalità: la richiesta viene interrotta invece di
  rigenerare l'eccezione, e lo span del server e la metrica della richiesta
  mantengono lo stato già inviato; un errore del gestore risponde con un 500
  vuoto con le intestazioni `no-store` e `no-cache`. In entrambi i casi
  Foundation imposta `error.type` al nome completo del tipo dell'eccezione sulla
  metrica della richiesta e sullo span del server e assegna allo span lo stato
  Error, senza mai il messaggio. Non sono coperti: un `IExceptionHandler`
  registrato dall'host, il middleware prima del gestore, le callback
  `OnStarting` e `OnCompleted` e `RecordException` di OpenTelemetry; la guida
  all'osservabilità contiene un filtro Serilog per questi casi. `Full` resta
  invariato.
- Nessuna modifica allo schema.

### Aggiornamento alla 0.23.0

- Template di posta: chiama `AddFoundationMailTemplates` una sola volta; una
  seconda chiamata ora genera un'eccezione all'avvio. Sincronizza con
  `InsertMissing` per mantenere le modifiche fatte con `SaveAsync`; usa
  `ReplaceChanged` solo per le chiavi di cui è proprietario il pacchetto, perché
  sovrascrive quelle modifiche. Registra un solo store dei template:
  `AddFoundationPackagedMailTemplateStore` dopo `AddFoundationMailTemplateStore`
  genera un'eccezione, e l'ordine inverso mantiene in silenzio lo store
  distribuito.
- Autenticazione forte: prima di `ClearFactorSummariesAsync` esegui
  `ProbeKeyRingAsync` e fermati se `Failed` non è 0. Poi svuota finché non
  restituisce null, esegui il backfill con una dimensione del batch di 100
  finché `BackfillFactorSummariesAsync` non restituisce 0 e verifica che
  `CountPendingFactorSummariesAsync` restituisca 0. Uno svuotamento che incontra
  un payload non decifrabile ora genera un'eccezione invece di svuotare.
- Errori: con `Redacted` o `None`, un'eccezione dopo l'avvio della risposta
  interrompe la richiesta invece di essere rigenerata, lo span e la metrica
  mantengono lo stato già inviato e un errore del gestore risponde con un 500
  vuoto. Gli avvisi che per queste richieste si basavano sul log degli errori di
  ASP.NET Core o di Kestrel devono usare il tag `error.type` sulla metrica della
  richiesta o sullo span, oppure il log Error di Foundation in `Redacted`;
  `None` non registra nulla.
- Guide: `docs/translations/it/transactional-mail.md` ("Aggiungere
  l'intestazione List-Unsubscribe"), `docs/translations/it/mail-templates.md`
  ("Distribuire i template con l'applicazione"),
  `docs/translations/it/strong-authentication.md` ("Leggere i riepiloghi dei
  fattori in blocco"), `docs/translations/it/presentation-localization.md`
  ("Limiti dei cataloghi" e "Giorni di calendario in un fuso") e
  `docs/translations/it/observability.md` ("Correlare le richieste").

## 0.22.1 (2026-11-19)

- Aggiunto `UseFoundationExceptionHandler(FoundationExceptionHandlerOptions)`
  con `FoundationExceptionLogging.Full` (il valore predefinito, invariato),
  `Redacted` e `None`. `Redacted` registra un Error il cui messaggio contiene
  solo i tipi dell'eccezione e delle eccezioni interne, incluse quelle di
  un'eccezione aggregata, il `traceId` e i relativi stack trace, mai un
  messaggio; gli scope di logging circostanti, come il percorso della richiesta,
  restano applicati. Con `None` né il gestore di ASP.NET Core né Foundation la
  registrano. Entrambi sopprimono il log del gestore delle eccezioni di ASP.NET
  Core, il suo evento diagnostico `HandledException` e il tag `error.type` delle
  metriche delle richieste. Un'eccezione generata dopo l'avvio della risposta, o
  dal gestore stesso, viene comunque registrata per intero da ASP.NET Core. La
  risposta resta invariata in ogni modalità.
- Corretto `UseFoundationExceptionHandler`, incluso l'overload senza parametri,
  che rigenerava un 404 scritto per una `IClientErrorException`, come un errore
  NotFound, quando il corpo della risposta è bufferizzato; ASP.NET Core
  registrava inoltre l'eccezione per intero. Ora risponde con l'envelope 404.
- Aggiunti `EfStrongAuthenticationStore.CountPendingFactorSummariesAsync`, il
  numero di righe di `authentication_accounts` con una colonna di riepilogo dei
  fattori vuota, e `ClearFactorSummariesAsync(afterKey, batchSize)`, che svuota
  i riepiloghi in batch da 1 a 1000 righe in ordine di chiave e restituisce la
  chiave da cui continuare, oppure null al termine. Un nodo 0.21.x che scrive
  ancora può inserire righe senza riepilogo dopo che
  `BackfillFactorSummariesAsync` ha restituito 0, e lascia obsoleti i riepiloghi
  già popolati quando riscrive un payload: completa prima l'aggiornamento di
  tutti i nodi, svuota una volta con `string? key = null; do { key = await
  store.ClearFactorSummariesAsync(key, 500, ct); } while (key is not null);`,
  esegui il backfill finché non restituisce 0, poi verifica che il conteggio sia
  0. Un conteggio pari a 0 significa che
  nessuna riga è senza riepilogo; solo lo svuotamento e il backfill dopo
  l'aggiornamento rendono corretto ogni valore. Il backfill ora riempie anche le
  righe in cui manca solo qualche colonna di riepilogo, e il suo 0 non indica
  più il completamento.

## 0.22.0 (2026-11-19)

- Aggiunti `AuthenticationCommit.ActorKey` e una colonna nullable `ActorKey` in
  `authentication_audit`, la chiave opaca dell'operatore o del servizio dietro
  un'operazione attendibile. `ResetFactorsAsync` la richiede;
  `InteractiveSessionService.LiftRestrictionAsync` accetta un `actorKey`
  facoltativo; `IInteractiveSessionStore.InvalidateSubjectAsync` acquisisce un
  overload con un `actorKey`, un metodo di interfaccia predefinito che genera
  `NotSupportedException` negli store personalizzati, mentre l'overload
  esistente continua a scrivere null. Ogni altra operazione, inclusi i commit
  avviati dall'utente stesso, lascia la colonna null a meno che l'host non la
  imposti nel proprio commit. La chiave ha 1-128 caratteri tra lettere e cifre
  ASCII, `.`, `_`, `:` o `-`; le chiavi con `@` o spazi, come gli indirizzi
  email, vengono rifiutate. Modifica dello schema: genera una migrazione per la
  nuova colonna nullable (vedi "Aggiornamento alla 0.22.0" più sotto).
- Aggiunti `StrongAuthenticationService.ResetFactorsAsync(subject, eventId,
  scope, actorKey)` e `IStrongAuthenticationStore.ResetFactorsAsync` per reset
  attendibili da parte di un operatore, senza sessione dell'attore. Un solo
  commit CAS rimuove TOTP, passkey e codici di recupero inclusi nell'ambito,
  incrementa `CredentialVersion` e `SecurityVersion` una volta, cancella le
  completion e scrive un solo audit `Authentication.FactorsReset` con la chiave
  dell'attore. Un ID evento ripetuto non ha effetto e restituisce false. Anche un
  soggetto senza stato salvato non ha effetto: restituisce false e non scrive
  nulla, quindi un ID utente digitato male non crea uno stato dell'account. Gli
  store personalizzati continuano a compilare grazie a un metodo di interfaccia
  predefinito che genera `NotSupportedException`.
- Aggiunto `IStrongAuthenticationStore.ReadFactorSummariesAsync(authority,
  userIds)`, che restituisce `HasTotp`, `PasskeyCount`, `HasRecovery` e
  `CredentialVersion` per un massimo di 500 utenti distinti in una sola query,
  senza decifrare i payload degli account. Modifica dello schema: quattro colonne
  di riepilogo nullable in `authentication_accounts`, mantenute allineate da ogni
  scrittura dell'account; esegui il nuovo
  `EfStrongAuthenticationStore.BackfillFactorSummariesAsync` dopo la migrazione,
  altrimenti le righe non toccate dalla 0.21.x vengono decifrate in lettura. Gli
  store personalizzati continuano a compilare grazie a un metodo di interfaccia
  predefinito che genera `NotSupportedException`.
- Aggiunte le sessioni con restrizioni: `SessionPrincipal.Restriction`
  (`SetupRequired` o `EnrollmentOnly`, durata massima da 1 minuto a 1 giorno)
  limita la scadenza assoluta della sessione al login e salva la restrizione,
  esposta come `SessionState.Restriction`. Il gestore FoundationSession rifiuta
  le sessioni con restrizioni con 403 `Authentication.SessionRestricted` su ogni
  endpoint che non le ammette con `AllowRestrictedSession`, qualunque sia la sua
  policy; `/me` le ammette. `RequireUnrestrictedSession()` le nega all'interno
  dei gruppi ammessi. Il refresh mantiene la restrizione e la scadenza limitata;
  solo `InteractiveSessionService.LiftRestrictionAsync` la rimuove. Nuovo membro
  di interfaccia predefinito `IInteractiveSessionStore.LiftSessionRestrictionAsync`.
  Nessuna modifica dello schema.
- Modifica incompatibile per i consumer rigidi: l'oggetto sessione restituito da
  `/me`, dal login e dal refresh acquisisce un membro `restriction`, null per una
  sessione senza restrizioni.
- Modifica incompatibile: la nuova colonna `authentication_audit.ActorKey` e le
  colonne di riepilogo dei fattori in `authentication_accounts` sono mappate su
  entità esistenti, quindi la 0.22.0 fallisce su un database non migrato.
  Applica la migrazione prima della distribuzione; vedi "Aggiornamento alla
  0.22.0" più sotto.
- Aggiunto `PermissionOwnerRouter`, un `IPermissionAuthorizer` che invia ogni
  richiesta solo all'authorizer registrato per l'`Owner` esatto del permesso e
  nega gli owner che non ne hanno uno, con `AddFoundationPermissionOwner<T>(owner)`
  e l'adesione esplicita `AddFoundationPermissionFallback<T>()`. La decisione di
  un owner dedicato è definitiva. Owner duplicati, un secondo fallback o un
  `IPermissionAuthorizer` semplice accanto al router causano un errore all'avvio.
  La guida all'autorizzazione ora consiglia un solo authorizer con permessi come
  dati per la maggior parte dei prodotti e ID distinti per livelli come lettura e
  modifica.
- Aggiunto `AddFoundationGraphSystemMail`, un `IMailTransport` Microsoft Graph
  solo applicazione associato a una sola casella, in alternativa a SMTP per la
  posta di sistema. `From` deve essere in `AllowedSenders`, altrimenti l'invio
  fallisce prima di qualsiasi chiamata di rete. `GraphApplicationTokenSource`
  ottiene token client credentials di Entra ID con una client assertion su
  certificato PS256 o RS256 (`x5t#S256`) o con un client secret, li memorizza in
  cache, li rinnova in background con una sola richiesta prima della scadenza,
  mantiene un token non scaduto se il rinnovo fallisce e rispetta Retry-After
  senza chiamare il token endpoint. L'authority è fissata a
  `login.microsoftonline.com` e il tenant deve essere un GUID o un dominio.
- Modifica incompatibile: `AddFabricatorsMail`, `AddFoundationGraphSystemMail` e
  `AddFoundationGoogleSystemMail` generano `InvalidOperationException` quando un
  `IMailTransport` senza chiave è già registrato, in qualunque ordine. Prima un host che
  manteneva `AddFabricatorsMail` accanto a un altro trasporto inviava in
  silenzio tramite l'ultima registrazione. Un host che registra un proprio
  `IMailTransport` prima di `AddFabricatorsMail`, o lo chiama due volte, ora
  fallisce all'avvio.
- Aggiunto `OutgoingMail.InlineImages` per parti PNG, JPEG e GIF referenziate
  come `cid:` dal corpo HTML e inviate come `multipart/related` con disposition
  inline tramite SMTP, Gmail e Graph. Content-ID, media type, firme, numero (10),
  dimensione (1 MiB ciascuna, 4 MiB in totale) e riferimenti vengono convalidati
  prima di qualsiasi token o chiamata di rete; un'immagine non referenziata viene
  rifiutata. Il totale di 4 MiB rientra nel budget MIME predefinito di 10 MiB di
  SMTP e Gmail. Su Graph la richiesta da 4.000.000 byte trasporta il MIME
  codificato di nuovo in base64, quindi entrano solo circa 2,1 MiB di immagini
  grezze, meno i corpi e le intestazioni; vedi
  `docs/translations/it/connected-mail.md`, "Immagini inline".
- Aggiunto `MailSubmissionException.ProviderErrorCode`, valorizzato con un
  `error.code` Graph o un valore OAuth `error` limitato per i risultati 4xx.
  `GraphMailTransport` ora condivide il codice `sendMail` con il nuovo mittente.
  Cambio di comportamento per entrambi: Graph 503 e gli errori di risoluzione del
  nome e di handshake TLS ora sono `Unavailable` invece di `UnknownOutcome`. Un 504
  resta volutamente `UnknownOutcome`, non transitorio, perché Graph potrebbe aver
  già accettato il messaggio.
- Cambio di comportamento: `AllowedSenders`, per le connessioni e per il mittente
  di sistema, confronta l'intero indirizzo analizzato senza distinzione tra
  maiuscole e minuscole invece che in modo ordinale, e un From o un destinatario con
  una source route obsoleta viene rifiutato. Il nome visualizzato e Reply-To non
  vengono controllati.
- Aggiunto `Fabricators.Mailing.Google` con `AddFoundationGoogleSystemMail`, un
  `IMailTransport` API Gmail solo applicazione associato a una sola casella
  Google Workspace, con lo stesso controllo di `AllowedSenders` prima di
  qualsiasi chiamata di rete. `GoogleServiceAccountTokenSource` richiede token
  `gmail.send` per quella casella con una concessione JWT bearer RS256
  (RFC 7523) firmata con una chiave del service account che l'host passa come PEM
  o come testo della chiave JSON, e li memorizza in cache come la fonte dei token
  Graph. Gli host del token e di Gmail sono fissi. I messaggi vengono caricati
  come MIME `message/rfc822` con CRLF entro il limite MIME dell'host e il limite
  Gmail di 35 MiB; gli stati sono classificati come per `sendMail` di Graph, con
  un `reason` o uno `status` Gmail limitato come `ProviderErrorCode`, salvo che
  un 403 con motivo `userRateLimitExceeded`, `rateLimitExceeded` o
  `dailyLimitExceeded` è `Throttled`.
- Aggiunto `MailTokenCache<TToken>` a `Fabricators.Mailing`, la cache dei token
  con una sola richiesta ora condivisa dalle fonti dei token Graph e Google.
- Aggiunto `MailSubmission.ProviderMessageId`, valorizzato con l'`id` del
  messaggio Gmail quando Gmail lo restituisce.
- Aggiunta la guida "Inviare posta transazionale da Microsoft 365 o Google
  Workspace": perché la posta inoltrata tramite relay non supera SPF, DKIM e
  DMARC, la configurazione del DNS, i passaggi per Entra, RBAC di Exchange e la
  delega a livello di dominio di Google, il controllo delle intestazioni e le
  cause frequenti di `MailFailure`. La guida e la pagina sulla posta con
  connessioni documentano Microsoft 365 in due modalità: limitata a una casella
  con RBAC for Applications (consigliata) oppure `Mail.Send` su tutto il tenant
  con consenso amministratore, e come passare dalla seconda alla prima.
- Aggiunta la correlazione delle richieste. Ogni corpo di errore di Foundation
  contiene il membro di primo livello `traceId`: errori di `ToApiResult` inclusa
  la convalida, challenge e forbid della chiave API, rifiuti antiforgery, di
  sessione, delle credenziali, OIDC e della presentazione. Il valore è il trace
  id W3C di 32 caratteri esadecimali dell'activity corrente, oppure
  `HttpContext.TraceIdentifier` se manca. `ResultEnvelope<T>.TraceId` è una
  nuova proprietà init, omessa se null. Aggiunto
  `UseFoundationExceptionHandler`, che risponde alle eccezioni non gestite con
  un'envelope 500 `General.Unexpected` con `traceId` e senza dettagli
  dell'eccezione. Un'eccezione che implementa la nuova `IClientErrorException`
  con un `ClientError` non null riceve invece quell'errore e il relativo stato.
  `StrongAuthenticationException` lo fa solo per due codici, ovunque vengano
  generati: 403 `Authentication.SessionRestricted`, per esempio da
  `SessionIdentity.RequireUnrestricted`, e 401 `Authentication.StepUpRequired`,
  come negli endpoint delle sessioni; gli altri codici restano 500.
- Cambio di comportamento: `X-Fabricators-TraceId` ora è presente in ogni risposta
  di un host che chiama `AddFabricatorsHttpDiagnostics` o
  `UseFabricatorsRequestDiagnostics`, anche quando l'esposizione è negata e nelle
  risposte memorizzabili in cache. Server-Timing e l'intestazione JSON dei tempi
  restano soggetti al controllo. Ogni richiesta apre anche uno scope di log con
  `TraceId`.
- Modifica incompatibile: `AddFabricatorsHttpDiagnostics` ora registra
  `AddFoundationRequestCorrelation`, che sostituisce il
  `DistributedContextPropagator` di hosting di ASP.NET Core.
  `RequestCorrelationOptions.IncomingTraceContext` vale `None` per impostazione
  predefinita, quindi il contesto di traccia in ingresso non continua più una
  traccia. Per un chiamante non attendibile Foundation rimuove `traceparent`,
  `tracestate`, `baggage`, `Correlation-Context`, `Request-Id` e ogni
  intestazione letta dal propagatore predefinito corrente di OpenTelemetry,
  quindi il codice che si basava su una di esse, come la correlazione legacy con
  `Request-Id`, non la vede più. Un BFF o un proxy che inoltra la propria
  traccia deve essere reso attendibile con `Trusted` e `TrustedNetworks` (CIDR,
  confrontate con il peer TCP) oppure `TrustedClientSecret` (inviato in
  `X-Fabricators-Trace-Secret` e rimosso dalla richiesta). `Any` ripristina il
  comportamento precedente. `RecordUntrustedParent` collega un parent scartato
  al nuovo span radice.
- Modifica incompatibile: l'avvio fallisce quando un altro
  `DistributedContextPropagator` sostituisce quello di Foundation, per esempio
  uno registrato dopo `AddFoundationRequestCorrelation`, a meno che
  `IncomingTraceContext` valga `Any`.
- Modifica incompatibile per i consumer rigidi: gli errori di `ToApiResult`
  restituiscono un `IResult` di Foundation invece di
  `JsonHttpResult<ResultEnvelope<T>>`; stato ed envelope restano accessibili
  tramite `IStatusCodeHttpResult` e `IValueHttpResult`. Ogni corpo con `code` o
  `error` acquisisce `traceId`, quindi i parser a corrispondenza esatta devono
  accettare il membro aggiuntivo. L'uguaglianza di `ResultEnvelope<T>` include
  `TraceId`. `AddFoundationRequestCorrelation` registra `IHttpContextAccessor`.
  Nuove API pubbliche: `FoundationTraceId` (`FieldName`, `HeaderName`, `Get`,
  `Pin`), `UseFoundationExceptionHandler`, `RequestCorrelationOptions` e
  `TraceContextTrust`.
- Aggiunto `OneTimeIntentService` con la porta `IOneTimeIntentStore` e
  l'adattatore `EfOneTimeIntentStore` per link monouso inviati per email, come
  recupero, accesso magico e reset della sicurezza. I token sono un selettore di
  22 caratteri e un segreto di 256 bit; viene salvato solo un digest SHA-256,
  confrontato in tempo costante. Il consumo è un singolo aggiornamento
  condizionale su PostgreSQL e SQLite, vincolato allo scopo e alla versione delle
  credenziali del prodotto, con una seconda fase facoltativa `FinishAsync`.
  Modifica dello schema: applica `OneTimeIntentConfiguration` e genera una
  migrazione per la nuova tabella `one_time_intents`.
- Aggiunti `IActionLimiter` ed `EfActionLimiter` per limiti durevoli a finestra
  scorrevole, come le mail di recupero per indirizzo o i reset per attore.
  L'acquisizione richiede una transazione sul contesto del limiter, blocca una
  riga per chiave in ordine di digest così le chiamate concorrenti non vanno in
  deadlock, registra tutte le chiavi o nessuna e restituisce un
  `RetryAfterError` (`ActionLimit.Exceeded`) con l'attesa più lunga. Per le
  azioni gestite da Foundation, come intenti monouso, reset dei fattori e
  sessioni, e per l'invio di posta, acquisisci il limite, conferma, poi chiama
  lo store o invia: questi aprono connessioni proprie, che su SQLite attendono
  il lock del limiter e su PostgreSQL non sono atomiche con esso. Mantieni
  acquisizione e azione in una sola transazione solo per scritture dell'host
  sullo stesso contesto. Le chiamate accettano da 1 a 8 chiavi con nomi,
  partizioni, finestre e massimi limitati; le partizioni sono salvate solo
  dentro una chiave di riga HMAC-SHA256 con il segreto dell'host obbligatorio
  `ActionLimiterOptions.PartitionKey` (almeno 32 byte, convalidato all'avvio).
  Nessun SQL scritto a mano: le righe vengono bloccate con `ExecuteUpdate` e
  quelle mancanti inserite dentro un savepoint, quindi funziona qualsiasi
  provider relazionale con savepoint; SQLite e PostgreSQL vengono eseguiti nei
  test e la DDL per SQL Server è verificata.
  `AddFoundationActionLimiter<TContext>` registra `EfActionLimiter<TContext>`
  con ciclo di vita scoped, così un job di pulizia può risolverlo per
  `PurgeAsync`, e `IActionLimiter` come la stessa istanza. Modifica dello
  schema: applica `ActionLimitConfiguration` e genera una migrazione per la
  nuova tabella `action_limits`.
- Aggiunti template di posta localizzati nel database: `MailTemplateContent`,
  `IMailTemplateStore` con l'adattatore `EfMailTemplateStore` in
  `Fabricators.Infrastructure`, `MailTemplateLocales` e
  `LocalizedMailTemplates`, registrati con `AddFoundationMailTemplates`. Le
  righe hanno come chiave app, chiave e locale; la revisione è uno SHA-256 del
  contenuto impostato dallo store. Un'allowlist obbligatoria limita ogni
  ricerca, la catena di fallback è il tag richiesto, i suoi genitori e il locale
  predefinito, e la generazione passa da `ITemplateRenderer` a `OutgoingMail`,
  incluse le immagini inline CID. Non esiste una cache di ricerca.
- Lo store dei template di posta è indipendente dal provider: SQLite e
  PostgreSQL vengono eseguiti nei test, mentre DDL e comandi per SQL Server sono
  verificati senza un server attivo. Modifica dello schema: applica
  `MailTemplateConfiguration` e genera una migrazione per la nuova tabella
  `mail_templates`.
- Aggiunto il controllo dei sorgenti FAB0002: i pacchetti sotto `src/` non
  devono contenere SQL scritto a mano (`FromSql*`, `ExecuteSql*`, `SqlQuery*`,
  testo di comando o tipi di comando del provider), né testo SQL nelle API del
  modello (`ToSqlQuery`, `HasCheckConstraint`, `ToFunction`,
  `HasDefaultValueSql`, `HasComputedColumnSql` e `HasFilter` diverso da
  `HasFilter(null)`). Vedi `docs/engineering/persistence-rules.md`.

### Aggiornamento alla 0.22.0

- Schema: applica le configurazioni aggiornate, genera una migrazione nel
  contesto che le usa e applicala prima di distribuire i nuovi pacchetti. Ogni
  modifica è additiva:
  - `authentication_audit.ActorKey`, una stringa nullable di al massimo 128
    caratteri;
  - `authentication_accounts.HasTotp`, `PasskeyCount`, `HasRecovery` e
    `CredentialVersion`, nullable. Dopo la migrazione chiama
    `EfStrongAuthenticationStore.BackfillFactorSummariesAsync(batchSize)` in un
    ciclo finché restituisce 0;
  - la tabella `one_time_intents` da `OneTimeIntentConfiguration`, la tabella
    `action_limits` da `ActionLimitConfiguration` e la tabella `mail_templates`
    da `MailTemplateConfiguration`, per gli host che adottano queste funzioni.
- Distribuzione: un nodo 0.21.x ancora attivo riscrive i payload degli account
  senza le colonne di riepilogo, quindi i riepiloghi possono essere superati
  finché un nodo aggiornato non riscrive quell'account; completa la
  distribuzione prima di farci affidamento. Le sessioni create dalla 0.21.x si
  leggono come non ristrette, e un nodo precedente ignora la restrizione: emetti
  sessioni ristrette solo quando tutti i nodi eseguono la 0.22.0.
- Contesto di traccia: il `traceparent` in ingresso viene scartato per
  impostazione predefinita (`IncomingTraceContext = None`). In una
  configurazione in cui un BFF come SvelteKit genera il proprio
  `traceparent` davanti all'API, rendi attendibile il BFF: `Trusted` con
  `TrustedClientSecret` quando il BFF condivide un ingress con il traffico
  pubblico (mantieni il nome della sua intestazione diverso da `X-Bff-Secret`),
  oppure `TrustedNetworks` quando solo il BFF può raggiungere l'API. Rimuovi
  ogni altra registrazione di `DistributedContextPropagator`, altrimenti
  l'avvio fallisce a meno che la modalità sia `Any`.
- Errori: chiama `app.UseFoundationExceptionHandler()` come primo elemento della
  pipeline, così le eccezioni non gestite restituiscono l'envelope con
  `traceId` e i fallimenti delle verifiche di restrizione o di step-up
  restituiscono 403 o 401 invece di 500.
- Posta: registra esattamente uno tra `AddFabricatorsMail`,
  `AddFoundationGraphSystemMail` e `AddFoundationGoogleSystemMail`. Quando sposti
  la posta di sistema su Microsoft 365 o Google Workspace, rimuovi
  `AddFabricatorsMail`; una seconda registrazione ora genera un'eccezione.
- Guide: `docs/translations/it/strong-authentication.md`,
  `docs/translations/it/observability.md` ("Fidarsi del contesto di
  traccia in ingresso"), `docs/translations/it/transactional-mail.md`,
  `docs/translations/it/connected-mail.md`,
  `docs/translations/it/one-time-intents.md`,
  `docs/translations/it/action-limits.md` e
  `docs/translations/it/mail-templates.md`.

## 0.21.4 (2026-11-18)

- Richiesti ID token OIDC web e runtime con un segmento di firma e un algoritmo
  ammesso (RS256 per i profili fissi, `ValidAlgorithms` della definizione a
  runtime), che il gestore poi verifica; `azp` uguale al client ID quando hanno
  più audience; e un payload ben formato, senza membri duplicati, `sub`, `iss`,
  `nonce` o `azp` non stringa, né `exp`, `iat` o `nbf` non numerici, come già
  avviene per i token nativi. Web e runtime accettano timestamp frazionari; i
  token nativi richiedono ancora interi. Il gestore OIDC runtime rifiuta inoltre
  le callback che contengono `id_token` o `access_token`, come i profili fissi. In
  precedenza il gestore del code flow accettava un ID token non firmato
  restituito dal token endpoint. Cambio di comportamento: un IdP che invia
  questi token ora viene rifiutato prima che l'intento venga consumato.

## 0.21.3 (2026-11-18)

- Chiuse le connessioni `MapFabricatorsRealtime` quando scade `ExpiresUtc` del
  ticket, per ogni schema che lo imposta: access token FoundationSession (nuova
  `SessionState.TokenExpiresAt`, valorizzata dallo store EF), `exp` JwtBearer e
  cookie, che mantengono la scadenza vista alla connessione anche se sliding.
  Cambio di comportamento: i socket aperti oltre la scadenza ora vengono chiusi;
  i client si riconnettono con credenziali nuove. La revoca non è immediata. Gli
  store di sessione personalizzati che non valorizzano la proprietà mantengono
  il comportamento precedente.
- Richiesto `azp` negli ID token OIDC nativi quando il profilo client configura
  `ValidAuthorizedParties`. Cambio di comportamento: un token con un solo
  audience e senza `azp` ora viene rifiutato per questi profili; i profili con
  lista vuota, come le configurazioni Apple tipiche, restano invariati.

## 0.21.2 (2026-11-18)

- Esposti i claim facoltativi e firmati `xms_edov` e `is_private_email` dell'ID
  token come `EmailDomainOwnerVerified` e `IsPrivateEmail` nelle identità OIDC
  web, native e runtime. I claim assenti restano null; valori non validi o
  duplicati rifiutano l'accesso prima che l'intento venga consumato.
  `EmailVerified` e i costruttori restano invariati. Un provider che invia questi
  claim in un altro formato (per esempio `"True"`, un numero o un array) viene
  ora rifiutato, quindi accessi accettati nella 0.21.1 possono fallire; il caso
  riguarda soprattutto gli emittenti OIDC runtime personalizzati.

## 0.21.1 (2026-11-18)

- Accettati profili Microsoft espliciti `common`, `organizations` e `consumers`
  tramite convalida ufficiale dell'emittente e dell'emittente delle chiavi di
  firma, con binding rigoroso tenant/emittente firmato e default invariati per la
  singola directory.
- Supportate più origini pubbliche frontend/BFF esplicitamente in allowlist, con
  resolver dell'origine autenticato e binding protetto dell'origine per flusso.
  Le callback tra origini vengono rifiutate prima della lettura delle credenziali o
  dello scambio del token.
- Esportate policy e client HTTP chiusi e riusabili per la protezione SSRF e il
  pinning esatto degli endpoint; le richieste dei provider runtime usano la stessa
  implementazione.
- Documentati gli adattatori per chiavi d'identità esistenti e l'inoltro BFF dei
  cookie di intento, correlazione e nonce, senza richiedere la migrazione dei dati
  del prodotto.

## 0.21.0 (2026-11-18)

- Aggiunti driver generici OIDC e OAuth con authorization code, definizioni dei
  provider all'avvio o a runtime per tenant, credenziali vincolate alla revisione
  e intenti monouso durevoli e gestiti dal consumer, con ammissione e completamento
  atomici. I provider esistenti e le API native restano invariati.
- I flussi sono vincolati a tenant, provider, namespace client, revisione e policy
  effettiva dell'host. Cache dei metadata pubblici e handler sono limitati e
  isolati; configurazione abilitata, segreti e completamento sono ricontrollati.
- Aggiunti reader OAuth approvati, scope esatti e dati di profilo facoltativi senza
  dedurre verifica email, autenticazione recente o MFA locale. Supportati client
  confidenziali con secret POST o Basic e callback BFF autenticate.
- Gli endpoint OAuth di autorizzazione, token e profilo proprio sono fissati alla
  policy attendibile dell'host, evitando la sostituzione con profili pubblici sullo
  stesso dominio. L'identità del driver partecipa al collegamento stabile degli
  account, indipendentemente dalla revisione usata per la rotazione delle credenziali.
- Le destinazioni in uscita sono limitate per ruolo; discovery, issuer ed endpoint
  vengono convalidati. DNS/socket privati richiedono consenso dell'host, redirect e
  risposte troppo grandi sono rifiutati e i log di protocollo potenzialmente sensibili
  sono soppressi.

## 0.20.0 (2026-11-17)

- Ogni provider OIDC può configurare una lista esplicita di scope, che
  sostituisce i valori predefiniti `openid email`. La lista viene convalidata
  secondo la sintassi e i limiti degli scope OAuth e deve includere `openid`
  per tutti i provider e gli scopi di autenticazione supportati.
- I claim firmati facoltativi `name` e `picture`, con URI HTTPS per
  quest’ultimo, sono disponibili come `DisplayName` e `PictureUrl`
  nel completamento web e nativo. Foundation non scarica le foto dai provider
  né usa i dati del profilo per collegare account, autorizzare operazioni o
  soddisfare l’MFA.

## 0.19.0 (2026-11-17)

- Aggiunti challenge e scambio di token OIDC nativi su attivazione esplicita,
  con audience e soggetti autorizzati per client e confronto del nonce in formato
  originale o SHA-256 esadecimale. Riutilizzati intenti persistenti monouso e i
  controlli correnti del prodotto per login, collegamento e riautenticazione.
- Aggiunto trasporto BFF autenticato con origine e prefisso pubblici fissi,
  callback pubbliche e completamento nativo senza cookie. Il flusso web con
  authorization code mantiene i controlli rigorosi esistenti.
- G-01: output JSON DateTimeOffset nel fuso della richiesta su scelta esplicita
  e converter rigoroso riutilizzabile. Senza attivazione restano le politiche
  esistenti di conservazione dell'offset o normalizzazione UTC.
- G-03: documentato l'ordine autenticazione prima della presentation e aggiunto
  un controllo facoltativo a runtime. Invariato il default per gli host anonimi.
- G-04: configurazioni separate per timestamp e numeri. Adottare la sola gestione
  temporale permette di mantenere il parsing numerico già usato dal consumer.
- G-05: esposti presenza della richiesta HTTP, errore facoltativo in sua assenza
  e adapter ITimeZoneContext sulla stessa istantanea di presentation. L'output
  JSON nel fuso HTTP rifiuta richieste o middleware mancanti; i job devono
  scegliere esplicitamente le preferenze.
- G-06: documentati mapping EF del Kind UTC e contratti DateTimeOffset in risposta.
  Invariate la validazione DateTime in uscita e la sua serializzazione solo UTC.
- G-07: documentate cache private per preferenze derivate dall'utente e chiavi
  basate su lingua e fuso effettivi, senza presumere che Vary isoli gli utenti.
- G-08: con override esplicitamente non rigorosi anche i valori malformati
  ripiegano sui default, con log Debug sicuri e indicatori di fallback.
  I default rigorosi restano invariati.
- La pubblicazione dei pacchetti parte solo dopo il successo della CI su main
  per lo stesso commit. Se il tag arriva prima, si attende il completamento
  della CI senza polling né runner di pubblicazione occupati nell'attesa.

## 0.18.0 (2026-11-17)

- Aggiunta una factory DbContext condivisa per i moduli, su attivazione esplicita,
  con composizioni ordinate e immutabili dei modelli, impronte di revisione e
  variante e chiavi EF che distinguono la fase di design.
- Controlli indipendenti sugli header di risposta e Vary della presentation e
  callback affidabile per gli errori con metadati ripuliti. Conservati i default,
  il rifiuto rigoroso degli input malformati e gli header applicativi quando
  l'emissione di Foundation è disabilitata.
- Conservati gli offset espliciti delle risposte DateTimeOffset e l'input
  rigoroso normalizzato in UTC. Aggiunta una politica esplicita di output solo
  UTC e documentato il requisito UTC invariato per DateTime, inclusi i valori
  Unspecified caricati da EF.
- Parsing, normalizzazione, default e mapping HTTP della paginazione dell'host restano
  responsabilità del consumer. Nessun cambiamento al contratto di paginazione
  né conversione automatica nel fuso della richiesta.

## 0.17.0 (2026-11-17)

- Budget di rendering dei template affidabili configurabili separatamente,
  senza i precedenti tetti massimi fissi. Il limite fisso dei corpi testo/HTML
  è sostituito da budget esatti dei byte MIME per SMTP e Graph, eventualmente
  più restrittivi per singola connessione.
- Controllo di SMTP SIZE prima dell'envelope e del limite della richiesta Graph,
  compresa l'espansione Base64. MessageTooLarge include metadati dimensionali
  sicuri; nessuna suddivisione, troncatura, coda, ripetizione o regolazione della
  frequenza viene applicata automaticamente agli invii.
- Campagne, contenuti di consenso e disiscrizione, mailing list, code persistenti
  e frequenza di invio sono esplicitamente responsabilità delle applicazioni.

## 0.16.0 (2026-11-17)

- Verifica silenziosa dei permessi correnti per la diagnostica facoltativa,
  senza log di autorizzazione fallita sulle risposte normali. Restano i log dei
  rifiuti effettivi degli endpoint; gli header diagnostici privati sono omessi
  nelle risposte memorizzabili o soggette a rivalidazione, preservando la cache.
- Conservati errori dei comandi EF e dell'hosting ASP.NET, incluse le eccezioni
  di avvio. SQL riuscito ed eventi grezzi delle richieste restano soppressi per
  default; i log grezzi delle richieste richiedono attivazione esplicita.
- Fallback coerente alla lingua padre per gli override, fallback non rigoroso
  registrato e supporto facoltativo ai fusi risolvibili dal sistema, con ricerca
  canonica non sensibile alle maiuscole. Gli override malformati restano invalidi
  in entrambe le modalità di questa versione.
- Budget separati e limitati per sorgente, modello, output e cicli dei template,
  con modelli digest più grandi per default. Composizione completa dei digest
  che divide gli sforamenti di modello/output in parti numerate, senza inviare
  né troncare contenuti.
- Diagnostica SMTP sicura per TLS, socket e protocollo conservata nell'invio e
  nella verifica della connessione, senza risposte grezze del server o eccezioni
  interne contenenti credenziali. La pulizia dell'oggetto compete al consumer.

## 0.15.0 (2026-11-17)

- Riautenticazione OIDC esplicita sulla stessa identità con auth_time firmato
  recente, capacità del provider attivata esplicitamente e porte di ammissione
  e completamento del prodotto. Proof StepUp primaria e rinnovo della freschezza
  TOTP/passkey da sessioni esistenti ammesso dalla policy, senza perdere le
  famiglie di sessione né ridurre il livello di garanzia.
- L'età massima corrente dell'autenticazione è ricontrollata al riscatto delle
  proof. Lo step-up TOTP/passkey con autenticazione primaria datata richiede una
  policy esplicita per sessioni esistenti. L'helper legacy di presentazione UTC
  rifiuta DateTime Local invece di reinterpretarne silenziosamente l'orario.
- Default espliciti invariant per processo e JSON, normalizzazione degli istanti
  UTC, input temporali con offset e numeri JSON rigorosi. Date di business e
  culture di presentazione restano esplicite e separate dai contratti tecnici.
- Negoziazione di lingua e fuso per richiesta e formattazione esplicita, senza
  cambiare la culture tecnica. Porte per cataloghi applicativi a runtime e
  composizione immutabile vincolata a namespace e revisione, con override tenant.
- Contratti condivisi per pagine da uno, intervalli posizionali semiaperti e
  cursori; policy per endpoint, parsing HTTP facoltativo rigoroso e builder dei
  risultati con lettura anticipata limitata e totali long facoltativi. Conservati
  il wire legacy PagedResult e Kernel senza dipendenze EF/ASP.NET.
- Distinti i contratti wire di conferma esistenti dai challenge gestiti dal prodotto.
  Valutata la composizione di conferma testuale della risorsa e autenticazione
  recente senza dichiarare disponibile un'implementazione generica.
- Bundle completo della documentazione generato e verificato solo nel job macOS
  della CI, conservato come artifact legato al commit. Su Windows/Linux restano
  test unitari e avvio del tool installato, senza ripetere l'intero export.

## 0.14.0 (2026-11-16)

- Definizioni e catalogo dei permessi indipendenti dal provider, binding affidabile
  di attore/risorsa e porte di autorizzazione corrente, con requisiti ASP.NET
  facoltativi. Adapter mancanti e capacità sconosciute negano l'accesso; ruoli e
  assegnazioni restano del prodotto. Prima capacità: esposizione della diagnostica.
- UseFoundationRequestDiagnostics richiede attivazione esplicita per ambiente e
  permesso corrente. Disattivati i tempi impliciti in Development nel middleware
  di basso livello; le risposte con tempi sono marcate non memorizzabili.
- Pubblicazione subordinata alla CI main riuscita sul commit esatto del tag.
  Publish esegue restore, build e pack senza ripetere formattazione, test o verifiche
  dei consumer indipendenti. Anche gli avvii manuali richiedono un tag coerente.

## 0.13.0 (2026-11-16)

- Totale e fasi misurati allo stesso istante monotono all'avvio della risposta,
  prima dei controlli asincroni di esposizione. Password e credenziali OAuth su
  ogni connessione SMTP non cifrata, loopback incluso, richiedono opt-in separato.
- Modalità SMTP in chiaro esplicita per relay affidabili, con default TLS
  obbligatorio invariato. Errori SMTP classificati senza risposte MailKit grezze.
- Escaping HTML affidato al template come modalità esplicita; fasi dei tempi con
  nome e adapter JSON soggetto a policy; route e filtri OpenAPI configurabili;
  osservabilità per worker classici e sink console configurabile.
- Migrazioni dei record cifrati e dei template legacy a carico del prodotto:
  nessun profilo crittografico legacy né fallback di decifratura in Foundation.
- Protezione dei segreti per scope, indipendente dal provider, e adapter facoltativi
  Data Protection/EF per il key ring. Persistenza esplicita e chiavi protette da
  certificato richieste per default; certificati precedenti conservati per rotazione.
- Verifica SMTP senza invio, con capacità distinta, impostazioni a runtime e
  logica TLS/autenticazione condivisa. Autorità della connessione ricontrollata
  prima di risolvere le credenziali e prima dell'accesso alla rete.
- Cache NuGet attivata in CI e Publish. I consumer indipendenti mantengono cache
  isolate e il feed locale dei pacchetti appena generati.

## 0.12.0 (2026-11-16)

- Politiche del certificato per singola connessione SMTP: rigorosa, rilassamento
  della sola revoca e insecure esplicita per sviluppo e host interni. TLS resta
  obbligatorio; la posta connessa conserva la scelta del profilo affidabile.
- Baseline .NET/EF 10 per decisione di prodotto: SDK 10.0.404 e librerie Microsoft
  10.0.15. Aggiornati pin e lockfile stabili, inclusi MailKit/MimeKit 5,
  Swashbuckle 11, OpenTelemetry 1.21 e CSharpier 1.4.
- Cache dei template Scriban analizzati, privata per processo e limitata, con
  capacità/durata configurabili e protezione locale da richieste simultanee.
  Ogni contesto di rendering resta isolato.
- Cache dei metadati handler/endpoint per assembly approvati con chiavi deboli e
  ordinamento moduli per host. Handler ambigui e nomi di modulo invalidi rifiutati;
  oggetti e messaggi grezzi delle eccezioni esclusi dai log degli handler.
- AddFoundationHandlers registra comandi e query dagli assembly approvati,
  con decoratori facoltativi di validazione e logging per tutte e tre le forme.
  Gli errori sono ValidationError di tipo ErrorType.Validation. Chiamate ripetute
  non decorano due volte lo stesso handler.
- IEndpoint, AddEndpoints(approvedAssemblies) e MapEndpoints() in
  Fabricators.Kernel.AspNetCore, su applicazione o gruppo di route.
- ModuleOrder.Sort, AddModules e MapModules eseguono i moduli per dipendenza.
  Dipendenze sconosciute o cicliche e nomi duplicati bloccano l'avvio.
- IModuleModel e ModelBuilder.ApplyModuleModels in Fabricators.Infrastructure
  permettono ai moduli di contribuire a un modello EF condiviso.

## 0.11.0 (2026-11-16)

- Ammissione dei nuovi login LoginRequiredAssurance separata dalla policy delle
  sessioni e del refresh: MFA può rafforzare i login successivi conservando le
  sessioni già stabilite.
- Ammissione esplicita delle sessioni di recupero con garanzia ridotta tramite
  AllowRecoverySessions. I limiti alle operazioni sensibili restano del prodotto.
- Test PostgreSQL e di policy per login più forti, conservazione di sessioni e
  refresh esistenti e garanzia di recupero autorizzata esplicitamente.

## 0.10.0 (2026-11-16)

- Token API personali e credenziali riservate dei client macchina, distinti dalle
  sessioni interattive e dalle API key legacy del consumer.
- Scambio client-credentials limitato, autenticazione bearer per scope e controlli
  correnti di proprietario/parent, scadenza e revoca con store persistenti del prodotto.
- Policy IPv4/IPv6/CIDR per credenziale, applicate sia allo scambio sia a ogni
  richiesta protetta, con provenienza esplicita da socket diretto o BFF autenticato.
- Test di conformità credenziali/rete/HTTP e dei consumer dei pacchetti; correzioni
  dei fixture TLS multipiattaforma e del ciclo di vita dell'incremento precedente.

## 0.9.0 (2026-11-16)

- Bridge OIDC authorization code facoltativo basato sull'handler mantenuto,
  con profili Google, Apple e directory Microsoft esplicita, senza utenti del
  prodotto, collegamenti o sessioni automatiche.
- Intenti persistenti, monouso e vincolati al browser e completamento del prodotto
  obbligatori. Token dei provider scartati e identità OIDC distinta dalla garanzia MFA.
- Firma di client-secret Apple ES256 a breve durata con chiavi a runtime.
- Fixture HTTPS controllati per discovery, token, firma e callback ostili.

## 0.8.0 (2026-11-15)

- Connessioni email indipendenti dal provider, lease dei token a runtime e contratti
  per lettura futura, senza reader, worker di sincronizzazione o download allegati.
- MIME e dispatch condivisi e adapter Microsoft Graph separato per scope.
  Conservate le API SMTP legacy; aggiunti password/XOAUTH2 per SMTP connesso
  e controlli di ammissione correnti.
- Cc/Bcc, risposta e thread facoltativi senza cambiare i costruttori esistenti.
  Stato email/token oscurato e invii incerti classificati senza retry automatici.
- Conformità HTTP/SMTP loopback e test indipendenti dei consumer dei pacchetti.

## 0.7.1 (2026-11-15)

- Sessioni esistenti conservate durante aggiunta/rimozione ordinaria dei fattori
  e rigenerazione dei codici di recupero. Challenge e completamenti pendenti
  vincolati a una revisione distinta delle credenziali; la revoca globale al
  cambio dei fattori richiede una policy esplicita dell'host.
- Revoca autenticata delle altre sessioni preservando famiglia e credenziali
  refresh del chiamante e bloccando le proof pendenti. Applicate garanzia,
  freschezza e autorizzazioni di revoca individuale/altrui/globale scelte dall'host.
- Informazioni di login cifrate su attivazione esplicita: user agent osservato,
  IP risolto dal server, etichette dispositivo/versione e coordinate GPS dichiarate
  con consenso e non verificate. Nessuna raccolta predefinita né prova d'identità.
- Mapping nullable aggiuntivo con test di upgrade/rollback EF su schema 0.7.0
  popolato. Le sessioni esistenti restano utilizzabili dopo la migrazione.
- Aggiornamento dalla 0.7.0: genera nel contesto che le usa una migrazione per
  una sola colonna stringa nullable, `ProtectedLoginInformation` su
  `interactive_sessions` (lunghezza massima 16384), e applicala prima di
  distribuire il nuovo mapping; non serve riscrivere sessioni o token né
  riempire dati. `CredentialVersion` sta nel JSON protetto dell'account e vale
  zero per i payload precedenti. Costruttori e forme di decostruzione esistenti
  non cambiano; i nuovi dati opzionali usano proprietà init.

## 0.7.0 (2026-11-15)

- Orchestrazione facoltativa di autenticazione forte, WebAuthn nativo ASP.NET Core,
  TOTP, codici di recupero, livelli di garanzia e configurazioni EF separate.
- Autorità, policy, limiti, gestione chiavi e migrazioni restano responsabilità
  esplicite dell'host. Nessun metodo attivato per default.
- Sessioni interattive opache per browser/PWA e Capacitor iOS/Android, scambio
  atomico delle proof e refresh, recupero limitato dei retry, controlli di
  policy/epoch correnti, revoca per dispositivo/globale e invalidazione idempotente.
- Trasporti cookie/CSRF protetti e bearer/binding nativo, CORS esplicito e metadati
  di associazione app con origini dei certificati Android approvate.
- Verificate concorrenza reale SQLite/PostgreSQL, rollback dell'audit e migrazioni
  di schemi popolati. Aggiunti job CI PostgreSQL e orchestrazione dei test solo SDK.
- Pulizia import inutilizzati e IDE0005 nei sorgenti e nei consumer del tool di
  authoring installato, senza richiedere documentazione XML per ogni simbolo.
- Contratti di documentazione senza UI e tool .NET di export. Guide Foundation,
  riferimento API compilato, navigazione/ricerca, esempi dai sorgenti, schema JSON
  e indice per agenti preparati prima di qualsiasi frontend.
- Cloudflare, Stripe e rfw come riferimenti di contenuto ed esperienza; renderer
  visivo, composizione delle app e import OpenAPI rinviati a integrazioni separate.
- Verifiche estese a transazioni/replay, fixture WebAuthn software nativi e tool
  di documentazione installato indipendentemente.

## 0.6.0 (2026-11-15)

- Adapter facoltativi per cache, osservabilità, tempi HTTP/EF, OpenAPI, realtime,
  cron, SMTP, template e validazione con porte applicative neutrali.
- Conservata la facciata cache Infrastructure e spostata l'implementazione in un
  adapter senza EF, mantenendo i confini delle dipendenze Kernel/Application.
- Discovery ed esecuzione MCP progressive e tipizzate, autorità obbligatoria
  dell'host e HTTP autenticato senza stato. MCP separato di sola lettura per
  la documentazione destinata agli sviluppatori.
- Profilo StyleCop selezionato, template del formatter e tool Roslyn riutilizzabile
  per il layout, per sviluppatori interni ed esterni.
- Target framework centralizzato, transitive pinning attivo, restore bloccati e
  verifica dei consumer/tool NuGet reali nel gate CI/rilascio condiviso.
- Dipendenza PKCS transitiva di SMTP fissata alla versione corretta 10.0.14.

## 0.5.0 (2026-11-05)

- FieldValidationError, RetryAfterError, LimitExceededError e ImpersonationRefusedError
  come sottotipi Error dichiarati in Kernel, serializzabili senza registrazione
  ErrorPolymorphism. Stesso formato wire di un host esistente: membri, codici e descrizioni.
- RetryAfterError restituisce 429 e header Retry-After tramite ToApiResult.
- Validator Slug e ItalianTaxIds: slug kebab-case, forma e carattere di controllo
  del codice fiscale, cifra di controllo della partita IVA. Lunghezza verificata
  prima della regex generata senza backtracking.

## 0.4.0 (2026-11-05)

- .NET 10 richiesto; SDK, librerie Microsoft, FusionCache e tool di test aggiornati
  a versioni stabili.
- Gate antiforgery per scritture JSON, opt-in per endpoint anonimi e opt-out
  esplicito. Test per policy di autorizzazione inline/fallback e riemissione dei
  token legata all'identità.
- Risoluzione IP del visitatore tramite BFF autenticato, con header configurabili,
  validazione all'avvio, rimozione dell'header di prova e nessuna fiducia implicita
  negli header Cloudflare o X-Forwarded-For.
- Rate limiting API key basato sullo stesso IP risolto e partizioni IPv6 /64.
  L'overload booleano legacy `ResolveClientKey(context, behindCloudflare)` resta
  compatibile nei sorgenti ma ignora il flag e non considera più affidabili gli
  header Cloudflare grezzi.
- Input Email limitato a 320 caratteri e regex generata senza backtracking per
  evitare blocchi della validazione su input patologici.
- Documentati ordine dei middleware, obblighi del BFF e adozione incrementale.

L'aggiornamento dalla 0.3.x richiede adeguamenti: i consumer devono usare .NET 10,
ricompilare, configurare il confine di fiducia del BFF e collegare esplicitamente
i nuovi middleware. Pubblicazione dei pacchetti e deploy dei consumer sono passaggi
distinti.
