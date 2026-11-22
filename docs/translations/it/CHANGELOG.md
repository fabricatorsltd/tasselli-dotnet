# Changelog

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
  nuova colonna nullable (vedi la guida all'autenticazione forte,
  "Aggiornamento dalla 0.21.x").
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
- Contesto di traccia: il `traceparent` in ingresso viene scartato per
  impostazione predefinita (`IncomingTraceContext = None`). Nella
  configurazione in stile example product, dove un BFF come SvelteKit genera il proprio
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
- Guide: `docs/translations/it/strong-authentication.md` ("Aggiornamento dalla
  0.21.x"), `docs/translations/it/observability.md` ("Fidarsi del contesto di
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
- Parsing, normalizzazione, default e mapping HTTP della paginazione the consumer restano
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
- Distinti i contratti wire di conferma esistenti dai challenge gestiti da the consumer.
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
  visivo, composizione app example product e import OpenAPI rinviati a integrazioni separate.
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
  ErrorPolymorphism.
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
  L'overload booleano legacy resta compatibile nei sorgenti ma non considera
  più affidabili gli header Cloudflare grezzi.
- Input Email limitato a 320 caratteri e regex generata senza backtracking per
  evitare blocchi della validazione su input patologici.
- Documentati ordine dei middleware, obblighi del BFF e adozione incrementale.

L'aggiornamento dalla 0.3.x richiede adeguamenti: i consumer devono usare .NET 10,
ricompilare, configurare il confine di fiducia del BFF e collegare esplicitamente
i nuovi middleware. Pubblicazione dei pacchetti e deploy dei consumer sono passaggi
distinti.
