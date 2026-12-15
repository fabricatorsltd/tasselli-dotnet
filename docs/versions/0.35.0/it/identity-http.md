# Mappa le route di identità di Tasselli

Disponibile dalla **0.25.0**. `AddTasselliIdentity` e `MapTasselliIdentity`
forniscono a un host un'unica policy MFA valutata sui propri dati, route HTTP
per la gestione dei fattori, la verifica rafforzata, la riautenticazione con
password e il login con passkey individuabili, e uno stato di autenticazione che
il client legge per decidere cosa mostrare. Per un host che non le chiama non
cambia nulla.

Il prodotto continua a gestire utenti, ruoli, tenant, collegamento degli account
e schermate di login. Tasselli valuta le regole MFA ed esegue i flussi.

La versione **0.26.0** aggiunge, ciascuna dietro una propria chiamata, un
provider di policy a runtime per le regole di password e MFA, route per il
login con password, il secondo fattore, il login con link via email, il login
OIDC, il cambio e il reset della password, lo scollegamento di un provider di
login, le asserzioni di sessione per un BFF senza stato, l'impersonificazione
dello staff, un hook post-login e un osservatore degli eventi di sicurezza.
`MapTasselliIdentity` continua a mappare esattamente le route della 0.25.0,
quindi un host che aggiorna e non cambia alcuna registrazione non ottiene alcuna
nuova route. Leggi prima [aggiornamento dalla 0.25.0](/tasselli-dotnet/0.35.0/en/identity-http#upgrade-from-0250):
la migrazione della 0.26.0 deve essere applicata prima di distribuire i
pacchetti.

## Registra l'identità

```csharp
services.AddScoped<IAuthenticationFactsSource, ProductAuthenticationFacts>();
services.AddTasselliIdentity(options =>
{
    options.Mfa.RequiredRoles = ["administrator"];
    options.Mfa.TenantRoles = ["owner", "administrator"];
    options.ElevationLifetime = TimeSpan.FromMinutes(5);
});

app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
app.MapTasselliSessions();
app.MapTasselliIdentity();
```

`AddTasselliIdentity` richiede un `IAuthenticationFactsSource`,
`AddStrongAuthentication`, `AddInteractiveSessions` e
`AddTasselliSessionHttp`. Con `passwords: true`, il valore predefinito, chiama
anche [`AddTasselliPasswords`](/tasselli-dotnet/0.35.0/en/passwords), che richiede lo store e
l'hasher delle password; l'avvio fallisce quando non è registrato un
`IPasswordCredentialStore` o un `IAuthenticationAttemptLimiter`, invece di far
rispondere 500 a `/state` più tardi. Il login con passkey di Tasselli richiede un
`IAuthenticationAttemptLimiter`, che `AddTasselliPasswordStore` registra;
`MapTasselliIdentity` genera un'eccezione quando il login con passkey è
abilitato senza di esso, quando `StrongAuthenticationOptions.Methods` contiene
`Passkey` e nessun `IPasskeyVerifier` è registrato (`AddNativePasskeys` ne
registra uno; dalla 0.34.0), e quando `AddTasselliIdentity` non è stato chiamato.

Registra:

- `AddTasselliAssurance`, `AddTasselliIdentityPolicy` e
  `AddTasselliAuthorizationResults`;
- `TasselliHttpAuthenticationAuthority` come `IStrongAuthenticationAuthority`
  e `TasselliSessionPrincipalSource` come `ISessionPrincipalSource`, ciascuno
  solo quando l'host non ne ha registrato uno. Un host può mantenere la propria
  authority e la propria fonte del principal e delegare a
  `TasselliAuthenticationPolicy`;
- `AuthenticationStateService`;
- un provider di policy CORS che serve la policy `TasselliSession.Identity`
  (`InteractiveSessionDefaults.IdentityCors`) e passa ogni altro nome di policy
  al provider che incapsula.

Tasselli incapsula l'`ICorsPolicyProvider` e
l'`IAuthorizationMiddlewareResultHandler` registrati al momento della chiamata.
Registra i tuoi prima di `AddTasselliIdentity`; uno registrato dopo fallisce
all'avvio.

## Fornisci i dati

`IAuthenticationFactsSource` risponde a tre domande; null da una qualsiasi di
esse nega con 403 `Authentication.AccessDenied`:

- `GetPrincipalAsync(subject, applicationId)` viene eseguito a ogni richiesta di
  sessione. Restituisci i ruoli del soggetto (al massimo 100, ciascuno da 1 a
  128 caratteri) e una `SessionRestrictionPolicy` facoltativa del prodotto, con
  una sola lettura economica. Dalla 0.29.0 la restrizione può indicare una
  policy di sessione più severa (consulta
  [indica una policy di sessione](/tasselli-dotnet/0.35.0/en/strong-authentication#carry-a-session-policy-with-the-restriction)).
- `GetAsync(subject, applicationId)` alimenta `/state`: i dati del principal, al
  massimo 100 tenant con `TenantsTruncated`, e un valore JSON `Product`
  facoltativo di al massimo 16 KB che viene passato così com'è.
- `GetTenantAsync(subject, applicationId, tenantId)` restituisce un tenant per
  l'applicazione delle regole, con i suoi ruoli, `TenantMfaMode` e
  `MfaEnforceFrom`. Non viene mai ricavato dall'elenco, che può essere troncato.

## Imposta la policy di MFA e di riautenticazione

`TasselliIdentityOptions` contiene la policy:

| Opzione | Predefinito | Regola |
| --- | --- | --- |
| `Mfa.Required` | false | Ogni soggetto richiede un secondo fattore |
| `Mfa.RequiredRoles` | vuoto | Ruoli del soggetto che ne richiedono uno; al massimo 50 |
| `Mfa.TenantRoles` | vuoto | Ruoli del tenant coperti da `TenantMfaMode.RequiredForRoles`; al massimo 50 |
| `Mfa.EnforceFrom` | null | Le regole globali e per ruolo si applicano quando è null o quando l'orologio lo raggiunge |
| `Mfa.RestrictSetupRequiredSessions` | true | Emette sessioni SetupRequired ai soggetti che richiedono un fattore e non ne hanno |
| `Mfa.SetupSessionLifetime` | 1 ora | Da 1 minuto a 1 giorno |
| `Mfa.AllowedFactors` | Totp, Passkey | Tipi di fattore che contano per la conformità e possono essere registrati di nuovo (0.26.0); dalla 0.35.0 è accettato anche `DeviceKey`, vedi [chiavi del dispositivo](/tasselli-dotnet/0.35.0/en/strong-authentication#device-keys-0350) |
| `LoginMethods` | Password, Passkey | Riportati in `/state`; Passkey abilita il login con passkey |
| `StepUpMethods` | Totp, Passkey, Primary | Ciascuno deve essere anche in `StrongAuthenticationOptions.Methods`; `DeviceKey` (0.35.0) lo aggiunge l'host |
| `ReauthenticationMethods` | Password, ExternalProvider | Fonti di una verifica rafforzata Primary |
| `SessionMaximumAuthenticationAge` | 30 giorni | Da 1 minuto a 90 giorni |
| `StepUpMaximumAge` | 10 minuti | Da 30 secondi a 1 giorno |
| `ElevationLifetime` | null | Da 1 a 15 minuti; null disattiva l'elevazione |
| `AllowRecoverySessions` | true | |
| `AllowRecoveryFactorReplacement` | false | Una sessione di recupero può registrare un fattore e poi rimuoverne uno perso (0.29.0); consulta [sostituisci un fattore perso](/tasselli-dotnet/0.35.0/en/strong-authentication#replace-a-lost-factor-from-a-recovery-session-0290) |
| `AdmissionReads` | PerRequest | `Always` rilegge i dati del principal a ogni controllo di ammissione (0.29.0) |
| `FactorChangeEffect` | Preserve | Effetto sulle sessioni di una modifica dei fattori |
| `Revocation` | null | Policy di revoca delle sessioni |
| `Password` | vedi [password](/tasselli-dotnet/0.35.0/en/passwords) | Applicato a `PasswordCredentialOptions` |
| `PasskeyLoginNetworkLimit` | 30 al minuto | Per rete del client |
| `PasskeyLoginGlobalLimit` | 600 al minuto | Richieste senza IP del client, contate insieme |
| `ContinuationLifetime` | null (5 minuti) | Da 30 secondi a 15 minuti quando impostato; il valore effettivo è al massimo `StepUpMaximumAge` (0.26.0) |
| `SecondFactorPairLimit` | 5 ogni 15 minuti | Tentativi del secondo fattore per soggetto e rete, chiave `mfa.login.pair` |
| `SecondFactorSubjectLimits` | 10 ogni 15 minuti e 50 al giorno | Per soggetto da qualsiasi rete, chiave `mfa.login.subject`; da 1 a 4 finestre |
| `FactorRenameLimit` | 20 all'ora | Rinomine di fattori per soggetto, chiave `factor.rename.subject`; conta ogni richiesta ammessa, compresi un nome non valido o un fattore sconosciuto; senza un `IAuthenticationAttemptLimiter` la route non viene mappata (0.34.0) |
| `EmailLink` | vedi [link via email](/tasselli-dotnet/0.35.0/en/identity-http#sign-in-by-email-link) | Link di login via email |
| `Impersonation` | disabilitata | Consulta [impersonificazione](/tasselli-dotnet/0.35.0/en/strong-authentication#impersonate-a-user-as-staff) |

Un soggetto ha un fattore quando ha TOTP o almeno una passkey; i soli codici di
recupero non sono un fattore. Il valutatore applica queste regole:

- L'MFA è richiesta quando `Mfa.Required` è impostato o il soggetto ha un ruolo
  in `Mfa.RequiredRoles`, e `EnforceFrom` è stato raggiunto. Finché
  `EnforceFrom` è nel futuro, `/state` lo riporta.
- La configurazione è richiesta quando l'MFA è richiesta e il soggetto non ha
  alcun fattore.
- La verifica rafforzata richiede MultiFactor quando il soggetto ha un fattore,
  altrimenti Primary. I metodi offerti sono il TOTP e le passkey registrati, più
  Primary finché la verifica rafforzata richiede solo Primary ed è abilitata una
  fonte di riautenticazione.
- Le sessioni partono da Primary. Un soggetto con un fattore richiede
  MultiFactor per avviare una nuova sessione (`LoginRequiredAssurance`).

Quando la configurazione è richiesta e `RestrictSetupRequiredSessions` è attivo,
la sessione è una
[sessione con restrizioni](/tasselli-dotnet/0.35.0/en/strong-authentication#restricted-sessions)
SetupRequired che dura al massimo `SetupSessionLifetime`. Dopo la registrazione
di un fattore sulle route di identità, Tasselli rimuove quella restrizione
quando il tipo salvato è SetupRequired, il prodotto non ha restituito una
restrizione propria e la configurazione non è più richiesta. La rimozione è
best effort dopo il commit della registrazione; un errore viene registrato nei
log e la route riesce comunque. Una restrizione EnrollmentOnly del prodotto non
viene mai rimossa da Tasselli.

Dalla **0.32.0**, una registrazione completata con una prova primaria recente
porta anche la sessione da Primary a MultiFactor, come farebbe un nuovo login
con il primo fattore e il nuovo fattore, sia con MFA richiesta sia facoltativa.
Anche la registrazione di una passkey dà MultiFactor, mai PhishingResistant,
perché il primo fattore non lo era. La prova primaria è una prova di verifica
rafforzata con metodo Primary: la `proof` di `POST /reauthentication/password`,
dalla 0.33.0 la `proof` di `POST /reauthentication/external/complete` (vedi
[riautenticati tramite un provider esterno](/tasselli-dotnet/0.35.0/en/identity-http#reauthenticate-through-an-external-provider)),
oppure una che l'host emette con
`StrongAuthenticationService.CompletePrimaryStepUpAsync` dopo una propria
riautenticazione. Inviala nell'header di
verifica rafforzata (`X-Tasselli-Step-Up` per impostazione predefinita) con
l'avvio della registrazione, che la registra sulla challenge per il
completamento, oppure con il completamento stesso. Deve essere emessa per
questa sessione (il binding del client che Tasselli emette per ogni sessione, e
l'id di sessione che la prova registra) e riscattata entro `StepUpMaximumAge`,
ed è monouso: la richiesta la riscatta, oppure il completamento consuma la
challenge che la porta. Una prova di verifica rafforzata di un secondo fattore,
o la sola sessione, non innalzano mai, quindi una sessione rubata mentre è
recente può registrare un fattore ma non ottiene MultiFactor. Un account senza
password né una riautenticazione primaria collegata dall'host (per esempio solo
link via email) non ha una prova del genere e resta sul ripiego descritto
sotto. L'innalzamento richiede anche una sessione Primary che dopo la rimozione
non ha più restrizioni, non è un'impersonificazione, ha ancora l'autenticazione
e le versioni con cui la richiesta è iniziata, e il cui account ha ancora il
fattore registrato. La sessione mantiene il suo id, il metodo del primo fattore
e il suo istante di autenticazione, quello dell'accesso originale, quindi
un'operazione che richiede un accesso recente o una password recente la chiede
ancora. Ogni token di accesso e di refresh emesso prima dell'innalzamento
smette di funzionare, e la risposta contiene nuove credenziali nella forma del
login: il profilo browser riceve nuovi cookie e `{signInAgainForMfa: false,
session, csrfToken}`, il profilo nativo riceve `{signInAgainForMfa: false,
session, accessToken, refreshToken, binding, accessExpiresAt,
refreshExpiresAt}` (e `context` con le asserzioni di sessione) e deve salvare i
nuovi token. Lo store scrive un audit `Authentication.SessionAssuranceRaised`.
Una sessione Recovery o MultiFactor non viene innalzata.

Quando l'innalzamento non avviene (nessuna prova primaria, una restrizione
del prodotto, un'altra riparazione ancora in sospeso, una modifica concorrente, uno store senza
`RaiseSessionAssuranceAsync`), la registrazione riesce comunque, le credenziali
restano quelle di prima e la risposta è `{signInAgainForMfa}`, true quando
l'MFA è richiesta e la sessione è sotto MultiFactor, così il client può
proporre un nuovo login. Il flag è solo indicativo; se il client lo ignora,
nulla termina o declassa la sessione, e la sessione senza restrizione raggiunge
ogni endpoint che chiede al massimo Primary e non esegue il controllo MFA del
tenant. Un endpoint che richiede l'MFA deve dichiarare
`RequireTasselliAssurance(AuthenticationAssurance.MultiFactor)` (vedi
[requisiti degli endpoint](/tasselli-dotnet/0.35.0/en/authorization#combine-permission-and-assurance)),
che una prova di verifica rafforzata, una sessione innalzata o il nuovo login
soddisfano.

Abilita le regole MFA ed `ElevationLifetime` solo quando tutti i nodi eseguono
la 0.25.0.

### Risolvi la policy dal prodotto

Dalla 0.26.0 la policy MFA e quella delle password provengono da un
`IIdentityPolicyProvider`, risolto a ogni controllo e messo in cache solo per lo
scope della richiesta. Il provider predefinito legge queste opzioni tramite
`IOptionsMonitor`, quindi le opzioni associate alla configurazione si applicano
dopo un ricaricamento. Un provider che registri sostituisce interamente le
opzioni, senza fusione: `Mfa.Required`, `Mfa.RequiredRoles` e le altre regole
sopra vengono allora ignorate. Il provider restituisce un `MfaPolicy` per
soggetto (`Required`, `EnforceFrom`, `AllowedFactors`, `AllowRecoverySessions`,
`AllowRecoveryFactorReplacement`, `TenantRoles`, `RestrictSetupRequiredSessions`,
`SetupSessionLifetime`); la
metà relativa alle password e un esempio NIST sono in
[imposta la policy delle password](/tasselli-dotnet/0.35.0/en/passwords#set-the-password-policy).
`/state` chiama `GetMfaPolicyAsync` una volta per ogni tenant, fino a 100, oltre
che per il soggetto, quindi mantieni il provider leggero o usa una cache al suo
interno.

`AllowedFactors` decide quali fattori registrati contano: la configurazione è
richiesta quando l'MFA è richiesta e il soggetto non ha un fattore consentito, e
le route di registrazione rispondono 403 `Authentication.MethodUnavailable` per
un tipo non consentito, prima che la sfida venga creata. Login e verifica
rafforzata accettano ancora qualsiasi fattore registrato. Rendere più severa la
policy non esclude mai nessuno:

| Modifica | Sessione esistente | Login successivo |
| --- | --- | --- |
| `Required` diventa true e il soggetto non ha un fattore consentito | SetupRequired alla richiesta successiva | Login Primary; la sessione è limitata a SetupRequired e può registrare un fattore |
| `AllowedFactors` esclude TOTP e il soggetto ha solo TOTP | SetupRequired | TOTP consente ancora l'accesso e la verifica rafforzata (mantenuto); la sessione resta SetupRequired finché non esiste un fattore consentito |
| `AllowRecoverySessions` diventa false | Le sessioni di recupero durano fino alla scadenza | I codici di recupero non consentono più l'accesso; un utente che ha perso ogni fattore ha bisogno del percorso dello staff |
| `EnforceFrom` anticipato | Come `Required` | Come `Required` |

### Rileggi i dati del principal durante una richiesta

`AuthenticationPolicyEvaluator` è scoped, uno per richiesta, e per impostazione
predefinita legge `GetPrincipalAsync` una volta per soggetto per richiesta: un
soggetto che il prodotto disattiva dopo il primo controllo resta ammesso fino
alla fine della richiesta. Dalla 0.29.0 `AdmissionReads.Always` rilegge i dati
a ogni ammissione di sessione (`TasselliSessionPrincipalSource.ResolveAsync`) e
a ogni controllo di `TasselliAuthenticationPolicy`, così il controllo
successivo risponde `Authentication.AccessDenied` o nega l'ammissione. Una
lettura nuova risolve di nuovo anche la policy MFA dai nuovi ruoli. Ogni
controllo costa allora una chiamata a `GetPrincipalAsync` e, con un tuo
`IIdentityPolicyProvider`, una chiamata a `GetMfaPolicyAsync`. Mantieni il
valutatore scoped: registrarlo come transient non è supportato, e `Always`
sostituisce quel ripiego.

## Applica l'MFA del tenant

Le regole del tenant vengono controllate per tenant, solo dove il prodotto
chiama il controllo. L'ammissione della sessione applica solo le regole globali
e per ruolo, perché al login nessun tenant è noto. Chiamalo nel tuo codice di
ammissione al tenant:

```csharp
await http.RequireTasselliTenantMfaAsync(tenantId);
```

Legge il tenant tramite `GetTenantAsync` e il livello di garanzia proprio della
sessione. Senza [accesso condizionale](/tasselli-dotnet/0.35.0/en/conditional-access) non legge mai una
prova di verifica rafforzata o un'elevazione. Dalla 0.34.0, con `AddTasselliAccess`,
valuta anche le regole `TenantEntry` e `StepUp` del tenant e quelle dell'host, come
descritto in [verifica rafforzata e ingresso nel tenant](/tasselli-dotnet/0.35.0/en/conditional-access#step-up-and-tenant-entry):

| Codice | Stato | Quando |
| --- | --- | --- |
| `Authentication.AccessDenied` | 403 | Tenant sconosciuto o negato |
| `Authentication.MfaSetupRequired` | 403 | L'MFA è richiesta e il soggetto non ha alcun fattore. Dalla 0.35.0 porta `factorElsewhere: true` quando l'unico fattore del soggetto è una chiave del dispositivo di un altro client nativo |
| `Authentication.MfaLoginRequired` | 401 | L'MFA è richiesta, il soggetto ha un fattore e la sessione è sotto MultiFactor |
| `Authentication.Unauthorized` | 401 | La richiesta non ha una TasselliSession |
| `Authentication.StepUpRequired` | 401 | Dalla 0.34.0 con l'accesso: una regola `StepUp` chiede un livello o un'età che la garanzia della richiesta non soddisfa; riprova con una prova in `X-Tasselli-Step-Up` |
| `Authentication.AccessPolicyUnavailable` | 503 | Dalla 0.34.0 con l'accesso: la policy, il gate o una risoluzione del paese non si sono potuti leggere |

Il controllo genera `StrongAuthenticationException`; gli stati qui sopra sono
quelli con cui risponde `UseTasselliExceptionHandler`.
`MfaLoginRequired` significa "accedi di nuovo con un secondo fattore": una
verifica rafforzata non può alzare il livello di garanzia proprio della
sessione, quindi chiederne una manderebbe il client in loop.
`AuthenticationPolicyEvaluator.RequireTenantMfaAsync(session, tenantId)` è lo
stesso controllo per il codice che dispone di una `SessionIdentity`.

## Route

`MapTasselliIdentity(prefix = "/auth/identity")` mappa le route qui sotto; i
valori predefiniti di `RepairKinds` e `SetupKinds` sono in
[scegli i tipi di restrizione per route](/tasselli-dotnet/0.35.0/en/identity-http#choose-the-restriction-kinds-per-route):

| Metodo e percorso | Chi | Requisiti | Valore della risposta |
| --- | --- | --- | --- |
| GET `/state` | sessione | `AllowRestrictedSession()` | stato di autenticazione v2 |
| POST `/reauthentication/password` | sessione, solo con le password | `AllowRestrictedSession(RepairKinds)` | `{proof, assurance, expiresAt}` |
| POST `/reauthentication/external/{providerId}/begin` | sessione, solo con `AddTasselliIdentityOidcReauthentication` (0.33.0) | `AllowRestrictedSession(RepairKinds)` | `{authorizationUrl}` (browser) o `{challengeId, nonce, expiresAt}` (nativa) |
| POST `/reauthentication/external/complete` | sessione browser, come sopra | come sopra | `{proof, assurance, expiresAt}` |
| POST `/reauthentication/external/{providerId}/native/complete` | sessione nativa, come sopra, con i delegati nativi | come sopra | `{proof, assurance, expiresAt}` |
| GET `/factors` | sessione | `AllowRestrictedSession(RepairKinds)` | `[{id, name, method, createdAt, lastUsedAt}]`, con `lastUsedAt` (0.34.0) null finché il fattore non completa un accesso o una verifica rafforzata; una chiave del dispositivo (0.35.0) è `method: "deviceKey"`, il suo `id` è l'id della chiave e aggiunge `clientId` e `attestation` (il verdetto, null quando non c'è), scritti solo per le chiavi del dispositivo |
| POST `/factors/totp/enrollment` | sessione | come sopra, `AcceptTasselliStepUp()` | `{challengeId, sharedSecret, provisioningUri, expiresAt}` |
| POST `/factors/totp/enrollment/complete` | sessione | come sopra | `{signInAgainForMfa}`, con il grant del login se innalzata |
| POST `/factors/passkeys/enrollment` | sessione | come sopra | `{challengeId, publicKey, expiresAt}` |
| POST `/factors/passkeys/enrollment/complete` | sessione | come sopra | `{signInAgainForMfa}`, con il grant del login se innalzata |
| POST `/factors/device-keys/enrollment` (0.35.0) | sessione nativa di un client elencato, solo con `AddTasselliDeviceKeys` | come sopra | `{challengeId, message, expiresAt}` |
| POST `/factors/device-keys/enrollment/complete` (0.35.0) | come sopra | come sopra | la risposta di registrazione più `keyId`, e `recoveryCodes` quando emessi |
| PATCH `/factors/{factorId}` (0.34.0) | sessione, solo con un `IAuthenticationAttemptLimiter` | nessuno | 204; rinomina il fattore, da 1 a 80 caratteri; 429 `Authentication.AttemptsExceeded` oltre `FactorRenameLimit`; è accettato l'id di una chiave del dispositivo |
| DELETE `/factors/{factorId}` | sessione | `AcceptTasselliStepUp()` | 204; è accettato l'id di una chiave del dispositivo |
| POST `/factors/recovery-codes` | sessione | `AllowRestrictedSession(RepairKinds)`, `AcceptTasselliStepUp()` | `{codes}` |
| POST `/step-up/totp` | sessione | `AllowRestrictedSession(SetupKinds)` | `{challengeId, expiresAt}` |
| POST `/step-up/totp/complete` | sessione | come sopra | `{proof, assurance, expiresAt}` |
| POST `/step-up/passkey` | sessione | come sopra | `{challengeId, publicKey, expiresAt}` |
| POST `/step-up/passkey/complete` | sessione | come sopra | `{proof, assurance, expiresAt}` |
| POST `/step-up/device-key` (0.35.0) | sessione nativa di un client elencato, solo con `AddTasselliDeviceKeys` | come sopra | `{challengeId, message, expiresAt}` |
| POST `/step-up/device-key/complete` (0.35.0) | come sopra | come sopra | `{proof, assurance, expiresAt}` |
| POST `/action-confirmations/verify` (0.34.0) | sessione, solo con `AddTasselliActionConfirmation` | nessuna sessione limitata, di impersonificazione o Recovery | `{ticket, expiresAt}`; vedi [conferma un'azione sensibile](/tasselli-dotnet/0.35.0/en/action-confirmation#verify-the-challenge) |
| POST `/passkey-login/{browser,native}/begin` | anonimo | client di sessione, metodo, limite | `{challengeId, publicKey, expiresAt}` |
| POST `/passkey-login/{browser,native}/complete` | anonimo | come sopra | come `/auth/session/{profile}/login` |
| DELETE `/remembered-factors` (0.34.0) | sessione, solo con `RememberedFactor` | nessuno; nessun fattore recente | `{revoked}`; revoca la concessione che questo dispositivo presenta |
| DELETE `/remembered-factors/all` (0.34.0) | sessione, solo con `RememberedFactor` | MultiFactor entro 5 minuti; solo le regole di accesso dell'host | `{revoked}`; revoca ogni concessione dell'utente |

I corpi delle richieste sono JSON: `{name}` per la registrazione TOTP e per
rinominare un fattore,
`{challengeId, code}` per il completamento TOTP, `{name, replaces?}` e
`{challengeId, publicKey, signature, attestation?}` per la registrazione di una
chiave del dispositivo, `{keyId, actionChallengeId?}` e `{challengeId, signature}`
per la sua verifica rafforzata, `{challengeId, phrase}` per la
conferma di un'azione, `{challengeId, credential, name}`
e `{challengeId, credential}` per le passkey, dove `credential` è l'oggetto di
risposta WebAuthn, `{password}` per la riautenticazione con password,
`{returnPath}` (browser) o `{clientId}` (nativa) per l'avvio della
riautenticazione tramite provider, `{clientId, challengeId, nonce, idToken}` per
il suo completamento nativo e `{}` per le altre route di avvio e per il
completamento browser. I corpi sono limitati a 8 KB, a 72 KB sulle route di
completamento delle passkey, a 32 KB sul completamento nativo della
riautenticazione tramite provider e, sulle route delle chiavi del dispositivo
(0.35.0), a 4 KB, oppure a 4 KB più la lunghezza base64url di
`MaximumAttestationBytes` sul completamento della registrazione.

Il `provisioningUri` TOTP etichetta l'account con lo `UserId` del soggetto
oppure, dalla 0.27.0, con il nome fornito da un `IAccountDisplayNameSource`:
consulta [dai un nome all'account negli autenticatori](/tasselli-dotnet/0.35.0/en/strong-authentication#name-the-account-in-authenticators).

Ogni risposta è un `ResultEnvelope` (`isSuccess`, `value`, `error` e, in caso di
errore, `traceId`) con `Cache-Control: no-store` e `Vary: Origin`. I valori
enum sono stringhe in camelCase, come in `/state`; `error.type` resta numerico.
L'eccezione è l'oggetto `session` di una risposta di accesso effettuato sulle route
di login (password, secondo fattore, link via email, OIDC, login con passkey): i
suoi `assurance` ed `elevatedAssurance` sono numeri (`1` Primary, `2` Recovery,
`3` MultiFactor, `4` PhishingResistant), e lo è anche `restriction.kind`. Lo
stesso oggetto su `/auth/session/{profile}/login` e `/refresh` segue le opzioni
JSON dell'host. Un 429 contiene `Retry-After`. Le route per gli utenti
autenticati usano lo schema TasselliSession, quindi le scritture del browser
richiedono il token CSRF e le richieste native l'header di binding, come sulle
route di sessione.

Il gruppo usa la policy CORS `TasselliSession.Identity`: una corrispondenza
esatta con `BrowserOrigins` riceve le credenziali, una corrispondenza nativa
con `WebViewOrigins` non le riceve, e qualsiasi altra origine non riceve header
CORS. La policy ammette l'header di verifica rafforzata (e, con
`RememberedFactor`, `X-Tasselli-Remembered-Factor`) ed espone `Retry-After`. Le route di login con passkey usano le policy CORS di sessione
per browser e native.

`MapTasselliIdentity` non mappa route di login con password, secondo fattore,
link via email, reset o OIDC. Dalla 0.26.0 ciascuna è una chiamata separata,
elencata in [mappa le route di login](/tasselli-dotnet/0.35.0/en/identity-http#map-the-login-routes);
un host che mantiene le proprie route chiama come prima i
[servizi per le password](/tasselli-dotnet/0.35.0/en/passwords). Ogni chiamata restituisce un
`RouteGroupBuilder` con le stesse convenzioni di gruppo, richiede
`AddTasselliIdentity`, verifica le proprie dipendenze quando mappa e genera
`InvalidOperationException` indicando la chiamata o l'interfaccia mancante.

### Scegli i tipi di restrizione per route

Disponibile dalla **0.29.0**. Gli overload `MapTasselliIdentity(configure,
prefix)` e `MapTasselliPasswordRoutes(configure, prefix)` accettano un
`Action<TasselliIdentityRouteOptions>` che stabilisce quali
[sessioni con restrizione](/tasselli-dotnet/0.35.0/en/strong-authentication#restricted-sessions)
ammette ogni route. Gli overload senza `configure` usano i valori predefiniti:

| Proprietà | Route | Predefinito |
| --- | --- | --- |
| `RepairKinds` | riautenticazione con password, POST `/password`, elenco dei fattori, registrazione dei fattori, codici di recupero | SetupRequired, EnrollmentOnly, PasswordChangeRequired |
| `SetupKinds` | le quattro route di verifica rafforzata | SetupRequired, EnrollmentOnly |

```csharp
app.MapTasselliIdentity(routes =>
    routes.RepairKinds =
    [
        SessionRestrictionKind.SetupRequired,
        SessionRestrictionKind.PasswordChangeRequired,
    ]);
app.MapTasselliPasswordRoutes(routes =>
    routes.RepairKinds = [SessionRestrictionKind.PasswordChangeRequired]);
```

Una lista vuota non ammette alcuna sessione con restrizione, a differenza di
`AllowRestrictedSession()` senza tipi. `/state` ammette ogni tipo qualunque
siano le opzioni. Le liste vengono lette una volta, quando le route sono
mappate: una lista null genera `ArgumentException` e un valore che non è un
`SessionRestrictionKind` genera `ArgumentOutOfRangeException`, entrambe con il
nome della proprietà. Ogni chiamata ha le proprie opzioni, quindi un host che
mappa entrambi i gruppi imposta `RepairKinds` su tutti e due.

Allargare un insieme consente a più sessioni con restrizione di raggiungere le
route delle credenziali e la verifica rafforzata: una sessione limitata per un
altro motivo potrebbe cambiare i fattori o la password, e una prova di verifica
rafforzata emessa per essa viene accettata su ogni route che ammette il suo
tipo. Aggiungi un tipo solo quando il prodotto intende che quella restrizione
consenta di riparare le credenziali.

### Esegui la verifica rafforzata e registra un fattore

La gestione dei fattori richiede un accesso più recente di `StepUpMaximumAge`
o una prova di verifica rafforzata nell'header dedicato. Le route di verifica
rafforzata ammettono le sessioni SetupRequired ed EnrollmentOnly, come le route
di registrazione, quindi una sessione con restrizioni il cui accesso è troppo
vecchio può eseguire la verifica rafforzata con un fattore registrato invece di
accedere di nuovo. Una prova emessa a una sessione con restrizioni vale solo
dove la restrizione ammette già la sessione: le route di elenco e registrazione
dei fattori e quella dei codici di recupero. Ogni altro endpoint, rimozione dei
fattori e `/elevate` compresi, rifiuta la sessione con 403
`Authentication.SessionRestricted` prima di leggere l'header di verifica
rafforzata, quindi la prova resta inutilizzata. Questo vale finché la
restrizione è in vigore: una volta rimossa, una prova emessa alla sessione con
restrizioni e non ancora scaduta (`CompletionLifetime`, 1 minuto per
impostazione predefinita) viene accettata come ogni altra.

Una sola prova copre entrambe le chiamate della registrazione di un TOTP, di
una passkey o di una chiave del dispositivo:

1. Esegui la verifica rafforzata con `/step-up/totp`, `/step-up/passkey` o
   `/step-up/device-key` e la route di completamento corrispondente.
2. Invia la prova nell'header di verifica rafforzata a
   `/factors/totp/enrollment`, `/factors/passkeys/enrollment` o
   `/factors/device-keys/enrollment`. Tasselli la
   riscatta e la registra sulla challenge di registrazione, lato server, con il
   soggetto, il binding della sessione, la versione di sicurezza e la versione
   di sessione. Una richiesta registra la propria prova al massimo su una
   challenge di registrazione.
3. Chiama la route di completamento senza la prova dell'avvio: è stata
   consumata all'avvio, quindi inviarla di nuovo risponde 400
   `Authentication.InvalidProof` prima che la route venga eseguita (la
   challenge resta utilizzabile). Tasselli accetta la prova registrata solo
   per quella challenge, finché la challenge non è scaduta né consumata, sulla
   stessa sessione (un refresh la mantiene), finché le versioni di sicurezza e
   di sessione dell'account non cambiano e finché la prova ha meno di
   `StepUpMaximumAge`, cosa sempre vera con le durate predefinite (1 minuto per
   la prova, 5 minuti per la challenge). Un codice errato si può ripetere sulla
   stessa challenge finché non si esauriscono i tentativi.

Un completamento che invia una nuova prova che soddisfa il requisito funziona
ancora, e uno con una nuova prova più debole ripiega sulla prova registrata.
Senza la prova registrata, un completamento risponde come prima. I codici di
recupero e la rimozione di un fattore richiedono una prova per ogni richiesta.
Una route dell'host che chiama i servizi di registrazione dietro
`AcceptTasselliStepUp()` si comporta allo stesso modo.

### Route delle chiavi del dispositivo

Dalla 0.35.0, `MapTasselliIdentity` mappa le quattro route delle chiavi del dispositivo
quando `AddTasselliDeviceKeys` è registrato. Hanno le convenzioni delle vicine
passkey: lo schema di sessione, l'header di binding nativo, `Cache-Control: no-store`,
impersonificazione rifiutata (`ImpersonationActions.FactorManagement` per la
registrazione, `ImpersonationActions.StepUp` per la verifica rafforzata), `RepairKinds`
sulla registrazione e `SetupKinds` sulla verifica rafforzata, e
`AcceptTasselliStepUp()` sulla registrazione. Una sessione browser, un client nativo
che `DeviceKeyOptions.Clients` non elenca, o un host senza la registrazione rispondono
403 `Authentication.MethodUnavailable` prima che il corpo venga letto.

- **L'avvio della registrazione** esegue il controllo di gestione dei fattori
  (freschezza e livello come per una passkey, con le chiavi del dispositivo contate su
  ogni client). Un soggetto senza fattori richiede `DeviceKey` nei suoi
  `AllowedFactors`, altrimenti 403 `Authentication.MethodUnavailable`; oltre a quella
  prima registrazione `AllowedFactors` non la condiziona. Poi applica
  `EnrollmentLimit` (429 `Authentication.AttemptsExceeded`) e `MaximumPerSubject` (409
  `Authentication.FactorLimit`). `name` è di 1-80 caratteri; `replaces`, quando
  impostato, nomina una chiave dello stesso client che il completamento rimuove nello
  stesso commit.
- **Il completamento della registrazione** verifica la firma sul messaggio salvato,
  esegue il controllo di attestazione e fa il commit della chiave. Una firma errata
  consuma un tentativo. L'id della chiave lo ricava il server. Completamenti
  concorrenti non possono superare `MaximumPerSubject`.
- **L'avvio della verifica rafforzata** prende un `keyId` del client della sessione;
  qualsiasi altro id risponde 403 `Authentication.MethodUnavailable`. Con
  `actionChallengeId` lega la prova a una sfida di [conferma di azione](/tasselli-dotnet/0.35.0/en/action-confirmation)
  aperta di questo soggetto e di questa sessione.
- **Il completamento della verifica rafforzata** applica prima le regole di accesso
  della verifica rafforzata, poi verifica la firma. Emette una prova MultiFactor
  monouso, registrata come `Authentication.DeviceKeyVerified`, e imposta
  `lastUsedAt` della chiave.

Il messaggio e le codifiche sono nella
[guida all'app nativa](/tasselli-dotnet/0.35.0/en/native-app#read-the-signed-message). Gli errori sono 403
`Authentication.MethodUnavailable`, 400 `Authentication.InvalidInput`, 400
`Authentication.InvalidProof`, 409 `Authentication.FactorLimit` e
`Authentication.FactorAlreadyExists`, 401 `Authentication.ReauthenticationRequired` e
`Authentication.StepUpRequired`, 429 `Authentication.AttemptsExceeded`, 409
`Authentication.RecoveryUnavailable`, 409 `Authentication.ActionChallengeExpired`, 400
`Authentication.AttestationRejected` e 503 `Authentication.AttestationUnavailable`.

### Convenzioni sul gruppo restituito

`MapTasselliIdentity` restituisce il gruppo di route, e una convenzione
aggiunta al gruppo si applica a ogni route di identità, comprese le route
anonime di login con passkey; i gruppi della 0.26.0 si comportano allo stesso
modo, e le loro route di login e di reset sono anonime. `RequireTasselliAssurance` o
`AcceptTasselliStepUp` sul gruppo fanno rispondere il login con passkey 401
`Authentication.Unauthorized`, perché quelle richieste non hanno una sessione.
Un rate limiter o un endpoint filter sul gruppo viene eseguito anche sulle
richieste anonime. Aggiungi queste convenzioni alle singole route interessate,
oppure incapsula solo le route che ne hanno bisogno.

### Login con passkey

Nella 0.25.0 il login con passkey supporta solo credenziali individuabili:
l'avvio chiede all'autenticatore una qualsiasi credenziale del relying party,
senza un nome di login. Le credenziali registrate come non individuabili
continuano a funzionare solo tramite una route dell'host che chiama
`BeginPasskeyLoginAsync(subject)` all'interno di `RunAsAsync`. Entrambe le
route controllano il client di sessione, poi che `LoginMethods` e
`StrongAuthenticationOptions.Methods` includano Passkey (altrimenti 403
`Authentication.MethodUnavailable`), poi prelevano un tentativo da
`passkey.login.network`, oppure da `passkey.login.global` senza un IP del
client (altrimenti 429 `Authentication.AttemptsExceeded`). Una passkey senza
verifica dell'utente per un soggetto che ha dei fattori risponde 400
`Authentication.AssuranceInsufficient`.

La route di completamento consuma la challenge prima di avviare la sessione,
quindi non è ripetibile come lo è `/auth/session/{profile}/login`: ripetere la
stessa richiesta di completamento dopo una risposta persa risponde 400
`Authentication.InvalidProof`. Riparti dall'avvio con una nuova challenge e un
nuovo `requestId` di 43 caratteri.

## Mappa le route di login

Disponibile dalla **0.26.0**. `MapTasselliLogin()` è un'adesione esplicita che
mappa il login con password, il secondo fattore e, quando le registrazioni
esistono, le route per il link via email e per OIDC:

```csharp
services.AddTasselliPasswordStore<AppDbContext>();   // also the continuation store
services.AddScoped<IAuthenticationAccountResolver, ProductAccountResolver>();
services.AddTasselliIdentity(options => options.LoginMethods = LoginMethods.Password);

app.MapTasselliIdentity();
app.MapTasselliLogin();
app.MapTasselliPasswordRoutes();
```

Richiede `AddTasselliIdentity`, un `ILoginContinuationStore` (per esempio da
`AddTasselliLoginContinuationStore<TContext>`, che `AddTasselliPasswordStore`
chiama), un `IAuthenticationAttemptLimiter` e, per il login con password, un
`IAuthenticationAccountResolver`. Ogni route anonima esiste per profilo,
`browser` e `native`:

| Metodo e percorso | Corpo | Valore |
| --- | --- | --- |
| POST `/login/{profile}/password` | `{login, password, requestId, persistent?, context?, loginInformation?, useRememberedFactor?, deviceKey?}` (`deviceKey`, 0.35.0, solo nativo) | accesso effettuato, oppure secondo fattore richiesto |
| POST `/login/{profile}/second-factor/totp` | `{continuation, code, requestId, loginInformation?, rememberFactor?}` | accesso effettuato |
| POST `/login/{profile}/second-factor/recovery` | come TOTP; `rememberFactor` viene ignorato | accesso con una sessione di recupero degradata; solo quando le sessioni di recupero sono consentite |
| POST `/login/{profile}/second-factor/passkey` | `{continuation}` | `{challengeId, publicKey, expiresAt}` |
| POST `/login/{profile}/second-factor/passkey/complete` | `{continuation, challengeId, credential, requestId, loginInformation?, rememberFactor?}` | accesso effettuato |
| POST `/login/native/second-factor/device-key` (0.35.0) | `{continuation, keyId}` | `{challengeId, message, expiresAt}`; solo nativo |
| POST `/login/native/second-factor/device-key/complete` (0.35.0) | `{continuation, challengeId, signature, requestId, loginInformation?}` | accesso effettuato; `rememberFactor` è `InvalidInput` |
| POST `/login/{profile}/email-link` | `{login}` | 202 `{}` |
| POST `/login/{profile}/email-link/complete` | `{token, requestId, persistent?, context?, loginInformation?, useRememberedFactor?}` | accesso effettuato, oppure secondo fattore richiesto |
| POST `/login/browser/oidc/complete` | `{requestId, persistent?, context?, loginInformation?, useRememberedFactor?}` | accesso effettuato, oppure secondo fattore richiesto |

Le route del link via email esistono quando è registrato un
`IEmailLinkLoginMailer`, e quella OIDC dopo `AddTasselliIdentityOidcLogin`.
`LoginMethods.EmailLink` senza un mailer fa fallire la mappatura delle route, e
una route il cui metodo non è in `LoginMethods` (o senza `Primary` in
`StrongAuthenticationOptions.Methods`) risponde 403
`Authentication.MethodUnavailable` prima di leggere il corpo.

Ogni route inizia con il controllo del client di sessione, come le route di
login con passkey: i browser inviano il cookie di binding e `X-Session-CSRF` da
`/auth/session/browser/context`, i client nativi `X-Session-Binding`. Il token
CSRF dura `SessionHttpOptions.CsrfLifetime` (30 minuti per impostazione
predefinita, da 1 minuto a 1 ora), e ogni concessione, login o refresh, porta un
nuovo `csrfToken`. Una scheda che torna più tardi chiama
`GET /auth/session/browser/context` prima del refresh, altrimenti
`POST /auth/session/browser/refresh` risponde 403 `Authentication.CsrfRejected`.
Un client rifiutato o un metodo disabilitato non consuma alcun tentativo. I corpi
sono JSON, limitati a 8 KB e a 72 KB per il completamento con passkey, e i membri
sconosciuti vengono rifiutati. `requestId` è obbligatorio su ogni route che può
concludersi con una sessione, con le stesse regole di
`/auth/session/{profile}/login`. `persistent` vale true per impostazione
predefinita; false avvia una
[sessione transitoria](/tasselli-dotnet/0.35.0/en/strong-authentication#start-a-transient-session).
`context` è un oggetto JSON opaco di al massimo 4 KB (400
`Authentication.InvalidInput` oltre) che raggiunge
l'[hook post-login](/tasselli-dotnet/0.35.0/en/strong-authentication#react-to-logins-and-security-events)
come input non attendibile del client. `loginInformation` è come nel login di
sessione.

Dalla 0.34.0, con l'opzione `RememberedFactor` dell'[accesso condizionale](/tasselli-dotnet/0.35.0/en/conditional-access#weaker-skip-the-second-factor-on-a-remembered-device-inside-a-zone),
le route primarie (password, completamento del link via email e fine del flusso
OIDC) accettano `useRememberedFactor` (true per impostazione predefinita; invia
false per ignorare un dispositivo ricordato, per esempio subito dopo un
`Authentication.MfaLoginRequired` ricevuto da una sessione ricordata). Il segreto
del fattore ricordato viaggia nel cookie `{CookiePrefix}rf` del profilo browser o
nell'header `X-Tasselli-Remembered-Factor` su qualsiasi profilo; un cookie e un
header diversi tra loro, un valore malformato o un header ripetuto valgono come
nessun segreto e non rispondono mai con un errore. Le route del secondo fattore
TOTP e passkey accettano `rememberFactor` (false per impostazione predefinita) per
chiedere di ricordare il dispositivo; la route di recupero lo ignora. Senza
l'opzione entrambi i membri sono accettati e ignorati.

Una risposta di accesso effettuato è il grant di sessione con un `status`
iniziale:

```json
{ "status": "signedIn", "session": { }, "csrfToken": "..." }
```

I client nativi ottengono `accessToken`, `refreshToken`, `binding`,
`accessExpiresAt` e `refreshExpiresAt` al posto di `csrfToken`, più un membro
`context` quando le
[asserzioni di sessione](/tasselli-dotnet/0.35.0/en/bff-authentication#verify-the-session-assertion-in-the-bff)
sono registrate. Una sessione con restrizioni è un login riuscito il cui
`session.restriction` è impostato. Quando serve un secondo fattore, la risposta
è una richiesta, e il client prosegue con `continuation` sulle route del secondo
fattore:

```json
{ "status": "secondFactorRequired", "continuation": "...", "methods": ["totp", "passkey", "recovery"], "expiresAt": "2026-11-22T08:05:00+00:00" }
```

La richiesta arriva non appena l'account ha un TOTP o una passkey: dopo che un
utente ne registra uno, un login con password, link via email o OIDC su qualsiasi
dispositivo lo chiede, e `methods` elenca solo i fattori che l'account possiede
(`["passkey"]` per una sola passkey). Un utente su un nuovo dispositivo accede con
una passkey sincronizzata, o con un codice di recupero dove le sessioni di
recupero sono consentite, a meno che un fattore ricordato non ammetta il login.

Con `RememberedFactor`, questa richiesta porta anche `rememberFactorOffered: true` e
`rememberFactorScope` (`"zone"` o `"anyNetwork"`) quando l'indirizzo è dentro una
zona elencata, oppure ovunque con `AnyNetwork`, ed entrambi sono omessi altrimenti.
L'offerta è la stessa qualunque siano l'esito dell'accesso e i ruoli del soggetto,
che si valutano solo quando la concessione verrebbe emessa, quindi non è una
promessa. Una risposta di accesso effettuato che ha emesso una concessione porta
il segreto una sola volta: il profilo browser riceve un `Set-Cookie` per
`{CookiePrefix}rf` (`HttpOnly`, `Secure`, `SameSite=Strict`) e nulla nel body, e il
profilo nativo riceve `rememberedFactor: { token, expiresAt }`. Una disconnessione
non elimina mai il cookie. Un host che registra il traffico HTTP oscura l'header e
il cookie.

`/auth/session/*` mantiene la propria forma del grant, senza `status`.

### Come funziona la continuazione

Dopo un primario corretto (password, link via email o OIDC), Tasselli salva
una continuazione lato server legata al binding del client e restituisce il suo
token. Un blob in mano al client non andrebbe bene: non può contare i tentativi
tra una sfida e l'altra, quindi consentirebbe tentativi illimitati di codice per
password.

- **Epoch.** Tasselli legge `SecurityVersion`, `SessionVersion` e
  `CredentialVersion` dell'account prima di verificare il primario e le
  confronta a ogni passaggio successivo. Un reset con `RevokeAll`, l'impostazione
  di una password, la rimozione di un fattore o un incremento della versione di
  sicurezza nel frattempo terminano il login con 400
  `Authentication.InvalidProof` e non viene emessa alcuna prova.
- **Durata e tentativi.** La continuazione dura `ContinuationLifetime` (5 minuti
  per impostazione predefinita, al massimo `StepUpMaximumAge`), consente 5
  tentativi e un solo consumo.
- **Limiti.** Prima di ogni controllo del codice la route preleva un tentativo da
  `mfa.login.pair` (`SecondFactorPairLimit`), `mfa.login.subject`
  (`SecondFactorSubjectLimits`) e, quando esiste una rete, `password.network`;
  un limite pieno risponde 429 `Authentication.AttemptsExceeded` con
  `Retry-After`. Un fattore corretto restituisce i tentativi del soggetto e della
  coppia. Chi conosce la password può comunque esaurire per un giorno i
  tentativi del secondo fattore dell'utente reale, che è il prezzo di un limite
  ai tentativi di indovinare il codice; la chiave della coppia impedisce a una
  sola rete di farlo a basso costo.
- **Risposta persa.** Un nuovo tentativo con la stessa continuazione e lo stesso
  `requestId` ottiene la stessa sessione, per la finestra di riesecuzione del
  login di sessione, e l'hook post-login non viene eseguito di nuovo. Un
  `requestId` diverso risponde 400 `Authentication.InvalidProof`. Dopo un codice
  errato, lo stesso `requestId` può essere inviato di nuovo con il codice
  giusto. Un secondo invio di un `requestId` ancora in corso risponde 409
  `Authentication.Conflict`: invialo di nuovo con lo stesso `requestId`.
- **Account bloccati.** Per un soggetto bloccato con un secondo fattore il 403
  `Authentication.AccountBlocked` attende che il fattore sia riuscito; consulta
  [segnala un account bloccato](/tasselli-dotnet/0.35.0/en/passwords#report-a-blocked-account).
- **Pulizia.** Le continuazioni scadute non vengono eliminate al posto tuo.
  Chiama `ILoginContinuationStore.PurgeAsync(clock.GetUtcNow(), cancellationToken)`
  dal job di pulizia che già esegui per gli
  [intenti monouso](/tasselli-dotnet/0.35.0/en/one-time-intents).
  Lo store EF elimina un arretrato a blocchi di 500 righe, ognuno con una
  propria istruzione; passa una dimensione del blocco da 1 a 1000 a
  `AddTasselliLoginContinuationStore<TContext>(purgeBatchSize)` per cambiarla.

### Leggi le risposte del login

Ogni route di login risponde con un `ResultEnvelope` e gli stessi codici:

| Codice | Stato | Route | Azione del client |
| --- | --- | --- | --- |
| `Authentication.InvalidCredentials` | 400 | password | Mostra "login o password errati"; la stessa risposta per un login sconosciuto, nessuna password, password errata, hash non supportato e account bloccato con password errata |
| `Authentication.AttemptsExceeded` | 429 con `Retry-After` | tutte | Attendi |
| `Authentication.AccountBlocked` (`reason`) | 403 | password, secondo fattore, link via email, login con passkey, OIDC | Mostra il messaggio del prodotto per `reason` |
| `Authentication.MethodUnavailable` | 403 | tutte | Nascondi il metodo |
| `Authentication.InvalidProof` | 400 | secondo fattore, link via email, OIDC | Riavvia il login; dopo un codice errato riprova finché restano tentativi |
| `Authentication.AssuranceInsufficient` | 400 | completamento passkey | Usa un altro fattore |
| `Authentication.Conflict` | 409 | tutte | Invia di nuovo con lo stesso `requestId` |
| `Authentication.ReauthenticationRequired` | 401 | secondo fattore, link via email, OIDC | Il primario è più vecchio di quanto la policy di login consenta; riavvia il login |
| `Authentication.InvalidSession` | 401 | tutte | Riavvia il login |
| `Authentication.SessionLimit`, `RefreshConflict`, `RefreshSuperseded` | 409 | tutte | Esci altrove o riavvia |
| `Authentication.ClientRejected`, `CsrfRejected` | 403 | tutte | Ricarica il contesto |
| `Authentication.InvalidInput` | 400 | tutte | Correggi la richiesta |
| `Authentication.AccountNotLinked` | 403 | OIDC | Avvia la registrazione del prodotto; dalla 0.27.0 il corpo contiene un [handle di registrazione](/tasselli-dotnet/0.35.0/en/oidc-login#register-an-identity-that-is-not-linked) |

Un provider che restituisce una policy non valida è un errore dell'host e
risponde 500.

Dalla 0.35.0 il login nativo con password può nominare una chiave del dispositivo e il
login può richiederne una. Solo dopo che la password è stata verificata, e solo con
`DeviceKeyOptions.AllowLoginSecondFactor`, Tasselli cerca l'id `deviceKey` tra le chiavi
del soggetto del client del login: se la trova, la risposta è `SecondFactorRequired` con
`deviceKey` per primo in `methods`, anche per un soggetto senza altri fattori; se non la
trova o manca, il membro viene ignorato e il login prosegue come senza. Quando l'MFA è
richiesta per il soggetto e `AllowedFactors` conta le chiavi del dispositivo, la chiave
può essere l'unico fattore ammesso del soggetto: sul client proprietario il login chiede
allora `deviceKey` (e `recovery` quando ammesso) che il corpo la nomini o no, e
qualunque cosa dica `AllowLoginSecondFactor`; su qualsiasi altro client o sul browser la
chiave non conta, e il soggetto ottiene una sessione SetupRequired o 403
`Authentication.MfaSetupRequired` con `factorElsewhere: true` (vedi
[la guida all'app nativa](/tasselli-dotnet/0.35.0/en/native-app#let-another-client-say-where-the-key-is)).
La route `/login` di sessione risponde quel rifiuto con un corpo piatto
`{code, factorElsewhere, traceId}`. Una chiave del dispositivo non offre né emette mai un
fattore ricordato. Valgono i limiti di tentativi degli altri secondi fattori e la policy di
accesso al passo del fattore, come per TOTP.

## Accedi con un link via email

Disponibile dalla **0.26.0**. Registra un `IEmailLinkLoginMailer`, aggiungi
`LoginMethods.EmailLink` e Tasselli mappa le route di richiesta e di
completamento con `MapTasselliLogin`. Servono il resolver degli account,
`AddTasselliOneTimeIntents` con uno store e un `ISessionPrincipalSource`. Il
mailer viene eseguito all'interno della finestra di durata minima, quindi si
limita ad accodare:

```csharp
public sealed class LinkMailer(IMailOutbox outbox, ProductUsers users)
    : IEmailLinkLoginMailer
{
    public async Task SendAsync(EmailLoginLink link, CancellationToken cancellationToken)
    {
        // Resolve the address, build https://app.example.test/login/link#token=...
        // and enqueue; never send inline and never log the token.
    }
}

services.AddScoped<IEmailLinkLoginMailer, LinkMailer>();
```

| Opzione (`TasselliIdentityOptions.EmailLink`) | Predefinito | Regola |
| --- | --- | --- |
| `Lifetime` | 15 minuti | Da 5 minuti a 1 ora |
| `SameClient` | true | Solo il contesto del client che ha richiesto un link può riscattarlo |
| `PairLimit` | 5 all'ora | Login più rete, chiave `email-link.pair`; una chiave piena termina in silenzio |
| `LoginLimits` | 10 all'ora e 30 al giorno | Login da qualsiasi rete, chiave `email-link.login`; termina in silenzio |
| `AccountLimits` | 10 all'ora e 30 al giorno (dalla 0.29.0) | L'account a cui risolve il login, chiave `email-link.account`, quindi tutti i login di un account lo condividono; termina in silenzio. `[]` lo disattiva; un budget orario piccolo permette a una sola rete di tenere piena la chiave e sopprimere i link dell'account (vedi [password](/tasselli-dotnet/0.35.0/en/passwords#reset-a-password)) |
| `NetworkLimit` | 20 all'ora | Rete, chiave `email-link.network`; l'unica segnalata |
| `MinimumDuration` | 400 ms | Da 0 a 2 secondi |

La richiesta risponde 202 `{}` per ogni login, con durata minima
`MinimumDuration` (termina al minimo e non su un tick di timer, a meno che il
suo lavoro duri di più), e 429 solo per il limite di rete; gli errori di recapito
terminano in silenzio, come nella richiesta di reset della password. Metti il
token nel frammento dell'URL, per esempio
`https://app.example.test/login/link#token=...`: la SPA legge il frammento e lo
invia a `/email-link/complete`, così il token non arriva mai nei log del server
né in `Referer`.

Con `SameClient`, un link si riscatta solo dal browser o dal dispositivo che lo
ha richiesto, il che impedisce il login CSRF tramite link inviati per email (un
attaccante richiede un link per il proprio account e fa aprire il link alla
vittima). Il costo: un client di posta che apre il link in un altro browser,
come fanno molte app di posta mobili, ottiene 400 `Authentication.InvalidProof`,
e l'utente richiede un nuovo link dal browser che userà. Imposta
`SameClient = false` solo quando accetti questo compromesso.

Il completamento è un metodo Primary come una password, quindi un soggetto con un
fattore riceve la richiesta del secondo fattore, e `continuation` è il token del
link stesso. Un cambio di password o di fattore invalida i link in sospeso, ogni
fallimento del link risponde 400 `Authentication.InvalidProof`, e un nuovo
tentativo con lo stesso link e lo stesso `requestId` dopo una risposta persa
ottiene la stessa sessione. Un link consumato da una richiesta concorrente non
ancora terminata risponde 409 `Authentication.Conflict`. Tasselli non segna
alcun indirizzo come verificato:
l'[hook post-login](/tasselli-dotnet/0.35.0/en/strong-authentication#react-to-logins-and-security-events)
riceve `Method = EmailLink` ed `EmailLinkLogin`, il login a cui il link è stato
inviato, così il prodotto può segnarlo.

## Conferma un indirizzo email

Disponibile dalla **0.30.0**. `MapTasselliEmailConfirmation()` mappa le route
della [conferma email](/tasselli-dotnet/0.35.0/en/one-time-intents#confirm-an-email-address) sotto
`/auth/identity/email-confirmation` per il soggetto della sessione. Richiede
`AddTasselliIdentity`, `AddTasselliEmailConfirmation` e un
`IEmailConfirmationTarget`, la porta del prodotto che indica l'indirizzo in
attesa del soggetto e registra quello confermato; una dipendenza mancante
solleva `InvalidOperationException` quando le route vengono mappate, e la
modalità Code senza `CodeKey` fallisce all'avvio.

```csharp
public sealed class PendingEmails(ProductUsers users) : IEmailConfirmationTarget
{
    public Task<string?> PendingAddressAsync(AuthenticationSubject subject, CancellationToken cancellationToken) =>
        users.PendingEmailAsync(subject.UserId, cancellationToken);

    public Task ConfirmedAsync(AuthenticationSubject subject, string address, CancellationToken cancellationToken) =>
        // Idempotent; ignore an address that is no longer the pending one.
        users.MarkEmailVerifiedAsync(subject.UserId, address, cancellationToken);
}

services.AddScoped<IEmailConfirmationTarget, PendingEmails>();
app.MapTasselliEmailConfirmation();
```

Il client non invia mai un indirizzo: il prodotto salva quello in attesa con la
propria route del profilo, quindi le route non servono a sondare indirizzi. Ogni
route richiede una sessione completa (i browser inviano `X-Session-CSRF`, i
client nativi il token bearer e il binding) e rifiuta l'impersonificazione
(`ImpersonationActions.EmailConfirmation`). Le risposte sono un `ResultEnvelope`
con `Cache-Control: no-store`.

| Route | Corpo | Successo | Errori |
| --- | --- | --- | --- |
| `POST /email-confirmation/request` | `{}` | 202 `{ mode, codeFormat, challengeId, expiresAt }` | 401 senza sessione |
| `POST /email-confirmation/code` | `{ challengeId, code }` | 200 `{ confirmed: true, address }` | 400 o 409, vedi sotto |
| `POST /email-confirmation/link` | `{ token }` | 200 `{ confirmed: true, address }` | 400 o 409, vedi sotto |

`/request` è anche il reinvio. `mode` è `link` o `code`; in modalità Code
`codeFormat` è `numeric` o `alphanumeric` e `challengeId` è l'id di 66 caratteri
che il client conserva per `/code`, per esempio nello stato del BFF; in modalità
Link entrambi sono null. La risposta ha la stessa forma e dura almeno
`MinimumDuration` che la mail sia stata inviata, che un limite fosse pieno, che
il mailer sia fallito o che il soggetto non abbia un indirizzo in attesa, e un
id di sfida mai inviato risponde `Authentication.InvalidProof`. `code` può
contenere spazi, trattini, underscore o punti e lettere minuscole.

| Codice | Stato | Significato |
| --- | --- | --- |
| `Authentication.EmailConfirmationWrongCode` | 400 | Codice errato; un tentativo consumato, riprova |
| `Authentication.EmailConfirmationExhausted` | 400 | Tentativi finiti; questa chiamata ha eliminato la sfida, richiedine una nuova |
| `Authentication.EmailConfirmationExpired` | 400 | Scaduta; richiedine una nuova |
| `Authentication.EmailConfirmationUsed` | 409 | Già confermata |
| `Authentication.InvalidProof` | 400 | Sfida o link sconosciuti, malformati, revocati o bruciati, o di un altro soggetto |

I codici specifici compaiono solo dopo che l'id di sfida o il link hanno
corrisposto a una conferma del soggetto della sessione.

Tasselli non mappa alcuna GET per i link: gli scanner di posta e le anteprime
dei link scaricano gli URL in GET, quindi una GET non deve mai confermare. Invia
per mail un link a una pagina del prodotto con il token nel frammento dell'URL,
per esempio `https://app.example.test/confirm-email#token=...`. La pagina chiede
di accedere se serve, legge il frammento, lo toglie dalla barra degli indirizzi
e lo invia a `/email-confirmation/link`; la route conferma solo un link chiesto
dal soggetto della sessione. `ConfirmedAsync` gira dopo che la conferma è stata
consumata; una sua eccezione arriva al gestore delle eccezioni dell'host.

## Accedi tramite un provider esterno

Disponibile dalla **0.26.0**. `AddTasselliIdentityOidcLogin()` registra il
completamento di Tasselli per il bridge di login OIDC, e `MapTasselliLogin`
mappa poi `POST /login/browser/oidc/complete`. La chiamata di avvio deve essere
una XHR, il callback imposta un cookie di continuazione e la SPA conclude con
quella route. L'intero flusso, `ILoginProviderLinks` e il POST di modulo
cross-site di Apple sono in
[login esterno](/tasselli-dotnet/0.35.0/en/oidc-login#sign-in-through-tasselli).

## Riautenticati tramite un provider esterno

Disponibile dalla **0.33.0**. Un utente che accede solo tramite un provider
OIDC non ha una password, quindi `POST /reauthentication/password` non può
dargli la prova Primary che innalza la sessione dopo la registrazione di un
fattore, e la registrazione risponde `signInAgainForMfa`.
`AddTasselliIdentityOidcReauthentication` permette a questo utente di provare di
nuovo il primo fattore presso il provider e restituisce lo stesso
`{proof, assurance, expiresAt}` della route con password:

```csharp
// google is the OidcProvider registered with AddTasselliOidc, with
// SupportsReauthentication = true and, for Google, the RecentSession
// freshness and its Google project setting (see "Choose the freshness").
services.AddTasselliOidc(google);
services.AddScoped<ILoginProviderLinks, ProductLoginProviderLinks>(); // with FindLinkAsync
services.AddTasselliIdentityOidcReauthentication((http, providerId, context) =>
    http.RequestServices.GetRequiredService<OidcLoginBridge>().BeginAsync(
        http,
        providerId == google.Id ? google : throw new InvalidOperationException(),
        context));

app.MapTasselliIdentity(); // maps the reauthentication/external routes
```

Il delegato avvia solo il redirect verso il provider:
`Tasselli.Authentication.AspNetCore` non fa riferimento a
`Tasselli.Authentication.OpenIdConnect`, quindi è l'host a passare la chiamata
al bridge. Tasselli lo chiama solo per un provider che ha già ammesso e con un
contesto costruito da Tasselli. La chiamata registra
`TasselliOidcReauthenticationAuthority` come `IOidcReauthenticationAuthority`
a meno che l'host non abbia registrato la propria, e richiede
`AddTasselliIdentity`, un `ILoginProviderLinks` che implementa
`FindLinkAsync`, un `IOneTimeIntentStore` e un `IAuthenticationAttemptLimiter`;
se ne manca uno, o se la porta mantiene il `FindLinkAsync` predefinito, l'avvio
fallisce con `OptionsValidationException`. Un host che tiene la propria authority deve
completare da sé i contesti della route di avvio: solo l'authority di Tasselli
scrive il passaggio che la route di completamento legge. Quando emette la prova
con `CompletePrimaryStepUpAsync`, deve passare
`verification.Freshness == OidcReauthenticationFreshness.RecentSession`
all'overload con `recentProviderSession`: l'overload senza registra una prova
da nuovo accesso (`Authentication.Verified`).

Il flusso ha tre passi:

1. **Avvio, come XHR.** La SPA invia `{returnPath}`, la pagina locale a cui
   tornare, per esempio quella che ha chiesto la verifica rafforzata, a
   `/reauthentication/external/{providerId}/begin` dalla `PublicOrigin` del
   provider (o da una delle sue `AdditionalPublicOrigins`), con l'header
   `X-Session-CSRF`. Il provider è offerto con le stesse regole dell'elenco
   `providers` dello [stato di autenticazione](/tasselli-dotnet/0.35.0/en/identity-http#read-the-authentication-state):
   `ReauthenticationMethods` include `ExternalProvider`, la verifica rafforzata
   richiede solo Primary, il provider ha `SupportsReauthentication` e il
   soggetto è collegato a esso. Tasselli legge il collegamento con
   `ILoginProviderLinks.FindLinkAsync(subject, providerId)`: l'issuer e il
   subject che il provider deve restituire vengono da quel collegamento
   salvato, mai dalla richiesta e mai da un indirizzo email. Il contesto lega
   l'id di sessione, il binding del client, quel collegamento e le versioni
   dell'account lette all'avvio, e al provider vengono chiesti `prompt=login`,
   `max_age=0` e un `auth_time` firmato (con la freschezza `RecentSession`
   solo l'`auth_time` firmato; vedi
   [scegli la freschezza](/tasselli-dotnet/0.35.0/en/identity-http#choose-the-freshness)). Il 302 della challenge diventa un 200
   `{authorizationUrl}` che mantiene gli header Set-Cookie; la SPA imposta
   `window.location` su quell'URL. Dalla 0.33.1 `returnPath` può avere una
   query (`/orders/42?tab=billing`); il percorso resta nel contesto lato server
   e non viene mai letto dal callback. Tutto il resto risponde 400
   `Authentication.InvalidInput`: più di 512 caratteri, nessuna `/` iniziale,
   uno schema, `//` in qualunque punto, `\`, `#`, un carattere di controllo, `%`
   prima della query, e nella query un carattere fuori dall'insieme della query
   di RFC 3986 (lettere e cifre ASCII, `-._~!$&'()*+,;=:@/?`) o una codifica
   percentuale diversa da `%` seguito da due cifre esadecimali, e le codifiche
   di `/`, `\`, `%` e dei caratteri di controllo (`%2F`, `%5C`, `%25`, da `%00`
   a `%1F`, `%7F`, in maiuscolo o minuscolo). Prima della 0.33.1 anche una
   query veniva rifiutata.
2. **Callback.** Il bridge valida il flusso con codice, l'issuer e il subject
   attesi e un `auth_time` non precedente all'avvio meno 30 secondi ed entro
   `StepUpMaximumAge` (con `RecentSession`, entro la
   `ReauthenticationMaximumSessionAge` del provider invece che dopo l'avvio).
   L'authority controlla poi che le versioni dell'account
   siano quelle dell'avvio e che il collegamento indichi ancora lo stesso
   issuer e subject, e registra un passaggio monouso: un intent monouso
   (purpose `oidc.reauthentication`, 5 minuti) e il cookie sigillato
   `__Host-tasselli-reauthentication` (`HttpOnly`, `Secure`, `SameSite=Lax`)
   che lo indica. Nell'URL di redirect non va nulla. Il bridge reindirizza a
   `returnPath`; un callback rifiutato risponde 403
   `Authentication.ReauthenticationRejected` e lascia la sessione com'era. Un
   ID token senza `auth_time` viene rifiutato allo stesso modo e registra un
   avviso che nomina il provider e il claim mancante (dalla 0.33.1). Per il
   profilo Google, l'issuer senza schema `accounts.google.com`, con cui Google
   firma anche, vale come `https://accounts.google.com`, nel token e nel
   collegamento salvato (dalla 0.33.1); nessun'altra grafia di alcun issuer
   viene equiparata.
3. **Completamento.** La SPA invia `{}` a `/reauthentication/external/complete`.
   Tasselli legge e cancella il cookie, controlla che sia stato creato per
   questa sessione, questo client e queste versioni dell'account, consuma
   l'intent una sola volta ed emette una prova di verifica rafforzata Primary
   con `CompletePrimaryStepUpAsync`. La prova porta le versioni lette all'avvio
   e come momento di autenticazione l'`auth_time` del provider, non quello del
   login originale, quindi è recente solo entro `StepUpMaximumAge`
   dall'autenticazione presso il provider. Inviala nell'header di verifica
   rafforzata con la registrazione, come la prova con password. Dalla 0.33.2
   una prova da un provider `RecentSession` è marcata: il suo completamento e
   la `VerifiedAuthentication` riscattata hanno `RecentProviderSession` true, e
   la sua riga di audit è `Authentication.VerifiedRecentSession` invece di
   `Authentication.Verified`.

| Codice | Stato | Quando |
| --- | --- | --- |
| `Authentication.InvalidInput` | 400 | Un `returnPath` che non è un percorso locale, oppure `clientId`, `challengeId`, `nonce` o `idToken` mancanti |
| `Authentication.ReauthenticationUnavailable` | 403 | Il provider non è offerto: id sconosciuto o `SupportsReauthentication` false, nessun collegamento, una porta dei collegamenti che rifiuta la ricerca, `ExternalProvider` disattivato, una verifica rafforzata che richiede più di Primary, una sessione Recovery, oppure una sessione nativa senza i delegati nativi |
| `Authentication.ReauthenticationRejected` | 403 | Il bridge o l'authority hanno rifiutato l'avvio, il callback o il token nativo |
| `Authentication.AttemptsExceeded` | 429 | Un limite dell'avvio o del completamento nativo è pieno |
| `Authentication.InvalidSession` | 401 | All'avvio, la versione di sicurezza o di sessione dell'account non è più quella della sessione |
| `Authentication.InvalidProof` | 400 | Completamento senza un passaggio di questa sessione: mancante, scaduto, già usato, creato per un'altra sessione, oppure la versione di sessione o di sicurezza è cambiata dall'avvio |
| `Authentication.StepUpRequired` | 401 | Al completamento, la versione delle credenziali o di sessione è cambiata tra il callback e il completamento (per esempio una password impostata) |
| `Impersonation.ActorRefused` | 409 | Una sessione di impersonificazione |

Ogni avvio, e ogni completamento nativo, usa `external.reauth` per soggetto (`ReauthSubjectLimits`, 10 al
minuto e 200 al giorno per impostazione predefinita) ed `external.network` per
rete del client (`NetworkLimit`), i limiti della riautenticazione con password
in contatori propri. `amr` e `acr` del provider non contano mai come secondo
fattore: la prova è Primary qualunque cosa riporti il provider.

`FindLinkAsync` è un nuovo membro di `ILoginProviderLinks` che restituisce un
`LoginProviderLink(Issuer, ExternalSubject)`, oppure null quando il soggetto non
ha un collegamento con il provider o ne ha più di uno. L'implementazione
predefinita lancia `NotSupportedException`, e l'avvio rifiuta una porta che la
mantiene. Una porta che lancia `NotSupportedException` durante l'esecuzione
risponde 403 `Authentication.ReauthenticationUnavailable` e registra un errore
nel log; con una porta che mantiene l'implementazione predefinita, `/state` non
elenca alcun provider di riautenticazione.

### Sessioni native

L'overload con `beginNative` e `completeNative` serve anche le sessioni native,
tramite l'SDK nativo del provider e lo scambio OIDC nativo esistente:

```csharp
static OidcLoginBridge Bridge(HttpContext http) =>
    http.RequestServices.GetRequiredService<OidcLoginBridge>();
OidcProvider Provider(string id) =>
    id == google.Id ? google : throw new InvalidOperationException();

services.AddTasselliIdentityOidcReauthentication(
    (http, id, context) => Bridge(http).BeginAsync(http, Provider(id), context),
    (http, id, clientId, context, binding) =>
        Bridge(http).BeginNativeAsync(http, Provider(id), clientId, context, binding),
    (http, id, clientId, exchange, binding) =>
        Bridge(http).CompleteNativeAsync(http, Provider(id), clientId, exchange, binding));
```

1. L'app invia `{clientId}`, l'id di un `OidcNativeClient` del provider, a
   `/reauthentication/external/{providerId}/begin` con l'header del binding di
   sessione e il token di accesso. Le regole e il contesto sono quelli del
   browser, e la challenge del bridge è legata a un segreto che Tasselli deriva
   dal binding del client della sessione nativa. La risposta è
   `{challengeId, nonce, expiresAt}`.
2. L'app esegue l'SDK del provider con quel nonce (`prompt=login` o
   l'equivalente del suo SDK; decide l'SDK, non Tasselli, cosa inviare) e invia `{clientId, challengeId, nonce, idToken}`
   a `/reauthentication/external/{providerId}/native/complete` sulla stessa
   sessione. Il bridge valida il token, l'issuer e il subject attesi e un
   `auth_time` recente, e consuma la challenge una sola volta; la challenge di
   un'altra sessione, o una già usata, risponde 403
   `Authentication.ReauthenticationRejected`. Un token che non supera la
   validazione lascia la challenge utilizzabile, quindi ogni completamento usa
   i limiti `external.reauth` ed `external.network` dell'avvio (429
   `Authentication.AttemptsExceeded`). Una porta dei collegamenti che rifiuta la
   ricerca in questo punto risponde 403
   `Authentication.ReauthenticationUnavailable`, e un guasto dello store o della
   porta arriva al gestore delle eccezioni dell'host invece di essere riportato
   come token rifiutato. Il passaggio viene riscattato
   nella stessa richiesta autenticata dal token e la risposta è la prova: nulla
   passa da un redirect, da una query string o da un deep link.
3. L'app invia la prova con la registrazione del fattore. Una sessione nativa
   innalzata riceve nuovi `accessToken` e `refreshToken` nella risposta della
   registrazione, come descritto sopra, e deve salvarli.

Senza i delegati nativi una sessione nativa risponde 403
`Authentication.ReauthenticationUnavailable` all'avvio, e `/state` non le
elenca alcun provider di riautenticazione. Verifica `SupportsReauthentication`
dal vivo anche con l'SDK nativo: molti SDK riusano l'account già connesso senza
una nuova autenticazione, e i loro token portano allora un `auth_time` vecchio
che viene sempre rifiutato.

`SupportsReauthentication` resta false per impostazione predefinita. Attivalo
per un provider solo dopo aver verificato dal vivo che il provider restituisce
per questa richiesta un `auth_time` firmato che rispetta la regola di freschezza
del provider descritta sotto. Senza di esso ogni callback viene rifiutato. I
test di Tasselli usano un issuer controllato e non certificano alcun provider.

### Scegli la freschezza

Disponibile dalla **0.33.2**. `OidcProvider.ReauthenticationFreshness` indica
cosa deve dimostrare l'`auth_time` del provider:

| Freschezza | Chiede al provider | Accetta un `auth_time` | Garanzia |
| --- | --- | --- | --- |
| `FreshLogin` (predefinita) | `prompt=login`, `max_age=0`, `auth_time` essenziale | non precedente all'avvio meno 30 secondi, entro `StepUpMaximumAge` | L'utente ha fatto l'accesso presso il provider durante questa riautenticazione |
| `RecentSession` | solo `auth_time` essenziale | entro `ReauthenticationMaximumSessionAge`, anche prima dell'avvio | La sessione dell'utente presso il provider ha fatto l'accesso al massimo da quel tempo |

`FreshLogin` è il comportamento della 0.33.1 e non richiede modifiche.
`RecentSession` è per un provider che non supporta la riautenticazione forzata,
come Google:

```csharp
var google = new OidcProvider("google", OidcProviderProfile.Google, clientId, origin)
{
    SupportsReauthentication = true,
    ReauthenticationFreshness = OidcReauthenticationFreshness.RecentSession,
    ReauthenticationMaximumSessionAge = TimeSpan.FromMinutes(10),
};
```

- `ReauthenticationMaximumSessionAge` è obbligatoria con `RecentSession` e
  rifiutata senza, da 1 minuto a 1 giorno alla registrazione. Con
  `AddTasselliIdentityOidcReauthentication` e il catalogo che registra
  `AddTasselliOidc`, l'avvio fallisce con `OptionsValidationException` quando
  supera `StepUpMaximumAge`, quindi uno `StepUpMaximumAge` sotto 1 minuto fa
  fallire l'avvio per ogni provider `RecentSession`. Qualunque cosa registri
  l'host, il callback applica il minore dei due valori.
- `RecentSession` richiede `SupportsReauthentication`; altrimenti
  `AddTasselliOidc` lancia `ArgumentException`.
- `auth_time` resta obbligatorio. Un token senza viene rifiutato, e l'avviso
  nomina `RecentSession`. Tasselli non usa mai `iat` al suo posto, e un
  `auth_time` oltre 30 secondi nel futuro viene rifiutato come con
  `FreshLogin`.
- Il resto non cambia: lo stesso issuer e subject collegati, i controlli di
  ammissione e delle versioni dell'account all'avvio e al callback, il
  passaggio monouso, e il momento di autenticazione della prova è l'`auth_time`
  del provider, quindi una sessione del provider più vecchia lascia meno
  `StepUpMaximumAge` per usare la prova.
- All'avvio viene registrato un avviso, una volta per ogni provider
  `RecentSession`.

`RecentSession` è più debole di una verifica rafforzata con password, passkey o
TOTP e più debole di `FreshLogin`: dimostra che qualcuno ha fatto di recente
l'accesso all'account del provider, non che lo abbia fatto ora la persona di
questa sessione. Una sessione del provider lasciata aperta su un dispositivo
condiviso la supera. Usala solo dove un utente che accede solo tramite provider
non ha altro modo di fare una verifica rafforzata, tieni breve la durata e leggi
`RecentProviderSession` o il codice di audit
`Authentication.VerifiedRecentSession` dove una policy deve distinguere i due
casi. Una sessione [innalzata](/tasselli-dotnet/0.35.0/en/strong-authentication#session-elevation) con
una prova di questo tipo non porta il marcatore: la sua elevazione appare come
quella di qualunque prova Primary, e la riga
`Authentication.VerifiedRecentSession` della prova è la traccia.

Un utente la cui sessione presso il provider è più vecchia della durata viene
rifiutato con `Authentication.ReauthenticationRejected`, come per ogni altro
rifiuto. Con Google nulla nella richiesta fa chiedere di nuovo la password a
Google, quindi quell'utente deve uscire da Google, rifare l'accesso e
riprovare.

#### Google

Google invia `auth_time` solo quando valgono entrambe le condizioni:

- la richiesta lo chiede con il parametro `claims`, che Tasselli invia sempre
  per una riautenticazione;
- il progetto di Google Auth Platform ha attivato **Session age claims**, in
  Settings, poi Advanced Settings. È disattivato per impostazione predefinita,
  e Google lo offre solo per un'app in produzione e verificata.

Google documenta per `prompt` solo `none`, `consent` e `select_account` e non
supporta le richieste di riautenticazione, quindi il suo `auth_time` è il
momento in cui la sessione Google già esistente dell'utente ha fatto l'accesso.
Con la `FreshLogin` predefinita la riautenticazione con Google viene sempre
rifiutata: senza l'impostazione non c'è `auth_time`, e con l'impostazione il
momento è di solito precedente all'avvio. Usa `RecentSession` per Google.

#### Microsoft Entra ID

Microsoft Entra ID (endpoint v2) rispetta `prompt=login`, quindi può usare
`FreshLogin` una volta che l'ID token porta `auth_time`, che invia solo come
claim facoltativo. Per aggiungerlo: nell'interfaccia di amministrazione di
Microsoft Entra apri Entra ID, App registrations, la tua applicazione, Token
configuration, poi Add optional claim, token type ID, claim `auth_time`, Add.
Nel manifest dell'app la stessa impostazione è:

```json
"optionalClaims": {
  "idToken": [{ "name": "auth_time", "essential": false }]
}
```

Mantieni i claim facoltativi già presenti nel manifest quando lo modifichi. Un
callback rifiutato per un `auth_time` mancante registra l'avviso "the ID token
has no auth_time claim" con l'id del provider. Verificalo dal vivo per la tua
registrazione dell'app prima di attivare `SupportsReauthentication`.

## Mappa le route delle password

Disponibile dalla **0.26.0**. `MapTasselliPasswordRoutes()` richiede
`AddTasselliIdentity` con le password:

| Metodo e percorso | Chi | Valore |
| --- | --- | --- |
| GET `/password-policy` | anonimo | `{minimumLength, maximumLength, minimumCharacterClasses, minimumLengthWithSecondFactor}` (l'ultimo dalla 0.27.0) |
| POST `/password` | sessione; ammette `RepairKinds` | `{restrictionLifted, otherSessionsRevoked}` |
| POST `/password-reset/{profile}/request` | anonimo, con `ResetEnabled` | 202 `{}` |
| POST `/password-reset/{profile}/complete` | anonimo, con `ResetEnabled` | 200 `{}` |

Le route della policy e del cambio sono descritte in
[imposta la policy delle password](/tasselli-dotnet/0.35.0/en/passwords#set-the-password-policy) e
[rendi più severa la policy](/tasselli-dotnet/0.35.0/en/passwords#tighten-the-policy-without-locking-anyone-out).
Il corpo della richiesta di reset è `{login}` e risponde 202 `{}` per ogni esito
che dipende dal login, con durata minima `ResetMinimumDuration`; solo il limite
di rete risponde 429. Il corpo del completamento è `{token, newPassword}`:

| Risultato | Stato | Codice |
| --- | --- | --- |
| `Completed` | 200 | |
| `PolicyRejected` | 422 | `Authentication.PasswordPolicy` (`FieldValidationError`, `newPassword`); il link resta utilizzabile |
| `Invalid`, `Expired`, `AlreadyUsed`, `CredentialChanged`, `Blocked` (0.27.0) | 400 | `Authentication.InvalidProof` |
| Gate di verifica pieno | 429 con `Retry-After: 1` | `Authentication.AttemptsExceeded` |

Il completamento non fa accedere e non tocca i cookie del chiamante; il client
va al login. Quando `RevokeAll` ha terminato una sessione che questo browser
detiene, la sua richiesta successiva risponde 401
`Authentication.InvalidSession` e il client di sessione la elimina. Con
`ResetEnabled` false le route di reset non esistono (404).

## Scollega un provider di login

Disponibile dalla **0.26.0**. `MapTasselliLoginProviders()` mappa `DELETE
/login-providers/{providerId}`: una route di sessione con
`AcceptTasselliStepUp()` che richiede una verifica rafforzata corrente (i
browser inviano `X-Session-CSRF`) e risponde 204. Richiede un
`ILoginProviderLinks` registrato dall'host che implementi `UnlinkAsync`.

Tasselli passa `keepAtLeastOne`, true quando il soggetto non ha né una
password né una passkey. La porta deve allora rifiutare in modo atomico, nella
propria transazione, di rimuovere l'ultimo collegamento e restituire false, il
che risponde 409 `Authentication.LastLoginMethod`. Una sessione di
impersonificazione risponde 409 `Impersonation.ActorRefused`. Resta aperta una
condizione di corsa: la rimozione di una passkey o l'eliminazione della password
da parte dell'host tra il controllo e la chiamata può lasciare un account senza
alcun metodo di accesso, perché chiuderla richiederebbe un'unica transazione tra
gli store di Tasselli e del prodotto. Il reset della password o il percorso
dello staff lo recuperano.

## Condividi una sessione con un BFF e avvia l'impersonificazione

Altre due chiamate mappano route. `MapTasselliSessionContext()` mappa `POST
/session-context`, `GET /jwks` e `GET /session` per le
[asserzioni di sessione](/tasselli-dotnet/0.35.0/en/bff-authentication#verify-the-session-assertion-in-the-bff).
`MapTasselliImpersonation()` mappa `POST /impersonation/{profile}` per
l'[impersonificazione dello staff](/tasselli-dotnet/0.35.0/en/strong-authentication#impersonate-a-user-as-staff).

## Leggi lo stato di autenticazione

`GET /state` restituisce la versione 2 dello stato di autenticazione (0.29.0; la
versione 1 portava `userId` come testo libero):

```json
{
  "version": 2,
  "userId": "0f8fad5b-d9cb-469f-a165-70867728950e",
  "authority": "app",
  "session": {
    "id": "8f0c1e2a-0000-4000-8000-000000000001",
    "assurance": "primary",
    "authenticatedAt": "2026-11-22T08:00:00+00:00",
    "absoluteExpiresAt": "2026-12-22T08:00:00+00:00",
    "restriction": null,
    "elevation": null
  },
  "degradedRecovery": false,
  "factors": { "password": true, "totp": false, "passkeys": 0, "recoveryCodes": false, "deviceKeys": 0 },
  "mfa": { "required": false, "setupRequired": false, "enforceFrom": null, "allowedFactors": ["totp", "passkey"] },
  "password": { "changeRequired": false, "policy": { "minimumLength": 12, "maximumLength": 128, "minimumCharacterClasses": 0 } },
  "loginMethods": ["password", "passkey"],
  "stepUp": { "assurance": "primary", "methods": ["primary"] },
  "reauthentication": { "password": true, "providers": [] },
  "tenants": [
    { "tenantId": "t1", "mfaRequired": true, "setupRequired": false, "compliant": false, "enforceFrom": null }
  ],
  "tenantsTruncated": false,
  "product": null
}
```

Il livello di garanzia è quello proprio della sessione. `degradedRecovery` è
true per una sessione di recupero. `reauthentication.password` è true quando la
riautenticazione con password è abilitata, il soggetto ha una password, la
verifica rafforzata richiede solo Primary e la sessione non è una sessione di
recupero. `providers` elenca i provider di riautenticazione configurati che il
soggetto ha collegato, da `IReauthenticationProviderCatalog` (registrato da
`AddTasselliOidc`) e da `IExternalAccountLinks` del prodotto; è vuoto senza
entrambi; dalla 0.26.0 i provider collegati provengono da
`ILoginProviderLinks` quando è registrato e dall'obsoleto
`IExternalAccountLinks` altrimenti. Con `?tenantId=`, `tenants` contiene solo
quel tenant, letto tramite `GetTenantAsync`. `userId` e `actor.userId` sono il
testo `"D"` minuscolo dell'[id utente](/tasselli-dotnet/0.35.0/en/strong-authentication#user-ids). Alla
versione 2 possono essere aggiunti nuovi membri; una modifica incompatibile
diventa la versione 3.

Dalla 0.34.0 compare `access`, `{ "zone": { "id", "displayName" } oppure null, "reason": null }`,
quando `AddTasselliAccess` è registrato: la zona dell'host in cui si trova l'indirizzo
della richiesta e, con `?tenantId=`, il motivo per cui un tenant rifiuta questa sessione
(`outsideZone`, `unknownAddress`, `rule` o `country`). Nessuna rete viene mai inviata
(vedi [leggi la zona da un client](/tasselli-dotnet/0.35.0/en/conditional-access#read-the-zone-from-a-client)).
Con `RememberedFactor` o `ZoneStepUp`, `access` porta anche
`rememberedFactor: { active, expiresAt, scope }` e `relaxations`, un elenco di
`rememberedFactor` e `zoneStepUp`; la guida descrive quando compare ciascuno.

Dalla 0.35.0, `factors.deviceKeys` è il numero di chiavi del dispositivo del soggetto su
ogni client, `stepUp.methods` elenca `deviceKey` dopo `passkey` per una sessione di un
client che possiede una chiave quando il metodo è ammesso, e `mfa.allowedFactors` può
elencare `deviceKey`. `mfa.factorElsewhere` è scritto solo quando è vero, per una sessione
SetupRequired il cui fattore è una chiave del dispositivo di un altro client nativo, così
che registrarne una qui non può riuscire; non nomina nessun client, dispositivo o chiave.
Aggiungere `deviceKeys` al record posizionale `AuthenticationFactorsStateV2` ne cambia il
costruttore.

Dalla 0.34.0 compare `features`, `{ "actionConfirmation": true }`, quando
`AddTasselliActionConfirmation` è registrato e `UseTasselliActionConfirmation` è nella
pipeline; altrimenti è omesso: un client che invia una scrittura prima che la persona
confermi lo controlla prima (vedi
[proteggi i client confermabili](/tasselli-dotnet/0.35.0/en/action-confirmation#guard-confirmable-clients)).

La versione 0.26.0 aggiunge tre membri. `password` compare solo quando i servizi
per le password sono registrati: `changeRequired` è true finché il marcatore di
`RequireChangeAtLogin` è impostato, e `policy` è la policy di questo soggetto.
`mfa.allowedFactors` elenca i tipi di fattore che contano. `actor`, `{ "userId":
"..." }`, compare solo in una
[sessione di impersonificazione](/tasselli-dotnet/0.35.0/en/strong-authentication#impersonate-a-user-as-staff),
lo stesso membro che `/auth/session/me` e i grant acquisiscono lì; nessun altro
corpo contiene `"actor": null`.

## Invia una prova di verifica rafforzata con una richiesta

Un client che dispone di una prova di verifica rafforzata la invia nell'header
`X-Tasselli-Step-Up` a un endpoint che dichiara `RequireTasselliAssurance`
o `AcceptTasselliStepUp` (consulta i
[requisiti degli endpoint](/tasselli-dotnet/0.35.0/en/authorization#combine-permission-and-assurance)).
Tasselli riscatta la prova solo dopo che l'autorizzazione ha ammesso la
richiesta, solo su quegli endpoint e una volta per richiesta; gli altri endpoint
non leggono né consumano mai l'header. L'unica eccezione è
`RequireTasselliTenantMfaAsync`: dalla 0.34.0, su un endpoint senza quelle
convenzioni riscatta da sé l'header quando una regola `StepUp` dell'host o del tenant
corrisponde (vedi [accesso condizionale](/tasselli-dotnet/0.35.0/en/conditional-access#step-up-and-tenant-entry)). Una prova vale per una sola richiesta;
il completamento di una registrazione avviata con una prova non ne richiede
un'altra (consulta
[esegui la verifica rafforzata e registra un fattore](/tasselli-dotnet/0.35.0/en/identity-http#step-up-and-enroll-a-factor)).

Registra `AddTasselliAssurance(options => ...)`, che `AddTasselliIdentity`
chiama già, per cambiare l'header. Più di un valore di header di verifica
rafforzata risponde 400 `Authentication.InvalidInput`. `WriteDenial` sostituisce il
corpo `ResultEnvelope` dei rifiuti del wrapper, per un host che mantiene il
proprio formato di errore.

Un endpoint del prodotto che accetta l'header da un browser deve ammetterlo
nella propria policy CORS; la policy di identità copre solo le route di
identità.

Un endpoint con `RequireTasselliActionConfirmation` non riscatta mai l'header: lo fa
solo `POST /action-confirmations/verify`, per una challenge (vedi
[conferma un'azione sensibile](/tasselli-dotnet/0.35.0/en/action-confirmation)).

Dalla 0.34.0 un'autenticazione troppo vecchia per l'endpoint risponde 401
`Authentication.StepUpRequired` quando una verifica rafforzata può risolverla:
l'account ha un TOTP o una passkey che la verifica rafforzata accetta
(`stepUp.methods` di `GET /state`), e una prova da `/step-up/totp` o
`/step-up/passkey` soddisfa poi l'endpoint. Risponde 401
`Authentication.ReauthenticationRequired` solo quando nessuna verifica
rafforzata può: l'account non ha un fattore del genere, la policy di verifica
rafforzata dell'host non consente di avviarla dalla sessione esistente, oppure la
sessione è un'impersonificazione.
La risolve allora una prova primaria da `POST /reauthentication/password` o
`/reauthentication/external`, oppure un nuovo login; una prova primaria soddisfa
solo un requisito Primary, quindi un endpoint che chiede MultiFactor richiede
prima la registrazione di un fattore. Un livello che la sessione non raggiunge
risponde `StepUpRequired`. La registrazione e la rimozione dei fattori e la
rigenerazione dei codici di recupero seguono la stessa regola, e una prima
registrazione, senza ancora un fattore, richiede una prova primaria. Prima della
0.34.0 ogni autenticazione troppo vecchia rispondeva `ReauthenticationRequired`.

Dalla 0.34.0 una prova che supera ogni controllo (emessa per questa sessione,
non scaduta, non usata, emessa per la verifica rafforzata) ma è sotto il livello
che l'endpoint chiede, o sotto la garanzia della sessione stessa (una prova TOTP
su una sessione passkey), viene consumata, e la richiesta riceve la risposta che
riceverebbe senza prova: 401 `Authentication.StepUpRequired` dove una verifica
rafforzata serve l'account, oppure la risposta dell'endpoint dove basta la
sessione. Una prova del genere non alza né abbassa mai la sessione. Rispondeva
400 `Authentication.InvalidProof` e non veniva consumata. L'header viene
riscattato una sola volta per richiesta, quindi un controllo successivo della
stessa richiesta, come `RequireTasselliTenantMfaAsync` dietro il wrapper, non lo
legge più. Ogni altra prova rifiutata, sconosciuta, falsificata, già
usata, scaduta, emessa per un'altra sessione o troppo vecchia, risponde 400
`Authentication.InvalidProof` e le risposte non le distinguono. Vale ovunque
Tasselli legge l'header di verifica rafforzata: `AcceptTasselliStepUp`,
`RequireTasselliTenantMfaAsync`, le route di revoca delle sessioni e
`POST /action-confirmations/verify`.

| Risposta | Prova consumata | Azione del client |
| --- | --- | --- |
| 400 `Authentication.InvalidInput` | No | Invia esattamente un header di verifica rafforzata |
| 400 `Authentication.InvalidProof` | No | Chiedi una nuova verifica rafforzata; la prova non è valida o è troppo vecchia |
| 401 `Authentication.StepUpRequired` | Sì, quando ne è stata inviata e riscattata una, anche una sotto il livello | Esegui la verifica rafforzata con un metodo di `stepUp.methods` e riprova con l'header, oppure usa `/elevate` quando l'endpoint ammette l'elevazione |
| 401 `Authentication.ReauthenticationRequired` | Come sopra | Nessuna verifica rafforzata può risolverla: riautenticati con una password o un provider e riprova con quella prova, oppure accedi di nuovo; un endpoint che chiede più di Primary richiede prima la registrazione di un fattore |
| 401 `Authentication.MfaLoginRequired` | Sì, quando ne è stata inviata una: `RequireTasselliTenantMfaAsync` viene eseguito nell'endpoint, dopo il riscatto | Accedi di nuovo con un secondo fattore |
| 401 `Authentication.InvalidSession` o `Authentication.Unauthorized` | No | Rinnova la sessione o accedi |
| 403 `Authentication.SessionRestricted` | No | Vai alla configurazione o alla registrazione |
| 403 `Authentication.MfaSetupRequired` | Sì, quando ne è stata inviata una, come per `MfaLoginRequired` | Vai alla configurazione o alla registrazione |
| 409 `Authentication.Conflict` | No | L'account è cambiato durante la richiesta; riprova |
| 409 `Impersonation.ActorRefused` | No | Mostra "non disponibile durante l'impersonificazione"; il membro dello staff termina l'impersonificazione |
| Qualsiasi 4xx dall'endpoint dopo l'ammissione | Sì | Correggi la richiesta, poi esegui di nuovo la verifica rafforzata |

## Aggiornamento dalla 0.25.0

Un host che aggiorna i pacchetti e non registra né mappa nulla di nuovo mantiene
il proprio output di rete, la propria configurazione e i propri binari, a parte
le modifiche elencate di seguito. Procedi in quest'ordine.

1. **Applica prima la migrazione.** Genera e applica la migrazione 0.26.0 prima
   che si avvii il primo nodo 0.26.0. Le modifiche sono additive e nullable, e i
   nodi 0.25 le ignorano, quindi la migrazione viene eseguita mentre i nodi 0.25
   sono ancora in servizio. Senza di essa la 0.26.0 fallisce alla prima query che
   materializza un account o una sessione; la 0.22.0 aveva la stessa regola. Il
   modello acquisisce: `authentication_accounts.PasswordChangeRequiredUtcTicks`;
   `one_time_intents.Login`, usata solo dai link di login via email;
   `interactive_sessions.ContextKey`, `Persistent`, `ActorAccountKey`,
   `ActorSessionId`, `ActorSecurityVersion` e `ActorSessionVersion` con l'indice
   `(ActorAccountKey, RevokedUtcTicks)`; e la tabella
   `authentication_login_continuations`, mappata da
   `LoginContinuationConfiguration` (applicala al tuo contesto insieme alle altre
   configurazioni di autenticazione).
2. **Leggi le modifiche di comportamento.** Si applicano senza adesione:
   - `TasselliAssuranceOptions.LegacyStepUpHeader` è rimossa. Una richiesta che
     porta solo `X-Identity-Step-Up` conta come priva di prova, gli host che
     impostano la proprietà non compilano più e un assembly compilato contro la
     0.25 che la imposta genera `MissingMethodException`. Passa i client a
     `X-Tasselli-Step-Up` prima di adottare la 0.26.0.
   - `StrongAuthenticationException.ClientError` mappa
     `Authentication.ReauthenticationRequired` (401),
     `Authentication.InvalidProof` (400) e `Authentication.Conflict` (409), e i
     nuovi `Authentication.AccountBlocked` (403), `Authentication.AccountNotLinked`
     (403) e `Authentication.LastLoginMethod` (409). Dove uno dei primi tre
     arrivava a `UseTasselliExceptionHandler`, un 500 diventa un
     `ResultEnvelope` 4xx. Le route `/auth/session/*` e `/auth/identity/*`
     mantengono la propria mappatura.
   - Un soggetto con un secondo fattore consentito può impostare o reimpostare
     una password a partire da 8 caratteri (`MinimumLengthWithSecondFactor`); i
     soggetti con sola password mantengono 12. Imposta
     `MinimumLengthWithSecondFactor = MinimumLength` per mantenere la regola della
     0.25. Un soggetto che imposta 8 caratteri e poi rimuove l'ultimo fattore
     mantiene una password sotto il minimo; solo `RequireChangeAtLogin` se ne
     accorge, al login successivo.
   - La lunghezza della password conta i valori scalari Unicode. Una password che
     raggiunge il minimo solo con caratteri del piano astrale, come le emoji, può
     essere rifiutata all'impostazione o al reset. Il login non è interessato.
   - Un commit di prova o di registrazione di un fattore che perde la corsa sulla
     versione dell'account solo contro un altro completamento, un avvio di sessione
     o una scrittura sull'uso di un fattore viene ritentato (ogni nuovo tentativo
     segue un'altra scrittura confermata, al massimo 32 tentativi entro 5 secondi,
     poi 409 `Authentication.Conflict`), quindi due login corretti simultanei
     dello stesso soggetto riescono entrambi. Una corsa con una scrittura di
     sicurezza non viene mai ritentata e non emette alcuna prova; una sfida
     consumata in concorrenza risponde `Authentication.InvalidProof`.
   - `GET /auth/identity/state` acquisisce `password` e `mfa.allowedFactors`.
   - `PasswordResetService.CompleteAsync` risolve la policy solo dopo che il
     token ha corrisposto, quindi un link che non corrisponde risponde `Invalid`.
3. **Estendi le adesioni in ordine.** Abilita quanto segue solo quando ogni nodo
   esegue la 0.26.0:

   | Adesione | Perché attende |
   | --- | --- |
   | `RequireChangeAtLogin` | Un nodo 0.25 rifiuta il nuovo tipo di restrizione come sessione non valida, e una scrittura della password su un nodo 0.25 non cancella il marcatore |
   | `Impersonation.Enabled` | Un nodo 0.25 ignora le colonne dell'attore e tratterebbe una sessione di impersonificazione come quella del destinatario |
   | Login transitori (`persistent: false`) | Un nodo 0.25 rinnova una sessione transitoria con cookie persistenti, il che vanifica "non ricordarmi" su un computer condiviso |
   | Hook post-login al massimo una volta | Si basa sul fatto che lo store delle sessioni imposti `SessionGrant.Replayed`; lo store EF lo fa, uno store di terze parti scritto per la 0.25 no, e allora gli hook vengono rieseguiti su un login rieseguito, quindi rendili idempotenti per `Session.Id` |

   Le asserzioni di sessione e la selezione del contesto sono sicure in una flotta
   mista.
4. **Mappa le route gruppo per gruppo.** `MapTasselliLogin`,
   `MapTasselliPasswordRoutes`, `MapTasselliLoginProviders`,
   `MapTasselliSessionContext` e `MapTasselliImpersonation` sono adesioni
   separate.

Avanti: [autorizza gli endpoint](/tasselli-dotnet/0.35.0/en/authorization) e
[verifica e salva le password](/tasselli-dotnet/0.35.0/en/passwords).
