# Mappa le route di identità di Foundation

Disponibile dalla **0.25.0**. `AddFoundationIdentity` e `MapFoundationIdentity`
forniscono a un host un'unica policy MFA valutata sui propri dati, route HTTP
per la gestione dei fattori, la verifica rafforzata, la riautenticazione con
password e il login con passkey individuabili, e uno stato di autenticazione che
il client legge per decidere cosa mostrare. Per un host che non le chiama non
cambia nulla.

Il prodotto continua a gestire utenti, ruoli, tenant, collegamento degli account
e schermate di login. Foundation valuta le regole MFA ed esegue i flussi.

## Registra l'identità

```csharp
services.AddScoped<IAuthenticationFactsSource, ProductAuthenticationFacts>();
services.AddFoundationIdentity(options =>
{
    options.Mfa.RequiredRoles = ["administrator"];
    options.Mfa.TenantRoles = ["owner", "administrator"];
    options.ElevationLifetime = TimeSpan.FromMinutes(5);
});

app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
app.MapFoundationSessions();
app.MapFoundationIdentity();
```

`AddFoundationIdentity` richiede un `IAuthenticationFactsSource`,
`AddStrongAuthentication`, `AddInteractiveSessions` e
`AddFoundationSessionHttp`. Con `passwords: true`, il valore predefinito, chiama
anche [`AddFoundationPasswords`](/dotnet-foundation/0.25.0/en/passwords), che richiede lo store e
l'hasher delle password; l'avvio fallisce quando non è registrato un
`IPasswordCredentialStore` o un `IAuthenticationAttemptLimiter`, invece di far
rispondere 500 a `/state` più tardi. Il login con passkey di Foundation richiede un
`IAuthenticationAttemptLimiter`, che `AddFoundationPasswordStore` registra;
`MapFoundationIdentity` genera un'eccezione quando il login con passkey è
abilitato senza di esso, e quando `AddFoundationIdentity` non è stato chiamato.

Registra:

- `AddFoundationAssurance`, `AddFoundationIdentityPolicy` e
  `AddFoundationAuthorizationResults`;
- `FoundationHttpAuthenticationAuthority` come `IStrongAuthenticationAuthority`
  e `FoundationSessionPrincipalSource` come `ISessionPrincipalSource`, ciascuno
  solo quando l'host non ne ha registrato uno. Un host può mantenere la propria
  authority e la propria fonte del principal e delegare a
  `FoundationAuthenticationPolicy`;
- `AuthenticationStateService`;
- un provider di policy CORS che serve la policy `FoundationSession.Identity`
  (`InteractiveSessionDefaults.IdentityCors`) e passa ogni altro nome di policy
  al provider che incapsula.

Foundation incapsula l'`ICorsPolicyProvider` e
l'`IAuthorizationMiddlewareResultHandler` registrati al momento della chiamata.
Registra i tuoi prima di `AddFoundationIdentity`; uno registrato dopo fallisce
all'avvio.

## Fornisci i dati

`IAuthenticationFactsSource` risponde a tre domande; null da una qualsiasi di
esse nega con 403 `Authentication.AccessDenied`:

- `GetPrincipalAsync(subject, applicationId)` viene eseguito a ogni richiesta di
  sessione. Restituisci i ruoli del soggetto (al massimo 100, ciascuno da 1 a
  128 caratteri) e una `SessionRestrictionPolicy` facoltativa del prodotto, con
  una sola lettura economica.
- `GetAsync(subject, applicationId)` alimenta `/state`: i dati del principal, al
  massimo 100 tenant con `TenantsTruncated`, e un valore JSON `Product`
  facoltativo di al massimo 16 KB che viene passato così com'è.
- `GetTenantAsync(subject, applicationId, tenantId)` restituisce un tenant per
  l'applicazione delle regole, con i suoi ruoli, `TenantMfaMode` e
  `MfaEnforceFrom`. Non viene mai ricavato dall'elenco, che può essere troncato.

## Imposta la policy di MFA e di riautenticazione

`FoundationIdentityOptions` contiene la policy:

| Opzione | Predefinito | Regola |
| --- | --- | --- |
| `Mfa.Required` | false | Ogni soggetto richiede un secondo fattore |
| `Mfa.RequiredRoles` | vuoto | Ruoli del soggetto che ne richiedono uno; al massimo 50 |
| `Mfa.TenantRoles` | vuoto | Ruoli del tenant coperti da `TenantMfaMode.RequiredForRoles`; al massimo 50 |
| `Mfa.EnforceFrom` | null | Le regole globali e per ruolo si applicano quando è null o quando l'orologio lo raggiunge |
| `Mfa.RestrictSetupRequiredSessions` | true | Emette sessioni SetupRequired ai soggetti che richiedono un fattore e non ne hanno |
| `Mfa.SetupSessionLifetime` | 1 ora | Da 1 minuto a 1 giorno |
| `LoginMethods` | Password, Passkey | Riportati in `/state`; Passkey abilita il login con passkey |
| `StepUpMethods` | Totp, Passkey, Primary | Ciascuno deve essere anche in `StrongAuthenticationOptions.Methods` |
| `ReauthenticationMethods` | Password, ExternalProvider | Fonti di una verifica rafforzata Primary |
| `SessionMaximumAuthenticationAge` | 30 giorni | Da 1 minuto a 90 giorni |
| `StepUpMaximumAge` | 10 minuti | Da 30 secondi a 1 giorno |
| `ElevationLifetime` | null | Da 1 a 15 minuti; null disattiva l'elevazione |
| `AllowRecoverySessions` | true | |
| `FactorChangeEffect` | Preserve | Effetto sulle sessioni di una modifica dei fattori |
| `Revocation` | null | Policy di revoca delle sessioni |
| `Password` | vedi [password](/dotnet-foundation/0.25.0/en/passwords) | Applicato a `PasswordCredentialOptions` |
| `PasskeyLoginNetworkLimit` | 30 al minuto | Per rete del client |
| `PasskeyLoginGlobalLimit` | 600 al minuto | Richieste senza IP del client, contate insieme |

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
[sessione con restrizioni](/dotnet-foundation/0.25.0/en/strong-authentication#restricted-sessions)
SetupRequired che dura al massimo `SetupSessionLifetime`. Dopo la registrazione
di un fattore sulle route di identità, Foundation rimuove quella restrizione
quando il tipo salvato è SetupRequired, il prodotto non ha restituito una
restrizione propria e la configurazione non è più richiesta. La rimozione è
best effort dopo il commit della registrazione; un errore viene registrato nei
log e la route riesce comunque. Una restrizione EnrollmentOnly del prodotto non
viene mai rimossa da Foundation. La sessione mantiene il suo livello di
garanzia, Primary, finché l'utente non accede di nuovo: la risposta della
registrazione contiene `signInAgainForMfa: true` quando l'MFA è richiesta, così
il client può proporre un nuovo login. Il flag è solo indicativo; se il client
lo ignora, nulla termina o declassa la sessione, e la sessione senza
restrizione raggiunge ogni endpoint che chiede al massimo Primary e non esegue
il controllo MFA del tenant. Un endpoint che richiede l'MFA deve dichiarare
`RequireFoundationAssurance(AuthenticationAssurance.MultiFactor)` (vedi
[requisiti degli endpoint](/dotnet-foundation/0.25.0/en/authorization#combine-permission-and-assurance)),
che una prova di verifica rafforzata o il nuovo login soddisfano.

Abilita le regole MFA ed `ElevationLifetime` solo quando tutti i nodi eseguono
la 0.25.0.

## Applica l'MFA del tenant

Le regole del tenant vengono controllate per tenant, solo dove il prodotto
chiama il controllo. L'ammissione della sessione applica solo le regole globali
e per ruolo, perché al login nessun tenant è noto. Chiamalo nel tuo codice di
ammissione al tenant:

```csharp
await http.RequireFoundationTenantMfaAsync(tenantId);
```

Legge il tenant tramite `GetTenantAsync` e il livello di garanzia proprio della
sessione, mai una prova di verifica rafforzata o un'elevazione:

| Codice | Stato | Quando |
| --- | --- | --- |
| `Authentication.AccessDenied` | 403 | Tenant sconosciuto o negato |
| `Authentication.MfaSetupRequired` | 403 | L'MFA è richiesta e il soggetto non ha alcun fattore |
| `Authentication.MfaLoginRequired` | 401 | L'MFA è richiesta, il soggetto ha un fattore e la sessione è sotto MultiFactor |
| `Authentication.Unauthorized` | 401 | La richiesta non ha una FoundationSession |

Il controllo genera `StrongAuthenticationException`; gli stati qui sopra sono
quelli con cui risponde `UseFoundationExceptionHandler`.
`MfaLoginRequired` significa "accedi di nuovo con un secondo fattore": una
verifica rafforzata non può alzare il livello di garanzia proprio della
sessione, quindi chiederne una manderebbe il client in loop.
`AuthenticationPolicyEvaluator.RequireTenantMfaAsync(session, tenantId)` è lo
stesso controllo per il codice che dispone di una `SessionIdentity`.

## Route

`MapFoundationIdentity(prefix = "/auth/identity")` mappa:

| Metodo e percorso | Chi | Requisiti | Valore della risposta |
| --- | --- | --- | --- |
| GET `/state` | sessione | `AllowRestrictedSession()` | stato di autenticazione v1 |
| POST `/reauthentication/password` | sessione, solo con le password | `AllowRestrictedSession(SetupRequired, EnrollmentOnly)` | `{proof, assurance, expiresAt}` |
| GET `/factors` | sessione | `AllowRestrictedSession(SetupRequired, EnrollmentOnly)` | `[{id, name, method, createdAt}]` |
| POST `/factors/totp/enrollment` | sessione | come sopra, `AcceptFoundationStepUp()` | `{challengeId, sharedSecret, provisioningUri, expiresAt}` |
| POST `/factors/totp/enrollment/complete` | sessione | come sopra | `{signInAgainForMfa}` |
| POST `/factors/passkeys/enrollment` | sessione | come sopra | `{challengeId, publicKey, expiresAt}` |
| POST `/factors/passkeys/enrollment/complete` | sessione | come sopra | `{signInAgainForMfa}` |
| DELETE `/factors/{factorId}` | sessione | `AcceptFoundationStepUp()` | 204 |
| POST `/factors/recovery-codes` | sessione | `AllowRestrictedSession(SetupRequired, EnrollmentOnly)`, `AcceptFoundationStepUp()` | `{codes}` |
| POST `/step-up/totp` | sessione | `AllowRestrictedSession(SetupRequired, EnrollmentOnly)` | `{challengeId, expiresAt}` |
| POST `/step-up/totp/complete` | sessione | come sopra | `{proof, assurance, expiresAt}` |
| POST `/step-up/passkey` | sessione | come sopra | `{challengeId, publicKey, expiresAt}` |
| POST `/step-up/passkey/complete` | sessione | come sopra | `{proof, assurance, expiresAt}` |
| POST `/passkey-login/{browser,native}/begin` | anonimo | client di sessione, metodo, limite | `{challengeId, publicKey, expiresAt}` |
| POST `/passkey-login/{browser,native}/complete` | anonimo | come sopra | come `/auth/session/{profile}/login` |

I corpi delle richieste sono JSON: `{name}` per la registrazione TOTP,
`{challengeId, code}` per il completamento TOTP, `{challengeId, credential, name}`
e `{challengeId, credential}` per le passkey, dove `credential` è l'oggetto di
risposta WebAuthn, `{password}` per la riautenticazione e `{}` per le route di
avvio. I corpi sono limitati a 8 KB, e a 72 KB sulle route di completamento
delle passkey.

Ogni risposta è un `ResultEnvelope` (`isSuccess`, `value`, `error` e, in caso di
errore, `traceId`) con `Cache-Control: no-store` e `Vary: Origin`. I valori
enum sono stringhe in camelCase; `error.type` resta numerico. Un 429 contiene
`Retry-After`. Le route per gli utenti autenticati usano lo schema
FoundationSession, quindi le scritture del browser richiedono il token CSRF e
le richieste native l'header di binding, come sulle route di sessione.

Il gruppo usa la policy CORS `FoundationSession.Identity`: una corrispondenza
esatta con `BrowserOrigins` riceve le credenziali, una corrispondenza nativa
con `WebViewOrigins` non le riceve, e qualsiasi altra origine non riceve header
CORS. La policy ammette l'header di verifica rafforzata ed espone
`Retry-After`. Le route di login con passkey usano le policy CORS di sessione
per browser e native.

Foundation 0.25.0 non mappa route di login con password, login MFA, link
magico, reset o OIDC. Login con password e reset sono [servizi](/dotnet-foundation/0.25.0/en/passwords)
che l'host chiama dalle proprie route.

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

Una sola prova copre entrambe le chiamate della registrazione di un TOTP o di
una passkey:

1. Esegui la verifica rafforzata con `/step-up/totp` o `/step-up/passkey` e la
   route di completamento corrispondente.
2. Invia la prova nell'header di verifica rafforzata a
   `/factors/totp/enrollment` o `/factors/passkeys/enrollment`. Foundation la
   riscatta e la registra sulla challenge di registrazione, lato server, con il
   soggetto, il binding della sessione, la versione di sicurezza e la versione
   di sessione. Una richiesta registra la propria prova al massimo su una
   challenge di registrazione.
3. Chiama la route di completamento senza la prova dell'avvio: è stata
   consumata all'avvio, quindi inviarla di nuovo risponde 400
   `Authentication.InvalidProof` prima che la route venga eseguita (la
   challenge resta utilizzabile). Foundation accetta la prova registrata solo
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
`AcceptFoundationStepUp()` si comporta allo stesso modo.

### Convenzioni sul gruppo restituito

`MapFoundationIdentity` restituisce il gruppo di route, e una convenzione
aggiunta al gruppo si applica a ogni route di identità, comprese le route
anonime di login con passkey. `RequireFoundationAssurance` o
`AcceptFoundationStepUp` sul gruppo fanno rispondere il login con passkey 401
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

## Leggi lo stato di autenticazione

`GET /state` restituisce la versione 1 dello stato di autenticazione:

```json
{
  "version": 1,
  "userId": "u1",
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
  "factors": { "password": true, "totp": false, "passkeys": 0, "recoveryCodes": false },
  "mfa": { "required": false, "setupRequired": false, "enforceFrom": null },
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
`AddFoundationOidc`) e da `IExternalAccountLinks` del prodotto; è vuoto senza
entrambi. Con `?tenantId=`, `tenants` contiene solo quel tenant, letto tramite
`GetTenantAsync`. Alla versione 1 possono essere aggiunti nuovi membri; una
modifica incompatibile diventa la versione 2.

## Invia una prova di verifica rafforzata con una richiesta

Un client che dispone di una prova di verifica rafforzata la invia nell'header
`X-Fabricators-Step-Up` a un endpoint che dichiara `RequireFoundationAssurance`
o `AcceptFoundationStepUp` (consulta i
[requisiti degli endpoint](/dotnet-foundation/0.25.0/en/authorization#combine-permission-and-assurance)).
Foundation riscatta la prova solo dopo che l'autorizzazione ha ammesso la
richiesta, solo su quegli endpoint e una volta per richiesta; gli altri endpoint
non leggono né consumano mai l'header. Una prova vale per una sola richiesta;
il completamento di una registrazione avviata con una prova non ne richiede
un'altra (consulta
[esegui la verifica rafforzata e registra un fattore](/dotnet-foundation/0.25.0/en/identity-http#step-up-and-enroll-a-factor)).

Registra `AddFoundationAssurance(options => ...)`, che `AddFoundationIdentity`
chiama già, per cambiare l'header o accettare un secondo nome per i client
meno recenti: `LegacyStepUpHeader = "X-Identity-Step-Up"` accetta anche
quell'header, per una release; è null per impostazione predefinita e viene
rimosso nella 0.26.0. Più di un valore di header di verifica rafforzata in
totale risponde 400 `Authentication.InvalidInput`. `WriteDenial` sostituisce il
corpo `ResultEnvelope` dei rifiuti del wrapper, per un host che mantiene il
proprio formato di errore.

Un endpoint del prodotto che accetta l'header da un browser deve ammetterlo
nella propria policy CORS; la policy di identità copre solo le route di
identità.

| Risposta | Prova consumata | Azione del client |
| --- | --- | --- |
| 400 `Authentication.InvalidInput` | No | Invia esattamente un header di verifica rafforzata |
| 400 `Authentication.InvalidProof` | No | Chiedi una nuova verifica rafforzata; la prova non è valida, è insufficiente o troppo vecchia |
| 401 `Authentication.StepUpRequired` | Sì, quando ne è stata inviata e riscattata una | Esegui la verifica rafforzata e riprova con l'header, oppure usa `/elevate` quando l'endpoint ammette l'elevazione |
| 401 `Authentication.ReauthenticationRequired` | Come sopra | Riautenticati con una password o un provider, poi riprova |
| 401 `Authentication.MfaLoginRequired` | Sì, quando ne è stata inviata una: `RequireFoundationTenantMfaAsync` viene eseguito nell'endpoint, dopo il riscatto | Accedi di nuovo con un secondo fattore |
| 401 `Authentication.InvalidSession` o `Authentication.Unauthorized` | No | Rinnova la sessione o accedi |
| 403 `Authentication.SessionRestricted` | No | Vai alla configurazione o alla registrazione |
| 403 `Authentication.MfaSetupRequired` | Sì, quando ne è stata inviata una, come per `MfaLoginRequired` | Vai alla configurazione o alla registrazione |
| 409 `Authentication.Conflict` | No | L'account è cambiato durante la richiesta; riprova |
| Qualsiasi 4xx dall'endpoint dopo l'ammissione | Sì | Correggi la richiesta, poi esegui di nuovo la verifica rafforzata |

Avanti: [autorizza gli endpoint](/dotnet-foundation/0.25.0/en/authorization) e
[verifica e salva le password](/dotnet-foundation/0.25.0/en/passwords).
