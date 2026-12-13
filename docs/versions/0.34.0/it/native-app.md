# Crea un'app nativa con sblocco biometrico

Fai accedere le persone a un'app iOS o Android, tienile connesse dietro Face ID,
Touch ID o il prompt biometrico di Android, e tieni le azioni sensibili dietro un
fattore reale. Questa guida usa Tasselli 0.34.0. Le chiamate sono semplice HTTPS,
quindi la stessa sequenza funziona da Swift, Kotlin, Flutter, React Native o
Capacitor. Il codice di piattaforma compare solo dove è la piattaforma a decidere
l'esito: archiviazione sicura e cookie.

Il contratto delle route è in [sessioni browser e Capacitor](/tasselli-dotnet/0.34.0/en/mobile-authentication)
e in [le route di identità](/tasselli-dotnet/0.34.0/en/identity-http). Questa guida mette le chiamate
nell'ordine in cui le fa un'app.

## Capisci che cos'è uno sblocco biometrico

Un'app nativa tiene una **sessione di profilo nativo**: un access token bearer
opaco che dura 5 minuti per impostazione predefinita, un refresh token a rotazione
e un binding protetto che l'app invia in `X-Session-Binding` a ogni richiesta.

Face ID, Touch ID e il prompt biometrico di Android fanno una sola cosa qui.
Rilasciano il refresh token che l'app ha salvato sul dispositivo, e l'app poi
rinnova la sessione. Tasselli non riceve mai un volto o un'impronta, non può
sapere se a rilasciare il token sia stato un dito, un volto, un PIN o niente, e
non conta lo sblocco come fattore.

- Uno sblocco locale non alza la garanzia e non rinnova l'istante di
  autenticazione. Ogni refresh mantiene il metodo, la garanzia e l'istante
  dell'accesso originale che ha creato la sessione.
- Una verifica rafforzata o una [conferma di azione](/tasselli-dotnet/0.34.0/en/action-confirmation)
  richiede un accesso recente o una prova dalle route di verifica rafforzata: una
  passkey, un codice TOTP, oppure una riautenticazione con password quando il
  requisito è Primary. Lo sblocco non è nessuna di queste.
- Una passkey è un'altra cosa. È un fattore WebAuthn che il dispositivo sblocca
  anch'esso con la biometria, e Tasselli ne verifica la firma. Usala per
  l'accesso su un nuovo dispositivo e per la verifica rafforzata. Lo sblocco di
  questa guida non ne ha bisogno.

Quando il tuo prodotto dice "Accedi con Face ID", intende "apri la sessione
salvata". Formula così la schermata se l'account ha anche una passkey, perché le
persone possano distinguere le due cose.

## Prima di iniziare

Ti serve un host che fa già accedere le persone via HTTP con le route di identità
di Tasselli. Questa guida aggiunge le parti native. La composizione di base
(`AddStrongAuthentication`, gli store, `AddInteractiveSessions`,
`AddTasselliSessionHttp`, `AddTasselliIdentity`, il resolver degli account e la
sorgente dei fatti, le password) è in [mappa le route di identità](/tasselli-dotnet/0.34.0/en/identity-http) e
[sessioni browser e Capacitor](/tasselli-dotnet/0.34.0/en/mobile-authentication#required-host-composition).

Sul dispositivo ti servono:

- un client HTTP che non invia cookie (vedi
  [tieni i cookie fuori dalle richieste native](/tasselli-dotnet/0.34.0/en/native-app#keep-cookies-out-of-native-requests));
- un'archiviazione sicura che possa richiedere la biometria in lettura;
- per le passkey, l'API passkey della piattaforma (AuthenticationServices su iOS,
  Credential Manager su Android).

## Configura l'host

### Registra i client nativi

Ogni app è un client nativo. L'id del client è il valore che l'app mette nella
route del contesto.

```csharp
builder.Services.AddTasselliSessionHttp(options =>
{
    options.BrowserOrigins = ["https://app.example.com"];
    options.NativeClients =
    [
        new NativeSessionClient(
            "ios",
            NativePlatform.Ios,
            "TEAMID.com.example.app",
            [],
            []),
        new NativeSessionClient(
            "android",
            NativePlatform.Android,
            "com.example.app",
            ["AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"],
            []),
    ];
});
```

| Argomento | iOS | Android |
| --- | --- | --- |
| `Id` | A tua scelta, da 1 a 128 caratteri, univoco | Uguale |
| `ApplicationId` | L'id del team Apple, un punto, il bundle id: `TEAMID.com.example.app` | Il nome del pacchetto |
| `CertificateFingerprints` | Deve essere vuoto | Da 1 a 5 impronte SHA-256 del certificato di firma: 32 coppie esadecimali separate da due punti |
| `WebViewOrigins` | Al massimo 10; vuoto per un'app completamente nativa | Uguale |

`ApplicationId` è lungo al massimo 200 caratteri tra lettere, cifre, `.`, `-` e
`_`, e contiene un punto. L'avvio fallisce con un valore fuori da queste regole e
con più di 20 client nativi.

Regole da non sottovalutare:

- `BrowserOrigins` richiede da 1 a 10 origini HTTPS anche quando esistono solo
  client nativi.
- Tasselli copia ogni impronta alla lettera in `assetlinks.json`. Scrivila in
  maiuscolo, come la stampano `keytool` e la Play Console. Una build di debug e
  una di release hanno impronte diverse: elencale entrambe mentre testi, e usa la
  chiave di Play App Signing per le build che arrivano dallo store.
- Uno stack HTTP nativo normalmente non invia `Origin`. Quando una richiesta ne
  porta uno, deve essere uguale a una voce `WebViewOrigins` del client. Altrimenti
  le route che aprono o chiudono una sessione (contesto, login, refresh, logout, e
  le route di login e di login con passkey dell'identità) rispondono 403
  `Authentication.ClientRejected`, e ogni route che richiede una sessione risponde
  401 `Authentication.InvalidSession`. Un'origine WebView è
  un'origine HTTPS oppure `capacitor://localhost`, `ionic://localhost` o
  `http://localhost`. Capacitor serve per impostazione predefinita la sua WebView
  da `capacitor://localhost` su iOS e da `https://localhost` su Android.
- L'id dell'app e le impronte selezionano il client e alimentano i file di
  associazione. Non sono un'attestazione del dispositivo, e un id dell'app da solo
  non dimostra quale binario sta chiamando.

### Imposta le durate delle sessioni

Il refresh token è ciò che il prompt biometrico protegge, quindi le durate
decidono per quanto tempo una persona resta connessa.

```csharp
builder.Services.AddInteractiveSessions(options =>
{
    options.Authority = "app";
    options.ApplicationId = "app";
    options.RefreshLifetime = TimeSpan.FromDays(30);
    options.AbsoluteLifetime = TimeSpan.FromDays(90);
});
builder.Services.AddTasselliIdentity(options =>
{
    options.SessionMaximumAuthenticationAge = TimeSpan.FromDays(90);
});
```

| Opzione | Predefinito | Intervallo | Effetto |
| --- | --- | --- | --- |
| `InteractiveSessionOptions.AccessLifetime` | 5 minuti | Da 30 secondi a 15 minuti | Vita dell'access token |
| `InteractiveSessionOptions.RefreshLifetime` | 14 giorni | Da `AccessLifetime` fino a `AbsoluteLifetime` | Finestra di inattività: ogni refresh la sposta in avanti |
| `InteractiveSessionOptions.AbsoluteLifetime` | 30 giorni | Da 1 minuto a 90 giorni | Fine rigida, contata dall'accesso; un refresh non la estende mai |
| `InteractiveSessionOptions.RetryWindow` | 30 secondi | Da 1 secondo a 1 minuto | Per quanto tempo un refresh si può ritentare con lo stesso `requestId` |
| `InteractiveSessionOptions.MaximumSessions` | 10 | Da 1 a 100 | Sessioni vive per utente e applicazione; un accesso in più risponde 409 `Authentication.SessionLimit` |
| `TasselliIdentityOptions.SessionMaximumAuthenticationAge` | 30 giorni | Da 1 minuto a 90 giorni | L'accesso più vecchio che una sessione può portare; è anche il tetto del `Lifetime` di un fattore ricordato |

L'esempio imposta 30 giorni di inattività e 90 giorni assoluti. Una persona che
apre l'app almeno una volta al mese resta connessa, e accede di nuovo con una
password (e un secondo fattore) al massimo ogni 90 giorni. 90 giorni è un tetto
rigido nella 0.34.0: l'avvio fallisce se una delle due opzioni lo supera, e nessuna
impostazione rinnova la durata assoluta in base all'attività.

**Imposta `SessionMaximumAuthenticationAge` ad almeno `AbsoluteLifetime`.** È un
requisito, non una precauzione. Tasselli confronta con esso l'età dell'accesso
originale a ogni refresh e a ogni richiesta autenticata. Quando l'accesso è più
vecchio, un refresh risponde 401 `Authentication.ReauthenticationRequired` e una
chiamata protetta risponde 401 `Authentication.InvalidSession`, qualunque cosa
dica la durata assoluta. Con i valori predefiniti (30 giorni) e una durata
assoluta di 90 giorni, ogni sessione terminerebbe al giorno 30.

Il binding che la route del contesto restituisce prima del login vive
`SessionHttpOptions.ContextLifetime` (30 giorni per impostazione predefinita, da 1
minuto a 90 giorni). Il binding in una risposta di login o di refresh vive quanto
la durata assoluta della sessione.

### Decidi sulle passkey

Le passkey sono facoltative in questa guida. Se i tuoi account usano una password
e TOTP e l'app non ha schermate per le passkey, salta `AddNativePasskeys` e lascia
`StrongAuthenticationOptions.Methods` senza `Passkey`. Le route di identità
partono e mappano comunque le loro route passkey (login con passkey, passkey come
secondo fattore, verifica rafforzata con passkey e registrazione); rispondono 403
`Authentication.MethodUnavailable`. `LoginMethods` e `StepUpMethods` possono
mantenere i valori predefiniti, perché Tasselli li interseca con `Methods`, e
`/state` allora non elenca alcun metodo passkey. Non lasciare
`Passkey` in `Methods` senza `AddNativePasskeys`: le route passkey allora non hanno
un verificatore e falliscono con un errore del server.

Per offrire le passkey, registrale:

```csharp
builder.Services.AddNativePasskeys(options =>
{
    options.RelyingPartyId = "auth.example.com";
    options.Origins = ["https://auth.example.com"];
    options.RelyingPartyName = "Example";
});
```

- `RelyingPartyId` è un dominio che controlli. Le passkey sono legate a esso,
  quindi sceglilo una volta sola.
- `Origins` contiene da 1 a 10 origini HTTPS il cui host è l'id della relying
  party o un suo sottodominio. Tasselli confronta con questo elenco l'origine che
  una cerimonia iOS riporta. Per un client Android accetta solo l'origine
  `android:apk-key-hash:` derivata dalle impronte di quel client, quindi non
  mettere mai un valore `android:apk-key-hash:` in `Origins`.
  `BrowserAndroidOrigins` serve solo per una WebView Android nelle sessioni browser.
- L'app chiama il tuo host API, che non deve coincidere con l'host della relying
  party.

Le risposte dell'identità restituiscono le opzioni WebAuthn come `publicKey`.
Passale all'API della piattaforma e rimanda l'oggetto credenziale che produce,
come oggetto JSON. Il Credential Manager di Android accetta le opzioni JSON e
restituisce JSON. Su iOS mappi le opzioni su una richiesta AuthenticationServices
e rimappi il risultato sul JSON della credenziale, con campi base64url. Le opzioni
chiedono la verifica dell'utente. Un accesso con passkey senza di essa, per un
account che ha dei fattori, risponde 400 `Authentication.AssuranceInsufficient`.

### Servi le associazioni dell'app

Il sistema operativo verifica che il tuo dominio si fidi della tua app prima di
offrire una passkey. Con `AddNativePasskeys` registrato, mappa i file di
associazione:

```csharp
app.MapTasselliAppAssociations();
```

Serve due file:

| File | Contenuto | Origine |
| --- | --- | --- |
| `/.well-known/apple-app-site-association` | `{"webcredentials":{"apps":["TEAMID.com.example.app"]}}` | `ApplicationId` delle voci iOS di `NativeClients` |
| `/.well-known/assetlinks.json` | Una dichiarazione `delegate_permission/common.get_login_creds` per ogni client Android, con il nome del pacchetto e le impronte | Le voci Android di `NativeClients` |

Entrambi rispondono 200 con `Cache-Control: public, max-age=3600` solo su HTTPS e
solo quando l'host della richiesta è uguale a `RelyingPartyId` (confrontato senza
distinguere maiuscole e minuscole). Qualsiasi altro host, sottodominio compreso,
risponde 400. Senza `AddNativePasskeys` l'id della relying party è vuoto e ogni
richiesta risponde 400. Se davanti c'è un proxy o un tunnel, instrada questi due
percorsi dell'host della relying party verso Tasselli su HTTPS con l'`Host`
originale.

I file portano solo `webcredentials` e `get_login_creds`. Non abilitano gli
universal link né gli App Link (vedi [limiti](/tasselli-dotnet/0.34.0/en/native-app#limits-in-0340)).

Il lato piattaforma è comportamento di Apple e di Google, non di Tasselli. Su iOS,
aggiungi l'entitlement `com.apple.developer.associated-domains` con
`webcredentials:auth.example.com`. Per le build di sviluppo aggiungi in coda
`?mode=developer` (`webcredentials:auth.example.com?mode=developer`) e attiva la
modalità sviluppatore sul dispositivo, così iOS legge il file dal tuo server e non
dalla CDN di Apple. Rimuovi il suffisso per le build di release. Aggiungi
`NSFaceIDUsageDescription` a `Info.plist`: Face ID lo richiede.

### Mappa le tabelle

Tasselli non fornisce migrazioni. Aggiungi le configurazioni al tuo contesto e
genera la migrazione con i tuoi strumenti. Un host con sessioni, password,
passkey, conferma di azione e accesso condizionale mappa queste:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationAccountConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationCredentialConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationChallengeConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
modelBuilder.ApplyConfiguration(new InteractiveSessionTokenConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationPasswordConfiguration());
modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
modelBuilder.ApplyConfiguration(new LoginContinuationConfiguration());
// With AddTasselliActionConfirmationStore:
modelBuilder.ApplyConfiguration(new ActionConfirmationConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationAuditActionConfiguration());
// With AddTasselliAccessStore:
modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
modelBuilder.ApplyConfiguration(new AccessRuleConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationAuditAccessConfiguration());
// When the access context captures IP addresses, also:
modelBuilder.ApplyConfiguration(new AuthenticationAuditAccessSourceConfiguration());
// Only with RememberedFactor, also:
modelBuilder.ApplyConfiguration(new RememberedFactorConfiguration());
```

Le sei configurazioni indicate in
[sessioni browser e Capacitor](/tasselli-dotnet/0.34.0/en/mobile-authentication#required-host-composition)
sono il minimo per le sessioni e l'autenticazione forte. Lo store delle password,
le continuazioni di login e il limitatore di azioni aggiungono le tre successive.
La conferma di azione e l'accesso condizionale elencano le proprie tabelle in
[mappa le tabelle](/tasselli-dotnet/0.34.0/en/action-confirmation#map-the-tables) e
[mappa le tabelle](/tasselli-dotnet/0.34.0/en/conditional-access#map-the-tables), comprese le tabelle
della catena di accesso. Con `RememberedFactor`, il contesto dello store delle
sessioni deve raggiungere la stessa tabella `authentication_remembered_factors`
dello store di accesso: un solo contesto per entrambi basta.

### Mappa le route

```csharp
app.UseTasselliExceptionHandler();
app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
app.UseTasselliActionConfirmation();

app.MapTasselliSessions();          // /auth/session/*
app.MapTasselliAppAssociations();   // /.well-known/*, with AddNativePasskeys
app.MapTasselliIdentity();          // /auth/identity/*: state, factors, step-up, passkey login and more
app.MapTasselliLogin();             // /auth/identity/login/{browser|native}/*
app.MapTasselliPasswordRoutes();    // password change and policy
```

`MapTasselliIdentity` mappa anche `/reauthentication/password` (con le password),
`/action-confirmations/verify` (con `AddTasselliActionConfirmation`) e
`/remembered-factors` (con `RememberedFactor`). `UseTasselliActionConfirmation`
va dopo `UseRouting`, e solo quando un endpoint del prodotto dichiara un'azione.
Con l'accesso condizionale, posiziona il suo gate come descrive
[posiziona il gate](/tasselli-dotnet/0.34.0/en/conditional-access#place-the-gate). Le route di sessione
e di identità che leggono il client della sessione richiedono HTTPS e rispondono
con `Cache-Control: no-store`.

## Segui la sequenza del client

Compaiono due forme di risposta, e il client deve leggerle entrambe:

- `/auth/session/*` risponde con un semplice oggetto JSON, e un errore è un
  `{ "code": "...", "traceId": "..." }` piatto. Gli endpoint del prodotto che
  rifiutano la sessione rispondono con la stessa forma piatta.
- `/auth/identity/*` risponde con un `ResultEnvelope`:
  `{ "isSuccess": true, "value": { ... } }` in caso di successo e
  `{ "isSuccess": false, "value": null, "error": { "code": "...", ... }, "traceId": "..." }`
  in caso di errore.

Scrivi un solo helper che restituisca `value` per un envelope e l'oggetto stesso
per una route di sessione, e che sollevi un errore con lo stato e il `code`.

Ogni richiesta di questa sezione è HTTPS, porta `Content-Type: application/json`
dove ha un corpo, e non porta alcun header `Cookie`.

### Apri un contesto

Prima del primo accesso, chiedi un binding:

```http
POST /auth/session/native/ios/context
```

```json
{ "binding": "...", "requestId": "..." }
```

`ios` è l'id del client da `NativeClients`. Invia il binding in
`X-Session-Binding` a ogni richiesta successiva. `requestId` è un identificatore
di 43 caratteri per un singolo login o refresh. Puoi anche generarne uno tuo: 32
byte casuali, base64url senza padding.

### Accedi la prima volta

Parti dalla prova primaria che usa il tuo prodotto. Questa guida mostra la
password.

```http
POST /auth/identity/login/native/password
X-Session-Binding: <binding from the context call>
Content-Type: application/json

{
  "login": "carol@example.com",
  "password": "...",
  "requestId": "<requestId>",
  "persistent": true,
  "useRememberedFactor": true
}
```

`persistent` e `useRememberedFactor` valgono true per impostazione predefinita.
Aggiungi `X-Tasselli-Remembered-Factor: <token>` quando il dispositivo detiene un
token di fattore ricordato (vedi
[accesso condizionale e sessioni native](/tasselli-dotnet/0.34.0/en/native-app#conditional-access-and-native-sessions)).

La risposta ha una di due forme, distinte da `value.status`.

**`signedIn`:** la sessione è aperta.

```json
{
  "isSuccess": true,
  "value": {
    "status": "signedIn",
    "session": { "id": "...", "absoluteExpiresAt": "..." },
    "accessToken": "...",
    "refreshToken": "...",
    "binding": "...",
    "accessExpiresAt": "2026-12-13T10:05:00+00:00",
    "refreshExpiresAt": "2027-01-12T10:00:00+00:00",
    "rememberedFactor": { "token": "...", "expiresAt": "..." }
  }
}
```

**Il binding di questa risposta sostituisce quello della chiamata del contesto.**
Il login lo ruota: tieni il nuovo valore e scarta il vecchio. `rememberedFactor`
compare solo quando il server ha emesso una concessione, e una volta sola. Un
membro `context` compare quando l'host registra le asserzioni di sessione.

`session` è l'oggetto sessione delle route `/auth/session`, con più membri di
quelli mostrati. I suoi membri enum,
come `assurance`, non usano i nomi in camelCase di `/state`, quindi leggi la
garanzia della sessione da
[lo stato di autenticazione](/tasselli-dotnet/0.34.0/en/native-app#read-the-authentication-state).

**`secondFactorRequired`:** l'account ha un fattore, quindi la password non basta.

```json
{
  "isSuccess": true,
  "value": {
    "status": "secondFactorRequired",
    "continuation": "...",
    "methods": ["totp", "passkey", "recovery"],
    "expiresAt": "2026-12-13T10:05:00+00:00",
    "rememberFactorOffered": true,
    "rememberFactorScope": "anyNetwork"
  }
}
```

`rememberFactorOffered` e `rememberFactorScope` compaiono solo con l'opzione
`RememberedFactor`. Continua con uno dei metodi elencati. Ogni chiamata porta
`X-Session-Binding` e la `continuation`, che vive 5 minuti per impostazione
predefinita e consente 5 tentativi.

| Metodo | Chiamate | Corpo |
| --- | --- | --- |
| TOTP | `POST /auth/identity/login/native/second-factor/totp` | `{continuation, code, requestId, rememberFactor?}` |
| Passkey | `POST .../second-factor/passkey`, esegui la cerimonia della piattaforma con `publicKey`, poi `POST .../second-factor/passkey/complete` | `{continuation}`, poi `{continuation, challengeId, credential, requestId, rememberFactor?}` |
| Codice di recupero | `POST .../second-factor/recovery` | `{continuation, code, requestId}`: fa accedere con una sessione Recovery degradata, solo quando l'host consente le sessioni di recupero |

Usa un nuovo `requestId` per la chiamata del secondo fattore, come per ogni nuova
operazione. Per ritentare una risposta persa, invia la stessa chiamata con lo
stesso `requestId`. La risposta di accesso riuscito ha la stessa forma di sopra.
Offri "ricorda questo dispositivo" solo quando `rememberFactorOffered` è true, e
passa `rememberFactor: true` quando la persona accetta. L'offerta non è una
promessa: solo un membro `rememberedFactor` nella risposta di accesso riuscito
dice che esiste una concessione.

Una volta che un account ha una passkey, un accesso con password su un nuovo
dispositivo chiede un secondo fattore, e la passkey è uno dei metodi. La passkey
deve raggiungere il nuovo dispositivo (sincronizzazione della piattaforma),
oppure la persona ha bisogno di un altro fattore o di un percorso di recupero.

**Accedi solo con una passkey** una volta che l'account ne ha una. `LoginMethods`
deve includere `Passkey` (il valore predefinito) e anche
`StrongAuthenticationOptions.Methods`:

```http
POST /auth/identity/passkey-login/native/begin
X-Session-Binding: <binding>
Content-Type: application/json

{}
```

Esegui la cerimonia con il `publicKey` restituito, poi:

```http
POST /auth/identity/passkey-login/native/complete
X-Session-Binding: <binding>
Content-Type: application/json

{ "challengeId": "...", "credential": { }, "requestId": "<requestId>" }
```

La risposta è una concessione di sessione con gli stessi token e nessun membro
`status`. Questa route non è rigiocabile: dopo una risposta persa, riparti da
`begin` con un nuovo `requestId`.

### Salva la sessione dietro la biometria

Dopo una risposta signedIn, offri di attivare lo sblocco biometrico. Se la persona
accetta, salva:

- il refresh token,
- il binding dell'ultima concessione,
- il token del fattore ricordato e la sua scadenza, quando c'è.

Tieni l'access token solo in memoria. Non salvare mai nessuno di questi in
`localStorage`, nelle preferenze condivise o in un file in chiaro. Il refresh token
e il binding insieme sono una credenziale bearer per la sessione.

Il codice di archiviazione qui sotto si appoggia alle API di Apple e di Google.
Ciò che fa su un dispositivo è comportamento della piattaforma, non di Tasselli:
testalo sui dispositivi che supporti.

#### iOS

Usa un elemento del Keychain il cui controllo di accesso richiede la biometria
registrata adesso.

```swift
import Foundation
import LocalAuthentication
import Security

enum Vault {
    private static let service = "com.example.app.vault"
    private static let account = "session"

    private static var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    /// Writing never shows the biometric prompt, so a rotated refresh token can be saved right after a refresh.
    static func save(_ data: Data) -> OSStatus {
        SecItemDelete(query as CFDictionary)
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil
        ) else { return errSecParam }
        var item = query
        item[kSecAttrAccessControl as String] = access
        item[kSecValueData as String] = data
        return SecItemAdd(item as CFDictionary, nil)
    }

    /// Reading shows Face ID or Touch ID. Call it off the main thread: it blocks until the person answers.
    static func read(reason: String) -> (status: OSStatus, data: Data?) {
        let context = LAContext()
        context.localizedReason = reason
        var item = query
        item[kSecReturnData as String] = true
        item[kSecMatchLimit as String] = kSecMatchLimitOne
        item[kSecUseAuthenticationContext as String] = context
        var out: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &out)
        return (status, out as? Data)
    }

    static func remove() {
        SecItemDelete(query as CFDictionary)
    }
}
```

- `.biometryCurrentSet` lega l'elemento alla biometria registrata al momento del
  salvataggio. Quando qualcuno aggiunge o rimuove un'impronta o un volto,
  l'elemento diventa illeggibile e `read` restituisce `errSecItemNotFound`.
  Trattalo come "nessuna sessione salvata" e chiedi un accesso.
- `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` rimuove l'elemento quando si
  toglie il passcode del dispositivo, lo tiene fuori dai backup e non lo
  sincronizza mai con un altro dispositivo.
- `SecItemAdd` fallisce quando il dispositivo non ha un passcode o non ha una
  biometria registrata. Mostra il motivo e tieni la sessione in memoria.
- `errSecUserCanceled` è un prompt annullato e `errSecAuthFailed` un prompt
  fallito. Mantieni l'app bloccata e lascia che la persona riprovi. Dopo un blocco
  della biometria la persona sblocca il dispositivo con il passcode prima che il
  prompt torni a funzionare, perché `.biometryCurrentSet` non offre un ripiego sul
  passcode.

#### Android

Usa una chiave del Keystore che richiede una biometria forte a ogni uso ed è
invalidata da una nuova registrazione, tramite `BiometricPrompt` con un
`CryptoObject`.

Una chiave simmetrica del Keystore che richiede l'autenticazione dell'utente la
richiede anche per cifrare, il che chiederebbe un prompt a ogni refresh, perché
ogni refresh ruota il token salvato. Evitalo con due livelli:

1. Cifra i dati con una nuova chiave dati AES-GCM.
2. Avvolgi quella chiave dati con una **coppia di chiavi RSA** la cui metà privata
   richiede la biometria. L'avvolgimento usa la metà pubblica, che non richiede
   autenticazione, quindi una scrittura è silenziosa. Solo lo scioglimento, che
   apre l'app, mostra il prompt.

L'esempio richiede `minSdk` 30 (per `setUserAuthenticationParameters`) e
`androidx.biometric:biometric` nelle dipendenze Gradle.

```kotlin
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

object Vault {
    private const val ALIAS = "app_vault_rsa"

    // OAEP with SHA-256 and MGF1 with SHA-1: the pairing the Keystore accepts for decryption.
    private val oaep = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun ensureKey() {
        if (keyStore().containsAlias(ALIAS)) return
        val spec = KeyGenParameterSpec.Builder(
            ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
            .apply { initialize(spec) }
            .generateKeyPair()
    }

    /** Deletes the key. Delete the sealed file with it. */
    fun reset() {
        keyStore().deleteEntry(ALIAS)
    }

    /** No prompt. Returns the bytes to write to a private file. */
    fun seal(plain: ByteArray): ByteArray {
        ensureKey()
        val stored = keyStore().getCertificate(ALIAS).publicKey
        // Re-import the public key so the OAEP parameters below apply outside the Keystore provider.
        val publicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(stored.encoded))
        val random = SecureRandom()
        val dataKey = ByteArray(32).also(random::nextBytes)
        val iv = ByteArray(12).also(random::nextBytes)
        val wrapped = Cipher.getInstance("RSA/ECB/OAEPPadding").run {
            init(Cipher.ENCRYPT_MODE, publicKey, oaep)
            doFinal(dataKey)
        }
        val body = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(dataKey, "AES"), GCMParameterSpec(128, iv))
            doFinal(plain)
        }
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).apply {
            writeShort(wrapped.size)
            write(wrapped)
            write(iv)
            write(body)
        }
        return bytes.toByteArray()
    }

    /** Shows BiometricPrompt. Calls onResult with the plain bytes, or null when the vault cannot be opened. */
    fun open(activity: FragmentActivity, sealed: ByteArray, onResult: (ByteArray?) -> Unit) {
        val input = DataInputStream(ByteArrayInputStream(sealed))
        val wrapped = ByteArray(input.readUnsignedShort()).also(input::readFully)
        val iv = ByteArray(12).also(input::readFully)
        val body = input.readBytes()
        val unwrap = try {
            val privateKey = keyStore().getKey(ALIAS, null) as? PrivateKey ?: return onResult(null)
            Cipher.getInstance("RSA/ECB/OAEPPadding").apply { init(Cipher.DECRYPT_MODE, privateKey, oaep) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            // A new fingerprint or face was enrolled: the key is dead. Delete it, delete the
            // sealed file in onResult(null) and ask for a sign-in.
            reset()
            return onResult(null)
        }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val plain = try {
                    val dataKey = result.cryptoObject!!.cipher!!.doFinal(wrapped)
                    Cipher.getInstance("AES/GCM/NoPadding").run {
                        init(Cipher.DECRYPT_MODE, SecretKeySpec(dataKey, "AES"), GCMParameterSpec(128, iv))
                        doFinal(body)
                    }
                } catch (e: Exception) {
                    null
                }
                onResult(plain)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                // Tell ERROR_USER_CANCELED, ERROR_LOCKOUT and the rest apart if the screen needs to.
                onResult(null)
            }
        }
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(unwrap))
    }
}
```

- `AUTH_BIOMETRIC_STRONG` con un timeout di 0 esige una biometria forte a ogni uso
  della chiave privata. Le credenziali del dispositivo (PIN, sequenza) non sono
  accettate.
- Senza una biometria forte registrata,
  `BiometricManager.canAuthenticate(BIOMETRIC_STRONG)` non restituisce
  `BIOMETRIC_SUCCESS`. Controllalo prima di offrire la funzione, e tieni la
  sessione in memoria quando fallisce.
- `open` risponde null sia per un prompt annullato sia per un vault scomparso.
  Distingui i casi con il file e la chiave: quando `reset` è stato eseguito o il
  file manca, vai alla schermata di accesso; altrimenti resta bloccato.

### Sblocca l'app

Blocca l'app a un avvio a freddo e dopo un tempo in background che scegli tu. Un
valore comune è 30 secondi. Quando l'app si blocca, cancella l'access token e la
copia in memoria del refresh token e del binding.

Per sbloccare:

1. Leggi il vault. Questo è il prompt biometrico.
2. Se la lettura fallisce, resta bloccato: un prompt annullato o fallito non è
   una disconnessione.
3. Se l'elemento del vault non c'è più (invalidato da una nuova registrazione, o
   eliminato), vai alla schermata di accesso.
4. Rinnova la sessione (sezione successiva). Mostra l'app solo dopo che il refresh
   è riuscito.

Mentre un foglio di sistema è sullo schermo (il prompt biometrico, una cerimonia
passkey), su alcune piattaforme l'app va in background. Metti in pausa il timer di
blocco in background mentre il foglio è aperto, altrimenti l'app si blocca sotto
di esso.

### Rinnova e ruota

```http
POST /auth/session/native/refresh
X-Session-Binding: <stored binding>
Content-Type: application/json

{ "refreshToken": "<stored refresh token>", "requestId": "<requestId>" }
```

La risposta è una concessione con i membri di un login (`session`, `accessToken`,
`refreshToken`, `binding`, `accessExpiresAt`, `refreshExpiresAt`), senza
`status`. Un refresh non porta il token del fattore ricordato. Tieni quello che
hai salvato.

Regole di rotazione:

1. **Salva prima di usare.** Il vecchio refresh token è consumato nel momento in
   cui il server lo ruota. Scrivi per primi nel vault il nuovo refresh token e il
   nuovo binding, poi usa il nuovo access token. Se la scrittura fallisce, tieni i
   nuovi valori in memoria e ritenta la scrittura, perché il vault ora contiene un
   token consumato.
2. **Un refresh alla volta.** Serializza i refresh dentro l'app. Una seconda
   richiesta con un `requestId` diverso per lo stesso token, entro la finestra di
   ritentativo, risponde 409 `Authentication.RefreshConflict`.
3. **Riusa il `requestId` per ritentare un esito incerto** (un timeout, una
   connessione caduta, un 5xx) con lo stesso token e lo stesso binding. Entro
   `RetryWindow` (30 secondi per impostazione predefinita) il server risponde con
   la stessa concessione. Un ritentativo che arriva dopo la finestra, quando la
   prima richiesta ha già ruotato il token, è un replay: il server revoca quella
   sessione e la persona accede di nuovo. Un 503 dal refresh significa che nulla è
   stato ruotato, quindi la stessa richiesta si può inviare di nuovo senza rischi.
4. **Non andare mai in loop su un 409.** `RefreshConflict` e `RefreshSuperseded`
   significano che un'altra richiesta ha già ruotato questo token. Un nuovo
   `requestId` con il vecchio token riceve di nuovo 409 entro la finestra ed è un
   replay dopo di essa. Fermati, aspetta che l'altro refresh finisca e leggine il
   risultato, oppure chiedi un accesso.
5. Genera un nuovo `requestId` per il refresh successivo una volta che quello
   precedente ha raggiunto una risposta definitiva.

Rinnova quando l'access token è a pochi secondi da `accessExpiresAt`, o quando una
chiamata protetta risponde 401 `Authentication.InvalidSession`. Rinnova una volta
e ripeti la chiamata una volta. Un secondo 401 significa accedere di nuovo.

Un refresh sposta in avanti la finestra di inattività e lascia dov'era la fine
assoluta. Mantiene il metodo, la garanzia e l'istante di autenticazione originale
dell'accesso.

### Gestisci gli errori

| Risposta | Vista su | Che cosa significa | Che cosa fa l'app |
| --- | --- | --- | --- |
| 401 `Authentication.MfaLoginRequired` | Refresh, endpoint dei tenant | Il server ha chiuso una sessione ricordata la cui concessione non regge più, oppure una regola ora chiede un secondo fattore. Sul refresh la famiglia di sessioni viene revocata | Elimina la sessione salvata. Mostra la schermata di accesso. Invia `useRememberedFactor: false` su quell'accesso |
| 401 `Authentication.ReauthenticationRequired` | Refresh | L'accesso originale è più vecchio di `SessionMaximumAuthenticationAge`. Nessuna verifica rafforzata lo rinnova | Elimina la sessione salvata e accedi di nuovo |
| 401 `Authentication.InvalidSession` | Refresh, qualsiasi chiamata protetta | La sessione è scaduta, è stata revocata, una policy l'ha rifiutata, oppure l'access token è esaurito | Su una chiamata protetta: rinnova una volta. Su un refresh: elimina la sessione salvata e accedi di nuovo |
| 403 `Authentication.ClientRejected` | Contesto, login, refresh e logout, e le route di login e di login con passkey dell'identità | Un header `Cookie`, un `Origin` fuori da `WebViewOrigins`, un binding mancante, malformato o scaduto, un header ripetuto, oppure HTTP in chiaro. Una route che richiede una sessione, di Tasselli o del prodotto, risponde alle stesse cause con 401 `Authentication.InvalidSession` | Nella maggior parte dei casi un bug del client. Non ritentare. Se il binding è scaduto, apri un nuovo contesto e accedi |
| 409 `Authentication.RefreshConflict`, `Authentication.RefreshSuperseded` | Refresh | Un altro refresh ha usato questo token | Non ritentare con un nuovo id. Fermati e leggi l'altro risultato, oppure accedi |
| 409 `Authentication.SessionLimit` | Login | L'utente ha `MaximumSessions` sessioni vive | Chiedi alla persona di uscire da un altro dispositivo |
| 429 `Authentication.AttemptsExceeded` | Route di login | Un limite è pieno; `Retry-After` dice quando | Mostra l'attesa |
| 503, errore di rete | Qualsiasi | Il server o lo store delle policy non è raggiungibile. Su un refresh non è stato ruotato nulla | Resta bloccato, offri "Riprova", riusa lo stesso `requestId` e lo stesso token |
| 5xx diverso da 503 | Qualsiasi | Un esito incerto | Trattalo come un errore di rete: ritenta con lo stesso `requestId` |

`Authentication.MfaLoginRequired` è l'unico codice che dice all'app che il
problema è il fattore, non la sessione. Non offrire per esso una verifica
rafforzata: una verifica rafforzata non può alzare la garanzia propria di una
sessione, quindi l'app andrebbe in loop. Accedi di nuovo con il secondo fattore.

Le route di login aggiungono 400 `Authentication.InvalidCredentials` e
`Authentication.InvalidProof`, 403 `Authentication.AccountBlocked` e
`Authentication.MethodUnavailable`, e 409 `Authentication.Conflict` (invia di
nuovo lo stesso `requestId`). L'elenco completo è in
[leggi le risposte di login](/tasselli-dotnet/0.34.0/en/identity-http#read-the-login-answers).

### Esci e revoca

**Esci da questo dispositivo:**

```http
POST /auth/session/native/logout
X-Session-Binding: <binding>
Content-Type: application/json

{ "refreshToken": "<refresh token>" }
```

La risposta è 204. Non richiede un access token, quindi funziona dopo che
l'access token è scaduto. Elimina l'elemento del vault e le copie in memoria anche
quando la chiamata fallisce. Una chiamata fallita lascia la sessione viva sul
server fino alla scadenza, quindi ritentala quando torna la rete se puoi, oppure
revoca la sessione da un altro dispositivo.

Il logout non revoca la concessione del fattore ricordato. Per fare in modo che il
prossimo accesso con password su questo dispositivo chieda il secondo fattore,
chiama `DELETE /auth/identity/remembered-factors` (più sotto) prima di fare il
logout.

**Esci dagli altri dispositivi:**

```http
POST /auth/session/native/revoke-others
Authorization: Bearer <access token>
X-Session-Binding: <binding>
X-Tasselli-Remembered-Factor: <token, when this device has one>
```

La risposta è 204. Questa sessione resta. Le sessioni altrove terminano, e con
`RememberedFactor` terminano anche le concessioni dei fattori ricordati degli
altri dispositivi. Invia l'header perché questo dispositivo mantenga la propria
concessione.

**Esci ovunque:** `POST /auth/session/native/revoke-all` con il token bearer e il
binding. Risponde 204, termina ogni sessione compresa questa, e revoca ogni
concessione di fattore ricordato dell'account. Svuota l'archiviazione locale dopo
la chiamata.

Revoke-others, revoke-all e la singola revoca qui sotto richiedono un access token
attivo e un accesso recente. Con il `SessionRevocationPolicy` predefinito (Primary,
10 minuti), un accesso più vecchio risponde 401 `Authentication.StepUpRequired`.
Ottieni una prova (vedi [verifica rafforzata](/tasselli-dotnet/0.34.0/en/native-app#step-up-and-confirm-an-action))
e ripeti la chiamata con `X-Tasselli-Step-Up: <proof>`. Una prova è consumata
anche quando la revoca viene poi rifiutata.

**Elenca le sessioni** per una schermata di sicurezza con
`GET /auth/session/native/sessions` (bearer e binding). La risposta è
`{ "sessions": [ ... ] }`, e ogni voce contiene `id`, `profile`, `clientId`,
`createdAt`, `lastRefreshedAt`, `absoluteExpiresAt`, `refreshExpiresAt`,
`persistent`, `current`, `impersonation` e `loginInformation` (lo user agent
catturato, il nome del dispositivo e la versione del client, oppure null). Revoca
una sessione con `POST /auth/session/native/revoke/{sessionId}`. È anche il modo
in cui una persona termina una sessione il cui elemento del vault è stato
invalidato da una nuova impronta.

**Dimentica il fattore ricordato di questo dispositivo:**

```http
DELETE /auth/identity/remembered-factors
Authorization: Bearer <access token>
X-Session-Binding: <binding>
X-Tasselli-Remembered-Factor: <token>
```

La risposta è `{ "isSuccess": true, "value": { "revoked": 1 } }`. Senza l'header
non revoca nulla e risponde `{ "revoked": 0 }`. Elimina poi il token salvato.
`DELETE /auth/identity/remembered-factors/all` dimentica ogni dispositivo
dell'account e richiede un accesso o una prova MultiFactor non più vecchi di 5
minuti.

### Leggi lo stato di autenticazione

`GET /auth/identity/state` dice all'app che cosa mostrare: la garanzia della
sessione, i metodi di verifica rafforzata che l'account può usare, i metodi di
accesso, i fattori, e con l'accesso condizionale `access.rememberedFactor`. Invia
il token bearer e il binding. Aggiungi l'header del fattore ricordato per vedere
una concessione che non ha ammesso la sessione corrente.

```json
{
  "version": 2,
  "session": { "id": "...", "assurance": "primary", "authenticatedAt": "...", "absoluteExpiresAt": "..." },
  "factors": { "password": true, "totp": false, "passkeys": 1, "recoveryCodes": false },
  "stepUp": { "assurance": "multiFactor", "methods": ["passkey"] },
  "features": { "actionConfirmation": true }
}
```

I valori qui sono inventati e la risposta reale ha più membri: vedi
[leggi lo stato di autenticazione](/tasselli-dotnet/0.34.0/en/identity-http#read-the-authentication-state).
Leggi `features.actionConfirmation` prima di inviare una scrittura che la persona
non ha ancora confermato: un host senza conferma di azione lo omette.

## Tieni i cookie fuori dalle richieste native

Le route di contesto, login, refresh e logout, e le route di login e di login con
passkey dell'identità, rifiutano con 403 `Authentication.ClientRejected` ogni
richiesta che porta un header `Cookie`. Una route che richiede una sessione, di
Tasselli o del prodotto, risponde alla stessa richiesta con 401
`Authentication.InvalidSession`, quindi un'app che rinnova e ripete su quel 401
arriva al 403 già al primo refresh.
L'errore sembra una configurazione sbagliata del client, e lo è: qualcosa nello
stack HTTP ha allegato un cookie.

I cookie raggiungono le tue richieste quando il livello HTTP condivide
l'archivio dei cookie di sistema. Un proxy o una CDN davanti all'API può
impostarne uno (un cookie di protezione dai bot, per esempio) e la chiamata
successiva lo rimanda indietro. Rendi lo stack HTTP incapace di inviarne uno.
Le impostazioni qui sotto sono comportamento delle piattaforme e delle librerie,
non di Tasselli: controlla gli header che lasciano davvero il dispositivo.

**iOS.** Usa una configurazione effimera e rifiuta i cookie a ogni richiesta:

```swift
let configuration = URLSessionConfiguration.ephemeral
configuration.httpShouldSetCookies = false
configuration.httpCookieAcceptPolicy = .never
configuration.httpCookieStorage = nil
let session = URLSession(configuration: configuration)

func request(_ url: URL) -> URLRequest {
    var request = URLRequest(url: url)
    request.httpShouldHandleCookies = false
    return request
}
```

**Android.** OkHttp invia i cookie solo quando installi un `CookieJar`, quindi
costruisci il client senza. `HttpURLConnection` invia i cookie solo quando è
impostato un `CookieHandler` predefinito: lascialo non impostato, oppure chiama
`CookieHandler.setDefault(null)` se una libreria ne ha impostato uno.

```kotlin
val client = OkHttpClient.Builder().build() // no cookieJar(...): OkHttp sends no cookies
```

**Bridge multipiattaforma.** Alcuni plugin HTTP costruiscono il loro `URLSession`
sull'archivio condiviso dei cookie e copiano `Set-Cookie` da ogni risposta nella
WebView, e altri installano un gestore di cookie su Android. Non usare nemmeno
`fetch` da una WebView per queste route: invia i cookie della WebView e un header
`Origin`. Instrada le route native attraverso un piccolo plugin tuo che usa le
impostazioni qui sopra, oppure disattiva la gestione dei cookie del bridge per
l'host API, e testalo leggendo gli header delle richieste che lasciano il
dispositivo. Controlla i log HTTP sul server: un 403
`Authentication.ClientRejected` su una chiamata di contesto di solito significa un
cookie.

Mantieni anche `Origin` assente o uguale a una voce `WebViewOrigins`, ed elimina
qualsiasi header `Cookie` che il chiamante passa al tuo wrapper HTTP.

## Verifica rafforzata e conferma di un'azione

L'app chiede un fattore quando un endpoint richiede più di quanto ha la sessione.
Lo sblocco biometrico non risponde mai a quella richiesta.

Quando il livello della sessione è troppo basso o il suo accesso è troppo vecchio,
un endpoint protetto risponde 401 `Authentication.StepUpRequired` o 401
`Authentication.ReauthenticationRequired`. Non dedurre la causa o il metodo dal
codice: trattali entrambi come "ottieni una prova di un metodo che l'account può
usare, poi ripeti la richiesta". I metodi sono in
`/auth/identity/state` sotto `stepUp.methods` e, per un'azione, nella
challenge.

| Metodo | Chiamate | Livello della prova |
| --- | --- | --- |
| Passkey | `POST /auth/identity/step-up/passkey` con `{}`, esegui la cerimonia, `POST .../step-up/passkey/complete` con `{challengeId, credential}` | PhishingResistant; Primary senza verifica dell'utente |
| TOTP | `POST /auth/identity/step-up/totp` con `{}`, poi `POST .../step-up/totp/complete` con `{challengeId, code}` | MultiFactor |
| Password | `POST /auth/identity/reauthentication/password` con `{password}` | Primary |

Ogni route di completamento risponde `{ "proof": "...", "assurance": "...", "expiresAt": "..." }`.
Invia la prova in `X-Tasselli-Step-Up` (il nome di header predefinito) sulla
singola richiesta che ne ha bisogno. Una prova è monouso e scade dopo
`StrongAuthenticationOptions.CompletionLifetime`, 1 minuto per impostazione
predefinita: leggi `expiresAt`. Due prove in una richiesta rispondono 400
`Authentication.InvalidInput`.

Una prova con password soddisfa solo un requisito **Primary**. Quando l'endpoint
richiede MultiFactor, la ripetizione con una prova con password risponde di nuovo
401, e l'app deve usare una passkey o TOTP.

Un codice TOTP è accettato nel proprio passo di 30 secondi, e il codice del passo
precedente durante i primi 10 secondi del successivo; un codice del passo
successivo non lo è mai. Chiedi un codice nuovo quando la persona ne digita uno
vicino alla fine di un passo. Un account senza passkey risponde
403 `Authentication.MethodUnavailable` all'inizio della passkey; ripiega sui
metodi che lo stato elenca.

Una sessione che un fattore ricordato ha ammesso conta come MultiFactor, ma il suo
istante di autenticazione è il più vecchio tra la password e il fattore ricordato.
Un endpoint con un'età massima esplicita, la gestione dei fattori e la conferma di
azione le chiedono quindi un fattore vivo una volta che il fattore ricordato è più
vecchio dell'età che ciascuno accetta, e un accesso ricordato non sostituisce mai
una prova di verifica rafforzata o una verifica di azione. In un tenant che non ha
accettato le attenuazioni conta come Primary.

### Conferma un'azione

Un endpoint marcato con un'azione risponde con una challenge 403 finché la persona
non conferma. La sequenza per una cancellazione con una frase digitata e un
fattore recente:

1. Invia la scrittura con `X-Tasselli-Action-Expected: 1` e, quando l'endpoint usa
   una chiave dell'operazione, un `Idempotency-Key` da 16 a 128 caratteri tratti
   da `[A-Za-z0-9_-]`. Con `UseTasselliActionConfirmation` nella pipeline,
   l'header expected fa fallire un endpoint che non dichiara alcuna azione con 400
   `Authentication.ActionConfirmationNotConfigured` invece di eseguire la
   scrittura.
2. Il corpo 403 è un envelope, e i membri della challenge sono dentro `error`
   (abbreviato qui; l'elenco completo è in
   [la challenge](/tasselli-dotnet/0.34.0/en/action-confirmation#the-challenge)):

   ```json
   {
     "isSuccess": false,
     "value": null,
     "error": {
       "challengeId": "q3J0Q2xkYm9yZ2l4aWV6Yw",
       "action": "project.delete",
       "reason": "required",
       "resource": { "kind": "project", "displayName": "Billing API" },
       "phrase": { "text": "Billing API", "caseSensitive": false },
       "assurance": { "level": "multiFactor", "maximumAgeSeconds": 300 },
       "methods": ["passkey"],
       "attemptsLeft": 5,
       "code": "Authentication.ActionConfirmationRequired",
       "type": 5
     },
     "traceId": "..."
   }
   ```

   `type` è il tipo di errore numerico 5 (`ErrorType.RequireAuthConfirmation`),
   come su ogni envelope di errore.
3. Mostra `resource.displayName`, chiedi `phrase.text` quando `phrase` non è null
   e, quando `assurance` non è null, ottieni una prova da uno dei `methods`.
4. `POST /auth/identity/action-confirmations/verify` con
   `{ "challengeId": "...", "phrase": "..." }` (ometti `phrase` quando la
   challenge non ne ha) e `X-Tasselli-Step-Up: <proof>`. La risposta è
   `{ "ticket": "...", "expiresAt": "..." }`.
5. Ripeti la scrittura originale con lo stesso `Idempotency-Key` e
   `X-Tasselli-Action-Ticket: <ticket>`.

Un 409 `Authentication.ActionAlreadyCompleted` al passo 5 significa che la prima
risposta è andata persa e l'azione è stata eseguita: leggi lo stato, non
inviarla di nuovo. Un 409 `Authentication.ActionChallengeExpired` al passo 4
significa ripartire dal passo 1. Vedi [conferma un'azione sensibile](/tasselli-dotnet/0.34.0/en/action-confirmation)
per ogni codice.

## Accesso condizionale e sessioni native

Le regole di zona leggono l'indirizzo del client, e
[la sorgente dell'indirizzo](/tasselli-dotnet/0.34.0/en/conditional-access#say-where-the-client-address-comes-from)
decide che cosa ha una richiesta nativa:

- Con `SocketPeer`, un'app nativa che raggiunge direttamente l'API ha il proprio
  indirizzo socket, e le zone funzionano come per un browser. Dietro un load
  balancer senza un BFF l'indirizzo è quello del load balancer.
- Con `BffAuthenticated`, l'indirizzo è quello che un BFF ha dimostrato con il
  segreto condiviso, da un peer socket in `BffPeers`. Un'app nativa che chiama
  direttamente l'API non invia una prova simile, quindi la sua richiesta non ha
  **alcun indirizzo**.

Una richiesta senza indirizzo è fuori da ogni zona. Nella 0.34.0 questo significa:

- Un fattore ricordato legato a una zona non le viene mai offerto, mai emesso e
  mai onorato.
- `ZoneStepUp` non allunga per essa una verifica rafforzata.
- Una regola su `OutsideAll` o `OutsideZone` la riguarda, e una regola su
  `InsideAny` o `InsideZone` mai. Un tenant che ammette solo la propria zona la
  rifiuta (motivo `unknownAddress`).
- Una regola dell'host come `RequireMultiFactor` per `ZoneCondition.OutsideAll` a
  `Login` e `Refresh` riguarda ogni richiesta di questo tipo. Una sessione sotto
  MultiFactor termina allora al refresh con 401 `Authentication.MfaLoginRequired`.

Una concessione con `AnyNetwork` funziona senza un indirizzo. Un proxy fidato che
elenchi in `BffPeers` e che invia `X-Bff-Client-IP` e `X-Bff-Secret` dà un
indirizzo anche alle richieste native. Senza di esso, affidati alle concessioni
`AnyNetwork` e scrivi regole che non dipendono da una zona.

Con `RememberedFactor`, un client nativo:

- invia `X-Tasselli-Remembered-Factor: <token>` sull'accesso con password (e su
  `/state`, `revoke-others` e `DELETE /remembered-factors`);
- chiede una concessione con `rememberFactor: true` sulla chiamata del secondo
  fattore TOTP o passkey, quando `rememberFactorOffered` è true;
- salva `rememberedFactor.token` accanto al refresh token, perché il segreto viene
  mostrato una sola volta.

La sessione che una concessione ammette è vincolata alla concessione: termina alla
scadenza della concessione (`Lifetime`, da 1 ora a 30 giorni, non scorre mai)
anche quando la finestra di refresh è più lunga. Un refresh la termina con
`Authentication.MfaLoginRequired` quando la concessione è stata revocata, è
scaduta o è stata annullata da un cambio di password o di fattore. L'header è un
segreto: oscuralo nei log.

## Accogli un nuovo utente

Tasselli non ha una route di registrazione né un modo per creare un account da
una passkey. È il tuo prodotto a creare l'account e la prima credenziale. La prima
sessione nativa arriva poi da uno di questi:

| Primo accesso | Note |
| --- | --- |
| Password | Il prodotto la imposta con `PasswordCredentialService.SetPasswordAsync`. Funziona sulle route di questa guida |
| Link via email | `POST /auth/identity/login/native/email-link` e `.../complete` esistono quando è registrato un `IEmailLinkLoginMailer`. I file di associazione generati non includono né `applinks` né `handle_all_urls`, quindi il link inviato per email apre il browser, non l'app. Il tuo host deve servire quelle voci e l'app deve leggere il token dal link |
| OIDC | Vedi [scambio OIDC nativo](/tasselli-dotnet/0.34.0/en/oidc-login#native-token-exchange-and-authenticated-bffs-0190) |

Un percorso mobile tipico è: accesso con password, poi "Attiva lo sblocco
biometrico" (salva la sessione dietro la biometria), poi facoltativamente la
registrazione di una passkey.
La registrazione richiede una sessione: chiama
`POST /auth/identity/factors/passkeys/enrollment` con `{}`, esegui la cerimonia di
creazione, poi `.../enrollment/complete` con `{challengeId, credential, name}`.

- Un accesso più recente di `StepUpMaximumAge` (10 minuti per impostazione
  predefinita) non richiede alcuna prova. Più tardi, la chiamata begin risponde
  401 (`Authentication.StepUpRequired` o `Authentication.ReauthenticationRequired`)
  e vuole una prova in `X-Tasselli-Step-Up`. Inviala sul begin: Tasselli la
  registra sulla challenge di registrazione, quindi il completamento non richiede
  una seconda prova.
- Una prova Primary (una riautenticazione con password) sul begin alza anche la
  sessione a MultiFactor quando la registrazione si completa. La risposta di
  completamento porta allora `signInAgainForMfa: false`, nuovi token e un nuovo
  binding che l'app deve salvare, perché i vecchi smettono di funzionare. Senza
  quella prova la risposta è solo `{ "signInAgainForMfa": ... }` e la sessione
  mantiene la propria garanzia.

Una volta che un account ha una passkey, un accesso con password su un nuovo
dispositivo chiede un secondo fattore.

## Controlla prima di rilasciare

- [ ] `RefreshLifetime` e `AbsoluteLifetime` sono impostati di proposito, e `SessionMaximumAuthenticationAge` è almeno `AbsoluteLifetime`.
- [ ] `NativeClients` elenca ogni build che rilasci: impronte di debug e di release, l'id dell'app giusto.
- [ ] I file di associazione rispondono 200 sull'host della relying party su HTTPS, e l'app ha l'entitlement o l'asset link.
- [ ] Nessuna richiesta lascia il dispositivo con un header `Cookie`. Controllalo su un dispositivo, non solo in un simulatore.
- [ ] La scrittura nel vault avviene prima che il nuovo access token sia usato, dopo ogni refresh.
- [ ] Un solo refresh alla volta è in esecuzione, e un 409 sul refresh non provoca mai un ritentativo con un nuovo `requestId`.
- [ ] Un elemento del vault invalidato (nuova impronta) porta alla schermata di accesso e non a un crash.
- [ ] La verifica rafforzata e la conferma usano una prova con passkey, TOTP o password. Nessun percorso di codice tratta lo sblocco biometrico come prova.
- [ ] Logout, revoke-others e revoke-all svuotano l'archiviazione locale, e revoke-others invia l'header del fattore ricordato.
- [ ] I log del server oscurano `X-Session-Binding`, `Authorization` e `X-Tasselli-Remembered-Factor`.
- [ ] Face ID, Touch ID, il prompt di Android e le cerimonie passkey sono stati eseguiti su dispositivi fisici.

## Limiti nella 0.34.0

- La durata della sessione ha un tetto di 90 giorni, e nessuna opzione sposta in
  avanti la fine assoluta in base all'attività.
- Un refresh dopo `SessionMaximumAuthenticationAge` risponde
  `Authentication.ReauthenticationRequired`, e nessuna verifica rafforzata rinnova
  la sessione: solo un nuovo accesso lo fa.
- Tasselli non ha una route di registrazione né una registrazione passkey-first:
  un'app solo mobile avvia l'account con un altro metodo primario (password, link
  via email o OIDC).
- I file di associazione generati portano solo `webcredentials` e
  `get_login_creds`, quindi l'accesso nativo con link via email non ha modo di
  rientrare nell'app.
- Con `BffAuthenticated`, una richiesta nativa senza un proxy fidato non ha un
  indirizzo: i fattori ricordati legati a una zona e `ZoneStepUp` non si applicano
  ad essa.
- Nessuna route elenca i dispositivi ricordati di un account. Il client può
  dimenticare il proprio dispositivo o tutti.

L'accettazione fisica resta al tuo prodotto, come in
[sessioni browser e Capacitor](/tasselli-dotnet/0.34.0/en/mobile-authentication#native-association-and-acceptance):
i test software non stabiliscono Face ID, Touch ID, il prompt di Android o una
cerimonia passkey.
