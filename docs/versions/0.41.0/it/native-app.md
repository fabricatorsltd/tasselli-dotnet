# Crea un'app nativa con sblocco biometrico

Fai accedere le persone a un'app iOS o Android, tienile connesse dietro Face ID,
Touch ID o il prompt biometrico di Android, e tieni le azioni sensibili dietro un
fattore reale. Le chiamate sono semplice HTTPS,
quindi la stessa sequenza funziona da Swift, Kotlin, Flutter, React Native o
Capacitor. Il codice di piattaforma compare solo dove è la piattaforma a decidere
l'esito: archiviazione sicura e cookie.

Il contratto delle route è in [sessioni browser e Capacitor](/tasselli-dotnet/0.41.0/en/mobile-authentication)
e in [le route di identità](/tasselli-dotnet/0.41.0/en/identity-http). Questa guida mette le chiamate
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
- Una verifica rafforzata o una [conferma di azione](/tasselli-dotnet/0.41.0/en/action-confirmation)
  richiede un accesso recente o una prova dalle route di verifica rafforzata: una
  passkey, un codice TOTP, una firma con chiave del dispositivo, oppure una
  riautenticazione con password quando il requisito è Primary. Lo sblocco non è
  nessuna di queste.
- Una passkey è un'altra cosa. È un fattore WebAuthn che il dispositivo sblocca
  anch'esso con la biometria, e Tasselli ne verifica la firma. Usala per
  l'accesso su un nuovo dispositivo e per la verifica rafforzata. Lo sblocco di
  questa guida non ne ha bisogno.
- Una [chiave del dispositivo](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor) è una
  terza cosa. L'app firma un messaggio di Tasselli con una chiave protetta
  dal controllo biometrico, e Tasselli verifica la firma. Usala quando lo stesso gesto
  deve confermare un passaggio sensibile, senza nessun foglio di sistema alla
  registrazione.

Quando il tuo prodotto dice "Accedi con Face ID", intende "apri la sessione
salvata". Formula così la schermata se l'account ha anche una passkey, perché le
persone possano distinguere le due cose.

## Prima di iniziare

Ti serve un host che fa già accedere le persone via HTTP con le route di identità
di Tasselli. Questa guida aggiunge le parti native. La composizione di base
(`AddStrongAuthentication`, gli store, `AddInteractiveSessions`,
`AddTasselliSessionHttp`, `AddTasselliIdentity`, il resolver degli account e la
sorgente dei fatti, le password) è in [mappa le route di identità](/tasselli-dotnet/0.41.0/en/identity-http) e
[sessioni browser e Capacitor](/tasselli-dotnet/0.41.0/en/mobile-authentication#required-host-composition).

Sul dispositivo ti servono:

- un client HTTP che non invia cookie (vedi
  [tieni i cookie fuori dalle richieste native](/tasselli-dotnet/0.41.0/en/native-app#keep-cookies-out-of-native-requests));
- un'archiviazione sicura che possa richiedere la biometria in lettura;
- per le passkey, l'API passkey della piattaforma (AuthenticationServices su iOS,
  Credential Manager su Android);
- per le chiavi del dispositivo, il Secure Enclave su iOS o l'Android Keystore con
  una biometria forte.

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
rigido: l'avvio fallisce se una delle due opzioni lo supera, e nessuna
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
`Passkey` in `Methods` senza `AddNativePasskeys`: `MapTasselliIdentity` allora
genera un'eccezione all'avvio, perché non è registrato un verificatore di passkey.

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
universal link né gli App Link (vedi [limiti](/tasselli-dotnet/0.41.0/en/native-app#limits)).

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

`AuthenticationAccountConfiguration` mappa anche una colonna
`DeviceKeyCount`, annullabile, su `authentication_accounts`. Genera una migrazione
per essa anche se l'app non usa nessuna chiave del dispositivo: una riga senza
valore risulta con zero chiavi.

Le sei configurazioni indicate in
[sessioni browser e Capacitor](/tasselli-dotnet/0.41.0/en/mobile-authentication#required-host-composition)
sono il minimo per le sessioni e l'autenticazione forte. Lo store delle password,
le continuazioni di login e il limitatore di azioni aggiungono le tre successive.
La conferma di azione e l'accesso condizionale elencano le proprie tabelle in
[mappa le tabelle](/tasselli-dotnet/0.41.0/en/action-confirmation#map-the-tables) e
[mappa le tabelle](/tasselli-dotnet/0.41.0/en/conditional-access#map-the-tables), comprese le tabelle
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
[posiziona il gate](/tasselli-dotnet/0.41.0/en/conditional-access#place-the-gate). Le route di sessione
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
[accesso condizionale e sessioni native](/tasselli-dotnet/0.41.0/en/native-app#conditional-access-and-native-sessions)).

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
[lo stato di autenticazione](/tasselli-dotnet/0.41.0/en/native-app#read-the-authentication-state).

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
| Chiave del dispositivo | `POST .../second-factor/device-key`, firma il `message`, poi `POST .../second-factor/device-key/complete` | `{continuation, keyId}`, poi `{continuation, challengeId, signature, requestId}`; vedi [accedi su questo dispositivo](/tasselli-dotnet/0.41.0/en/native-app#sign-in-on-this-device) |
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
[leggi le risposte di login](/tasselli-dotnet/0.41.0/en/identity-http#read-the-login-answers).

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

Con [il push](/tasselli-dotnet/0.41.0/en/native-app#wake-the-phone), invia `handle: null` prima del logout,
finché l'access token funziona ancora, ed elimina l'handle anche dal relay o dal tuo
servizio push. Se una delle due chiamate fallisce, prosegui: il server non sveglia nessun
telefono per una sessione terminata.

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
Ottieni una prova (vedi [verifica rafforzata](/tasselli-dotnet/0.41.0/en/native-app#step-up-and-confirm-an-action))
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
  "session": { "id": "...", "assurance": "primary", "authenticatedAt": "...", "absoluteExpiresAt": "...", "endsAt": "..." },
  "factors": { "password": true, "totp": false, "passkeys": 1, "recoveryCodes": false, "deviceKeys": 0 },
  "stepUp": { "assurance": "multiFactor", "methods": ["passkey"] },
  "features": { "actionConfirmation": true },
  "serverTime": "..."
}
```

I valori qui sono inventati e la risposta reale ha più membri: vedi
[leggi lo stato di autenticazione](/tasselli-dotnet/0.41.0/en/identity-http#read-the-authentication-state).
Leggi `features.actionConfirmation` prima di inviare una scrittura che la persona
non ha ancora confermato: un host senza conferma di azione lo omette.

`session.endsAt` è quando la persona deve accedere di nuovo anche se l'app
continua a rinnovare. Confrontalo con `serverTime`, non con l'orologio del
dispositivo. Una sessione inattiva per `RefreshLifetime` finisce prima.

`factors.deviceKeys` conta le chiavi del dispositivo dell'account su ogni client.
`stepUp.methods` elenca `deviceKey` dopo `passkey` solo per una sessione di un
client che possiede una chiave, e `mfa.allowedFactors` può elencare `deviceKey`. Per
una sessione SetupRequired, `mfa.factorElsewhere` è scritto solo quando è vero: il
fattore del soggetto è una chiave del dispositivo di un altro client (vedi
[lascia che un altro client dica dov'è la chiave](/tasselli-dotnet/0.41.0/en/native-app#let-another-client-say-where-the-key-is)).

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
| Chiave del dispositivo | `POST /auth/identity/step-up/device-key` con `{keyId}`, firma il `message`, `POST .../step-up/device-key/complete` con `{challengeId, signature}` | MultiFactor |
| Password | `POST /auth/identity/reauthentication/password` con `{password}` | Primary |

Ogni route di completamento risponde `{ "proof": "...", "assurance": "...", "expiresAt": "..." }`.
Invia la prova in `X-Tasselli-Step-Up` (il nome di header predefinito) sulla
singola richiesta che ne ha bisogno. Una prova è monouso e scade dopo
`StrongAuthenticationOptions.CompletionLifetime`, 1 minuto per impostazione
predefinita: leggi `expiresAt`. Due prove in una richiesta rispondono 400
`Authentication.InvalidInput`.

Una prova con password soddisfa solo un requisito **Primary**. Quando l'endpoint
richiede MultiFactor, la ripetizione con una prova con password risponde di nuovo
401, e l'app deve usare una passkey, TOTP o una chiave del dispositivo.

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
   [la challenge](/tasselli-dotnet/0.41.0/en/action-confirmation#the-challenge)):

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
significa ripartire dal passo 1. Vedi [conferma un'azione sensibile](/tasselli-dotnet/0.41.0/en/action-confirmation)
per ogni codice.

## Usa una chiave del dispositivo come fattore

Definita nella RFC 0006. Una **chiave del dispositivo** è una coppia di chiavi P-256
che l'app crea nel Secure Enclave di iOS o nell'Android Keystore, che la piattaforma
rilascia solo dopo un controllo biometrico e che l'app registra sull'account come
fattore con il nome di metodo `deviceKey`. Tasselli verifica una firma di quella
chiave, quindi il fattore è un fattore vero: una firma verificata emette la stessa
prova monouso di un codice TOTP, a livello MultiFactor, e `X-Tasselli-Step-Up`,
`RequireTasselliAssurance` e i ticket di conferma di azione funzionano senza
modifiche.

Usala quando l'app tiene già la sessione dietro Face ID, Touch ID o il prompt di
Android e lo stesso gesto deve confermare un passaggio sensibile ("conferma
l'esportazione con Face ID"). Rispetto a una passkey, alla registrazione non mostra
nessun foglio di sistema e prova questo dispositivo, non il titolare dell'account
ovunque la passkey si sia sincronizzata.

- È MultiFactor, mai PhishingResistant.
- Conta solo sul client nativo da cui è stata registrata (il client proprietario),
  e su un browser solo tramite
  [un'approvazione nell'app](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app),
  quando l'host la registra.
- Non è mai un accesso a sé stante. Al login può essere solo un secondo fattore,
  dopo la password.
- Tasselli non richiede nessun SDK sul dispositivo. Le chiamate sono JSON su HTTPS
  con l'header di binding, e il lavoro di piattaforma è una generazione di chiave e
  una firma.

### Configura l'host

```csharp
builder.Services.AddStrongAuthentication(options =>
{
    // ...
    options.Methods |= StrongAuthenticationMethods.DeviceKey;
});
builder.Services.AddTasselliIdentity(options =>
{
    options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey;
    options.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
    // Needed with Mfa.Required or RequiredRoles: start fails otherwise.
    options.AllowRecoveryFactorReplacement = true;
});
builder.Services.AddTasselliDeviceKeys(options =>
{
    options.Clients = ["ios", "android"]; // native client ids, at least one
    options.MaximumPerSubject = 5;
    // options.AllowLoginSecondFactor = true;                       // off by default
    // options.Attestation = DeviceKeyAttestationMode.Optional;     // None by default
});
```

Quando `AddTasselliDeviceKeys` è registrato, `MapTasselliIdentity` mappa le quattro
route di registrazione e verifica rafforzata e `MapTasselliLogin` mappa le due route
di login native. Le route di login rispondono a una chiave solo come
[descritto sotto](/tasselli-dotnet/0.41.0/en/native-app#sign-in-on-this-device).

| Opzione | Predefinito | Significato |
| --- | --- | --- |
| `Clients` | nessuno | Da 1 a 20 id di client nativi di `SessionHttpOptions.NativeClients`, ciascuno di 1-128 caratteri `[A-Za-z0-9._-]` (l'id è una riga del messaggio firmato) |
| `MaximumPerSubject` | 5 | Da 1 a 20 chiavi per account, su tutti i client |
| `AllowLoginSecondFactor` | false | Permette a un login con password che nomina una chiave di richiederla come secondo fattore |
| `Attestation` | `None` | `None`, `Optional` o `Required`; vedi [attestazione](/tasselli-dotnet/0.41.0/en/native-app#add-attestation-optional) |
| `MaximumAttestationBytes` | 16 KB | Da 1 KB a 64 KB di evidenza di attestazione |
| `EnrollmentLimit` | 10 all'ora | Inizi di registrazione per soggetto; richiede un `IAuthenticationAttemptLimiter`, che lo store delle password registra |

L'avvio fallisce quando `DeviceKey` è in `StrongAuthenticationOptions.Methods` senza
`AddTasselliDeviceKeys` o al contrario, quando un client elencato non è un client
nativo, quando una modalità di attestazione diversa da `None` non ha un
`IDeviceKeyAttestationVerifier`, quando non c'è nessun
`IAuthenticationAttemptLimiter` registrato o quando un valore è fuori dai limiti.
`DeviceKey` in `StepUpMethods` richiede che sia anche in `Methods`.

Aggiungere `DeviceKey` a `Mfa.AllowedFactors` permette a chi non ha ancora nessun
fattore di registrare una chiave da una sessione fresca con password. Senza, quella
prima registrazione risponde 403 `Authentication.MethodUnavailable`. Fa anche contare
la chiave ai fini della conformità MFA sul client proprietario. La registrazione di
bootstrap richiede il valutatore delle policy di identità che registra
`AddTasselliIdentity`: un host che ne è privo risponde 403
`Authentication.MethodUnavailable` anche lì.

Le chiavi stanno nel payload protetto dell'account con gli altri fattori, quindi non
c'è nessuna tabella nuova. `authentication_accounts` acquisisce una colonna di
riepilogo `DeviceKeyCount`, annullabile: genera una migrazione con i tuoi strumenti.
Una riga senza valore risulta con zero chiavi, e il backfill dei
riepiloghi dei fattori riempie la colonna.

### Sappi dove conta una chiave

| Decisione | Conta |
| --- | --- |
| Gestione dei fattori (registrare, rinominare, rimuovere, codici di recupero, controllo di bootstrap) | Su ogni client |
| Livello della verifica rafforzata, `stepUp.methods`, i metodi di una sfida di azione | Sulle sessioni del client proprietario |
| Secondo fattore al login | Sul client proprietario, come miglioria o come requisito |
| Conformità MFA (globale, ruoli, tenant) | Sul client proprietario, e solo quando `AllowedFactors` include `DeviceKey` |
| Viste di directory e `ReadFactorSummariesAsync` | Mai: riportano `DeviceKeyCount` e non hanno un client |

La gestione conta ovunque perché chi ruba una password non possa registrare un TOTP
sul web con una sessione Primary fresca e poi verificare ovunque. La verifica
rafforzata conta solo sul client proprietario perché una sessione web non può usare
la chiave: la chiave non alza a MultiFactor la verifica rafforzata web di quella
persona. L'unica
eccezione è [un'approvazione nell'app](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app),
disattivata finché l'host non la registra e gli `AllowedFactors` del soggetto non
includono sia `DeviceKey` sia `DeviceKeyApproval`. Alza il livello di verifica
rafforzata di un browser solo con MFA richiesta.

Il client di una sessione lo sceglie chi chiama: chi conosce la password può aprire
una sessione come un altro client elencato, o come browser, dove la chiave non
conta. Quindi la chiave alza solo due cose: gli endpoint e le azioni che dichiarano
MultiFactor in modo esplicito (`RequireTasselliAssurance`, l'`Assurance` di
un'azione), che nessuna scelta di client abbassa, e le sessioni del proprio client.
Dichiara MultiFactor in modo esplicito sugli endpoint sensibili invece di affidarti
al livello di verifica rafforzata che implicano i fattori registrati.

### Leggi il messaggio firmato

Ogni route di avvio restituisce `message`, il base64url senza padding dei byte da
firmare. Il messaggio è ASCII, un `nome:valore` per riga, ogni riga termina con LF
(0x0A), nove righe in quest'ordine, senza spazi e senza ritorno a capo:

| Riga | Valore |
| --- | --- |
| 1 | `tasselli-device-key/1`, la stringa di separazione di dominio e la versione |
| 2 | `purpose:` poi `enroll`, `step-up`, `action` o `login` |
| 3 | `client:` l'id del client nativo proprietario |
| 4 | `key:` l'id della chiave, oppure `-` per `enroll` |
| 5 | `binding:` 64 caratteri esadecimali minuscoli, un hash del binding di sessione che il client non vede mai |
| 6 | `challenge:` l'id della sfida, 43 caratteri base64url |
| 7 | `expires:` la scadenza, UTC, `yyyy-MM-ddTHH:mm:ssZ` |
| 8 | `action:` il nome dell'azione per `action`, altrimenti `-` |
| 9 | `confirmation:` l'id di 22 caratteri della sfida di azione per `action`, altrimenti `-` |

Un messaggio `action`, 310 byte:

```text
tasselli-device-key/1
purpose:action
client:ios
key:QgYThLcNFDazubfCXnW3g8Id28fdxm-X9QZ5AukPCbQ
binding:fad93029fa073c363a538979d4562e90edf3560d061f217ec21572f93897700d
challenge:Q2hhbGxlbmdlLWlkLWV4YW1wbGUtMDEyMzQ1Njc4OTA
expires:2026-12-13T10:05:00Z
action:project.delete
confirmation:q3J0Q2xkYm9yZ2l4aWV6Yw
```

Prima di firmare, l'app controlla che la riga 1 sia `tasselli-device-key/1`, la
riga 2 sia lo scopo che ha chiesto, la riga 3 sia il proprio id di client, la riga 4
sia il proprio id di chiave (tranne che per `enroll`) e, per `action`, la riga 8
sia l'azione del 403 a cui sta rispondendo. Poi firma i byte esattamente come
decodificati. Non dovrebbe rifiutare in base a `expires`, perché gli orologi dei
dispositivi si spostano: la scadenza la fa rispettare il server. Un'app che firma
solo messaggi che superano questi controlli non trasforma mai la propria chiave in
un oracolo di firma per altro.

Le codifiche sono rigorose, così una chiave ha un solo id e una firma ha una sola
forma di byte accettata:

- **Algoritmo.** ECDSA su P-256 con SHA-256 sui byte del messaggio (ES256). Calcola
  l'hash il dispositivo; non farlo prima.
- **Firma.** ASN.1 DER, `SEQUENCE { INTEGER r, INTEGER s }`, da 8 a 72 byte, in
  base64url senza padding. La restituiscono sia `SecKeyCreateSignature` di iOS con
  `.ecdsaSignatureMessageX962SHA256` sia `Signature` di Android con
  `SHA256withECDSA`. Una coppia grezza `r || s` è rifiutata con 400
  `Authentication.InvalidProof`. Tasselli accetta sia `s` sia `n - s`.
- **Chiave pubblica.** DER SubjectPublicKeyInfo, esattamente 91 byte, in base64url
  senza padding: l'intestazione fissa di 26 byte
  `3059301306072a8648ce3d020106082a8648ce3d030107034200`, poi `04`, `X` e `Y`.
  La restituisce `PublicKey.encoded` di Android. iOS restituisce da
  `SecKeyCopyExternalRepresentation` il punto di 65 byte (`04 || X || Y`), quindi
  l'app antepone l'intestazione. Un punto compresso, altri parametri o un'altra
  curva rispondono 400 `Authentication.InvalidInput`.
- **Id della chiave.** Lo SHA-256 in base64url senza padding di quei 91 byte, 43
  caratteri. Lo calcola Tasselli alla registrazione e lo restituisce come `keyId`;
  il client non lo invia in quel momento. È anche l'id del fattore in
  `GET /auth/identity/factors`.

### Crea la chiave e registrala

Registra da una sessione aperta di un client elencato, per esempio nella schermata
in cui la persona attiva lo sblocco biometrico. La sequenza ha quattro passi:

1. `POST /auth/identity/factors/device-keys/enrollment` con `{ "name": "iPhone" }`
   (da 1 a 80 caratteri, e facoltativamente `replaces`, vedi
   [sostituisci una chiave](/tasselli-dotnet/0.41.0/en/native-app#replace-a-key-and-recover)). La risposta
   è `{ "challengeId", "message", "expiresAt" }`; la sfida dura 5 minuti per
   impostazione predefinita (`EnrollmentLifetime`).
2. Crea la coppia di chiavi nell'hardware e controlla il messaggio.
3. Firma il messaggio con la chiave nuova. Il prompt biometrico compare una volta.
4. `POST /auth/identity/factors/device-keys/enrollment/complete` con
   `{ "challengeId", "publicKey", "signature", "attestation"? }`.

La risposta del completamento è la solita risposta di registrazione più `keyId`, e
`recoveryCodes` quando sono stati emessi dei codici. Quando la registrazione alza la
sessione, porta token nuovi e un nuovo binding che l'app salva, esattamente come per
TOTP e passkey (vedi [accogli un nuovo utente](/tasselli-dotnet/0.41.0/en/native-app#onboard-a-new-user)).

**Autenticazione.** L'avvio richiede un'autenticazione fresca, entro
`StepUpMaximumAge`. Quando l'account ha già un fattore, richiede una prova
MultiFactor in `X-Tasselli-Step-Up` all'avvio, come la registrazione di una passkey.
Un soggetto senza nessun fattore registra con una sessione Primary fresca quando
`DeviceKey` è nei suoi `AllowedFactors`. Le route richiedono una sessione di un
client elencato: una sessione browser o un altro client rispondono 403
`Authentication.MethodUnavailable` prima che il corpo venga letto.

#### iOS

La chiave sta nel Secure Enclave e richiede un riconoscimento biometrico per ogni
firma. `.biometryCurrentSet` invalida la chiave quando cambiano le impronte o i
volti registrati, di proposito.

```swift
import Foundation
import LocalAuthentication
import Security

enum DeviceKeyError: Error {
    case missing
    case unexpectedMessage
    case system(String)
}

struct DeviceKey {
    // The SubjectPublicKeyInfo header of an uncompressed P-256 point.
    static let spkiHeader = Data(
        hex: "3059301306072a8648ce3d020106082a8648ce3d030107034200"
    )
    static let tag = Data("com.example.app.device-key".utf8)

    static func create() throws -> SecKey {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &error
        ) else { throw DeviceKeyError.system("\(error!.takeRetainedValue())") }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: access,
            ],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error)
        else { throw DeviceKeyError.system("\(error!.takeRetainedValue())") }
        return key
    }

    // The biometric prompt shows reason when the key signs.
    static func load(reason: String) throws -> SecKey {
        let context = LAContext()
        context.localizedReason = reason
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
            kSecUseAuthenticationContext as String: context,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess
        else { throw DeviceKeyError.missing }
        return item as! SecKey
    }

    static func publicKey(of key: SecKey) throws -> String {
        guard let publicKey = SecKeyCopyPublicKey(key)
        else { throw DeviceKeyError.system("no public key") }
        var error: Unmanaged<CFError>?
        guard let point = SecKeyCopyExternalRepresentation(publicKey, &error) as Data?
        else { throw DeviceKeyError.system("\(error!.takeRetainedValue())") }
        return (spkiHeader + point).base64URL
    }

    // message is the "message" member of a begin answer.
    static func sign(_ message: String, with key: SecKey) throws -> String {
        let bytes = Data(base64URL: message)!
        var error: Unmanaged<CFError>?
        guard let der = SecKeyCreateSignature(
            key,
            .ecdsaSignatureMessageX962SHA256,
            bytes as CFData,
            &error
        ) as Data? else { throw DeviceKeyError.system("\(error!.takeRetainedValue())") }
        return der.base64URL
    }

    // Lines 1 to 4 and, for an action, line 8.
    static func check(
        _ message: String,
        purpose: String,
        client: String,
        keyId: String?,
        action: String? = nil
    ) throws {
        let lines = String(decoding: Data(base64URL: message)!, as: UTF8.self)
            .split(separator: "\n", omittingEmptySubsequences: false)
        guard lines.count == 10, // nine lines and the empty rest after the last LF
              lines[0] == "tasselli-device-key/1",
              lines[1] == "purpose:\(purpose)",
              lines[2] == "client:\(client)",
              lines[3] == "key:\(keyId ?? "-")",
              lines[7] == "action:\(action ?? "-")"
        else { throw DeviceKeyError.unexpectedMessage }
    }
}

extension Data {
    var base64URL: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    init?(base64URL text: String) {
        var value = text
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while value.count % 4 != 0 { value += "=" }
        self.init(base64Encoded: value)
    }

    init(hex: String) {
        self.init(
            stride(from: 0, to: hex.count, by: 2).map {
                let start = hex.index(hex.startIndex, offsetBy: $0)
                return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
            }
        )
    }
}
```

Registra con questo codice. `api.post` rappresenta il tuo helper HTTP che invia
l'header di binding e restituisce `value` della busta:

```swift
func enrollDeviceKey(name: String, client: String) async throws -> String {
    let begin = try await api.post(
        "/auth/identity/factors/device-keys/enrollment", ["name": name]
    )
    let message = begin["message"] as! String
    try DeviceKey.check(message, purpose: "enroll", client: client, keyId: nil)

    let key = try DeviceKey.create()
    let done = try await api.post(
        "/auth/identity/factors/device-keys/enrollment/complete",
        [
            "challengeId": begin["challengeId"] as! String,
            "publicKey": try DeviceKey.publicKey(of: key),
            "signature": try DeviceKey.sign(message, with: key), // one biometric prompt
        ]
    )
    // Store the new tokens and binding when the answer carries them, and show
    // recoveryCodes once when it has them.
    return done["keyId"] as! String
}
```

Salva il `keyId` restituito accanto al refresh token: l'app lo nomina in ogni
chiamata successiva. Se la registrazione fallisce dopo `create()`, elimina la chiave
con `SecItemDelete` così un nuovo tentativo parte pulito.

#### Android

La chiave sta nel Keystore, nello StrongBox quando il dispositivo lo ha, e ogni uso
richiede una biometria forte. `setInvalidatedByBiometricEnrollment(true)` invalida
la chiave quando si aggiunge un'impronta o un volto.

```kotlin
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

object DeviceKey {
    private const val ALIAS = "com.example.app.device-key"
    private val base64Url = Base64.getUrlEncoder().withoutPadding()
    private val base64UrlDecoder = Base64.getUrlDecoder()

    fun create(): String {
        fun generate(strongBox: Boolean): java.security.PublicKey {
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setIsStrongBoxBacked(strongBox)
                .build()
            val generator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
            )
            generator.initialize(spec)
            return generator.generateKeyPair().public
        }
        val publicKey = try {
            generate(strongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            generate(strongBox = false)
        }
        // PublicKey.encoded is the SubjectPublicKeyInfo DER of 91 bytes.
        return base64Url.encodeToString(publicKey.encoded)
    }

    // Lines 1 to 4 and, for an action, line 8.
    fun check(message: String, purpose: String, client: String, keyId: String?, action: String? = null) {
        val lines = String(base64UrlDecoder.decode(message), Charsets.US_ASCII).split("\n")
        require(
            lines.size == 10 && // nine lines and the empty rest after the last LF
                lines[0] == "tasselli-device-key/1" &&
                lines[1] == "purpose:$purpose" &&
                lines[2] == "client:$client" &&
                lines[3] == "key:${keyId ?: "-"}" &&
                lines[7] == "action:${action ?: "-"}"
        ) { "Unexpected device key message" }
    }

    // One biometric prompt; the signature is DER, which is what Tasselli wants.
    suspend fun sign(activity: FragmentActivity, message: String, title: String): String {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = store.getKey(ALIAS, null) as PrivateKey
        val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        val signed = suspendCancellableCoroutine<ByteArray> { continuation ->
            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        try {
                            val bound = result.cryptoObject!!.signature!!
                            bound.update(base64UrlDecoder.decode(message))
                            continuation.resume(bound.sign())
                        } catch (error: Exception) {
                            continuation.resumeWithException(error)
                        }
                    }

                    override fun onAuthenticationError(code: Int, text: CharSequence) {
                        continuation.resumeWithException(IllegalStateException(text.toString()))
                    }
                }
            )
            prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
        }
        return base64Url.encodeToString(signed)
    }
}
```

Registra con questo codice. `api.post` è il tuo helper HTTP che invia l'header di
binding e restituisce come mappa il `value` della busta:

```kotlin
suspend fun enrollDeviceKey(activity: FragmentActivity, name: String, client: String): String {
    val begin = api.post("/auth/identity/factors/device-keys/enrollment", mapOf("name" to name))
    val message = begin["message"] as String
    DeviceKey.check(message, purpose = "enroll", client = client, keyId = null)

    val publicKey = DeviceKey.create()
    val done = api.post(
        "/auth/identity/factors/device-keys/enrollment/complete",
        mapOf(
            "challengeId" to begin["challengeId"],
            "publicKey" to publicKey,
            "signature" to DeviceKey.sign(activity, message, "Turn on biometric unlock"),
        )
    )
    // Store the new tokens and binding when the answer carries them, and show
    // recoveryCodes once when it has them.
    return done["keyId"] as String
}
```

Salva il `keyId` restituito. Se la registrazione fallisce dopo `create()`, elimina
l'alias con `KeyStore.deleteEntry` così un nuovo tentativo parte pulito.
`AUTH_BIOMETRIC_STRONG` con un timeout di 0 e un `CryptoObject` è ciò che fa
richiedere a ogni firma il proprio prompt. `setUserAuthenticationParameters` richiede
l'API 30; prima, usa `setUserAuthenticationValidityDurationSeconds(-1)`. Dopo che la
persona cambia la biometria, `initSign` lancia `KeyPermanentlyInvalidatedException`
(su iOS falliscono il caricamento o la firma): trattala come una chiave persa e
registrane una nuova.

### Firma per una verifica rafforzata o per confermare un'azione

Due chiamate danno una prova, con o senza un'azione:

1. `POST /auth/identity/step-up/device-key` con `{ "keyId", "actionChallengeId"? }`
   risponde `{ "challengeId", "message", "expiresAt" }`. La sfida dura
   `VerificationLifetime`, 3 minuti per impostazione predefinita. Richiede una
   sessione del client proprietario e un `keyId` di quel client; qualsiasi altro id
   risponde 403 `Authentication.MethodUnavailable`.
2. Controlla il messaggio, firmalo (il prompt biometrico mostra l'azione e la risorsa
   della sfida 403), poi `POST /auth/identity/step-up/device-key/complete` con
   `{ "challengeId", "signature" }`. La risposta è
   `{ "proof", "assurance": "multiFactor", "expiresAt" }`, come gli altri
   completamenti di verifica rafforzata.

**Verifica rafforzata senza un'azione.** Ometti `actionChallengeId`. Invia la prova
in `X-Tasselli-Step-Up` nella richiesta che richiede MultiFactor.

**Conferma di un'azione.** La sfida 403 di
[conferma un'azione](/tasselli-dotnet/0.41.0/en/native-app#confirm-an-action) elenca `deviceKey` in
`methods` quando il client della sessione possiede una chiave. Invia il
`challengeId` della sfida come `actionChallengeId`, controlla che la riga 8 del
messaggio sia l'`action` della sfida, firma e invia la prova a
`POST /action-confirmations/verify` in `X-Tasselli-Step-Up`:

```swift
func proveAction(challenge: [String: Any], keyId: String, client: String) async throws -> String {
    let actionId = challenge["challengeId"] as! String
    let action = challenge["action"] as! String
    let begin = try await api.post(
        "/auth/identity/step-up/device-key",
        ["keyId": keyId, "actionChallengeId": actionId]
    )
    let message = begin["message"] as! String
    try DeviceKey.check(message, purpose: "action", client: client, keyId: keyId, action: action)
    let key = try DeviceKey.load(reason: "Confirm \(action)")
    let done = try await api.post(
        "/auth/identity/step-up/device-key/complete",
        [
            "challengeId": begin["challengeId"] as! String,
            "signature": try DeviceKey.sign(message, with: key),
        ]
    )
    return done["proof"] as! String
}
```

```kotlin
suspend fun proveAction(
    activity: FragmentActivity, challenge: Map<String, Any?>, keyId: String, client: String
): String {
    val actionId = challenge["challengeId"] as String
    val action = challenge["action"] as String
    val begin = api.post(
        "/auth/identity/step-up/device-key",
        mapOf("keyId" to keyId, "actionChallengeId" to actionId)
    )
    val message = begin["message"] as String
    DeviceKey.check(message, purpose = "action", client = client, keyId = keyId, action = action)
    val done = api.post(
        "/auth/identity/step-up/device-key/complete",
        mapOf(
            "challengeId" to begin["challengeId"],
            "signature" to DeviceKey.sign(activity, message, "Confirm $action"),
        )
    )
    return done["proof"] as String
}
```

Una prova di azione è legata alla sua sfida: `POST /action-confirmations/verify`
la accetta solo per quel `challengeId`, e ogni altro riscatto (il wrapper di
garanzia, `/elevate` con lo store EF, un riporto di registrazione, l'MFA del tenant)
risponde 400 `Authentication.InvalidProof` senza consumarla. Vale anche l'inverso:
la verifica rifiuta una prova con chiave del dispositivo che non è stata firmata
per la sua sfida, così una firma per un'azione non si può spendere su un'altra. Il
messaggio nomina l'azione e la sua sfida, non la risorsa né il payload, che restano
legati dai digest della sfida di azione. Una finestra di elevazione aperta con una
prova con chiave del dispositivo non legata soddisfa comunque un'azione la cui
policy imposta `AllowElevation`, come qualsiasi finestra. Un host che vuole un gesto
nuovo per ogni azione lascia `AllowElevation` spento.

Un avvio con un `actionChallengeId` sconosciuto, di un altro soggetto o di un'altra
sessione, scaduto o già verificato risponde 409
`Authentication.ActionChallengeExpired`; se la conferma di azione non è registrata
risponde 400 `Authentication.InvalidInput`.

Una firma che fallisce, o un messaggio che non è quello emesso, risponde 400
`Authentication.InvalidProof` e consuma uno dei tentativi della sfida
(`MaximumAttempts`). Una sfida usata, scaduta o avviata per un'altra sessione, un
altro client o un altro scopo risponde con lo stesso codice.

### Accedi su questo dispositivo

È spento se `AllowLoginSecondFactor` non è attivo, salvo dove una chiave è
richiesta (sotto). Aggiungi l'id della chiave al login con password:

```http
POST /auth/identity/login/native/password
X-Session-Binding: <binding>
Content-Type: application/json

{ "login": "carol@example.com", "password": "...", "requestId": "<requestId>", "deviceKey": "<keyId>" }
```

Tasselli legge `deviceKey` solo dopo che la password è stata verificata, e la cerca
solo tra le chiavi del client di questo login. Se il soggetto la possiede, la
risposta è `secondFactorRequired` con `deviceKey` per primo in `methods` (e gli altri
fattori del soggetto dopo), anche per un soggetto senza nessun altro fattore. Se la
chiave è sconosciuta, appartiene a un altro client o il membro manca, viene ignorata
e il login prosegue esattamente come senza, quindi il membro non serve a sondare le
chiavi.

Prosegui come per gli altri secondi fattori:

| Passo | Chiamata | Corpo |
| --- | --- | --- |
| Avvio | `POST /auth/identity/login/native/second-factor/device-key` | `{continuation, keyId}`; risponde `{challengeId, message, expiresAt}` |
| Completamento | `POST .../second-factor/device-key/complete` | `{continuation, challengeId, signature, requestId, loginInformation?}`; risponde con la risposta di login |

Lo scopo del messaggio è `login` e la sua riga di binding è quella della
continuazione. Le route esistono solo sul profilo nativo. Valgono i limiti di
tentativi degli altri secondi fattori (`SecondFactorPairLimit`,
`SecondFactorSubjectLimits`), e la policy di accesso è valutata al passo del fattore
come per TOTP. La sessione ottiene MultiFactor e `SessionAuthentication.Method` è
`DeviceKey`. Una chiave del dispositivo non offre né emette mai un fattore
ricordato: `rememberFactor` nel completamento risponde 400
`Authentication.InvalidInput`.

Con la sola `AllowLoginSecondFactor`, una chiave migliora un login e non lo rende
mai più severo. Un dispositivo che non possiede o non nomina la chiave accede come
prima: Primary per un soggetto senza altri fattori, cosa che una password rubata già
permetteva.

**Quando la chiave è richiesta.** Se l'MFA è richiesta per il soggetto (regola
globale o di ruolo al login, regola di tenant all'ingresso nel tenant, o una regola di
accesso con `RequireMultiFactor`) e `AllowedFactors` conta le chiavi del dispositivo,
la chiave può essere l'unico fattore ammesso del soggetto. Allora, sul client
proprietario, il login risponde `secondFactorRequired` con `deviceKey` (e `recovery`
quando l'host ammette le sessioni di recupero) che il corpo nomini o no una chiave,
e qualunque cosa dica `AllowLoginSecondFactor`. Il dispositivo deve firmare, oppure
usare un codice di recupero. Un secondo dispositivo dello stesso client senza chiave
ha bisogno di un codice di recupero o di un altro fattore. Un fattore ricordato TOTP
o passkey non sostituisce mai la chiave: un fattore ricordato conta solo quando il
suo tipo è tra gli `AllowedFactors` del soggetto, altrimenti il login è registrato
come `Authentication.RememberedFactorRejected` con il motivo `policy`.

Un soggetto bloccato il cui unico fattore è una chiave di questo client viene
informato del blocco solo dopo che la chiave ha firmato, come qualsiasi soggetto con
un fattore. Su un altro client la chiave non conta, quindi il soggetto viene
informato subito. Lo stesso vale su un browser, a meno che il login del browser
offra al soggetto
[un'approvazione](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app).

### Lascia che un altro client dica dov'è la chiave

Con l'MFA richiesta, un soggetto il cui unico fattore ammesso è una chiave del
dispositivo, su un client che non la possiede, non ha un fattore da dare lì e non
può registrarne uno (la gestione richiede MultiFactor, che quel client non può
raggiungere). Ottiene ciò che ottiene oggi un account senza fattori, una sessione
con restrizione SetupRequired o 403 `Authentication.MfaSetupRequired`, con un
membro in più, `factorElsewhere: true`:

- nell'`error` di una busta, da login, verifica rafforzata, filtro di azione,
  ingresso nel tenant e avvio di un'impersonificazione;
- nel corpo piatto della route `/login` di sessione, accanto a `code` e `traceId`;
- in `/state` come `mfa.factorElsewhere`, scritto solo quando è vero, accanto a
  `setupRequired`.

Il membro è scritto solo per questo caso e non nomina nessun client, dispositivo o
chiave. Su un browser, un soggetto la cui policy consente
[l'approvazione](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app) non riceve
il membro: lì il fattore è utilizzabile. Il membro è un booleano sull'account di chi chiama. Leggilo per dire "completa questo
nell'app" invece di offrire una registrazione che non può riuscire. La risposta
`MfaSetupRequired` del filtro di azione lo porta anche quando l'MFA non è richiesta:
una chiave conta per la gestione su ogni client, quindi registrare un secondo fattore
altrove è un vicolo cieco anche lì.

### Sostituisci una chiave e recupera

La chiave viene invalidata di proposito quando la persona cambia la biometria. L'app
allora chiede un altro fattore, o un codice di recupero, e registra una chiave nuova.

- **Stesso dispositivo, un altro fattore.** Esegui una verifica rafforzata con un TOTP
  o una passkey, oppure usa un codice di recupero di una sessione di recupero, poi
  registra. Invia `replaces` (il vecchio id di chiave, dello stesso client)
  all'avvio per rimuovere la vecchia chiave nello stesso commit in cui si aggiunge la
  nuova. Un id sconosciuto o la chiave di un altro client risponde 400
  `Authentication.InvalidInput`.
- **Codici di recupero.** Con l'MFA richiesta, la prima chiave che diventa l'unico
  fattore ammesso del soggetto emette codici di recupero nello stesso completamento,
  quando l'account non ne ha (`recoveryCodes` nella risposta, mostrati una sola
  volta), con le righe di audit `Authentication.RecoveryRegenerated` e l'evento di
  sicurezza `RecoveryCodesRegenerated`. Un account che ha già dei codici li
  mantiene. Quando le sessioni di recupero o la sostituzione dei fattori sono
  spente, quella prima registrazione risponde 409
  `Authentication.RecoveryUnavailable` e non scrive nulla, e un host che rende
  impossibili quelle opzioni a runtime ottiene la stessa risposta.
- **Sessioni di recupero.** Una sessione con codice di recupero registra la chiave
  sostitutiva come farebbe con un TOTP, registrata come
  `Authentication.RecoveryDeviceKeyEnrolled`. Quando l'avvio nomina `replaces`, il
  commit termina anche ogni altra sessione del soggetto, come fanno le altre
  sostituzioni di recupero (vedi
  [sostituisci un fattore perso](/tasselli-dotnet/0.41.0/en/strong-authentication#replace-a-lost-factor-from-a-recovery-session)).
  Sotto una regola `RequireMultiFactor` della RFC 0002, una sessione con garanzia
  Recovery viene revocata al refresh successivo, come per i soggetti con TOTP:
  registra la chiave sostitutiva da essa prima di allora e accedi di nuovo con la
  chiave.
- **Reset da parte dello staff.** `FactorResetScope.DeviceKeys` vale 8 e `All` vale
  15, quindi un reset attendibile dei fattori rimuove le chiavi insieme agli altri
  fattori.
- **Un telefono perso.** Chi tiene in mano un telefono sbloccato con la biometria
  della persona registrata può firmare. Il codice di audit dedicato e `lastUsedAt`
  mostrano ogni uso. Revoca la chiave da un altro fattore con
  `DELETE /auth/identity/factors/{keyId}`.

`/revoke-all` non tocca nessun fattore, quindi mantiene le chiavi.

### Aggiungi l'attestazione (facoltativa)

L'attestazione è spenta per impostazione predefinita (`Attestation = None`): un
membro `attestation` risponde allora 400 `Authentication.InvalidInput`, così un
client non può credere di essere stato controllato. Senza, il server non distingue
una chiave del Secure Enclave da una chiave software in un client modificato, e la
chiave è un fattore di possesso della stessa forza di un TOTP.

Registra un verificatore e scegli una modalità:

```csharp
builder.Services.AddSingleton<IDeviceKeyAttestationVerifier, MyVerifier>();
builder.Services.AddTasselliDeviceKeys(options =>
{
    options.Clients = ["ios", "android"];
    options.Attestation = DeviceKeyAttestationMode.Optional; // or Required
});
```

- `Optional`: l'evidenza viene verificata quando c'è; senza evidenza la chiave si
  registra senza verdetto.
- `Required`: senza evidenza la risposta è 400 `Authentication.AttestationRejected`.
- In entrambe le modalità un verdetto negativo risponde con lo stesso codice,
  consuma un tentativo ed è registrato come
  `Authentication.DeviceKeyAttestationRejected`; un verificatore che lancia
  un'eccezione, fallisce, supera i 10 secondi o restituisce un verdetto non valido
  risponde 503 `Authentication.AttestationUnavailable`, è registrato come
  `Authentication.DeviceKeyAttestationUnavailable` una volta per ogni richiesta
  fallita e non registra nessuna chiave: il controllo si chiude in modo sicuro.

L'app invia `attestation: { "format", "data" }` nel completamento, con `format` di
1-32 caratteri `[a-z0-9-]` e `data` in base64url senza padding di al massimo
`MaximumAttestationBytes`. Tasselli non ne interpreta nulla: il tuo verificatore
riceve il soggetto, il client, la piattaforma, la chiave pubblica, il messaggio di
registrazione, il formato e i byte dell'evidenza, e restituisce accettato o no con
un verdetto di 1-64 caratteri `[a-z0-9.-]`. L'evidenza deve impegnarsi sul messaggio di
registrazione, e il tuo verificatore deve controllare anche che riguardi `PublicKey`: il
messaggio non contiene la chiave. Il modo cambia con la piattaforma, come si vede sotto.
Il verdetto è salvato sulla chiave e mostrato come
`attestation` in `GET /factors`.

Su Android, chiedi l'attestazione quando generi la chiave, dopo l'avvio, così la
sfida è l'hash del messaggio:

```kotlin
val challenge = java.security.MessageDigest.getInstance("SHA-256")
    .digest(Base64.getUrlDecoder().decode(message))
// Add .setAttestationChallenge(challenge) to the KeyGenParameterSpec.Builder of create(),
// then read the chain after generation:
val chain = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    .getCertificateChain("com.example.app.device-key")
// Send the certificates in an encoding your verifier reads, with format "android-key".
```

Il tuo verificatore confronta la sfida con l'SHA-256 di `Message`, e la chiave pubblica
del primo certificato con `PublicKey`, byte per byte. Senza questo confronto la catena può
descrivere una chiave diversa da quella che si registra.

Key Attestation descrive la chiave registrata stessa: protetta da hardware o
StrongBox, autenticazione dell'utente richiesta, e il pacchetto e il certificato di
firma dell'app.

Su iOS, App Attest attesta una chiave App Attest separata, non una chiave del Secure
Enclave scelta dall'app. Perciò l'app firma il messaggio insieme alla chiave pubblica che
registra, e il verificatore calcola lo stesso hash da `Message` e `PublicKey`. Esistono due
formati: `apple-app-attest`, l'attestazione una tantum di una nuova chiave App Attest su
quell'hash, e `apple-app-assert`, un'asserzione sullo stesso hash di una chiave App Attest
che il tuo verificatore già possiede:

```swift
import CryptoKit
import DeviceCheck

// publicKey: the 91 bytes the completion sends as "publicKey".
func attest(message: String, publicKey: Data) async throws -> [String: String] {
    let service = DCAppAttestService.shared
    let attestKey = try await service.generateKey()
    let hash = Data(SHA256.hash(data: Data(base64URL: message)! + publicKey))
    let object = try await service.attestKey(attestKey, clientDataHash: hash)
    return ["format": "apple-app-attest", "data": object.base64URL]
}
```

Entrambi provano che un'istanza genuina dell'app su un dispositivo genuino ha inviato
la registrazione di questa chiave, non come è stata creata la chiave del dispositivo.
Tasselli non legge l'evidenza, quindi l'hash è un accordo tra la tua app e il tuo
verificatore. Se le app in uso calcolano l'hash del solo messaggio, per un periodo fai
accettare entrambi al verificatore, con un verdetto diverso per ciascuno. Play Integrity
dà un verdetto sull'app e sul dispositivo, non sulla chiave.

### Gestisci gli errori della chiave del dispositivo

| Situazione | Codice | Stato |
| --- | --- | --- |
| Funzione spenta, sessione browser, client non elencato, chiave sconosciuta, `DeviceKey` assente da `AllowedFactors` al bootstrap | `Authentication.MethodUnavailable` | 403 |
| Corpo, chiave o codifica malformati, `replaces` errato, un `attestation` con `Attestation = None` | `Authentication.InvalidInput` | 400 |
| Sfida errata, scaduta, estranea o usata, firma errata, prova non legata inviata a una verifica, prova legata inviata altrove | `Authentication.InvalidProof` | 400 |
| Troppe chiavi, stessa chiave già registrata | `Authentication.FactorLimit`, `Authentication.FactorAlreadyExists` | 409 |
| Sessione non fresca o troppo debole alla registrazione | `Authentication.ReauthenticationRequired`, `Authentication.StepUpRequired` | 401 |
| Limite di registrazione | `Authentication.AttemptsExceeded` | 429 |
| Prima chiave con MFA richiesta e sessioni di recupero o sostituzione spente | `Authentication.RecoveryUnavailable` | 409 |
| Sfida di azione sconosciuta, estranea, scaduta o già verificata all'avvio della verifica rafforzata | `Authentication.ActionChallengeExpired` | 409 |
| Attestazione mancante con `Required`, o rifiutata | `Authentication.AttestationRejected` | 400 |
| Verificatore di attestazione fallito o scaduto | `Authentication.AttestationUnavailable` | 503 |

I corpi sono al massimo di 4 KB, oppure 4 KB più la lunghezza base64url di
`MaximumAttestationBytes` nel completamento della registrazione. Tutte e quattro le
route hanno le convenzioni delle vicine passkey: lo schema di sessione, l'header di
binding, `Cache-Control: no-store`, impersonificazione rifiutata, e sessioni con
restrizioni ammesse dagli stessi tipi (`RepairKinds` per la registrazione,
`SetupKinds` per la verifica rafforzata).

### Leggi che cosa registra il server

Ogni uso è visibile senza un id di chiave nei log o nelle metriche:

- Le righe di audit sono `Authentication.DeviceKeyEnrolled` (oppure
  `Authentication.RecoveryDeviceKeyEnrolled` in una sostituzione di recupero),
  `Authentication.DeviceKeyVerified` per una verifica rafforzata, una conferma di
  azione o un login, `Authentication.DeviceKeyAttestationRejected`,
  `Authentication.DeviceKeyAttestationUnavailable`,
  `Authentication.FactorRemoved` e `Authentication.FactorRenamed`. Una firma che
  fallisce è `Authentication.VerificationRejected`.
- I segnali sono `tasselli.device-key.signature`, `tasselli.device-key.foreign`,
  `tasselli.device-key.attestation` e `tasselli.device-key.attestation-unavailable`,
  e i contatori sono
  `tasselli.device_key.enrollments` e `tasselli.device_key.verifications`. Le guide
  al [rilevamento delle intrusioni](/tasselli-dotnet/0.41.0/en/intrusion-detection#device-key-signals) e
  all'[osservabilità](/tasselli-dotnet/0.41.0/en/observability#device-key-counters) li elencano.
- `GET /auth/identity/factors` elenca una chiave come `method: "deviceKey"` con
  `id`, `name`, `createdAt`, `lastUsedAt`, e i membri aggiuntivi `clientId` e
  `attestation` (il verdetto, null quando non c'è). `PATCH` e `DELETE
  /auth/identity/factors/{id}` accettano l'id di una chiave con le loro regole
  consuete.

### Conosci i limiti di una chiave del dispositivo

- Una chiave del dispositivo non è una passkey: nessun accesso con la sola chiave e
  nessun livello PhishingResistant.
- Conta solo sul client proprietario per verifica rafforzata, azioni, login e
  conformità, e su un browser solo tramite
  [un'approvazione](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app) che
  l'host registra e la policy del soggetto consente. Una chiave di un client che
  l'opzione non elenca più non conta da nessuna parte.
- Una sessione browser non vede mai `deviceKey` in una sfida, in una risposta di
  login o in `stepUp.methods`.
- Senza attestazione, il server non vede le impostazioni hardware o biometriche
  della chiave.
- Il Kit non serve le chiavi del dispositivo. Il suo pannello di sicurezza elenca una
  chiave con il suo nome, per esempio "iPhone", e non legge ancora
  `mfa.factorElsewhere`.

## Approva una richiesta del browser dall'app

Definita nella RFC 0011. Una persona il cui fattore è una chiave del dispositivo può
completare dall'app che possiede la chiave un accesso, una verifica rafforzata, una
conferma di azione o una modifica dell'account avviati nel browser. Il browser mostra
un codice QR e un numero di due cifre; l'app scansiona il codice, riceve il numero e
firma un messaggio con la stessa chiave. L'approvazione è MultiFactor, mai
PhishingResistant, e può essere inoltrata in tempo reale da un attaccante: non
presentarla alle persone come resistente al phishing. Il lato host è in
[approva una richiesta del browser con una chiave del dispositivo](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)
e le route del browser sono nelle
[route di identità](/tasselli-dotnet/0.41.0/en/identity-http#device-key-approval-routes).

### Leggi il link

Il codice QR e il link "Apri nell'app" del browser portano la stessa stringa,
`DeviceKeyApprovalOptions.Link`, poi `#`, poi l'id dell'approvazione:

```text
https://app.example.com/approve#Q2hhbGxlbmdlLWlkLWV4YW1wbGUtMDEyMzQ1Njc4OTA
```

- Accetta un link scansionato o ricevuto solo quando inizia con l'esatto `Link`
  per cui l'app è stata compilata seguito da `#`, e il resto è di 43 caratteri
  base64url. Controllare solo `Link` accetterebbe anche un altro percorso che inizia
  allo stesso modo.
- Non mostrare nulla che venga dal link, e non contattare mai un host perché lo nomina
  un codice. Ciò che l'app mostra viene dalla chiamata open, inviata all'host su cui
  la persona ha effettuato l'accesso.
- Perché un tocco sullo stesso dispositivo apra l'app, associa il percorso di `Link`
  all'app con gli Universal Links e gli Android App Links. I file di
  `MapTasselliAppAssociations` non contengono questa voce (vedi
  [servi le associazioni dell'app](/tasselli-dotnet/0.41.0/en/native-app#serve-the-app-associations)), quindi
  la serve il tuo host. Il frammento non arriva mai a un server, quindi alla pagina in
  `Link` basta dire che il codice è per l'app.

### Rispondi

Queste chiamate richiedono una sessione di un client in `DeviceKeyOptions.Clients`
e l'header di binding. Le sessioni con restrizione e di impersonificazione sono
rifiutate. La garanzia propria della sessione non conta: il fattore è la firma.

| Chiamata | Corpo | Risposta |
| --- | --- | --- |
| `POST /auth/identity/device-key-approvals/pending` | `{}` | `{requests: [{approvalId, purpose, requestedAt, expiresAt}]}`; vedi [trova una richiesta senza scansione](/tasselli-dotnet/0.41.0/en/native-app#find-a-request-without-a-scan) |
| `POST /auth/identity/device-key-approvals/open` | `{approvalId}` | `{approvalId, purpose, origin, action, requestedAt, expiresAt, location}` |
| `POST /auth/identity/device-key-approvals/begin` | `{approvalId, keyId, number}` | `{message, expiresAt}` |
| `POST /auth/identity/device-key-approvals/complete` | `{approvalId, signature}` | 204 |
| `POST /auth/identity/device-key-approvals/refuse` | `{approvalId, reason}` | 204; `reason` è `notMe` o `cancelled` |

1. **Open.** La prima sessione che apre un codice è l'unica che può rispondere, e può
   riaprirlo. Mostra `origin`, `requestedAt` e ciò che `purpose` indica. `action` è il
   nome dell'azione della RFC 0001 per `action`, per esempio `project.delete`, ed è
   null negli altri casi; la risposta non nomina nessuna risorsa. `location`
   è dove sembra essere il browser, oppure null; vedi
   [mostra la posizione](/tasselli-dotnet/0.41.0/en/native-app#show-the-location).

   | `purpose` | Che cosa chiede l'app |
   | --- | --- |
   | `sign-in` | Accedere a `origin` |
   | `step-up` | Confermare che sei tu su `origin` |
   | `action` | Approvare `action` su `origin` |
   | `account-change` | Cambiare la password o i metodi di accesso dell'account su `origin`, con uno stile distinto da quello di un accesso |

2. **Chiedi il numero** che mostra il browser, in un campo di testo. Il server non lo
   invia mai all'app. Sono esattamente due cifre: qualsiasi altra cosa risponde 400
   `Authentication.InvalidInput` e non costa un tentativo. Un numero errato risponde
   400 `Authentication.ApprovalMismatch`; richiedilo. L'ultimo errato
   (`MaximumNumberAttempts`, 3 per impostazione predefinita) risponde 409
   `Authentication.ApprovalRefused` e chiude l'approvazione.
3. **Controlla il messaggio**, poi firmalo dietro il prompt biometrico, indicando nel
   prompt lo scopo e l'origine, e chiama complete.
4. **"Non sono stato io"** è un pulsante a sé nella stessa schermata, non una voce di
   menu. Chiama refuse con `notMe`, che funziona prima o dopo il numero. "Annulla" lo
   chiama con `cancelled`.

Il browser scrive la richiesta come `purpose: "accountChange"`; il messaggio, l'elenco
e la risposta di open la chiamano `account-change`.

### Trova una richiesta senza scansione

`pending` elenca le richieste della persona che questa sessione potrebbe aprire adesso,
dalla più recente e al massimo 3. Funziona su ogni host con le approvazioni, anche senza
push. Non apre e non cambia nulla, e non risponde mai il numero, l'origine, l'azione o
la posizione.

- Chiamala ogni volta che l'app torna in primo piano, e ogni 5 secondi finché l'elenco è
  sullo schermo. Un elenco vuoto è `{"requests": []}`.
- Chiama `open` solo quando la persona tocca una richiesta: la prima sessione che la apre
  è l'unica che può rispondere. Non aprirne mai una da solo, nemmeno se è l'unica.
  Il tocco sulla notifica vale come quel tocco quando aspetta una sola richiesta; se sono
  di più, mostra l'elenco.
- Una richiesta finita tra le due chiamate risponde 400 `Authentication.InvalidProof`: di'
  che è terminata.
- Chiedi il numero come dopo una scansione. È ciò che impedisce a una persona di
  approvare una richiesta avviata da qualcun altro, quindi dille di scrivere solo un
  numero che vede sul proprio schermo.

### Sveglia il telefono

Su un host con [il push](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval) l'app
consegna all'host un handle, e da quel momento una richiesta sveglia il telefono:

| Chiamata | Corpo | Risposta |
| --- | --- | --- |
| `POST /auth/identity/device-key-approvals/push` | `{keyId, handle}` | 204; `handle: null` ferma i risvegli |

- `handle` sono 43 caratteri base64url che indicano questo telefono al relay, o al
  servizio che il tuo prodotto usa al suo posto. È un segreto, e non è mai il token di
  Apple o Google. Creane uno per ogni account.
- `keyId` è una chiave di questo client. Invia l'handle dopo la registrazione della
  chiave, di nuovo quando cambia, e `null` quando la persona disattiva le notifiche. Lo
  stesso handle inviato di nuovo non cambia nulla. L'host rimuove un handle che non è più
  valido, quindi invialo di nuovo a ogni avvio dell'app.
- L'handle appartiene alla sessione che lo ha inviato. Un refresh lo mantiene. Un logout,
  una revoca, anche da un altro dispositivo, e la fine della durata della sessione fermano
  i risvegli, quindi invialo di nuovo dopo ogni accesso, anche quando è lo stesso.
- 400 `Authentication.InvalidInput` è un handle di un'altra forma, 403
  `Authentication.MethodUnavailable` una chiave di un altro client, oppure un host la cui
  `IStrongAuthenticationAuthority` non dà `AuthenticationActor.SessionId`. Un host senza push non
  ha questa route: 404.
- Il risveglio non dice nulla della richiesta. Mostra un testo fisso, per esempio "Una
  richiesta è in attesa", e chiama `pending` quando la persona lo apre.
- Può arrivare in ritardo o mai. Il codice QR funziona sempre, quindi tieni la scansione
  nell'app.

### Mostra la posizione

`location` è null se l'host non
[registra una fonte](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key),
e anche quando la ricerca non ha trovato nulla o è fallita:

```json
{
  "country": "IT",
  "region": "Lombardy",
  "city": "Milan",
  "radiusKilometers": 50,
  "latitude": 45.5,
  "longitude": 9.2
}
```

- Ogni campo tranne `country` e `radiusKilometers` può essere null. `latitude` e
  `longitude` arrivano insieme o per niente.
- Scrivi "Posizione approssimativa: vicino a Milano, Lombardia, Italia (entro 50 km)" con
  le parti presenti, e "Posizione non disponibile" per null. Non bloccare mai
  l'approvazione per questo, e non dire mai alla persona che una richiesta è sicura perché
  il luogo sembra giusto: è sbagliata abbastanza spesso.
- Su una mappa disegna un cerchio di `radiusKilometers` attorno al centro. È un'area, mai
  una puntina: il centro è arrotondato a circa 11 km e non è la posizione di nessuno.
  Senza coordinate mostra solo le parole, e non cercare la città per collocarla.
- Un fornitore di mappe vede le coordinate che l'app gli chiede di disegnare, insieme
  all'indirizzo del telefono. Nominalo nella tua informativa sulla privacy, oppure mostra
  solo le parole.
- Non conservare la posizione e non inviarla a strumenti di analisi. Non è nel messaggio
  che la chiave firma.

### Controlla il messaggio di approvazione

`message` è base64url senza padding. I byte sono ASCII, un `nome:valore` per riga,
ogni riga terminata da LF, dodici righe in quest'ordine:

| Riga | Valore | L'app controlla |
| --- | --- | --- |
| 1 | `tasselli-device-key-approval/1` | Uguaglianza esatta |
| 2 | `purpose:` `sign-in`, `step-up`, `action` o `account-change` | Lo scopo della risposta di open |
| 3 | `client:` l'id del client nativo dell'app | Il proprio |
| 4 | `key:` l'id della chiave | Il proprio |
| 5 | `binding:` un hash del binding della sessione dell'app, come nel [messaggio della chiave del dispositivo](/tasselli-dotnet/0.41.0/en/native-app#read-the-signed-message) | Presente |
| 6 | `approval:` l'id dell'approvazione | L'id del link |
| 7 | `expires:` la scadenza, UTC | Presente; la impone il server |
| 8 | `requester:` un hash del binding del browser, che l'app non può calcolare | Presente |
| 9 | `origin:` `DeviceKeyApprovalOptions.Origin` | L'origine che ha mostrato |
| 10 | `number:` le due cifre | Quello che la persona ha digitato |
| 11 | `action:` il nome dell'azione, o `-` | L'azione che ha mostrato, o `-` |
| 12 | `confirmation:` l'id della sfida di azione per `action`, altrimenti `-` | `-` a meno che lo scopo sia `action` |

Rifiuta di firmare tutto ciò che non supera un controllo, e firma esattamente i byte
decodificati. La prima riga è diversa dal `tasselli-device-key/1` degli altri messaggi
della chiave del dispositivo, quindi l'uno non viene mai accettato come l'altro. La
firma ha la codifica del
[messaggio della chiave del dispositivo](/tasselli-dotnet/0.41.0/en/native-app#read-the-signed-message).

### Approva in Swift

`DeviceKey` e `api.post` sono quelli di
[crea la chiave e registrala](/tasselli-dotnet/0.41.0/en/native-app#create-the-key-and-enroll-it), e
`ApiError` o `ApiException` sta per ciò che il tuo helper lancia, con il `code`
della busta. `approvalLink` è il `Link` per cui l'app è stata compilata. `askChoice`
mostra i dettagli, il campo del numero, "Non sono stato io" e "Annulla", e
restituisce che cosa ha fatto la persona. Un numero errato mantiene la stessa
approvazione, quindi l'esempio lo richiede finché il server non la rifiuta.

```swift
func approvalId(from scanned: String) -> String? {
    let prefix = approvalLink + "#"
    guard scanned.hasPrefix(prefix) else { return nil }
    let id = String(scanned.dropFirst(prefix.count))
    let valid = id.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression)
    return valid == nil ? nil : id
}

extension DeviceKey {
    static func checkApproval(
        _ message: String, purpose: String, client: String, keyId: String,
        approvalId: String, origin: String, number: String, action: String?
    ) throws {
        let lines = String(decoding: Data(base64URL: message)!, as: UTF8.self)
            .split(separator: "\n", omittingEmptySubsequences: false)
        guard lines.count == 13, // twelve lines and the empty rest after the last LF
              lines[0] == "tasselli-device-key-approval/1",
              lines[1] == "purpose:\(purpose)",
              lines[2] == "client:\(client)",
              lines[3] == "key:\(keyId)",
              lines[4].hasPrefix("binding:"),
              lines[5] == "approval:\(approvalId)",
              lines[6].hasPrefix("expires:"),
              lines[7].hasPrefix("requester:"),
              lines[8] == "origin:\(origin)",
              lines[9] == "number:\(number)",
              lines[10] == "action:\(action ?? "-")",
              lines[11].hasPrefix("confirmation:"),
              (purpose == "action") == (lines[11] != "confirmation:-"),
              lines[12].isEmpty
        else { throw DeviceKeyError.unexpectedMessage }
    }
}

// What the person did on the screen that shows the request.
enum Choice {
    case number(String)
    case refuse(String) // "notMe" or "cancelled"
}

func approve(scanned: String, keyId: String, client: String) async throws {
    guard let id = approvalId(from: scanned) else { return }
    let open = try await api.post("/auth/identity/device-key-approvals/open", ["approvalId": id])
    let purpose = open["purpose"] as! String
    let origin = open["origin"] as! String
    let action = open["action"] as? String

    var number = ""
    var message: String?
    while message == nil {
        switch await askChoice(open) {
        case .number(let typed): number = typed
        case .refuse(let reason):
            try await refuse(approvalId: id, reason: reason)
            return
        }
        do {
            let begin = try await api.post(
                "/auth/identity/device-key-approvals/begin",
                ["approvalId": id, "keyId": keyId, "number": number]
            )
            message = begin["message"] as? String
        } catch let error as ApiError where error.code == "Authentication.ApprovalMismatch" {
            // Ask again: the same approval, with one attempt less.
        }
    }
    try DeviceKey.checkApproval(
        message!, purpose: purpose, client: client, keyId: keyId,
        approvalId: id, origin: origin, number: number, action: action
    )
    let key = try DeviceKey.load(reason: "Approve \(action ?? purpose) on \(origin)")
    _ = try await api.post(
        "/auth/identity/device-key-approvals/complete",
        ["approvalId": id, "signature": try DeviceKey.sign(message!, with: key)]
    )
}

// reason is "notMe" or "cancelled".
func refuse(approvalId: String, reason: String) async throws {
    _ = try await api.post(
        "/auth/identity/device-key-approvals/refuse",
        ["approvalId": approvalId, "reason": reason]
    )
}
```

### Approva in Kotlin

```kotlin
fun approvalId(scanned: String): String? {
    val prefix = "$APPROVAL_LINK#"
    if (!scanned.startsWith(prefix)) return null
    return scanned.removePrefix(prefix).takeIf { Regex("[A-Za-z0-9_-]{43}").matches(it) }
}

fun checkApproval(
    message: String, purpose: String, client: String, keyId: String,
    approvalId: String, origin: String, number: String, action: String?
) {
    val lines = String(Base64.getUrlDecoder().decode(message), Charsets.US_ASCII).split("\n")
    require(
        lines.size == 13 && // twelve lines and the empty rest after the last LF
            lines[0] == "tasselli-device-key-approval/1" &&
            lines[1] == "purpose:$purpose" &&
            lines[2] == "client:$client" &&
            lines[3] == "key:$keyId" &&
            lines[4].startsWith("binding:") &&
            lines[5] == "approval:$approvalId" &&
            lines[6].startsWith("expires:") &&
            lines[7].startsWith("requester:") &&
            lines[8] == "origin:$origin" &&
            lines[9] == "number:$number" &&
            lines[10] == "action:${action ?: "-"}" &&
            lines[11].startsWith("confirmation:") &&
            (purpose == "action") == (lines[11] != "confirmation:-") &&
            lines[12].isEmpty()
    ) { "Unexpected device key approval message" }
}

// What the person did on the screen that shows the request.
sealed interface Choice
data class Typed(val number: String) : Choice
data class Refuse(val reason: String) : Choice // "notMe" or "cancelled"

suspend fun approve(activity: FragmentActivity, scanned: String, keyId: String, client: String) {
    val id = approvalId(scanned) ?: return
    val open = api.post("/auth/identity/device-key-approvals/open", mapOf("approvalId" to id))
    val purpose = open["purpose"] as String
    val origin = open["origin"] as String
    val action = open["action"] as String?

    var number = ""
    var message: String? = null
    while (message == null) {
        when (val choice = askChoice(open)) {
            is Refuse -> return refuse(id, choice.reason)
            is Typed -> number = choice.number
        }
        try {
            val begin = api.post(
                "/auth/identity/device-key-approvals/begin",
                mapOf("approvalId" to id, "keyId" to keyId, "number" to number)
            )
            message = begin["message"] as String
        } catch (error: ApiException) {
            if (error.code != "Authentication.ApprovalMismatch") throw error
            // Ask again: the same approval, with one attempt less.
        }
    }
    checkApproval(message, purpose, client, keyId, id, origin, number, action)
    api.post(
        "/auth/identity/device-key-approvals/complete",
        mapOf(
            "approvalId" to id,
            "signature" to DeviceKey.sign(activity, message, "Approve ${action ?: purpose} on $origin"),
        )
    )
}

// reason is "notMe" or "cancelled".
suspend fun refuse(approvalId: String, reason: String) {
    api.post(
        "/auth/identity/device-key-approvals/refuse",
        mapOf("approvalId" to approvalId, "reason" to reason)
    )
}
```

### Gestisci gli errori di approvazione

| Situazione | Codice | Stato |
| --- | --- | --- |
| Sessione browser, client non elencato, nessuna chiave di questo client a open, un `keyId` che non è di questo client | `Authentication.MethodUnavailable` | 403 |
| Sessione con restrizione | `Authentication.SessionRestricted` | 403 |
| Id sconosciuto, di un altro account, scaduto, sostituito, rifiutato o già approvato, aperto da un'altra sessione, firma errata, nessun tentativo di firma rimasto | `Authentication.InvalidProof` | 400 |
| Corpo malformato, un numero che non ha due cifre, un altro `reason` | `Authentication.InvalidInput` | 400 |
| Numero errato, restano tentativi | `Authentication.ApprovalMismatch` | 400 |
| Ultimo numero errato | `Authentication.ApprovalRefused` | 409 |

I corpi sono al massimo di 4 KB e i membri sconosciuti sono rifiutati. Se la risposta
di complete va persa, inviarla di nuovo risponde `Authentication.InvalidProof` anche se
l'approvazione è riuscita: di' alla persona di guardare il browser, non che la
richiesta è stata rifiutata. Una firma che non si verifica consuma uno dei
`MaximumAttempts`; l'ultimo chiude l'approvazione e al browser viene detto che è
stata rifiutata. Un host senza la registrazione non mappa queste route.

## Accesso condizionale e sessioni native

Le regole di zona leggono l'indirizzo del client, e
[la sorgente dell'indirizzo](/tasselli-dotnet/0.41.0/en/conditional-access#say-where-the-client-address-comes-from)
decide che cosa ha una richiesta nativa:

- Con `SocketPeer`, un'app nativa che raggiunge direttamente l'API ha il proprio
  indirizzo socket, e le zone funzionano come per un browser. Dietro un load
  balancer senza un BFF l'indirizzo è quello del load balancer.
- Con `BffAuthenticated`, l'indirizzo è quello che un BFF ha dimostrato con il
  segreto condiviso, da un peer socket in `BffPeers`. Un'app nativa che chiama
  direttamente l'API non invia una prova simile, quindi la sua richiesta non ha
  **alcun indirizzo**.

Una richiesta senza indirizzo è fuori da ogni zona. Questo significa:

- Un fattore ricordato legato a una zona non le viene mai offerto, mai emesso e
  mai onorato.
- `ZoneStepUp` non allunga per essa una verifica rafforzata.
- Una regola su `OutsideAll` o `OutsideZone` la riguarda, e una regola su
  `InsideAny` o `InsideZone` mai. Un tenant che ammette solo la propria zona la
  rifiuta (motivo `unknownAddress`).
- Una regola dell'host come `RequireMultiFactor` per `ZoneCondition.OutsideAll` a
  `Login` e `Refresh` riguarda ogni richiesta di questo tipo. Una sessione sotto
  MultiFactor termina allora al refresh con 401 `Authentication.MfaLoginRequired`.
- Con `EvaluateEveryRequest` le regole dell'host di `Refresh` si applicano a ogni
  richiesta dell'app: 403 `Authentication.AccessDenied` rifiuta la richiesta e lascia
  la sessione com'è. Conserva i token, non fare un refresh per questo motivo, e
  riprova quando la rete cambia (vedi
  [controlla ogni richiesta](/tasselli-dotnet/0.41.0/en/conditional-access#check-every-request)).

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
| OIDC | Vedi [scambio OIDC nativo](/tasselli-dotnet/0.41.0/en/oidc-login#native-token-exchange-and-authenticated-bffs) |

Un percorso mobile tipico è: accesso con password, poi "Attiva lo sblocco
biometrico" (salva la sessione dietro la biometria), poi facoltativamente la
registrazione di una passkey o di una
[chiave del dispositivo](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor).
La registrazione di una passkey richiede una sessione: chiama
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
- [ ] La verifica rafforzata e la conferma usano una prova con passkey, TOTP, chiave del dispositivo o password. Nessun percorso di codice tratta lo sblocco biometrico come prova.
- [ ] Con le chiavi del dispositivo: l'app controlla le righe da 1 a 4 (e la riga 8 per un'azione) di ogni messaggio prima di firmare, e firma i byte decodificati così come li riceve.
- [ ] Con le chiavi del dispositivo: gli endpoint sensibili dichiarano MultiFactor in modo esplicito, e la migrazione per `DeviceKeyCount` è applicata.
- [ ] Con le chiavi del dispositivo: una chiave persa (biometria cambiata) porta a un altro fattore o a un codice di recupero e a una nuova registrazione, e l'account ha dei codici di recupero.
- [ ] Logout, revoke-others e revoke-all svuotano l'archiviazione locale, e revoke-others invia l'header del fattore ricordato.
- [ ] Con il push: l'handle è inviato dopo ogni accesso, e prima di un logout viene inviato `handle: null` e l'handle è eliminato dal relay.
- [ ] I log del server oscurano `X-Session-Binding`, `Authorization` e `X-Tasselli-Remembered-Factor`.
- [ ] Face ID, Touch ID, il prompt di Android e le cerimonie passkey sono stati eseguiti su dispositivi fisici.

## Limiti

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
[sessioni browser e Capacitor](/tasselli-dotnet/0.41.0/en/mobile-authentication#native-association-and-acceptance):
i test software non stabiliscono Face ID, Touch ID, il prompt di Android o una
cerimonia passkey.
