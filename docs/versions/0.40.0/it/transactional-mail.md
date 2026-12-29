# Inviare posta transazionale da Microsoft 365 o Google Workspace

Questa guida è per l'operatore che configura reimpostazioni della password,
inviti e altra posta transazionale per un host Tasselli. Spiega perché la posta
inoltrata tramite relay non supera l'autenticazione, prepara il DNS e configura
uno dei due mittenti solo applicazione:

- `AddTasselliGraphSystemMail` in `Tasselli.Mailing.MicrosoftGraph`, che
  invia tramite `sendMail` di Microsoft Graph da una sola casella Microsoft 365;
- `AddTasselliGoogleSystemMail` in `Tasselli.Mailing.Google`, che invia
  tramite l'API Gmail da una sola casella Google Workspace.

Ciascun mittente registra
l'`IMailTransport` dell'host al posto di SMTP di `AddTasselliMail`; registrane
uno solo, perché una seconda registrazione di uno qualsiasi dei tre genera
un'eccezione all'avvio. Il contratto Tasselli del mittente Graph è descritto in
[posta con connessioni](/tasselli-dotnet/0.40.0/en/connected-mail#app-only-microsoft-graph-sender).
Tasselli non esegue nessuno dei passaggi sul tenant descritti sotto e non
verifica che siano stati completati.

## Perché la posta inoltrata finisce nella posta indesiderata

Una prima configurazione frequente invia dall'applicazione a un server SMTP
on-premises, che inoltra a un connettore in ingresso di Microsoft 365, oppure
invia a `smtp-relay.gmail.com` autenticandosi solo con l'indirizzo IP. Il
messaggio ha un indirizzo `From` del tuo dominio, ma il server ricevente vede una
connessione e un messaggio che i record del dominio non garantiscono. Apri le
intestazioni di un messaggio finito nella posta indesiderata e cerca una riga
come questa:

```text
ARC-Authentication-Results: i=1; mx.example.net;
       spf=softfail smtp.mailfrom=example.com;
       dkim=none;
       dmarc=fail header.from=example.com
```

`ARC-Authentication-Results` registra i risultati di autenticazione visti da un
server che partecipa ad ARC all'arrivo del messaggio, e `i=1` è il primo insieme
della catena ([RFC 8617](https://datatracker.ietf.org/doc/html/rfc8617),
sezioni 4.1.1 e 4.2.1). Sono quindi i risultati al primo passaggio che ha
controllato il messaggio, prima di qualsiasi inoltro successivo:

- `spf=softfail`: il server che si è connesso non è elencato nel record SPF del
  dominio del mittente della busta, e il record termina con `~all`. Il relay
  interrompe SPF perché il server che inoltra non è autorizzato per il dominio
  mittente
  ([Microsoft: autenticazione della posta](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-about)).
- `dkim=none`: il messaggio è arrivato a quel passaggio senza firma DKIM.
- `dmarc=fail`: DMARC richiede che SPF o DKIM abbiano esito positivo per un
  dominio allineato con il dominio di `From`. Nessuno dei due lo ha avuto. La
  guida DMARC di Microsoft elenca proprio questo caso, "Service not included in
  SPF and not DKIM-signing"
  ([Microsoft: DMARC](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dmarc-configure)).

Un server successivo può aggiungere il proprio insieme ARC, ma non può
trasformare questo `fail` in un esito positivo. Un destinatario può accettare i
risultati di un sigillo ARC di cui si fida, e i risultati sigillati qui dicono già
`fail`.

### Perché aggiungere a SPF l'IP del backend è la soluzione sbagliata

Microsoft lo documenta per il connettore di relay basato su IP, per cui l'IP
statico va aggiunto a SPF
([Microsoft: relay da un dispositivo o da un'applicazione](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/how-to-set-up-a-multifunction-device-or-application-to-send-email-using-microsoft-365-or-office-365)).
Può far superare SPF su quel percorso, ma per la posta applicativa è una cattiva
soluzione:

- autorizza qualsiasi cosa possa inviare da quell'IP a usare l'intero dominio,
  non solo questa applicazione;
- funziona solo con un IP pubblico statico e non condiviso: Microsoft non ammette
  IP dinamici per il connettore né il relay da un servizio ospitato da terzi come
  Azure, quindi gli host di container e le uscite cloud di solito non sono
  ammessi;
- il messaggio resta senza firma, quindi DMARC dipende solo da SPF, e SPF si
  interrompe di nuovo appena il messaggio viene inoltrato;
- il relay rimane un server in più da gestire, aggiornare e monitorare.

### Perché inviare dall'interno del tenant risolve il problema

Con `sendMail` di Graph o con l'API Gmail, il provider crea il messaggio nella
casella del mittente e lo invia dai propri server in uscita. Quei server sono
coperti dall'include SPF del provider, e il provider firma il messaggio con la
chiave DKIM del tuo dominio una volta abilitato DKIM. SPF e DKIM hanno quindi
entrambi esito positivo per il tuo dominio, e anche DMARC. Non servono relay,
connettori o IP statici, e l'applicazione si autentica con OAuth invece che con
una password SMTP.

## Preparare il DNS

Esegui questi passaggi prima del primo invio. Ognuno può richiedere ore per
diventare effettivo.

### SPF

Pubblica un solo record TXT SPF sull'apice del dominio. Un dominio può averne
uno solo.

| Provider | Record |
| --- | --- |
| Solo Microsoft 365 | `v=spf1 include:spf.protection.outlook.com -all` |
| Solo Google Workspace | `v=spf1 include:_spf.google.com ~all` |

Microsoft raccomanda `-all`; Google raccomanda `~all`. Se il dominio usa anche
altri servizi, aggiungi i loro include allo stesso record senza superare 10
ricerche DNS: `include`, `a`, `mx`, `exists` e `redirect` contano, `ip4` e `ip6`
no. Microsoft consiglia di usare un sottodominio per i servizi che non controlli
([Microsoft: SPF](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-spf-configure),
[Google: SPF](https://knowledge.workspace.google.com/admin/security/set-up-spf)).

### DKIM per Microsoft 365

Microsoft 365 usa due record CNAME, `selector1._domainkey` e
`selector2._domainkey`. Le destinazioni dipendono dal tenant e da quando è stato
aggiunto il dominio (il formato è cambiato a maggio 2025), quindi leggile da
Exchange Online PowerShell invece di comporle:

```powershell
Connect-ExchangeOnline
Get-DkimSigningConfig -Identity example.com | Format-List Name,Enabled,Status,Selector1CNAME,Selector2CNAME
```

Se il dominio non ha ancora una configurazione di firma, creala con
`New-DkimSigningConfig -DomainName example.com -Enabled $false -KeySize 2048`;
la dimensione predefinita della chiave è 1024. Pubblica entrambi i record CNAME,
poi abilita la firma nel portale Microsoft Defender in **Email & collaboration** >
**Policies & rules** > **Threat policies** > **Email authentication settings** >
**DKIM**, oppure con `Set-DkimSigningConfig -Identity example.com -Enabled $true`
([Microsoft: DKIM](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure)).

### DKIM per Google Workspace

Nella Console di amministrazione Google, vai a **Menu** > **Apps** > **Google
Workspace** > **Gmail** > **Authenticate email**:

1. Seleziona il dominio in **Selected domain** e fai clic su **Generate New
   Record**.
2. Scegli una chiave da **2048** bit, mantieni il selettore predefinito `google`
   e fai clic su **Generate**. Usa 1024 solo se il tuo provider DNS non supporta
   chiavi da 2048 bit.
3. Pubblica il record TXT su `google._domainkey` con il valore generato
   `v=DKIM1; k=rsa; p=...`. Non fare ancora clic su **Start authentication**.
4. Quando il record si risolve, torna alla pagina e fai clic su **Start
   authentication**. Lo stato diventa "Authenticating email with DKIM".

DKIM può impiegare fino a 48 ore per entrare in funzione, e non puoi verificarlo
inviando un messaggio a te stesso
([Google: DKIM](https://knowledge.workspace.google.com/admin/security/set-up-dkim)).

### DMARC

Pubblica un record TXT su `_dmarc.example.com`. Parti in modalità di
monitoraggio e raccogli i report aggregati:

```text
v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com
```

Google chiede di attendere 48 ore dopo la configurazione di SPF e DKIM. Entrambi
i provider descrivono la stessa progressione
([Google: introduzione di DMARC](https://knowledge.workspace.google.com/admin/security/recommended-dmarc-rollout),
[Microsoft: DMARC](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dmarc-configure)):

1. Mantieni `p=none` per almeno una settimana e leggi i report. Ogni origine
   legittima deve mostrare SPF o DKIM con esito positivo per il tuo dominio.
2. Passa a `p=quarantine` con un `pct` basso, per esempio `pct=10`, poi aumenta
   `pct` per gradi fino a 100.
3. Passa a `p=reject`, anche qui partendo da un `pct` basso se preferisci.

Gmail non supporta `ruf`, e Microsoft 365 invia solo report aggregati `rua`.
Quando l'indirizzo `rua` è in un altro dominio, quel dominio deve pubblicare un
record TXT `example.com._report._dmarc`.

### Leggere le intestazioni

- In Gmail sul web, apri il messaggio, fai clic su **More** accanto a **Reply**,
  poi su **Show original**
  ([Google: visualizzare le intestazioni](https://support.google.com/mail/answer/29436)).
- In Outlook classico, apri il messaggio e usa **File** > **Properties** >
  **Internet headers**. Incolla le intestazioni nel
  [Message Header Analyzer](https://mha.azurewebsites.net/) per una vista
  leggibile
  ([Microsoft: intestazioni dei messaggi](https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo)).

Un messaggio inviato tramite il tenant mostra `spf=pass`,
`dkim=pass header.d=example.com` e `dmarc=pass header.from=example.com` in
`Authentication-Results`. Microsoft aggiunge `compauth=pass`.

## Microsoft 365 passo per passo

### Scegliere una modalità di autorizzazione

Il mittente Graph funziona allo stesso modo in entrambe le modalità: richiede un
token solo applicazione e chiama `sendMail` per il `MailboxId` associato. Cambia
quanto il tenant lascia arrivare lontano quell'app.

- **Modalità A, limitata (consigliata).** Exchange RBAC for Applications assegna
  il ruolo `Application Mail.Send` su un ambito di gestione o un'unità
  amministrativa che contiene solo la casella mittente.
- **Modalità B, su tutto il tenant.** L'autorizzazione applicativa Microsoft
  Graph `Mail.Send` con consenso amministratore. L'app può allora inviare come
  qualsiasi casella del tenant, e gli unici limiti sono `MailboxId` e
  `AllowedSenders` di Tasselli, che proteggono dagli errori dell'host, non da
  una credenziale sottratta.

| | Modalità A, limitata | Modalità B, su tutto il tenant |
| --- | --- | --- |
| Ambito | Caselle nell'ambito di gestione o nell'unità amministrativa | Tutte le caselle del tenant |
| Impegno di configurazione | App Entra più Exchange Online PowerShell, come Organization Management o Exchange Administrator | Solo interfaccia di amministrazione di Entra; il consenso amministratore richiede almeno un Privileged Role Administrator |
| Impatto se il certificato viene sottratto | Posta inviata come la casella nell'ambito | Posta inviata come qualsiasi utente del tenant, fuori dai controlli di Tasselli |
| Tempo di propagazione | Da 30 minuti a 2 ore di cache di Exchange | Microsoft non documenta un ritardo; verifica con un invio di prova |

La modalità B è accettabile quando il tenant è dedicato alla posta
dell'applicazione e non contiene caselle di altri utenti, oppure per un avvio
rapido in un tenant di prova che prevedi di portare alla modalità A. In un tenant
con utenti reali usa la modalità A. Non combinare le modalità: le autorizzazioni
di Entra e di RBAC for Applications si sommano, quindi una concessione Entra
`Mail.Send` annulla la limitazione della modalità A
([Microsoft: RBAC for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)).

### Registrare l'applicazione

1. Nell'[interfaccia di amministrazione di Microsoft Entra](https://entra.microsoft.com),
   vai a **Entra ID** > **App registrations** e seleziona **New registration**.
2. Assegna un nome, scegli l'opzione a tenant singolo e registra l'app.
3. Annota l'**Application (client) ID** e l'ID della directory (tenant)
   ([Microsoft: registrare un'applicazione](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app)).

Nella modalità A **non** aggiungere l'autorizzazione applicativa `Mail.Send` di
Microsoft Graph in **API permissions**, e rimuovila se è già concessa. Le autorizzazioni di Entra ed Exchange si sommano, quindi una
concessione Entra valida per tutto il tenant annulla la limitazione alla casella
([Microsoft: RBAC for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)).

### Creare e caricare il certificato

Usa un certificato RSA di almeno 2048 bit; Entra ID supporta solo RSA. Su
Windows, l'esempio di Microsoft ne crea uno con PowerShell
([Microsoft: certificato autofirmato](https://learn.microsoft.com/en-us/entra/identity-platform/howto-create-self-signed-certificate)):

```powershell
$certname = "example-system-mail"
$cert = New-SelfSignedCertificate -Subject "CN=$certname" -CertStoreLocation "Cert:\CurrentUser\My" -KeyExportPolicy Exportable -KeySpec Signature -KeyLength 2048 -KeyAlgorithm RSA -HashAlgorithm SHA256
Export-Certificate -Cert $cert -FilePath ".\$certname.cer"
$mypwd = Read-Host -AsSecureString -Prompt "PFX password"
Export-PfxCertificate -Cert $cert -FilePath ".\$certname.pfx" -Password $mypwd
```

Su Linux o macOS, OpenSSL produce la stessa coppia
([OpenSSL req](https://docs.openssl.org/3.0/man1/openssl-req/),
[OpenSSL pkcs12](https://docs.openssl.org/3.0/man1/openssl-pkcs12/)):

```bash
openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
  -subj "/CN=example-system-mail" -keyout system-mail.key -out system-mail.crt
openssl pkcs12 -export -inkey system-mail.key -in system-mail.crt -out system-mail.pfx
```

Nella registrazione dell'app, apri **Certificates & secrets** > **Certificates** >
**Upload certificate** e carica solo la parte pubblica (`.cer`, `.crt` o `.pem`)
([Microsoft: credenziali con certificato](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials)).
Conserva il `.pfx` e la sua password nel tuo archivio dei segreti ed elimina i
file della chiave privata dalla postazione. Un certificato autofirmato creato in
questo modo è valido per un anno.

### Modalità A limitare l'app con RBAC for Applications

Usa Exchange RBAC for Applications. Ti servono il gruppo di ruoli Organization
Management o il ruolo Exchange Administrator. Prendi entrambi gli ID da
**Enterprise applications** in Entra, non da **App registrations**:
`<client-id>` è l'ID dell'applicazione e `<service-principal-object-id>` è
l'object ID dell'applicazione enterprise.

```powershell
Connect-ExchangeOnline
New-ServicePrincipal -AppId <client-id> -ObjectId <service-principal-object-id> -DisplayName "Example system mail"
New-ManagementScope -Name "Example noreply" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'noreply@example.com'"
New-ManagementRoleAssignment -App <client-id> -Role "Application Mail.Send" -CustomResourceScope "Example noreply"
Test-ServicePrincipalAuthorization -Identity <client-id> -Resource noreply@example.com
```

`Test-ServicePrincipalAuthorization` deve indicare `InScope` uguale a `True` per
la casella e `False` per qualsiasi altra casella che provi. Ignora le
autorizzazioni concesse in Entra, quindi non può rivelare una concessione Entra
`Mail.Send` rimasta: controlla tu stesso **API permissions**. Exchange mantiene in
cache le assegnazioni di ruolo per un periodo da 30 minuti a 2 ore, mentre il
cmdlet di test ignora quella cache, quindi l'invio può fallire con `AccessDenied`
per un po' anche dopo che il test ha avuto esito positivo. Un'unità
amministrativa è un ambito alternativo, tramite
`-RecipientAdministrativeUnitScope`
([Microsoft: RBAC for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac),
[New-ManagementRoleAssignment](https://learn.microsoft.com/en-us/powershell/module/exchange/new-managementroleassignment),
[Test-ServicePrincipalAuthorization](https://learn.microsoft.com/en-us/powershell/module/exchange/test-serviceprincipalauthorization)).

### Modalità B concedere Mail.Send su tutto il tenant

1. Nell'[interfaccia di amministrazione di Microsoft Entra](https://entra.microsoft.com),
   vai a **Entra ID** > **App registrations** e seleziona l'applicazione.
2. Seleziona **API permissions** > **Add a permission** > **Microsoft Graph** >
   **Application permissions**.
3. In **Select permissions**, seleziona `Mail.Send`, poi **Add permissions**.
4. Seleziona **Grant admin consent for** il tuo tenant e conferma. Serve almeno
   il ruolo Privileged Role Administrator
   ([Microsoft: autorizzazioni applicative](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-access-web-apis),
   [Microsoft: aggiornare le autorizzazioni](https://learn.microsoft.com/en-us/entra/identity-platform/howto-update-permissions)).

`Mail.Send` come autorizzazione applicativa consente all'app di inviare posta
come qualsiasi utente senza un utente connesso. Tratta il certificato come una
credenziale per ogni casella del tenant: conservalo in un archivio dei segreti,
ruotalo e limita chi può leggerlo.

### Application Access Policy legacy

Una Application Access Policy è il modo legacy per limitare la modalità B:
vincola solo le autorizzazioni concesse in Entra. Microsoft l'ha sostituita con
RBAC for Applications e chiede di non creare nuove policy
([New-ApplicationAccessPolicy](https://learn.microsoft.com/en-us/powershell/module/exchange/new-applicationaccesspolicy),
[Microsoft: RBAC for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)).
Se un tenant ne usa ancora una, mantieni la concessione Entra `Mail.Send` con il
consenso amministratore e limitala ai membri di un gruppo di sicurezza abilitato
alla posta che contiene solo la casella mittente:

```powershell
New-ApplicationAccessPolicy -AppId <client-id> -PolicyScopeGroupId noreply-senders@example.com -AccessRight RestrictAccess -Description "Example system mail"
Test-ApplicationAccessPolicy -AppId <client-id> -Identity noreply@example.com
```

### Passare dalla modalità B alla modalità A

Le indicazioni di migrazione di Microsoft aggiungono prima l'assegnazione RBAC
con ambito e rimuovono per ultimo il consenso Entra, così l'invio non si
interrompe
([Microsoft: RBAC for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)):

1. Crea il service principal, l'ambito di gestione e l'assegnazione di ruolo
   come nella [modalità A](/tasselli-dotnet/0.40.0/en/transactional-mail#mode-a-restrict-the-app-with-rbac-for-applications),
   e verifica la casella con `Test-ServicePrincipalAuthorization`.
2. Attendi almeno 2 ore, in modo che la cache di Exchange usi la nuova
   assegnazione.
3. In **API permissions**, seleziona l'autorizzazione `Mail.Send`, scegli
   **Revoke admin consent**, poi rimuovi l'autorizzazione
   ([Microsoft: aggiornare le autorizzazioni](https://learn.microsoft.com/en-us/entra/identity-platform/howto-update-permissions)).
4. Se una Application Access Policy limitava la modalità B, trovala con
   `Get-ApplicationAccessPolicy` e rimuovila con
   [`Remove-ApplicationAccessPolicy`](https://learn.microsoft.com/en-us/powershell/module/exchange/remove-applicationaccesspolicy);
   la rimozione può richiedere fino a 30 minuti per applicarsi.
5. Riavvia l'host. Un token di accesso emesso prima della revoca contiene ancora
   `Mail.Send` fino alla scadenza, e Tasselli riusa il token in cache fino a
   poco prima della scadenza.
6. Invia un messaggio di prova, e verifica che **API permissions** non elenchi
   più `Mail.Send` e che `Test-ServicePrincipalAuthorization` indichi `InScope`
   uguale a `False` per un'altra casella.

Tasselli non richiede modifiche alla configurazione per nessuna delle due
modalità.

### Configurare Tasselli per Microsoft 365

La configurazione è la stessa in entrambe le modalità. Carica il certificato dal tuo archivio dei segreti e registra il mittente. La
fonte dei token conserva questo oggetto certificato, quindi non eliminarlo mentre
l'host è in esecuzione.

```csharp
X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(
    Convert.FromBase64String(builder.Configuration["Mail:CertificatePfx"]!),
    builder.Configuration["Mail:CertificatePassword"]);
builder.Services.AddTasselliGraphSystemMail(options =>
{
    options.MailboxId = "noreply@example.com";
    options.AllowedSenders.Add("noreply@example.com");
    options.Application.TenantId = "example.com";
    options.Application.ClientId = "<client-id>";
    options.Application.ClientCertificate = certificate;
});
```

`AllowedSenders` elenca l'indirizzo principale della casella e gli eventuali
alias da cui invii. `TenantId` è il GUID della directory o un dominio verificato.
Le opzioni vengono convalidate all'avvio, e il certificato deve poter firmare. Le
regole su cache dei token, nuovi tentativi ed esiti sono descritte in
[posta con connessioni](/tasselli-dotnet/0.40.0/en/connected-mail#token-cache-and-outcomes).

## Google Workspace passo per passo

### Creare un progetto e abilitare l'API Gmail

1. Nella console Google Cloud, vai a **Menu** > **IAM & Admin** > **Create a
   Project**, inserisci il nome del progetto e fai clic su **Create**. L'ID del
   progetto non può essere modificato in seguito
   ([Google: creare un progetto](https://developers.google.com/workspace/guides/create-project)).
2. Vai a **Menu** > **APIs & Services** > **Library**, apri l'API Gmail e fai
   clic su **Enable**, oppure esegui `gcloud services enable gmail.googleapis.com`
   ([Google: abilitare le API](https://developers.google.com/workspace/guides/enable-apis)).

Usa un progetto dedicato a questo mittente, in modo che chiavi e log di audit non
siano condivisi con altri carichi di lavoro.

### Creare il service account e la chiave

1. Vai a **Menu** > **IAM & Admin** > **Service Accounts** e fai clic su
   **Create service account**. L'ID del service account non può essere
   modificato in seguito.
2. Apri il service account, poi **Keys** > **Add key** > **Create new key** >
   **JSON** > **Create**. Il browser scarica il file della chiave
   ([Google: creare le credenziali](https://developers.google.com/workspace/guides/create-credentials)).
3. Nei dettagli del service account, espandi **Advanced settings** e annota il
   **Client ID** numerico per la delega a livello di dominio.

Se la creazione della chiave fallisce con "Key creation is not allowed on this
service account", è applicata la policy dell'organizzazione
`iam.disableServiceAccountKeyCreation`. È applicata per impostazione predefinita
alle organizzazioni create a partire dal 3 maggio 2024. Un amministratore delle
policy dell'organizzazione può escludere questo singolo progetto
([Google: limitare i service account](https://docs.cloud.google.com/resource-manager/docs/organization-policy/restricting-service-accounts),
[Google: creare ed eliminare le chiavi](https://docs.cloud.google.com/iam/docs/keys-create-delete)).

Google consiglia di evitare le chiavi per la delega a livello di dominio: un
carico di lavoro con un service account associato o con Workload Identity
Federation può firmare l'asserzione con l'API `signJwt` di IAM Credentials
([Google: gestire le chiavi dei service account](https://docs.cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys)).
Tasselli firma l'asserzione localmente e richiede la chiave privata, quindi
questo mittente non supporta la firma senza chiave.

### Autorizzare la delega a livello di dominio

Un super amministratore esegue questi passaggi nella Console di amministrazione
Google:

1. Vai a **Menu** > **Security** > **Access and data control** > **API
   controls** e fai clic su **Manage Domain Wide Delegation**.
2. Fai clic su **Add new** e inserisci il **Client ID** numerico del service
   account. Inserire invece l'email del service account causa
   `unauthorized_client`.
3. In **OAuth Scopes**, inserisci solo
   `https://www.googleapis.com/auth/gmail.send`, poi fai clic su **Authorize**.

Di solito le modifiche si applicano in pochi minuti e possono richiedere fino a
24 ore
([Google: delega a livello di dominio](https://knowledge.workspace.google.com/admin/apps/control-api-access-with-domain-wide-delegation),
[Google: service account](https://developers.google.com/identity/protocols/oauth2/service-account)).
La delega autorizza il client per gli utenti di tutto il dominio, non per una
sola casella: la Console di amministrazione non prevede una limitazione per
utente. Tasselli richiede sempre la casella configurata, ma chiunque possieda la
chiave può richiedere token per altri utenti con lo stesso ambito.

### Preparare la casella mittente e gli alias

Usa come mittente un utente Google Workspace con licenza, per esempio
`noreply@example.com`. Per inviare da un altro indirizzo, aggiungilo prima come
alias o come indirizzo **Send mail as** di quell'utente; Gmail richiede che gli
alias esistano prima dell'uso, e un alias che richiede verifica resta in attesa
finché non viene verificato
([API Gmail: alias](https://developers.google.com/workspace/gmail/api/guides/alias_and_signature_settings),
[Guida di Gmail: inviare da un altro indirizzo](https://support.google.com/mail/answer/22370)).
Elenca l'indirizzo principale e quegli alias in `AllowedSenders`. Tasselli
confronta `From` solo con quell'elenco e non chiede a Google quali alias
esistano, quindi controlla il `From` di un messaggio di prova recapitato.

Attiva DKIM per il dominio come descritto in [Preparare il DNS](/tasselli-dotnet/0.40.0/en/transactional-mail#dkim-for-google-workspace).

### Configurare Tasselli per Google Workspace

Leggi la chiave JSON dal tuo archivio dei segreti e passa il testo al mittente.
Tasselli non legge mai il file direttamente.

```csharp
builder.Services.AddTasselliGoogleSystemMail(options =>
{
    options.MailboxId = "noreply@example.com";
    options.AllowedSenders.Add("noreply@example.com");
    options.ServiceAccount.UseServiceAccountKey(
        builder.Configuration["Mail:GoogleServiceAccountKey"]!);
});
```

`UseServiceAccountKey` richiede che `type` sia `service_account` e copia
`client_email`, `private_key` e `private_key_id`. In alternativa puoi impostare
direttamente `ClientEmail`, `PrivateKeyPem` e `PrivateKeyId`. La chiave deve
essere una chiave RSA non cifrata di almeno 2048 bit; il campo `token_uri` del
file viene ignorato.

La fonte dei token invia una concessione JWT bearer RFC 7523 a
`https://oauth2.googleapis.com/token`: un'asserzione RS256 con `kid` uguale
all'ID della chiave, `iss` uguale all'email del client, `sub` uguale a
`MailboxId`, `scope` limitato a `gmail.send`, `aud` uguale all'URL del token ed
`exp` un'ora dopo `iat`. Memorizza il token in cache con le stesse regole del
mittente Graph per il rinnovo con una sola richiesta, il fallback e Retry-After.
Il trasporto invia il messaggio MIME con CRLF come `message/rfc822` a
`https://gmail.googleapis.com/upload/gmail/v1/users/{MailboxId}/messages/send?uploadType=media`.
Entrambi gli host sono fissi. Il messaggio deve rientrare sia in
`Gmail.MaximumMimeBytes` (10 MiB per impostazione predefinita) sia nel limite di
caricamento di Gmail documentato di 35 MiB (36.700.160 byte);
`Gmail.TimeoutMilliseconds` vale 30 secondi per impostazione predefinita e
accetta fino a 120 secondi, quindi aumentalo se i messaggi grandi si caricano
lentamente. Gli
indirizzi Bcc vengono inviati nell'intestazione MIME `Bcc`, che Gmail usa per
recapitare a quei destinatari
([API Gmail: messages.send](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/send)).
In caso di successo, `MailSubmission.ProviderMessageId` contiene l'`id` del
messaggio Gmail quando la risposta lo include.

| Risultato del token endpoint | `MailFailure` |
| --- | --- |
| `invalid_grant`, `unauthorized_client`, `access_denied`, altri 4xx | `InvalidConfiguration` |
| `invalid_client` | `AuthenticationRequired` |
| 429 | `Throttled`, con `RetryAfter` |
| 408, 5xx, errore di rete o timeout | `Unavailable`, con `RetryAfter` se inviato |

| Risultato di Gmail | `MailFailure` |
| --- | --- |
| 200 | accettato, `MailSubmission` |
| 401 | `AuthenticationRequired`; il token in cache viene scartato |
| 403 con motivo `userRateLimitExceeded`, `rateLimitExceeded` o `dailyLimitExceeded` | `Throttled`, con `RetryAfter` se inviato |
| altri 403 | `AccessDenied` |
| 413 | `MessageTooLarge` |
| 429 | `Throttled`, con `RetryAfter` |
| altri 4xx tranne 408 | `Rejected` |
| 503 | `Unavailable`, con `RetryAfter` |
| errore di risoluzione del nome o di handshake TLS | `Unavailable` |
| 408, 500, 504, altri 5xx, errore di connessione o timeout | `UnknownOutcome` |
| redirect 3xx, mai seguito | `InvalidConfiguration` |
| altri 2xx | `UnknownOutcome` |

Per i risultati 4xx, `ProviderErrorCode` contiene l'`error` OAuth, oppure il
valore Gmail `error.errors[0].reason` e in sua assenza `error.status`, conservato
solo se è composto da 1 a 64 lettere ASCII, cifre, `.`, `-` o `_`. Gmail segnala
anche alcuni limiti di quota come 403 con i motivi `userRateLimitExceeded`,
`rateLimitExceeded` o `dailyLimitExceeded`; Tasselli li classifica come
`Throttled` e conserva il motivo, quindi attendi prima di riprovare invece di
trattarli come un problema di autorizzazioni
([API Gmail: errori](https://developers.google.com/workspace/gmail/api/guides/handle-errors)).

### API Gmail o relay SMTP

Il relay SMTP di Google Workspace, `smtp-relay.gmail.com`, funziona con il
trasporto SMTP esistente di `AddTasselliMail`. Si configura nella Console di
amministrazione in **Menu** > **Apps** > **Google Workspace** > **Gmail** >
**Routing** > **SMTP relay service**, dove scegli i mittenti ammessi, se
accettare posta solo da indirizzi IP specificati e/o richiedere l'autenticazione
SMTP, e se richiedere TLS
([Google: relay SMTP](https://knowledge.workspace.google.com/admin/gmail/advanced/route-outgoing-smtp-relay-messages-through-google)).

| Scegli | Quando |
| --- | --- |
| API Gmail | L'host non ha un IP di uscita statico, vuoi OAuth invece di una credenziale SMTP e una sola casella invia tutto |
| Relay SMTP | Usi già l'invio SMTP, ti servono più indirizzi mittente nel dominio o ti servono i limiti più alti del relay |

Gmail limita un utente a 2.000 messaggi al giorno, mentre il relay ammette fino a
10.000 destinatari per utente al giorno
([Google: limiti di invio](https://knowledge.workspace.google.com/admin/gmail/gmail-sending-limits-in-google-workspace),
[Google: inviare da stampante, scanner o app](https://knowledge.workspace.google.com/admin/gmail/send-email-from-a-printer-scanner-or-app)).
Un relay che accetta posta solo in base all'indirizzo IP è la configurazione
descritta nella prima sezione: controlla `dkim=pass` e `dmarc=pass` nelle
intestazioni recapitate prima di farci affidamento.

## Inviare file

Una mail di sistema può portare fino a 10 allegati, per valore o come
riferimento a una revisione di un record che il tuo prodotto conserva (vedi
[allegati](/tasselli-dotnet/0.40.0/en/connected-mail#attachments) per la allowlist, le regole sui nomi dei
file e i limiti). Gli allegati fanno parte del MIME, quindi contano nel budget MIME
del mittente: `MaximumMimeBytes` è di 10 MiB per SMTP, Gmail e Graph per
impostazione predefinita, che contiene circa 7,3 MiB di file grezzi, e il valore
predefinito di `MailAttachmentOptions.MaximumTotalBytes` è di 6 MiB. Aumenta
entrambi insieme: `AddTasselliMailAttachments` fa fallire l'avvio quando i file non
possono entrare nel budget.

Inviare un documento è anche una decisione di fiducia. Tasselli invia i byte che il
tuo prodotto ha prodotto e non li sanifica mai: una cella CSV che inizia con `=`,
`+`, `-` o `@` viene eseguita come formula nel foglio di calcolo del destinatario,
un file XML aperto in un browser può eseguire script tramite un foglio di stile e un
PDF può contenere JavaScript. Neutralizzali o rimuovili quando generi il file.

### File grandi da Microsoft 365

Graph accetta al massimo 4.000.000 byte in una richiesta `sendMail`, circa 2,1 MiB di
contenuto grezzo. Per mail più grandi attiva esplicitamente il flusso con bozza, che
crea la mail come bozza nella casella mittente, carica i file e invia la bozza:

```csharp
builder.Services.AddTasselliGraphSystemMail(options =>
{
    // MailboxId, AllowedSenders and Application as above
    options.Graph.LargeMessages = true;
    options.Graph.MaximumMimeBytes = 60L * 1024 * 1024;
});
```

Il flusso richiede `Mail.ReadWrite` oltre a `Mail.Send`, e un permesso applicativo con
quel nome copre ogni casella della directory se non lo limiti. Fallo nella modalità
A: aggiungi una seconda assegnazione di ruolo sullo stesso management scope e non
aggiungere `Mail.ReadWrite` in Entra, perché i permessi di Entra e di RBAC si
sommano.

```powershell
New-ManagementRoleAssignment -App <client-id> -Role "Application Mail.ReadWrite" -CustomResourceScope "Example noreply"
Test-ServicePrincipalAuthorization -Identity <client-id> -Resource noreply@example.com
```

Nella modalità B un `Mail.ReadWrite` su tutto il tenant consente a un certificato
sottratto di leggere e modificare qualsiasi casella, un'esposizione molto più ampia
di `Mail.Send`. Se devi restare nella modalità B, limita il permesso con una
Application Access Policy e passa prima alla modalità A. La bozza compare nella
cartella Bozze del mittente per i secondi che dura il caricamento. Le regole sui
nuovi tentativi, la tabella degli esiti e come trovare una bozza residua sono in
[mail grandi con Graph](/tasselli-dotnet/0.40.0/en/connected-mail#large-mail-over-microsoft-graph).

## Aggiungere l'intestazione List-Unsubscribe

La posta da cui il destinatario può disiscriversi, come una newsletter o un
riepilogo, può includere l'intestazione `List-Unsubscribe` della RFC 2369 e
l'intestazione `List-Unsubscribe-Post` della RFC 8058 per la disiscrizione con un
clic. Imposta `ListUnsubscribe` su `OutgoingMail`:

```csharp
var mail = new OutgoingMail(messageId, from, [to], subject, text, html)
{
    ListUnsubscribe = new MailListUnsubscribe(
        new Uri("https://app.example.com/unsubscribe/abc123")
    )
    {
        MailTo = "unsubscribe@example.com",
        OneClick = true,
    },
};
```

Tasselli scrive le intestazioni su una sola riga per SMTP, Microsoft Graph e
Gmail:

```text
List-Unsubscribe: <https://app.example.com/unsubscribe/abc123>, <mailto:unsubscribe@example.com>
List-Unsubscribe-Post: List-Unsubscribe=One-Click
```

- `Url` deve essere un URL `https` assoluto senza informazioni utente. Tasselli
  scrive il suo `AbsoluteUri`, che deve contenere solo ASCII stampabile senza
  `<`, `>` o `,` ed essere lungo al massimo
  `MailListUnsubscribe.MaximumUrlLength` (512) caratteri.
- `MailTo` è facoltativo. È un indirizzo semplice come `unsubscribe@example.com`,
  composto da lettere e cifre ASCII, `.`, `-`, `_`, `+` e una sola `@`, lungo al
  massimo `MailListUnsubscribe.MaximumMailToLength` (320) caratteri. Un nome
  visualizzato o una query `?subject=` vengono rifiutati.
- Senza `OneClick` viene scritta solo `List-Unsubscribe`.
- Un valore non valido genera `ArgumentException("Invalid list unsubscribe.")`
  durante la composizione del messaggio, prima di qualsiasi invio.

Con `OneClick`, il provider della casella invia `POST` all'URL con il corpo
`List-Unsubscribe=One-Click`. L'endpoint deve accettare questa richiesta senza
cookie, sessione o altra autenticazione, quindi l'URL stesso deve identificare il
destinatario e la lista, per esempio con un token opaco. Deve anche essere
idempotente: un POST ripetuto ha esito positivo e non cambia nient'altro.

Gmail e Yahoo considerano la disiscrizione con un clic per le loro regole sui
mittenti di posta massiva solo se una firma DKIM copre entrambe le intestazioni.
Il messaggio viene firmato dal provider di invio (Microsoft 365, Google Workspace
o il tuo relay SMTP), non da Tasselli, quindi Tasselli non può garantirlo.
Controlla il tag `h=` dell'intestazione `DKIM-Signature` recapitata: deve
elencare `List-Unsubscribe` e `List-Unsubscribe-Post`.

### List-Unsubscribe tramite Microsoft 365

Un test reale con Microsoft Graph del 19/11/2026 ha mostrato cosa fa Exchange
Online con queste intestazioni:

- `List-Unsubscribe` arriva, ripiegata su più righe.
- `List-Unsubscribe-Post` viene eliminata.
- Exchange Online firma un elenco fisso di intestazioni (`From`, `Date`,
  `Subject`, `Message-ID`, `Content-Type`, `MIME-Version` e
  `X-MS-Exchange-SenderADCheck`) che non si può configurare, e l'elenco non
  copre nessuna delle due intestazioni
  ([Microsoft: DKIM](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure)).

Quindi la disiscrizione con un clic della RFC 8058 non è disponibile da
Microsoft 365, mentre i link `https` e `mailto` in `List-Unsubscribe`
continuano a funzionare. L'invio SMTP tramite Exchange Online dovrebbe
comportarsi allo stesso modo, ma non è stato provato. Il percorso tramite
Gmail API non è stato verificato. Gmail richiede la disiscrizione con un clic
solo ai mittenti di oltre 5.000 messaggi di marketing o a cui ci si è iscritti
al giorno; la posta transazionale è esclusa.

## Verificare il recapito

1. Invia un messaggio di prova dall'host a un indirizzo Gmail e a un indirizzo
   Outlook.com che controlli.
2. Apri le intestazioni come descritto in [Leggere le intestazioni](/tasselli-dotnet/0.40.0/en/transactional-mail#read-the-headers).
   `Authentication-Results` deve mostrare `spf=pass`, `dkim=pass` con
   `header.d=` uguale al tuo dominio e `dmarc=pass`. Outlook.com mostra anche
   `compauth=pass`.
3. Se il messaggio è passato da un servizio di inoltro, leggi
   `ARC-Authentication-Results` con `i=1`: mostra i risultati al primo passaggio
   ARC e deve anch'esso avere esito positivo.
4. Verifica che `From` sia l'indirizzo inviato e che i destinatari Bcc non siano
   visibili agli altri destinatari.

Errori frequenti e loro significato più probabile:

| Risultato | Causa probabile |
| --- | --- |
| `AccessDenied` prima di qualsiasi chiamata di rete | `From` non è in `AllowedSenders` |
| `AccessDenied` di Graph con `ErrorAccessDenied` | Modalità A: l'assegnazione RBAC non si è ancora propagata, oppure l'ambito non include la casella. Modalità B: manca il consenso amministratore per `Mail.Send`, oppure una Application Access Policy esclude la casella |
| `AuthenticationRequired` del token Graph con `invalid_client` | Il certificato non è caricato nell'app, è scaduto oppure ne viene caricato un altro |
| `InvalidConfiguration` del token Graph con `unauthorized_client` | Il client ID non è registrato in questo tenant |
| `InvalidConfiguration` del token Google con `unauthorized_client` | La delega non è autorizzata per questo client ID, oppure è stato inserito come email |
| `InvalidConfiguration` del token Google con `access_denied` | Lo scope `gmail.send` manca nella delega |
| `InvalidConfiguration` del token Google con `invalid_grant` | L'utente della casella non esiste, l'orologio dell'host è errato oppure la chiave è stata eliminata o disabilitata |
| `Throttled` di Gmail, con un 429 o un 403 con motivo di limite di frequenza | È esaurita una quota di invio o dell'API; attendi `RetryAfter` |
| `MessageTooLarge` | Il messaggio MIME supera il limite dell'host o del provider |
| `MessageTooLarge` per una mail con file su Graph | La mail supera la richiesta da 4.000.000 byte e `LargeMessages` è disattivato, oppure la casella è stata [collegata solo per messaggi piccoli](/tasselli-dotnet/0.40.0/en/connecting-mailboxes#large-and-small-messages), qualunque sia quell'opzione, oppure Graph ha rifiutato la sessione di caricamento per un file di poco inferiore a 3 MiB, che non entra in una richiesta diretta |
| `AccessDenied` di Graph solo su una mail grande | `Mail.ReadWrite` manca o non copre la casella; `Mail.Send` da solo non può creare la bozza |
| `UnknownOutcome` | Il provider potrebbe aver accettato il messaggio; riconcilia prima di inviarlo di nuovo |

Nessun nuovo tentativo è automatico. Un messaggio recapitato nella posta
indesiderata con tutti e tre i risultati positivi indica un problema di
reputazione o di contenuto, non di autenticazione.

## Note di sicurezza

- Limita il mittente a una sola casella. Su Microsoft 365 la modalità A lo impone
  nel tenant; nella modalità B lo fanno solo `MailboxId` e `AllowedSenders` di
  Tasselli, quindi un certificato sottratto può inviare come chiunque finché non
  lo revochi. Su Google Workspace la delega non può essere limitata a un solo utente,
  quindi concedi solo `gmail.send`, usa un progetto dedicato e proteggi la chiave
  come una credenziale di amministratore.
- Ruota le credenziali prima della scadenza. Per Microsoft 365, carica il nuovo
  certificato accanto al vecchio, distribuiscilo, poi rimuovi il vecchio. Per
  Google, crea una nuova chiave, distribuiscila, poi elimina la vecchia. Entrambe
  le fonti dei token caricano la credenziale una sola volta, quindi l'host deve
  essere riavviato per usare un nuovo certificato o una nuova chiave.
- Tieni i segreti fuori dai file di configurazione e dal controllo del codice
  sorgente. Carica il PFX, la sua password e la chiave JSON da un archivio dei
  segreti o da variabili d'ambiente protette. Tasselli oscura opzioni, token e
  fonti dei token in `ToString` e non include mai segreti, asserzioni o corpi delle
  risposte del provider nelle eccezioni.
- Se abiliti le mail grandi su Microsoft 365, mantieni `Mail.ReadWrite` limitato alla
  casella mittente. Senza limiti, legge e scrive ogni casella del tenant.
- Rimuovi il vecchio connettore di relay o le credenziali SMTP quando il nuovo
  mittente funziona.
