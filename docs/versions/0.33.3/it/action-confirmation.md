# Riautentica l'utente prima di un'azione sensibile

Disponibile dalla versione **0.15.0**. Riautentica un utente che accede solo
tramite OIDC oppure richiedi una nuova prova del fattore senza esigere una
password locale. Le primitive di questa guida sono rilasciate. Il prodotto
continua a gestire la policy dell'azione e a garantire l'atomicità dell'effetto
di business.

## Contratti disponibili e loro limiti

Tasselli contiene `ConfirmationMode.Simple`, `ConfirmationMode.Password` e
`RequireAuthConfirmationError` in `Tasselli.Kernel.Common`, oltre alla
serializzazione dell'errore e al mapping dello stato. Questi contratti
definiscono il formato di scambio. L'emissione e la conservazione di challenge
per azioni generiche, i requisiti degli endpoint e gli interceptor di conferma
rimangono a carico del prodotto. StrongAuthentication fornisce separatamente
controlli di recenza e livello di garanzia e prove di autenticazione associate
a uno scopo.

### Riautenticazione dedicata per utenti con solo OIDC

Disponibile dalla **0.15.0**. La 0.14.0 supporta solo Login e Link.
`OidcLoginPurpose.Reauthenticate` usa un contesto gestito dal server che associa
soggetto e sessione correnti, hash del binding di sessione, issuer e subject già
collegati e hash dell'operazione. Il flusso usa soltanto l'associazione esistente,
senza cercare corrispondenze per email, registrare account o collegare provider. `IOidcReauthenticationAuthority` deve
verificare nuovamente l'ammissione sullo stato corrente prima del redirect, alla
callback e in modo atomico con il completamento e l'audit del prodotto. Il
prodotto deve registrare un adattatore che verifichi effettivamente l'ammissione
e costruire i record di contesto sul server, senza accettarli da JSON del browser.
Dalla **0.33.0** `AddTasselliIdentityOidcReauthentication` fornisce questa
autorità e le route intorno a essa per gli host con identità Tasselli, che si
concludono con una prova di verifica rafforzata Primary: vedi
[riautenticarsi tramite un provider esterno](/tasselli-dotnet/0.33.3/en/identity-http#reauthenticate-through-an-external-provider).

`OidcProvider.SupportsReauthentication` vale false per impostazione predefinita.
Abilitalo solo dopo aver verificato la capacità dell'issuer configurato di
attestare un'autenticazione recente. Se mancano la capacità o l'autorità, il
flusso si interrompe prima del redirect con
`Authentication.ReauthenticationUnavailable`. Il rifiuto alla callback restituisce
403 con no-store e `Authentication.ReauthenticationRejected`. L'annullamento o
il fallimento lascia intatta la sessione esistente. Il flusso funziona senza
password locale. Se un metodo è indisponibile, evita di riproporre la password
o nuovi tentativi all'infinito.

Il bridge richiede `prompt=login`, `max_age=0` e il claim essenziale firmato
`auth_time`, come specificato in
[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest).
Richiede che il provider abbia effettivamente autenticato l'utente entro l'età
massima richiesta e che l'autenticazione risalga al più a 30 secondi prima della
creazione dell'intento, per tollerare lo scarto tra orologi. Il bridge accetta
un timestamp futuro con uno scarto massimo di 30 secondi e in quel caso lo
riporta all'istante corrente. Confronta gli istanti DateTimeOffset e normalizza
in UTC gli orari delle prove persistite o trasmesse. Una nuova callback,
l'emissione di un token o la selezione dell'account da sole non dimostrano
un'autenticazione recente. I claim `amr` e `acr` del provider non attestano
automaticamente l'MFA locale o la resistenza al phishing.
Dalla 0.33.2 a un provider con `ReauthenticationFreshness = RecentSession` viene
chiesto solo il claim essenziale `auth_time`, e il bridge accetta una sessione
del provider che ha fatto l'accesso entro la sua
`ReauthenticationMaximumSessionAge`, anche prima dell'intento: una garanzia più
debole per i provider che non possono imporre un nuovo accesso, come Google.
Consulta [scegli la freschezza](/tasselli-dotnet/0.33.3/en/identity-http#choose-the-freshness).

Dopo aver verificato l'identità primaria, un host attendibile può chiamare
`CompletePrimaryStepUpAsync` con le versioni di sicurezza delle credenziali e
della sessione acquisite prima della cerimonia. L'host fornisce l'attore primario
verificato, il binding esatto della sessione corrente e l'ora di autenticazione
del provider. Un'authority dell'host che completa una riautenticazione tramite
provider passa `verification.Freshness ==
OidcReauthenticationFreshness.RecentSession` all'overload con
`recentProviderSession` (0.33.2); l'overload senza registra una prova da nuovo
accesso. La chiamata emette e registra nell'audit una prova StepUp monouso, utilizzabile solo per lo step-up. Una policy MFA più rigorosa richiede una prova adeguata.
Al consumo della prova, il flusso controlla nuovamente recenza, livello di
garanzia, metodi e versioni di sicurezza. Al completamento atomico, l'host deve
associare l'hash dell'operazione e impedire il completamento in caso di revoca concorrente. Il prodotto
deve comunque autorizzare le singole operazioni di business.

Una passkey o un fattore TOTP già registrato può rinnovare la recenza della
prova partendo da una sessione ammessa in precedenza se
`AuthenticationPolicy.AllowStepUpFromExistingSession` è abilitato
esplicitamente. L'host verifica comunque lo stato corrente della sessione a
ogni richiesta. Il flusso richiede le versioni di sicurezza dell'account,
la verifica effettiva del fattore e una prova recente. Restano in vigore i
requisiti di recenza per registrazione, accesso e gestione dei fattori.
Il recupero non sostituisce automaticamente la riautenticazione per operazioni
sensibili. Per invalidare tutte le sessioni serve un'azione esplicita del prodotto. Il collaudo con IdP reali e
dispositivi fisici è separato dai test controllati con protocollo e autenticatori
software.

## Associa l'autenticazione all'azione effettiva

Il prodotto attendibile stabilisce recenza e livello di garanzia richiesti,
associa la prova all'utente, alla sessione e all'operazione canonica correnti
e verifica nuovamente i permessi e lo stato della risorsa nella transazione.
Questa autorità richiede i controlli espliciti anche in caso di collegamento
di un account, registrazione o coincidenza dell'email. Se la riautenticazione
viene annullata o fallisce, mantieni la sessione corrente e offri un metodo
supportato oppure restituisci un esito esplicito di indisponibilità senza
ripetere il flusso.

Digitare il nome di una risorsa conferma l'intento senza verificare l'identità.
Il prodotto può richiederlo in aggiunta a un'autenticazione recente. Attualmente sono a carico del prodotto
l'archivio generico delle challenge sul nome, i ticket d'azione, l'endpoint di
verifica e l'interceptor frontend. I DTO legacy Simple e Password da soli
non impongono questi controlli. Mantieni la conferma delle azioni nel prodotto
fino al rilascio di un contratto riutilizzabile esplicito.

Dalla **0.24.0** un prodotto può invece aprire una breve
[elevazione della sessione](/tasselli-dotnet/0.33.3/en/strong-authentication#session-elevation) con una
sola prova di step-up, così le chiamate sensibili dei minuti successivi superano
RequireCurrentAssuranceAsync senza una nuova richiesta. Un'elevazione dimostra
un'autenticazione recente solo su quella sessione e non è legata a
un'operazione. Per azioni come il trasferimento della proprietà, che non devono
sfruttare una finestra aperta, mantieni una prova per operazione riscattata con
RedeemAsync e chiama RequireCurrentAssuranceAsync(false).

Dalla **0.25.0** un endpoint può dichiarare la recenza e il livello di
garanzia richiesti con RequireTasselliAssurance, e il client invia una prova
di verifica rafforzata nell'header `X-Tasselli-Step-Up`; Tasselli la
riscatta dopo l'autorizzazione, una volta per richiesta. Consulta
[combina permesso e livello di garanzia](/tasselli-dotnet/0.33.3/en/authorization#combine-permission-and-assurance).
Il legame della prova con l'operazione canonica resta al prodotto.

## Verifiche di integrazione

Prova l'autenticazione recente della stessa identità, un'identità diversa con
la stessa email, autenticazioni scadute o future, annullamento, sessioni
revocate e cambiamenti di autorità. Verifica che la prova valga solo per
l'utente, la sessione e l'operazione a cui è associata, e rispetti la policy MFA
scelta. Prova rollback, revoca concorrente e recupero dopo la perdita della
risposta nella transazione del prodotto. La revoca globale delle sessioni
richiede un'operazione esplicita anche dopo la conferma di un'azione.

Prosegui con [l'accesso esterno](/tasselli-dotnet/0.33.3/en/oidc-login), [l'autenticazione forte](/tasselli-dotnet/0.33.3/en/strong-authentication)
e la [protezione delle richieste](/tasselli-dotnet/0.33.3/en/request-security).
