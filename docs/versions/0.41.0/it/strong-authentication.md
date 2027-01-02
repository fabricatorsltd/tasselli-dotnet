# Integra autenticazione forte e sessioni

L'integrazione backend è disponibile. Il prodotto gestisce la
directory, la risoluzione attendibile dell'attore, le policy, il deployment e
l'integrazione dei client. Tasselli fornisce il ciclo di vita backend
riutilizzabile.

## Metodi e livello di garanzia

Le passkey usano WebAuthn/FIDO2 e il verificatore nativo di ASP.NET Core 10.
La biometria della piattaforma o il PIN del dispositivo possono sbloccare
l'autenticatore. Il server riceve una prova crittografica e l'evidenza
della verifica utente senza accedere a dati biometrici. Le chiavi di sicurezza FIDO2
portatili compatibili usano lo stesso protocollo. TOTP supporta le app di
autenticazione conformi agli standard. Un codice TOTP viene accettato nel suo
intervallo di 30 secondi e, per un codice cambiato mentre veniva digitato, nei
primi 10 secondi dell'intervallo successivo. Un codice di un intervallo non
ancora iniziato viene rifiutato, quindi un'app di autenticazione con l'orologio in
anticipo deve sincronizzarlo. Un'app nativa può avere anche una
[chiave del dispositivo](/tasselli-dotnet/0.41.0/en/strong-authentication#device-keys), una chiave P-256
nel Secure Enclave o nell'Android Keystore la cui firma conta come MultiFactor. I
codici di recupero sono credenziali
di emergenza monouso. Il loro uso non attesta automaticamente MFA o
resistenza al phishing. Una chiave del dispositivo può anche
[approvare una richiesta del browser](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)
dall'app. Le approvazioni push proprietarie e YubiOTP
richiedono integrazioni separate.

Per impostazione predefinita, i metodi sono disabilitati. Quando l'MFA è
obbligatoria, completala prima di emettere una sessione ordinaria.
CompletePrimaryLoginAsync richiede un attore attendibile fornito dall'host
e autenticato di recente, oltre alla policy corrente. L'host verifica OIDC e
link di accesso, a meno che non aderisca alle route di login.
Tasselli può [verificare le password](/tasselli-dotnet/0.41.0/en/passwords) e può
eseguire il login con password, con link via email e OIDC per browser tramite
[route facoltative](/tasselli-dotnet/0.41.0/en/identity-http#map-the-login-routes). Un flag di esito biometrico fornito dal
client e claim OIDC amr o acr arbitrari non sono prove attendibili.

## Registra e proteggi il ciclo di vita

Combina AddStrongAuthentication, AddStrongAuthenticationStore<TContext>,
AddInteractiveSessions e AddTasselliSessionHttp, e AddNativePasskeys solo se
offri le passkey. Fornisci IStrongAuthenticationAuthority e
ISessionPrincipalSource con lo stato di abilitazione, i ruoli e la policy
correnti, oppure lascia che li registri entrambi
[`AddTasselliIdentity`](/tasselli-dotnet/0.41.0/en/identity-http#a-complete-host-with-password-sign-in).
Applica i quattro mapping di autenticazione
(`AuthenticationAccountConfiguration`, `AuthenticationCredentialConfiguration`,
`AuthenticationChallengeConfiguration`, `AuthenticationAuditConfiguration`) ed
entrambi quelli per sessioni interattive (`InteractiveSessionConfiguration`,
`InteractiveSessionTokenConfiguration`). Le passkey non richiedono altre tabelle:
stanno nella riga dell'account e in `authentication_credentials`. Gestisci la
migrazione EF e persisti e
proteggi le chiavi di Data Protection condivise tra repliche.

Ogni funzionalità in più mappa le proprie tabelle, elencate nella pagina che la
presenta:

- Password e route di login dell'identità: `AuthenticationPasswordConfiguration`,
  `ActionLimitConfiguration`, `LoginContinuationConfiguration` e, con il reset
  della password, `OneTimeIntentConfiguration` ([password](/tasselli-dotnet/0.41.0/en/passwords)), e con
  le route OIDC `ExternalLoginIntentConfiguration` e `OidcLoginIntentConfiguration`
  ([login esterno](/tasselli-dotnet/0.41.0/en/runtime-external-login)).
- Accesso condizionale: `NetworkZoneConfiguration`, `AccessRuleConfiguration`,
  `AuthenticationAuditAccessConfiguration`,
  `AuthenticationAuditAccessSourceConfiguration` quando il contesto di accesso
  cattura gli indirizzi IP e, con `RememberedFactor`,
  `RememberedFactorConfiguration` e `AuthenticationAccountConfiguration` nel
  contesto dello store di accesso. Anche il contesto dello store di
  autenticazione forte mappa `AuthenticationAuditAccessConfiguration`
  ([mappa le tabelle](/tasselli-dotnet/0.41.0/en/conditional-access#map-the-tables)).
- Conferma delle azioni: `ActionConfirmationConfiguration` e
  `AuthenticationAuditActionConfiguration`
  ([mappa le tabelle](/tasselli-dotnet/0.41.0/en/action-confirmation#map-the-tables)).
- La catena di accesso: `ApplyTasselliAccessChainTables`
  ([audit trail](/tasselli-dotnet/0.41.0/en/audit-trail)).

UseRouting, UseCors, UseAuthentication e UseAuthorization precedono
MapTasselliSessions. Seleziona lo schema di autenticazione TasselliSession
per gli endpoint del prodotto. Browser e PWA usano cookie di accesso e refresh
Secure e HttpOnly, limitati all'host, e un token X-Session-CSRF specifico
del binding. Capacitor usa un token di accesso bearer opaco, un token di refresh
a rotazione e X-Session-Binding nello storage sicuro nativo. Le richieste native
rifiutano i cookie. L'adattatore rifiuta l'uso misto dei profili e le origini
estranee. Frontend e plugin Capacitor per lo storage sicuro sono a carico
dell'integrazione.

La creazione della sessione, il consumo della prova monouso, le credenziali e
l'audit avvengono nella stessa transazione. La rotazione consuma e sostituisce
atomicamente il token di refresh. I tentativi ripetuti per la stessa operazione
restituiscono il risultato originale cifrato e di breve durata. Le richieste in
conflitto o superate ricevono 409. Un replay tardivo revoca solo la famiglia
interessata. Ogni richiesta protetta verifica lo stato autorevole, entrambe le
versioni di sicurezza e i ruoli e la policy correnti. Il refresh mantiene il
livello di garanzia, il metodo e l'ora di autenticazione originali, oltre alla
scadenza assoluta. La gestione ordinaria dei fattori conserva le
sessioni e una revisione separata delle credenziali invalida challenge e prove
pendenti. L'host decide esplicitamente la policy di revoca globale.

Il servizio supporta la revoca delle altre sessioni mantenendo la famiglia e le
credenziali del chiamante autenticato, insieme a una policy esplicita per
livello di garanzia, recenza e permessi delle operazioni di gestione. I metadati
facoltativi di accesso sono disabilitati per impostazione predefinita e vengono
cifrati se abilitati. IP e user agent sono informazioni osservate dal server.
Posizione GPS ed etichette dei dispositivi, dichiarate con consenso, sono
informazioni fornite dal client e prive di verifica. Consulta [policy e metadati delle sessioni](/tasselli-dotnet/0.41.0/en/mobile-authentication).

Con l'opzione `RememberedFactor` dell'[accesso condizionale](/tasselli-dotnet/0.41.0/en/conditional-access#forget-remembered-devices),
la revoca di tutte le sessioni di un soggetto (`POST /revoke-all`,
`InvalidateSubjectAsync`) revoca anche tutti i dispositivi ricordati del soggetto
nella stessa transazione, e revoke-others li revoca tutti tranne quello che il
dispositivo richiedente presenta, così "esci dagli altri dispositivi" mantiene
attendibile quel browser. `RevokeOtherSessionsAsync`, chiamato dal tuo codice, non
conosce alcun dispositivo e revoca ogni concessione, anche quella del chiamante.
Un decorator che avvolge lo store EF delle sessioni e ne nasconde l'interfaccia fa
sì che revoke-others revochi le altre sessioni e lasci le loro concessioni;
revoke-all e l'invalidazione dello staff le revocano comunque dentro lo store EF.

Lo stack legacy IUserSessionStore/IAccessTokenIssuer è separato e richiede
una migrazione esplicita a questo adattatore con token opachi. Gli eventi
attendibili della directory e della sicurezza usano InvalidateSubjectAsync,
che è idempotente. Il prodotto pianifica una pulizia limitata, conservando
le prove di replay fino alla scadenza e gli ID di audit degli eventi di sicurezza
per il periodo richiesto. La stessa chiamata a PruneSessionsAsync elimina anche le
challenge scadute.

Nulla viene pulito finché l'host non lo chiede. `AddTasselliSessionPruning` lo fa
in background, su ogni istanza che lo chiama; senza, pianifica tu
`PruneSessionsAsync`, altrimenti le tabelle crescono senza limite:

```csharp
builder.Services.AddTasselliSessionPruning(options =>
{
    options.Interval = TimeSpan.FromMinutes(15); // the default
});
```

## Id utente

Un utente è `AuthenticationSubject(Authority, Guid UserId)`: un
Guid immutabile sotto un'autorità. Ogni riferimento a un utente passa da quell'id;
un nome, uno username o un indirizzo email è un attributo di ricerca o di
presentazione della tua directory, mai il riferimento. Una rinomina non sposta mai
un riferimento salvato.

- `Guid.Empty` viene rifiutato ovunque (`Authentication.InvalidInput`).
- Ovunque Tasselli calcola un hash, salva o invia l'id, scrive il testo `"D"` in
  minuscolo: la chiave dell'account `K = SHA-256(autorità 0x00 id)`, il `sub` e
  l'`act.sub` di un'asserzione di sessione, il claim `tasselli:user_id`, lo stato
  di autenticazione e la colonna `one_time_intents.UserId`.
- I corpi delle richieste che nominano un utente (`userId` di un login di sessione
  o dell'avvio di un'impersonificazione) accettano il testo `"D"`, `"N"`, `"B"`,
  `"P"` e `"X"` di un Guid, in maiuscolo o minuscolo, senza spazi attorno, e da lì
  in poi usano la forma canonica. Qualsiasi altro valore risponde
  `Authentication.InvalidInput`.
- Tasselli non verifica la versione del Guid: un id emesso prima di usare il
  generatore, o da una funzione del database, viene accettato.

### Emettere gli id utente

Il tuo prodotto possiede il record dell'utente, il suo ciclo di vita e l'id.
Tasselli fornisce il generatore, non tiene alcun record utente e non emette mai id
di sua iniziativa:

```csharp
// Default: random version 4. Register TasselliUserIds.TimeOrdered for version 7.
builder.Services.AddSingleton(TasselliUserIds.TimeOrdered);

public sealed class AppUsers(AppDbContext db, IUserIdGenerator ids, TimeProvider clock)
{
    public async Task<AppUser> CreateAsync(string email, CancellationToken ct)
    {
        var user = new AppUser { Id = ids.New(clock.GetUtcNow()), Email = email };
        db.Users.Add(user);
        await db.SaveChangesAsync(ct);
        return user;
    }
}
```

- Assegna l'id una sola volta, lato server, all'inserimento; non prenderlo mai da
  un input del client, da un file di import o da un claim di un identity provider,
  e non cambiarlo mai.
- `TasselliUserIds.Random` (il predefinito) emette id casuali di versione 4, che
  non dicono nulla dell'account. `TasselliUserIds.TimeOrdered` emette id di
  versione 7, che mantengono ordinati gli inserimenti in un B-tree ma portano il
  momento della creazione al millisecondo in ogni copia dell'id: URL, export, il
  `sub` di un'asserzione di sessione, lo stato di autenticazione.
- Gli account decoy prendono gli id dallo stesso generatore registrato, con il
  momento di creazione pianificato, quindi un id decoy ha la versione e la forma
  dei tuoi. Usa un solo generatore per ogni account che crei:
  `TasselliUserIds.New()` restituisce sempre la versione 4, quindi con un altro
  generatore registrato crea gli utenti tramite `IUserIdGenerator`, non tramite
  `New()`.
- `TasselliUserIds.Format` e `TryParse` danno il testo canonico e la regola di
  parsing descritta sopra.

### Il non riutilizzo è compito del prodotto

Tasselli non rileva un id riutilizzato e non conserva tombstone. Il tuo prodotto:

- non inserisce mai di nuovo un id cancellato o eliminato (un id casuale rende
  trascurabile una collisione accidentale, quindi un riutilizzo è un difetto);
- riapplica le cancellazioni dal proprio log dopo il ripristino di un backup, e non
  copia le righe degli utenti tra ambienti insieme ai loro id.

Il [recupero dopo un ripristino](/tasselli-dotnet/0.41.0/en/recovery-after-restore) ripete quelle cancellazioni, chiude le
sessioni tornate indietro e tiene fuori password e fattori sostituiti.

### Autorità, identity provider e cosa salvare

L'identità di Tasselli è la coppia (autorità, id): la chiave dell'account include
l'autorità, ogni servizio accetta solo l'autorità configurata e l'impersonificazione
resta dentro una sola autorità. L'id è unico all'interno del suo emittente, la tua
tabella degli utenti.

- Un'applicazione che conserva riferimenti a utenti (proprietari, assegnatari,
  menzioni, voci di ACL) salva l'id. Salva l'autorità accanto all'id solo quando
  accetta utenti di più emittenti, per esempio due prodotti con tabelle utenti
  separate che condividono un'applicazione.
- Risolvi un handle o un indirizzo email nell'id quando il riferimento viene
  creato, e mostra il nome corrente a partire dall'id quando viene letto.
- Il soggetto di un identity provider esterno (il `sub` OIDC, un `oid` Entra) non
  è mai l'id utente. Conservalo come collegamento `(provider, emittente, soggetto)
  -> id` letto da `ILoginProviderLinks.ResolveAsync`; alla registrazione crea
  l'utente con un id nuovo dal generatore. Più collegamenti possono puntare a un
  id, e scollegarne uno non lo cambia mai.

## Identità nativa e collaudo

Configura le origini HTTPS esatte dei browser, gli ID team e bundle Apple, gli
ID dei pacchetti Android e le impronte dei certificati di firma della release.
Gli endpoint di associazione pubblicano i metadati approvati sull'host del
relying party. Le origini native Android devono corrispondere all'hash di firma
approvato del client associato. iOS usa l'origine HTTPS approvata. Le origini
della WebView configurano il trasporto. La fiducia in un'origine WebAuthn
richiede una configurazione esplicita.

I test HTTP con passkey software, le prove di concorrenza su SQLite e PostgreSQL
reali e i test di rollback, revoca e aggiornamento di schemi popolati verificano
il comportamento del backend. Il prodotto deve collaudare Touch ID, Face ID,
Windows Hello, YubiKey e le build Capacitor effettive. Lo sblocco biometrico
locale di una credenziale di refresh mantiene la recenza e il livello di
garanzia già registrati dal server.

Consulta [sessioni browser e Capacitor](/tasselli-dotnet/0.41.0/en/mobile-authentication) per route esatte,
configurazione, semantica dei tentativi, migrazione e requisiti di deployment.
Prosegui con la [protezione delle richieste](/tasselli-dotnet/0.41.0/en/request-security) e il
[contratto della documentazione](/tasselli-dotnet/0.41.0/en/documentation).

## Ammissione di nuove sessioni

SessionPolicy.LoginRequiredAssurance aggiunge un requisito allo scambio di
una prova recente, mentre RequiredAssurance continua a regolare sessioni
esistenti e rinnovi. Aumentare il solo requisito di accesso conserva le
sessioni esistenti. Cambiare la policy per le sessioni attive o revocarle
esplicitamente sono azioni separate del prodotto. Le modifiche ai fattori
continuano a invalidare atomicamente le prove pendenti. AllowRecoverySessions
ammette esplicitamente prove di recupero con un livello di garanzia inferiore.
Il prodotto deve impedire l'emissione e il collegamento di credenziali e le
altre operazioni sensibili fino a una riautenticazione adeguata. Il recupero
mantiene il proprio livello di garanzia e non equivale all'MFA.

## Sostituisci un fattore perso da una sessione di recupero

Per impostazione predefinita una sessione Recovery (accesso con un codice di
recupero) non può gestire i fattori: registrazione e rimozione richiedono
MultiFactor e rispondono 401 `Authentication.StepUpRequired`. Un utente che ha
perso un fattore ma conserva un codice di recupero può sostituirlo quando
l'host lo abilita con `TasselliIdentityOptions.AllowRecoveryFactorReplacement`,
oppure per soggetto con `MfaPolicy.AllowRecoveryFactorReplacement` da un
`IIdentityPolicyProvider`. Vale solo finché anche `AllowRecoverySessions` è
true. In una sessione così lo
[stato di autenticazione](/tasselli-dotnet/0.41.0/en/identity-http#read-the-authentication-state) ha
`mfa.recoveryReplacement: true`, e un client può proporre la sostituzione. Dice cosa
consente la policy, non che l'accesso sia abbastanza recente: dopo `StepUpMaximumAge` la
modifica viene rifiutata e la persona deve accedere di nuovo.

`TasselliAuthenticationPolicy` assegna allora a un attore con livello Recovery
`EnrollFactor` e `RemoveFactor` con livello richiesto Recovery. Il servizio
tratta come sostituzione ogni modifica dei fattori fatta da un attore Recovery
sotto un requisito Recovery, anche quando è un'autorità host a rispondere
Recovery. Le regole:

- Rigenerare i codici di recupero richiede ancora MultiFactor.
- Prima il nuovo fattore: una rimozione dalla sessione Recovery deve lasciare
  un fattore registrato dopo l'autenticazione di quella sessione, altrimenti
  409 `Authentication.FactorRequired`. La sessione non può rimuovere il fattore
  appena registrato, né rimuovere quello perso prima di registrarne un
  sostituto. Un nuovo TOTP non basta per rimuovere l'ultima passkey di chi non ha
  [altri modi di accedere](/tasselli-dotnet/0.41.0/en/identity-http#keep-the-last-way-to-sign-in).
- Sostituzione del TOTP: il TOTP è uno per account, quindi la sessione Recovery
  registra un nuovo TOTP sopra quello esistente. La sfida registra il TOTP che
  sostituisce e la versione delle credenziali dell'account; il completamento
  verifica il nuovo codice e sostituisce il vecchio TOTP nello stesso commit.
  Un codice errato, una sfida scaduta o riusata, o una modifica dei fattori
  dopo l'inizio (compreso un altro completamento) lasciano il vecchio TOTP al
  suo posto. A livello MultiFactor un TOTP esistente risponde ancora 409
  `Authentication.FactorAlreadyExists`.
- Una sostituzione completata (una rimozione Recovery o una sostituzione del
  TOTP) chiude ogni altra sessione del soggetto nello stesso commit, qualunque
  cosa indichi `FactorChangeEffect`; la sessione Recovery resta. Serve l'id
  della sessione sull'attore (`AuthenticationActor.SessionId`, impostato
  dall'autorità di sessione di Tasselli) e uno store con `SupportsRevokeOthers`
  (lo store EF quando mappa le sessioni); altrimenti la versione di sicurezza
  avanza e si chiudono tutte le sessioni, compresa questa. Una registrazione
  Recovery da sola non revoca nulla. Token di accesso e refresh sono
  controllati sullo store a ogni richiesta, quindi le altre sessioni si fermano
  subito; una connessione realtime si chiude subito (vedi Chiusura immediata
  alla revoca più sotto) e un'asserzione di sessione firmata in un BFF resta
  valida fino alla propria scadenza, al massimo una durata di accesso
  (`InteractiveSessionOptions.AccessLifetime`). Un client che ripete un
  completamento dopo una risposta persa riceve un errore, non un secondo
  successo: la modifica è già salvata.
- L'età della prova è `StepUpMaximumAge` dall'accesso di recupero, come per
  ogni modifica dei fattori: dopo, la sessione accede di nuovo con un altro
  codice.
- Con `FactorChangeEffect` RevokeAll la registrazione chiude ogni sessione del
  soggetto, compresa questa, quindi il fattore perso si rimuove dopo un nuovo
  login con il nuovo fattore.
- Le righe di audit indicano il livello Recovery:
  `Authentication.RecoveryTotpEnrolled`, `Authentication.RecoveryPasskeyEnrolled`
  e `Authentication.RecoveryFactorRemoved` sostituiscono
  `Authentication.TotpEnrolled`, `Authentication.PasskeyEnrolled` e
  `Authentication.FactorRemoved`, una sostituzione del TOTP scrive un solo
  `Authentication.RecoveryTotpReplaced`, e il `SecurityEvent` di ogni
  registrazione e rimozione (una sostituzione li emette entrambi) ha
  `RecoveryReplacement` impostato. Tasselli
  non impone un cambio di password e non invia mail; osserva l'evento per
  avvisare l'utente.

Con l'opzione attiva, la password più un solo codice di recupero trapelato
equivalgono alla presa completa dell'MFA: chi li possiede registra un fattore
dalla sessione Recovery, accede di nuovo a livello MultiFactor con quel fattore,
poi rimuove ogni altro fattore e rigenera i codici di recupero dalle route
normali. La regola del nuovo fattore non lo impedisce; non è un confine di
sicurezza. Mantiene in ordine la traccia di audit (una riga di registrazione
Recovery precede sempre una rimozione Recovery) e blocca il puro sabotaggio,
cioè rimuovere un fattore dalla sessione Recovery senza aggiungerne uno.
Abilita l'opzione solo quando un codice di recupero è protetto come un secondo
fattore completo. Un'autorità host che
risponde Recovery per la gestione dei fattori riceve la stessa regola del nuovo
fattore e gli stessi codici di audit.

## Richiedi un fattore recente per le modifiche dell'account

Una modifica dell'account è un cambio di password (`POST /password`), la
registrazione di un fattore (TOTP, passkey o chiave del dispositivo), la
rimozione di un fattore o nuovi codici di recupero. Rinominare un fattore non
lo è. Per impostazione predefinita una sessione recente del livello giusto
autorizza la gestione dei fattori e il cambio di password richiede solo la
password attuale, quindi un login MultiFactor inoltrato da un proxy, o un
cookie di sessione rubato insieme a una password salvata, può prendere
l'account. La modalità `FreshFactor` lo impedisce: solo una prova di verifica
rafforzata fatta per la modifica pochi istanti prima la autorizza, e
l'autenticazione della sessione, una finestra di elevazione e una sessione
ricordata non contano mai.

```csharp
builder.Services.AddTasselliIdentity(options =>
{
    options.AccountChange.Mode = AccountChangeMode.FreshFactor; // default: Session
    // options.AccountChange.MaximumAge = TimeSpan.FromMinutes(5);
    // options.AccountChange.RemovalLevel = AccountChangeRemovalLevel.MatchRemoved;
    // options.AccountChange.RecentFactorCooldown = TimeSpan.FromHours(24);
});
```

Un host che non imposta nulla non vede alcun cambiamento nelle risposte o nei
dati salvati: lo scopo `accountChange` resta un membro sconosciuto (400), una
sessione `PasswordChangeRequired` viene rifiutata sulle route di verifica
rafforzata dallo schema di sessione, come prima, e non viene scritto nulla di
nuovo.
Attivala in ogni
host i cui utenti hanno fattori, e abbinala a client che inviano la prova: un
client che non la invia riceve un rifiuto a ogni modifica. Un
`IIdentityPolicyProvider` può impostare `Mode`, `RemovalLevel` e
`RecentFactorCooldown` per soggetto o tenant con `MfaPolicy.AccountChange`;
null mantiene le opzioni.

La prova è una prova di modifica dell'account: una verifica rafforzata avviata
con `{"purpose": "accountChange"}` su `/step-up/totp`, `/step-up/passkey` o
`/step-up/device-key`, oppure una Primary da `/reauthentication/password` o dal
completamento della riautenticazione esterna con lo stesso scopo (vedi
[verifica rafforzata e registrazione di un fattore](/tasselli-dotnet/0.41.0/en/identity-http#step-up-and-enroll-a-factor)).
Il client la invia nell'header di verifica rafforzata della modifica. Regole:

- Deve avere meno di `MaximumAge` (da 1 a 10 minuti, 5 per impostazione
  predefinita, mai più di `StepUpMaximumAge`), emessa per questa sessione alle
  versioni attuali dell'account.
- Copre una sola modifica: la route la consuma quando la riscatta, qualunque
  sia il suo livello e la sua età, e poi rifiuta la modifica quando non basta.
  Una seconda modifica chiede una nuova prova.
- Ogni altro consumatore la rifiuta senza consumarla con 400
  `Authentication.InvalidProof`: `AcceptTasselliStepUp` e
  `RequireTasselliAssurance` sugli endpoint dell'host, `/elevate`, la verifica
  delle azioni e il punto di verifica rafforzata dell'accesso. Una route di
  modifica dell'account rifiuta allo stesso modo una prova avviata senza lo
  scopo.
- Una registrazione la riceve all'avvio e la registra sulla challenge; il
  completamento non richiede una seconda prova finché la prova registrata è
  entro `MaximumAge`.
- Una modifica rifiutata risponde 401
  `Authentication.AccountChangeProofRequired` con `level` e `methods`, i metodi
  di verifica rafforzata che raggiungono quel livello su questo client, così il
  client sa quale verifica avviare. Una passkey compare solo se ne esiste una
  con verifica dell'utente, e una chiave del dispositivo solo sul suo client,
  quindi una sessione browser di un soggetto il cui unico fattore è una chiave
  del dispositivo riceve `methods: []` e deve modificare l'account da quel
  dispositivo.

Il livello che la prova deve raggiungere:

| Modifica | Soggetto senza un fattore | Soggetto con un fattore |
| --- | --- | --- |
| Registrare un fattore | la regola di bootstrap: una sessione Primary recente o una prova di modifica dell'account Primary | MultiFactor |
| Nuovi codici di recupero | (nessuno da rigenerare) | MultiFactor |
| Cambiare la password | la password attuale | MultiFactor |
| Rimuovere un fattore | (nessuno da rimuovere) | il livello del fattore rimosso |

Rimuovere una passkey con verifica dell'utente che conta per il soggetto
richiede PhishingResistant, quindi un codice TOTP non può rimuovere una
passkey; rimuovere un TOTP, una chiave del dispositivo o una passkey che non
conta richiede MultiFactor. `RemovalLevel = AccountChangeRemovalLevel.MultiFactor`
richiede MultiFactor per ogni rimozione. La registrazione non richiede mai più
di MultiFactor, quindi chi ha perso il telefono con la passkey ne registra una
nuova con un codice TOTP. Un'autorità host che richiede PhishingResistant per la
gestione dei fattori lo ottiene ancora. Una sessione di sostituzione Recovery
(vedi la sezione precedente), il controllo dell'ultimo fattore,
[l'ultimo modo di accedere](/tasselli-dotnet/0.41.0/en/identity-http#keep-the-last-way-to-sign-in) e il
reset dello staff mantengono le loro regole. Una sessione `PasswordChangeRequired` può usare
le route di verifica rafforzata solo per lo scopo `accountChange`, così il
cambio di password forzato può ottenere la sua prova.

Un host che rimuove i fattori tramite il servizio passa la propria risposta
sull'ultimo modo di accedere: `RemoveFactorAsync(factorId, anotherLoginMethod, ct)`
esegue `anotherLoginMethod` solo quando se ne va l'ultima passkey, e false genera
`Authentication.LastLoginMethod`. `RemoveFactorAsync(factorId, ct)` e
`ResetFactorsAsync` non lo chiedono.

Uno `StrongAuthenticationService` che l'host risolve da sé applica la stessa
modalità qualunque sia la sua autorità, perché Tasselli identity registra le
regole con l'`AuthenticationActorScope` della richiesta. Una route
dell'host non può passargli una prova di modifica dell'account, quindi in
modalità `FreshFactor` rifiuta le modifiche di un soggetto con un fattore: usa
le route di Tasselli per farle. Le regole viaggiano con lo scope che Tasselli
identity registra: un host che registra il proprio `AuthenticationActorScope`
dopo `AddTasselliIdentity` le perde, e un servizio che risolve con la propria
autorità mantiene allora la regola della sessione. Registra il tuo scope prima
di `AddTasselliIdentity`. Con `FreshFactor` nelle opzioni dell'host, in quel
caso l'avvio fallisce, a meno che l'autorità sia
`TasselliHttpAuthenticationAuthority`; un soggetto che solo il provider delle
policy mette in `FreshFactor` non viene controllato all'avvio.

### Periodo di attesa dei fattori recenti

Un fattore registrato tramite una prova si può usare subito per l'accesso, la
verifica rafforzata e le azioni, ma per `RecentFactorCooldown` (24 ore per
impostazione predefinita) una sua prova non può rimuovere un fattore più forte
della prova che lo ha registrato. Senza questo, un codice TOTP inoltrato
registra la passkey dell'attaccante, e la prova PhishingResistant di quella
passkey rimuove quella della vittima. La rimozione risponde 409
`Authentication.RecentFactorCooldown` con `availableAt`.

- Ogni credenziale registra `EnrollmentAssurance` e `CooldownStartsAt`. Una
  registrazione tramite un fattore ancora nel suo periodo di attesa prende il
  più basso dei due livelli e l'orario di inizio di quel fattore, quindi una
  catena di registrazioni non azzera né allunga la finestra.
- Una registrazione di bootstrap registra il livello della sessione; una
  sostituzione Recovery registra Recovery, quindi anche una prova della
  sostituzione attende.
- Una sessione Recovery entrata prima dell'emissione dei codici di recupero
  attuali, con un codice di un set che la persona ha poi sostituito, non
  rimuove alcun fattore (403 `Authentication.SessionRestricted`, che nessuna
  verifica rafforzata o riautenticazione rimuove: accedi di nuovo con un codice
  attuale); può ancora
  registrare una sostituzione, che registra Recovery.
- I nuovi codici di recupero registrano la stessa provenienza. Una sessione
  Recovery entrata con codici ancora nel loro periodo di attesa può registrare
  una sostituzione ma non può rimuovere un fattore sopra il livello che li ha
  emessi.
- Un fattore rimuove se stesso subito, e lo stesso vale per un fattore
  registrato tramite la prova di un fattore fuori dal suo periodo di attesa.
- Le credenziali e i codici scritti prima che la modalità fosse attiva, e i
  codici emessi con una prima chiave del dispositivo, non hanno provenienza e
  contano come fuori da ogni periodo di attesa.
- `TimeSpan.Zero` disattiva il controllo e riapre la catena descritta sopra.
  Notifica ogni evento `FactorEnrolled` via mail o push: l'avviso raggiunge la
  persona entro la finestra.

### Persistenza, audit e rilevamento

Lo schema non cambia. `AccountChange` e `FactorId` del completamento,
`EnrollmentAssurance` e `CooldownStartsAt` delle credenziali e
`RecoveryIssuedAt`, `RecoveryIssueAssurance` e `RecoveryCooldownStartsAt`
dell'account vivono nei payload protetti; un payload scritto senza di essi si
legge come privo di provenienza.

Il riscatto di una prova di modifica dell'account scrive la riga di audit
`Authentication.AccountChangeProofTotp`, `...Passkey`, `...DeviceKey`,
`...Primary` o `...Recovery`, così la traccia nomina il metodo prima della riga
della modifica. Il segnale `tasselli.account-change.refused` (Low, una volta per
soggetto e ora) viene generato quando una modifica arriva senza alcuna prova,
lo schema di una sessione rubata. Resta spento finché
`AccountChange.SignalAfter` è null ed è soppresso fino a quell'istante:
impostalo quando i tuoi client inviano la prova, altrimenti ogni client non
ancora aggiornato lo genera. Il contatore
`tasselli.account_change.checks{operation,outcome}` conta i controlli di questa
modalità (vedi [osservabilità](/tasselli-dotnet/0.41.0/en/observability#account-change-counter)).

Cosa non impedisce: una persona che inoltra un secondo codice per una modifica
che richiede solo MultiFactor (un cambio di password, una registrazione, nuovi
codici di recupero), e una sessione rubata di un soggetto senza un fattore, il
cui livello di modifica è la password. La revoca di tutte le sessioni e delle
altre resta senza prova, così una vittima può sempre chiudere le altre
sessioni.

## Chiavi del dispositivo

Una chiave del dispositivo è il fattore `deviceKey`, valore 16 di
`StrongAuthenticationMethods`: una coppia di chiavi P-256 che un'app nativa crea
nell'hardware, registra da una sessione nativa fresca e usa poi per firmare un
messaggio fisso. Una firma verificata emette la stessa prova monouso di un codice
TOTP, a livello MultiFactor. Non è mai PhishingResistant e non è mai un accesso a
sé stante. Il lato app, con esempi Swift e Kotlin, il messaggio firmato e le
sequenze, è nella [guida all'app nativa](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor);
questa sezione è per l'host.

Registrala accanto agli altri metodi, con le opzioni della
[guida all'app nativa](/tasselli-dotnet/0.41.0/en/native-app#configure-the-host):

```csharp
builder.Services.AddStrongAuthentication(options =>
    options.Methods |= StrongAuthenticationMethods.DeviceKey);
builder.Services.AddTasselliIdentity(options =>
{
    options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey;
    options.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
    options.AllowRecoveryFactorReplacement = true; // with Mfa.Required or RequiredRoles
});
builder.Services.AddTasselliDeviceKeys(options => options.Clients = ["ios", "android"]);
```

L'avvio fallisce quando `DeviceKey` è in `Methods` senza `AddTasselliDeviceKeys` o al
contrario, quando un client elencato non è in `SessionHttpOptions.NativeClients`,
quando una modalità di attestazione diversa da `None` non ha un
`IDeviceKeyAttestationVerifier`, quando non c'è nessun `IAuthenticationAttemptLimiter`
registrato e quando `Mfa.AllowedFactors` conta `DeviceKey` con MFA richiesta mentre le
sessioni di recupero o la sostituzione dei fattori sono spente.

### Che cosa cambia nei contratti

- `AuthenticationAccount.DeviceKeys` è un membro init che contiene record
  `DeviceKeyCredential` (`Id`, `Name`, `PublicKey`, `Algorithm`, `ClientId`,
  `CreatedAt`, `LastUsedAt`, `Attestation`). Un payload senza chiavi del dispositivo
  risulta senza chiavi. Le chiavi stanno nel payload protetto con gli altri fattori,
  e una colonna di riepilogo `DeviceKeyCount` annullabile e righe
  `Hash("device-key:" + id)` in `authentication_credentials` mantengono una chiave
  pubblica unica tra gli account. `ReadFactorSummariesAsync` riporta `DeviceKeyCount`;
  nessuna vista di directory conta una chiave ai fini della conformità, perché non ha
  un client.
- `AuthenticationActor.ClientId` è l'id del client nativo della sessione, copiato dal
  client di sessione dall'autorità dell'host (lo fa l'autorità di Tasselli) e null per
  una sessione browser. Un `IStrongAuthenticationAuthority` personalizzato che
  costruisce policy proprie deve includere `DeviceKey` nei metodi che restituisce per
  la verifica rafforzata, altrimenti le chiavi del dispositivo rispondono
  `Authentication.MethodUnavailable` su quell'host, e deve impostare `ClientId` sui
  suoi attori.
- `AuthenticationFactor` acquisisce `ClientId` e `Attestation` (il verdetto), impostati
  solo per le chiavi del dispositivo. `FactorResetScope.DeviceKeys` vale 8 e `All`
  vale ora 15, quindi un reset attendibile dei fattori rimuove le chiavi.
- `StrongAuthenticationService` acquisisce `BeginDeviceKeyEnrollmentAsync`,
  `CompleteDeviceKeyEnrollmentAsync`, `BeginDeviceKeyStepUpAsync` e
  `CompleteDeviceKeyStepUpAsync`; il flusso di login aggiunge i propri avvio e
  completamento. `IStrongAuthenticationStore` acquisisce il metodo predefinito
  `HoldsDeviceKeyAsync`, che legge solo il segnale di chiave estranea.
- `ISessionPrincipalSource` acquisisce un overload di `ResolveAsync` che prende l'id del
  client. Il suo valore predefinito ignora il client, e una sorgente che giudica l'MFA
  deve sovrascriverlo: una sorgente che non lo sovrascrive ignora le chiavi del
  dispositivo, il che si chiude in modo sicuro.
- `AuthenticationCompletion` acquisisce `ActionChallengeId`, scritto solo quando è
  impostato, e `RedeemStepUpAsync` acquisisce un `actionChallengeId` facoltativo (vedi
  [prova un'azione con una chiave del dispositivo](/tasselli-dotnet/0.41.0/en/action-confirmation#prove-an-action-with-a-device-key)).

### Dove conta una chiave per una sessione

La gestione (registrare, rinominare, rimuovere, codici di recupero, il controllo di
bootstrap) conta le chiavi su ogni client. La verifica rafforzata, la sfida di azione,
il login e la conformità MFA contano una chiave solo sul client proprietario, e la
conformità solo quando gli `AllowedFactors` del soggetto per quel tenant includono
`DeviceKey`. Un browser la conta solo tramite
[un'approvazione nell'app](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key). Una regola di tenant tramite `RequireTasselliTenantMfaAsync` e un
provider di policy che varia `AllowedFactors` per tenant seguono la stessa regola. Il
suggerimento `factorElsewhere` segnala i rifiuti in cui l'unico fattore è una chiave di
un altro client (vedi la [guida all'app nativa](/tasselli-dotnet/0.41.0/en/native-app#let-another-client-say-where-the-key-is));
la risposta `MfaSetupRequired` del filtro di azione lo porta anche quando l'MFA non è
richiesta.

- Una registrazione di bootstrap, da una sessione Primary di un soggetto senza
  fattori, richiede il valutatore delle policy di identità che registra
  `AddTasselliIdentity`, per leggere `AllowedFactors`. Un servizio costruito senza di
  esso risponde 403 `Authentication.MethodUnavailable`.
- Un soggetto bloccato il cui unico fattore è una chiave del client del login viene
  informato del blocco solo dopo che la chiave ha firmato, come qualsiasi soggetto con
  un fattore. Su un altro client, o su un browser il cui login non offre
  l'approvazione, la chiave non conta, quindi viene informato subito.
- Il callback OIDC differito dell'accesso condizionale non ha un client nativo. Tratta
  un soggetto il cui unico fattore è una chiave del dispositivo come privo di fattori,
  quindi un `Deny` della policy termina il callback come login rifiutato lì invece che
  dopo il fattore. Un soggetto la cui policy consente l'approvazione lì ha un fattore.
- `/elevate` con una prova con chiave del dispositivo legata a un'azione risponde 400
  `Authentication.InvalidProof` con lo store EF, e non consuma nulla: la prova serve
  alla verifica della sua azione.
- Sotto una regola `RequireMultiFactor` della RFC 0002, una sessione con codice di
  recupero (garanzia Recovery) viene revocata al refresh successivo, come per i
  soggetti con TOTP. Chi ha perso la chiave accede con un codice di recupero,
  registra la chiave sostitutiva da quella sessione e accede di nuovo con essa.
- `/revoke-all` non tocca nessun fattore, quindi mantiene le chiavi.

### Approva una richiesta del browser con una chiave del dispositivo

Definita nella RFC 0011. Una persona il cui fattore è una chiave del dispositivo
completa un accesso, una verifica rafforzata, una conferma di azione o una modifica
dell'account avviati nel browser dall'app nativa che possiede la chiave, con il metodo
`deviceKeyApproval`, valore 32 di `StrongAuthenticationMethods`. Il browser mostra un
codice QR e un numero di due cifre, l'app firma, e il polling del browser stesso
riceve la risposta del login o la prova di verifica rafforzata. È disattivata finché
non la registri e non richiede né tabelle né migrazioni. Il lato app è nella
[guida all'app nativa](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app) e le
route sono nelle [route di identità](/tasselli-dotnet/0.41.0/en/identity-http#device-key-approval-routes).

Abilitala solo con un front end che conosce `deviceKeyApproval`: un soggetto il cui
unico metodo è l'approvazione non ottiene nulla di utilizzabile da un front end che
scarta il metodo.

```csharp
builder.Services.AddStrongAuthentication(options =>
    options.Methods |= StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval);
builder.Services.AddTasselliIdentity(options =>
{
    options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;
    options.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;
    options.AccountChange.Mode = AccountChangeMode.FreshFactor; // required
    options.AllowRecoveryFactorReplacement = true; // with Mfa.Required or RequiredRoles
});
builder.Services.AddTasselliDeviceKeys(options => options.Clients = ["ios", "android"]);
builder.Services.AddTasselliDeviceKeyApprovals(options =>
    options.Link = "https://app.example.com/approve"); // your page
```

| Opzione | Predefinito | Limiti |
| --- | --- | --- |
| `Link` | nessuno | Un URL https assoluto senza informazioni utente, query o frammento. Il codice QR è questo link con l'id dell'approvazione nel frammento |
| `Origin` | la prima voce di `BrowserOrigins` | Una di `SessionHttpOptions.BrowserOrigins`; l'app la mostra e il messaggio firmato la nomina |
| `Lifetime` | 2 minuti | Da 1 a 5 minuti; all'accesso mai oltre la continuazione |
| `MaximumNumberAttempts` | 3 | Da 1 a 5 numeri errati rifiutano un'approvazione |
| `RetryAfterSeconds` | 2 | Da 1 a 10, l'intervallo di polling comunicato al browser |
| `BeginLimit` | 20 all'ora | Approvazioni per soggetto, chiave `device-key-approval.begin.subject` |
| `LocationTimeout` | 1 secondo | Da 100 millisecondi a 3 secondi in cui l'avvio attende il tuo `IApproximateLocationResolver`; senza, non è usato |

L'avvio fallisce quando `DeviceKeyApproval` è in `StrongAuthenticationOptions.Methods`
senza `AddTasselliDeviceKeyApprovals` o il contrario, senza `AddTasselliDeviceKeys`,
quando `TasselliIdentityOptions.AccountChange.Mode` non è `FreshFactor`, quando `Link`
non è valido, quando `Origin` non è un'origine del browser o non ne è configurata
nessuna, quando un valore è fuori dai limiti, quando `StepUpMethods` o
`Mfa.AllowedFactors` includono il metodo e `Methods` no, e quando lo include
`Mfa.AllowedFactors` e non `StepUpMethods`. Anche un provider di policy che lo
permette ha bisogno del metodo in `StepUpMethods`, e l'avvio non può controllarlo. Il valore predefinito di
`AllowedFactors` resta `Totp | Passkey`. Finché le approvazioni sono registrate, un
provider di policy che restituisce la modalità di modifica dell'account `Session` è
trattato come `FreshFactor`, quindi un'approvazione inoltrata da un attaccante non
cambia mai una password o un fattore con la sola sessione.

**Dove conta un'approvazione.** "Consentita" significa che gli `AllowedFactors` del
soggetto hanno sia `DeviceKey` sia `DeviceKeyApproval`, anche per una regola di tenant,
e che un client di `DeviceKeyOptions.Clients` possiede una chiave.

| Decisione | Nativo, client proprietario | Browser, approvazione registrata e consentita | Browser negli altri casi |
| --- | --- | --- | --- |
| Metodo dove è richiesto MultiFactor (endpoint, azione, `RequireMultiFactor`) | `deviceKey` | `deviceKeyApproval` | nessuno |
| Conformità MFA con MFA richiesta | conta | conta | non conta, `factorElsewhere` |
| Secondo fattore al login | [come la chiave del dispositivo](/tasselli-dotnet/0.41.0/en/native-app#sign-in-on-this-device) | richiesta quando l'MFA richiesta o una regola di accesso chiede un fattore, mai altrimenti | nessuno |
| Livello di verifica rafforzata della sessione | MultiFactor | MultiFactor solo con MFA richiesta | invariato |
| Gestione dei fattori | conta | tramite un'approvazione `accountChange`, a MultiFactor | la chiave conta solo per il controllo della prima registrazione |

- È MultiFactor, mai PhishingResistant, con o senza attestazione. Non è offerta dove è
  richiesto PhishingResistant, non è mai un accesso a sé stante, non è mai offerta a un
  client nativo e non emette né usa mai un fattore ricordato.
- Senza MFA richiesta, avere una chiave non aggiunge mai un secondo fattore al login
  del browser: perdere il telefono non chiude la persona fuori dal web.
- Con MFA richiesta, quando l'approvazione è l'unico fattore consentito, il login la
  offre con `recovery` dove le sessioni di recupero sono ammesse. Se ci sono anche un
  TOTP o una passkey, è uno dei metodi.
- Una prova per un'azione o per una modifica dell'account è legata a quella. Una prova
  di modifica dell'account soddisfa i livelli di modifica MultiFactor, mai uno
  PhishingResistant.
- `/revoke-all`, una modifica della password o di un fattore e un incremento della
  versione di sicurezza chiudono tutte le approvazioni aperte del soggetto. Un codice
  più recente chiude il precedente dello stesso accesso o della stessa sessione del
  browser.

**Una sola regola di tenant.** Il login del browser non conosce nessun tenant, quindi
chiede l'approvazione solo per le regole globali e di ruolo e per le regole di accesso.
Quando solo una regola di tenant (`RequireTasselliTenantMfaAsync`) chiede l'MFA e una
persona ha solo una chiave del dispositivo, il browser accede senza l'approvazione e la
regola di tenant risponde 401 `Authentication.MfaLoginRequired`, che una verifica
rafforzata non può soddisfare. Dichiara il requisito per quei soggetti tramite
[`IIdentityPolicyProvider`](/tasselli-dotnet/0.41.0/en/identity-http#resolve-the-policy-from-the-product),
così il login la chiede.

**Mostra dove sembra essere il browser.** Registra un `IApproximateLocationResolver` e
l'app riceve con la richiesta una posizione approssimativa. Senza, non cambia nulla:
nessun indirizzo viene cercato e `location` è null. Tasselli non include dati di
geolocalizzazione, quindi la fonte, la sua licenza, la sua attribuzione e i suoi
aggiornamenti sono tuoi; una fonte che è un servizio web riceve l'indirizzo della
persona.

```csharp
// Your class over a geolocation database or service.
builder.Services.AddSingleton<IApproximateLocationResolver, GeoIpResolver>();

internal sealed class GeoIpResolver(IGeoDatabase database) : IApproximateLocationResolver
{
    public async ValueTask<ApproximateLocation?> ResolveAsync(
        IPAddress address, CancellationToken cancellationToken) =>
        await database.FindAsync(address, cancellationToken) is { } area
            ? new ApproximateLocation(area.CountryCode, area.Region, area.City, area.RadiusKilometers)
            {
                Latitude = area.Latitude,   // optional, for a map: both or neither
                Longitude = area.Longitude,
            }
            : null;
}
```

- È approssimativa ed è sbagliata abbastanza spesso: una rete mobile, una rete aziendale
  o una VPN spostano una persona di decine o centinaia di chilometri. Un attaccante può
  anche affittare un indirizzo vicino alla persona. La aiuta a notare una richiesta che
  arriva da lontano, e non è una prova né un controllo. Scrivi "approssimativa" sullo
  schermo.
- L'indirizzo è quello visto dal server, mai una posizione dichiarata dal browser. Il
  resolver viene chiamato una volta, all'avvio di un'approvazione, e solo per un
  indirizzo pubblico. Lavora in uno scope proprio, quindi un servizio scoped non contiene
  ciò che vi ha messo la richiesta, come il tenant.
- Dietro un BFF, attiva il suo
  [inoltro autenticato dell'indirizzo](/tasselli-dotnet/0.41.0/en/conditional-access#say-where-the-client-address-comes-from).
  Con l'inoltro attivo, una richiesta senza un indirizzo autenticato non ha posizione.
  Con l'inoltro spento, Tasselli non può distinguere il BFF da un browser, e l'app
  mostrerebbe il data center.
- Un'eccezione, nessuna risposta entro `LocationTimeout` o un valore fuori dai limiti
  non danno una posizione, e l'approvazione prosegue. I limiti sono quelli di
  `ApproximateLocation`; un nome vuoto ne è fuori, quindi passa null.
- Tasselli conserva meno di quanto gli dai. Oltre 100 km di raggio toglie la città e il
  centro, perché il centro restituirebbe la città; oltre 500 km toglie anche la regione.
  Un centro è arrotondato a un decimale di grado, circa 11 km, e il raggio è allora di
  almeno 11 km.
- La posizione è un dato personale. Resta nello stato protetto dell'approvazione finché
  l'app la approva o la rifiuta; quella di un'approvazione scaduta è eliminata con la sua
  riga, circa un'ora dopo. Di norma la toglie anche un codice più recente, ma
  un'approvazione sostituita può conservarla, sempre protetta, fino a quell'eliminazione.
  La vede solo l'app della stessa persona: il browser, l'audit, i log, le tracce, le
  metriche e il messaggio firmato non la portano mai. Il segnale `reported` nomina il
  paese. L'informativa alle persone è tua.

**Senza scansione.** L'app può anche [elencare le richieste in
attesa](/tasselli-dotnet/0.41.0/en/native-app#find-a-request-without-a-scan) della sua persona, al massimo le 3
più recenti dell'account, quindi chi apre l'app non ha bisogno del codice QR. Non serve
nessuna opzione. Per chiamare la persona nell'app, vedi
[sveglia l'app per un'approvazione](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval).

**Che cosa non impedisce.** Un proxy di phishing in tempo reale può mostrare alla
persona il codice e il numero veri, come può inoltrare un codice TOTP. Il numero
obbliga la persona a guardare lo schermo che ha chiesto l'approvazione; non prova che
quello schermo sia del prodotto. Nulla rileva un inoltro, e una posizione è solo un
indizio debole. Proteggi le operazioni sensibili con la
[conferma di azione](/tasselli-dotnet/0.41.0/en/action-confirmation) PhishingResistant, che un'approvazione
non soddisfa mai.

**Dopo un "Non sono stato io".** La persona ha rifiutato una richiesta che non è sua.
Tasselli scrive `Authentication.DeviceKeyApprovalReported` e alza il segnale High
`tasselli.device-key-approval.reported`, ma non cambia nessun metodo di
accesso e non chiude nessuna sessione. Con il push
[ferma anche i risvegli](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval) per un
po'. Né la riga
di audit né il segnale dicono per che cosa fosse la richiesta (l'app lo vede, e solo il
tag `purpose` del contatore degli esiti lo registra). Agisci per entrambi i casi: fai
cambiare alla persona la password o metti al sicuro il login primario, perché una
richiesta di accesso significa che qualcuno molto probabilmente lo possiede, e chiudi
le altre sessioni, perché una richiesta di verifica rafforzata o di azione viene da un
browser che ha già effettuato l'accesso.

**Per un host con un proprio store o una propria authority.**
`IStrongAuthenticationStore` acquisisce `UpdateChallengeAsync`, un membro predefinito
che lancia `NotSupportedException`: lo store EF lo implementa, e uno store dell'host lo
implementa prima di registrare le approvazioni. Una
`IStrongAuthenticationAuthority` personalizzata che costruisce le proprie policy
include `DeviceKeyApproval` nei metodi di login e di verifica rafforzata del browser,
altrimenti l'approvazione risponde `Authentication.MethodUnavailable`.

### Sveglia l'app per un'approvazione

`AddTasselliApprovalPush` sveglia il telefono quando un browser avvia un'approvazione,
così la persona tocca una notifica invece di scansionare un codice. È disattivato finché
non lo registri e non richiede né tabelle né migrazioni.

> Nessun relay ufficiale è ancora attivo, e non c'è un indirizzo predefinito. Registra un
> tuo `IApprovalWaker`, oppure imposta `Relay` su un relay che gestisci tu. L'avvio
> fallisce senza uno dei due.

```csharp
builder.Services.AddTasselliApprovalPush(options =>
    options.Relay = "https://relay.example.com");

// Or, for an app with a push service of its own, without a Relay:
builder.Services.AddTasselliApprovalPush(_ => { });
builder.Services.AddScoped<IApprovalWaker, ProductPush>();

internal sealed class ProductPush(IPushSender sender) : IApprovalWaker
{
    public async ValueTask<WakeOutcome> WakeAsync(
        string handle, TimeSpan expiresIn, CancellationToken cancellationToken) =>
        await sender.SendAsync(handle, "A request is waiting", expiresIn, cancellationToken)
            ? WakeOutcome.Sent
            : WakeOutcome.Forget; // the phone behind this handle is gone
}
```

| Opzione | Predefinito | Limiti |
| --- | --- | --- |
| `Relay` | nessuno | Un'origine https senza percorso; serve se non c'è un `IApprovalWaker` |
| `WakeLimit` | 5 all'ora | Approvazioni per soggetto che svegliano un telefono, chiave `device-key-approval.wake.subject` |
| `PauseAfterReport` | 1 ora | Da 0 a 24 ore senza risvegli dopo un "Non sono stato io"; 0 per nessuna pausa |

- L'app [salva un handle](/tasselli-dotnet/0.41.0/en/native-app#wake-the-phone) sulla sua chiave del dispositivo.
  Un avvio sveglia ogni telefono della persona che ne ha uno, sui client di
  `DeviceKeyOptions.Clients`. All'accesso questo avviene dopo la password: una password
  errata non sveglia mai un telefono.
- Un handle conta solo finché la sessione che lo ha salvato è viva. Dopo un logout, una
  revoca di una, delle altre o di tutte le sessioni, o la sua scadenza, il telefono resta
  muto finché l'app non accede e invia di nuovo l'handle. L'handle resta sulla chiave. Un
  host con un proprio `IInteractiveSessionStore` implementa `FindLiveSessionsAsync`:
  senza, nessun telefono viene svegliato.
- La risposta delle due route di avvio acquisisce `notified`. True significa che un
  risveglio è in coda, non che è arrivato. Quando è true mostra "Apri l'app sul
  telefono", e offri sempre il codice QR. `push: false` nel corpo di un avvio non chiede
  nessun risveglio; l'app elenca comunque la richiesta.
- `notified` è false, e l'approvazione vale come sempre, quando:
  - l'avvio ha `push: false`;
  - nessun telefono sui client elencati ha un handle e una sessione viva;
  - la persona è oltre `WakeLimit`, o nella pausa dopo un "Non sono stato io";
  - in questo processo attendono già 1.000 risvegli;
  - la richiesta non si è potuta aggiungere all'elenco dell'app, o una chiamata al
    database o al limitatore in questo passo è fallita.
- **Il numero ora conta di più.** Chi ha la password può far suonare il telefono. Il
  numero lo mostra la pagina, e né il risveglio né l'elenco lo contengono, quindi chi non
  ha avviato la richiesta non ha nulla da scrivere. Tienilo nella pagina che ha chiesto
  l'approvazione.
- Chi ha la password può anche esaurire `WakeLimit`, e le richieste della persona non
  svegliano più nessun telefono per il resto della finestra. Il codice QR e l'elenco
  funzionano ancora.
- Solo un "Non sono stato io" che viene salvato avvia la pausa. Una richiesta scaduta,
  sostituita da una più recente o già terminata risponde `Authentication.InvalidProof` e
  non ne avvia nessuna.
- La risposta non attende i risvegli. Partono 4 alla volta dalla memoria del processo, e
  non quando nel frattempo l'handle è stato tolto o è iniziata una pausa: uno perso
  in un riavvio costa alla persona un tocco. Un waker ha 3 secondi. Un errore è ritentato
  una volta dopo un secondo, e non parte nulla con meno di 10 secondi rimasti.
- `Forget` rimuove l'handle dalla chiave, a meno che l'app ne abbia già inviato un altro.
  `Asleep` lo mantiene. `Limited` non è ritentato.
- La chiamata al relay va solo a un indirizzo pubblico, non segue redirect e non porta
  dati di tracciamento. Contiene l'handle e i secondi rimasti: nessuna persona, prodotto,
  scopo o numero. Il relay vede comunque l'indirizzo del tuo server e quando ogni handle
  viene svegliato, quindi nominalo nella tua informativa sulla privacy.
- Un handle è un segreto nell'account protetto: chi lo possiede può svegliare il telefono
  e nient'altro. Sparisce con la sua chiave del dispositivo.
- Un ambiente di test che usa una copia di account reali sveglierebbe i telefoni di
  persone reali. Non registrare lì il push.

### Righe di audit

Ogni riga contiene solo il codice: nessun id di chiave, client o firma.

| Codice | Scritto quando |
| --- | --- |
| `Authentication.DeviceKeyEnrolled` | Una registrazione si completa |
| `Authentication.RecoveryDeviceKeyEnrolled` | Una registrazione si completa in una sostituzione di recupero |
| `Authentication.DeviceKeyVerified` | Una firma è verificata per una verifica rafforzata, una conferma di azione o un login (al posto di `Authentication.Verified`, che scrive una prova TOTP o passkey) |
| `Authentication.DeviceKeyAttestationRejected` | L'evidenza di attestazione manca con `Required` o è rifiutata |
| `Authentication.DeviceKeyAttestationUnavailable` | Il verificatore di attestazione lancia un'eccezione, supera il suo tempo massimo o restituisce un verdetto non valido; una riga per ogni richiesta fallita |
| `Authentication.FactorRemoved`, `Authentication.FactorRenamed` | Una chiave è rimossa o rinominata, come per ogni fattore |
| `Authentication.VerificationRejected` | Una firma fallisce, oppure un rifiuto di attestazione consuma un tentativo |
| `Authentication.RecoveryRegenerated` | La prima chiave con MFA richiesta emette codici di recupero, dopo la riga di registrazione |
| `Authentication.DeviceKeyApproved` | La firma dell'app approva una richiesta del browser, dopo `Authentication.DeviceKeyVerified`; il riscatto da parte del browser scrive `Authentication.Verified` |
| `Authentication.DeviceKeyApprovalRefused` | L'app rifiuta con `cancelled`, o viene inviato l'ultimo numero errato |
| `Authentication.DeviceKeyApprovalReported` | L'app rifiuta con `notMe` |
| `Authentication.PushHandleChanged` | L'app salva, sostituisce o rimuove l'handle che sveglia il suo telefono |
| `Authentication.PushHandleForgotten` | L'host rimuove un handle che non sveglia più nessuno |
| `Authentication.PushPaused` | Un rifiuto `notMe` ferma i risvegli per `PauseAfterReport`, dopo la propria riga; solo con il push |
| `Authentication.AccountChangeProofDeviceKeyApproval` | Una modifica di password o di fattori consuma la prova di modifica dell'account di un'approvazione |

`Authentication.DeviceKeyVerified` permette a chi controlla di distinguere un uso di
chiave del dispositivo da uno TOTP dopo il furto di un telefono sbloccato, con
`lastUsedAt` nell'elenco dei fattori. Una chiave che la persona registra o
rimuove emette anche gli eventi di sicurezza `FactorEnrolled` e `FactorRemoved`, con il
metodo `DeviceKey`. I segnali `tasselli.device-key.*` e i contatori
`tasselli.device_key.*` sono nel [rilevamento delle intrusioni](/tasselli-dotnet/0.41.0/en/intrusion-detection#device-key-signals)
e nell'[osservabilità](/tasselli-dotnet/0.41.0/en/observability#device-key-counters).

## Connessioni realtime

Il ticket TasselliSession riporta la scadenza dell'access token presentato e
gli hub mappati con MapTasselliRealtime si chiudono quando viene superata.
Il socket di una sessione revocata resta quindi aperto al massimo per una durata
dell'access token (5 minuti per impostazione predefinita, 15 al massimo). Il
registro di chiusura immediata descritto sotto lo chiude appena la
revoca viene confermata.

Ogni connessione si riconnette almeno una volta per durata dell'access token.
Ogni riconnessione riceve un nuovo connection id, quindi l'hub deve rientrare
nei propri gruppi in OnConnectedAsync. Le notifiche inviate durante
l'interruzione vanno perse: dopo la riconnessione i client ricaricano lo stato
corrente. Usa la riconnessione automatica di SignalR con un accessTokenFactory,
che viene atteso prima della negoziazione: i client browser rinnovano la
sessione cookie al suo interno (non in onreconnecting), i client nativi
restituiscono da lì un access token rinnovato. Rinnova prima di connetterti
quando il token è prossimo alla scadenza.

Un IInteractiveSessionStore personalizzato deve valorizzare
SessionState.TokenExpiresAt in ReadSessionAsync per ottenere questo
comportamento; in caso contrario la connessione non viene chiusa alla scadenza
dell'access token.


## Chiusura immediata alla revoca

`AddTasselliRealtime<THub>` aggiunge un filtro dell'hub a THub, e
`AddTasselliNotificationHub` lo aggiunge all'hub delle notifiche. Il filtro
registra ogni connessione dello schema TasselliSession con il suo id di
sessione e la sua chiave di soggetto prima che venga eseguito OnConnectedAsync
dell'hub. Una connessione aperta con una chiave API non viene chiusa subito ma
dalla riautenticazione periodica descritta sotto. Le connessioni di altri schemi
mantengono solo la chiusura alla scadenza, come ogni connessione di un hub senza il
filtro: `MapTasselliRealtime<THub>` aggiunge la chiusura alla scadenza, non il
filtro. Per avere la chiusura immediata su un hub mappato con esso, registra
quell'hub con `AddTasselliRealtime<THub>`. Ogni scrittura dei servizi Tasselli che termina sessioni pubblica un
`SessionEnd` dopo il commit: logout, revoca di una, di tutte o delle altre
sessioni, invalidazione del soggetto, avvio e fine di un'impersonazione (e le
impersonazioni terminate da una cascata, ciascuna con il suo id di sessione),
replay di un refresh token, scrittura della password con RevokeAll o
RevokeOthers, scrittura di un fattore che sposta la versione di sicurezza o
revoca le altre sessioni, reset amministrativo dei fattori, cancellazione del
soggetto e innalzamento alla registrazione di un fattore (`Raised`: la sessione
continua, terminano solo le credenziali emesse prima). `SessionEnd.Reason` è
uno dei valori di `SessionEndReasons`. Una connessione di impersonazione viene
registrata anche sotto l'account dello staff (il claim `tasselli:actor_key`),
quindi ogni fine dell'intero soggetto dello staff chiude le impersonazioni che
ha avviato, comprese quelle che una scrittura di un fattore, un reset dei
fattori o una cancellazione hanno terminato nello store senza segnalarle. Un prodotto che termina sessioni fuori
da questi servizi pubblica il proprio `SessionEnd`.

- `ISessionEndChannel` riceve ogni fine. La pubblicazione è attesa con un
  limite di 2 secondi; un canale che lancia un'eccezione o si blocca viene
  contato (`tasselli.session_end.channel_failures`, `channel_timeouts` sul meter
  `Tasselli.Authentication`) e non fa mai fallire la revoca. Il pacchetto non
  scrive log: imposta gli allarmi su quei contatori, perché un canale
  distribuito che fallisce lascia gli altri processi alla riautenticazione
  periodica. Le impersonazioni terminate vengono pubblicate in parallelo con lo
  stesso limite.
- `LocalSessionEndChannel` (aggiunto da AddTasselliRealtime) chiama
  `RealtimeConnectionRegistry.Apply` nello stesso processo. Un prodotto le cui
  revoche girano in un altro processo, o che esegue più istanze dell'hub,
  registra un canale che consegna ogni fine a tutti i processi dell'hub
  (pub/sub, un bus di messaggi) e lì chiama `Apply`, mittente compreso. L'avvio
  registra un avviso quando è registrato solo il canale locale;
  `TasselliRealtimeOptions.RequireDistributedChannel` lo trasforma in un errore
  di avvio. Il controllo vede solo che è registrato un altro canale; non può
  sapere se quel canale raggiunge tutti i processi dell'hub.
- `Apply` interrompe le connessioni corrispondenti: una sessione (solo di quel
  soggetto) oppure tutte le sessioni del soggetto tranne `KeepSessionId`. Una
  tombstone copre l'intervallo tra l'autenticazione dell'handshake e la
  registrazione (`HandshakeTimeout` dell'hub più 15 secondi, al massimo
  `TombstoneCapacity`, 10 000 per impostazione predefinita; quando è piena la
  più vecchia viene scartata e nella finestra successiva ogni connessione che
  si registra viene verificata).
- La riautenticazione periodica (`ReauthenticationInterval`, 60 secondi per
  impostazione predefinita, null la disattiva) autentica di nuovo ogni
  connessione registrata con le credenziali copiate dal suo handshake,
  distribuendo i controlli sull'intervallo, e la interrompe quando la sessione
  non si autentica più. Limita una consegna mancata a un intervallo.
  `ReauthenticationMode.Full` interroga anche la sorgente del principal;
  `StoreOnly` legge solo la riga della sessione e il suo token, per una sorgente
  del principal costosa da chiamare. Una connessione a meno di 5 secondi dalla
  scadenza dell'accesso viene lasciata alla chiusura per scadenza.
- Lo stesso controllo vale per le connessioni aperte con una chiave API, di
  `AddTasselliCredentialBearer` o `AddApiKey`: una chiave revocata le chiude entro un
  intervallo, 60 secondi per impostazione predefinita, e mai se imposti l'intervallo a
  null. Il controllo ripresenta l'intero handshake, quindi `AdmitAsync` ed
  `EvaluateAdmissionAsync` vedono gli stessi header, indirizzo, percorso, valori di
  route e certificato client, ma nessuna feature impostata da un tuo middleware.
  Un'ammissione `Unavailable` mantiene la connessione, quindi segnala così
  un'interruzione: un `AdmitAsync` che genera un'eccezione la chiude, e così uno snapshot
  delle chiavi più vecchio del suo `MaximumStaleAge`. Un controllo che dura più
  dell'intervallo, o più di 10 secondi, viene abbandonato e la mantiene; i controlli
  lenti ritardano quelli delle altre connessioni, quindi rispondi in fretta. Il controllo
  trova la chiave dal tipo di autenticazione della sua identità, quindi conserva quel
  tipo in una trasformazione dei claim. Una chiave che ha
  perso uno scope resta connessa: controlla lo scope nell'hub.
- Una sessione tiene al massimo `MaximumConnectionsPerSession` connessioni aperte,
  200 per impostazione predefinita, e una persona al massimo
  `MaximumConnectionsPerPerson` in tutte le sessioni, 1000 per impostazione
  predefinita, in ogni processo con l'hub; un'impersonificazione conta per il membro
  dello staff. Una in più viene chiusa mentre si connette, senza un nome, quindi il
  client può riprovare. Un posto torna libero quando la sua connessione si chiude o il
  suo keep-alive scade.
- Metriche sul meter `Tasselli.Realtime`: `tasselli.realtime.session_ends`,
  `connections_aborted`, `connections_refused`, `tombstone_hits`, `tombstones_dropped`,
  `reauthentication_failures`, `reauthentication_errors`. Nessun identificativo
  nei tag.

Lo schema `TasselliSession` controlla l'header `Origin`. Un hub che autorizza un altro
schema con cookie deve controllarlo da sé, prima dell'hub:

```csharp
app.Use((http, next) =>
{
    string? origin = http.Request.Headers.Origin;
    if (
        http.Request.Path.StartsWithSegments("/hubs")
        && origin is not null
        && origin != "https://app.example.com"
    )
    {
        http.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
    return next(http);
});
```

Cosa vede il client: una connessione già stabilita riceve una chiusura
dell'hub senza errore e senza `allowReconnect`, quindi né il client JS né
quello .NET si riconnettono da soli; SignalR non offre una chiamata pubblica
che dia un nome alla chiusura di una connessione in corso. Una connessione che
incontra una tombstone durante la registrazione viene rifiutata con una
chiusura il cui errore contiene `Authentication.SessionRevoked` (il testo ha un
prefisso, quindi confronta una sottostringa). Dopo un innalzamento alla
registrazione di un fattore la sessione continua, quindi una registrazione che
non supera il controllo perché porta ancora le vecchie credenziali riceve una
chiusura senza quel nome: il client rinnova e si riconnette. La correttezza non dipende mai
dal motivo della chiusura: un client che si riconnette si autentica di nuovo e
una sessione revocata riceve 401.

## Operazioni attendibili sui fattori

### Attore dell'audit

AuthenticationCommit.ActorKey e la colonna nullable ActorKey di
authentication_audit registrano quale operatore o servizio attendibile ha
avviato una modifica. Passa una chiave opaca di 1-128 caratteri tra lettere e
cifre ASCII, `.`, `_`, `:` o `-`, come un ID di directory o il nome di un
servizio. I testi con spazi o `@`, come un indirizzo email o un nome
visualizzato completo, vengono rifiutati. Il set di caratteri non può
riconoscere ogni nome di persona, quindi mantieni le chiavi opache per
convenzione. Tasselli continua a non avere un sink di audit pubblico: i
prodotti mantengono il proprio registro di audit e lo correlano alle righe di
Tasselli tramite l'ID dell'evento o la chiave dell'account.

Oltre a un commit dell'host che imposta AuthenticationCommit.ActorKey, tre
operazioni attendibili scrivono la chiave nelle proprie righe di audit:

- StrongAuthenticationService.ResetFactorsAsync la richiede.
- InteractiveSessionService.LiftRestrictionAsync accetta un actorKey
  facoltativo.
- IInteractiveSessionStore.InvalidateSubjectAsync ha un overload con un
  actorKey; l'overload senza chiave continua a scrivere null. Per uno store
  personalizzato il nuovo overload è un metodo di interfaccia predefinito che
  genera NotSupportedException finché lo store non lo implementa.

Ogni altra operazione, inclusi tutti i commit avviati dall'utente stesso, lascia
la colonna null.

### Reimpostare i fattori di un soggetto

StrongAuthenticationService.ResetFactorsAsync(subject, eventId, scope, actorKey)
è il percorso attendibile per gli operatori, per esempio un reset dell'MFA
avviato da un responsabile o da una CLI di supporto. Non legge la sessione di un
attore e non chiama IStrongAuthenticationAuthority, quindi l'host non deve
simulare un attore Recovery. L'host autorizza l'operatore in autonomia e non
collega mai questa chiamata a input anonimo o self-service.

FactorResetScope seleziona Totp, Passkeys, Recovery o All. In un solo commit
dell'account lo store rimuove i fattori selezionati, cancella i codici di
recupero quando non resta né TOTP né passkey, elimina le completion in sospeso,
rimuove le righe dell'indice delle passkey e incrementa CredentialVersion e
SecurityVersion esattamente una volta. La nuova SecurityVersion invalida ogni
sessione e refresh token esistente del soggetto su entrambi i profili; la
CredentialVersion blocca le challenge di registrazione o verifica avviate prima
del reset. Il commit scrive una sola riga di audit Authentication.FactorsReset
con la chiave dell'attore, non una riga per fattore.

Il lock sulla riga dell'account serializza il reset con registrazioni, rimozioni
o verifiche concorrenti: l'operazione che esegue il commit per seconda fallisce
con Authentication.Conflict o Authentication.InvalidProof e deve ripartire.
Passa un ID di evento di sicurezza stabile. Ripetere lo stesso ID restituisce
false senza un nuovo incremento delle versioni, quindi una riconsegna non
chiude le sessioni create dopo il reset. Lo stesso ID può anche guidare
InvalidateSubjectAsync per quell'evento; riusarlo per un altro soggetto genera
un'eccezione. Conserva le righe di audit per la finestra di riconsegna.

Un soggetto senza stato salvato non ha fattori da reimpostare, quindi la
chiamata restituisce false e non scrive nulla: né una riga dell'account né una
riga di audit. Un ID utente digitato male non può quindi creare uno stato
dell'account. Controlla il valore restituito quando l'operatore si aspetta che
il reset avvenga.

Un IStrongAuthenticationStore personalizzato continua a compilare: il nuovo
membro è un metodo di interfaccia predefinito che genera NotSupportedException
finché lo store non lo implementa.

### Leggere i riepiloghi dei fattori in blocco

IStrongAuthenticationStore.ReadFactorSummariesAsync(authority, userIds)
restituisce HasTotp, PasskeyCount, HasRecovery e CredentialVersion per ogni ID
utente distinto, nell'ordine di input, per viste di directory come lo stato MFA
di ciascun membro. Accetta al massimo AuthenticationFactorSummary.MaximumBatchSize
(500) ID distinti e rifiuta quelli non validi. Gli utenti senza stato salvato
risultano senza fattori e con versione 0. Lo store EF risponde con una sola query
sulle colonne di riepilogo non segrete di authentication_accounts e non decifra i
payload degli account. Ogni scrittura dell'account mantiene quelle colonne
allineate al payload.

Un accesso legge i fattori dall'account stesso. I controlli successivi, come
quello della sessione a ogni richiesta, usano il riepilogo. Anche un accesso può
usarlo quando l'host ha uno store proprio, o una propria
`ISessionPrincipalSource` attorno a quella di Tasselli.

Le righe scritte prima delle colonne di riepilogo le hanno vuote. Lo store
decifra solo quelle righe, in una seconda query limitata, finché non vengono
riscritte. Per eliminare questo fallback verifica
prima che il key ring di data protection di questo host decifri gli account
memorizzati con EfStrongAuthenticationStore.ProbeKeyRingAsync(sampleSize).
sampleSize va da 1 a 1000; ogni altro valore
genera ArgumentOutOfRangeException. Decifra i primi sampleSize payload in ordine
di chiave, come fa il backfill, e restituisce il numero di payload campionati e
quello dei payload non decifrati; un payload che non è base64url valido conta
come non decifrato. Sampled vale 0 quando la tabella non contiene account.
Fermati se Failed non è 0: un host che punta alla directory delle chiavi
sbagliata ottiene un key ring nuovo, e un riepilogo svuotato lì non potrebbe più
essere ricalcolato. Poi svuota una volta ogni riepilogo con
EfStrongAuthenticationStore.ClearFactorSummariesAsync(afterKey, batchSize), che
procede in ordine di chiave e restituisce la chiave da cui continuare, oppure
null quando non restano righe. Ogni batch decifra prima le
proprie righe e, se una non si decifra o non è base64url valido, genera
InvalidOperationException senza svuotare nulla; il messaggio contiene solo
conteggi. Anche un'esecuzione ripresa da una chiave salvata viene verificata. La
verifica e lo svuotamento leggono le righe degli account in streaming, quindi in
memoria c'è un solo payload protetto alla volta:

```csharp
FactorKeyRingProbe probe = await store.ProbeKeyRingAsync(100, cancellationToken);
if (!probe.Succeeded)
{
    throw new InvalidOperationException("The key ring cannot decrypt accounts.");
}
string? key = null;
do
{
    key = await store.ClearFactorSummariesAsync(key, 500, cancellationToken);
} while (key is not null);
```

Poi esegui EfStrongAuthenticationStore.BackfillFactorSummariesAsync(batchSize)
finché non restituisce 0. Il backfill carica ancora le righe intere di ogni
batch, fino a 1000 righe con payload fino a 1 MiB, quindi usa una dimensione del
batch di 100. Verifica con
EfStrongAuthenticationStore.CountPendingFactorSummariesAsync(), che deve
restituire 0. Un conteggio pari a 0 significa che nessuna riga è senza
riepilogo; solo lo svuotamento e il backfill dopo l'aggiornamento rendono
corretto ogni valore. Nel frattempo le letture restano corrette grazie al
fallback che decifra, e le scritture concorrenti di questa versione sono sicure.
Uno store personalizzato continua a compilare: il nuovo membro è un metodo di
interfaccia predefinito che genera NotSupportedException.

## Sessioni con restrizioni

Usa una sessione con restrizioni quando un utente può accedere ma deve prima
completare un passaggio di configurazione, per esempio registrare un nuovo
fattore dopo un reset. Imposta SessionPrincipal.Restriction su una
SessionRestrictionPolicy con il tipo (SetupRequired, EnrollmentOnly o
PasswordChangeRequired) e una durata massima compresa tra 1 minuto e 1
giorno. Al login lo store limita la
scadenza assoluta della sessione a quella durata e salva la restrizione nel
record protetto della sessione. SessionState.Restriction riporta il tipo e la
scadenza limitata.

Il gestore TasselliSession rifiuta una sessione con restrizioni su ogni
endpoint che non la ammette esplicitamente, prima che venga eseguita qualsiasi
policy di autorizzazione: RequireAuthorization semplice, policy personalizzate,
RequireTasselliPermission e hub realtime vedono tutti una richiesta non
autenticata e rispondono 403 Authentication.SessionRestricted. Il controllo usa
l'endpoint risolto dal routing, quindi UseRouting deve precedere
UseAuthentication; senza endpoint una sessione con restrizioni viene sempre
rifiutata. Ammetti gli endpoint con AllowRestrictedSession(kinds), oppure senza
tipi per qualsiasi restrizione. Tra le route di Tasselli, GET /me la ammette e
restituisce la restrizione, mentre refresh e logout funzionano perché usano la
credenziale di refresh. Le route di revoca non la ammettono. [MapTasselliIdentity](/tasselli-dotnet/0.41.0/en/identity-http) mappa già ammesse le route di
registrazione dei fattori; un host con propri endpoint di registrazione li ammette
esplicitamente. Sugli endpoint ammessi il
principal contiene il claim tasselli:session_restriction e
SessionHttpIdentityFeature espone la restrizione. RequireUnrestrictedSession()
su un endpoint, o su un AuthorizationPolicyBuilder, nega le sessioni con
restrizioni anche all'interno di un gruppo ammesso.

Il refresh mantiene la restrizione salvata e non estende mai la scadenza
limitata, sia con il profilo browser a cookie sia con il profilo nativo bearer,
e il binding del client scade insieme alla sessione. La fonte del principal può
aggiungere una restrizione a una sessione esistente a ogni richiesta, ma non può
rimuovere quella salvata. L'unico modo per rimuoverla è
InteractiveSessionService.LiftRestrictionAsync, una transizione attendibile lato
server che l'host chiama quando la propria condizione è soddisfatta: fallisce
con Authentication.SessionRestricted finché il principal riporta ancora una
restrizione, scrive un audit Authentication.SessionRestrictionLifted e mantiene
la durata limitata. Per una sessione con la durata normale serve un nuovo
accesso. Gli host che chiamano direttamente
InteractiveSessionService.AuthenticateAsync invece del gestore devono chiamare
loro stessi SessionIdentity.RequireUnrestricted; i metodi di revoca del servizio
rifiutano già le sessioni con restrizioni. Dietro UseTasselliExceptionHandler,
l'eccezione che genera risponde 403 Authentication.SessionRestricted con il
traceId della richiesta invece di un 500. Se uno store personalizzato
restituisce una concessione di login senza la restrizione richiesta o con una
durata maggiore, il servizio la revoca e rifiuta il login.

La restrizione è salvata nella colonna protetta esistente della sessione, quindi
non serve una modifica dello schema.

`PasswordChangeRequired` contrassegna una sessione la cui password
non rispetta più la policy con `RequireChangeAtLogin` (consulta
[rendi più severa la policy](/tasselli-dotnet/0.41.0/en/passwords#tighten-the-policy-without-locking-anyone-out)).
Le route di identità la ammettono sulle route di riparazione delle credenziali:
`/state`, `/password`, la riautenticazione con password, le route dei fattori e i
codici di recupero. Tasselli rimuove una restrizione `SetupRequired` o
`PasswordChangeRequired` salvata dopo un cambio di password o una registrazione
solo quando la sorgente dei principal non restituisce più alcuna restrizione,
quindi un soggetto che deve entrambe le riparazioni le esegue entrambe.

### Indica una policy di sessione con la restrizione

Una restrizione del prodotto può indicare la policy di sessione del
principal limitato, così il prodotto non deve più avvolgere
`TasselliSessionPrincipalSource` per adattarla. Imposta
`SessionRestrictionPolicy.Policy` sulla restrizione che restituisce
`IAuthenticationFactsSource.GetPrincipalAsync`:

```csharp
return new AuthenticationPrincipalFacts(subject, roles)
{
    Restriction = new(SessionRestrictionKind.EnrollmentOnly, TimeSpan.FromHours(1))
    {
        Policy = new(
            AuthenticationAssurance.Primary,
            StrongAuthenticationMethods.Primary | StrongAuthenticationMethods.Passkey,
            TimeSpan.FromMinutes(30)
        ),
    },
};
```

`TasselliSessionPrincipalSource` usa allora quella policy per il principal al
posto di quella che costruisce dalle opzioni. La policy indicata può solo
rendere più severa quella policy, campo per campo: `RequiredAssurance` e
`LoginRequiredAssurance` devono soddisfare i valori delle opzioni, `Methods`
deve esserne un sottoinsieme, `MaximumAuthenticationAge` ed
`ElevationLifetime` non possono essere più lunghi, `AllowRecoverySessions` e
l'elevazione solo dove le opzioni li consentono, e la `Revocation` effettiva
(null vale `SessionRevocationPolicy.Default`) non può essere più debole per
livello, durata o ambiti consentiti. Una policy più permissiva o non valida
nega l'ammissione, come i dati non validi. Un soggetto con un fattore riceve
dalle opzioni `LoginRequiredAssurance` MultiFactor, quindi una policy indicata
che lo lascia null nega quel soggetto. La policy viene risolta di nuovo a ogni
richiesta, refresh compreso, e non viene mai salvata con la sessione. Si
applica anche a una sessione di impersonificazione del soggetto limitato,
valutata sull'autenticazione copiata dello staff come la policy delle opzioni.
Le restrizioni derivate (`SetupRequired`, `PasswordChangeRequired`) mantengono
la policy delle opzioni, e una tua sorgente dei principal decide da sé.

## Elevazione della sessione

Un'elevazione della sessione permette a una sola
verifica rafforzata recente di coprire per qualche minuto le chiamate sensibili
successive, invece di richiedere una prova per ogni chiamata. Il client
completa la verifica rafforzata come oggi e poi invia la prova a
`POST /auth/session/browser/elevate` o `POST /auth/session/native/elevate`
con il corpo `{ "proof": "..." }`. La route appartiene allo schema
TasselliSession, quindi il profilo browser richiede il token X-Session-CSRF
e il profilo nativo l'header X-Session-Binding. La risposta è
`{ "session": ... }` con `elevatedUntil` e `elevatedAssurance` (il valore
numerico del livello di garanzia, come per `assurance`), restituiti anche da
GET /me; entrambi sono null quando non c'è una finestra aperta. Una prova
mancante o rifiutata risponde 400 (Authentication.InvalidProof o
Authentication.InvalidInput) e lascia la sessione invariata; un token CSRF
mancante, un binding errato o una sessione scaduta rispondono 401 come nelle
altre route di sessione.

L'elevazione è disattivata due volte. SessionPolicy.ElevationLifetime è null
per impostazione predefinita; impostalo tra 1 e 15 minuti
(SessionPolicy.MaximumElevationLifetime), 5 minuti sono un buon punto di
partenza. Un valore fuori da questo intervallo fallisce con
Authentication.InvalidPolicy e, finché è null, la route risponde 403
Authentication.ElevationUnavailable. L'host deve anche copiare la finestra
nell'attore che costruisce dalla sessione convalidata. Mantieni l'ora di
accesso e il livello di garanzia propri della sessione; non incorporarvi mai
l'elevazione:

```csharp
SessionHttpIdentityFeature session = http.Features.Get<SessionHttpIdentityFeature>()!;
SessionAuthentication login = session.Identity.Session.Authentication;
var actor = new AuthenticationActor(
    login.Subject,
    session.Client.Binding,
    login.AuthenticatedAt,
    login.Assurance,
    login.SecurityVersion
)
{
    Elevation = session.Identity.Session.Elevation,
};
```

Solo le prove StepUp elevano la sessione: TOTP (MultiFactor), una passkey con
verifica dell'utente (PhishingResistant, Primary senza verifica dell'utente) e
CompletePrimaryStepUpAsync (Primary). I codici di recupero non elevano mai. La
prova deve essere legata al binding della sessione, la sua ora di
autenticazione deve rientrare in ElevationLifetime e il suo metodo deve essere
in SessionPolicy.Methods. Lo store la consuma nella transazione della sessione
sotto il lock della riga dell'account e scrive un solo audit
Authentication.SessionElevated. Ripetere la richiesta con la stessa prova dopo
una risposta persa restituisce la finestra corrente senza un'altra scrittura.
Una prova più debole non sostituisce una finestra più forte già aperta e non
viene consumata, quindi si può ancora riscattare.

La finestra parte dall'ora di autenticazione della prova, non dalla richiesta,
e termina dopo ElevationLifetime o alla scadenza assoluta della sessione, se
precede. Ogni richiesta applica la policy corrente: una durata più breve
accorcia la finestra, mentre una durata null o un metodo tolto dalla policy la
eliminano. Il refresh mantiene la finestra e non la estende mai.
SessionState.Elevation la riporta e il principal TasselliSession riceve il
claim tasselli:elevated_until (secondi Unix). Il claim è solo indicativo,
da usare per la visualizzazione: autorizza le operazioni sensibili con
RequireCurrentAssuranceAsync, mai con il claim.

StrongAuthenticationService.RequireCurrentAssuranceAsync() esegue prima il
controllo esistente sulla sessione. Solo se fallisce prova l'elevazione
dell'attore con la stessa policy dell'operazione: il livello di garanzia
richiesto, il metodo abilitato sia nelle opzioni sia nella policy, un'ora di
autenticazione entro MaximumAuthenticationAge e le versioni di sicurezza,
sessione e credenziali correnti. Se nessuno dei due passa, genera l'errore del
controllo sulla sessione, quindi i codici sono quelli delle versioni
precedenti. RequireCurrentAssuranceAsync(false) ignora l'elevazione.
RedeemAsync non cambia e consuma ancora una prova per richiesta. Registrazione
e rimozione dei fattori, rigenerazione dei codici di recupero, login e revoca
delle sessioni non accettano mai un'elevazione.

Logout, revoca della sessione o di tutte le sessioni, InvalidateSubjectAsync,
un reset dei fattori e una modifica dei fattori con
FactorChangeSessionEffect.RevokeAll terminano la sessione e la sua finestra.
Una modifica dei fattori che conserva le sessioni elimina la finestra e
mantiene la sessione. Una sessione con restrizioni non può essere elevata (403
Authentication.SessionRestricted) e una restrizione aggiunta dalla fonte del
principal nasconde una finestra aperta. Non esiste una route per
chiudere prima una finestra; scade da sola.

Quando ElevationLifetime è impostato e l'host copia Elevation nell'attore, ogni
chiamata a RequireCurrentAssuranceAsync senza parametri è idonea all'elevazione:
passa con una finestra aperta. Le azioni da proprietario gestite dall'host, come
cambiare l'indirizzo email, aggiungere un amministratore, modificare i dati di
pagamento o trasferire la proprietà, devono chiamare
RequireCurrentAssuranceAsync(false) o riscattare una prova propria con
RedeemAsync.

La finestra è salvata nella colonna protetta della sessione, quindi non serve
una modifica dello schema. Un IInteractiveSessionStore personalizzato non richiede
modifiche: il membro ElevateSessionAsync è un metodo di interfaccia
predefinito che genera NotSupportedException finché lo store non lo implementa,
e ElevateAsync lo riporta come Authentication.ElevationUnavailable (403 sulla
route).

### Innalzamento dopo la registrazione di un fattore

La registrazione di un fattore completata sulle route di
identità con una prova di verifica rafforzata recente di metodo Primary
(riautenticazione con password, riautenticazione tramite provider
o CompletePrimaryStepUpAsync) porta una sessione
Primary a MultiFactor, a differenza di un'elevazione, che non cambia mai il
livello di garanzia della sessione. L'innalzamento mantiene l'id della
sessione, il metodo del primo fattore e il suo istante di autenticazione,
quindi i controlli di freschezza misurano ancora dall'accesso originale, e non
apre alcuna finestra di elevazione. Sostituisce ogni token di accesso e di
refresh della sessione nella stessa transazione e scrive un audit
Authentication.SessionAssuranceRaised; un vecchio token di refresh viene poi
rifiutato come sessione non valida, senza la revoca per riuso. Le sessioni con
restrizioni, Recovery e di impersonificazione non vengono mai innalzate, né una
sessione che dimostra solo un secondo fattore o nulla.
VerifiedAuthentication e ChallengeStepUp riportano il Method e il SessionId
della prova, e la prova deve essere emessa per la sessione che innalza, così un
host può riconoscere una prova primaria. Vedi [registrazione dei
fattori](/tasselli-dotnet/0.41.0/en/identity-http#set-the-mfa-and-reauthentication-policy) per le
condizioni e la risposta. Un IInteractiveSessionStore personalizzato continua a
compilare: il nuovo membro RaiseSessionAssuranceAsync è un metodo di
interfaccia predefinito che genera NotSupportedException finché lo store non lo
implementa, e la route lascia allora la sessione com'era e risponde
`signInAgainForMfa`. Il livello innalzato è salvato nella colonna protetta
della sessione, quindi non serve una modifica dello schema.

### Gestire le risposte di /elevate

Decidi in base a `code`, non solo allo stato: 403 copre anche
Authentication.ClientRejected, che il client riceve quando invia la richiesta
alla route dell'altro profilo.

| Risposta | Prova consumata | Azione del client |
| --- | --- | --- |
| 200 | Sì, oppure conservata quando è già aperta una finestra più forte | Ripeti la richiesta sensibile |
| 400 Authentication.InvalidInput | No | Richiesta malformata: non JSON, un membro sconosciuto o mancante, un corpo oltre 8 KB, oppure una prova vuota, più lunga di 128 caratteri o con caratteri di controllo. Correggi il client; non chiedere nulla all'utente |
| 400 Authentication.InvalidProof | No | La prova non è riscattabile: sconosciuta, già consumata, scaduta, legata a un'altra sessione, più vecchia di ElevationLifetime, un codice di recupero, oppure con un metodo fuori dalla policy. Chiedi una nuova verifica rafforzata |
| 403 Authentication.SessionRestricted | No | Porta l'utente al flusso che rimuove la restrizione, poi eleva |
| 403 Authentication.ElevationUnavailable | No | L'elevazione è disattivata o lo store non la supporta; invia invece una prova di verifica rafforzata con ogni richiesta sensibile |
| 401 Authentication.InvalidSession | No | Sessione scaduta o revocata, un errore di CSRF, origine o binding, oppure un cambio della versione di sicurezza o di sessione dell'account; gestiscilo come nelle altre route di sessione |

Lo store consuma la prova e scrive la finestra in un'unica transazione, quindi
dopo un 5xx o un timeout sono avvenute entrambe le cose o nessuna delle due.
Invia di nuovo la stessa prova: 200 significa che la finestra aperta da quella
prova è ancora aperta, mentre Authentication.InvalidProof significa che
nessuna finestra aperta deriva da essa, quindi chiedi una nuova verifica
rafforzata. Il client non ha bisogno di GET /me per saperlo.

La Tasselli non applica alcun rate limiter a /elevate. Un 429 può arrivare
solo da un limiter dell'host o del proxy, che rifiuta la richiesta prima che
l'endpoint venga eseguito, quindi la prova non è consumata e può essere inviata
di nuovo finché è valida.

Una prova ottenuta prima di un refresh della sessione eleva anche dopo, perché
il refresh mantiene il binding della sessione. Il logout, la revoca di tutte le
sessioni e ogni evento che cambia la versione di sicurezza o di sessione
dell'account la invalidano.

I valori numerici di `elevatedAssurance` sono 0 None, 1 Primary,
2 Recovery, 3 MultiFactor, 4 PhishingResistant. È una stringa solo quando
l'host registra JsonStringEnumConverter nelle opzioni JSON HTTP.

## Requisiti di garanzia degli endpoint e punto di estensione dell'attore

Un `AssuranceRequirement(level, maximumAge)` è la
soglia di un endpoint in aggiunta alla policy di verifica rafforzata dell'host.
Il livello è Primary, MultiFactor o PhishingResistant e l'età va da 10 secondi
a 1 giorno; per qualsiasi altro valore il costruttore genera
`ArgumentOutOfRangeException`. Due overload lo accettano:

```csharp
await authentication.RequireCurrentAssuranceAsync(
    new AssuranceRequirement(AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(10)),
    acceptElevation: false,
    cancellationToken);

VerifiedAuthentication verified = await authentication.RedeemAsync(
    proof,
    subject,
    AuthenticationPurpose.StepUp,
    new AssuranceRequirement(AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(10)),
    cancellationToken);
```

Si applica il più restrittivo tra endpoint e policy: entrambi i livelli devono
essere soddisfatti e vale l'età più breve, quindi un requisito può rendere la
policy più severa ma mai allentarla. `RedeemAsync` con un minimo risponde
`Authentication.InvalidProof` per una prova sotto il livello o più vecchia
dell'età e non la consuma. Gli overload esistenti mantengono il loro
comportamento. `RequireTasselliAssurance` su un endpoint usa questi overload;
consulta i [requisiti degli endpoint](/tasselli-dotnet/0.41.0/en/authorization#combine-permission-and-assurance).
Dove Tasselli legge da sé l'header di verifica rafforzata, una
prova che supera ogni altro controllo ma è sotto il livello o sotto la garanzia
della sessione stessa viene consumata e la richiesta riceve la risposta di una
richiesta senza prova (vedi
[invia una prova di verifica rafforzata con una richiesta](/tasselli-dotnet/0.41.0/en/identity-http#send-a-step-up-proof-with-a-request));
`RedeemAsync` chiamato dall'host mantiene la risposta descritta sopra.

`RequireCurrentAssuranceAsync` indica quale prova risolve
un'autenticazione più vecchia dell'età. Genera `Authentication.StepUpRequired`
quando l'account ha un TOTP o una passkey che le opzioni e la policy di verifica
rafforzata accettano, la policy imposta `AllowStepUpFromExistingSession` e la
sessione non è un'impersonificazione: la risolve una prova di verifica rafforzata
TOTP o passkey. Altrimenti genera
`Authentication.ReauthenticationRequired`, che risolvono solo una prova Primary
(riautenticazione con password o provider, oppure `CompletePrimaryStepUpAsync`)
o un nuovo login, e una prova Primary soddisfa solo un livello Primary. Un
livello che la sessione non raggiunge resta `StepUpRequired`. La registrazione e
la rimozione dei fattori e la rigenerazione dei codici di recupero usano la
stessa regola sui fattori dell'account, quindi una prima registrazione mantiene
`ReauthenticationRequired`. Il completamento del login, la verifica rafforzata
Primary e la policy di sessione, dove serve solo una nuova prova primaria,
mantengono `ReauthenticationRequired`.

`AuthenticationActorScope` è un servizio scoped, uno per richiesta e non per
uso concorrente al suo interno. `RunAsAsync(actor, body)` è un punto di
estensione attendibile dell'host: mentre `body` è in esecuzione, uno
`StrongAuthenticationService` costruito con lo scope usa quell'attore invece di
chiamare `IStrongAuthenticationAuthority.GetActorAsync`. Le chiamate si
annidano e l'attore precedente torna quando `body` termina, anche in caso di
eccezione. I flussi di Tasselli (login e riautenticazione con password,
login con passkey, route di identità e wrapper del livello di garanzia)
agiscono sempre attraverso di esso, quindi funzionano con qualsiasi authority
dell'host, anche una che mantiene stato per richiesta. Costruisci l'attore solo
da stato verificato sul server, mai dall'input della richiesta; i flussi
anonimi di Tasselli usano un soggetto null.

Quando il wrapper del livello di garanzia ha riscattato una prova di verifica
rafforzata per la richiesta, `AuthenticationActorScope.StepUp` la contiene e
ogni attore che il servizio legge per lo stesso soggetto riceve il livello di
garanzia e l'ora di autenticazione della prova. La sovrapposizione si applica
solo quando la versione di sicurezza dell'attore coincide con quella della
prova e la prova non abbassa il livello di garanzia dell'attore o della
sessione; l'elevazione dell'attore resta invariata. L'attore deve usare il
binding di sessione della richiesta, `SessionClient.Binding`, come
nell'esempio di elevazione sopra. Un attore con un binding diverso per lo
stesso soggetto è un errore dell'host: il servizio genera
`InvalidOperationException` invece di applicare o ignorare la prova.

All'interno di una [sessione di impersonificazione](/tasselli-dotnet/0.41.0/en/strong-authentication#impersonate-a-user-as-staff)
ogni controllo di garanzia risponde 409 `Impersonation.ActorRefused`, sia
`RequireTasselliAssurance` sia `RequireCurrentAssuranceAsync` a livello di
servizio (tutti e tre gli overload pubblici), perché altrimenti
l'autenticazione MultiFactor recente del membro dello staff soddisferebbe un
controllo di verifica rafforzata del prodotto, come la modifica di un conto di
pagamento, come se fosse il destinatario. Un endpoint che deve funzionare
durante l'impersonificazione dichiara `.AllowImpersonation()`; questo fa
eseguire il confronto del livello di garanzia sull'autenticazione copiata dallo
staff e non accetta mai una prova di verifica rafforzata, che resta vietata
durante l'impersonificazione. `AuthenticationActor` acquisisce `Impersonator`,
il `SessionActor` dello staff, e `ImpersonationAllowed`. Un'authority dell'host
che costruisce da sé `AuthenticationActor` deve copiare entrambi dalla sessione;
anche le route di Tasselli rifiutano a livello di route, quindi un'authority
che se ne dimentica perde solo il controllo a livello di servizio.

`StrongAuthenticationService` ha un costruttore che riceve lo scope prima del
verificatore di passkey opzionale. `AddStrongAuthentication` registra il
servizio per tipo e il container sceglie quel costruttore, così lo
scope dell'attore si applica che sia registrato o meno un verificatore di
passkey, e uno store o un'authority mancante fa ancora fallire
`ValidateOnBuild`. Il costruttore a 5 argomenti resta per i chiamanti esistenti.

### Limita i codici TOTP di una verifica rafforzata

Con un `IAuthenticationAttemptLimiter` registrato, per esempio da
`AddTasselliPasswordStore`, un codice TOTP dato per una verifica rafforzata viene
controllato solo dopo aver preso un tentativo della sessione e uno del soggetto,
qualunque sia la challenge:

| Chiave | Conta | Limite | Opzione di `TasselliIdentityOptions` |
| --- | --- | --- | --- |
| `mfa.step-up.session` | I codici di una sessione | 5 ogni 15 minuti | `SecondFactorPairLimit` |
| `mfa.step-up.subject` | I codici di un soggetto da qualsiasi sessione | 10 ogni 15 minuti e 50 al giorno | `SecondFactorSubjectLimits` |

È `StrongAuthenticationService.CompleteVerificationAsync` a prendere i tentativi,
quindi coprono anche una prova di modifica dell'account, la verifica rafforzata di
una conferma di azione e un tuo endpoint che chiama il servizio. Un codice giusto
restituisce i suoi tentativi. Quando una chiave è piena il codice non viene
controllato: la chiamata lancia `Authentication.AttemptsExceeded` con
`RetryAfterSeconds`, la route di identità risponde 429 con `Retry-After` e viene
generato il segnale `tasselli.step-up.limit`, al massimo uno per soggetto e ora.
Una chiave del soggetto piena ferma la verifica rafforzata TOTP di ogni sessione
del soggetto finché la finestra non scorre. Anche una sessione rubata può riempirla:
quando non è stato l'utente a causare il segnale, termina le altre sessioni del
soggetto. Il secondo fattore di un login ha gli
stessi limiti sotto chiavi proprie, quindi una verifica rafforzata non consuma mai
i suoi tentativi. Senza `AddTasselliIdentity` valgono i numeri predefiniti.

Senza un limiter un codice ha solo i tentativi della sua challenge, e una sessione
può iniziare un numero qualsiasi di challenge: l'avvio registra un avviso nel log
quando `StrongAuthenticationOptions.Methods` contiene `Totp`. Registra un limiter,
oppure limita le richieste ai tuoi endpoint di verifica rafforzata. Non ha un
limiter nemmeno un servizio che costruisci con `new` o che risolvi insieme a un
tuo `AuthenticationActorScope`. Un tuo login che chiama
`CompleteVerificationAsync` con `AuthenticationPurpose.Login` non prende tentativi:
prendili prima della chiamata. I codici di recupero, le passkey e le device key non
vengono contati.

## Avvia una sessione transitoria

Un login che non deve sopravvivere al browser, come
un login "non ricordarmi" su un computer condiviso, passa
`new SessionLoginOptions { Persistent = false }` all'overload di
`InteractiveSessionService.LoginWithInformationAsync`; gli altri overload
equivalgono a `Persistent = true`. `/auth/session/{profile}/login` e le route di
login di Tasselli accettano un membro `persistent` facoltativo, e ometterlo non
cambia nulla.

Una sessione transitoria è limitata a
`InteractiveSessionOptions.TransientAbsoluteLifetime` (12 ore, almeno 1 minuto; il
valore effettivo è al massimo `AbsoluteLifetime`), che il servizio passa come
`SessionStart.AbsoluteLifetime`, quindi il limite vale anche quando uno store
ignora il flag. I suoi cookie del browser di accesso, di rinnovo e di binding non
hanno `Expires`, al login e a ogni rinnovo, letti da `SessionState.Persistent`; i
client nativi ottengono solo il limite di durata. Il flag risiede nella colonna
nullable `interactive_sessions.Persistent`, e null viene letto come persistente.

## Dai un nome all'account negli autenticatori

Alla registrazione di una passkey il verificatore
nativo invia un'entità utente WebAuthn con nome uguale allo `UserId` del
soggetto e nome visualizzato `Account`, e l'URI di attivazione TOTP etichetta
l'account con lo stesso `UserId`, quindi gli autenticatori mostrano un valore
opaco. Registra un `IAccountDisplayNameSource` per fornire i nomi che mostrano,
come l'email di accesso e il nome della persona:

```csharp
public sealed class DirectoryAccountNames(IUserDirectory directory)
    : IAccountDisplayNameSource
{
    public async ValueTask<AccountDisplayNames?> DescribeAsync(
        AuthenticationAccount account,
        CancellationToken cancellationToken
    )
    {
        UserProfile? user = await directory.FindAsync(
            account.Subject.UserId,
            cancellationToken
        );
        return user is null ? null : new(user.Email, user.FullName);
    }
}

services.AddScoped<IAccountDisplayNameSource, DirectoryAccountNames>();
services.AddNativePasskeys(options =>
{
    options.RelyingPartyId = "example.com";
    options.Origins = ["https://app.example.com"];
    options.RelyingPartyName = "Example";
});
```

La registrazione di una passkey usa `Name` e `DisplayName` per l'entità utente.
L'attivazione TOTP usa `Name` come parte account dell'etichetta `otpauth://`,
dopo `StrongAuthenticationOptions.Issuer` e i due punti, con la codifica
percentuale richiesta dal formato Key URI: con la sorgente sopra e
`Issuer = "Example"`, l'app mostra `Example:ada@example.com`. `RelyingPartyName`
vale solo per le passkey. Un `Name` che contiene `:` sposterebbe la separazione
dall'issuer, quindi per il TOTP torna allo `UserId`.

Tasselli risolve la sorgente dallo scope della richiesta a ogni registrazione
di passkey e attivazione TOTP, anche sulle route di identità. Uno
`StrongAuthenticationService` costruito a mano la riceve tramite l'overload del
costruttore con un parametro `IAccountDisplayNameSource?`. Senza registrazione, o
con un risultato null, non cambia nulla. Lo user handle della passkey resta la
chiave del soggetto di Tasselli e non contiene mai dati del prodotto.
Tasselli tratta entrambi i nomi come non attendibili: rimuove gli spazi
iniziali e finali, normalizza ciascuno in NFC e lo sostituisce con il suo valore
predefinito quando è vuoto, supera 64 byte UTF-8 (la lunghezza che ogni
autenticatore di passkey deve memorizzare) o contiene caratteri di controllo, di
formato (override bidi, caratteri a larghezza zero), a uso privato, non assegnati
o surrogati isolati. A differenza di `IIdentityPolicyProvider`, un nome non
valido non genera eccezioni; un'eccezione della sorgente si propaga, prima che
venga creata la challenge di attivazione TOTP. I nomi valgono solo per le nuove
registrazioni e attivazioni: gli autenticatori conservano quanto hanno
memorizzato per le passkey e le voci TOTP esistenti.

`NativePasskeyOptions.RelyingPartyName` imposta il nome della relying party
mostrato alla registrazione. Null, il valore predefinito, mantiene l'RP ID come
oggi; un valore che viola le stesse regole fa fallire la validazione delle
opzioni all'avvio.

### Accetta le passkey dalla WebView di un'app Android

Un'app Android che mostra il sito in una WebView con
`WEB_AUTHENTICATION_SUPPORT_FOR_APP` chiede le passkey come app: i dati del
client contengono allora `android:apk-key-hash:<hash>` invece dell'origine HTTPS
e Tasselli li rifiuta. `NativePasskeyOptions.BrowserAndroidOrigins` elenca le
origini delle app che anche le sessioni browser, BFF compreso, accettano:

```csharp
options.BrowserAndroidOrigins =
[
    "android:apk-key-hash:ERERERERERERERERERERERERERERERERERERERERERE",
];
```

L'hash è lo SHA-256 del certificato di firma dell'app (con Play App Signing, la
chiave di Google) in base64url senza padding. L'elenco è vuoto per impostazione
predefinita, contiene al massimo 10 voci confrontate esattamente, e una voce
malformata ferma l'host all'avvio. Vale per accesso, secondo fattore, step-up e
registrazione e richiede `AddTasselliSessionHttp`; RP ID, challenge e verifica
dell'utente restano controllati. Le sessioni native lo ignorano e mantengono le
impronte del proprio client.

Elenca solo le chiavi che firmano le tue app, mai una chiave di debug in
produzione. L'hash prova quale chiave firma l'app, non quale pagina ha fatto la
richiesta: ogni pagina e frame aperti dalla WebView di quell'app sono
considerati il tuo sito, e Tasselli può non vedere che un frame era di un'altra
origine. Mantieni la WebView sulle tue origini. Tasselli non distingue una
WebView da un browser, quindi un'origine elencata è accettata in qualsiasi
sessione browser. L'app richiede anche i Digital Asset Links con
`delegate_permission/common.get_login_creds` sul dominio dell'RP.
`MapTasselliAppAssociations` elenca solo le voci Android di `NativeClients`,
quindi pubblica tu `assetlinks.json` per un'app senza sessioni native.

## Reagisci ai login e agli eventi di sicurezza

Due porte permettono a un prodotto di reagire senza
unirsi alle transazioni di Tasselli.

`IPostLoginHook` viene eseguito dopo il commit di una nuova sessione e prima
della risposta, per ogni metodo, nell'ordine di registrazione:

```csharp
public sealed class InviteHook(ProductInvites invites) : IPostLoginHook
{
    public async Task OnLoginAsync(PostLoginContext context, CancellationToken cancellationToken)
    {
        if (context.Method == LoginMethods.EmailLink)
        {
            // Marks the address stored for the subject, never context.EmailLinkLogin.
            await invites.MarkStoredEmailVerifiedAsync(context.Session.Authentication.Subject, cancellationToken);
        }
    }
}

services.AddScoped<IPostLoginHook, InviteHook>();
```

`PostLoginContext` contiene il nuovo `SessionState`, il `Method`, se un secondo
fattore ha completato il login (`SecondFactor`), l'`ExternalIdentity` per un
login OIDC, `EmailLinkLogin` (il testo digitato per richiedere il link, che non
prova alcun indirizzo), l'`Actor` per un avvio di impersonificazione e
`ProductContext`. `ProductContext` è il membro `context` della richiesta di
login: input del client, quindi verifica tutto ciò che contiene, come un codice
di invito rispetto all'email verificata del soggetto, prima di agire. Un
completamento OIDC gestito dal prodotto riporta `Method = None` nel contesto
dell'hook.

L'hook non può porre il veto a un login; il blocco spetta al resolver degli
account e all'origine dei fatti. È best effort e al massimo una volta per
sessione: un'eccezione, compresa una cancellazione dopo il commit della sessione,
viene contata su `tasselli.post_login.failures` e il login riesce. Non viene
mai eseguito su una richiesta rieseguita (`SessionGrant.Replayed`), quindi
scrivilo idempotente per `Session.Id` e metti il lavoro che deve avvenire in una
scrittura outbox. La risposta del login riflette il principal precedente
all'hook; i ruoli che assegna si applicano dalla richiesta successiva, e un hook
che rimuove il motivo di una restrizione del prodotto chiama da sé
`LiftRestrictionAsync`. I flussi di login di Tasselli riempiono il
`LoginFlowScope` con scope prima di avviare la sessione; un host che chiama da sé
`LoginWithInformationAsync` può chiamare prima `LoginFlowScope.Set`, e senza di
esso `Method` è `LoginMethods.None`. Un host che ha registrato
`InteractiveSessionService` con una propria factory mantiene il proprio
costruttore e non ottiene alcun hook. Gli store di sessione di terze parti devono
impostare `SessionGrant.Replayed` nel proprio ramo di riesecuzione, come fa lo
store EF.

`ISecurityEventObserver` riporta una scrittura confermata, atteso nella
richiesta, nell'ordine di registrazione, al massimo una volta:

| `SecurityEventKind` | Emesso dopo |
| --- | --- |
| `PasswordSet`, `PasswordChanged`, `PasswordImportedReplace` | `SetPasswordAsync`, la route di cambio, un'importazione `Replace` |
| `PasswordReset` | Un reset completato |
| `PasswordResetIssued` | Solo un'emissione dello staff, mai una richiesta self-service |
| `FactorEnrolled`, `FactorRemoved`, `RecoveryCodesRegenerated`, `FactorsReset` | La scrittura del fattore |
| `LoginProviderUnlinked` | `ILoginProviderLinks.UnlinkAsync` ha restituito true |
| `ImpersonationStarted` | Il commit dell'avvio |
| `ImpersonationEnded` | Il logout o la revoca propri dell'impersonificazione, una fine al rinnovo o all'autenticazione (staff disattivato, rifiuto dell'authorizer) e ogni impersonificazione terminata da una cascata dello store |
| `SessionAssuranceRaised` | Una registrazione di un fattore ha portato la sua sessione a MultiFactor; `Method` è il fattore registrato |

`SecurityEvent` contiene il tipo, il soggetto, l'ora, `ActorKey` o `Actor` e, per
gli eventi sui fattori, il `Method`. Non contiene mai un token, una password o un
codice. I login (usa l'hook), un ricalcolo, un'importazione `IfAbsent`, le
richieste di reset self-service, le scritture fallite e un'impersonificazione che
semplicemente scade non emettono nulla.

Vengono riportate anche le impersonificazioni che uno store termina
a cascata, un `ImpersonationEnded` per ogni sessione terminata dopo il commit,
con il destinatario come `Subject` e il membro dello staff come `Actor`:
revoke-all e revoke-others dello staff, la revoca da parte del destinatario
(della sessione, di tutte o delle altre), un'impostazione, un cambio, un reset o
un'importazione sostitutiva della password del membro dello staff (con
qualsiasi effetto sulle sessioni), un cambio di password self-service del
destinatario che chiude le altre sessioni, un reset dello staff emesso con
`revokeSessions` e `InteractiveSessionService.InvalidateSubjectAsync`. Lo store
le riporta tramite `IInteractiveSessionStore.RevokeSessionReportingAsync`,
`RevokeOtherSessionsReportingAsync`, `InvalidateSubjectReportingAsync` e
`IPasswordCredentialStore.WriteReportingAsync`, ciascuno dei quali restituisce
valori `EndedImpersonation` (staff, destinatario, id della sessione, codice del
motivo dell'avvio) per le righe revocate nella propria transazione. Lo store EF
li implementa; una revoca ripetuta o un id di evento rieseguito non termina e
non riporta nulla. Le implementazioni predefinite chiamano il membro
corrispondente senza `Reporting` e non restituiscono nulla, quindi uno store di terze parti continua a scrivere
righe di audit senza emettere eventi. Un host che chiama
direttamente `InvalidateSubjectAsync` dello store non ottiene eventi; per
ottenerne uno chiama il metodo del servizio. Un'impersonificazione che termina
perché le credenziali del destinatario sono state reimpostate con `RevokeAll`
(cambia la sua versione di sicurezza, nessuna riga viene revocata) continua a
non emettere nulla. Un'eccezione dell'osservatore viene ignorata e contata su
`tasselli.security_events.failures`; la riga di `authentication_audit` scritta
nella stessa transazione resta la registrazione duratura.

`StrongAuthenticationService` ha un costruttore pubblico che riceve
`IEnumerable<ISecurityEventObserver>` dopo `AuthenticationActorScope`, e i
costruttori senza di esso restano. Un host che registra una factory per
`StrongAuthenticationService` non ottiene eventi.

## Impersonifica un utente come staff

Disattivata per impostazione predefinita. Un membro
dell'assistenza accede come utente destinatario per un tempo limitato, ogni
azione resta attribuibile al membro dello staff e Tasselli rifiuta le
operazioni che permetterebbero allo staff di cambiare le credenziali del
destinatario.

```csharp
public sealed class SupportImpersonation : IImpersonationAuthorizer
{
    public Task<ImpersonationGrant?> AuthorizeAsync(
        ImpersonationRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(
            request.ActorRoles.Contains("support") && !request.TargetRoles.Contains("support")
                ? new ImpersonationGrant(TimeSpan.FromMinutes(30))
                : null);
}

services.AddScoped<IImpersonationAuthorizer, SupportImpersonation>();
services.AddTasselliIdentity(options =>
{
    options.Impersonation.Enabled = true;
    options.Impersonation.MaximumLifetime = TimeSpan.FromHours(1);
});

app.MapTasselliImpersonation();
```

| Opzione (`TasselliIdentityOptions.Impersonation`) | Predefinito | Regola |
| --- | --- | --- |
| `Enabled` | false | `MapTasselliImpersonation` genera un'eccezione alla mappatura finché è false, o senza un `IImpersonationAuthorizer` |
| `MaximumLifetime` | 1 ora | Da 5 minuti a 8 ore; vince una concessione più piccola, di almeno 1 minuto |
| `StartFreshness` | 5 minuti | Da 1 a 15 minuti; l'autenticazione MultiFactor dello staff deve essere così recente |

`POST /auth/identity/impersonation/{browser|native}` accetta `{ "userId": "...",
"reasonCode": "...", "requestId": "..." }` da una sessione dello staff con CSRF.
Il destinatario è un utente della stessa authority del membro dello staff, e
`reasonCode` è un codice del prodotto di 1-64 caratteri tra `A-Z a-z 0-9 . _ -`;
registra il motivo nel tuo audit. La route risponde:

| Condizione | Risposta |
| --- | --- |
| Autenticazione dello staff più vecchia di `StartFreshness` | 401 `Authentication.StepUpRequired`, oppure `ReauthenticationRequired` quando l'account dello staff non ha un fattore che una verifica rafforzata può usare (vedi [garanzia degli endpoint](/tasselli-dotnet/0.41.0/en/strong-authentication#endpoint-assurance-and-the-actor-seam)); contano anche una prova di verifica rafforzata o un'elevazione |
| Il membro dello staff deve ancora configurare l'MFA | 403 `Authentication.MfaSetupRequired` |
| L'authorizer restituisce null, o il destinatario non viene risolto | 403 `Authentication.AccessDenied` |
| Il chiamante sta già impersonificando | 409 `Impersonation.ActorRefused` |
| Il destinatario è il membro dello staff, o `reasonCode` non è valido | 400 `Authentication.InvalidInput` |

Con `AddTasselliAccess`, l'avvio è anche un punto `StepUp` della
[policy di accesso](/tasselli-dotnet/0.41.0/en/conditional-access#impersonation-start): un `Deny` risponde 403
`Authentication.AccessDenied` e un esito sul fattore non soddisfatto 401
`Authentication.StepUpRequired`. L'età più lunga di `ZoneStepUp` non si applica mai
all'avvio.

L'authorizer riceve i soggetti e i ruoli dell'attore e del destinatario. Nega
staff verso staff e destinatari con più privilegi lì: Tasselli non decide nulla
sui ruoli. Viene eseguito di nuovo a ogni rinnovo; null termina la sessione, e un
`MaximumLifetime` più breve restituito in quel momento limita la scadenza
assoluta dall'inizio della sessione, senza mai estenderla.

Un avvio riuscito restituisce il normale grant. Il grant sostituisce i cookie
dello staff, e la sessione dello staff viene revocata nella stessa transazione (il
metodo dello store `IInteractiveSessionStore.StartImpersonationAsync`), quindi né
una fine esplicita né la scadenza lasciano una sessione dello staff senza cookie
che conta per il limite del membro dello staff, e il browser risulta disconnesso
quando l'impersonificazione termina. Un avvio ritentato con lo stesso `requestId`
riesegue il grant nello store, ma via HTTP il nuovo tentativo porta i cookie
revocati dello staff e risponde 401, quindi un client che ha perso la risposta
accede di nuovo. La sessione di impersonificazione:

- non è mai persistente, dura al massimo la concessione limitata e non conta mai
  per `MaximumSessions` del destinatario;
- copia livello di garanzia, metodo e ora di autenticazione dal lato dello staff,
  prendendo la prova di verifica rafforzata riscattata per la richiesta, altrimenti
  un'elevazione corrente più forte, altrimenti il login;
- applica la policy MFA del membro dello staff per l'ammissione, mai quella del
  destinatario: le restrizioni `SetupRequired` e `PasswordChangeRequired` derivate
  da Tasselli vengono ignorate (`SessionPrincipal.RestrictionIsCredentialSetup`),
  una restrizione del prodotto resta in vigore, `principal.Policy` si applica
  ancora e l'MFA del tenant viene valutata sui fattori del membro dello staff;
- mostra `actor` in `/auth/session/me`, nei grant e in `/state`, `act`
  nell'asserzione di sessione e `PostLoginContext.Actor` e
  `IdentityPolicyContext.Actor`; il prodotto legge `SessionIdentity.Session.Actor`
  per le proprie regole, come nascondere le pagine di fatturazione;
- scrive `Authentication.ImpersonationStarted` su entrambi gli account, e ogni
  riga di audit scritta al suo interno porta l'`ActorKey` dello staff;
- compare nell'[elenco delle sessioni](/tasselli-dotnet/0.41.0/en/mobile-authentication) del
  destinatario nella stessa applicazione con `impersonation: true` e senza il
  membro dello staff, così il destinatario può revocarla per id.

La sessione resta valida solo finché tutte queste condizioni valgono, verificate
a ogni richiesta: l'account dello staff mantiene le versioni di sicurezza e di
sessione, il principal dello staff viene ancora risolto in
`ISessionPrincipalSource` e la sessione del destinatario non è revocata.
Un'impersonificazione termina quindi quando il membro dello staff ne esce (con la
route di fine qui sotto o con un logout), con la scadenza, un revoke-all o un
revoke-others dello staff da qualsiasi dispositivo, qualsiasi cambio di password
dello staff (sessioni preservate o no), un reset dei fattori dello staff, la
disattivazione del principal dello staff da parte del prodotto, il rifiuto
dell'authorizer al rinnovo, la revoca da parte del destinatario o un reset delle
credenziali del destinatario con `RevokeAll`. Il fatto che il membro dello staff
esca da un altro dispositivo non la termina. La route di fine, un logout, un
rifiuto al rinnovo, una cascata dello store o un `InvalidateSubjectAsync` scrivono
`Authentication.ImpersonationEnded` su entrambi gli account ed emettono l'evento
`ImpersonationEnded` (vedi gli eventi di sicurezza sopra); la scadenza, un reset
dei fattori dello staff e un reset del destinatario con `RevokeAll` la terminano
tramite le versioni dell'account, senza riga né evento.

All'interno della sessione queste operazioni rispondono 409
`Impersonation.ActorRefused`, e l'errore indica l'azione di `ImpersonationActions`:

| Azione | Operazioni |
| --- | --- |
| `tasselli.step-up` | Avvio e completamento della verifica rafforzata, `/auth/session/{profile}/elevate` e qualsiasi controllo di garanzia senza `AllowImpersonation()` |
| `tasselli.action-confirmation` | Una challenge d'azione e `POST /action-confirmations/verify`, qualunque cosa dica `AllowImpersonation()` |
| `tasselli.access-administration` | Le route di amministrazione dell'accesso e le due route `DELETE /remembered-factors`, qualunque cosa dica `AllowImpersonation()` |
| `tasselli.factor-management` | Registrazione e rimozione dei fattori, codici di recupero |
| `tasselli.password` | Riautenticazione e cambio della password |
| `tasselli.session-revocation` | Revoke-all, revoke-others e revoca di un'altra sessione |
| `tasselli.session-listing` | `/auth/session/{profile}/sessions` |
| `tasselli.login-provider-unlink` | Scollegamento |
| `tasselli.login-provider-link` | L'avvio di un collegamento OIDC |
| `tasselli.signed-call` | `GetSignedCallPerson`, per una chiamata a un altro servizio |
| `tasselli.notifications` | Le route di `MapTasselliNotifications` che scrivono: segna come letto, preferenze e digest |
| `tasselli.credential-issue` | `CredentialService.IssueAsync` con un `CredentialActor.Impersonator`, che l'host riempie da `Session.Actor` |
| `tasselli.impersonation.nested` | Avvio di un'altra impersonificazione |

Per uscire, invia un POST senza corpo a
`/auth/identity/impersonation/{browser|native}/end`, con CSRF in un browser:

| Condizione | Risposta |
| --- | --- |
| La sessione è un'impersonificazione | 200 con il valore `{ "signInRequired": true }`; l'impersonificazione è terminata e i cookie del browser sono cancellati |
| La sessione è un'altra qualsiasi | 409 `Impersonation.NotActive`; non termina nulla |
| L'impersonificazione è già terminata o scaduta | 401 `Authentication.InvalidSession` |

La route termina solo la sessione che la chiama, anche quando si applica una
restrizione di prodotto del destinatario. Il membro dello staff poi accede di
nuovo. La sessione dello staff non torna: è stata revocata all'avvio, e nulla
all'interno di un'impersonificazione può provare di nuovo chi è il membro dello
staff, quindi una credenziale di impersonificazione rubata non diventa mai una
sessione dello staff. Le altre sessioni del membro dello staff restano.

Anche il logout e la revoca della sessione di impersonificazione stessa sono
consentiti. Il logout usa il token di rinnovo, quindi è l'uscita per un client il
cui token di accesso è scaduto o le cui richieste sono rifiutate dalla policy di
accesso.

Il corpo 409 è il `ResultEnvelope` sulle route di identità e il
`{code, traceId}` piatto su `/auth/session/*`.

## Guide di integrazione correlate

Parti dalla [scelta del percorso di autenticazione](/tasselli-dotnet/0.41.0/en/authentication-paths) per decidere
client e fonte dell'identità, quindi consulta [la guida BFF](/tasselli-dotnet/0.41.0/en/bff-authentication) per
l'accesso tramite provider.
Per la policy MFA e le route gestite da Tasselli consulta [le route di identità](/tasselli-dotnet/0.41.0/en/identity-http), e per salvare e verificare le password [le password](/tasselli-dotnet/0.41.0/en/passwords).
