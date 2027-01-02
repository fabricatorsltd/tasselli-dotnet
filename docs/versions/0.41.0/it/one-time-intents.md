# Inviare link monouso per email

Usa `OneTimeIntentService` per i link di recupero password, di accesso magico e
di reset della sicurezza. Tasselli genera il token, salva solo il suo digest e
lo consuma in modo atomico. Il prodotto decide comunque chi può richiedere un
link, cosa fa il link una volta riscattato e come viene inviata la posta.

## Registrare il servizio e lo store

Referenzia `Tasselli.Authentication` e
`Tasselli.Authentication.EntityFrameworkCore`, poi registra entrambe le parti:

```csharp
services.AddTasselliOneTimeIntents();
services.AddTasselliOneTimeIntentStore<AppDbContext>();
```

Lo store usa l'`IDbContextFactory<AppDbContext>` dell'host. Applica
`OneTimeIntentConfiguration` in `OnModelCreating` e genera la migrazione con il
tuo tooling EF; Tasselli non distribuisce migrazioni.

```csharp
modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration("security"));
```

La tabella `one_time_intents` contiene ID, scopo, authority, ID utente,
versione delle credenziali, digest del token e colonne in tick UTC per
creazione, scadenza, consumo e completamento. Un link di accesso via email e un link di
reset richiesto dalla persona conservano anche il login digitato, e una conferma email il
suo indirizzo, finché il link è consumato, o la sua riga è revocata, cancellata con
l'interessato o ripulita. Un link mai usato è ripulito solo da
[`AddTasselliIdentityCleanup`](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up), per impostazione
predefinita un giorno dopo la scadenza: senza, la riga e il login restano finché chiami
`PurgeAsync`. La tabella è indicizzata per scadenza e per
soggetto (autorità e ID utente). Su una tabella PostgreSQL grande,
costruisci l'indice per soggetto in modo concorrente modificando la migrazione generata, così le
scritture sulla tabella non restano bloccate.

## Emettere un link

```csharp
IssuedOneTimeIntent issued = await intents.IssueAsync(
    "recovery",
    new AuthenticationSubject("identity", userId),
    user.CredentialVersion,
    TimeSpan.FromMinutes(20)
);
string link = $"https://app.example/recover#token={issued.Token}";
```

- Lo scopo è un identificatore minuscolo di al massimo 64 caratteri.
- La durata è compresa tra un minuto e 30 giorni.
- La versione delle credenziali è il contatore del prodotto, per esempio l'epoca
  che aumenta a ogni cambio di password o di fattore. Passa il valore corrente.
- L'ID utente del soggetto è il Guid immutabile dell'[utente](/tasselli-dotnet/0.41.0/en/strong-authentication#user-ids);
  l'autorità e il testo `"D"` minuscolo dell'ID vengono salvati in chiaro.
- Metti il token nel frammento dell'URL, mai nella query. Il browser non invia il
  frammento, quindi il token resta fuori dai log del server e dall'header `Referer`; la
  pagina lo legge, lo toglie dalla barra degli indirizzi e lo invia con un POST.
- Inserisci il token solo nella mail. `IssuedOneTimeIntent.ToString()` è
  oscurato, così il token non finisce nei log per errore.

## Formato del token

Un token è lungo 66 caratteri: un selettore base64url di 22 caratteri (l'ID
dell'intento), un punto e la forma base64url di 43 caratteri di 32 byte casuali
generati da `AuthenticationRules.Token()`. Il selettore trova la riga; il
segreto viene confrontato in tempo costante con il digest SHA-256 salvato. Né il
token né il segreto vengono mai scritti in chiaro nel database. `IsWellFormed`
controlla il formato esatto senza accedere al database.

## Riscattare un link

```csharp
OneTimeIntentRedemption result = await intents.ConsumeAsync(
    token,
    "recovery",
    (subject, cancellationToken) => users.CredentialVersionAsync(
        subject.UserId,
        cancellationToken
    )
);
if (result.Status != OneTimeIntentStatus.Redeemed)
{
    return Results.BadRequest();
}
```

Quando il link è l'unico riferimento all'utente, passa una callback che legge la
versione corrente delle credenziali del soggetto. Viene eseguita solo dopo che
segreto e scopo corrispondono. Non restituire mai la versione salvata
nell'intento: disattiverebbe il controllo. Quando il chiamante conosce già
l'utente, per esempio in un reset di sicurezza con sessione attiva, passa
invece la versione corrente come numero.

Il consumo è un singolo `UPDATE` condizionale su PostgreSQL e SQLite. Riesce
solo finché la riga non è consumata né scaduta e scopo e versione delle
credenziali corrispondono. Con riscatti concorrenti esattamente un chiamante
riceve `Redeemed`; gli altri ricevono `AlreadyUsed`.

| Stato | Significato |
| --- | --- |
| `Redeemed` | Questa chiamata ha consumato l'intento; `Intent` è valorizzato |
| `Invalid` | Token malformato, selettore sconosciuto, segreto o scopo errato |
| `Expired` | Il segreto corrisponde ma l'intento è scaduto |
| `AlreadyUsed` | Il segreto corrisponde ma l'intento era già stato consumato |
| `CredentialChanged` | Il segreto corrisponde ma la versione delle credenziali è cambiata |

Gli stati specifici compaiono solo dopo che il segreto corrisponde, quindi non
rivelano nulla che il chiamante non possa sapere con il link. Una versione delle
credenziali diversa non consuma la riga; poiché le versioni aumentano soltanto,
quel link non potrà mai riuscire.

## Completare il passaggio successivo

Il consumo viene confermato da solo. Se il passaggio successivo avviene dopo,
per esempio un modulo di password aperto dal link, chiama
`FinishAsync(intent.Id)` quando termina. Un intento consumato senza
`FinishedAt` indica un passaggio mai completato, che audit e strumenti di
supporto possono segnalare. `FinishAsync` riesce una sola volta per ogni intento
consumato.

## Revocare i link aperti

Revoca i link inviati per email ma non ancora
usati, per esempio quando un account viene bloccato, quando il suo indirizzo
email cambia o quando un link più recente li sostituisce:

```csharp
// Every unconsumed link of the subject, whatever its purpose.
int revoked = await intents.RevokeForSubjectAsync(subject);

// Self-service and staff reset links only.
await intents.RevokeForSubjectAsync(subject, PasswordResetService.Purpose);

// One link, by the ID from IssuedOneTimeIntent.Id.
bool done = await intents.RevokeAsync(issued.Id);
```

Uno scopo revoca quello scopo e ogni scopo che inizia con esso seguito da un
punto: `PasswordResetService.Purpose` copre i link
`foundation.password-reset.staff.*`, ed `EmailLinkLoginService.Purpose` copre
gli scopi per client che `EmailLink.SameClient` memorizza. Un intento revocato
viene eliminato con una sola istruzione, quindi il suo token risponde `Invalid`
e non può mai essere consumato; un riscatto concorrente lo ha consumato prima, e
allora resta, oppure non trova nulla. Gli intenti consumati e il loro passaggio
`FinishAsync` non vengono mai toccati, e `RevokeAsync` risponde false per essi.
Le chiamate non richiedono modifiche allo schema proprie; usano l'indice per
soggetto descritto sopra.

Passano per due membri predefiniti di `IOneTimeIntentStore`,
`RevokeForSubjectAsync` e `TryRevokeAsync`, che lanciano
`NotSupportedException` finché uno store di terze parti non li implementa. Lo
store EF li implementa entrambi su SQLite, PostgreSQL e SQL Server.
L'eliminazione per soggetto è pensata per usare l'indice per soggetto su
`Authority` e `UserId`; su una tabella piccola SQL Server può invece fare una
scansione.

La conferma email richiede anche il membro predefinito
`ReplaceForSubjectAsync`. Aggiunge il nuovo intento ed elimina quello aggiunto
dalla sostituzione precedente per lo stesso soggetto e scopo, in un'unica
transazione read committed, e le sostituzioni per lo stesso soggetto e scopo
vengono eseguite una dopo l'altra. L'implementazione predefinita lancia
`NotSupportedException`: revocare e aggiungere con due chiamate lascerebbe in
silenzio due conferme aperte a richieste concorrenti. Lo store EF mette in coda
le sostituzioni su una riga slot per soggetto e famiglia di scopi in
`one_time_intents`, e ogni istruzione di una sostituzione passa dalla chiave
primaria, così su PostgreSQL e SQL Server le sostituzioni di soggetti diversi
non si attendono mai a vicenda; SQLite esegue comunque un solo scrittore alla
volta. Lo slot non richiede modifiche allo schema. È
salvato come consumato, quindi revoca e riscatto non lo vedono, non conserva
indirizzi, scade con l'ultima conferma per `PurgeAsync`, e la cancellazione
dell'interessato lo elimina e lo conta con le altre righe del soggetto. Un host
con un isolamento predefinito di PostgreSQL più severo di read committed ottiene
comunque read committed qui; le altre scritture degli intenti richiedono allora
una strategia di esecuzione con nuovi tentativi.

Su SQL Server con read committed a lock, un `RevokeForSubjectAsync` che scansiona
la tabella può andare in deadlock con una sostituzione per lo stesso soggetto.
Nulla resta a metà e non restano mai aperte due conferme. Senza una strategia
di esecuzione con nuovi tentativi la sostituzione si ripete da sola fino a tre
volte su un errore del provider; con una strategia, per esempio
`EnableRetryOnFailure()`, ci pensa la strategia. Su SQL Server usa una
strategia con nuovi tentativi, così viene ripetuta anche la revoca. La revoca
può andare in deadlock anche con la pulizia degli intenti scaduti del soggetto, e può
fallire l'una o l'altra: la pulizia in background viene eseguita di nuovo, e la
strategia ripete la revoca.

## Pulizia

Nulla viene eliminato finché l'host non lo chiede. `AddTasselliIdentityCleanup` lo
fa in background, su ogni istanza che lo chiama:

```csharp
builder.Services.AddTasselliIdentityCleanup(options =>
{
    options.Interval = TimeSpan.FromMinutes(15); // the default
    options.OneTimeIntentRetention = TimeSpan.FromDays(1); // the default
});
```

Pulisce gli store registrati dall'host e nessun altro: gli intenti monouso, le
[continuazioni di login](/tasselli-dotnet/0.41.0/en/identity-http), gli
[intenti di login dei provider](/tasselli-dotnet/0.41.0/en/runtime-external-login) e i
[limiti delle azioni](/tasselli-dotnet/0.41.0/en/action-limits). Un host che non ne registra nessuno non
si avvia.

- `Interval` va da 1 minuto a 1 giorno. Ogni attesa aggiunge una parte casuale fino
  a un quarto, e la prima esecuzione arriva dopo la prima attesa.
- Un intento monouso viene eliminato `OneTimeIntentRetention` dopo la scadenza, da 1
  a 365 giorni, così un nuovo tentativo con un link usato poco prima, o un clic in
  ritardo, riceve ancora la risposta giusta. Aumentalo se il tuo audit ha bisogno
  delle righe più a lungo. Le altre righe vengono eliminate una volta scadute.
- Uno store che fallisce viene registrato nel log e contato in
  [`tasselli.identity_cleanup.failures`](/tasselli-dotnet/0.41.0/en/observability#identity-cleanup-counter);
  gli altri vengono puliti comunque e l'esecuzione successiva riprova.
- Più istanze possono eseguirla insieme: ogni riga viene eliminata una volta, secondo
  l'orologio dell'istanza che la elimina. Tieni gli orologi sincronizzati.
- Un tuo store delle continuazioni di login o degli intenti monouso viene pulito con
  il suo `PurgeAsync`. Un tuo store degli intenti di login dei provider o dei limiti
  delle azioni, o una classe che avvolge quello di Tasselli, non ha una pulizia da
  chiamare: viene scritto un solo avviso nel log e quella tabella la pulisci tu.
- Ogni store viene risolto in uno scope senza richiesta. Se il tuo contesto ha
  bisogno di un tenant per aprire il database, chiama tu le pulizie per ogni tenant.

Senza di essa, chiama `IOneTimeIntentStore.PurgeAsync(cutoff)` da un tuo job in
background. Elimina gli intenti scaduti prima del limite indicato. Tieni il limite
almeno un giorno nel passato.

Lo store EF elimina ogni riga con un'istruzione a sé, per chiave primaria, quindi la
pulizia non va in deadlock con una sostituzione che rinnova una riga slot scaduta. Fa
una chiamata al database per riga: eseguila abbastanza spesso da tenere piccolo
l'arretrato.

## Link di reimpostazione della password

`PasswordResetService` emette e riscatta i link di reimpostazione
tramite questo servizio con lo scopo `foundation.password-reset`, la versione
delle credenziali dell'autenticazione forte e `ResetLifetime`; consulta
[reimpostare una password](/tasselli-dotnet/0.41.0/en/passwords#reset-a-password). Non emettere
intenti con questo scopo dal codice del prodotto. Revocali con
`RevokeForSubjectAsync(subject, PasswordResetService.Purpose)`, e i link di
accesso via email con `EmailLinkLoginService.Purpose`. Un link richiesto dalla persona
funziona solo finché il suo login risolve ancora all'account.

Un reset dà una password a un account che non ne ha, per esempio uno che accede solo con
una passkey o tramite il provider di un'azienda. Chi legge la casella può allora entrare
senza quel provider, quindi il secondo fattore e le rimozioni dell'azienda non decidono
più. Per escludere questi account imposta

```csharp
options.ResetRequiresPassword = true;   // PasswordCredentialOptions, false by default
```

Una richiesta per un account senza password termina allora in silenzio, come un login
sconosciuto: nessun link e nessuna mail. I link inviati prima funzionano fino alla
scadenza, e un link che lo staff emette con `IssueForSubjectAsync` funziona sempre.
Lascia spenta l'opzione se i nuovi utenti impostano la prima password con un reset. Se
un host ha entrambi i tipi di account, decidi invece nel `FindByLoginAsync` del tuo
resolver: risponde null per un account la cui azienda ammette solo il proprio provider.

## Recuperare un account usato da qualcun altro

Una reimpostazione cambia la password e, per default, chiude le sessioni. Non rimuove
passkey, app di autenticazione, chiavi del dispositivo né provider collegati, nemmeno
quelli aggiunti da qualcun altro. Quando una persona segnala che un'altra è entrata
nell'account, fai eseguire tutto questo, in quest'ordine, allo staff che ha verificato la
persona in un altro modo:

1. **Indirizzo.** Controlla che l'indirizzo salvato sia della persona e che solo lei
   legga quella casella. Altrimenti salva prima quello giusto: ogni link successivo
   arriva lì.
2. **Blocco.** [Segnala l'account come bloccato](/tasselli-dotnet/0.41.0/en/passwords#report-a-blocked-account),
   così nessuno accede e aggiunge di nuovo un fattore mentre lavori.
3. **Password e sessioni.** `PasswordCredentialService.SetPasswordAsync(subject,
   password, actorKey)` con una password casuale lunga toglie valore alla vecchia e
   chiude ogni sessione. Per un account senza password chiudi le sessioni con
   `InteractiveSessionService.InvalidateSubjectAsync(subject, eventId, actorKey)`.
4. **Link.** `OneTimeIntentService.RevokeForSubjectAsync(subject)` chiude ogni link
   ancora aperto.
5. **Provider collegati.** Leggi `ILoginProviderLinks.ListLinkedProvidersAsync` e chiama
   `UnlinkAsync` per ogni account di provider che la persona non conosce. Un provider
   collegato accede senza la password. Questa chiamata rimuove solo il collegamento: se
   conservi i grant dei provider, chiama anche `IProviderGrantStore.QueueRevocationAsync`,
   come fa la [route di scollegamento](/tasselli-dotnet/0.41.0/en/identity-http#unlink-a-login-provider).
6. **Fattori.** Mostra l'elenco alla persona e rimuovi ciò che non conosce. Nel dubbio,
   `StrongAuthenticationService.ResetFactorsAsync(subject, eventId,
   FactorResetScope.All, actorKey)` li rimuove tutti, con i codici di recupero; consulta
   [azzerare i fattori di un soggetto](/tasselli-dotnet/0.41.0/en/strong-authentication#reset-a-subjects-factors).
7. **Chiavi.** Revoca le chiavi API e i token personali creati dall'account.
8. **Dati del prodotto.** Cerca nell'[audit trail](/tasselli-dotnet/0.41.0/en/audit-trail) che cosa è cambiato
   nel frattempo: regole di inoltro, membri, dati di pagamento.
9. **Ritorno.** Togli il blocco, poi invia un link con
   `PasswordResetService.IssueForSubjectAsync(subject, actorKey)`, solo per un account
   con una password: il link ne darebbe una a un account che accede senza. Nell'ordine
   inverso un link aperto mentre l'account è bloccato viene consumato.

Lo stesso vale per un account che qualcuno ha registrato con l'indirizzo di un'altra
persona e mai confermato. Il primo link di accesso o reset prova che adesso c'è chi
possiede la casella, ma resta ciò che la prima persona ha preparato: una password, una
passkey, un provider collegato, una sessione. Quindi non accettare fattori né provider
collegati prima che l'indirizzo sia confermato, oppure rimuovili tutti, con i passi qui
sopra, quando un indirizzo viene confermato per la prima volta.

## Confermare un indirizzo email

`EmailConfirmationService` dimostra che un
soggetto controlla un indirizzo. Il link resta il comportamento predefinito: un
link monouso con un token da 256 bit. La modalità Code va attivata
esplicitamente e invia un codice di sei caratteri che la mail mostra in due
gruppi da tre, per esempio `482 913` o `K7Q 2ZD`; una volta attivata, il
formato è `Numeric` a meno che tu non scelga `Alphanumeric`. Il prodotto
fornisce il soggetto e l'indirizzo e segna l'indirizzo come verificato quando
la conferma riesce. I codici esistono solo per la conferma email: i link di
accesso via email e di reimpostazione della password non cambiano e restano
solo link.

```csharp
services.AddTasselliOneTimeIntentStore<AppDbContext>();
services.AddTasselliPasswordStore<AppDbContext>(); // the attempt limiter
services.AddScoped<IEmailConfirmationMailer, ConfirmationMailer>();
services.AddTasselliEmailConfirmation(options =>
{
    options.Mode = EmailConfirmationMode.Code;
    options.CodeFormat = OneTimeCodeFormat.Alphanumeric; // Numeric by default
    options.CodeKey = [.. Convert.FromBase64String(codeKeyFromVault)];
});
```

L'avvio fallisce se manca lo store degli intenti, il limitatore dei tentativi o
il mailer e, in modalità Code, se `CodeKey` è più corta di 32 byte. Nessuna
tabella o colonna viene aggiunta: le conferme sono righe di `one_time_intents`
e i tentativi sono righe di `action_limits`.

| Opzione | Predefinito | Intervallo |
| --- | --- | --- |
| `Mode` | `Link` | `Link` o `Code` |
| `CodeFormat` | `Numeric` | `Numeric` (10^6 codici) o `Alphanumeric` (A-Z e 0-9, 36^6 codici); letto solo in modalità Code |
| `CodeLifetime` | 10 minuti | da 2 a 30 minuti |
| `LinkLifetime` | 1 giorno | da 5 minuti a 7 giorni |
| `MaxAttempts` | 5 | da 1 a 10 tentativi di codice per sfida |
| `AccountLimits` | 10 l'ora, 30 al giorno | richieste per l'indirizzo attuale, chiave `email-confirmation.account`; vuoto lo disattiva |
| `AddressLimits` | 5 l'ora, 10 al giorno | richieste per l'indirizzo attuale, chiave `email-confirmation.address`, in aggiunta alla chiave dell'account; vuoto lo disattiva |
| `NewAddressAccountLimits` | 5 l'ora, 10 al giorno | richieste per un indirizzo nuovo, chiave `email-change.account`: l'account che chiede; vuoto lo disattiva |
| `NewAddressLimits` | 3 l'ora, 5 al giorno | richieste per un indirizzo nuovo, chiave `email-change.address`: l'indirizzo nuovo, da qualsiasi account; vuoto lo disattiva |
| `MinimumDuration` | 400 ms | da 0 a 2 secondi per richiesta |
| `CodeKey` | vuoto | segreto dell'host di almeno 32 byte; obbligatorio in modalità Code, ignorato in modalità Link |

Leggi `CodeKey` dal tuo secret store, mai da file di configurazione sotto
controllo di versione, e dai a ogni replica lo stesso valore. Cambiarla
invalida i codici aperti.

`MapTasselliEmailConfirmation` espone il servizio via HTTP per il soggetto
della sessione; consulta [le route di identità](/tasselli-dotnet/0.41.0/en/identity-http#confirm-an-email-address).

### Richiedere e riscattare un codice

```csharp
EmailConfirmationChallenge challenge = await confirmations.RequestAsync(
    session.Subject,
    pendingAddress
);
// Return challenge.ChallengeId only to this client, in the response body or
// an HttpOnly cookie. The code travels only in the mail.

EmailConfirmationResult result = await confirmations.ConfirmCodeAsync(
    session.Subject,
    challengeId,
    typedCode
);
if (result.Status == EmailConfirmationStatus.Confirmed)
{
    await users.MarkEmailVerifiedAsync(result.Subject!.UserId, result.Address!);
}
```

Un codice non è mai un bearer: si riscatta solo con l'id della sfida della sua
richiesta, per lo stesso soggetto (autorità e ID utente) e lo scopo dei codici.
Un altro soggetto, un'altra autorità, un token di link, un id di sfida
contraffatto o sconosciuto rispondono tutti `Invalid` senza consumare tentativi.

| Stato | Significato |
| --- | --- |
| `Confirmed` | Questa chiamata ha consumato la conferma; `Subject`, `Address` e `Reason` sono valorizzati |
| `Invalid` | Input malformato, sfida sconosciuta, revocata o bruciata, altro soggetto, motivo o scopo, oppure credenziali cambiate dopo la richiesta |
| `WrongCode` | La sfida corrisponde e il codice no; è stato consumato un tentativo |
| `Expired` | La sfida corrisponde ma è scaduta |
| `AlreadyUsed` | La sfida corrisponde ma era già stata consumata |
| `Exhausted` | I tentativi sono finiti; questa chiamata ha eliminato la sfida |

Con i valori predefiniti, cinque codici errati rispondono `WrongCode`, la sesta
chiamata risponde `Exhausted` anche con il codice giusto e ogni chiamata
successiva risponde `Invalid`. I tentativi sono contati in modo atomico in
`action_limits`, quindi tentativi paralleli non superano mai `MaxAttempts`; con
riscatti concorrenti del codice giusto un solo chiamante ottiene `Confirmed` e
gli altri `AlreadyUsed`.

L'input accetta ciò che una persona digita o incolla: `482913`, `482 913`,
`482-913` e, per i codici alfanumerici, lettere minuscole. Spazi, tabulazioni,
spazi non separabili, trattini, underscore e punti vengono scartati; qualsiasi
altro carattere, comprese le cifre a larghezza piena e non latine, rende
l'input `Invalid`. `OneTimeCodes.TryNormalize` e `OneTimeCodes.Display` danno
le stesse regole al codice del prodotto.

### Riscattare un link

Apri la pagina di conferma con l'utente autenticato e passa il soggetto della
sessione:

```csharp
EmailConfirmationResult result = await confirmations.ConfirmLinkAsync(
    token,
    session.Subject
);
```

Un link che un altro account ha chiesto per l'indirizzo del lettore risponde
allora `Invalid` e resta non consumato, così un lettore che apre un link che non
ha chiesto non conferma mai l'account di qualcun altro. Il soggetto viene
verificato prima dello stato, quindi un link scaduto o già consumato di un altro
account risponde lo stesso `Invalid` e non rivela nulla al lettore.
`ConfirmLinkAsync(token)` senza soggetto è l'eccezione per i prodotti che devono
confermare su un altro dispositivo senza sessione: il token porta il soggetto,
quindi chiunque apra il link conferma l'indirizzo per l'account che lo ha
chiesto.

### Confermare un indirizzo nuovo

Chi cambia l'indirizzo dell'account conferma quello nuovo prima che l'account passi a
esso. Indicalo con un motivo, nella richiesta e nel riscatto:

```csharp
await confirmations.RequestAsync(
    session.Subject,
    newAddress,
    EmailConfirmationReason.NewAddress,
    cancellationToken
);

EmailConfirmationResult result = await confirmations.ConfirmLinkAsync(
    token,
    session.Subject,
    EmailConfirmationReason.NewAddress,
    cancellationToken
);
if (result.Status == EmailConfirmationStatus.Confirmed)
{
    // Only while result.Address is still the address the person asked for.
    await users.MoveToEmailAsync(result.Subject!.UserId, result.Address!);
    // After the move: no link in the old mailbox works from here on.
    await intents.RevokeForSubjectAsync(result.Subject!, cancellationToken: cancellationToken);
}
```

`ConfirmCodeAsync` prende il motivo nello stesso punto, prima del token di
annullamento. Una chiamata senza motivo vale `CurrentAddress`, l'indirizzo che
l'account ha già. I due motivi sono separati in tutto:

- Ognuno ha i propri limiti, quindi le richieste per un indirizzo nuovo non
  consumano mai quelli dell'indirizzo attuale.
- Un link o un codice di un motivo risponde `Invalid` dove è atteso l'altro. Il link
  resta non consumato e il codice non consuma tentativi.
- Una richiesta revoca solo la conferma aperta del proprio motivo.
  `RevokeAsync(subject)` le revoca entrambe e `RevokeAsync(subject, reason)` una sola,
  per esempio quando la persona rinuncia al cambio.

Un indirizzo nuovo confermato revoca anche ciò che è stato inviato all'indirizzo che
l'account lascia: le conferme aperte di quello attuale, i link di accesso via email e i
link di reimpostazione della password, compresi quelli emessi dallo staff. La conferma
stessa è già consumata, quindi non viene toccata, e nemmeno gli intenti dei tuoi scopi.
Se una revoca fallisce, o se lo store degli intenti non sa revocare, la risposta resta
`Confirmed` e ogni errore viene contato su
`tasselli.email_confirmation.revocation_failures`.

Revoca ancora una volta **dopo** che il tuo codice ha cambiato l'indirizzo, come
nell'esempio. Tra la conferma e il cambio un link nuovo arriva ancora nella vecchia
casella, e solo questa chiamata copre quello e i link dei tuoi scopi. La chiamata chiude
ogni link aperto dell'account, anche uno che la persona ha appena chiesto con
l'indirizzo nuovo: lo chiede di nuovo, e il link successivo arriva nella nuova casella.
Confronta comunque l'indirizzo a ogni `Confirmed`: una conferma il cui indirizzo non è
più quello che l'account ha o chiede non cambia nulla.

Chiedi un'[autenticazione recente](/tasselli-dotnet/0.41.0/en/strong-authentication#require-a-fresh-factor-for-account-changes)
prima di accettare un indirizzo nuovo, e avvisa il vecchio indirizzo del cambio.

`ConfirmLinkAsync` per un indirizzo nuovo prende sempre il soggetto: un link che
sposta un account si riscatta solo per la persona che lo ha chiesto.

### Inviare la mail

`EmailConfirmationMessage` porta `Reason`, così la mail per un indirizzo nuovo può
dire che l'account passa a esso: "conferma che vuoi usare questo indirizzo per il tuo
account". Porta anche `Code` (`482913`) e `DisplayCode` (`482 913`)
in modalità Code, e `Token` in modalità Link. Mostra `DisplayCode` sia nel testo
semplice sia nel corpo HTML, ricava il tempo residuo da `ExpiresAt` e metti un
token di link nel frammento dell'URL. Indica il nome del prodotto e chiedi a chi
non ha fatto la richiesta di ignorare la mail; i codici possono essere carpiti
al telefono o in chat, quindi scrivi che nessuno lo chiederà mai:

```csharp
public sealed class ConfirmationMailer(IMailOutbox outbox)
    : IEmailConfirmationMailer
{
    public async Task SendAsync(EmailConfirmationMessage message, CancellationToken cancellationToken)
    {
        // Code mode: pass message.DisplayCode ("482 913") and message.ExpiresAt
        // to the template. Link mode: put message.Token in the URL fragment.
        // Enqueue only, never send inline, never log the code or token.
    }
}
```

```text
Your Example confirmation code is {{ displayCode }}. It expires in {{ minutes }} minutes.
Never share this code: we will never ask you for it.
If you did not ask to confirm this address, ignore this mail.

<p>Your Example confirmation code is <strong>{{ displayCode }}</strong>.
It expires in {{ minutes }} minutes.</p>
<p>Never share this code: we will never ask you for it.
If you did not ask to confirm this address, ignore this mail.</p>
```

Il mailer gira dentro la finestra di durata minima della richiesta, quindi deve
solo accodare. Un'eccezione viene ignorata e contata su
`tasselli.email_confirmation.delivery_failures`.

### Reinvio, limiti e risposte uniformi

Una nuova richiesta revoca le conferme aperte del soggetto per lo stesso motivo
nella stessa transazione dello store che aggiunge la nuova, quindi dopo un
reinvio il codice, l'id di sfida o il link precedenti rispondono `Invalid`. Le
richieste inviate nello stesso momento vengono eseguite una dopo l'altra e
lasciano aperta una sola conferma, quella della richiesta eseguita per ultima;
ogni richiesta invia comunque la propria email. `RevokeAsync(subject)` revoca
senza inviare, per esempio quando l'indirizzo cambia.

Una conferma è legata alla versione delle credenziali del suo account, come i link
di reimpostazione e di accesso via email. Una password impostata, cambiata o
reimpostata, o una modifica dei fattori, tra la richiesta e il riscatto fa
rispondere `Invalid` al codice o al link, anche per `ConfirmLinkAsync(token)` senza
un soggetto, e l'utente ne chiede uno nuovo. In una registrazione, invia la
conferma dopo aver impostato la password e il primo fattore. La versione viene
dall'`IStrongAuthenticationStore` registrato; senza quello store la conferma non è
legata a nessuna versione.

Una chiave di account o di indirizzo piena chiude la richiesta in silenzio e
viene contata su `tasselli.email_confirmation.limited`. Ogni sfida consente
`MaxAttempts` tentativi, quindi le chiavi limitano quanti tentativi raggiungono
i codici:

| Limite, con i valori predefiniti | Tentativi al giorno | Numeric (10^6) | Alphanumeric (36^6) |
| --- | --- | --- | --- |
| Una sfida | 5 | 5,0e-6 | 2,3e-9 |
| Un indirizzo bersaglio (chiave dell'indirizzo, 10 al giorno) | 50 | 5,0e-5 al giorno, circa 1,8% all'anno | 2,3e-8 al giorno |
| Un indirizzo bersaglio, attuale e nuovo insieme (10 e 5 al giorno) | 75 | 7,5e-5 al giorno, circa 2,7% all'anno | 3,4e-8 al giorno |
| Un account che distribuisce le richieste su molti indirizzi (chiave dell'account, 30 al giorno) | 150 | 1,5e-4 al giorno | 6,9e-8 al giorno |
| Un account, attuale e nuovo insieme (30 e 10 al giorno) | 200 | 2,0e-4 al giorno | 9,2e-8 al giorno |

Le righe con entrambi i motivi valgono per un prodotto che conferma anche indirizzi
nuovi: le chiavi sono separate, quindi i totali si sommano. Tutti quelli che chiedono
lo stesso indirizzo nuovo ne condividono la chiave, quindi una chiave piena può
ritardare fino a un giorno una persona che vuole passare a quell'indirizzo.

Le chiavi limitano i tentativi per account e per indirizzo. Non limitano un
attaccante distribuito: 1.000 account rivolti a indirizzi distinti fanno
150.000 tentativi al giorno, circa un codice numerico confermato a settimana
(0,14 al giorno), contro 6,9e-5 al giorno per i codici alfanumerici. Con entrambi i
motivi ne fanno 200.000, cioè 0,18 al giorno contro 9,2e-5. Dove un
indirizzo o un dominio verificato conferisce fiducia, per esempio entrare in
un'organizzazione in base al dominio di posta, usa `Alphanumeric` e aggiungi una
chiave del prodotto per rete o per dominio con un
[limite di azione](/tasselli-dotnet/0.41.0/en/action-limits).

Ogni richiesta risponde con la stessa forma e dura almeno `MinimumDuration`,
che la mail sia stata inviata, che una chiave fosse piena o che il mailer sia
fallito. Termina a quel minimo e non su un tick di timer, a meno che il
lavoro della richiesta duri di più. In modalità Code una richiesta che non ha inviato nulla restituisce
comunque un id di sfida ben formato, che risponde `Invalid`. Un indirizzo vuoto,
più lungo di 256 caratteri o con caratteri di controllo solleva
`Authentication.InvalidInput`.

### Archiviazione e audit

Il codice e il segreto della sfida non vengono mai salvati. La riga conserva
due digest da 128 bit: uno del segreto della sfida e un HMAC-SHA256 del codice
con chiave il segreto della sfida da 256 bit combinato con `CodeKey`. Chi fa la
richiesta possiede l'id della sfida, quindi senza una chiave del server
chiunque possa leggere il database, una replica, un export o un backup fatto
entro la durata del codice potrebbe provare ogni codice offline e aggirare i
limiti dei tentativi; per questo `CodeKey` è obbligatoria in modalità Code.
L'indirizzo resta nella riga fino al consumo, come per i link di accesso via
email. La cancellazione del soggetto elimina le righe del soggetto e le chiavi
di limite degli indirizzi che riceve: passa tra i login della cancellazione
anche un indirizzo in attesa di conferma, compreso quello nuovo a cui l'account ha
chiesto di passare.

Con un `IStrongAuthenticationStore` registrato, un riscatto scrive
`Authentication.EmailConfirmed` e una sfida bruciata
`Authentication.EmailConfirmationExhausted` tramite il membro predefinito
`RecordSubjectEventAsync`. Per un indirizzo nuovo gli eventi sono
`Authentication.EmailChangeConfirmed` e
`Authentication.EmailChangeConfirmationExhausted`. Le righe portano la chiave dell'account e il codice
dell'evento, mai l'indirizzo, il codice o l'id di sfida. Uno store di terze
parti che non lo implementa non scrive nulla. Un'eccezione dopo `Confirmed`
lascia la conferma consumata. Le sfide bruciate sono contate su
`tasselli.email_confirmation.exhausted`.

Non emettere intenti con gli scopi `EmailConfirmationService.Purpose`
(`tasselli.email-confirmation`), `EmailConfirmationService.NewAddressPurpose`
(`tasselli.email-change`) o lo scopo `.code` sotto ciascuno dei due dal codice del
prodotto. `RevokeForSubjectAsync(subject, EmailConfirmationService.Purpose)` revoca i
link e i codici dell'indirizzo attuale e nessuno di quello nuovo: usa
`RevokeAsync(subject)` per tutti. Gli scopi dell'accesso via email e della
reimpostazione non li coprono.

## Cosa resta al prodotto

- Limitazione delle richieste per indirizzo, attore e destinatario; usa un
  [limite di azione](/tasselli-dotnet/0.41.0/en/action-limits).
- Ricerca dell'account, risposte che non rivelano gli account e invio della posta.
- Decidere quando revocare i link aperti: a parte
  [un indirizzo nuovo confermato](/tasselli-dotnet/0.41.0/en/one-time-intents#confirm-a-new-address),
  Tasselli non li revoca da sola, né quando viene emesso un link nuovo né quando un
  account viene bloccato.
  Chiama `RevokeForSubjectAsync`, oppure aumenta la versione delle credenziali,
  che li invalida tutti.
- Creazione o restrizione della sessione dopo il riscatto.

Lo store usa solo operazioni EF indipendenti dal provider. Tasselli lo esegue
su SQLite, PostgreSQL e SQL Server 2022. Non esiste uno store in memoria:
Tasselli non distribuisce adattatori in memoria per i propri store di sicurezza.

Avanti: [autenticazione forte](/tasselli-dotnet/0.41.0/en/strong-authentication) e
[configurazione della posta](/tasselli-dotnet/0.41.0/en/mail-setup).
