# Inviare link monouso per email

Usa `OneTimeIntentService` per i link di recupero password, di accesso magico e
di reset della sicurezza. Tasselli genera il token, salva solo il suo digest e
lo consuma in modo atomico. Il prodotto decide comunque chi può richiedere un
link, cosa fa il link una volta riscattato e come viene inviata la posta. Disponibile
dalla **0.22.0**.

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
creazione, scadenza, consumo e completamento. È indicizzata per scadenza e per
soggetto (autorità e ID utente). L'indice per soggetto è arrivato con la 0.29.0:
genera una migrazione dopo l'aggiornamento. Su una tabella PostgreSQL grande,
costruiscilo in modo concorrente modificando la migrazione generata, così le
scritture sulla tabella non restano bloccate.

## Emettere un link

```csharp
IssuedOneTimeIntent issued = await intents.IssueAsync(
    "recovery",
    new AuthenticationSubject("identity", userId),
    user.CredentialVersion,
    TimeSpan.FromMinutes(20)
);
string link = $"https://app.example/recover?token={issued.Token}";
```

- Lo scopo è un identificatore minuscolo di al massimo 64 caratteri.
- La durata è compresa tra un minuto e 30 giorni.
- La versione delle credenziali è il contatore del prodotto, per esempio l'epoca
  che aumenta a ogni cambio di password o di fattore. Passa il valore corrente.
- L'ID utente del soggetto è il Guid immutabile dell'[utente](/tasselli-dotnet/0.29.0/en/strong-authentication#user-ids);
  l'autorità e il testo `"D"` minuscolo dell'ID vengono salvati in chiaro.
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

Disponibile dalla **0.27.0**. Revoca i link inviati per email ma non ancora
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
Le chiamate non richiedono modifiche allo schema proprie; l'indice per soggetto
che usano dalla 0.29.0 richiede la migrazione descritta sopra.

Passano per due membri predefiniti di `IOneTimeIntentStore`,
`RevokeForSubjectAsync` e `TryRevokeAsync`, che lanciano
`NotSupportedException` finché uno store di terze parti non li implementa. Lo
store EF li implementa entrambi su SQLite, PostgreSQL e SQL Server.
L'eliminazione per soggetto usa l'indice per soggetto su `Authority` e
`UserId`.

## Pulizia

Pianifica `IOneTimeIntentStore.PurgeAsync(cutoff)` da un job in background.
Elimina gli intenti scaduti prima del limite indicato. Scegli un limite
abbastanza lontano nel passato per le tue esigenze di audit.

## Link di reimpostazione della password

Dalla 0.25.0 `PasswordResetService` emette e riscatta i link di reimpostazione
tramite questo servizio con lo scopo `foundation.password-reset`, la versione
delle credenziali dell'autenticazione forte e `ResetLifetime`; consulta
[reimpostare una password](/tasselli-dotnet/0.29.0/en/passwords#reset-a-password). Non emettere
intenti con questo scopo dal codice del prodotto. Revocali con
`RevokeForSubjectAsync(subject, PasswordResetService.Purpose)`, e i link di
accesso via email con `EmailLinkLoginService.Purpose`.

## Cosa resta al prodotto

- Limitazione delle richieste per indirizzo, attore e destinatario; usa un
  [limite di azione](/tasselli-dotnet/0.29.0/en/action-limits).
- Ricerca dell'account, risposte che non rivelano gli account e invio della posta.
- Decidere quando revocare i link aperti: Tasselli non li revoca mai da sola,
  né quando viene emesso un link nuovo né quando un account viene bloccato.
  Chiama `RevokeForSubjectAsync`, oppure aumenta la versione delle credenziali,
  che li invalida tutti.
- Creazione o restrizione della sessione dopo il riscatto.

Lo store usa solo operazioni EF indipendenti dal provider. Tasselli lo esegue
su SQLite e PostgreSQL e verifica la DDL per SQL Server senza un server attivo.
Non esiste uno store in memoria: Tasselli non distribuisce adattatori in
memoria per i propri store di sicurezza.

Avanti: [autenticazione forte](/tasselli-dotnet/0.29.0/en/strong-authentication) e
[configurazione della posta](/tasselli-dotnet/0.29.0/en/mail-setup).
