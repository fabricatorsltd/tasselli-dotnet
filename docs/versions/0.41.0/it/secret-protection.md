# Proteggere i segreti e verificare le impostazioni SMTP a runtime

Funzionalità rilasciata.
L'archivio delle caselle, i permessi dei tenant e il frontend applicativo
spettano al prodotto.

## Responsabilità

| Tasselli | Prodotto che usa i pacchetti |
| --- | --- |
| `ISecretProtector`, gerarchia stabile degli scopi e limiti di dimensione | Identificatori di ambito autorizzati e record dei segreti |
| `AddTasselliDataProtection` e configurazione dei certificati | Acquisizione, durata, permessi e conservazione dei certificati |
| `AddTasselliDataProtectionEf<TContext>` | Contesto stabile, provider, mappatura, migrazioni e backup del key ring |
| Verifica della connessione e protocollo, TLS e autenticazione SMTP | Titolarità corrente, autorizzazioni e risoluzione delle impostazioni delle caselle |
| Errori di trasporto stabili e con dati sensibili oscurati | Azioni autorizzate dell'interfaccia, audit e messaggi per l'utente |

`Tasselli.Application` contiene le porte indipendenti dal provider
per segreti e verifica. `Tasselli.Security.DataProtection` implementa
la protezione senza EF o un host HTTP. L'adattatore facoltativo
`.EntityFrameworkCore` usa il repository del key ring Microsoft con un
`DbContext` gestito dall'host che implementa `IDataProtectionKeyContext`.
I due pacchetti Microsoft sono vincolati alla serie di patch .NET/EF 10
selezionata.

## Registrare un key ring persistente

```csharp
using Tasselli.Security.DataProtection.EntityFrameworkCore;

services.AddDbContext<ProductKeyRingContext>(options =>
    options.UseNpgsql(connectionStringFromSecureConfiguration));
services.AddTasselliDataProtectionEf<ProductKeyRingContext>(
    environment,
    options =>
    {
        options.ApplicationName = "product-cloud";
        options.KeyEncryptionCertificate = loadedCertificate;
        options.DecryptionCertificates = retainedCertificates;
    });
```

Il contesto espone `DbSet<DataProtectionKey> DataProtectionKeys`. Genera
e applica la mappatura e la migrazione tramite il normale meccanismo di
distribuzione del prodotto. La libreria non crea tabelle, non esegue
migrazioni e non modifica la cronologia del prodotto. Usa un database di
piattaforma stabile per il key ring. La scelta del database non deve
dipendere dal tenant della richiesta corrente. Le repliche di API e
worker che devono decifrare gli stessi segreti usano lo stesso nome
applicativo, archivio e certificati.

`AddTasselliDataProtection` restituisce `IDataProtectionBuilder` per
altri repository espliciti, come `PersistKeysToFileSystem`. Se manca
una persistenza esplicita o se il nome applicativo viene sovrascritto
con un valore in conflitto, la convalida delle opzioni fallisce.
Per impostazione predefinita è richiesto un certificato con chiave
privata RSA di almeno 2048 bit. L'host ne gestisce il ciclo di vita e
deve conservarlo finché serve al provider.

Solo Development può abilitare `AllowUnencryptedKeysInDevelopment`,
che rimane false per impostazione predefinita anche lì. Production,
Staging e gli ambienti non riconosciuti non possono usare quell'opzione
per aggirare il requisito del certificato. Anche rimuovere la cifratura
delle chiavi dopo la registrazione fa fallire la convalida. La
protezione del certificato impedisce che una lettura del database
esponga le chiavi master in chiaro.

Questi valori predefiniti seguono il
[repository EF di Microsoft](https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/implementation/key-storage-providers?view=aspnetcore-10.0#entity-framework-core)
e la sua [configurazione di certificati e conservazione delle chiavi](https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/overview?view=aspnetcore-10.0).

### Chi può scrivere nel database

I valori sigillati proteggono da chi legge una copia del database. Non
proteggono da chi può scriverci: Tasselli si fida di chiunque abbia quel
diritto. L'audit trail è l'eccezione, entro i limiti indicati dalla
[sua guida](/tasselli-dotnet/0.41.0/en/audit-trail#verify-the-chain).

I diritti sul database fanno quindi parte della sicurezza dell'host:

- Dai a ogni processo un ruolo del database tutto suo, con i soli diritti che
  gli servono. La
  [guida ai database di tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections)
  li elenca ruolo per ruolo.
- Dai il diritto di aggiungere righe alla tabella `DataProtectionKeys` solo ai
  processi che creano chiavi. Gli altri la leggono soltanto: chiama
  `DisableAutomaticKeyGeneration()` sul loro `IDataProtectionBuilder`, così non
  provano mai a crearne una.

## Proteggere i record con un ambito esplicito

```csharp
using Tasselli.Application.Security.Secrets;

var scope = new SecretProtectionScope("product-cloud",
    ["tenant", tenantId, "mailbox", connectionId, "smtp-password.v1"]);
string protectedValue = protector.Protect(scope, runtimePassword);
// Store protectedValue with the authorized connection record.
string runtimeValue = protector.Unprotect(scope, protectedValue);
```

Per la password di una connessione SMTP o IMAP usa negli stessi punti
`SealMailPassword` e `OpenMailPassword`, che la
[legano anche al suo server](/tasselli-dotnet/0.41.0/en/mail-setup#store-the-password-of-a-connection).

Ogni segmento viene passato separatamente a Data Protection. Autorità
e scopi sono stabili e distinguono maiuscole da minuscole, senza
normalizzazione o concatenazione in un unico valore. Usa 1-16 segmenti
di scopo, ciascuno da 1 a 200 caratteri, privi di caratteri di controllo
e di Unicode malformato. Gli stessi limiti si applicano all'autorità.
Scegli gli ambiti dal contesto attendibile del server. Conoscere un
ambito o il testo cifrato non concede l'autorizzazione.

Il prodotto gestisce le migrazioni dei formati dei record e delle catene
di scopi esistenti. Tasselli non fornisce riconoscimento automatico del
formato o una seconda decifratura di fallback. Vedi
[compatibilità degli host](/tasselli-dotnet/0.41.0/en/host-compatibility) prima di sostituire un
lettore esistente.

### Proteggere payload binari

`IBinarySecretProtector` protegge byte con la stessa catena di
scopi. Il chiamante passa il limite del testo in chiaro, che non può mai
superare `IBinarySecretProtector.MaximumPlaintextBytes` (16 MiB); `Unprotect`
rifiuta testo cifrato o in chiaro oltre quel limite. La outbox della posta lo
usa per i propri payload.

### Leggere dati protetti prima di Tasselli

`SecretProtectionOptions.LegacyReadPurposes` elenca gli scopi Data
Protection grezzi che `ILegacySecretReader` può decifrare, come le anteprime
salvate da un host prima di adottare Tasselli:

```csharp
options.LegacyReadPurposes = ["Contoso.Mail.Rendered.v1"];
```

Il lettore viene registrato solo quando l'elenco non è vuoto. Non cifra mai,
rifiuta ogni scopo fuori dall'elenco, e l'elenco non può contenere uno scopo
che inizia con `foundation.` o `tasselli.`, quindi non può leggere i segreti di Tasselli.
Richiede lo stesso key ring e lo stesso nome applicativo che hanno protetto i
dati.

Il testo in chiaro valido viene conservato, incluse stringhe vuote,
Unicode e spazi. I limiti sono 262144 unità di codice UTF-16 per il
testo in chiaro e 2097152 caratteri per il testo cifrato. L'input
fuori limite o malformato viene rifiutato. Manomissioni, ambiti o
nomi applicativi errati e chiavi mancanti non restituiscono testo
in chiaro o cifrato come fallback. Proteggi i payload dei token OAuth
di accesso e rinnovo con la stessa porta, usando scopi distinti.
L'adattatore non registra né conserva in cache i valori segreti.

Per ruotare i certificati, usa quello nuovo per cifrare le chiavi e
conserva i certificati precedenti con chiave privata in
`DecryptionCertificates`. Le chiavi esistenti restano archiviate e
Data Protection registra i relativi ID nei valori protetti. Conserva
chiavi e certificati per il periodo di recupero richiesto. L'operazione
non ricifra automaticamente tutte le righe storiche e non migra nel
database un key ring esistente su filesystem. Prima di cambiare un
backend di archiviazione già distribuito, conserva o importa il ring
esistente e il nome applicativo con una distribuzione del prodotto
sottoposta a verifica.

### Un key ring archiviato in chiaro

Un certificato cifra solo le chiavi create dopo che lo aggiungi. Un key ring importato da
un host che non lo aveva tiene le sue chiavi in chiaro, e quella corrente continua a
proteggere i nuovi segreti finché non scade, fino a 90 giorni. L'host allora scrive un
avviso nel log quando parte, e [`AddTasselliKeyRing`](/tasselli-dotnet/0.41.0/en/production) è `Degraded`. Crea
una volta una chiave nuova, in un processo che può scrivere il ring:

```csharp
IKeyManager keys = app.Services.GetRequiredService<IKeyManager>();
DateTimeOffset from = DateTimeOffset.UtcNow.AddDays(2);
keys.CreateNewKey(from, from.AddDays(90));
```

Diventa la chiave corrente dopo due giorni. Ogni processo rilegge il ring entro un
giorno, quindi allora tutti leggono ciò che protegge, e l'avviso finisce. Non eliminare
e non revocare la chiave vecchia: serve a ciò che ha protetto. I valori che non devono
più dipendere da lei vanno letti e protetti di nuovo dal prodotto, e le vecchie copie
del database contengono ancora quella chiave in chiaro.

## Verificare e inviare senza riavvio

```csharp
services.AddScoped<IMailConnectionAuthority, ProductMailAuthority>();
services.AddScoped<ISmtpConnectionSettingsSource, ProductSmtpSettings>();
services.AddTasselliConnectedSmtp();

MailConnectionVerification result = await verifier.VerifyAsync(connectionId, databaseIndex, token);
await sender.SubmitAsync(connectionId, databaseIndex, message, token);
```

`verifier` è di tipo `IConnectedMailConnectionVerifier`. `sender` è
di tipo `IConnectedMailTransport`. L'autorità del prodotto risolve la
connessione corrente e richiede `MailCapability.VerifyConnection`
per la verifica. La sola autorizzazione a Send non la concede.
L'adattatore SMTP verifica di nuovo l'autorità prima di risolvere
impostazioni o credenziali e dopo l'acquisizione del token, prima
dell'I/O di rete. Gli argomenti del resolver e le sonde riuscite in
precedenza non concedono l'accesso.

`ProductSmtpSettings` legge il record autorizzato e chiama
`ISecretProtector` per restituire `SmtpConnectionSettings` solo a
runtime. Aggiorna normalmente host, porta, credenziali, policy TLS
e revisione della connessione salvati. Le operazioni successive li
risolvono di nuovo tramite gli stessi servizi, senza riavvio. Revoca
o ruota la connessione tramite l'autorità del prodotto. Evita di
memorizzare l'ammissione in cache o conservare un'istantanea decifrata
delle impostazioni in un singleton. Per le caselle dei tenant SaaS
serve un archivio distinto dalle impostazioni globali di avvio
`Host:Mail`.

La verifica si connette, esegue la convalida TLS e l'autenticazione
selezionate, poi si disconnette. Non invia MAIL, RCPT o DATA. I
profili anonimi, con password e OAuth delegato o applicativo associati
alla connessione seguono le stesse regole dell'invio.
`MailConnectionVerification` indica connessione, revisione, provider
e ora di completamento, senza garantire il recapito o il permesso
di inviare con l'identità indicata. Questa versione non fornisce
la verifica Graph.

Anche il metodo diretto `SmtpMailTransport.VerifyConnectionAsync(token)`
verifica le opzioni ricevute senza inviare messaggi. Le integrazioni
SaaS ad alto livello dovrebbero usare il verificatore associato alla
connessione per applicare autorizzazioni e revisioni correnti. Le
opzioni grezze e la scelta dell'endpoint devono provenire da
un'operazione server autorizzata. Tienile fuori dalle API di verifica
della connettività non autenticate.

`MailConnectionVerificationException` contiene un `MailFailure`
stabile, privo di risposta SMTP interna, password o token. Un
provider non supportato o un selettore non disponibile restituisce
Unavailable. Un errore di autenticazione restituisce
AuthenticationRequired. L'annullamento si propaga. Le regole di
ambiguità dell'esito continuano ad applicarsi solo dopo l'effettivo
inizio dell'invio. Vedi [posta connessa](/tasselli-dotnet/0.41.0/en/connected-mail)
per i controlli sul mittente, l'accettazione dell'invio e le policy TLS.

`Diagnostics` viene conservato sia per l'invio sia per la
verifica. Valori enum sicuri distinguono cause TLS, socket, protocollo,
autenticazione, configurazione, timeout e I/O. Un errore socket
include il codice numerico SocketError. I codici di stato delle
risposte SMTP restano disponibili anche dopo la verifica. Registra
queste proprietà strutturate nei log quando serve contesto operativo.
Messaggi grezzi ed eccezioni interne di MailKit rimangono esclusi
perché i provider potrebbero replicare credenziali o dati del messaggio.
UnknownOutcome continua a indicare che un reinvio automatico potrebbe
duplicare un messaggio accettato.

## Perimetro delle verifiche

I test usano Data Protection e persistenza EF reali con SQLite e
PostgreSQL, provider indipendenti, XML persistito e cifrato, rotazione
di chiavi e certificati conservati, rifiuto per ambito errato,
manomissione o chiave ignota e repliche PostgreSQL concorrenti.
Fixture SMTP e TLS reali verificano le sonde, il rifiuto
dell'autenticazione, l'assenza di comandi di invio, la revoca durante
l'acquisizione del token OAuth e le impostazioni cifrate nel database
modificate tra chiamate allo stesso verificatore o mittente. Le
verifiche non contattano destinatari esterni o caselle dei clienti.
Distribuzione effettiva e provisioning dei certificati spettano al
prodotto.

I workflow Tasselli CI/Publish mantengono in cache le dipendenze
NuGet ripristinate in base a sistema operativo e lockfile. I progetti
indipendenti che usano i pacchetti conservano cache isolate e
ripristinano da un feed locale gli archivi appena prodotti. Questi
controlli non scaricano gli archivi Tasselli da GitHub Packages.
Per riusare le cache remote occorre una successiva esecuzione del
workflow.
