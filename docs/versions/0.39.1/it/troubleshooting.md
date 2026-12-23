# Diagnosticare un errore di integrazione

Individua il componente in cui si verifica l'errore prima di cambiare
dipendenze o disabilitare controlli.

## Autenticazione non riuscita durante il ripristino

Il fatto che una credenziale funzioni con git non dimostra che possa
leggere i pacchetti NuGet. Verifica il nome del feed, il mapping delle
origini e l'ambito effettivo della credenziale a runtime. Non incollare
token nelle issue o nei log di build. In caso di 401/403, intervieni sulla
credenziale o sui permessi del feed.

## SDK mancante

La verifica del sorgente richiede l'SDK indicato in global.json. Installa
o seleziona quell'SDK e imposta DOTNET_HOST_PATH quando il runner di
verifica deve avviare un eseguibile dotnet specifico. Mantieni il
requisito di global.json anche se la workstation usa una versione
precedente.

Esegui dotnet --version dalla directory di checkout e anche nel
terminale dell'editor. L'host della CLI selezionato da PATH determina
quali installazioni dell'SDK sono rilevabili. Installare un SDK più
recente in un'altra posizione non corregge automaticamente un host
diverso. Usa una directory di installazione persistente. Per
un'installazione utente su macOS/Linux, imposta DOTNET_ROOT a
$HOME/.dotnet e aggiungi quella directory all'inizio di PATH nella
shell di login.

Per Zed/Roslyn, integra i valori corrispondenti di DOTNET_ROOT,
DOTNET_HOST_PATH e PATH in lsp.roslyn.binary.env nelle impostazioni
personali, poi riavvia il language server. Mantieni i percorsi
assoluti specifici della macchina fuori dalle impostazioni del
repository. Verifica nei log di Roslyn che l'host di build sia
quello previsto e che la soluzione sia stata caricata. Vedi
[configurazione del language server in Zed](https://zed.dev/docs/configuring-languages).

## Import che sembrano inutilizzati nell'editor

Verifica la diagnostica IDE0005 effettiva, senza dedurla solo dai colori
della sintassi. Esegui la verifica del repository, che controlla gli
import inutilizzati con il parsing della documentazione abilitato e
include una fixture negativa per chi usa i pacchetti. Se l'editor
segnala un risultato diverso, controlla la diagnostica di caricamento
del progetto, l'SDK selezionato e gli import globali generati prima di
rimuovere direttive. Un import serve se, rimuovendolo dalla stessa
compilazione, non vengono più risolti tipi o metodi di estensione
referenziati.

## L'esportazione della documentazione rifiuta la versione

Compila la configurazione selezionata dopo aver cambiato la versione nel
sorgente. La versione del manifest deve corrispondere alla versione
informativa di tutti i pacchetti compilati. Usa una route stabile
della release solo con il relativo catalogo API.

## L'esportazione della documentazione rifiuta un link

Usa doc:stable-page-id o doc:stable-page-id#heading-anchor. La pagina e
l'ancora di destinazione devono esistere. I link esterni usano URL HTTPS
assoluti. L'esportazione rifiuta percorsi non validi, input tramite link
simbolici e riferimenti a pacchetti non dichiarati. L'esportatore non
cerca corrispondenze presunte nel filesystem.

## OpenAPI o misurazioni temporali assenti in produzione

È il comportamento predefinito in assenza di una policy di visibilità
o autorizzazione per la produzione. Configura la policy effettiva e
autentica il chiamante. Applica la policy anche ai widget della
documentazione. La stessa protezione deve coprire il documento
OpenAPI.

## Un host con password non si avvia

`AddTasselliPasswords` prova l'hasher all'avvio. Quando `Argon2idPasswordHasher`
non può usare libsodium, l'avvio fallisce con una `InvalidOperationException`:

| Messaggio | Significato e soluzione |
| --- | --- |
| `Argon2idPasswordHasher could not load the native library libsodium on ...` | La [piattaforma](/tasselli-dotnet/0.39.1/en/passwords#run-the-hasher-on-your-platform) non ha un file, il file non è arrivato nel deployment, oppure su Windows manca il Visual C++ Redistributable. Dopo una [pubblicazione in un singolo file](/tasselli-dotnet/0.39.1/en/packages#ship-the-native-library) copia anche la libreria. L'eccezione interna contiene l'errore del loader |
| `Argon2idPasswordHasher needs libsodium ... or later and found ...` | Il deployment o un resolver dell'host fornisce un file più vecchio. Distribuisci quello del pacchetto a cui Tasselli fa riferimento |
| `libsodium ... gave a wrong answer to a known Argon2 hash on ...` | Il file è danneggiato o non è una build corretta. Distribuisci quello del pacchetto |

Un host che usa l'hasher senza `AddTasselliPasswords` riceve gli stessi messaggi
al primo accesso. Riavvia il processo dopo la correzione: non riprova da solo.
Una copia di libsodium installata nel sistema non viene mai usata.

## Una verifica della password fallisce con un'eccezione

Sono guasti, non password sbagliate, e la verifica successiva riprova:

- `libsodium could not allocate the work memory of Argon2.`, una
  `OutOfMemoryException`: il processo non ha più memoria nativa. Dimensiona la
  [memoria del container](/tasselli-dotnet/0.39.1/en/production#container-memory).
- `libsodium could not compute Argon2 (errno ...).`, una
  `InvalidOperationException`: qualsiasi altro errore della libreria, con il suo
  codice.

Un container Linux che viene terminato durante un picco di accessi ha il primo
problema, senza l'eccezione.

## Gli accessi rispondono 429 sotto carico

Un 429 con `Retry-After: 1` di solito viene dal limite sulle verifiche
simultanee e non da un limite di tentativi. Il valore predefinito segue la
memoria del processo, quindi un container piccolo esegue poche verifiche alla
volta. Assegnagli più memoria o imposta `MaximumConcurrentVerifications`, e
controlla l'[avviso all'avvio](/tasselli-dotnet/0.39.1/en/production#container-memory). Anche gli accessi
con login sconosciuti occupano quel limite, quindi verifica pure che l'host passi
la [rete del client](/tasselli-dotnet/0.39.1/en/passwords#limits-and-the-client-ip).

## Una password corretta viene rifiutata dopo un aggiornamento

Se `tasselli.password_login.unsupported_hashes` cresce, l'hasher rifiuta l'hash
salvato di alcuni account e risponde come per una password sbagliata. Quegli
account hanno bisogno di un reset della password. Vedi
[controllare gli hash prima di un aggiornamento](/tasselli-dotnet/0.39.1/en/passwords#check-hashes-before-an-upgrade).

## Un'attività pianificata è stata eseguita due volte

Il calcolo Cron non fornisce uno scheduler persistente. Controlla gli
ID delle occorrenze, i lease, i confini delle transazioni e
l'idempotenza gestiti dal prodotto. Il rollback del database non
annulla l'accettazione SMTP. Conserva gli esiti incerti per il
recupero.

## Aggiornare un'applicazione che usa i pacchetti

Fissa una versione pubblicata, rigenera esplicitamente i lockfile,
quindi esegui il ripristino in modalità bloccata, la build, i test del
database e gli smoke test a runtime del consumer. Finché MAJOR vale
zero, i pacchetti avanzano alla stessa versione. L'aggiunta di un
adattatore richiede comunque la configurazione dell'host. Conserva la
cronologia delle migrazioni applicate e le tabelle del prodotto.
