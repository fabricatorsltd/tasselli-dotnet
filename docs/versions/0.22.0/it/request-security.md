# Proteggi le richieste dei browser e dei client macchina

Proteggi le richieste di scrittura del browser e distingui le sessioni utente
dalle credenziali macchina. La protezione di un endpoint richiede la configurazione
dell'host oltre al riferimento al pacchetto.

## Richieste di scrittura dal browser

Configura l'autenticazione e l'autorizzazione nel prodotto e attiva un controllo
antiforgery vincolante dopo l'autorizzazione. UseAntiforgery da solo non impone
la validazione del token su tutte le richieste di scrittura JSON. Per le scritture
anonime basate su cookie, attiva il controllo con RequireAntiforgery. Puoi
disattivarlo con DisableAntiforgery per route macchina o webhook sottoposte a
revisione, mantenendo la loro autenticazione.

Se la prova antiforgery manca o è invalida, la richiesta viene respinta prima
che l'handler modifichi i dati, anche in presenza di un cookie di accesso valido.

## Indirizzo attendibile del client

Usa GetClientIp o GetClientIpPartition per l'audit e il partizionamento dei
limiti di frequenza. Le intestazioni Cloudflare o di inoltro non verificate
non sono fonti autorevoli. L'inoltro autenticato tramite BFF va abilitato
esplicitamente e richiede una prova per l'intestazione IP sovrascritta.
Foundation rimuove la prova di inoltro prima del middleware successivo.

## Chiavi API

IApiKeyManager restituisce il valore casuale della chiave una sola volta. La
persistenza conserva gli hash. L'host registra il contesto EF, entrambe le
configurazioni per client e chiave API, lo schema di autenticazione denominato
e l'autorizzazione per ambito. Emissione e revoca sono operazioni amministrative.
L'appartenenza al tenant va verificata separatamente dall'ambito della chiave.

Lo snapshot delle chiavi viene caricato prima che l'avvio si completi. In caso
di errori successivi si può usare l'ultimo snapshot valido per il tempo
indicato da MaximumStaleAge. Trascorso quel tempo, la risoluzione nega
l'accesso. La propagazione della revoca tra repliche segue RefreshInterval.
L'invalidazione globale immediata richiede infrastruttura di prodotto.

## Sessioni utente

Nello stack legacy rilasciato, i record di refresh e il contatore di sessione
condividono un database e la revoca li aggiorna nella stessa transazione.
IUserSessionStore è l'unico proprietario del contatore. Il prodotto implementa
IAccessTokenIssuer e fa rispettare il contatore sulle richieste protette.
Conserva la prova del riutilizzo dei token di refresh fino alla scadenza.

La versione 0.7.0 aggiunge un adattatore completo e separato per le sessioni con
token opachi, profili cookie e CSRF o bearer nativo con binding, rotazione
atomica e verifica autorevole delle richieste. Solo lo store di autenticazione
e sessione scrive il contatore. Le sessioni legacy richiedono un'integrazione
distinta. La prova X-Session-CSRF è indipendente dalla convenzione antiforgery
precedente. Mantieni la protezione delle scritture anonime e configura
esplicitamente le policy di prodotto quando adotti l'adattatore. Consulta
[autenticazione forte e sessioni](/dotnet-foundation/0.22.0/en/strong-authentication).

## Verifica i confini di sicurezza

Prova token mancanti, snapshot scaduti, intestazioni di inoltro contraffatte,
chiavi revocate, ambiti insufficienti e accessi tra tenant nella pipeline
effettiva dell'host. Aggiungi questi controlli ai test di integrazione
dell'autorizzazione del prodotto.

Prosegui con [l'autenticazione forte](/dotnet-foundation/0.22.0/en/strong-authentication)
e il [riferimento API HTTP di Kernel](/dotnet-foundation/0.22.0/en/api.fabricators.kernel.aspnetcore).
