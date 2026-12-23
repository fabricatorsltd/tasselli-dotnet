# Scegli un percorso di autenticazione

Parti dal client e dalla fonte dell'identità. Tasselli fornisce primitive di
sicurezza e adattatori di trasporto. L'applicazione gestisce gli utenti, il
collegamento degli account, l'ammissione in base allo stato attuale e gli effetti
di business di un accesso riuscito.

## Scegli la prima prova di identità

| Esigenza | Percorso in Tasselli | Lavoro del prodotto |
| --- | --- | --- |
| Nome utente e password o link di accesso | L'host verifica l'identità primaria e avvia il flusso di autenticazione forte e sessione; la [verifica della password](/tasselli-dotnet/0.39.1/en/passwords) può essere di Tasselli | Record utente e ricerca del login, prova via email, unicità e route di login |
| Google, Apple o Microsoft nel browser | Flusso OIDC con codice e correlazione | Applicazione presso il provider, archivio durevole degli intenti, risoluzione degli account e consenso |
| Token dall'SDK del provider su Capacitor | Challenge OIDC nativa e scambio di token | SDK nativo, audience approvate e convenzione per il nonce, associazione al client originario |
| Touch ID, Face ID o chiave di sicurezza | Verifica WebAuthn o passkey | Integrazione nativa o browser, associazioni del relying party e titolarità delle credenziali |
| Secondo fattore con app di autenticazione | Registrazione e verifica TOTP | Policy utente, autorizzazione alla gestione e flusso di recupero |
| Approvare dall'app una richiesta del browser | [Approvazione con la chiave del dispositivo](/tasselli-dotnet/0.39.1/en/strong-authentication#approve-a-browser-request-with-a-device-key): l'app firma, il browser interroga il server | Le schermate del codice QR, l'app e che cosa dire a chi perde il telefono; può essere inoltrata in tempo reale |
| Integrazione tra macchine | Token API personale o client macchina confidenziale | Titolarità, ambiti consentiti, reti e ammissione in base allo stato attuale |

Il gesto biometrico sblocca una credenziale conservata sul dispositivo.
Tasselli verifica la risposta crittografica senza ricevere dati del volto o
impronte digitali. L'accesso tramite provider e il consenso OAuth a una casella
di posta sono autorizzazioni diverse. La coincidenza dell'email o il claim
`amr` del provider non collega automaticamente gli account e non soddisfa l'MFA
locale.

## Progetta l'intero ciclo di vita

Per un utente, verifica l'identità primaria, applica la policy MFA del prodotto,
completa una prova monouso, emetti la sessione locale con il profilo scelto e
consulta lo stato autorevole della sessione a ogni richiesta protetta. Includi
fin dall'inizio rinnovo, logout, scadenza, revoca esplicita e recupero.

Leggi le [responsabilità dell'autenticazione forte](/tasselli-dotnet/0.39.1/en/strong-authentication)
prima di registrare i servizi. Le interfacce obbligatorie per autorità, directory
e persistenza delimitano la sicurezza. In produzione, usa implementazioni che
verificano le policy e persistono lo stato. Consulta il [ciclo di vita per browser e client nativi](/tasselli-dotnet/0.39.1/en/mobile-authentication)
per i contratti di trasporto e i mapping di persistenza delle sessioni.

## Usa un BFF per i client browser

Il browser invia le richieste al proprio BFF. Il BFF gestisce i cookie esposti
sull'origine pubblica, la protezione CSRF e il trasporto verso l'API privata.
Inoltra lingua e fuso orario scelti come dati di presentazione. Segui
[l'integrazione BFF e OIDC](/tasselli-dotnet/0.39.1/en/bff-authentication) prima di impostare gli URL di callback
del provider, che devono riferirsi all'origine pubblica del BFF.

Lo scambio di token tramite SDK nativo è un percorso aggiuntivo. Mantieni il
nonce ed evita WebView integrate per l'accesso al provider. Capacitor può usare
anche il browser di sistema e i link verificati dell'app. Collauda il bridge
nativo scelto sui dispositivi fisici.

## Definisci la policy per le operazioni sensibili

Un'autenticazione precedente potrebbe essere troppo vecchia per cambiare
l'indirizzo email, rimuovere un fattore o eseguire un'azione privilegiata.
[La riautenticazione recente](/tasselli-dotnet/0.39.1/en/action-confirmation) può usare i metodi già disponibili
per l'account, compresa un'identità OIDC collegata. Un utente con solo OIDC
può quindi riautenticarsi senza creare una password locale.

L'aggiunta di un fattore o la rigenerazione dei codici di recupero non revoca
automaticamente tutte le sessioni. Scegli una policy di revoca esplicita e offri
la revoca delle altre sessioni se serve. Digitare il nome di una risorsa
conferma l'intento. Per verificare l'identità serve un fattore. La
[conferma delle azioni](/tasselli-dotnet/0.39.1/en/action-confirmation) fornisce il
flusso generico: una frase digitata, una nuova autenticazione e un ticket monouso
per operazione. Dichiarala sull'endpoint.

## Verifica i confini di sicurezza

Prima del rilascio, verifica che l'uguaglianza dell'email non possa collegare
account, che gli utenti disabilitati siano respinti, che la concorrenza tra
rinnovo e revoca non possa ripristinare una sessione revocata e che il requisito
MFA si mantenga quando il flusso riprende attraverso il BFF. Collauda anche
la configurazione effettiva del provider e i dispositivi biometrici nativi.

Prosegui con il [contratto OIDC](/tasselli-dotnet/0.39.1/en/oidc-login), la [configurazione BFF](/tasselli-dotnet/0.39.1/en/bff-authentication),
le [credenziali API](/tasselli-dotnet/0.39.1/en/api-credentials) o la [risoluzione dei problemi](/tasselli-dotnet/0.39.1/en/troubleshooting).
