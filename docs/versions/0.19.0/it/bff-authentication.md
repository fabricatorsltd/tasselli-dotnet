# Integrare OIDC dietro un BFF

Collega un client browser o Capacitor tramite un BFF e definisci i confini
tra la convalida del provider, la risoluzione dell'account e la sessione
locale. Questa guida usa Foundation 0.19.0. Il contratto API completo
è nella guida all'[accesso esterno](/dotnet-foundation/0.19.0/en/oidc-login).

## Definire la topologia

Per esempio, il browser raggiunge `https://app.example.test` e il BFF
inoltra `/api/*` a un'API privata. Configura l'origine pubblica e il
prefisso `/api` sia in `OidcProvider` sia in `OidcBffOptions`. Il
gestore privato continua a corrispondere a `/auth/oidc/callback/{providerId}`
dopo che il BFF rimuove `/api`.

Registra presso il provider l'URL pubblico esatto
`https://app.example.test/api/auth/oidc/callback/google`. I profili Microsoft
e Apple usano i rispettivi ID provider nell'ultimo segmento. Registra
esplicitamente gli ID client Google e Apple e il tenant Microsoft esatto.
Foundation non configura le console e rifiuta directory Microsoft arbitrarie.

## Autenticare il trasporto dal BFF all'API

Installa `UseFoundationOidcBff` prima dell'autenticazione sul ramo del
proxy protetto. Il delegate obbligatorio verifica la provenienza
server-to-server, per esempio tramite mTLS o una credenziale di servizio
verificata. Applica poi solo l'origine pubblica e il prefisso fissi. Un
cookie del browser, Origin o X-Forwarded-Host non autentica il proxy.

Il delegate è un punto di integrazione obbligatorio per l'applicazione.
Evita di copiare un'implementazione con `return true` in un host. Con il
forwarding ASP.NET convenzionale, configura i proxy o le reti attendibili
esatti e rifiuta gli altri host inoltrati. Vedi [sicurezza delle richieste](/dotnet-foundation/0.19.0/en/request-security)
per gli altri controlli del trasporto privato.

## Implementare le porte del prodotto

| Porta o stato | Responsabilità |
| --- | --- |
| `IOidcLoginIntentStore` | Intento persistente, a scadenza e associato a provider e client, con consumo atomico monouso tra repliche |
| `IOidcLoginCompletion` | Ammissione corrente di utenti e collegamenti, chiave esterna stabile, audit e passaggio alla sessione locale o a MFA |
| `IOidcClientSecretSource` | Segreto del client riservato a runtime. Apple usa il suo JWT firmato come segreto client |
| Stato in sospeso del BFF | Associazione originale di client e sessione e contesto di ritorno sicuro. Rifiuta un UserId anonimo dal JSON |
| Data Protection condivisa | Lettura dello stato e della correlazione tra istanze API |

Persisti e proteggi le chiavi prima di usare callback tra più istanze.
Segui [protezione dei segreti](/dotnet-foundation/0.19.0/en/secret-protection)
e gestisci le migrazioni per gli archivi del prodotto. La convalida dell'identità del provider non crea una sessione applicativa
e non concede l'accesso a un tenant.

## Completare l'accesso da browser

Da una POST del prodotto protetta contro CSRF, crea un `OidcLoginContext`
attendibile e chiama `BeginAsync`. Inoltra il redirect e conserva Origin e
i singoli header Set-Cookie. I cookie di correlazione, nonce e intento
appartengono all'host pubblico del BFF. Mantieni il comportamento SameSite
cross-site della POST del modulo Apple.

La callback convalida tutto il flusso con codice, consuma l'intento
originale e chiama la porta di completamento del prodotto. Registra un
risultato locale associato al client. Il BFF riscatta il risultato e imposta
i propri cookie di sessione. Tieni i token del provider e i ContextId non
associati fuori dai redirect come credenziali di completamento. Il principal
del provider non va trasferito direttamente nella sessione dell'applicazione.

## Aggiungere l'accesso tramite SDK nativo

Configura un profilo `NativeClients` con nome, `ValidAudiences` esatte e
`ValidAuthorizedParties` approvate. Avvia una challenge emessa dal server
con `BeginNativeAsync`. Conserva l'associazione originale al client nello
stato attendibile del BFF. Passa all'SDK il nonce grezzo o il suo hash
SHA-256 in esadecimale minuscolo, secondo la convenzione configurata e il
comportamento effettivo dell'SDK. Evita di calcolare l'hash due volte.

Passa attraverso il BFF l'ID originale della challenge, il nonce grezzo
e il token ID dell'SDK a `CompleteNativeAsync`. Il bridge riusa il
completamento corrente del prodotto senza impostare cookie sull'host
dell'API né eseguire redirect. La callback web esistente continua ad
accettare solo il codice. La protezione richiede che il nonce inviato
dal client sia associato a un intento sul server.

## Verificare prima di spostare il traffico

Prova Origin errato, header di forwarding contraffatti, correlazione
mancante, emittente, audience o nonce errati, associazione di un altro
client, riscatto concorrente, intento scaduto e cambiamenti nei criteri di
ammissione del prodotto. Verifica a parte l'intero flusso locale di rinnovo
e revoca. Per un host di produzione pubblico, verifica anche il
comportamento reale del provider, la conservazione dei cookie nel proxy,
la condivisione delle chiavi e le associazioni tra app native e dominio.

Prosegui con [sessioni locali](/dotnet-foundation/0.19.0/en/mobile-authentication),
[riautenticazione OIDC recente](/dotnet-foundation/0.19.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication)
e [presentazione della richiesta](/dotnet-foundation/0.19.0/en/presentation-localization).
