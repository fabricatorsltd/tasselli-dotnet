# Token API personali e client macchina

Application contiene i contratti per credenziali indipendenti dal provider,
Authentication contiene `CredentialService` e `CredentialNetworks`, e
Authentication.AspNetCore contiene lo schema bearer facoltativo e l'endpoint
client_credentials. Le chiavi API legacy restano separate; non vengono migrate
né reinterpretate come utenti in modo silenzioso.

## Scegli una credenziale

| Scenario | Credenziale | Titolare |
| --- | --- | --- |
| Un utente autorizza un proprio script | Token API personale bearer | Utente stabile nella propria autorità di identità |
| Un'integrazione server confidenziale | client_id/client_secret scambiati con un token bearer di breve durata | Workload o service principal |
| Browser o app nativa distribuita | Sessione interattiva o protocollo per client pubblici | Utente. Tieni i segreti dei client confidenziali fuori da questi client |

client_id è un selettore casuale pubblico e client_secret un segreto condiviso.
Il protocollo usa credenziali simmetriche. L'autenticazione asimmetrica del
client e i token vincolati al mittente sono profili futuri separati. Il
pacchetto implementa solo il grant client_credentials. Gli altri grant OAuth
richiedono un server di autorizzazione che li supporti.

## Componi l'host

Registra `AddTasselliCredentials`, un `ICredentialStore` durevole e un
`ICredentialAuthority` che legga lo stato corrente. In produzione è obbligatorio
fornire lo store durevole. Il prodotto gestisce endpoint amministrativi,
utenti e workload, assegnazioni, quote delle credenziali, migrazioni,
audit atomico, pulizia e autorizzazioni correnti di tenant, azienda, app e licenza.

`AuthorizeCreationAsync` controlla che l'attore interattivo di gestione sia
attendibile e ammesso e restituisce lo stato di ammissione del titolare.
`TryCreateAsync` deve verificare nuovamente l'autorità di quell'attore, la
versione del titolare, gli ambiti richiesti e il limite di credenziali attive
nella stessa transazione di inserimento e audit. Il servizio restituisce il
segreto solo dopo il commit dello store. Un token personale o di workload
non può generare un proprio attore privilegiato per la gestione.
Dove il prodotto consente l'impersonificazione da parte dello staff, imposta
`CredentialActor.Impersonator` da `SessionState.Actor`: `IssueAsync` risponde allora 409
`Impersonation.ActorRefused`, perché una credenziale sopravvivrebbe
all'impersonificazione. La revoca resta possibile.

Le credenziali personali devono appartenere a utenti. I client macchina
devono appartenere a workload. Nomi, audience, ambiti e validità hanno limiti.
Per impostazione predefinita, la validità massima è di 366 giorni, il massimo
è di 20 credenziali attive per titolare e i token di accesso dei client
macchina durano 5 minuti, configurabili fino a 15. Conserva solo il digest
e il selettore. Restituisci il segreto casuale una sola volta. Usa SHA-256 sui
segreti casuali a 256 bit. Per le password serve una funzione di hashing
specifica. Registra creazione e revoca senza includere segreti in chiaro,
token di accesso o digest persistiti.

Per HTTP, registra `AddAuthentication().AddTasselliCredentialBearer(options =>
{ options.Audience = "product-api"; /* explicitly select client IP source */ })`,
aggiungi policy di autorizzazione che selezionino `TasselliCredential` e
richiedano i claim `scope` necessari e chiama `MapTasselliClientCredentials`.
Configura la policy di rate limiting denominata `TasselliCredentials` e
`UseRateLimiter` prima di servire richieste. Limita sia le richieste di token
per indirizzo client attendibile e credenziale, sia le API protette. Registra
`UseAuthentication` e `UseAuthorization`. Usa la feature di richiesta
`CredentialIdentity` o i claim con namespace per tipo di titolare, autorità
e ID. Il flusso non emette claim sul livello di garanzia della sessione o
sull'MFA interattiva. Per identificare un utente, includi autorità e tipo di
titolare insieme all'ID del soggetto.

L'endpoint token richiede HTTPS, codifica form, esattamente
`grant_type=client_credentials` e uno `scope` ristretto e non vuoto.
Per HTTP Basic, codifica ID e segreto del client secondo le regole URL del
form, separali con due punti e codifica il risultato in Base64. In alternativa,
invia client_id e client_secret solo nel form. L'endpoint rifiuta campi
duplicati, metodi di autenticazione misti, parametri in query e grant non
supportati. Le risposte includono no-store/no-cache. Tieni i segreti fuori
dagli URL. Le risposte riuscite contengono access_token, token_type=Bearer,
expires_in e scope. Il flusso non emette token di refresh.

Usa l'autorizzazione bearer su HTTPS per le chiamate API protette. L'API
rifiuta come bearer il segreto del client macchina a lunga durata. I token
di accesso fanno riferimento alla credenziale padre. `TryAddAccessAsync`
deve verificare atomicamente le versioni del padre e del titolare e la scadenza.
Ogni autenticazione legge lo stato corrente della credenziale padre e verifica
l'ammissione del titolare. Revoca, disabilitazione del titolare, modifiche della
sua versione di sicurezza, scadenza della credenziale padre e policy IP
correnti si applicano quindi anche ai token di accesso già emessi. Una connessione in
tempo reale già aperta viene ricontrollata ogni 60 secondi per impostazione predefinita:
vedi [chiusura immediata alla revoca](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation). Gli ambiti
effettivi sono l'intersezione tra quelli del token originale, quelli della
credenziale corrente e le assegnazioni attuali del titolare. L'ammissione
è verificata direttamente, senza cache. Controlla le assegnazioni anche nella
transazione che modifica i dati per coordinare la scrittura API con un'eventuale
revoca concorrente.

## Indirizzo attendibile e policy di rete

Seleziona `CredentialClientIpSource.DirectSocket` solo quando il peer del socket
è il chiamante effettivo e nessun middleware riscrive l'IP. Dietro al BFF,
seleziona `AuthenticatedBff` (valore predefinito) ed esegui `UseBffClientIp`
prima del rate limiting e dell'autenticazione. Il BFF deve sovrascrivere
l'intestazione dell'IP del client, autenticare l'inoltro con il segreto, usare
TLS e limitare l'accesso diretto al backend. Mantieni disabilitata
l'elaborazione automatica di X-Forwarded-For nell'host. Le intestazioni di
inoltro o Cloudflare senza verifica non vengono usate.

Il middleware emette `BffClientIpFeature` solo come attestazione della
provenienza lato server. Se la prova manca o è invalida, rifiuta l'uso della
credenziale, anche quando il socket fornisce l'IP del proxy. DirectSocket
rifiuta una pipeline di inoltro BFF attiva. La mancanza dell'indirizzo blocca
anche le credenziali prive di limiti di rete.

Imposta la modalità di rete esplicitamente. Unrestricted si usa senza reti
e AllowList ammette fino a 64 indirizzi o reti IPv4/IPv6. Una AllowList vuota
nega ogni indirizzo. Il sistema rifiuta indirizzi malformati o con scope, reti
CIDR con indirizzi mappati e CIDR con bit host impostati. Il singolo indirizzo
IPv4 mappato viene normalizzato a IPv4. Le reti IPv6 coprono solo IPv6.
Con `AddTasselliAccess`, il rilascio di un personal access token per un utente
coperto da una regola host `Deny` basata su zone rifiuta `Unrestricted` e ogni
rete `AllowList` fuori dalle zone host ammesse
(`Credentials.InvalidNetworkPolicy`); vedi
[accesso condizionale](/tasselli-dotnet/0.41.0/en/conditional-access#personal-access-tokens).
Applica la policy allo scambio e a ogni uso dell'API. Il sistema blocca
l'uso di una credenziale trapelata da reti esterne a quelle ammesse. Un
host ammesso compromesso o un NAT condiviso resta un rischio. Modifica la
policy con un comando di prodotto autorizzato, versionato e registrato
nell'audit.

## Ciclo di vita e accettazione

La gestione ordinaria dell'MFA e il logout della sessione ordinaria non
revocano automaticamente le credenziali API. Il prodotto sceglie
esplicitamente la policy di revoca per recupero o compromissione globale e
modifica la versione di sicurezza del titolare quando necessario. La rotazione
crea una credenziale, consente una sovrapposizione deliberata e limitata e poi
revoca la credenziale padre precedente. Elimina i record di accesso scaduti,
conserva l'audit privo di segreti e tieni i segreti fuori dai log.

I test verificano CSPRNG e persistenza dei soli digest, separazione tra utenti
e workload, ambito, versione di sicurezza e ammissione correnti, audience,
scadenza, revoca, IPv4/IPv6, cambiamenti di policy, TLS, campi form duplicati,
scambio Basic, richieste bearer e prove di inoltro contraffatte o mancanti
attraverso la pipeline ASP.NET effettiva. Persistenza e amministrazione
autorizzata gestite dal prodotto richiedono il proprio collaudo di
transazioni e concorrenza su database reali.

Riferimenti del protocollo. [Credenziali client OAuth](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4),
[BCP per la sicurezza OAuth](https://www.rfc-editor.org/rfc/rfc9700.html),
[proxy attendibili](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/proxy-load-balancer?view=aspnetcore-10.0).
