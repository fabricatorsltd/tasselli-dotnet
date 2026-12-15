# Scope OIDC e dati di profilo facoltativi

Disponibile dalla **0.20.0**, assente nella 0.19.0. Configura il consenso del
provider senza sostituire il gestore del protocollo né cambiare implicitamente
il comportamento dei consumer esistenti.

## Configurare gli scope del provider

Dalla **0.31.0**, `OidcProvider.Scopes` usa per impostazione predefinita
`["openid", "email", "profile"]` per Google e Microsoft, che inviano il claim
`name` (e Google il claim `picture`) solo quando viene richiesto `profile`, e
`["openid", "email"]` per Apple. Apple non ha uno scope `profile`: il suo nome arriva solo nel campo
`user` non firmato del primo accesso, che Tasselli ignora. Prima della 0.31.0
tutti i provider usavano `["openid", "email"]`. Il valore predefinito segue il
profilo passato al costruttore; cambiare `Profile` in seguito con
un'espressione `with` mantiene il valore predefinito precedente.

Una lista esplicita sostituisce il valore predefinito. Tasselli non aggiunge
altri scope. Per mantenere la schermata di consenso di Google o Microsoft senza la
richiesta del profilo, come prima della 0.31.0:

```csharp
services.AddTasselliOidc(new OidcProvider(
    "google",
    OidcProviderProfile.Google,
    configuredClientId,
    new Uri("https://login.example.test"))
{
    Scopes = ["openid", "email"],
});
```

La configurazione vale per Google, Apple e Microsoft nei flussi web di accesso,
collegamento e riautenticazione. Scegli gli scope supportati dal provider e
dall'app registrata. Per Apple occorre configurare il consenso secondo i requisiti
di Apple. Gli SDK nativi acquisiscono i token autonomamente e richiedono una
configurazione separata del consenso. Restano obbligatori i controlli del backend
su audience, emittente, firma, nonce e intento.

La lista deve includere `openid` e contenere da 1 a 64 scope OAuth distinti,
con distinzione tra maiuscole e minuscole. Ogni scope ammette al massimo 256
caratteri e la lista non può superare 8.192 caratteri, inclusi i separatori.
Array vuoti o non inizializzati, elementi null, duplicati, spazi, virgolette,
backslash, caratteri non ASCII e caratteri di controllo fanno fallire la
registrazione. Tasselli non mantiene una lista di scope consentiti per
singolo provider.

## Leggere i claim facoltativi del profilo

`OidcExternalIdentity.DisplayName` e `PictureUrl` espongono i claim facoltativi
`name` e `picture` del token ID convalidato al completamento dei flussi web
e nativi. Se il claim manca, il campo vale null. La disponibilità dipende dal
provider, dal consenso e dal token effettivo, anche quando richiedi lo scope
corrispondente. Tasselli non interroga UserInfo, Microsoft Graph o endpoint
di immagini. Il payload `user` senza firma del primo accesso Apple resta escluso.

Il claim del nome deve essere una stringa non vuota di al massimo 512 caratteri
e priva di caratteri di controllo. Il claim della foto deve essere una stringa
di al massimo 2.048 caratteri contenente un URI HTTPS assoluto privo di
informazioni utente. Claim duplicati, non validi o materializzati con un tipo
diverso da stringa bloccano l'autenticazione prima del consumo dell'intento o
del completamento dell'accesso. Il controllo avviene dopo che il gestore ufficiale
ha normalizzato i claim JSON. Un array con una sola stringa può diventare un
claim stringa e un array vuoto può corrispondere a un claim assente. Il payload
JSON originale può quindi contenere valori non scalari.

Usa questi dati solo per la presentazione. Non costituiscono prove di un nome
legale, chiavi dell'account o autorizzazioni. Basa la chiave esterna sull'emittente
e sul soggetto convalidati ed esegui l'escape del nome quando lo visualizzi. Se il
prodotto scarica o inoltra immagini tramite proxy, deve applicare i propri
controlli su destinazione, dimensione, tipo di contenuto e privacy. La firma
dell'URL non autorizza l'accesso del server a quella destinazione. I token del
provider restano esclusi dal completamento, dalle risposte e dalle stringhe
diagnostiche.

## Leggere i claim email facoltativi

Dalla **0.21.2**, `OidcExternalIdentity.EmailDomainOwnerVerified` riporta il
claim firmato `xms_edov` e `IsPrivateEmail` riporta il claim firmato
`is_private_email`, sia nel completamento web sia in quello nativo. Tasselli
legge entrambi dal token ID convalidato, qualunque sia il provider che lo ha
firmato. Se il claim manca, il campo vale null.

Microsoft emette `xms_edov` solo quando la registrazione dell'app lo abilita
come claim facoltativo del token ID insieme a `email`; Tasselli non può
obbligare Microsoft a inviarlo. Apple imposta `is_private_email` a true per un
indirizzo di inoltro privato.

Ogni claim può comparire al massimo una volta, come booleano JSON o come stringa
minuscola `true` o `false`. Qualsiasi altro valore o un duplicato blocca
l'autenticazione prima del consumo dell'intento o del completamento
dell'accesso. Come per i claim del profilo, il controllo avviene dopo che il
gestore ufficiale ha normalizzato i claim JSON, non sulla sintassi scalare del
JSON originale. Nessuno dei due claim modifica `EmailVerified`, che continua a
riflettere solo `email_verified`. Entrambi sono dati del provider e non
conferiscono autorità sull'account. Ogni valore ha significato solo per
l'emittente che lo definisce: Microsoft per `xms_edov`, Apple per
`is_private_email`. Qualsiasi altro emittente può inviare claim con lo stesso
nome, quindi controlla `Issuer` o `ProviderId` prima di usare un valore. Il
prodotto decide se e come usarli.

La sintassi degli scope segue [OAuth 2.0, sezione 3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3).
I nomi dei claim seguono i [claim standard OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims).
