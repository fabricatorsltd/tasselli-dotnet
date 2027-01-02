# Cancellare un interessato

`ISubjectEraser` cancella o oscura tutto ciò che Tasselli conserva su una
persona: righe di identità, sessioni, limiti di tentativi, posta, notifiche,
segnali di detection e sessioni token legacy, più i tuoi store che registri
come partecipanti. È una chiamata di libreria: Tasselli non mappa alcuna route.

Una cancellazione non è finita quando la chiamata ritorna. È finita quando
un'esecuzione risponde `Completed`. Questa guida accompagna un host verso una
cancellazione sicura, in ordine:

1. [Registra ogni fase](/tasselli-dotnet/0.41.0/en/subject-erasure#register-every-stage) che il tuo
   host usa.
2. [Svolgi i tuoi tre doveri](/tasselli-dotnet/0.41.0/en/subject-erasure#before-you-call-it) prima
   della chiamata.
3. Se ti serve,
   [metti dietro un gate una cancellazione reversibile](/tasselli-dotnet/0.41.0/en/subject-erasure#schedule-a-reversible-deletion).
4. [Costruisci la richiesta](/tasselli-dotnet/0.41.0/en/subject-erasure#build-the-request) dai tuoi
   dati, entro i [limiti della richiesta](/tasselli-dotnet/0.41.0/en/subject-erasure#request-limits),
   a [blocchi](/tasselli-dotnet/0.41.0/en/subject-erasure#erase-in-slices) quando un soggetto ne ha di
   più.
5. [Leggi il report](/tasselli-dotnet/0.41.0/en/subject-erasure#read-the-report) ed esegui di nuovo
   con lo stesso `ErasureId` finché non risponde `Completed`.

Per il solo access context, `EraseAccessContextAsync` copre una tabella (vedi
[cancellare su richiesta](/tasselli-dotnet/0.41.0/en/access-context#erase-on-request)).

## Registrare ogni fase

Registra l'eraser, la fase di identità e una fase per ogni pacchetto che usi.
La fase di identità è obbligatoria, perché scrive l'evento di cancellazione:

```csharp
builder.Services.AddTasselliSecurityAlerts<DetectionDbContext>(options => { /* ... */ });

builder.Services.AddTasselliSubjectErasure();
builder.Services.AddTasselliIdentityErasure<AppDbContext>();
builder.Services.AddTasselliMailErasure<AppDbContext>();              // Tasselli.Infrastructure; or AddTasselliTenantMailErasure() for every router database
builder.Services.AddTasselliNotificationErasure();                    // Tasselli.Infrastructure, every router database
builder.Services.AddTasselliDetectionErasure<DetectionDbContext>();   // Tasselli.Detection.EntityFrameworkCore
builder.Services.AddTasselliLegacySessionErasure<AppDbContext>();     // legacy refresh sessions
builder.Services.AddTasselliProviderGrantStore<AppDbContext>();       // provider grants, see below
builder.Services.AddTasselliSubjectErasureParticipant<OrderErasure>(); // your own stores, see the participant order
builder.Services.AddTasselliSubjectErasureParticipant<UserErasure>();
```

`AddTasselliIdentityErasure` usa lo store di autenticazione forte che hai
registrato con `AddStrongAuthenticationStore` sullo stesso contesto, così
l'evento riceve le sue righe della catena di accesso e la sua partizione come
ogni altro evento. L'avvio fallisce senza di esso, e fallisce quando uno dei
tuoi partecipanti dichiara la fase riservata `Identity`.

`AddTasselliDetectionErasure<TContext>` richiede `AddTasselliSecurityAlerts`
registrato prima sullo stesso contesto. Altrimenti lancia
`InvalidOperationException` già alla registrazione: una fase di detection su
un contesto che non contiene segnali riporterebbe `Done` mentre i segnali del
soggetto restano.

`AddTasselliProviderGrantStore<TContext>` ([lo store dei
grant](/tasselli-dotnet/0.41.0/en/oidc-login#let-tasselli-keep-and-revoke-the-grants)) registra un proprio
partecipante, `tasselli.provider-grants`, alla fase `Product` con lo store
`provider_grants`, quindi non ne registri un altro. Revoca presso i provider i grant del
soggetto ed elimina le righe. Un grant che il provider ha rifiutato o che non è stato
raggiungibile viene conservato e riportato `Partial` con `Pending` e `RerunAfter`, mai
con un'eccezione, quindi `StopProductsAfterFailure` non blocca i partecipanti successivi:
riesegui con lo stesso `ErasureId`.

`AddTasselliMailboxGrants<TContext>`
([caselle collegate con il consenso](/tasselli-dotnet/0.41.0/en/connecting-mailboxes)) registra
`tasselli.mailbox-grants`, alla fase `Notifications`, con gli store
`mailbox_grants` e `mailbox_revocations`. Chiude ogni consenso dato dal soggetto,
anche per una casella usata da altri, e revoca presso il provider. La fase viene
eseguita di nuovo dopo quella di identità, quindi chiude anche un consenso salvato
durante l'esecuzione. Presso Google la revoca aspetta, quindi l'esecuzione riporta
`Partial` con `RerunAfter`: riesegui con lo stesso `ErasureId`.
`StopProductsAfterFailure` non blocca mai questo partecipante, ma se riporta
`Failed` i tuoi partecipanti `Product` non vengono eseguiti; `Partial` non li ferma.

`AddTasselliCalendarGrants<TContext>`
([calendari collegati con il consenso](/tasselli-dotnet/0.41.0/en/connecting-calendars)) registra allo stesso
modo `tasselli.calendar-grants`, con gli store `calendar_grants`,
`calendar_revocations` e `calendar_publications`. Disabilita le connessioni della persona
o alzane la revisione, e cancella la tua copia dei suoi eventi: Tasselli non li conserva.
Cancella anche ciò che ricorda dei calendari che ha creato, in `calendar_publications`. I
calendari restano presso il provider: per rimuovere anche quelli, chiama
`ICalendarPublisher.DeleteCalendarAsync` prima della cancellazione, mentre il consenso c'è.

Una fase che non registri non viene eseguita né riportata. Registra una fase
per ogni pacchetto Tasselli che conserva dati nel tuo host.

Con un database per tenant, registra `AddTasselliTenantMailErasure()` al posto di
`AddTasselliMailErasure<TContext>()`. Esegue i passi sulla posta su
ogni database del [catalogo dei tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant),
tenant sospesi compresi, e riporta una voce per indice di database, come `mail:3`, sotto il partecipante `tasselli.mail`, così il report ha la
stessa forma per ogni soggetto. Un database che fallisce viene riportato `Failed`
con `Erasure.ParticipantFailed` e il successivo viene eseguito comunque; riesegui
con lo stesso `ErasureId`. L'avvio fallisce quando sono presenti entrambe le
registrazioni, perché il router elenca anche il database degli account. Fallisce
anche quando `AddTasselliTenantMailOutboxDispatcher` è registrato con
`AddTasselliMailErasure<TContext>()`, che lascerebbe senza cancellazione gli altri
database dei tenant. Richiede `AddTasselliMailOutbox` e il ruolo di accesso
`Application`.

## Prima di chiamarlo

Il tuo codice ha tre doveri che Tasselli non può verificare:

- **Autorizza chi chiama.** Richiedi un permesso dedicato alla cancellazione e
  uno step-up recente. In self-service prendi il soggetto dal principal
  autenticato, mai dal corpo della richiesta. Passa la chiave attore della
  persona presente; durante un'impersonificazione è il membro dello staff.
- **Rendi prima il soggetto sconosciuto.** Il tuo resolver e la tua sorgente
  di principal devono rispondere null per il soggetto prima della chiamata.
  `Blocked` non basta: a un soggetto bloccato vengono ancora inviati link email
  e vengono scritte righe di audit. Un login di un soggetto che risolvi ancora
  ricrea l'account; il report allora imposta `AccountRecreated` e
  l'esecuzione è `Incomplete`.
- **Prendi ogni campo della richiesta dai tuoi dati.** `Logins`,
  `MailAddresses`, `MailMarkerKeys`, `ActorKeys`, `LegacyTokenUserId` e
  `PreviewTexts` decidono cosa viene eliminato. Non prenderli mai dal corpo
  della richiesta di chi chiede. `LegacyTokenUserId` deve essere uguale all'id
  utente del soggetto; qualsiasi altro valore viene rifiutato con
  `Erasure.InvalidRequest`.

**La posta viene trovata prima con la chiave del soggetto.** L'outbox
salva con ogni posta in coda la chiave di account di
`MailOutboxItem.Subject`, e la fase di posta trova ogni riga con la chiave del
soggetto qualunque sia la grafia del destinatario: non serve ricordare gli
indirizzi usati dal soggetto. La posta delle notifiche e dei digest porta la
chiave; imposta `Subject` sulla posta che accodi tu, come i link di reset
della password e di login via email (vedi
[accodare dentro la tua transazione](/tasselli-dotnet/0.41.0/en/background-work#enqueue-inside-your-transaction)).
Una riga di outbox con la chiave di un altro soggetto non viene mai eliminata
né oscurata per grafia, anche quando il suo destinatario è uguale a uno dei
`MailAddresses`; il report la conta in `Protected`. Le sue righe del log delle
consegne sono protette solo finché Tasselli può dimostrare il collegamento,
vedi la tabella più sotto.

**La posta senza chiave viene confrontata per grafia del destinatario, non
per proprietario.** Le righe accodate senza `Subject` o in
un host che ignora la colonna non hanno chiave, e Tasselli non può sapere a
chi appartiene oggi il loro indirizzo. Ogni riga di questo tipo il cui
destinatario è uguale a uno dei `MailAddresses` viene eliminata o oscurata,
chiunque fosse il destinatario. Quando un indirizzo usato dal soggetto ora
appartiene a qualcun altro (una casella condivisa, un indirizzo riassegnato,
un collega che ha preso un indirizzo di ruolo), passarlo elimina la posta in
attesa senza chiave di quella persona e oscura la sua posta inviata senza
chiave. Passa solo le grafie esatte a cui hai scritto al soggetto, e solo
finché il soggetto le possedeva. Questo controllo spetta a te.

I login sono più sicuri: la fase di identità chiede al tuo
`IAuthenticationAccountResolver` di ogni login e salta quello che ora si
risolve in un altro account (vedi
[leggere il report](/tasselli-dotnet/0.41.0/en/subject-erasure#read-the-report)). Un host senza
resolver non ha account da proteggere e usa ogni login. Passa in `Logins`
anche un indirizzo che aspetta ancora la sua
[conferma](/tasselli-dotnet/0.41.0/en/one-time-intents#confirm-an-email-address), compreso quello nuovo a cui
l'account ha chiesto di passare: i limiti delle mail di conferma contano per
indirizzo.

## Pianificare una cancellazione reversibile

Un prodotto che mette in coda le cancellazioni (una richiesta con un periodo di
grazia, annullabile finché non viene presa in carico) registra un gate, così
che la cancellazione si rifiuti di distruggere alcunché finché il prodotto non
ha confermato la presa in carico che chiude il recupero:

```csharp
builder.Services.AddTasselliSubjectErasureGate<DeletionRequestGate>();
```

La riga della richiesta, i suoi stati, il periodo di grazia, lo scheduler, chi
può annullare e l'istantanea degli indirizzi restano nel tuo prodotto. Prendi
in carico con un solo aggiornamento condizionale `Pending -> Erasing` che salva
un nuovo `ErasureId` ed esegue il commit; annulla con lo stesso tipo di
aggiornamento `Pending -> Cancelled`, così ne vince esattamente uno. Quando
confermi la presa in carico, rendi anche il soggetto sconosciuto al tuo
resolver.

`ISubjectErasureGate.FindClaimAsync` legge dati confermati con una sua lettura
breve e restituisce la presa in carico, oppure null. La cancellazione conferma
solo una presa in carico la cui autorità, id utente ed `ErasureId` sono uguali
a quelli della richiesta e il cui stato è `Erasing` o `Erased`. Qualsiasi altra
risposta, compresa un'eccezione o una chiamata che supera
`SubjectErasureOptions.GateTimeout` (10 secondi predefiniti), risponde
`Refused` con `Erasure.NotConfirmed` prima di qualsiasi scrittura. Il gate
viene chiamato a ogni esecuzione, ripetizioni comprese; `Erased` lascia
procedere la ripetizione per la detection. Il gate protegge solo gli host che
lo registrano.

## Costruire la richiesta

```csharp
SubjectErasureReport report = await eraser.EraseAsync(
    new SubjectErasureRequest(subject, actorKey)
    {
        ErasureId = claim.ErasureId,                  // reuse it to finish an incomplete run
        Logins = ["ada@example.com", "ada"],          // at most 16
        MailAddresses = ["ada@example.com"],          // exact spellings for mail without a key, at most 16
        MailMarkerKeys = ["welcome:" + userId],       // at most 64
        ActorKeys = ["staff-ada"],                    // keys the subject used as staff, at most 16
        PreviewTexts = ["Ada Lovelace"],              // names to replace in existing previews, at most 8
        LegacyTokenUserId = userId,                   // only when you map RefreshSessions
    },
    cancellationToken
);
```

Salva l'`ErasureId` nel tuo record di cancellazione prima della prima
chiamata: ogni esecuzione successiva della stessa cancellazione ne ha bisogno.

### Limiti della richiesta

Una richiesta fuori da questi limiti risponde `Refused` con
`Erasure.InvalidRequest` prima di leggere qualsiasi store, con un'eccezione:
un testo di anteprima di 1 o 2 caratteri. Lo stesso vale per un `ErasureId`
che identifica già un altro evento di audit.

| Campo | Voci | Ogni voce |
| --- | --- | --- |
| `ErasureId` | 1 | Diverso da `Guid.Empty` |
| `ActorKey` (chi chiede) | 1 | Da 1 a 128 tra lettere ASCII, cifre, `.`, `_`, `:` e `-` |
| `Logins` | Al massimo 16 | Da 1 a 256 caratteri, non vuota, senza caratteri di controllo |
| `MailAddresses` | Al massimo 16 | Da 1 a 320 caratteri, non vuota, senza caratteri di controllo |
| `MailMarkerKeys` | Al massimo 64 | Da 1 a 100 caratteri, non vuota, senza caratteri di controllo |
| `ActorKeys` | Al massimo 16 | Come `ActorKey` |
| `PreviewTexts` | Al massimo 8 | Fino a 200 caratteri, non vuota, senza caratteri di controllo; da 3 in su viene sostituita, 1 o 2 vengono saltate |
| `LegacyTokenUserId` | 0 o 1 | Uguale all'id utente del soggetto |

I limiti sulle voci contano la lista come la passi, duplicati compresi;
l'esecuzione poi toglie i duplicati (confronto ordinale).

Un testo di anteprima di 1 o 2 caratteri non rifiuta
l'esecuzione. Sostituire un testo così corto rovinerebbe parole estranee,
quindi viene escluso da ogni fase, compresi i tuoi partecipanti, e contato una
volta per testo distinto in `PreviewTextsSkipped`. Quando quel conteggio non è
zero, quei testi non sono stati mascherati da nessuna parte: mascherali nei
tuoi store oppure accettali.

La lunghezza conta le unità di codice UTF-16, non le lettere. Un nome di due
ideogrammi come `李明`, un nome di due lettere e una singola emoji ricadono
tutti nel salto e restano non mascherati nelle anteprime e nei testi delle
notifiche. Un'esecuzione con testi saltati risponde comunque `Completed`: una
ripetizione li salterebbe di nuovo, quindi `Incomplete` non si chiuderebbe
mai. Controlla `PreviewTextsSkipped` in ogni report e gestisci tu quei nomi.

### Cancellare a blocchi

Quando un soggetto ha più login, indirizzi, chiavi marker, chiavi attore o
testi di anteprima di quanti ne accetta una richiesta, esegui la cancellazione
più volte con lo stesso `ErasureId`, ogni volta con il blocco successivo:

```csharp
foreach (string[] slice in logins.Chunk(16))
{
    SubjectErasureReport part = await eraser.EraseAsync(
        new SubjectErasureRequest(subject, actorKey)
        {
            ErasureId = erasureId,
            Logins = [.. slice],
        },
        cancellationToken
    );
    // check part.Status as below
}
```

Ogni esecuzione cancella ciò che raggiunge con la sola chiave del soggetto e
ciò che nomina il suo blocco. La prima esecuzione scrive l'unico evento di
cancellazione; i blocchi successivi lo trovano, non scrivono un secondo evento
(`EventWritten` è false) e cancellano comunque i loro testi. Un nuovo
`ErasureId` per blocco scriverebbe un evento per blocco. Leggi il report di
ogni blocco: la cancellazione è completa quando lo è ogni sua parte.

## Cosa succede a ogni tabella

| Dati | Azione |
| --- | --- |
| Account, fattori, password, id delle credenziali passkey, continuazioni | Eliminati. Le chiavi del dispositivo stanno nel payload dell'account, quindi se ne vanno con esso, e le loro righe `Hash("device-key:" + id)` in `authentication_credentials` se ne vanno con le righe di indice dell'account, il che libera la chiave pubblica |
| Intenti di login OIDC e dei provider runtime che portano il soggetto in un contesto Reauthenticate | Eliminati; `Failed` con `Erasure.StoreUnreachable` quando l'`IOidcLoginIntentStore` o l'`IExternalLoginIntentStore` registrato li tiene fuori dal contesto di identità |
| Sessioni e token del soggetto, e sessioni di impersonificazione che aveva su altri account | Eliminati |
| Challenge | Ogni payload decifrato e confrontato; quelli del soggetto eliminati |
| Intent monouso, consumati o no | Eliminati; `Failed` con `Erasure.StoreUnreachable` quando lo store di intent registrato li tiene fuori dal contesto di identità |
| Limiti di tentativi con chiave sul soggetto o su un login indicato | Eliminati per ogni finestra configurata ora; un login che il tuo resolver ora associa a un altro account viene saltato; `Failed` con `Erasure.StoreUnreachable` quando l'action limiter registrato li tiene fuori dal contesto di identità |
| Righe di conferma delle azioni (`authentication_action_confirmations`) del soggetto | Eliminate; `Failed` con `Erasure.StoreUnreachable` quando l'`IActionConfirmationStore` registrato le tiene fuori dal contesto di identità |
| Grant dei provider (`provider_grants`) associati al soggetto | Revocati presso il provider, poi eliminati: ogni client di ogni account. Conservati, con `Partial`, quando il provider ha rifiutato la richiesta o non è stato raggiungibile, a meno che `DeleteUnrevokedOnErasure` non li elimini come abbandonati. Un grant che non si può revocare (`Unsupported`) o il cui payload non si potrà mai leggere viene eliminato e registrato come abbandonato; finché l'archivio delle chiavi non risponde, oppure la chiave dell'hash degli account dello store non si può leggere o la sua riga manca, i grant vengono conservati con `Partial` e contati `Unreadable`. Solo con `AddTasselliProviderGrantStore`; gli eventi di audit restano |
| Consensi delle caselle collegate (`mailbox_grants`, `mailbox_revocations`) dati dal soggetto | Il token viene revocato presso il provider e rimosso; Microsoft non permette di revocare un singolo consenso. La riga terminata resta senza token, account e soggetto, così la posta in coda aspetta che la casella venga ricollegata, con qualsiasi account, al massimo per `MailboxTokenOptions.HoldQueuedMail`, tre giorni per impostazione predefinita. Aumenta anche la revisione della casella, perché un nodo può continuare a inviare per circa un'ora con un access token in memoria. `Partial` con `RerunAfter` finché una riga del soggetto ha un token. Solo con `AddTasselliMailboxGrants` |
| Consensi dei calendari collegati (`calendar_grants`, `calendar_revocations`, `calendar_publications`) dati dal soggetto | Il token viene revocato presso il provider e rimosso; Microsoft non permette di revocare un singolo consenso. La riga terminata resta senza token, account e soggetto, e il prossimo collegamento può usare qualsiasi account. Aumenta anche la revisione della connessione, perché un nodo può continuare a leggere o pubblicare per circa un'ora con un access token in memoria. Le righe di `calendar_publications` vengono eliminate, anche dopo uno scollegamento; i calendari restano presso il provider. `Partial` con `RerunAfter` finché una riga del soggetto ha un token. Solo con `AddTasselliCalendarGrants` |
| Righe dei fattori ricordati (`authentication_remembered_factors`) del soggetto | Eliminate; i relativi eventi di audit restano. `Failed` con `Erasure.StoreUnreachable` quando l'`IRememberedFactorStore` registrato le tiene fuori dal contesto di identità. Un host che non mappa la tabella, perché non imposta mai `RememberedFactor`, non ha nulla da cancellare e nessun `Failed` |
| Righe del limite `access.zone-test.subject` e chiave autore dei blocchi runtime | Le righe del limite vengono eliminate. La chiave autore di un blocco scritto dal soggetto diventa null; il blocco resta. `Failed` con `Erasure.StoreUnreachable` quando le tabelle di accesso stanno fuori dal contesto di identità |
| Limiti di tentativi con chiave su login o soggetto e rete (`*.pair`), o sulla sessione (`mfa.step-up.session`) | Conservati fino alla scadenza: la rete o la sessione non è nota |
| Righe di access context del soggetto e delle sue chiavi attore | Eliminate, senza un secondo evento; `Failed` con `Erasure.StoreUnreachable` quando lo store di access context registrato è su un altro contesto |
| Segnali di detection del soggetto | Eliminati dopo aver tolto sorgente e dettaglio dalle consegne dei loro alert |
| Altri segnali che nominano una delle `ActorKeys` | Attore tolto |
| Posta non inviata (`Pending`, `Failed`, `Superseded`, `Cancelled`) con la chiave del soggetto, oppure senza chiave a una grafia indicata | Eliminata |
| Posta inviata o forse inviata (`Accepted`, `UnknownOutcome`, `Pending` ritentata) trovata allo stesso modo | Conservata fino alla sua retention; destinatario sostituito con `erased@erased.invalid`, payload, chiave di account, [trace id](/tasselli-dotnet/0.41.0/en/background-work#find-the-mail-of-a-request), `CorrelationKey`, `Context`, `SupersedeKey` e `DeduplicationKey` rimossi |
| Testi di errore di quelle righe, e oggetti e testi di errore delle loro righe nel log delle consegne | La `CorrelationKey` del log viene rimossa; i testi vengono sostituiti con `erased:<ErasureId>`; il log delle consegne di una riga trovata per chiave si trova tramite `OutboxItemId`, qualunque sia la grafia |
| Righe di outbox a una grafia indicata con la chiave di un altro soggetto | Non toccate; contate in `Protected` |
| Righe del log delle consegne a una grafia indicata la cui riga di outbox è ancora salvata e ha la chiave di un altro soggetto | Non toccate; contate in `Protected`. Quando l'appartenenza non si può dimostrare (il log non mappa `OutboxItemId`, la riga non lo ha, oppure la sua riga di outbox è già stata eliminata) la riga viene oscurata per grafia, come per la posta senza chiave |
| Anteprime di quelle righe | Anonimizzate: indirizzi e `PreviewTexts` sostituiti, scadenza invariata |
| Allegati per valore di una riga di posta eliminata o oscurata | Rimossi insieme al payload. Gli allegati referenziati sono byte conservati dal tuo host: li cancella il tuo partecipante |
| Il soggetto in Cc, Ccn o Rispondi-a della posta in coda di altre persone | Tolto, nome visualizzato compreso; la posta viene comunque inviata. Le voci sono confrontate come testo (ignorando maiuscole, spazi interni, virgolette, commenti, parentesi angolari e punti finali), quindi sparisce anche una grafia che i parser di posta leggono in modo diverso; una voce che nessun parser legge ma che contiene ancora la parte locale del soggetto resta ed è contata `Unreadable`. Viene tolta anche una voce il cui nome visualizzato contiene l'indirizzo del soggetto (`"ada@example.com" <bob@example.com>`), quindi quel destinatario perde la copia |
| Notifiche indirizzate al soggetto, con tutto ciò che ne dipende, in ogni database elencato dal router | Eliminate |
| Notifiche scritte dal soggetto, che lo menzionano o che lo nominano come staff nella chiave sorgente | Conservate; autore, menzione e riferimento nella chiave sorgente rimossi, `MailAddresses` e `PreviewTexts` sostituiti in titoli e testi, parametri svuotati, trace id azzerato, link conservato; snapshot dell'indirizzo delle consegne uguali a `MailAddresses` rimossi |
| Letture, watermark, preferenze, impostazioni del digest, digest, righe dei destinatari, push e target di disiscrizione delle notifiche del soggetto | Eliminati |
| Voci di presenza sui documenti del soggetto (`presence_entries`) | La presenza non aggiunge nessun partecipante alla cancellazione: la fine sessione `Erased` e lo sweep della presenza le rimuovono entro `EntryLifetime + SweepInterval` (vedi [Presenza sui documenti](/tasselli-dotnet/0.41.0/en/presence#subject-erasure)) |
| Righe della memoria d'uso del soggetto e il suo flag di opt-out (`usage_entries`, `usage_opt_outs`) | Eliminate per chiave account allo stage `Product` quando `AddTasselliUsageStore` (o `AddTasselliUsageErasure`) è registrato; il rapporto chiede una riesecuzione dopo `ErasureRerunAfter` (vedi [Ricerca e memoria d'uso](/tasselli-dotnet/0.41.0/en/search#subject-erasure-tenant-removal-and-export)) |
| Verifiche in background (`audit_verifications`) del soggetto o avviate impersonandolo, anche per una delle `ActorKeys` | Eliminate dal participant `tasselli.audit-verifications` allo stage `Product` quando `AddTasselliAuditVerifications` è registrato (vedi [l'audit trail](/tasselli-dotnet/0.41.0/en/audit-trail#verify-a-long-chain-in-the-background)) |
| Messaggi webhook che nominano il soggetto in `SubjectKeys`, con le loro consegne e i loro tentativi, in ogni database elencato dal router | Eliminati dal partecipante `tasselli.webhooks` allo stage `Notifications` quando `AddTasselliWebhookStore` è registrato; gli autori delle sottoscrizioni che nominano il soggetto sono sostituiti da `[erased]`. Un messaggio pubblicato senza `SubjectKeys` resta fino a `Retention` (vedi [Inviare webhook ai tuoi tenant](/tasselli-dotnet/0.41.0/en/outbound-webhooks#tenancy-and-erasure)) |
| Richieste registrate con una `Idempotency-Key` (`idempotency_requests`) del soggetto, anche quelle fatte mentre qualcuno lo impersonava, in ogni database elencato dal router | Eliminate dal partecipante `tasselli.idempotency` allo stage `Notifications` quando `AddTasselliIdempotencyStore` è registrato |
| `RefreshSessions` e `UserSessionCounters` legacy | Eliminati per `LegacyTokenUserId` |
| `authentication_audit`, `authentication_audit_action`, `authentication_audit_access`, catena di accesso | Conservati; viene aggiunto un evento `Authentication.SubjectErased`. Le righe di dettaglio delle azioni contengono solo digest e codici, e oscurarle romperebbe l'hash della catena |
| Voci dell'audit trail (registro delle modifiche) | Conservate fino al ritiro della loro chain; le chiavi attore restano calcolabili dall'id utente (vedi [l'audit trail](/tasselli-dotnet/0.41.0/en/audit-trail#erasure-and-the-audit-trail)) |

Il token `erased:<ErasureId>` rimanda all'evento di cancellazione, il cui `Id`
è l'`ErasureId`. Chi può leggere `authentication_audit` e conosce l'id utente
può collegarlo al soggetto, quindi è una pseudonimizzazione, non
un'anonimizzazione.

L'evento contiene la chiave del soggetto solo quando righe di audit precedenti
la contengono già, e la chiave attore; nessun indirizzo, login o conteggio. Per
una cancellazione in self-service di un soggetto senza righe di audit, passa
una chiave attore fissa come `self-service`.

## Ordine delle fasi

L'ordine è fisso:

1. Posta, così la posta in attesa non parte mentre girano le fasi più lente.
2. Notifiche, una voce del report per database (vedi
   [Cancellazione](/tasselli-dotnet/0.41.0/en/notifications#erasure)).
3. Detection.
4. Sessioni token legacy.
5. I partecipanti del tuo prodotto.
6. La fase di identità: elimina le sue righe e scrive l'evento in una sola
   transazione.
7. Di nuovo notifiche e posta, per ciò che è stato scritto o accodato nel
   frattempo.

Dentro una fase vengono eseguiti prima gli store di Tasselli, poi i
partecipanti che dichiarano quella fase, nell'ordine in cui li hai registrati.
Un partecipante che dichiara la fase `Mail` o `Notifications` viene eseguito
due volte per esecuzione, al passo 1 o 2 e di nuovo al passo 7.

Per impostazione predefinita ogni fase viene eseguita anche se una precedente
è fallita: l'errore viene registrato come `Failed` e l'esecuzione prosegue,
così cancella il più possibile. Un partecipante quindi non può dare per
scontato che uno precedente sia riuscito. Ne seguono due regole:

- **Registra prima un partecipante che dipende da un altro.** Quando un
  partecipante ha bisogno di righe che un altro elimina (per esempio gli id
  degli ordini che trova tramite la tua riga utente), registra quello che
  legge prima di quello che elimina.
- **Rendi idempotente ogni partecipante.** Una nuova esecuzione lo chiama di
  nuovo dopo un errore in qualsiasi punto, e con lo stesso `ErasureId` non deve
  cambiare altro e deve riportare gli stessi store.

### Fermarsi dopo un partecipante fallito

Quando ordine e idempotenza non bastano, perché un partecipante successivo non
deve partire se uno precedente è fallito (elimina le righe che quello fallito
deve ancora leggere), attiva `StopProductsAfterFailure`:

```csharp
builder.Services.AddTasselliSubjectErasure(options =>
    options.StopProductsAfterFailure = true
);
```

Dopo il primo partecipante con uno store `Failed`, i partecipanti `Product`
non ancora eseguiti non vengono chiamati. Ogni loro store dichiarato viene
riportato `Skipped` con `Erasure.ParticipantNotRun` e l'esecuzione è
`Incomplete`; una ripetizione con lo stesso `ErasureId` li esegue. I
partecipanti delle fasi precedenti, gli store di Tasselli, la fase di identità
e il secondo passaggio di notifiche e posta vengono sempre eseguiti, quindi
l'evento viene scritto e la posta arrivata tardi viene comunque cancellata.
Un'esecuzione su un decoy non chiama mai i partecipanti e risponde come prima.
Lascia l'opzione disattivata a meno che i tuoi partecipanti non dipendano
l'uno dall'altro: con l'opzione attiva, un solo partecipante che fallisce
trattiene la cancellazione di ogni store di prodotto successivo fino alla
ripetizione.

### Vedere gli esiti precedenti

`SubjectErasureContext.EarlierStores` contiene i report degli
store della stessa esecuzione prima della chiamata, nell'ordine del report:
store di Tasselli e partecipanti, e nel secondo passaggio anche la fase di
identità. Un partecipante può controllare lì se uno store da cui dipende è
finito `Done` prima di eliminare qualcosa. È un'istantanea solo di questa
esecuzione: in una ripetizione uno store precedente può riportare zeri perché
le sue righe sono sparite in un'esecuzione precedente.

## Leggere il report

Il report contiene conteggi per partecipante e store, mai chiavi, indirizzi o
testi. Decidi in base a `Status`, mai sui soli conteggi:

| `Status` | Quando | Cosa fare |
| --- | --- | --- |
| `Completed` | Ogni store `Done` o `Skipped` (non con `Erasure.ParticipantNotRun`), nulla `Pending` o `Unreadable`, nessun `RerunAfter` e la riga dell'account eliminata | Nient'altro per questa richiesta (o questo blocco) |
| `Incomplete` | Uno store `Failed` o `Partial`, un partecipante non eseguito (`Erasure.ParticipantNotRun`), righe `Pending` o `Unreadable`, un `RerunAfter`, oppure `AccountRecreated` | Risolvi la causa indicata dalla tabella qui sotto, poi esegui di nuovo con lo stesso `ErasureId` |
| `Refused` | Una richiesta non valida (`Erasure.InvalidRequest`), un gate che non ha confermato (`Erasure.NotConfirmed`) o una chiamata legacy su un id utente attuale (`Erasure.NotLegacy`) | Nulla è stato toccato; correggi la richiesta o la presa in carico |

Uno store `Partial`, un `RerunAfter` in sospeso e `AccountRecreated` rendono
ciascuno l'esecuzione `Incomplete`.

| Segnale nel report | Significato | Cosa fare |
| --- | --- | --- |
| `RerunAfter` sul report | I segnali ancora in coda in memoria su qualche nodo vengono scritti dopo la fase di detection | Attendi quel tempo più il massimo scarto di orologio tra i tuoi nodi, poi esegui ancora una volta con lo stesso `ErasureId` |
| `AccountRecreated` | La riga dell'account esiste di nuovo dopo la fase di identità: qualcosa risolve ancora il soggetto | Rendi il soggetto sconosciuto al tuo resolver e alla sorgente di principal, poi esegui di nuovo |
| Uno store `Failed` con `Erasure.ParticipantFailed` | Quella fase ha lanciato un'eccezione | Esegui di nuovo; se continua a fallire, leggi i tuoi log |
| Uno store `Failed` con `Erasure.StoreUnreachable` | Uno store di intent, un action limiter, uno store delle conferme d'azione, uno store dei fattori ricordati o uno store di access context registrato tiene le sue righe fuori dal contesto della cancellazione di identità | Mappa quelle tabelle in quel contesto, oppure registra su di esso gli store EF di Tasselli |
| Uno store `Failed` con `Erasure.StoreNotReported` | Il tuo partecipante non ha restituito una voce per uno store che dichiara | Correggi il partecipante (vedi [i tuoi partecipanti](/tasselli-dotnet/0.41.0/en/subject-erasure#your-participants)) |
| Uno store `Skipped` con `Erasure.ParticipantNotRun` | `StopProductsAfterFailure` ha trattenuto questo partecipante dopo il fallimento di uno precedente | Risolvi l'errore, poi esegui di nuovo con lo stesso `ErasureId` |
| Uno store `Partial` | Alcune righe sono rimaste per una ripetizione; `action_limits` è `Partial` quando il tuo resolver ha lanciato un'eccezione per un login | Esegui di nuovo |
| `Pending` sopra zero | C'era posta in volo | Esegui di nuovo più tardi |
| `Unreadable` sopra zero | Delle righe non si decifrano | Vedi sotto; i challenge spariscono con la pulizia delle sessioni, le altre richiedono un tuo intervento |
| `LoginsSkipped` sopra zero | Login i cui limiti di tentativi sono stati conservati: il tuo resolver ora li associa a un altro account, oppure ha lanciato un'eccezione | Nulla quando appartengono a un altro account; quando ha lanciato, l'esecuzione è `Incomplete` e una ripetizione li controlla di nuovo |
| `PreviewTextsSkipped` sopra zero | Testi di anteprima di 1 o 2 caratteri non sono stati sostituiti | Mascherali tu oppure accettali |
| `Protected` sopra zero su `mail_outbox` o `mail_delivery_log` | Righe a una grafia che hai indicato con la chiave della posta di un altro soggetto; non toccate | Controlla che non siano del soggetto: un `Subject` sbagliato all'accodamento, o una casella condivisa con la chiave di qualcun altro, le tiene fuori da questa cancellazione. Eliminale o oscurale tu |
| `MatchedBySubjectKey` e `MatchedByText` | Come sono state trovate le righe eliminate e oscurate di `mail_outbox` e `mail_delivery_log`: con la chiave del soggetto, oppure per grafia su una riga senza chiave | Nulla; `MatchedByText` scende a zero quando tutta la posta che accodi porta `Subject` |

Un nuovo `ErasureId` è una nuova cancellazione con il suo evento; riusa l'id
finché l'esecuzione non risponde `Completed`.

### Ripetere dopo RerunAfter

Esegui di nuovo la cancellazione una volta, dopo `RerunAfter` più il massimo
scarto di orologio tra i tuoi nodi, con lo stesso `ErasureId`. Una ripetizione
dopo il ritardo non restituisce `RerunAfter` e, se non resta altro aperto,
risponde `Completed`. Il ritardo si conta dall'evento di cancellazione, che
scrive la prima esecuzione: un'esecuzione prima che il ritardo sia passato (una
ripetizione impaziente, un blocco successivo) restituisce il tempo che manca,
quindi un host che attende sempre `RerunAfter` arriva a convergenza. Il
`RerunAfter` del report è il ritardo più lungo richiesto da uno store.

```csharp
SubjectErasureReport report;
int attempts = 0;
do
{
    report = await eraser.EraseAsync(request, cancellationToken);
    if (report.Status != SubjectErasureStatus.Incomplete || ++attempts == 5)
    {
        break;
    }
    await Task.Delay(
        (report.RerunAfter ?? TimeSpan.FromMinutes(1)) + maxClockSkew,
        cancellationToken
    );
} while (true);
// Completed: done. Refused or still Incomplete: alert an operator with the report.
```

Un'esecuzione ancora `Incomplete` dopo alcuni tentativi di solito richiede una
persona: `AccountRecreated`, `Erasure.StoreUnreachable`,
`Erasure.StoreNotReported` e `Unreadable` non spariscono aspettando, tranne i
challenge che una pulizia delle sessioni elimina, come descritto sotto.

### Store illeggibili o non raggiungibili

Una riga di posta la cui anteprima non si decifra conserva il destinatario,
così una ripetizione ritrova l'anteprima; i suoi payload vengono rimossi, il
testo di errore sostituito e non viene più inviata. La riga viene comunque
eliminata `CompletedRetention` dopo il suo completamento, mentre l'anteprima
vive fino alla propria scadenza; dopo l'eliminazione nessuna esecuzione
ritrova quell'anteprima. Quando un'esecuzione riporta `mail_previews` con
`Unreadable`, elimina a mano quelle anteprime: nessuna chiave configurata le
legge.

La fase di identità cancella intent, limiti di tentativi e righe di access
context nel contesto che passi ad `AddTasselliIdentityErasure`. Quando lo store
di intent, l'action limiter o lo store di access context che hai registrato
tiene le sue righe altrove (un altro contesto, o uno store tuo), la fase di
identità non può raggiungerle: la voce di quello store è `Failed` con
`Erasure.StoreUnreachable` e l'esecuzione resta `Incomplete`. Mappa quelle
tabelle nel contesto della cancellazione di identità, oppure registra gli store
su di esso. Il controllo accetta solo gli store EF di Tasselli su quel
contesto: anche un decoratore che registri attorno a uno di essi risulta non
raggiungibile, e ogni esecuzione resta `Incomplete`. È un limite noto;
registra lo store di Tasselli senza decoratore quando ti servono
esecuzioni `Completed`.

Ogni challenge che non si decifra (una chiave ruotata o persa) viene contato
`Unreadable` a ogni esecuzione, e lascia ogni cancellazione `Incomplete` finché
resta salvato. `PruneSessionsAsync` elimina i challenge scaduti senza
decifrarli, e `AddTasselliSessionPruning` lo esegue ogni 15 minuti per
impostazione predefinita. Quando il challenge è scaduto e la pulizia successiva
lo ha eliminato, esegui di nuovo la cancellazione. Elimina a mano i challenge non
decifrabili, dopo averli controllati, solo dove nessuna pulizia li raggiunge:
l'host non ne esegue, il contesto del suo store delle sessioni non mappa i
challenge, oppure usa l'autenticazione forte senza sessioni interattive.

## I tuoi partecipanti

Implementa `ISubjectErasureParticipant` per ogni store che possiedi (la tua
tabella utenti, la tua posta, limiti di tentativi del prodotto, tutto ciò che
ha come chiave il tuo id utente):

- dichiara in `Stores` gli store che riporti, e restituisci una voce per ogni
  store dichiarato a ogni esecuzione, zeri compresi. Uno store
  dichiarato che ometti viene riportato `Failed` con
  `Erasure.StoreNotReported` e l'esecuzione resta `Incomplete`. Conta anche per
  i decoy: un'esecuzione su un decoy riporta ogni store dichiarato `Done` con
  zeri, quindi un partecipante che omette uno store per i soggetti reali
  permette a chi legge i report di riconoscere un decoy;
- riporta solo store dichiarati: un report per uno store non dichiarato fa
  fallire ogni store di quel partecipante;
- sii idempotente per `ErasureId` e non lanciare eccezioni per "niente
  trovato";
- leggi `context.EarlierStores` quando dipendi da uno store eseguito prima di
  te (vedi [esiti precedenti](/tasselli-dotnet/0.41.0/en/subject-erasure#see-earlier-outcomes));
- lancia un'eccezione in caso di errore: l'esecuzione registra `Failed` e
  prosegue, e non copia mai il messaggio dell'eccezione;
- non scrivere mai righe in `authentication_audit`;
- elimina con `ExecuteDelete` e registra una tua bozza di audit senza i valori
  personali, oppure marca quei campi `Protected`: una cancellazione tracciata
  tramite un contesto con l'interceptor di audit copia i valori della riga
  nell'audit trail;
- se il tuo resolver di partizione ricava un tenant dalla chiave del soggetto
  tramite i tuoi dati, conserva quella corrispondenza finché `EraseAsync` non
  restituisce `Completed`, così l'evento finisce nella catena del tenant del
  soggetto;
- con un database per tenant, registra `AddTasselliTenantMailErasure()` per la
  posta e raggiungi ogni database di tenant dal tuo partecipante, come mostrato
  sotto;
- oscura le colonne shadow che hai aggiunto all'outbox o al log delle
  consegne.

```csharp
public sealed class UserErasure(AppDbContext db) : ISubjectErasureParticipant
{
    public string Name => "product.users";
    public SubjectErasureStage Stage => SubjectErasureStage.Product;
    public ImmutableArray<string> Stores => ["users", "user_tokens"];

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureContext context,
        CancellationToken cancellationToken
    )
    {
        Guid id = context.Request.Subject.UserId;
        int tokens = await db.UserTokens
            .Where(row => row.UserId == id)
            .ExecuteDeleteAsync(cancellationToken);
        int users = await db.Users
            .Where(row => row.Id == id)
            .ExecuteDeleteAsync(cancellationToken);
        return
        [
            new(Name, "users", SubjectErasureOutcome.Done) { Deleted = users },
            new(Name, "user_tokens", SubjectErasureOutcome.Done) { Deleted = tokens },
        ];
    }
}
```

Un partecipante gira una volta per ogni cancellazione, non una volta per ogni
database. Con un database per tenant apre ogni tenant tramite il router, che
include quelli sospesi; `ITenantScope.RunAsync` li rifiuta e lascerebbe indietro
dati personali:

```csharp
await foreach (TenantDatabase database in router.AllAsync(cancellationToken))
{
    // The account database is index 0.
    if (database.Index == router.AccountDatabase.Index)
    {
        continue;
    }
    await using var tenant = (TenantDb)await router.OpenAsync(
        database, TenantDatabaseAccess.Application, cancellationToken);
    await EraseInTenantAsync(tenant, context, cancellationToken);
}
```

Con [un solo database per tutti i tenant](/tasselli-dotnet/0.41.0/en/tenant-isolation#work-across-tenants)
gira dentro `ITenantRows.RunAcrossTenantsAsync` e nomina il filtro che ignora.

Il [partecipante di scrittura della password](/tasselli-dotnet/0.41.0/en/passwords) non viene
chiamato: eliminare la password non è una scrittura della password. Chiudi i
token API personali anche nel tuo partecipante alla cancellazione.

## Decoy

Un decoy non viene mai cancellato. La cancellazione cerca il soggetto nel
catalogo dei decoy dopo averlo ricaricato su questo nodo; quando il catalogo
non può confermare la risposta, l'esecuzione termina `Incomplete` con un solo
store `tasselli.decoys` `Failed` e nulla toccato. Per un decoy l'esecuzione
risponde esattamente come per un soggetto senza nulla da cancellare, non
modifica alcuna riga, non chiama mai i tuoi partecipanti, scrive l'evento di
cancellazione e accoda un segnale `decoy.erasure.attempt` il cui dettaglio è
l'`ErasureId`. La fase di detection fa per un decoy la stessa ricerca
aggiornata nel catalogo che fa per un soggetto reale, e chiede lo stesso
`RerunAfter`. Quando il catalogo non può controllare un login o un indirizzo
richiesto, l'esecuzione termina allo stesso modo, senza toccare nulla. Resta
una differenza: un indirizzo richiesto che il catalogo non conosce come del
decoy viene comunque riportato a 0 in un'esecuzione su un decoy, dove
un'esecuzione reale cancellerebbe o oscurerebbe la sua posta; la vede solo chi
indica l'indirizzo di un terzo con della posta, e il tentativo genera comunque
`decoy.erasure.attempt`.

## Cosa resta

| Residuo | Limite |
| --- | --- |
| Righe pair e di sessione dei limiti di tentativi | La tua finestra pair più lunga, al massimo 366 giorni; indicala nel registro dei trattamenti |
| Limiti di tentativi sotto una finestra cambiata o una chiave di partizione ruotata | La loro scadenza |
| Limiti di tentativi di un login che ora si risolve in un altro account (`LoginsSkipped`) | Appartengono a quell'account; non sono del soggetto da cancellare |
| Limiti di tentativi di un login ora usato da un account che il tuo resolver non restituisce (disattivato o non idoneo, quindi risponde null) | Nessuno: vengono azzerati con quelli del soggetto, e con loro i contatori di quell'account |
| Posta senza chiave a una grafia di destinatario che non hai indicato, chiavi marker o testi che non hai indicato | Il tuo partecipante |
| Righe del log delle consegne di posta con chiave la cui riga di outbox è già stata eliminata, a una grafia che non hai indicato | `DeliveryLogRetention`, oppure una tua pulizia |
| Testi di anteprima di 1 o 2 caratteri (`PreviewTextsSkipped`) | Il tuo partecipante, oppure accettati |
| Dati personali in modelli, oggetti, contesti o chiavi della posta di altre persone | Fino all'invio o alla pulizia |
| Nomi di file e byte per valore degli allegati nella posta in coda di altre persone che citano il soggetto | Fino a quando quella posta viene inviata e ripulita dopo `CompletedRetention`; la cancellazione non li legge |
| I byte a cui punta un riferimento di allegato | Il tuo partecipante; Tasselli non ne conserva copie |
| Anteprime di posta altrui che citano il soggetto, nomi che non hai passato | Retention delle anteprime, al massimo 365 giorni |
| Anteprime della posta del soggetto la cui riga di outbox è già stata eliminata, compresa una riga trattenuta per un'anteprima non decifrabile | Retention delle anteprime, al massimo 365 giorni; le nuove anteprime mascherano per impostazione predefinita gli indirizzi dell'elemento |
| Segnali sotto una chiave di detection ruotata | Contati come `Unreadable`; eliminali come indica la guida di detection |
| Risposte registrate di API key e di altre persone che menzionano il soggetto (`idempotency_requests`) | `TasselliIdempotencyOptions.Window`, 24 ore per impostazione predefinita |
| Un'asserzione BFF emessa prima della fase di identità | `AccessLifetime`, al massimo 15 minuti |
| Challenge che non si decifrano | La loro scadenza e la pulizia delle sessioni successiva, oppure una tua eliminazione dove nessuna pulizia li raggiunge. Ogni cancellazione decifra comunque l'intera tabella |

Tieni disattivato il logging dei dati sensibili di EF in produzione: la
cancellazione passa indirizzi e login come parametri delle query.

Un ripristino del database riporta le persone cancellate. Il
[recupero dopo un ripristino](/tasselli-dotnet/0.41.0/en/recovery-after-restore#erasures) le cancella di
nuovo da un log che tieni fuori dal database.

## Cancellare righe lasciate con un id utente legacy

Un id utente legacy è un id utente testuale che non è la forma `"D"` minuscola
di un Guid: un indirizzo email, uno username, un numero, un Guid maiuscolo o tra
parentesi graffe. Un testo del genere dà una chiave di account diversa da
quella del Guid con cui il soggetto viene registrato di nuovo, quindi il
soggetto accede di nuovo e registra di nuovo i suoi fattori con una chiave
nuova, e le righe con la vecchia chiave restano finché non vengono cancellate;
fino ad allora `ProbeKeyRingAsync` conta una riga di account del genere come
fallita, e `BackfillFactorSummariesAsync` e `ClearFactorSummariesAsync`
lanciano un'eccezione su un blocco che ne contiene una, a ogni esecuzione.

Il codice di migrazione del prodotto cancella quelle righe con
`ILegacySubjectEraser`, registrato da
`AddTasselliLegacySubjectErasure<TContext>()`. L'avvio fallisce senza il tuo
`ILegacySubjectErasureAuthorizer`, che conferma esattamente autorità, testo
legacy, id utente sostitutivo, partizione del tenant ed `ErasureId` dal tuo
record di nuova registrazione confermato. Il testo legacy viene usato
esattamente come salvato: mai ripulito dagli spazi, convertito di maiuscole o
analizzato, e un testo Guid canonico risponde `Erasure.NotLegacy`. Una riga di
account con la vecchia chiave deve nominare esattamente quel testo, e la catena
di accesso e il tuo resolver di partizione devono concordare con il tenant che
indichi; altrimenti la chiamata viene rifiutata senza scrivere nulla. Vengono
toccate solo le righe che risultano appartenere alla vecchia chiave o alla
coppia esatta; nulla con la chiave di un id utente attuale. I limiti della
richiesta, i blocchi e il report descritti sopra valgono anche qui.

Un soggetto registrato di nuovo spesso conserva il suo indirizzo. La posta con
la chiave del soggetto attuale, o di qualsiasi account, non viene toccata ed è
contata in `Protected`. I `MailAddresses` vengono ancora applicati così come
sono alla posta senza chiave: indica solo indirizzi che il soggetto attuale non
usa più, altrimenti la cancellazione legacy elimina la sua posta in attesa
senza chiave e oscura la sua posta inviata senza chiave. Un login che il tuo
resolver associa al soggetto attuale (o a qualsiasi altro account) viene
saltato e contato in `LoginsSkipped`, quindi i suoi limiti di tentativi
restano; senza resolver ogni login viene applicato così com'è.

Avanti: [l'access context](/tasselli-dotnet/0.41.0/en/access-context) e
[l'audit trail](/tasselli-dotnet/0.41.0/en/audit-trail#erasure-and-the-audit-trail).
