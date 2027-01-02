# Recuperare dopo un ripristino

Hai ripristinato il database da un backup. Le righe sono tornate indietro nel
tempo e il mondo no: dopo il backup della posta è stata inviata, delle sessioni
sono state revocate e delle persone sono state cancellate. Se avvii
l'applicazione così com'è, rifà quel lavoro.

Il recupero è un comando del tuo host che esegui tra il ripristino e l'avvio.
Chiude le sessioni tornate indietro, trattiene la posta che forse è già stata
inviata, ripete cancellazioni e revoche da un log che tieni fuori dal database e
si registra nell'audit trail. Finché non riesce, gli host non partono.

Il giorno del guaio vai alla [procedura](/tasselli-dotnet/0.41.0/en/recovery-after-restore#runbook). Il
resto della pagina è ciò che prepari prima.

## Cosa fa il recupero

- **Non fa backup e non ripristina nulla.** Lo fanno il tuo server di database e
  il tuo storage dei file. Tasselli non ha credenziali dei backup.
- **Non parte mai da solo** e non ha route HTTP. È il tuo comando a chiamare
  `IRecoveryRunner`.
- **Non cancella mai un file.**
- **Funziona su un solo database.** Un host con un database per ogni tenant è
  rifiutato all'avvio e segue
  [Ripristinare il database di un tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#restore-a-tenant-database).
  Non è supportato nemmeno un host che dà a `AddTasselliDetectionDatabases` un
  database di identità per ogni tenant, e nulla lo rileva.

Ti serve se il database contiene sessioni, password, posta in attesa o webhook di
Tasselli, o persone che potresti dover cancellare. Un host che non registra nulla
di tutto questo non vede cambiamenti.

Installa `Tasselli.Recovery` e `Tasselli.Recovery.EntityFrameworkCore`.

## Preparare prima che serva

### Registrare il recupero

Registralo in ogni processo che apre il database, worker e provisioning compresi,
ognuno con la stessa history:

```csharp
builder.Services.AddTasselliRecovery<AppDbContext>(options =>
{
    options.Environment = builder.Configuration["Recovery:Environment"]!;
    options.Generation = builder.Configuration.GetValue<int?>("Recovery:Generation");
});
builder.Services.AddSingleton(new SecurityLog("/mnt/security-log/events.jsonl"));
builder.Services.AddScoped<IRecoveryHistory, SecurityLogHistory>();
```

Richiede un `IDbContextFactory<AppDbContext>`, e un processo con l'outbox della
posta ne richiede uno anche per il contesto della posta. Ogni store che registri
porta il proprio passo del recupero.

Un processo ha un passo per ogni store, sul primo contesto che lo registra. L'host
quindi non parte quando un dispatcher della posta prende la posta da una tabella
diversa da quella del passo. Registra l'outbox e il suo dispatcher con lo stesso
contesto, e tieni un secondo outbox in un processo tutto suo. Due outbox con lo
stesso nome di tabella in due database sembrano uno solo: nulla li distingue.

Le tabelle sono confrontate per il nome che hanno nel modello. Dai lo stesso schema a
ogni contesto che mappa la stessa tabella, e scrivilo quando le connessioni hanno
search path diversi. Il controllo conosce solo i dispatcher aggiunti con
`AddTasselliMailOutboxDispatcher` o `AddTasselliTenantMailOutboxDispatcher`, non uno
che registri a mano.

### Aggiungere la tabella

Mappa `recovery_state` nello stesso contesto, genera una migrazione e applicala:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder) =>
    modelBuilder.ApplyTasselliRecovery();
```

La tabella ha una riga. Ogni processo la legge quando parte, quindi ogni login
deve poterla leggere. Il primo processo che parte aggiunge la riga, quindi quel
login deve poter inserire. Il comando la modifica, e modifica le righe dei tuoi
store.

### Impostare ambiente e generazione

| Opzione | Valore |
| --- | --- |
| `Environment` | Obbligatorio, da 1 a 64 caratteri, confrontato con maiuscole e minuscole: `production`, `staging` |
| `Generation` | Obbligatorio, 0 o più. Un solo valore per tutti i processi, tenuto nella configurazione di deployment e mai nel database |
| `WithoutHistory` | `true` quando non hai una history |
| `MaxClockSkew` | Quanto possono differire gli orologi del database, della history e del vecchio sistema. 5 minuti per default, al massimo un giorno |

Parti con `Generation` 0. La alzi di uno prima di ogni ripristino. Un processo non
parte finché il database è indietro rispetto al suo numero. Un processo con un
numero più basso di quello del database parte e scrive un avviso nel log:
aggiorna la sua configurazione.

Su un host che riceve copie della produzione parti da 1. Una copia fatta prima
che `recovery_state` esistesse non ha la riga, e un host a 0 la adotterebbe senza
dire nulla. Su un host così anche un database nuovo e vuoto richiede
un'esecuzione del comando prima dell'avvio, con `sourceEnvironment` uguale al nome
dell'host stesso.

Un processo si ferma all'avvio anche quando il database appartiene a un altro
ambiente, un recupero non è finito, un passo di quel processo non è stato
eseguito, o non sulle tabelle che mappa, la tabella manca o non si legge, oppure non è registrata una history e
`WithoutHistory` non è impostato.

Questo ti protegge dagli errori, non da chi può scrivere il database. Nulla ferma
un processo che non registra il recupero, uno rimasto acceso durante il
ripristino o un comando che usa i tuoi servizi senza avviare l'host.

### Tenere una history fuori dal database

`IRecoveryHistory` dice al recupero cosa è successo dopo il punto di ripristino.
Il database ripristinato non può farlo: le righe che lo dicevano non ci sono più.
Il log sta quindi **fuori dal database**, su uno storage che il ripristino non
riporta indietro.

| Evento | Scrivilo quando | Il recupero poi |
| --- | --- | --- |
| `SubjectErased` | Una persona viene cancellata | Cancella di nuovo la persona |
| `SubjectToSecure` | Una password viene cambiata, reimpostata o rimossa; un fattore o i codici di recupero vengono sostituiti, rimossi o azzerati | Imposta una password casuale quando `Password` è true, azzera ogni fattore dei tipi che indichi |
| `ApiKeyRevoked` | Una API key viene revocata | La revoca di nuovo |
| `WebhookWithdrawn` | Una sottoscrizione viene eliminata, disabilitata o spostata a un altro URL | La disabilita |
| `MailboxDisconnected` | Una [casella collegata](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#after-a-restore) viene scollegata, o perde un permesso, da messaggi grandi a piccoli o niente più lettura | Chiude quel consenso |
| `CalendarDisconnected` | Una [connessione di calendari](/tasselli-dotnet/0.41.0/en/connecting-calendars#after-a-restore) viene scollegata | Chiude quel consenso |

**Un fattore rimosso conta quanto uno sostituito.** Una passkey rubata che la persona
ha rimosso torna con il ripristino, e funziona di nuovo se il log non indica la
persona. Scrivi `SubjectToSecure` per:

- un fattore rimosso dalla persona o da un amministratore, e un azzeramento dei
  fattori, con il tipo in `Factors`: `Passkeys`, `Totp`, `DeviceKeys` o `Recovery`.
  L'azzeramento non sceglie un singolo fattore: la persona perde tutte le passkey e
  registra di nuovo le altre;
- codici di recupero nuovi, con `Recovery`;
- una password cambiata, reimpostata o rimossa, e una che il prodotto o un
  amministratore ha reso non valida finché non viene cambiata, con
  `Password = true`.

Regole del log:

- Scrivi ogni evento prima di agire. Un evento ripetuto non fa danni, e un evento
  la cui azione è fallita rende solo il recupero più prudente.
- Per una cancellazione salva **l'intera** `SubjectErasureRequest` con il suo
  `ErasureId`, ogni blocco di una grande. Scrivila quando la cancellazione non si
  può più annullare, e di nuovo quando risponde `Completed`. Così viene restituita
  anche una cancellazione chiesta prima del punto di ripristino e finita dopo.
- `ReadAsync` restituisce gli eventi dall'istante che riceve, e lancia
  un'eccezione quando il log non arriva così indietro.
- `NewestAsync` restituisce l'istante della voce più recente, di qualunque tipo.
  Scrivi una volta al giorno una voce con il solo `At`, così un log tranquillo e uno
  che ha perso la fine sono diversi: il report mostra l'istante e avvisa quando il
  vecchio sistema si è fermato più di un giorno dopo. Senza il metodo il report dice
  `not known`.
- Conservalo più a lungo del backup più vecchio che potresti ripristinare. Una
  cancellazione uscita dal log non si può ripetere.
- Contiene login e indirizzi di persone cancellate, e chi lo può scrivere può
  reimpostare password e cancellare persone al prossimo recupero. Proteggilo come
  i registri delle cancellazioni.
- Non cifrarlo con il key ring che vive nel database ripristinato.

Un'implementazione piccola, un documento JSON per riga. La prima riga ha solo
`At`: l'istante da cui il log è completo. Quando togli righe vecchie, riscrivi
quella riga con il nuovo istante.

```csharp
public sealed record SecurityLogEntry(DateTimeOffset At)
{
    public SubjectErasureRequest? Erasure { get; init; }
    public AuthenticationSubject? Secured { get; init; }
    public bool Password { get; init; }
    public FactorResetScope Factors { get; init; }
    public string? ApiKeyId { get; init; }
    public Guid? WebhookId { get; init; }
}

// The file must be on storage that the database backup does not cover.
public sealed class SecurityLog(string path)
{
    // Two requests that append at the same time can lose a line.
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task AppendAsync(
        SecurityLogEntry entry,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await File.AppendAllTextAsync(
                path,
                JsonSerializer.Serialize(entry) + "\n",
                cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public IAsyncEnumerable<string> ReadAsync(
        CancellationToken cancellationToken) =>
        File.ReadLinesAsync(path, cancellationToken);
}

public sealed class SecurityLogHistory(SecurityLog log) : IRecoveryHistory
{
    public async IAsyncEnumerable<RecoveryEvent> ReadAsync(
        DateTimeOffset since,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        bool complete = false;
        await foreach (string line in log.ReadAsync(cancellationToken))
        {
            SecurityLogEntry entry =
                JsonSerializer.Deserialize<SecurityLogEntry>(line)!;
            if (!complete)
            {
                if (entry.At > since)
                {
                    break;
                }
                complete = true;
            }
            if (entry.At < since)
            {
                continue;
            }
            if (entry.Erasure is { } erasure)
            {
                yield return new SubjectErased(erasure);
            }
            if (entry.Secured is { } person)
            {
                yield return new SubjectToSecure(
                    person, entry.Password, entry.Factors);
            }
            if (entry.ApiKeyId is { } key)
            {
                yield return new ApiKeyRevoked(key);
            }
            if (entry.WebhookId is { } subscription)
            {
                yield return new WebhookWithdrawn(subscription);
            }
        }
        if (!complete)
        {
            throw new InvalidOperationException(
                "The security log does not reach back far enough.");
        }
    }

    public async Task<DateTimeOffset?> NewestAsync(
        CancellationToken cancellationToken)
    {
        DateTimeOffset? newest = null;
        await foreach (string line in log.ReadAsync(cancellationToken))
        {
            DateTimeOffset at =
                JsonSerializer.Deserialize<SecurityLogEntry>(line)!.At;
            newest = at < newest ? newest : at;
        }
        return newest;
    }
}
```

Un file serve un solo processo che scrive. Se sono diversi, tieni le stesse voci
in uno storage che le accetti tutte, come un servizio di log o un object store che
rifiuta le eliminazioni.

**Senza history**, imposta `options.WithoutHistory = true`. Vince su una history
registrata, quindi puoi impostarlo anche il giorno del guaio, se il log è andato
perso. Il prezzo:

- ogni sottoscrizione webhook viene disabilitata;
- le persone cancellate dopo il punto di ripristino tornano, e restano;
- password e fattori sostituiti, rimossi o azzerati dopo, e API key revocate dopo,
  tornano a funzionare;
- le [caselle](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#after-a-restore) scollegate dopo sono di
  nuovo collegate, e quelle passate ai messaggi piccoli o al solo invio hanno di nuovo il
  permesso più ampio. Il report dice cosa controllare prima di avviare i processi;
- le [connessioni di calendari](/tasselli-dotnet/0.41.0/en/connecting-calendars#after-a-restore) scollegate dopo
  sono di nuovo collegate e possono essere lette, e da lì si può pubblicare.

Quando possono essere tornate persone cancellate, il report lo dice prima dei
passi, caselle e calendari compresi. Elenca ciò che poi devi controllare a mano, anche quando un
tentativo successivo o un altro processo ha una history. Il log è tornato prima che il
recupero sia riuscito? Togli `WithoutHistory` ed esegui di nuovo lo stesso comando:
ripete ogni passo che un tentativo di questa esecuzione ha fatto senza la history.
Le sottoscrizioni webhook disabilitate da quel tentativo restano disabilitate. Dopo
un recupero riuscito non si ripete nulla.

### Aggiungere il comando

Il comando costruisce il tuo host e non lo esegue mai, così nessun worker parte e
nessuna richiesta arriva. Prende dagli argomenti ogni valore di un'esecuzione:
nessuno deve cambiare il codice il giorno del guaio.

Prima di `Build`, impedisci a Data Protection di creare una chiave. Una prova a
vuoto allora non scrive proprio nulla:

```csharp
if (args is ["recover" or "acknowledge", ..])
{
    builder.Services.AddDataProtection().DisableAutomaticKeyGeneration();
}
```

Dopo `Build`, al posto di `Run`:

```csharp
if (args is ["recover" or "acknowledge", ..])
{
    string[] names = args[0] == "acknowledge"
        ? ["step", "actor"]
        : ["restorePoint", "actor", "stoppedAt", "apply", "purpose",
            "sourceEnvironment", "restart", "acceptNewerRows",
            "acceptUnreadableKeys", "acceptIncompleteErasures"];
    Dictionary<string, string> values = [];
    foreach (string argument in args.Skip(1))
    {
        if (argument.Split('=', 2) is not [string name, string value]
            || !names.Contains(name)
            || !values.TryAdd(name, value))
        {
            throw new ArgumentException(
                $"'{argument}' is not name=value, not known or repeated.");
        }
    }
    await using AsyncServiceScope scope = app.Services.CreateAsyncScope();
    IRecoveryRunner runner =
        scope.ServiceProvider.GetRequiredService<IRecoveryRunner>();
    if (args[0] == "acknowledge")
    {
        await runner.AcknowledgeStepAsync(values["step"], values["actor"]);
        return 0;
    }
    // Without its offset a local time would be read as another instant.
    DateTimeOffset Instant(string text) =>
        DateTime.TryParseExact(
            text,
            ["yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", "yyyy-MM-dd'T'HH:mmK"],
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out DateTime time)
        && time.Kind != DateTimeKind.Unspecified
            ? DateTimeOffset.Parse(text, CultureInfo.InvariantCulture)
            : throw new ArgumentException(
                $"'{text}' is not like 2026-12-26T02:00:00Z, with an offset.");
    bool Flag(string name) => values.GetValueOrDefault(name, "false") switch
    {
        "true" => true,
        "false" => false,
        _ => throw new ArgumentException($"{name} is true or false."),
    };
    RecoveryReport report = await runner.RunAsync(
        new RecoveryRequest(Instant(values["restorePoint"]), values["actor"])
        {
            StoppedAt = values.TryGetValue("stoppedAt", out string? stopped)
                ? Instant(stopped)
                : null,
            Apply = Flag("apply"),
            Purpose = Enum.Parse<RecoveryPurpose>(
                values.GetValueOrDefault("purpose", "Production"),
                ignoreCase: true),
            SourceEnvironment = values.GetValueOrDefault("sourceEnvironment"),
            Restart = Flag("restart"),
            AcceptNewerRows = Flag("acceptNewerRows"),
            AcceptUnreadableKeys = Flag("acceptUnreadableKeys"),
            AcceptIncompleteErasures = Flag("acceptIncompleteErasures"),
        });
    Console.WriteLine(report.ToText());
    return report.Succeeded ? 0 : 1;
}
```

Eseguilo dal processo che registra più store, partecipanti della cancellazione e
partecipanti della password, con il suo hasher di password e la chiave dei decoy
di produzione. Quando più di un processo ha passi, comincia da quello che ha il tuo
[passo `BeforeErasure`](/tasselli-dotnet/0.41.0/en/recovery-after-restore#erasures).

### Sorvegliare i backup

Un backup fermo da settimane si scopre il giorno in cui serve. Di' a Tasselli dove
il tuo strumento di backup scrive l'esito, e aggiungi l'health check:

```csharp
builder.Services.AddSingleton<IBackupStatusSource>(
    new BackupStatusFiles("/var/lib/backup-status"));

builder.Services.AddHealthChecks().AddTasselliBackups(backups =>
{
    backups.Add("database",
        maximumAge: TimeSpan.FromHours(26),
        maximumRestoreTestAge: TimeSpan.FromDays(90));
    backups.Add("files", maximumAge: TimeSpan.FromHours(26));
});
```

Una sorgente che legge un file JSON per ogni backup, con `LastSuccess`,
`LastFailure` e `LastRestoreTest`:

```csharp
public sealed class BackupStatusFiles(string folder) : IBackupStatusSource
{
    public async ValueTask<BackupStatus?> ReadAsync(
        string name,
        CancellationToken cancellationToken)
    {
        string path = Path.Combine(folder, name + ".json");
        if (!File.Exists(path))
        {
            return null;
        }
        await using FileStream file = File.OpenRead(path);
        return await JsonSerializer.DeserializeAsync<BackupStatus>(
            file, cancellationToken: cancellationToken);
    }
}
```

Il check `tasselli-backups` è `Degraded` quando un backup non ha stato, l'ultimo
successo è troppo vecchio, un errore non è più vecchio di quel successo, la prova
di ripristino manca o è troppo vecchia, oppure la sorgente lancia un'eccezione o
impiega più di 5 secondi. Il suo tag è `backup`, non `ready`: un backup vecchio
non è un motivo per smettere di servire. Non pubblicare i dettagli dei tuoi health
check.

I gauge `tasselli.backup.age` e `tasselli.backup.restore_test_age` portano il tag
`tasselli.backup.name`. Hanno valori solo dopo che il check è girato.

Dai ai backup un'identità che l'applicazione non ha, così chi controlla
l'applicazione non può cancellarli.

### Conservare il key ring

Un key ring salvato nel database torna indietro con lui. Una chiave creata dopo il
punto di ripristino sparisce, e con lei ciò che proteggeva fuori dal database.

- Tieni una copia della tabella del key ring dopo ogni nuova chiave. Data
  Protection ne crea una circa ogni 90 giorni.
- Conserva i certificati di decifratura e l'application name. Vedi
  [il key ring](/tasselli-dotnet/0.41.0/en/secret-protection).

## Procedura

1. **Ferma ogni processo**: applicazione, worker, job pianificati, provisioning e
   ogni strumento che scrive. Un processo controlla il database solo quando parte,
   quindi uno rimasto acceso continua a inviare e scrivere sui dati ripristinati.
   Annota l'istante in cui l'ultimo ha smesso di inviare: è `stoppedAt`.
2. **Alza `Generation` di uno** nella configurazione di ogni processo, prima di
   toccare il database. L'hai alzata per errore, senza ripristinare nulla?
   Rimettila com'era.
3. **Salva ciò che ha solo il database danneggiato**, se si legge ancora: le righe
   di `DataProtectionKeys`, e `authentication_audit`, che dice cosa è cambiato dopo
   il backup.
4. **Scegli il punto di ripristino e ripristina.** Il punto di ripristino è
   l'istante a cui tornano i dati, come lo riporta il tuo strumento di backup. Nel
   dubbio prendi l'istante **precedente**: uno successivo lascia fuori in silenzio
   degli eventi della history. Ripristina allo stesso punto ogni database che tieni
   separato, come posta, detection o identità; nulla lo controlla. Ripristina i
   file quando serve.
5. **Prepara il database.** Inserisci le chiavi salvate il cui `FriendlyName`
   manca e lascia che il server assegni l'`Id`. Esegui le migrazioni se il backup
   è più vecchio dello schema attuale.
6. **Prova a vuoto.** Non scrive nulla.

   ```sh
   dotnet MyApp.dll recover actor=ops:restore \
     restorePoint=2026-12-26T02:00:00Z stoppedAt=2026-12-26T09:14:00Z
   ```

   Un backup più vecchio di `recovery_state` non ha la riga. Aggiungi
   `sourceEnvironment=production`, l'ambiente da cui vengono i dati.

   Confronta `Newest row` del report con il tuo punto di ripristino. **Una riga più
   recente molto più vecchia del punto di ripristino è un avviso**: il punto di
   ripristino può essere troppo avanti, per esempio un'ora locale data come UTC, e
   ogni evento della history che lo precede resta fuori in silenzio. È normale solo
   quando nel frattempo nessuno ha usato l'applicazione.
7. **Leggi il [report](/tasselli-dotnet/0.41.0/en/recovery-after-restore#read-the-report).** Correggi ciò
   che è fallito, o decidi quale valore `accept` è giusto.
8. **Esegui.** Lo stesso comando con `apply=true`. Se un altro processo registra
   altri store o partecipanti della cancellazione, eseguilo anche lì, prima del
   passo 10, con gli stessi valori ma senza `sourceEnvironment`: l'ha già scritto la
   prima esecuzione. Conserva il report di ogni
   tentativo. Un'esecuzione non si completa prima di 5 minuti più `MaxClockSkew`
   dopo il punto di ripristino, e può aspettare fino a un'ora per le
   cancellazioni.
9. **Aspetta che scadano i vecchi token.** I token controllati senza il database
   restano validi: asserzioni di sessione, access token del vecchio store di
   sessioni e token tuoi. Un token emesso dopo il punto di ripristino può
   coincidere con il nuovo contatore di sessione.
10. **Avvia i processi** con la nuova `Generation`.
11. **Lavora su ciò che resta**: posta trattenuta, webhook disabilitati, link da
    rimandare e i controlli manuali del report. Poi fai un nuovo backup.
12. **Avvisa i tuoi utenti.** Tutti accedono di nuovo, e ai dispositivi ricordati
    viene richiesto il fattore. Alcuni devono reimpostare la password: controlla
    prima il loro indirizzo, tornato indietro anch'esso. I link e gli inviti
    inviati prima non funzionano più. I codici di recupero usati dopo il backup
    funzionano di nuovo, quindi chiedi a quelle persone di crearne di nuovi.

### I valori di un'esecuzione

| Argomento | Proprietà | Quando lo passi |
| --- | --- | --- |
| `restorePoint` | `RestorePoint` | Sempre. Con il suo offset, come `Z`, altrimenti il comando qui sopra lo rifiuta, e tutte le cifre che hai |
| `actor` | `ActorKey` | Sempre. Da 1 a 128 lettere ASCII, cifre, `.`, `_`, `:` o `-`, senza spazi |
| `stoppedAt` | `StoppedAt` | Sempre alla prima esecuzione. Senza, vale l'inizio dell'esecuzione, che trattiene più posta |
| `apply` | `Apply` | `true` per modificare i dati |
| `purpose` | `Purpose` | `Copy` per [una copia](/tasselli-dotnet/0.41.0/en/recovery-after-restore#open-a-copy-for-test-or-development); `Production` per default |
| `sourceEnvironment` | `SourceEnvironment` | Quando il database non ha la riga, e per una copia. Non in un secondo processo |
| `restart` | `Restart` | Per [ricominciare](/tasselli-dotnet/0.41.0/en/recovery-after-restore#interrupted-or-failed-runs) un'esecuzione non finita |
| `acceptNewerRows` | `AcceptNewerRows` | Quando hai scelto apposta un punto di ripristino precedente, o sai perché ci sono righe successive, come un'esecuzione che ricominci |
| `acceptUnreadableKeys` | `AcceptUnreadableKeys` | Quando le chiavi sono davvero perse. A ogni tentativo |
| `acceptIncompleteErasures` | `AcceptIncompleteErasures` | Quando a non rispondere è solo il provider dei grant, delle caselle collegate o dei calendari collegati |

Il punto di ripristino e l'istante di stop non possono essere nel futuro, e il
sistema non può essersi fermato prima del punto di ripristino.

### Quando il comando rifiuta

Controlla questi casi prima di modificare qualcosa, e dice quale si applica:

| Il messaggio dice | Cosa fare |
| --- | --- |
| Il database non dice da quale ambiente viene | Aggiungi `sourceEnvironment` |
| Appartiene a un altro ambiente | Su un host di test usa `purpose=Copy`. Altrimenti sei sul database sbagliato |
| È già alla generazione e non manca alcun passo | Dopo un'esecuzione riuscita non fare altro: avvia i processi. Alza `Generation` solo se hai ripristinato di nuovo, o hai ripristinato prima di alzarla |
| Ha una riga successiva al punto di ripristino | Guarda l'istante nel messaggio. Successivo a tutto ciò che il backup può contenere, per esempio vicino a `stoppedAt`: il database non è stato ripristinato, o lo è stato a un altro istante; ripristinalo di nuovo. Dentro il backup, perché hai scelto apposta un punto di ripristino precedente, o per una causa nota come una migrazione che scrive righe sottoposte ad audit, o con `restart=true` l'esecuzione che ricominci: tieni il tuo punto di ripristino e aggiungi `acceptNewerRows=true`. **Non spostare mai più avanti il punto di ripristino per superare il controllo**: ogni evento precedente andrebbe perso |
| Un'altra esecuzione lavora su questo database | Termina quel processo. Il suo lease finisce entro 10 minuti |
| Il recupero ha altri valori | Usa i valori del messaggio, o `restart=true` |
| La history non si è potuta leggere | Ripara il log, o accetta il prezzo di `WithoutHistory`. Il log del comando ha lo stack trace |
| La history ha persone cancellate e non c'è un `ISubjectEraser` | Esegui dal processo che cancella |
| `recovery_state` non si è potuta leggere, o chiama `ApplyTasselliRecovery` | Applica la migrazione |
| Questo host ha un router di database dei tenant | Segui [il ripristino dei database dei tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#restore-a-tenant-database) |

### Leggere il report

La prima riga dice `succeeded` o `failed`, oppure che era una prova a vuoto e non è
stato scritto nulla. `RecoveryReport.Applied` lo dice al tuo codice: solo
un'esecuzione applicata e riuscita lascia partire gli host. Poi il report ha una
riga per ogni passo, gli eventi e la voce più recente della history, la riga più
recente che i passi hanno trovato, l'`ErasureId` di
ogni cancellazione incompleta e ciò che devi controllare a mano. Non contiene
indirizzi, persone o chiavi.

**Controlla la riga `History` prima di applicare.** Un log che ha perso le ultime voci, o
che è tornato indietro insieme al database, dà meno eventi e nient'altro lo mostra. Un
avviso dice che il vecchio sistema si è fermato più di un giorno dopo la voce più
recente, e una riga dei controlli a mano dice che non c'era alcun evento. Nessuno dei
due ferma l'esecuzione: quando non è successo nulla, sono entrambi corretti.
`HistoryEvents` e `NewestHistoryEntry` di `RecoveryReport` lo dicono al tuo codice.

`Newest row: not known` dice solo che nessun passo ha saputo dirlo. La cercano solo
una prima esecuzione e una ricominciata con un altro punto di ripristino:
un'esecuzione ripresa e una dei passi mancanti lo dicono sempre.

| Esito | Significato | Cosa fare |
| --- | --- | --- |
| `Done` | Il passo è finito | Leggi i conteggi |
| `WouldChange` | Prova a vuoto: i conteggi dicono cosa cambierebbe | Nulla |
| `NotApplicable` | Questo processo non mappa la tabella, o una copia salta il passo | Un processo che la mappa chiede il passo quando parte |
| `Failed` | L'esecuzione si è fermata qui. Un conteggio può portare il tipo dell'eccezione, e il log del comando ne ha lo stack trace, senza il messaggio | Correggi la causa ed esegui di nuovo |

| Passo (`tasselli.` e) | Conteggi |
| --- | --- |
| `accounts.keys`, `provider-grants.keys` | `readable`, `unreadable` |
| `mail.keys`, `webhooks.keys` | `read`, `unreadable` |
| `sessions`, `refresh-sessions` | `revoked` |
| `challenges`, `login-continuations`, `oidc-login-intents`, `external-login-intents`, `action-confirmations`, `remembered-factors` | `deleted` |
| `one-time-intents` | `deleted`, e `unused`: link che sembravano ancora validi |
| `factors` | `reset`, `unreadable`: account che richiedono un nuovo enrollment, `unknown` |
| `passwords` | `replaced`, `removed`, `without password`, `unknown`, `refused by ...` |
| `api-keys` | `revoked`, `unknown` |
| `mail` | `held`, `later`; in una copia `ended`, `cleared` |
| `notifications` | `dropped`, `digests`, `recipients`, e `pushes` dove la tabella delle push è mappata |
| `webhooks` | `disabled`, `ended`, `repeated`, `expired`, `messages`, `unknown`; in una copia `disabled`, `closed`, `ended` |
| `alerts` | `repeated`; in una copia `ended` |
| `decoys` | `created`; in una copia `deleted` |
| `provider-grants` | `unbound`, `waiting for revocation`; in una copia `deleted` |
| `mailbox-grants.keys` | `readable`, `unreadable` |
| `mailbox-grants` | `kept` e l'id di ogni provider, per esempio `kept google-mail`: consensi conservati; `ended`: chiusi dalla history; `ended before`: già terminati; `unreadable`, `waiting for revocation`, `unknown`; in una copia `deleted`, `deleted revocations` |
| `calendar-grants.keys` | `readable`, `unreadable` |
| `calendar-grants` | Gli stessi conteggi di `mailbox-grants` |
| `erasure` | `erased`, `incomplete`, e un conteggio per ogni causa |
| `audit` | `written` |

`unknown` conta gli eventi su qualcosa che il database non ha, perché è stato
creato dopo il punto di ripristino. Non è un errore. In un'esecuzione ripresa
`mailbox-grants` o `calendar-grants` contano lì anche ciò che quella interrotta aveva
già chiuso, ed
`ended` ha solo ciò che ha chiuso questa.

I conteggi che dicono cosa uscirà ancora, o cosa devi decidere:

- `held`: posta che aspetta che tu la [invii o la scarti](/tasselli-dotnet/0.41.0/en/recovery-after-restore#held-mail);
- `later`: posta che sarà inviata alla sua scadenza;
- `repeated`: consegne webhook o alert che saranno inviati di nuovo;
- `expired`: consegne webhook troppo vecchie per essere inviate;
- `messages`: messaggi webhook non ancora distribuiti.

**I decoy.** Un registro con solo alcune delle sue righe, da 1 a 63, resta com'è,
e l'host non parte. Recuperalo dall'
[export dell'escrow](/tasselli-dotnet/0.41.0/en/intrusion-detection#export-the-escrow-and-recover-from-a-lost-key).

**Le chiavi.** I primi passi leggono fino a 100 delle righe protette più recenti
di ogni store. Un passo fallisce quando uno store ha righe e nessuna si legge; se
solo alcune non si leggono, le conta. La causa solita è un key ring non
ripristinato, quindi ripristinalo. Anche un disservizio dello storage delle chiavi
fa fallire il passo. `mailbox-grants.keys` conta come illeggibili tutte le righe
quando non si legge la chiave che lo store delle caselle tiene nella propria
tabella. `calendar-grants.keys`
fa lo stesso per lo store dei calendari. Se le chiavi sono perse, passa
`acceptUnreadableKeys=true`.
Al ring serve comunque una chiave utilizzabile, perché password e fattori vengono
scritti. Senza l'opzione, un key ring senza chiavi ferma anche `mailbox-grants` e
`calendar-grants` prima che scrivano. Con l'opzione, i consensi indicati dalla tua history che non si leggono
terminano senza una revoca: togli a mano il loro accesso presso il provider.

**Le password.** Una prova a vuoto non chiama i tuoi partecipanti della password,
quindi non può dire che uno rifiuterà. Dopo `removed` e `without password`, un
import con `IfAbsent` può riempire il posto vuoto con una password vecchia: ferma
questi import, o controlla quelle persone. Per `removed` i tuoi partecipanti non sono
stati eseguiti. Un passo `passwords` ripreso dà a ogni persona indicata una nuova
password casuale ed esegue di nuovo i partecipanti.

## Cosa succede ai tuoi dati

| Dati | In `Production` | Dopo |
| --- | --- | --- |
| Sessioni interattive e vecchie refresh session | Chiuse, tutte | Le persone accedono di nuovo |
| Continuazioni di login, intent di login dei provider, challenge, approvazioni QR in attesa, conferme di azione, fattori ricordati | Terminati | Le persone ricominciano |
| Link monouso, inviti compresi | Terminati | Il tuo prodotto ne manda di nuovi |
| Limiti di azione | Conservati | Scadono da soli |
| Password e fattori | Conservati; quelli indicati dalla history sono sostituiti o azzerati | Un link di reset, o un altro fattore |
| API key | Conservate; quelle indicate dalla history sono revocate | |
| Posta in scadenza entro l'istante di stop più `MaxClockSkew` | Trattenuta come `UnknownOutcome` | Vedi [posta trattenuta](/tasselli-dotnet/0.41.0/en/recovery-after-restore#held-mail) |
| Posta in scadenza più tardi | Conservata, e inviata alla sua scadenza | Anche posta annullata o superata dopo il punto di ripristino |
| Posta già conclusa il cui observer doveva ancora essere avvisato | Conservata | L'observer può essere chiamato di nuovo |
| Posta di notifica e digest in scadenza entro lo stesso istante | Terminati | Non si possono rimandare. La notifica resta nell'inbox |
| Push di notifica in attesa, qualunque sia il loro istante, e le [rimozioni](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices) in attesa | Terminate | Non si possono rimandare. La notifica resta nell'inbox |
| Inbox delle notifiche, avvisi realtime, digest successivi | Conservati | |
| Consegne webhook | Inviate di nuovo con lo stesso `webhook-id` | I destinatari riconoscono la ripetizione |
| Sottoscrizioni webhook | Quelle indicate dalla history sono disabilitate; senza history tutte | Vedi [webhook disabilitati](/tasselli-dotnet/0.41.0/en/recovery-after-restore#disabled-webhooks) |
| Alert di sicurezza | Inviati di nuovo | Avvisa il tuo team di sicurezza |
| Grant dei provider | Conservati | Quelli in attesa di revoca, e di solito quelli `unbound`, vengono revocati presso il provider poco dopo l'avvio; la persona dà di nuovo il consenso |
| Consensi delle caselle collegate | Conservati; quelli indicati dalla history vengono chiusi | Senza history, [le caselle scollegate sono di nuovo collegate](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#after-a-restore) |
| Consensi dei calendari collegati, e i calendari creati per loro | Conservati; i consensi indicati dalla history vengono chiusi | Senza history, [i calendari scollegati sono di nuovo collegati](/tasselli-dotnet/0.41.0/en/connecting-calendars#after-a-restore) |
| Registro dei decoy | Conservato | Confrontalo con il suo export |
| Catene di audit | Proseguono dalla testa ripristinata, con un evento `recovery.completed` | Un checkpoint successivo tenuto altrove è segnalato come `Truncated`, o `CheckpointMismatch` quando la catena lo ha superato. È corretto |
| Verifiche di audit in attesa | Conservate | Ripartono o scadono |
| Persone cancellate | [Cancellate di nuovo](/tasselli-dotnet/0.41.0/en/recovery-after-restore#erasures) | |

Il recupero non sa nulla delle tue tabelle. Registra un `IRecoveryStep` alla fase
`Product` per il lavoro tuo, per esempio mettere in pausa un job che ripeterebbe
un promemoria. Con le [righe dei tenant](/tasselli-dotnet/0.41.0/en/tenant-isolation), un passo così
scrive tramite `ITenantRows.RunAcrossTenantsAsync` e interroga con
`IgnoreQueryFilters([TenantRows.FilterName])`.

### Posta trattenuta

Elenca l'outbox per lo stato `UnknownOutcome` con `IMailOutbox.QueryAsync`.
L'elenco contiene anche la posta che era di esito ignoto prima del ripristino.
Invia quella che serve con `RequeueUnknownAsync`, scarta il resto con
`AbandonUnknownAsync`.

La posta che invii di nuovo e che fallisce del tutto torna `UnknownOutcome`, e non
`Failed`: la prima copia può essere arrivata prima del ripristino.

Hai `UnknownPayloadRetention`, 7 giorni per default, dall'esecuzione del recupero;
la limita anche `CompletedRetention`. Dopo, la chiamata risponde `PayloadPurged`.

Un link monouso dentro posta trattenuta, o dentro posta inviata più tardi, è
morto. Emetti un link nuovo invece di rimandare quella mail.

### Webhook disabilitati

Il recupero disabilita una sottoscrizione senza una voce di audit né una chiamata
all'observer. L'`ActorKey` dell'esecuzione diventa l'ultimo autore della modifica.

- **Non abilitare mai una sottoscrizione che la history dice ritirata.** Conserva
  la prova dell'endpoint già data, quindi l'abilitazione non chiede una nuova
  challenge.
- Un URL cambiato dopo il punto di ripristino torna quello vecchio, a meno che la
  history indichi la sottoscrizione.
- Una sottoscrizione disabilitata chiude le consegne in attesa alla successiva
  manutenzione del worker. Se la abiliti prima, le invia ancora.
- Senza history, conferma ogni endpoint, abilitalo e chiama `RecoverAsync`. Prende
  fino a 10.000 messaggi per chiamata e arriva indietro quanto `Retention`. Con
  `VerifyEndpoints`, una sottoscrizione che non ha mai provato il suo endpoint lo
  fa prima. I messaggi non ancora distribuiti quando l'host parte, contati come
  `messages`, non vanno a nessuna sottoscrizione disabilitata; lascia finire il
  fan-out prima di `RecoverAsync`.

## Aprire una copia per test o sviluppo

Esegui lo stesso comando su un host con **un altro** `Environment`:

```sh
dotnet MyApp.dll recover actor=ops:copy purpose=Copy \
  sourceEnvironment=production restorePoint=2026-12-26T02:00:00Z apply=true
```

Anche quell'host registra una history, o imposta `WithoutHistory`; una copia non
legge la history. Non servono le chiavi di produzione. La copia:

- chiude tutto il lavoro in uscita, qualunque sia la data;
- disabilita ogni sottoscrizione webhook;
- elimina i grant dei provider, e i consensi e le revoche in attesa delle caselle
  collegate e dei calendari collegati, senza chiamare un provider né leggere un token, e
  dimentica i calendari creati da Tasselli;
- elimina il registro dei decoy;
- chiude sessioni e link;
- esegue i tuoi passi `Product` e si registra nell'audit trail;
- salta i controlli delle chiavi e le cancellazioni.

I suoi limiti:

- **Non è anonima.** Contiene dati personali, anche di persone cancellate dopo il
  backup.
- Le API key continuano a funzionare. Password e fattori funzionano solo dove
  l'host legge il key ring della produzione.
- Le tue tabelle e le tue integrazioni restano intatte. Gestiscile in un passo
  `Product` che guarda `Request.Purpose`.
- Ciò che la copia crea da quel momento viene inviato davvero. Punta la posta e le
  altre connessioni su servizi di test.

**Non avviare mai la produzione su una copia.** La sua riga ora nomina l'ambiente
di test.

Usa `Copy` anche per una prova di ripristino. Dopo un'esecuzione `Production`
l'host invia webhook e revoca grant davvero.

## Cancellazioni

Il ripristino ha riportato le persone cancellate. Ha anche annullato ciò che le
rendeva sconosciute al tuo resolver, e il claim del tuo
[gate di cancellazione](/tasselli-dotnet/0.41.0/en/subject-erasure#schedule-a-reversible-deletion). La
cancellazione rifiuta un claim che manca. Registra quindi un passo alla fase
`BeforeErasure`:

```csharp
public sealed class CloseErasedAccounts(IAccountClosing accounts) : IRecoveryStep
{
    public string Name => "product.close-erased-accounts";

    public RecoveryStage Stage => RecoveryStage.BeforeErasure;

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken)
    {
        long closed = 0;
        await foreach (RecoveryEvent item in
            context.HistoryAsync(cancellationToken))
        {
            if (item is not SubjectErased erased)
            {
                continue;
            }
            if (context.Request.Apply)
            {
                await context.ContinueAsync(cancellationToken);
                await accounts.CloseForErasureAsync(
                    erased.Request.Subject,
                    erased.Request.ErasureId,
                    cancellationToken);
            }
            closed++;
        }
        return new(
            context.Request.Apply
                ? RecoveryOutcome.Done
                : RecoveryOutcome.WouldChange,
            ImmutableDictionary<string, long>.Empty.Add("closed", closed));
    }
}

// Yours: make the person unknown to the resolver and, with a gate, commit the
// claim with this ErasureId. A second call changes nothing.
public interface IAccountClosing
{
    Task CloseForErasureAsync(
        AuthenticationSubject subject,
        Guid erasureId,
        CancellationToken cancellationToken);
}
```

```csharp
builder.Services.AddScoped<IRecoveryStep, CloseErasedAccounts>();
```

Un tuo passo deve poter girare due volte senza danni, non scrivere nulla senza
`Request.Apply` e chiamare `ContinueAsync` prima di ogni chiamata che modifica
dati. Il suo nome non cambia mai e non inizia con `tasselli.`.

Il recupero chiama poi il tuo [`ISubjectEraser`](/tasselli-dotnet/0.41.0/en/subject-erasure) con ogni
`ErasureId` originale. Uno store che chiede una seconda chiamata la riceve dopo
l'attesa che chiede, se è al massimo un'ora. Il processo che cancella richiede
`AddTasselliIdentityErasure` e `AddStrongAuthenticationStore`; senza di essi il
passo fallisce con `InvalidOperationException`.

La fase fallisce quando una cancellazione è rifiutata o resta incompleta. Le altre
persone vengono cancellate comunque. Il report elenca gli `ErasureId` e le cause.
Passa `acceptIncompleteErasures=true` solo quando un provider non risponde: gli
store non finiti sono allora `provider_grants`, `mailbox_revocations`
([caselle collegate](/tasselli-dotnet/0.41.0/en/connecting-mailboxes)) o `calendar_revocations`
([calendari collegati](/tasselli-dotnet/0.41.0/en/connecting-calendars)), uno o più. Poi richiama l'eraser
più tardi per quegli id. Un `mailbox_grants` o `calendar_grants` non finito non viene
accettato, perché il consenso della persona è ancora lì: risolvi la causa indicata nel log, per
esempio uno storage delle chiavi che non risponde, ed esegui di nuovo.

La revoca della casella o dei calendari Google di una persona cancellata aspetta 15 minuti.
L'esecuzione la attende una volta, con `MaxClockSkew` circa 20 minuti, e poi revoca
da sola.

Conserva il report di ogni tentativo: un'esecuzione ripresa non elenca gli id che
un tentativo precedente ha accettato. Se un tentativo con
`acceptIncompleteErasures` è stato interrotto, richiama l'eraser per ogni
cancellazione della history; ripetere è innocuo. Una cancellazione il cui store
segnala righe illeggibili resta incompleta, e nessun valore `accept` la copre.

## Esecuzioni interrotte o fallite

**L'applicazione resta chiusa finché un'esecuzione non riesce.** È voluto.

- **Un'esecuzione è fallita.** Correggi la causa ed esegui di nuovo lo stesso
  comando. Prosegue con i passi non fatti; i controlli delle chiavi girano ogni
  volta. Il report non elenca i passi già fatti.
- **Il processo di un'esecuzione è morto.** Il suo lease può bloccare l'esecuzione
  successiva, prove a vuoto comprese, per un massimo di 10 minuti. Poi esegui di
  nuovo lo stesso comando.
- **I valori devono essere gli stessi.** Punto di ripristino e scopo come prima.
  Ometti `stoppedAt`, o dai quello salvato. I valori `accept` possono cambiare.
  Non cambiare `MaxClockSkew` tra due tentativi: il secondo tratterrebbe altra posta.
- **Ti servono altri valori.** Aggiungi `restart=true`. Riesegue tutti i passi, e
  può trattenere di più, con un istante di stop successivo. Non libera nulla di ciò
  che un tentativo precedente ha trattenuto o scartato: per questo, ripristina di
  nuovo. Con un altro punto di ripristino cerca le righe successive come una prima
  esecuzione, e trova quelle scritte dal tentativo precedente: guarda l'istante, poi
  aggiungi `acceptNewerRows=true`. Un'esecuzione che aggiunge solo i passi mancanti a
  un recupero completato non si può ricominciare.

**Un altro processo non parte** dopo un recupero completato e nomina passi che
l'ultimo recupero non ha eseguito. Registra altri store o partecipanti della
cancellazione, oppure mappa i record di uno store su un'altra tabella: il passo è
allora nominato con quella tabella, come `tasselli.mail/crm.mail_outbox`. Scegli:

- Il passo doveva girare. Con tutti i processi fermi, esegui il comando da quel
  processo con gli stessi punto di ripristino e scopo, e `apply=true`. Non alzare
  `Generation`. Girano solo i passi mancanti e i controlli delle chiavi.
- Il passo è nuovo, per esempio aggiunto in seguito da un aggiornamento o dal tuo
  codice, oppure una migrazione ha poi rinominato la sua tabella o l'ha spostata in
  un altro schema, e le sue righe non richiedono nulla. Registralo senza eseguirlo:

  ```sh
  dotnet MyApp.dll acknowledge actor=ops:restore step=tasselli.api-keys
  ```

  Copia il nome dall'errore, per intero: una parte della cancellazione ha la forma
  `tasselli.erasure/participant:orders`. Un riconoscimento sbagliato lascia quelle
  righe non trattate.

Questo vale dopo ogni recupero che il database ha avuto, anche mesi dopo.

**L'evento di audit non si riesce a scrivere.** Il passo `tasselli.audit`
fallisce, il recupero non si completa mai e il passo non si può riconoscere
finché l'esecuzione è aperta. Guarda i permessi sulle tabelle di audit e il tuo
`IAuditPartitionResolver`: l'evento è scritto da un attore di servizio, senza
un'azienda selezionata. Correggi ed esegui di nuovo. Su una tabella di audit
grande, trovare la voce più recente può richiedere minuti.

## Controllare i file

Database e file possono essere ripristinati a istanti diversi. Il controllo dei
file confronta le chiavi a cui le tue righe fanno riferimento con i file che il
tuo storage contiene:

```csharp
builder.Services.AddSingleton(new InvoiceBucket("/srv/invoices"));
builder.Services.AddTasselliFileCheck<InvoiceFiles, InvoiceBucket>();
```

`IFileReferences` elenca ciò che le righe nominano. In ogni metodo prendi un
contesto dalla factory, perché il controllo interroga mentre l'elenco è ancora
aperto:

```csharp
public sealed class InvoiceFiles(IDbContextFactory<AppDbContext> factory)
    : IFileReferences
{
    public async IAsyncEnumerable<string> ListAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await using AppDbContext context =
            await factory.CreateDbContextAsync(cancellationToken);
        await foreach (string key in context.Set<Invoice>()
            .Select(invoice => invoice.FileKey)
            .AsAsyncEnumerable()
            .WithCancellation(cancellationToken))
        {
            yield return key;
        }
    }

    public async ValueTask<IReadOnlySet<string>> ReferencedAsync(
        IReadOnlyList<string> keys,
        CancellationToken cancellationToken)
    {
        await using AppDbContext context =
            await factory.CreateDbContextAsync(cancellationToken);
        return await context.Set<Invoice>()
            .Where(invoice => keys.Contains(invoice.FileKey))
            .Select(invoice => invoice.FileKey)
            .ToHashSetAsync(StringComparer.Ordinal, cancellationToken);
    }
}
```

`IFileInventory` elenca ciò che lo storage contiene. `ExistsAsync` è chiamato per
più chiavi contemporaneamente:

```csharp
public sealed class InvoiceBucket(string root) : IFileInventory
{
    public async IAsyncEnumerable<StoredFile> ListAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await Task.Yield();
        foreach (FileInfo file in new DirectoryInfo(root)
            .EnumerateFiles("*", SearchOption.AllDirectories))
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return new(
                Path.GetRelativePath(root, file.FullName).Replace('\\', '/'),
                file.LastWriteTimeUtc);
        }
    }

    public ValueTask<bool> ExistsAsync(
        string key,
        CancellationToken cancellationToken) =>
        new(File.Exists(Path.Combine(root, key)));
}
```

Eseguilo in uno scope:

```csharp
await using AsyncServiceScope scope = app.Services.CreateAsyncScope();
FileCheckReport counts = await scope.ServiceProvider
    .GetRequiredService<IFileCheck>()
    .RunAsync((finding, cancellationToken) =>
    {
        Console.WriteLine($"{finding.Kind}: {finding.Key}");
        return ValueTask.CompletedTask;
    });
```

Ogni risultato è `Missing`, un file referenziato che non è conservato, o `Unused`,
un file conservato a cui nessuna riga fa riferimento. I conteggi sono
`Referenced`, `Stored`, `Missing` e `Unused`. Una chiave referenziata da più righe
può essere segnalata due volte. Il controllo confronta le chiavi, non i contenuti.

**Non cancellare subito un file inutilizzato.** Dopo un ripristino del solo
database può essere l'unica copia di qualcosa di più recente. Un file è
inutilizzato solo quando è più vecchio di `GracePeriod`, 24 ore per default,
perché un upload può finire prima del commit della sua riga. Conserva i file
cancellati più a lungo del punto di ripristino più vecchio che potresti usare, con
il versioning o la cancellazione ritardata dello storage.

## Cosa il recupero non può sapere

Il report ripete la prima parte di questo elenco. Controlla ciò che ti riguarda.

- I codici di recupero usati dopo il punto di ripristino funzionano di nuovo.
- Un consumer di API disabilitato in seguito è abilitato, e i suoi scope sono
  quelli vecchi.
- Regole di accesso, blocchi a runtime, preferenze di notifica, disiscrizioni e
  opt-out dall'uso sono quelli del punto di ripristino.
- Un refresh token di un provider esterno può essere stato sostituito, e il suo
  prossimo uso allora fallisce. Un grant ricevuto in seguito è ancora valido presso
  il provider e qui sconosciuto.
- Una chiave di Data Protection revocata in seguito è di nuovo valida.
- Le ricevute dei webhook sono sparite: un provider che ripete una consegna viene
  accettato, e anche gli effetti della prima sono spariti.
- Un segreto di firma dei webhook ruotato in seguito è di nuovo quello vecchio.
- Se il registro dei decoy corrisponde al suo export.
- Anche i provider di login esterni e le connessioni alle caselle che gestisci a
  runtime sono tornati indietro.
- Il consenso di una [casella](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#after-a-restore) o di
  [calendari](/tasselli-dotnet/0.41.0/en/connecting-calendars#after-a-restore) collegati dopo il punto di
  ripristino qui è perso, e presso il provider è ancora valido.
- I calendari che si possono leggere sono quelli del punto di ripristino.
- Un calendario creato da Tasselli dopo il punto di ripristino qui è sconosciuto e resta
  presso il provider. Così anche gli eventi pubblicati dopo.
- Posta ed eventi creati dopo il punto di ripristino sono spariti, con i loro
  marcatori di deduplicazione. Ciò che il tuo prodotto ricrea ha id nuovi.
- Ciò che le tue tabelle e i tuoi altri sistemi hanno fatto nel frattempo.
