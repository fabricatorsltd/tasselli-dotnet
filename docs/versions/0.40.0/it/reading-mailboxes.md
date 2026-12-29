# Leggere una casella collegata

`IMailboxReader` legge le cartelle di una casella collegata dal tuo cliente, così
la tua applicazione può importare le risposte e i documenti in arrivo. I messaggi
li conserva la tua applicazione: Tasselli non porta tabelle, job o schermate.

## Che cosa fa e che cosa non fa

- Elenca i nuovi messaggi di una cartella a partire da una posizione salvata,
  apre un messaggio e ne trasmette gli allegati o la forma originale.
- Non segna mai un messaggio come letto, non lo sposta e non lo cancella. La
  cartella è aperta in sola lettura, e un server che non lo conferma viene
  rifiutato. Le cancellazioni e gli spostamenti nella casella non sono segnalati.
- C'è un reader per Microsoft 365, in `Tasselli.Mailing.MicrosoftGraph`, e uno per i
  server IMAP, in `Tasselli.Mailing.MailKit`. Gmail non ha ancora un reader proprio.

## Configurazione

### Registra il reader

```csharp
services.AddTasselliGraphMailboxReader();
services.AddTasselliImapMailboxReader<ImportImapSettings>();
```

Registra quelli che ti servono. Per Microsoft 365 continua con
[la sua sezione](/tasselli-dotnet/0.40.0/en/reading-mailboxes#read-microsoft-365).

`ImportImapSettings` è la tua `IImapConnectionSettingsSource`;
l'[esempio più sotto](/tasselli-dotnet/0.40.0/en/reading-mailboxes#import-messages) ne contiene una.
Registri anche il tuo `IMailConnectionAuthority`, la stessa
[autorità](/tasselli-dotnet/0.40.0/en/connected-mail#product-authority-and-credentials) usata per
l'invio. Un host che non registra alcun reader non vede cambiamenti.

Una connessione ha un solo provider. Una sola connessione di Microsoft 365 può sia
inviare sia leggere. Una casella che invia via SMTP ha bisogno di
una seconda connessione `MailProvider.Imap` per essere letta, e il collegamento
tra le due lo tiene la tua applicazione.

### Scegli le cartelle

```csharp
new MailConnection(
    id, revision, MailProvider.Imap, MailboxOwnership.Service,
    MailAuthentication.Password, mailboxId, MailCapability.Read, [])
{
    ReadableFolders = [folderId],
};
```

`mailboxId` è un nome stabile che scegli tu per la casella. Fa parte di ogni
cursore e di ogni identità, quindi non cambiare mai il modo in cui lo scrivi.

- `ReadableFolders` è vuoto come valore predefinito, e in quel caso non si legge
  nulla. Gli id sono confrontati in modo esatto, e una cartella non comprende
  quelle al suo interno.
- Salva solo id restituiti da `ListFoldersAsync`. Nulla controlla ciò che ci
  metti. `MailConnection.EveryFolder` ammette tutte le cartelle, e devi scriverlo
  tu.
- `ListFoldersAsync` mostra il nome di ogni cartella e richiede
  `MailCapability.ListFolders`. Assegnala alla schermata in cui si configura la
  connessione, non al job di importazione. La lettura richiede
  `MailCapability.Read`.
- Un'autorità che confronta gli snapshot deve confrontare anche
  `ReadableFolders`.
- Su un host con database per tenant, ogni chiamata indica
  l'[indice del database](/tasselli-dotnet/0.40.0/en/connected-mail#database-index) della connessione.

### Leggere Microsoft 365

La connessione ha `MailProvider.MicrosoftGraph`, e `mailboxId` è l'indirizzo o l'object
id della casella. Il token viene dal tuo `IMailAccessTokenSource`, con l'audience
`MailTokenAudience.MicrosoftGraph`:
[`AddTasselliGraphConnectionTokens`](/tasselli-dotnet/0.40.0/en/connected-mail#app-only-graph-tokens-for-each-connection)
lo fornisce per `MailAuthentication.ApplicationOAuth`. Per una casella che una persona
ha [collegato con il consenso](/tasselli-dotnet/0.40.0/en/connecting-mailboxes#read-the-mailbox), la propria o
una condivisa, il token viene dal consenso, che deve coprire `MailCapability.Read`.

**Permesso.** Un consenso porta il suo. Senza una persona, assegna all'applicazione il ruolo Exchange `Application Mail.Read` sulle
caselle che può leggere, con i passaggi della
[modalità A](/tasselli-dotnet/0.40.0/en/transactional-mail#mode-a-restrict-the-app-with-rbac-for-applications).
Non concedere anche `Mail.Read` in Microsoft Entra ID: i due si sommano, e quella
concessione apre ogni casella della directory. `Mail.ReadBasic` non basta, perché esclude
corpi e file.

**Id delle cartelle.** Salva gli id restituiti da `ListFoldersAsync`. Un nome come `inbox`
fallisce con `InvalidConfiguration`, perché i messaggi indicano la loro cartella con l'id.

Che cosa cambia rispetto a IMAP:

- Un messaggio conserva la sua identità quando passa a un'altra cartella. Uno che qualcuno
  sposta nella cartella è elencato come uno nuovo, e di nuovo se è uscito e rientrato.
- Il primo giro percorre tutta la cartella, anche con `ReceivedSince`: Tasselli esclude i
  messaggi più vecchi, e le pagine possono essere vuote.
- Un messaggio ha un corpo HTML o uno di testo, mai tutti e due. Graph toglie gli script
  dall'HTML, ma questo non lo rende sicuro.
- `OpenOriginalAsync` dà una forma generata da Graph, quindi una firma al suo interno può
  non risultare valida.
- Un allegato di tipo `Item` si scarica come iCalendar o vCard. Uno di tipo `Link` non si
  scarica.
- `Headers.IsAutomatic` è null per un messaggio senza header, come una bozza.
- Non c'è un limite di connessioni per casella. Microsoft risponde `Throttled`, con
  un'attesa, quando le richieste sono troppe.

Le prossime due sezioni riguardano solo IMAP.

### Cifratura, porta e accesso

| `ImapSecurity` | Porta predefinita | Comportamento |
| --- | --- | --- |
| `Tls` (predefinito) | 993 | TLS dal primo byte |
| `StartTls` | 143 | `STARTTLS` è obbligatorio; un server che non lo offre è rifiutato prima di inviare la password |
| `UnencryptedLoopback` | 993 | Nessuna cifratura, per i test; richiede `AllowUnencryptedLoopback` e un indirizzo di loopback |

- Una connessione può usare la porta 993 o 143. Le altre vanno aggiunte a
  `ImapMailboxReaderOptions.AdditionalPorts`.
- Il certificato deve essere valido per il nome dell'host. Il server deve inviare
  i certificati intermedi, perché non ne viene scaricato nessuno. La revoca non è
  controllata.
- Con `MailAuthentication.Password`, imposta `UserName` e `Password`. Con
  `DelegatedOAuth` o `ApplicationOAuth`, imposta solo `OAuthUserName` e registra
  un `IMailAccessTokenSource`, a cui viene chiesto un token di
  `MailTokenAudience.Imap`. `Anonymous` è rifiutato.
- Una chiamata tenta un solo meccanismo di accesso, una volta, quindi non invia
  mai due volte una password rifiutata.

### Indirizzi a cui il reader può collegarsi

Il nome dell'host lo scrive il tuo cliente, quindi sono ammessi solo indirizzi
pubblici. Un nome che si risolve in un indirizzo privato, di loopback o
link-local è rifiutato. Per raggiungere un server sulla tua rete, sostituisci la
regola in fase di registrazione:

```csharp
services.AddTasselliImapMailboxReader<ImportImapSettings>(options =>
    options.AllowAddress = address =>
        address.Equals(IPAddress.Parse("10.0.0.25")));
```

La funzione sostituisce la regola degli indirizzi pubblici. Non si aggiunge a
essa.

## Importare i messaggi

Questo job importa una cartella con EF Core. È compilato e testato in questo
repository, su SQLite con un reader di provider programmato dal test. Genera la
migrazione delle sue due tabelle con il tuo provider. Tieni entrambe le tabelle
nel database che contiene la connessione: un id di connessione è univoco solo lì.

```csharp
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

/// <summary>One folder of one connection that the application imports.</summary>
public sealed class ImportedFolder
{
    public int Id { get; set; }
    public required string ConnectionId { get; init; }
    public short? DatabaseIndex { get; init; }
    public required string FolderId { get; init; }

    /// <summary>The oldest time the next first round asks for.</summary>
    public DateTimeOffset? ReceivedSince { get; set; }

    /// <summary>The whole MailboxReadCursor as JSON; it never leaves the server.</summary>
    public string? Cursor { get; set; }
    public DateTimeOffset? RoundStartedAt { get; set; }
    public DateTimeOffset? CompletedRoundStartedAt { get; set; }

    /// <summary>Set when a person has to decide; the job waits until it is cleared.</summary>
    public MailboxRestart? Stopped { get; set; }

    /// <summary>Set after a failure that waiting does not fix.</summary>
    public MailFailure? Failure { get; set; }

    /// <summary>Changes with every save, so that a second run cannot overwrite the first.</summary>
    public int Version { get; set; }
}

public sealed class ImportedMessage
{
    public long Id { get; set; }
    public int FolderImportId { get; init; }
    public required string ConnectionId { get; init; }
    public required string Identity { get; init; }

    /// <summary>The whole MailboxItemKey as JSON, to read the message again.</summary>
    public required string Key { get; init; }
    public string? InternetMessageId { get; init; }
    public string? Subject { get; init; }
    public string? SenderName { get; init; }
    public string? SenderAddress { get; init; }
    public DateTimeOffset? ReceivedAt { get; init; }

    /// <summary>The server could not describe it: subject, sender and time are empty.</summary>
    public bool Unreadable { get; init; }
    public bool Incomplete { get; set; }

    /// <summary>MailboxContent as JSON: untrusted text of the sender.</summary>
    public required string Content { get; set; }
    public int AttemptsLeft { get; set; }
}

public sealed class MailboxImportContext(
    DbContextOptions<MailboxImportContext> options
) : DbContext(options)
{
    public DbSet<ImportedFolder> Folders => Set<ImportedFolder>();
    public DbSet<ImportedMessage> Messages => Set<ImportedMessage>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.Entity<ImportedFolder>(folder =>
        {
            folder.Property(row => row.ConnectionId).HasMaxLength(200);
            folder.Property(row => row.FolderId).HasMaxLength(2048);
            folder.Property(row => row.Version).IsConcurrencyToken();
        });
        modelBuilder.Entity<ImportedMessage>(message =>
        {
            message.Property(row => row.ConnectionId).HasMaxLength(200);
            message.Property(row => row.Identity).HasMaxLength(64);
            message.Property(row => row.InternetMessageId).HasMaxLength(998);
            message.Property(row => row.Subject).HasMaxLength(998);
            message.Property(row => row.SenderName).HasMaxLength(998);
            message.Property(row => row.SenderAddress).HasMaxLength(320);
            message
                .HasIndex(row => new { row.ConnectionId, row.Identity })
                .IsUnique();
            message.HasIndex(row => new
            {
                row.FolderImportId,
                row.AttemptsLeft,
            });
            message
                .HasOne<ImportedFolder>()
                .WithMany()
                .HasForeignKey(row => row.FolderImportId);
        });
    }
}

public sealed class MailboxImportJob(
    IMailboxReader reader,
    IDbContextFactory<MailboxImportContext> databases,
    TimeProvider clock
)
{
    // A page is saved whole, and each new message is one more sign-in.
    private const int PageSize = 10;
    private const int PagesPerRun = 20;
    private const int RetriesPerRun = 20;
    private const int AttemptsToReadAgain = 3;

    /// <summary>
    /// Imports what is new. Null means run again at the usual time, a value
    /// means run again after it. A run that overlaps another one fails with
    /// DbUpdateConcurrencyException or on the unique index and stores nothing
    /// of its page; a DbUpdateException that comes back is not a race.
    /// </summary>
    public async Task<TimeSpan?> RunAsync(
        int folderImportId,
        CancellationToken cancellationToken = default
    )
    {
        try
        {
            for (int page = 0; page < PagesPerRun; page++)
            {
                if (!await ReadPageAsync(folderImportId, cancellationToken))
                {
                    await ReadAgainAsync(folderImportId, cancellationToken);
                    return null;
                }
            }
            return TimeSpan.Zero;
        }
        catch (MailboxReadException error)
            when (error.Failure
                    is MailFailure.Unavailable
                        or MailFailure.Throttled
            )
        {
            // The saved cursor is still valid. IMAP names no wait of its own.
            return error.RetryAfter ?? TimeSpan.FromMinutes(5);
        }
        catch (MailboxReadException error)
        {
            await StopAsync(folderImportId, error.Failure, cancellationToken);
            return null;
        }
    }

    // True when there is more to read now.
    private async Task<bool> ReadPageAsync(
        int folderImportId,
        CancellationToken cancellationToken
    )
    {
        await using MailboxImportContext database =
            await databases.CreateDbContextAsync(cancellationToken);
        ImportedFolder folder = await database.Folders.SingleAsync(
            row => row.Id == folderImportId,
            cancellationToken
        );
        if (folder.Stopped is not null || folder.Failure is not null)
        {
            return false;
        }
        MailboxReadCursor? cursor = folder.Cursor is null
            ? null
            : JsonSerializer.Deserialize<MailboxReadCursor>(folder.Cursor);
        // Taken before the first call of a round, and kept until it ends.
        DateTimeOffset started = folder.RoundStartedAt ?? clock.GetUtcNow();
        MailboxReadPage page = await reader.ReadAsync(
            new(
                folder.ConnectionId,
                folder.DatabaseIndex,
                folder.FolderId,
                cursor,
                PageSize
            )
            {
                // The cursor already holds the bound of its round.
                ReceivedSince = cursor is null ? folder.ReceivedSince : null,
            },
            cancellationToken
        );
        folder.Version++;
        if (page.Restart is { } reason)
        {
            await RestartAsync(database, folder, reason, cancellationToken);
            await database.SaveChangesAsync(cancellationToken);
            return folder.Stopped is null;
        }
        await AddNewAsync(database, folder, page, cancellationToken);
        // Also for an empty page: its position is further on.
        folder.Cursor = JsonSerializer.Serialize(page.Next);
        folder.RoundStartedAt = page.HasMore ? started : null;
        if (!page.HasMore)
        {
            folder.CompletedRoundStartedAt = started;
        }
        // One transaction: the messages and the position that follows them.
        await database.SaveChangesAsync(cancellationToken);
        return page.HasMore;
    }

    private async Task AddNewAsync(
        MailboxImportContext database,
        ImportedFolder folder,
        MailboxReadPage page,
        CancellationToken cancellationToken
    )
    {
        string[] identities =
        [
            .. page.Messages.Select(message => message.Key.Identity),
        ];
        List<string> known = await database
            .Messages.Where(row =>
                row.ConnectionId == folder.ConnectionId
                && identities.Contains(row.Identity)
            )
            .Select(row => row.Identity)
            .ToListAsync(cancellationToken);
        foreach (MailboxMessage message in page.Messages)
        {
            if (known.Contains(message.Key.Identity))
            {
                continue;
            }
            MailboxContent? content = await reader.GetContentAsync(
                folder.ConnectionId,
                folder.DatabaseIndex,
                message.Key,
                cancellationToken
            );
            if (content is null)
            {
                // Deleted or moved since the list was read.
                continue;
            }
            database.Messages.Add(
                new ImportedMessage
                {
                    FolderImportId = folder.Id,
                    ConnectionId = folder.ConnectionId,
                    Identity = message.Key.Identity,
                    Key = JsonSerializer.Serialize(message.Key),
                    InternetMessageId = message.InternetMessageId,
                    Subject = message.Subject,
                    SenderName = message.From?.Name,
                    SenderAddress = message.From?.Address,
                    // PostgreSQL takes UTC only, and a server sends any offset.
                    ReceivedAt = message.ReceivedAt?.ToUniversalTime(),
                    Unreadable = message.Unreadable,
                    Incomplete = content.Incomplete,
                    Content = JsonSerializer.Serialize(content),
                    AttemptsLeft = content.Incomplete ? AttemptsToReadAgain : 0,
                }
            );
        }
    }

    private static async Task RestartAsync(
        MailboxImportContext database,
        ImportedFolder folder,
        MailboxRestart reason,
        CancellationToken cancellationToken
    )
    {
        folder.Cursor = null;
        folder.RoundStartedAt = null;
        switch (reason)
        {
            case MailboxRestart.CursorExpired:
                // Identities stay the same, so read everything and lose nothing.
                folder.ReceivedSince = null;
                break;
            case MailboxRestart.FolderReplaced:
                // Without a completed round the first bound stays.
                if (folder.CompletedRoundStartedAt is { } completed)
                {
                    folder.ReceivedSince = completed.AddDays(-1);
                }
                break;
            default:
                // Another account: a person chooses where to begin.
                folder.Stopped = reason;
                folder.ReceivedSince = null;
                folder.CompletedRoundStartedAt = null;
                // The keys of the old account can no longer be opened.
                foreach (
                    ImportedMessage waiting in await database
                        .Messages.Where(row =>
                            row.FolderImportId == folder.Id
                            && row.AttemptsLeft > 0
                        )
                        .ToListAsync(cancellationToken)
                )
                {
                    waiting.AttemptsLeft = 0;
                }
                break;
        }
    }

    // Comes back to messages that were stored with a part missing.
    private async Task ReadAgainAsync(
        int folderImportId,
        CancellationToken cancellationToken
    )
    {
        await using MailboxImportContext database =
            await databases.CreateDbContextAsync(cancellationToken);
        ImportedFolder folder = await database.Folders.SingleAsync(
            row => row.Id == folderImportId,
            cancellationToken
        );
        if (folder.Stopped is not null || folder.Failure is not null)
        {
            return;
        }
        List<ImportedMessage> waiting = await database
            .Messages.Where(row =>
                row.FolderImportId == folderImportId && row.AttemptsLeft > 0
            )
            .OrderByDescending(row => row.AttemptsLeft)
            .ThenBy(row => row.Id)
            .Take(RetriesPerRun)
            .ToListAsync(cancellationToken);
        foreach (ImportedMessage row in waiting)
        {
            MailboxContent? content = await reader.GetContentAsync(
                folder.ConnectionId,
                folder.DatabaseIndex,
                JsonSerializer.Deserialize<MailboxItemKey>(row.Key)!,
                cancellationToken
            );
            if (content is { Incomplete: false })
            {
                row.Content = JsonSerializer.Serialize(content);
                row.Incomplete = false;
            }
            // Gone or whole ends it; a part that stays missing ends it later.
            row.AttemptsLeft = content is { Incomplete: true }
                ? row.AttemptsLeft - 1
                : 0;
            await database.SaveChangesAsync(cancellationToken);
        }
    }

    private async Task StopAsync(
        int folderImportId,
        MailFailure failure,
        CancellationToken cancellationToken
    )
    {
        await using MailboxImportContext database =
            await databases.CreateDbContextAsync(cancellationToken);
        ImportedFolder folder = await database.Folders.SingleAsync(
            row => row.Id == folderImportId,
            cancellationToken
        );
        folder.Failure = failure;
        folder.Version++;
        await database.SaveChangesAsync(cancellationToken);
    }
}

/// <summary>The server and sign-in of a connection, here from configuration.</summary>
public sealed class ImportImapSettings(IConfiguration configuration)
    : IImapConnectionSettingsSource
{
    public Task<ImapConnectionSettings> ResolveAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        // With tenant databases, add connection.DatabaseIndex to the path.
        IConfigurationSection server = configuration.GetSection(
            "Mailboxes:" + connection.Id
        );
        return Task.FromResult(
            new ImapConnectionSettings(server["Host"]!)
            {
                UserName = server["UserName"],
                Password = server["Password"],
            }
        );
    }
}

public static class MailboxImportRegistration
{
    // The host also registers IMailConnectionAuthority and the context factory.
    public static IServiceCollection AddMailboxImport(
        this IServiceCollection services
    )
    {
        services.AddTasselliImapMailboxReader<ImportImapSettings>();
        services.AddScoped<MailboxImportJob>();
        return services;
    }
}
```

Eseguilo in uno scope di servizi, perché la sorgente delle impostazioni è scoped.
Crea un `ImportedFolder` per ogni cartella da importare, con il `ReceivedSince`
scelto dall'utente. `RunAsync` restituisce l'attesa prima della prossima
esecuzione, o null per la tua pianificazione abituale. L'esempio legge la
password dalla configurazione; le password dei tuoi clienti vanno protette e
[legate al loro server](/tasselli-dotnet/0.40.0/en/mail-setup#store-the-password-of-a-connection).

### Perché è scritto così

- **Una transazione.** `SaveChangesAsync` salva insieme i messaggi di una pagina
  e il cursore. Se il processo si ferma prima, l'esecuzione successiva rilegge la
  stessa pagina.
- **Ripetizioni.** Una pagina successiva può ripetere un messaggio.
  `MailboxItemKey.Identity` con l'indice univoco tiene una sola riga. Non usare
  mai `InternetMessageId` a questo scopo: lo scrive il mittente, che potrebbe
  copiarne uno noto per far ignorare un messaggio.
- **Pagine vuote.** Una pagina può essere vuota e avere comunque `HasMore`. Salva
  `Next` lo stesso e chiedi ancora.
- **Giri.** Un giro finisce con una pagina in cui `HasMore` è false.
  `ReceivedSince` appartiene al primo giro e si passa solo in una chiamata senza
  cursore; insieme a un cursore è rifiutato.
- **Un'esecuzione alla volta.** Fai in modo che lo scheduler non avvii
  un'esecuzione di una cartella mentre ne è in corso un'altra. Il token `Version`
  e l'indice univoco rendono innocuo un errore: la seconda esecuzione non riesce
  a salvare e non memorizza nulla della sua pagina. Una `DbUpdateException` che
  continua a ripetersi non è una corsa di questo tipo.
- **Pagine piccole.** Una pagina è salvata per intero, e ogni nuovo messaggio è
  un accesso in più. Con dieci, un errore fa ripetere poco lavoro e la memoria
  resta contenuta.
- **Cursore e chiave interi.** Il cursore è controllato rispetto a connessione,
  database, casella e cartella della richiesta. La chiave serve ad aprire il
  messaggio in seguito; `Identity` è un hash e non può farlo.

### Ricominciare dopo un Restart

Una pagina con `Restart` non ha letto nulla e non ha `Next`.

| `Restart` | Significato | Che cosa fa il job |
| --- | --- | --- |
| `FolderReplaced` | Il server ha rinumerato la cartella; ogni identità è nuova | Legge da un giorno prima dell'inizio dell'ultimo giro completato, o dal primo limite |
| `AccountChanged` | Sono cambiati host, porta o nome utente | Si ferma finché una persona non sceglie di nuovo `ReceivedSince` e azzera `Stopped` |
| `CursorExpired` | Il server ha dimenticato la posizione; le identità restano | Rilegge tutto. Lo restituisce solo Microsoft 365 |

Dopo `FolderReplaced`, i messaggi che hai già tornano con nuove identità. Un
messaggio con una data vecchia spostato nella cartella dopo l'inizio di quel giro
non viene trovato; lo trova solo una lettura senza limite. Per riconoscere le
copie, confronta insieme `InternetMessageId`, ora di ricezione e un hash di
`OpenOriginalAsync`, mai il primo da solo.

Anche passare dalla porta 143 alla 993, o rinominare l'host, è `AccountChanged`.
In quel caso gli stessi messaggi tornano con nuove identità.

### Tornare su Unreadable e Incomplete

Sono risultati, non errori, e il job salva un messaggio così come gli altri.

- `Incomplete`: una parte non si è potuta leggere, non è arrivata in tempo o era
  troppo grande. Il contenuto può essere vuoto. Il job lo rilegge fino a tre
  volte, poi smette. Mostralo come incompleto, o reimposta `AttemptsLeft` per
  riprovare.
- `Unreadable`: il server non è riuscito a descrivere il messaggio nell'elenco.
  C'è solo la sua chiave, e l'ora di ricezione quando il server l'ha indicata.
  Rileggere il contenuto non compila mai oggetto o mittente, perché
  `MailboxContent` non li contiene. Per recuperarli, usa `OpenOriginalAsync` e
  analizzalo con una libreria MIME.

`GetContentAsync` restituisce null per un messaggio cancellato, o che ora sta in
una cartella che la connessione non può leggere. Il job lo salta.

### Errori

Una `MailboxReadException` lascia valido il cursore salvato. Il job attende e riprova
dopo `Unavailable` e `Throttled`, per `RetryAfter` quando c'è. Un server IMAP non indica
un'attesa, quindi il job sceglie cinque minuti. Ogni altro errore richiede una persona:
il job lo salva in `Failure` e non fa nulla finché non lo azzeri. Ripetere una password
rifiutata può bloccare l'account. Azzera `Failure` anche quando qualcuno salva la
connessione, perché una modifica durante un'esecuzione può finire in un errore.

## Leggere contenuto e allegati

Tutto arriva dal mittente o dal server, quindi trattalo come non attendibile.
`From` non dimostra nulla su chi ha scritto il messaggio.

- **HTML.** Non mostrarlo mai così com'è. Sanitizzalo, visualizzalo in un frame
  senza script e non caricare immagini remote, che dicono al mittente che il
  messaggio è stato aperto.
- **Nomi e tipi.** Un nome non ha percorso, caratteri di controllo o di
  direzione, e può essere null. Salva il file con un nome tuo, esegui una
  scansione e non decidere mai dal nome o dal tipo che è sicuro. I nomi in vecchie
  code page di Windows possono risultare sbagliati.
- **Dimensioni**: sono quelle dichiarate dal server. Per base64 sono stime, per
  quoted-printable sono null.
- **Risposte.** Rispondi in automatico solo quando `Headers.IsAutomatic` è false,
  e limita le risposte verso uno stesso indirizzo.

```csharp
await using MailboxDownload? file = await reader.OpenAttachmentAsync(
    connectionId, databaseIndex, key, attachment.Id,
    maximumBytes: 25_000_000, cancellationToken);
if (file is not null)
{
    await file.Content.CopyToAsync(destination, cancellationToken);
}
```

`key` e `attachment` vengono da `Key` e `Content` salvati di un messaggio.
Con IMAP, `OpenOriginalAsync` restituisce i byte che il server conserva, necessari per la
posta firmata. Tasselli non verifica alcuna firma.

**Esegui sempre il dispose di un download.** Con IMAP un nodo apre due connessioni per una
connessione di casella, e solo una per un download, così intanto elenco e lettura
vanno avanti. Apri un download alla volta: se uno resta aperto, il successivo aspetta
e fallisce come `Unavailable`, anche quando lo apre la tua importazione. Un download
dimenticato finisce da solo soltanto dopo 10 minuti.

**Copia prima il file nel tuo archivio**, poi invialo al browser da lì. Altrimenti una
persona con una linea lenta terrebbe fermi gli altri download di quella casella.

## Limiti

| Che cosa | Limite |
| --- | --- |
| Messaggi richiesti in una pagina | Da 1 a 200, 50 come valore predefinito |
| Stato del cursore | 64 KB |
| Corpo testo, corpo HTML | 1.000.000 di caratteri ciascuno, poi `Truncated` |
| Allegati elencati | 200, poi `AttachmentsTruncated` |
| Nome di un allegato | 255 caratteri |
| Oggetto e altre righe singole di intestazione | 998 caratteri |
| Indirizzo | 320 caratteri; uno più lungo risulta vuoto |
| Id di cartella, elemento e allegato | 2.048 caratteri |
| Id in `References` e `InReplyTo` | Gli ultimi 100 di ciascuno |
| Intestazioni di un messaggio | 256 KB, poi `Incomplete` |
| Parti annidate di un messaggio | 30 livelli e 1.000 parti, poi `Incomplete` |
| `maximumBytes` di un download | Da 1 a 150.000.000 |
| Una chiamata | 30 secondi; il reader IMAP si ferma a 27, e dopo 22 inizia nuovo lavoro solo se non ha ancora nulla da restituire; Microsoft 365 rinuncia al corpo dopo 15 e ai file dopo 25 |
| Messaggio di Microsoft 365, senza i file | 8 MB, poi senza corpo e intestazioni, come `Incomplete` |
| Risoluzione del nome e connessione, IMAP | 10 secondi |
| Download | 30 secondi senza un byte, 10 minuti in tutto; poi la sua connessione viene chiusa |
| Connessioni per un id di connessione e un database, IMAP | 2 su ogni nodo, di cui 1 per i download |

## Che cosa può farti un server IMAP

Un server, o chi lo controlla, può:

- inviare qualsiasi contenuto, nome, dimensione e ora, o nessuno;
- nascondere messaggi, o dare di nuovo lo stesso;
- essere lento finché una chiamata raggiunge il suo tempo limite;
- rinumerare una cartella in qualsiasi momento, così che tu la importi di nuovo.

Un server ripristinato da un backup deve cambiare il proprio `UIDVALIDITY`.
Altrimenti i nuovi messaggi che riusano un numero già superato dal reader non
vengono letti.

Il corpo di testo viene letto a pezzi di 256 KB. Quando il server dà meno di circa
10 KB al secondo, il primo pezzo di un testo lungo non arriva in tempo: la
chiamata fallisce con causa `Timeout`, e il job resta su quella pagina finché il
server non è più veloce.

Non può far modificare la casella al reader, fargli leggere una cartella che la
connessione non ammette, o fargli caricare risposte senza limite. Il reader si
collega solo a un indirizzo ammesso dalla tua regola. Il server vede però la
password o il token che gli invii.

Ogni chiamata apre la propria connessione ed esegue l'accesso: una per ogni
pagina e una per ogni nuovo messaggio. Un server che limita gli accessi può
rifiutarne alcuni. Il rifiuto arriva come `AuthenticationRequired`, come una
password sbagliata, quindi il job si ferma finché non azzeri `Failure`. Un server che rallenta rifiutando i comandi appare come
`Unavailable`.

## Che cosa vede chi gestisce il servizio

Il meter `Tasselli.Mailing` ha quattro contatori per la lettura:
`tasselli.mail.mailbox.calls`, `messages`, `bytes` e `failures`, con il tag del
provider e, per gli errori, di `MailFailure`. Vedi il
[meter della posta](/tasselli-dotnet/0.40.0/en/background-work#mail-meter). Nessun tag nomina una
casella o una cartella, e `MailboxReadException` non riporta parole del messaggio
o del server.

MailKit ha una propria sorgente di activity, `MailKit.Net.ImapClient`, i cui span
riportano host e porta del server. `AddTasselliObservability` non la sottoscrive.
Se la sottoscrivi, o sottoscrivi tutte le sorgenti, quei nomi arrivano al tuo
backend di tracing.

## Quando qualcosa va storto

`Diagnostics.Cause` sull'eccezione restringe la ricerca.

| Sintomo | Causa | Che cosa fare |
| --- | --- | --- |
| `AccessDenied` | La cartella non è in `ReadableFolders`, manca la capability, o la tua autorità ha rifiutato | Controlla la connessione e l'autorità |
| `InvalidConfiguration`, causa `Configuration` | Impostazioni incomplete, porta o indirizzo non ammessi, server senza `STARTTLS`, o cartella inesistente | Controlla le impostazioni e l'id della cartella |
| `InvalidConfiguration` alla prima pagina di Microsoft 365 | La cartella è un nome come `inbox`, o non esiste | Usa un id di `ListFoldersAsync` |
| `AccessDenied` con stato 403 | Microsoft nega all'applicazione questa casella | Controlla il ruolo e il suo ambito in Exchange; una modifica può richiedere fino a 2 ore |
| `Rejected`, codice `ErrorInvalidUser` | Microsoft non conosce la casella | Controlla `MailboxId` |
| `InvalidConfiguration`, senza causa | Il cursore o la chiave salvati appartengono a un'altra connessione, database, casella, cartella o account, o la tua autorità ha risposto da un altro database | Controlla che cosa è cambiato; azzera il cursore per rileggere |
| `AuthenticationRequired` | Il server ha rifiutato l'accesso, anche per un limite sugli accessi, o non c'è un token OAuth valido | Cerca un limite sugli accessi, poi chiedi di nuovo la password o il consenso |
| `AuthenticationRequired` per una casella collegata con il consenso | Il consenso è terminato, o copre solo l'invio | Guarda `EndedAt` e `Capabilities` del consenso salvato, poi chiedi alla persona di [ricollegarla](/tasselli-dotnet/0.40.0/en/connecting-mailboxes#read-the-mailbox) |
| `Unavailable`, causa `Tls` | Il certificato non è valido per il nome, o la catena è incompleta | Correggi il certificato sul server |
| `Unavailable`, causa `Timeout` | Server lento, o un altro download ancora aperto | Riprova; esegui il dispose dei download |
| `Unavailable`, causa `Socket` o `Io` | Problema di rete | Riprova |
| `Unavailable`, causa `Protocol` | Il server ha violato il protocollo o un limite, o ha rifiutato un comando | Riprova più tardi; se persiste, controlla il server |
| `Unavailable`, senza causa | L'autorità non conosce la connessione, o non è registrato un reader per il suo provider | Controlla l'id e la registrazione |
| `MessageTooLarge` | Un download ha superato `maximumBytes` | Alzalo, fino al limite, o lascia il file |
| `ArgumentException` | Dimensione di pagina fuori intervallo, o `ReceivedSince` insieme a un cursore | Correggi la chiamata |

Vedi anche: [posta con connessioni](/tasselli-dotnet/0.40.0/en/connected-mail#read-a-mailbox) e
[lavoro in background](/tasselli-dotnet/0.40.0/en/background-work).
