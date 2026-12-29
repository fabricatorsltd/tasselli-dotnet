# Tenere separati i dati di ogni tenant

Scegli una disposizione, poi fai in modo che ogni richiesta, job e messaggio giri
dentro un solo tenant. Tasselli rifiuta il lavoro che non ha un tenant: non ce
n'è uno predefinito su cui ripiegare.

## Scegliere la disposizione

| | Un database con una colonna del tenant | Un database per tenant |
| --- | --- | --- |
| Pacchetto | `Tasselli.Tenancy.Rows.EntityFrameworkCore` | `Tasselli.Tenancy.Catalog.EntityFrameworkCore` |
| Cosa separa i tenant | Un filtro di query e un controllo di ogni salvataggio, dentro la tua applicazione | Un database e un login per ogni tenant, controllati con una riga di identità |
| Contesti | Uno | Uno per il database degli account, uno per i database dei tenant |
| Cosa costa | Una dichiarazione per ogni entità | Un processo di provisioning, un catalogo e un pool di connessioni per ogni tenant |
| Guida | [Esempio 1](/tasselli-dotnet/0.40.0/en/tenant-isolation#worked-example-one-database) | [Esempio 2](/tasselli-dotnet/0.40.0/en/tenant-databases#a-database-per-tenant) |

Entrambe usano lo stesso scope del tenant, quindi richieste e job si scrivono
allo stesso modo.

Da cosa un solo database non protegge:

- Il login dell'applicazione può leggere ogni riga. Il filtro e il controllo dei
  salvataggi fermano gli errori del tuo codice; non fermano un'applicazione
  compromessa, né SQL che qualcun altro esegue con quel login.
- L'SQL che non passa da una query di entità non ha filtro. Vedi
  [cosa resta aperto](/tasselli-dotnet/0.40.0/en/tenant-isolation#what-stays-open).

Da cosa un database per tenant non protegge:

- Il processo dell'applicazione può decifrare la connessione di ogni tenant. Un
  login per tenant limita ciò che apre una singola credenziale trapelata, non ciò
  che apre un processo compromesso.
- Chi ha il catalogo e le chiavi di Data Protection può aprire il database di
  ogni tenant, e il codice che ha una credenziale presa altrove può usarla.
- Una copia ripristinata di un database è identica all'originale. Non eseguire
  mai due copie con la stessa identità.

## Lo scope del tenant

`ITenantScope.Current` è il tenant dell'operazione in corso, oppure null. Segue
il flusso asincrono nei servizi singleton e negli scope di servizio figli, e
termina con il lavoro per cui è stato aperto: un task ancora in esecuzione dopo
non ha alcun tenant e riceve `TenantRequiredException`.

`AddTasselliTenantScope()` lo registra. Lo registrano anche
`AddTasselliTenantRows`, `AddTasselliTenantDatabases` e
`AddTasselliTenantDatabaseSource`, quindi a un worker non
serve altra chiamata.

Un id di tenant ha da 1 a 128 caratteri, non è composto solo da spazi, non ha
caratteri di controllo ed è confrontato in modo esatto. Rientrare nello stesso tenant è
permesso. Entrare in un altro dall'interno di un tenant lancia
`InvalidOperationException`: chiudi il primo prima di entrare nel successivo.

Non dare a un tenant un id diverso da quello di un altro solo per le maiuscole o
per gli spazi finali, perché alcuni database li confrontano come uguali. Il
[catalogo dei tenant](/tasselli-dotnet/0.40.0/en/tenant-databases) rifiuta il secondo. Gli store di
Tasselli confrontano di nuovo l'id dopo una lettura: una riga dell'altro tenant
non viene trovata, e una scrittura che ne incontra una fallisce. Fallisce anche una
lettura delle regole di accesso o delle impostazioni di una persona, invece di
rispondere senza.

### Una richiesta

Chiama `UseTasselliTenant` dopo `UseAuthentication` e `UseAuthorization`, e
marca gli endpoint con `RequireTasselliTenant`, come fa l'esempio. Servono
[`AddTasselliIdentity`](/tasselli-dotnet/0.40.0/en/identity-http) e la tua `ISessionClaimsSource`, che
dice chi può usare un tenant. L'avvio fallisce se mancano, se un endpoint è
marcato e `UseTasselliTenant` non viene mai chiamato, se è marcato un hub SignalR,
e se un endpoint marcato nomina un tenant proprio in `RequireTasselliAssurance`.

Il tenant è il contesto selezionato sulla sessione, con
`POST /session-context`. Un header, un valore di rotta o il corpo non lo
scelgono mai. A ogni richiesta Tasselli chiede di nuovo
`CanSelectContextAsync` e applica le regole MFA e di accesso del tenant.

| Caso | Risposta |
| --- | --- |
| Nessuna sessione | 401 `Authentication.Unauthorized` |
| Nessun contesto selezionato | 409 `Tenancy.TenantRequired` |
| Non membro, tenant sconosciuto o ritirato, oppure negato da una regola | 403 `Authentication.AccessDenied`, uguale per tutti |
| MFA richiesta | 403 `Authentication.MfaSetupRequired` oppure 401 `Authentication.MfaLoginRequired` |
| Una regola di step-up non è soddisfatta | 401 `Authentication.StepUpRequired` |
| Prova di step-up non valida | 400 `Authentication.InvalidProof` |
| La policy di accesso non si può leggere | 503 `Authentication.AccessPolicyUnavailable` |
| Tenant sospeso, per un membro | 403 `Tenancy.Suspended` |
| Il tenant non si può usare ora, o una tua fonte fallisce o impiega più di 5 secondi | 503 `Tenancy.Unavailable` con `Retry-After` |

Su un endpoint marcato che conferma anche un'azione, un `Deny` del tenant
rifiuta anche un ticket di azione verificato, e una regola che chiede un fattore
si considera soddisfatta dalla verifica del ticket, che ha al massimo 10 minuti.
Un'azione la cui risorsa appartiene a un altro tenant risponde 404.

Alcune richieste scoprono il tenant da dati che tutti i tenant condividono.
Lascia l'endpoint senza marcatura ed entra nel tenant nell'handler:

```csharp
await http.RunInTasselliTenantAsync(order.TenantId, async token =>
{
    await using AppDb database = await databases.CreateDbContextAsync(token);
    await AcceptAsync(database, order, token);
});
```

`RunInTasselliTenantAsync` ammette la persona autenticata a quel tenant prima di
eseguire il lavoro; dell'id non ci si fida. Non cambia il contesto selezionato.
Una richiesta entra in più tenant uno dopo l'altro, mai insieme. Una prova di
step-up si riscatta una volta per richiesta, quindi le regole di un secondo
tenant possono rifiutare dopo che il lavoro del primo è stato salvato: rendi
quel lavoro ripetibile senza danni. Un endpoint marcato con
`RequireTasselliTenant` non può girare al suo interno.

Le richieste con API key non hanno sessione: autorizza la chiave, poi chiama
`ITenantScope.RunAsync`. Lo stesso vale per i metodi di un hub e per ogni
messaggio di uno stream lungo.

### Un job

```csharp
await tenants.RunAsync("team-7", async cancellationToken =>
{
    await using AppDb database = await databases.CreateDbContextAsync(cancellationToken);
    await RecalculateAsync(database, cancellationToken);
}, stoppingToken);
```

`RunAsync` si fida di chi lo chiama: non chiede a nessuno se il tenant si può
usare. Un job su molti tenant lo chiama una volta per ciascuno. Crea il contesto
dentro il delegato.

Con un solo database, inoltre, `RunAsync` non apre e non controlla nulla, quindi
un id scritto male non legge alcuna riga ma può comunque inserirne. Lo impedisce
una chiave esterna verso la tua tabella dei tenant. Con un database per tenant
lancia `TenantUnknownException`, `TenantSuspendedException` o
`TenantUnavailableException`.

### Un messaggio

Un handler di messaggi è un job che legge il tenant dal messaggio:

```csharp
await tenants.RunAsync(message.TenantId, async token =>
{
    await using AppDb database = await databases.CreateDbContextAsync(token);
    await HandleAsync(database, message, token);
}, cancellationToken);
```

Prendi l'id solo da un messaggio che ha scritto il tuo codice: la chiamata non
lo controlla.

I dispatcher, i sigillatori e le cancellazioni di Tasselli aprono il tenant del
database su cui lavorano, quando ogni tenant ne ha uno, quindi il tuo codice
chiamato da lì può usare la factory dei contesti. Con un solo database lavorano
sull'intero database, senza tenant: il tuo codice chiamato da lì chiama
`RunAsync` da sé.

## Esempio: un solo database

Prerequisiti: un host con [`AddTasselliIdentity`](/tasselli-dotnet/0.40.0/en/identity-http), le sue
rotte e la tua `ISessionClaimsSource`, e un contesto EF Core di cui possiedi le
migrazioni.

Dichiara ogni entità come di un tenant o condivisa fra tutti, e metti il tenant
nella chiave di ognuna che è di un tenant:

```csharp
using Microsoft.EntityFrameworkCore;
using Tasselli.Tenancy.Rows;

public sealed class Invoice
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public string Number { get; set; } = "";
}

public sealed class Country
{
    public string Code { get; set; } = "";
    public string Name { get; set; } = "";
}

public sealed class AppDb(DbContextOptions<AppDb> options) : DbContext(options)
{
    public DbSet<Invoice> Invoices => Set<Invoice>();
    public DbSet<Country> Countries => Set<Country>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Invoice>(invoice =>
        {
            invoice.IsTenantOwned(this, row => row.TenantId);
            invoice.HasKey(row => new { row.TenantId, row.Id });
        });
        modelBuilder.Entity<Country>(country =>
        {
            country.IsSharedByTenants();
            country.HasKey(row => row.Code);
        });
    }
}
```

Quando una riga di un tenant si riferisce a un'altra, metti il tenant anche nella
chiave esterna:

```csharp
public sealed class InvoiceLine
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid InvoiceId { get; set; }
    public Invoice? Invoice { get; set; }
}

modelBuilder.Entity<InvoiceLine>(line =>
{
    line.IsTenantOwned(this, row => row.TenantId);
    line.HasKey(row => new { row.TenantId, row.Id });
    line.HasOne(row => row.Invoice)
        .WithMany()
        .HasForeignKey(row => new { row.TenantId, row.InvoiceId });
});
```

Il database rifiuta allora una riga di un tenant sulla fattura di un altro. Non
omettere `HasForeignKey`: EF Core aggiunge altrimenti una propria colonna
`InvoiceTenantId` per la navigazione, e una riga di `team-7` si può salvare su una
fattura di `team-8`. La sola chiave non lo impedisce, e nemmeno il controllo del
salvataggio, che guarda soltanto il tenant della riga.

Registra il contesto, lo scope e le righe:

```csharp
builder.Services.AddDbContextFactory<AppDb>(options => options.UseNpgsql(connectionString));
builder.Services.AddTasselliTenantScope();
builder.Services.AddTasselliTenantRows<AppDb>();

var app = builder.Build();
app.UseTasselliExceptionHandler();
app.UseAuthentication();
app.UseAuthorization();
app.UseTasselliTenant();
app.MapInvoices();
```

Chiama `AddTasselliTenantRows` dopo ogni registrazione che aggiunge un
interceptor di salvataggio al contesto, come `AddTasselliAuditTrail`.

Mappa gli endpoint. Nessuno nomina un tenant:

```csharp
using Microsoft.EntityFrameworkCore;
using Tasselli.Authentication.AspNetCore;

public static class InvoiceEndpoints
{
    public static void MapInvoices(this IEndpointRouteBuilder app)
    {
        RouteGroupBuilder invoices = app.MapGroup("/invoices")
            .RequireAuthorization()
            .RequireTasselliTenant();

        invoices.MapGet("/", async (IDbContextFactory<AppDb> databases, CancellationToken cancellationToken) =>
        {
            await using AppDb database = await databases.CreateDbContextAsync(cancellationToken);
            return await database.Invoices.ToListAsync(cancellationToken);
        });

        invoices.MapGet("/{id:guid}", async (
            Guid id, IDbContextFactory<AppDb> databases, CancellationToken cancellationToken) =>
        {
            await using AppDb database = await databases.CreateDbContextAsync(cancellationToken);
            Invoice? invoice = await database.Invoices.SingleOrDefaultAsync(row => row.Id == id, cancellationToken);
            return invoice is null ? Results.NotFound() : Results.Ok(invoice);
        });

        invoices.MapPost("/", async (
            NewInvoice request, IDbContextFactory<AppDb> databases, CancellationToken cancellationToken) =>
        {
            await using AppDb database = await databases.CreateDbContextAsync(cancellationToken);
            var invoice = new Invoice { Number = request.Number };
            database.Add(invoice);
            await database.SaveChangesAsync(cancellationToken);
            return Results.Ok(invoice);
        });
    }
}

public sealed record NewInvoice(string Number);
```

Con `team-7` selezionato sulla sessione, la nuova fattura riceve `team-7`,
l'elenco contiene le fatture di `team-7` e l'id di una fattura di `team-8`
risponde 404.

### Cosa garantiscono le righe

Le query su un'entità di un tenant portano un filtro di nome
`TenantRows.FilterName`. Una query senza tenant lancia
`TenantRequiredException`; le entità condivise restano leggibili. Un contesto
serve un tenant, oppure il lavoro tra tenant, mai entrambi: il secondo lancia
`TenantRowException`.

| Un salvataggio trova | Risultato |
| --- | --- |
| Una riga nuova senza tenant | Riceve quello corrente |
| Una riga del tenant corrente | Salvata |
| Una riga di un altro tenant, o spostata a un altro | `TenantRowException`, non si salva nulla |
| Nessun tenant corrente | `TenantRequiredException`, non si salva nulla |

La colonna del tenant è un concurrency token che nessun salvataggio cambia. Una
riga che dichiara il tenant corrente mentre quella memorizzata appartiene a un
altro non corrisponde a nulla, e il salvataggio lancia
`DbUpdateConcurrencyException`: un 500, a meno che il tuo host non la mappi. Non
rispondere a quel conflitto con `Reload` o `GetDatabaseValues`, che leggono la
riga dell'altro tenant.

Una colonna di testo accetta id da 1 a 128 lettere ASCII minuscole, cifre, `-`,
`_` e `.`, perché alcuni database confrontano il testo senza tener conto di
maiuscole o spazi finali. Una colonna `Guid` accetta id nella forma minuscola di
36 caratteri. Con un altro id, una query o un salvataggio lancia
`InvalidOperationException`.

L'host non si avvia quando un'entità non è né di un tenant né condivisa, quando
una tabella con righe di un tenant non ha la colonna del tenant (un tipo owned in
una tabella propria, ereditarietà table-per-type, un'entità divisa), quando le
salva una stored procedure o quando gli interceptor di salvataggio sono in un
altro ordine. Dichiara la radice di una gerarchia; i tipi derivati e owned la
seguono. Un tuo filtro di query su un'entità di un tenant richiede un nome. Le
tabelle mappate da Tasselli non richiedono dichiarazioni; un
[key ring](/tasselli-dotnet/0.40.0/en/secret-protection) nello stesso contesto sì:
`modelBuilder.Entity<DataProtectionKey>().IsSharedByTenants()`.

Una tabella che ha già la colonna del tenant non richiede migrazioni.

### Lavoro tra tenant

Un report o un job di conservazione raggiunge tutti i tenant con due passi
visibili: gira dentro `ITenantRows.RunAcrossTenantsAsync`, e ogni query nomina il
filtro che ignora.

```csharp
await rows.RunAcrossTenantsAsync(async cancellationToken =>
{
    await using AppDb database = await databases.CreateDbContextAsync(cancellationToken);
    int count = await database.Invoices
        .IgnoreQueryFilters([TenantRows.FilterName])
        .CountAsync(cancellationToken);
}, stoppingToken);
```

Una query che non nomina il filtro lancia un'eccezione. Una riga salvata mantiene
il suo tenant e una nuova lo nomina. Non può iniziare dentro un tenant, e nessun
tenant si può aprire dal suo interno. Lì `Find` e `LoadAsync` sulle entità di un
tenant lanciano un'eccezione quando arrivano al database.

### Importare righe di più tenant

`IBatchUpserter` abbina ogni riga in arrivo alla riga salvata con la stessa chiave.
Quando le righe appartengono a dei tenant, metti il tenant nella chiave e imposta
`Owner`:

```csharp
builder.Services.AddSingleton<IEfUpsertMap<OrdersDb, Order, OrderKey>>(
    new EfUpsertMap<OrdersDb, Order, OrderKey>(
        db => db.Orders,
        row => new OrderKey(row.TenantId, row.Number))
    {
        Owner = row => row.TenantId,
    });
builder.Services.AddEfBatchUpserter<OrdersDb, Order, OrderKey>();
```

- La chiave decide quale riga salvata viene aggiornata. Con il solo `row.Number`,
  l'ordine 1 di un tenant aggiorna l'ordine 1 di un altro.
- `Owner` controlla la coppia. Un batch la cui chiave trova anche una riga di un altro
  proprietario è rifiutato con `InvalidOperationException`, e non si scrive niente.
- Lo `scope` di `UpsertBatchAsync` non restringe le righe. Dichiara soltanto che cosa
  chi chiama vuole cambiare.

Quando l'entità ha un `TenantId`, la chiave non lo nomina e `Owner` manca, il primo batch
scrive un avviso, una volta in un processo per ogni tipo di entità e di chiave, e
prosegue. Un'entità segnata con `IsTenantOwned` non ha bisogno di `Owner`: il suo filtro
trova solo le righe del tenant corrente, e un'importazione tra tenant è rifiutata. Con un
database per ogni tenant, o con una chiave unica tra tutti i tenant, l'avviso è un falso
allarme: impostare `Owner` lo toglie.

### Cosa resta aperto

- `IgnoreQueryFilters()` senza nomi toglie anche il filtro del tenant, anche
  dalla query esterna di una subquery. Nomina sempre i filtri.
- Con il filtro ignorato, `ExecuteUpdate` ed `ExecuteDelete` raggiungono le righe
  di tutti i tenant, con o senza `RunAcrossTenantsAsync`.
- Con il filtro, `ExecuteUpdate` raggiunge solo il tenant corrente, ma può
  impostare la colonna del tenant e cedere righe.
- `Reload` e `GetDatabaseValues` leggono la riga di una chiave tracciata senza il
  filtro.
- `Find` e `Local` restituiscono righe che il contesto già traccia e non inviano
  comandi, quindi non si controlla nulla.
- Una query compilata conserva il tenant del momento in cui viene chiamata, anche
  quando le righe sono lette dopo.
- Una chiave esterna può puntare a una riga di un altro tenant, e una cascata la
  segue, a meno che la sua colonna del tenant sia quella della riga stessa. Nomina
  quella colonna in `HasForeignKey`, e controlla le chiavi esterne nella tua
  migrazione.
- Con una chiave esterna facoltativa che contiene il tenant, imposta la proprietà
  dell'id, non la navigazione.
- Un'entità condivisa con una navigazione obbligatoria verso una di un tenant
  perde righe quando la navigazione è inclusa. Fai tenere il riferimento al lato
  del tenant.
- L'SQL che non passa da una query di entità non ha filtro, e le tabelle di
  Tasselli non ne hanno: una query sui loro tipi di record nomina lo scope.
- Un contesto con righe di tenant non può usare un modello compilato né query
  precompilate.
- Un contesto senza `AddTasselliTenantRows`, come uno costruito da opzioni fatte a
  mano, ha il filtro ma non il controllo all'avvio. La sua prima query sulle righe
  di un tenant genera `InvalidOperationException`. Un contesto che aggiunge soltanto
  righe, o che ignora il filtro in ogni query, non arriva a quel controllo e salva
  senza verifiche. Per un contesto che legge soltanto, chiama
  `UseTasselliReadOnlyTenantRows()` sulle sue opzioni: le query funzionano e ogni
  `SaveChanges` genera `TenantRowException`.
