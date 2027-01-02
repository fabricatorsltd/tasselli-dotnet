# Testare il prodotto con gli helper di Tasselli

`Tasselli.Testing` contiene helper per i test del tuo prodotto: l'orologio che i
test di Tasselli spostano a mano, e fact e nomi di database per un server
PostgreSQL o SQL Server usa e getta. È solo per i progetti di test. Non
referenziarlo mai dal codice che distribuisci. Non contiene helper per deadlock o
nuovi tentativi, perché porterebbero EF Core in ogni progetto di test.

```xml
<PackageReference Include="Tasselli.Testing" Version="<version>" PrivateAssets="all" />
```

`PrivateAssets="all"` tiene il pacchetto fuori dai progetti che referenziano il
tuo progetto di test. Il pacchetto dipende da `xunit.extensibility.core` 2.9.3 e
da nessun provider di database. Usalo con xunit 2.9.3. Non funziona con xunit v3,
che ha un proprio `FactAttribute`.

## Spostare l'orologio

`ManualClock` è un `TimeProvider`. Passalo al codice da testare, poi spostalo:

```csharp
using Tasselli.Testing;
using Xunit;

public sealed class TrialTests
{
    [Fact]
    public void Trial_ends_after_fourteen_days()
    {
        var clock = new ManualClock();
        var trial = new Trial(clock);

        clock.Advance(TimeSpan.FromDays(14));

        Assert.True(trial.Ended);
    }
}
```

Senza argomenti l'orologio parte dal 2026-11-18 alle 12:00 UTC. Passa un altro
inizio al costruttore, oppure imposta `Now`. L'orologio risponde sempre in UTC.

L'orologio cambia solo `GetUtcNow`. Timer, `Task.Delay` e `GetTimestamp` seguono
ancora il tempo reale.

## Testare con un database reale

Due variabili d'ambiente indicano i server di test. Ognuna contiene una stringa di
connessione il cui login può creare database:

| Variabile | Fact | Database |
| --- | --- | --- |
| `TASSELLI_TEST_POSTGRES` | `[PostgresFact]` | `TestDatabase.Postgres(prefix)` |
| `TASSELLI_TEST_SQLSERVER` | `[SqlServerFact]` | `TestDatabase.SqlServer(prefix)` |

Quando la sua variabile manca o è vuota, il test viene saltato e il motivo indica
la variabile. Un test saltato non è un test superato: controlla il numero di test
saltati nel job di CI che ha il server.

`TestDatabase` crea un nome unico, come `orders_` seguito da 32 cifre casuali, e la
sua stringa di connessione. Non si connette al server. È il tuo `DbContext` a
creare ed eliminare il database, quindi un test tocca solo il database con il
proprio nome:

```csharp
using Microsoft.EntityFrameworkCore;
using Tasselli.Testing;
using Xunit;

public sealed class OrderStoreTests : IAsyncLifetime
{
    private readonly AppDbContext _context = new(
        new DbContextOptionsBuilder<AppDbContext>()
            .UseNpgsql(TestDatabase.Postgres("orders").ConnectionString)
            .Options
    );

    public Task InitializeAsync() => _context.Database.EnsureCreatedAsync();

    public async Task DisposeAsync()
    {
        await _context.Database.EnsureDeletedAsync();
        await _context.DisposeAsync();
    }

    [PostgresFact]
    public async Task Order_is_stored()
    {
        _context.Orders.Add(new Order("A-1"));
        await _context.SaveChangesAsync();

        Assert.Equal(1, await _context.Orders.CountAsync());
    }
}
```

- Usa `MigrateAsync` al posto di `EnsureCreatedAsync` per testare anche le tue
  migrazioni.
- Ogni test di questa classe ha bisogno del server, quindi usa `[PostgresFact]` su
  ognuno. Per un semplice `[Fact]` xunit crea la classe, e
  `TestDatabase.Postgres` lancia un'eccezione quando manca la variabile. Succede
  lo stesso con una class fixture, anche quando tutti i test sono saltati.
- Usa un server usa e getta, mai uno con dati che vuoi conservare.
- Un'esecuzione interrotta a metà lascia il suo database. Cerca il tuo prefisso.
- La stringa di connessione può contenere una password. Non scriverla nei log.
