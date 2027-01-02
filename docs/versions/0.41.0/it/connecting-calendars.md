# Collegare e leggere il calendario di una persona

Una persona che ha fatto l'accesso collega il proprio account Microsoft 365 o Google:
sceglie l'account presso il provider, accetta e la tua applicazione legge i suoi
calendari, pubblica eventi in un calendario che vi crea, o tutte e due le cose. Tasselli
esegue il flusso, sigilla il refresh token, lo rinnova, legge e scrive gli eventi e
rimuove il token allo scollegamento. La lettura non cambia nulla. La pubblicazione tocca
solo il calendario creato da Tasselli.

Restano tuoi l'elenco delle connessioni, le schermate, le route, la tua copia degli
eventi e la decisione su chi può collegare o leggere. È tutto opzionale: un host che non
chiama nessuna di queste registrazioni non vede cambiamenti.

Leggi [cosa non è stato provato](/tasselli-dotnet/0.41.0/en/connecting-calendars#what-has-not-been-tried) prima
di prometterlo a qualcuno.

## Cosa serve

| Pacchetto | A cosa serve |
| --- | --- |
| `Tasselli.Authentication.OpenIdConnect` | Provider, flusso e rinnovo |
| `Tasselli.Calendars` | Lettura, pubblicazione e access token dei calendari collegati |
| `Tasselli.Calendars.Google`, `Tasselli.Calendars.MicrosoftGraph` | Il lettore e lo scrittore di ciascun provider; aggiungi quelli che usi |
| `Tasselli.Infrastructure` | Salvataggio dei consensi, con EF Core |
| `Tasselli.Authentication.EntityFrameworkCore` | Store degli intent monouso |

Alla tua applicazione servono anche:

- persone con accesso effettuato dietro un `IStrongAuthenticationAuthority`, per esempio
  l'[identità di Tasselli](/tasselli-dotnet/0.41.0/en/strong-authentication);
- un `ISecretProtector` con chiavi condivise da tutti i nodi web e da tutti i worker (vedi
  [proteggere i segreti](/tasselli-dotnet/0.41.0/en/secret-protection));
- un `IDbContextFactory` del tuo context;
- con più nodi web, un solo key ring di ASP.NET Core Data Protection per tutti;
- il runtime ASP.NET Core in ogni processo che legge o pubblica, worker compresi, perché il
  pacchetto con i provider vi fa riferimento.

## Registrazione presso Microsoft

I passaggi nella console sono in [creare le applicazioni](/tasselli-dotnet/0.41.0/en/provider-applications). Qui
c'è ciò che serve ai calendari.

In Microsoft Entra ID registra un'applicazione solo per i calendari. L'avvio fallisce se
ha il client id di un provider di accesso o di un provider di caselle dello stesso
processo.

1. Scegli chi può usarla. Per qualsiasi organizzazione, scegli gli account in qualsiasi
   directory organizzativa e passa `organizations` al provider. Solo per la tua directory,
   passa il suo id. Gli account Microsoft personali non funzionano.
2. Aggiungi un redirect URI di tipo **Web**,
   `https://app.example.com/auth/oidc/callback/microsoft-calendar`. L'ultimo segmento è
   l'id del tuo provider.
3. Crea un client secret.
4. Aggiungi i permessi delegati di Microsoft Graph `openid`, `profile`, `offline_access`,
   `User.Read` e `Calendars.Read`. Per pubblicare, aggiungi `Calendars.ReadWrite` al
   posto di `Calendars.Read`.

Microsoft non ha un permesso per un solo calendario. Con `Calendars.ReadWrite` un
amministratore approva la scrittura su tutti i calendari della persona, ed è Tasselli a
restare in quello che ha creato.

**Metti in conto che un amministratore di ogni cliente debba approvare.** La
[policy di consenso consigliata da Microsoft](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-app-consent-policies#microsoft-recommended-current-settings)
non lascia che le persone accettino da sole alcun permesso sui calendari. Prevedi questo
passaggio prima di dare il pulsante a un cliente. Come mandargli l'approvazione è in
[approvare](/tasselli-dotnet/0.41.0/en/provider-applications#approve-it).

## Registrazione presso Google

Usa un progetto Google Cloud dedicato, diverso da quello dell'accesso e da quello delle
caselle. Scollegare i calendari revoca presso Google, e la revoca
[chiude tutti i consensi dell'account per l'intero progetto](https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke).
L'avvio rifiuta un provider di calendari il cui client è del progetto di un provider di
caselle dello stesso processo. Non vede un provider di caselle di un altro processo, e non
confronta il progetto del tuo accesso: controllali tu.

1. Abilita la Google Calendar API.
2. Configura la schermata di consenso con gli scope `openid`, `email`,
   `https://www.googleapis.com/auth/calendar.events.readonly` e
   `https://www.googleapis.com/auth/calendar.calendarlist.readonly`. Per pubblicare,
   aggiungi `https://www.googleapis.com/auth/calendar.app.created`; a un'applicazione che
   pubblica soltanto serve questo e non i due di prima. È Google stessa a limitarlo ai
   calendari creati dalla tua applicazione. Il 29 dicembre 2026 la console lo elencava fra
   gli scope non sensibili.
3. Crea un client OAuth di tipo applicazione web con il redirect URI
   `https://app.example.com/auth/oidc/callback/google-calendar`.
4. Pubblica il progetto e chiedi la verifica, come per le
   [caselle](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#register-at-google). Finché il progetto è in
   "Testing", ogni consenso
   [termina dopo sette giorni](https://developers.google.com/identity/protocols/oauth2#expiration).

## Aggiungerlo alla tua applicazione

```csharp
Uri publicOrigin = new("https://app.example.com");

// In every process that reads or publishes, also a worker without a web server.
builder.Services.AddTasselliCalendarProviders(
    new OidcProvider("google-calendar", OidcProviderProfile.Google,
        googleCalendarClientId, publicOrigin),
    new OidcProvider("microsoft-calendar", OidcProviderProfile.Microsoft,
        microsoftCalendarClientId, publicOrigin, "organizations"));
builder.Services.AddTasselliOidcClientSecrets(builder.Configuration.GetSection("Oidc"));
builder.Services.AddTasselliCalendarTokens();
builder.Services.AddTasselliCalendarGrants<AppDb>(); // storage with EF Core
builder.Services.AddTasselliGoogleCalendars();
builder.Services.AddTasselliGraphCalendars();
builder.Services.AddSingleton<ICalendarConnectionAuthority, CalendarAuthority>();

// Only where people connect.
builder.Services.AddTasselliOneTimeIntentStore<AppDb>();
builder.Services.AddTasselliCalendarConsent<ConnectCalendar>();

WebApplication app = builder.Build();
app.UseAuthentication(); // serves the callback
```

- I client secret vengono da `Oidc:ClientSecrets:google-calendar` e
  `Oidc:ClientSecrets:microsoft-calendar`.
- `AddTasselliCalendarProviders` va prima di `AddTasselliCalendarConsent`.
- Un provider di calendari mantiene gli scope predefiniti, e sono ammessi solo Google e
  Microsoft.
- Aggiungi la [pulizia degli intent monouso](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up).
- `AddTasselliCalendarTokens` accetta `CalendarTokenOptions`: per quante connessioni un
  nodo tiene i token (`MaximumConnections`, 1.000), la scadenza di un rinnovo e con quanto
  anticipo un token viene rinnovato.

### Modello e migrazione

Aggiungi la configurazione, tieni una tua tabella delle connessioni con una revisione come
concurrency token, poi genera una migrazione. Tasselli non ne fornisce. Un host che non
collega calendari non ha bisogno di migrazioni.

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    // calendar_grants, calendar_revocations, calendar_publications
    modelBuilder.ApplyTasselliCalendarGrants();
    modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
    modelBuilder.Entity<CalendarAccount>().Property(c => c.Revision).IsConcurrencyToken();
}

public sealed class CalendarAccount
{
    public string Id { get; set; } = "";
    public Guid OwnerId { get; set; }
    public string ProviderId { get; set; } = ""; // "google-calendar" or "microsoft-calendar"
    public long Revision { get; set; }
    public bool Enabled { get; set; }
    public CalendarProvider Provider { get; set; }
    public string? AccountId { get; set; }
    public string? Address { get; set; }
    public List<string> ReadableCalendars { get; set; } = [];

    public void Connected(CalendarProvider provider, string accountId, string address)
    {
        // The ids chosen before belong to another account.
        if (AccountId != accountId) ReadableCalendars = [];
        (Provider, AccountId, Address, Enabled) = (provider, accountId, address, true);
        Revision++; // always: it drops the token cached for the old revision
    }

    public void Disable()
    {
        Enabled = false;
        ReadableCalendars = [];
        Revision++;
    }
}
```

### L'authority

Il tuo `ICalendarConnectionAuthority` decide a ogni chiamata se una connessione può essere
letta o usata per pubblicare, e quali calendari si leggono. Un consenso salvato da solo non
fa nulla.

```csharp
public sealed class CalendarAuthority(IDbContextFactory<AppDb> databases)
    : ICalendarConnectionAuthority
{
    public async Task<CalendarConnection?> ResolveAsync(
        string connectionId, short? databaseIndex, CalendarCapability capability,
        CancellationToken ct)
    {
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        CalendarAccount? row = await db.CalendarAccounts.SingleOrDefaultAsync(
            c => c.Id == connectionId && c.Enabled, ct);
        return row is null ? null : new CalendarConnection(
            row.Id, row.Revision, row.Provider,
            CalendarCapability.Read | CalendarCapability.ListCalendars)
        {
            DatabaseIndex = databaseIndex,
            AccountId = row.AccountId,
            ReadableCalendars = [.. row.ReadableCalendars],
        };
    }
}
```

- **Non tornare indietro con la revisione.** Una riga creata di nuovo con l'id di una
  vecchia deve partire da una revisione più alta. Fino ad allora le chiamate falliscono con
  `Unavailable` su ogni nodo che la conosceva.
- L'esempio concede solo la lettura. Per pubblicare, aggiungi `CalendarCapability.Publish`
  a ciò che restituisce. Per riservare l'elenco dei calendari alla pagina delle
  impostazioni, rispondi in base a `capability`.
- **`AccountId` è obbligatorio.** Senza, o con un account diverso da quello del consenso,
  la chiamata fallisce con `InvalidConfiguration`.
- **Continua a restituire una connessione il cui consenso è terminato.** La chiamata allora
  fallisce con `AuthenticationRequired`, su cui la tua pagina può agire. Con null fallisce
  con `AccessDenied`.
- **Non dipendere da una persona che ha fatto l'accesso.** Lo chiedono anche i worker, e il
  passaggio in background che rinnova i consensi inutilizzati.

## Collegare

Mappa due route `POST`. La prima avvia il flusso e la seconda lo conclude.
`CalendarAccounts` è un tuo servizio che trova una connessione della persona che ha fatto
l'accesso.

```csharp
app.MapPost("/calendars/{id}/connect", async (string id, HttpContext http,
    CalendarAccounts accounts, CalendarConsentFlow flow, CancellationToken ct) =>
{
    CalendarAccount account = await accounts.RequireOwnAsync(id, ct); // your rule
    await flow.BeginAsync(http, new CalendarConsentRequest(
        account.ProviderId, account.Id, DatabaseIndex: null, account.Revision,
        CalendarCapability.Read | CalendarCapability.ListCalendars,
        "/settings/calendars"));
}).RequireTasselliAssurance(AuthenticationAssurance.Primary, TimeSpan.FromMinutes(10));

app.MapPost("/calendars/finish",
    (HttpContext http, CalendarConsentFlow flow, CancellationToken ct) =>
        flow.FinishAsync(http, ct))
    .RequireAuthorization(policy => policy
        .AddAuthenticationSchemes(InteractiveSessionDefaults.Scheme)
        .RequireAuthenticatedUser());
```

`BeginAsync` vuole un accesso recente secondo la tua policy di step-up, e rifiuta una
sessione di impersonificazione. Il percorso di ritorno è un percorso locale senza query.

Chiedi `Read | ListCalendars`, `Publish`, o tutte e tre. Un consenso successivo sostituisce
ciò che copriva il precedente, quindi per aggiungere la pubblicazione a una connessione che
legge chiedi tutte e tre.

La pagina chiama entrambe le route con `fetch`, come nella
[pagina delle caselle](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#the-page). La persona torna con una di
queste:

| Query | Cosa fare |
| --- | --- |
| `?calendar=finish` | Invia subito la richiesta alla seconda route |
| `?calendar=denied` | La persona non ha accettato. Lascia il pulsante |
| `?calendar=failed` | Proponi di ricominciare |

La conclusione risponde `{ "calendar": "..." }`:

| Risposta | Significato | Cosa fa la pagina |
| --- | --- | --- |
| `connected` | Salvato | Chiede quali calendari leggere, o crea il calendario in cui pubblicare |
| `missing-permission` | La persona ha tralasciato un permesso | Lo spiega e propone di ricollegare |
| `other-account` | La connessione ha un consenso di un altro account | Dice di usare lo stesso account, o di scollegare prima |
| `try-again` | L'accesso a questo account sta per essere chiuso, o Microsoft non ha risposto su di esso | Aspetta fino a due minuti e propone di ricollegare |
| `repeated` | Già conclusa, o niente da concludere, come dopo un ricaricamento | Rilegge la connessione per qualche secondo |
| `failed` | Tutto il resto | Propone di ricominciare. Il log del server ha un avviso con il passo e il motivo |

### Salvare la connessione

La conclusione chiama il tuo `ICalendarConsentCompletion`. Controlla di nuovo che la
connessione sia della persona e che la revisione sia quella dell'inizio, poi salva la tua
riga e il consenso in una sola transazione:

```csharp
public sealed class ConnectCalendar(
    IDbContextFactory<AppDb> databases, ICalendarGrantWriter grants)
    : ICalendarConsentCompletion
{
    public async Task CompleteAsync(CalendarConsent consent, CancellationToken ct)
    {
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        CalendarAccount account = await db.CalendarAccounts.SingleAsync(c =>
            c.Id == consent.ConnectionId && c.OwnerId == consent.Subject.UserId
            && c.Revision == consent.Revision, ct);
        account.Connected(consent.Provider, consent.Account.Subject, consent.Address);
        await grants.SaveAsync(consent, db, ct);
        await db.SaveChangesAsync(ct);
    }
}
```

- `consent.Account.Subject` è il valore di `CalendarConnection.AccountId`.
- Una completion che lancia un'eccezione non lascia nulla di salvato. Fai qui l'audit del
  collegamento. Lascia passare `CalendarConsentConflictException`: la conclusione risponde
  allora `try-again`.
- `SaveAsync` lancia `InvalidOperationException` quando la connessione ha un consenso di un
  altro account che non è stato scollegato.
- **Rifiuta qui una persona in corso di cancellazione.**
- `consent.Address` è un'etichetta, non una prova di chi sia la persona. Non usarlo per
  trovare un account, per ammettere qualcuno in un'azienda o per confermare un dominio.
- Su SQLite chiama `SaveAsync` prima della prima scrittura della tua transazione.

## Far scegliere i calendari alla persona

Un consenso di lettura apre presso il provider tutti i calendari dell'account, quindi
`ReadableCalendars` è l'unico limite. **Con un elenco vuoto non si legge nulla.** Chiedi
alla persona dopo il collegamento e salva solo id restituiti da `ListCalendarsAsync`:

```csharp
app.MapPut("/calendars/{id}/readable", async (string id, string[] chosen,
    CalendarAccounts accounts, ICalendarReader reader, CancellationToken ct) =>
{
    CalendarAccount account = await accounts.RequireOwnAsync(id, ct);
    var known = (await reader.ListCalendarsAsync(account.Id, databaseIndex: null, ct))
        .Select(calendar => calendar.Id)
        .ToHashSet(StringComparer.Ordinal);
    if (!chosen.All(known.Contains)) return Results.BadRequest();
    await accounts.SaveReadableAsync(account, chosen, ct); // your write, raises Revision
    return Results.NoContent();
}).RequireAuthorization(policy => policy
    .AddAuthenticationSchemes(InteractiveSessionDefaults.Scheme)
    .RequireAuthenticatedUser());
```

`ListCalendarsAsync` dà id, nome, `IsPrimary` e `CanWrite` di ogni calendario. Il nome è un
testo della persona: codificalo nella tua pagina. Una voce di calendario che non si riesce a capire viene
esclusa dall'elenco. Con Google i calendari che la persona può
vedere solo come libero o occupato vengono esclusi. Il lettore Microsoft non ha un filtro
proprio per questi.

`CalendarConnection.EveryCalendar` consente tutti i calendari, anche quelli aggiunti dopo.
Scrivilo solo quando lo ha scelto il tuo utente, e non accettarlo mai dal browser.

## Leggere gli eventi

```csharp
CalendarWindow window = await reader.ReadAsync(new CalendarReadRequest(
    account.Id, DatabaseIndex: null, calendarId, from, from.AddDays(60)), ct);
```

`ReadAsync` restituisce gli eventi di un calendario che si sovrappongono alla finestra, ogni
occorrenza di una serie per conto suo, senza un ordine fisso.

- Una finestra è di al massimo 366 giorni, e `To` è escluso.
- `MaximumEvents` è 2.500 di default e al massimo 10.000. Quando la finestra ne contiene di
  più, `IsComplete` è false: leggi una finestra più corta.
- Una richiesta non valida lancia `ArgumentException`.
- Una chiamata ha 60 secondi in tutto.

Non ci sono change token. Per sapere cosa è cambiato, rileggi la finestra e confronta
`Version`, solo per uguaglianza. `Id` resta finché l'evento resta nel suo calendario.

### Quando un evento non c'è più

Rimuovi eventi dalla tua copia solo quando `IsComplete` è true. Confronta solo gli eventi
salvati per la stessa connessione e lo stesso calendario che si sovrappongono alla finestra,
altrimenti una finestra che avanza cancella i tuoi eventi passati. Un evento mancante è
stato rimosso o spostato fuori dalla finestra.

Un evento può sfuggire quando il calendario cambia mentre le sue pagine vengono lette.
Rimuovi una copia solo dopo due letture complete concordi.

Prima di rimuovere una copia salvata, confrontala con la finestra con
[la stessa regola del lettore](/tasselli-dotnet/0.41.0/en/connecting-calendars#days-and-moments).

`Unreadable` conta gli eventi che non è stato possibile capire. Sopra zero, `IsComplete` è
false.

### Giorni e istanti

`Start` ed `End` sono un `CalendarTime`, e `End` è escluso.

- Un giorno intero è una data senza fuso orario: `IsDate` è true, leggi `Date`. Non
  trasformarlo in un istante per mostrarlo, o per qualcun altro diventa un altro giorno.
- Un istante è in UTC: leggi `Instant`.

Per decidere cosa è nella finestra, un giorno intero vale da mezzanotte a mezzanotte in UTC,
qualunque sia il fuso del calendario. Una finestra di giorni locali interi contiene sempre i
giorni interi di quel fuso, e può contenerne uno in più a un bordo. Un evento di durata zero
che inizia esattamente a `From` è nella finestra, uno a `To` no.

### Eventi privati e rifiutati

- **Gli eventi privati arrivano con titolo e luogo**, e con `IsPrivate` impostato. Decidi
  cosa mostrare e a chi: di default non mostrarli ad altri. Con Microsoft comprende gli
  eventi segnati come personali, privati o riservati.
- `IsDeclined` dice che la persona ha rifiutato l'invito, quindi non le occupa tempo.
- `Availability` è `Free`, `Tentative`, `Busy`, `OutOfOffice` o `WorkingElsewhere`. Tratta
  `Unknown` come occupato.

Esclusi: eventi annullati, e con Google anche compleanni e luoghi di lavoro. Il lettore
Microsoft restituisce ciò che Graph elenca nel calendario, tranne gli eventi annullati.
Ospiti, descrizioni e link delle riunioni online non vengono restituiti. Titoli e luoghi
sono ripuliti e tagliati a 1.024 caratteri. Li scrive chi ha mandato l'invito: codificali
nella tua pagina.

## Pubblicare eventi in un calendario dedicato

La tua applicazione può mettere eventi, per esempio prenotazioni o turni, in un calendario
che Tasselli crea nell'account della persona. Nessuna chiamata accetta l'id di un
calendario, quindi nessuna può raggiungerne un altro. Registra questo accanto alle chiamate
di prima, in ogni processo che pubblica:

```csharp
builder.Services.AddTasselliCalendarPublishing();
```

Il consenso e la tua authority devono entrambi includere `CalendarCapability.Publish`. Poi
`ICalendarPublisher` ha quattro chiamate:

```csharp
// Once, when the person asks for the calendar.
string calendarId = await publisher.CreateCalendarAsync(
    account.Id, databaseIndex: null, "Example bookings", ct);

// Creates the event with this key, or makes it as given here.
await publisher.PutAsync(account.Id, databaseIndex: null,
    new PublishedEvent($"booking-{booking.Id}", booking.Title,
        CalendarTime.At(booking.Start), CalendarTime.At(booking.End))
    {
        Location = booking.Room,
    }, ct);

await publisher.RemoveAsync(account.Id, databaseIndex: null, $"booking-{booking.Id}", ct);

// Deletes the calendar with all its events.
await publisher.DeleteCalendarAsync(account.Id, databaseIndex: null, ct);
```

### Chiavi e ripetizioni

Una chiave è il tuo nome per un evento: da 1 a 200 caratteri su una riga, con maiuscole e
minuscole distinte. Non viene inviata al provider. La stessa chiave è lo stesso evento.

- `PutAsync` e `RemoveAsync` si possono ripetere senza creare un secondo evento, quindi
  ripeti quella fallita. `RemoveAsync` riesce anche quando l'evento o il calendario non ci
  sono già più.
- Fra due put diverse della stessa chiave nello stesso momento vince l'ultima. Invia lo
  stato attuale e non una sua modifica, da un'outbox o da un job invece che dentro la
  richiesta.

### Cosa contiene un evento

| Campo | Limiti |
| --- | --- |
| `Title` | Da 1 a 1.024 caratteri su una riga |
| `Description` | Testo semplice, al massimo 8.192 caratteri. Google conta `&` come cinque e `<` o `>` come quattro, e taglia ciò che supera |
| `Location` | Al massimo 1.024 caratteri su una riga |
| `Start`, `End` | Due istanti, scritti a secondi interi, o due giorni interi; a non più di 366 giorni fra loro. `End` è escluso: per un giorno intero è almeno il giorno dopo |
| `Availability` | `Busy` di default; `Unknown` è rifiutato |
| `IsPrivate` | Segna l'evento come privato presso il provider |

Un valore fuori da questi limiti lancia `ArgumentException`. Non ci sono ospiti, promemoria
né ricorrenze: pubblica ogni occorrenza con la sua chiave.

| `Availability` | Con Microsoft | Con Google |
| --- | --- | --- |
| `Free` | Libero | Libero |
| `Tentative` | Provvisorio | Occupato |
| `Busy` | Occupato | Occupato |
| `OutOfOffice` | Fuori sede | Occupato |
| `WorkingElsewhere` | Lavora altrove | Libero |

### Cosa può fare la persona

- **Vince la tua applicazione.** Ciò che la persona ha cambiato in questi campi, anche un
  evento rimosso, viene riscritto alla put successiva. Una serie che ne ha fatto finisce.
- Con Microsoft, un evento spostato in un altro calendario è suo: la put successiva ne
  scrive uno nuovo. Gli ospiti che ha invitato restano, e una put o una remove successiva
  può far sì che Microsoft scriva loro.
- **Può cancellare il calendario.** `PutAsync` allora risponde `CalendarNotFound`, come
  prima che il calendario sia creato. Proponi di ricrearlo, non farlo mai senza richiesta,
  e poi ripubblica tutti gli eventi. Google se ne accorge con ritardo: per un po' una put
  può riuscire, e `CreateCalendarAsync` potrebbe restituire ancora il calendario vecchio.

### Creare il calendario

- Il nome è di 1-200 caratteri su una riga. Una chiamata quando il calendario c'è
  restituisce il suo id e lascia il nome com'è.
- Con Microsoft, un nome già usato dall'account risponde `NameTaken`.
- `Conflict` significa che un'altra chiamata sta creando il calendario, o che una creazione
  non ha avuto risposta da meno di due minuti. Aspetta e richiama. Una creazione così può
  lasciare un calendario vuoto in più, e con Microsoft il tentativo successivo può allora
  rispondere `NameTaken`.
- Un host che legge anche deve lasciare questo calendario fuori dalla scelta, in base
  all'id restituito, o rilegge i propri eventi.

Google consente 600 chiamate al minuto per persona, e limita le scritture ravvicinate
sullo stesso calendario: nella nostra prova circa 45 in 20 secondi erano troppe, e poi è
stata rifiutata anche la cancellazione del calendario. Un evento nuovo costa due chiamate
con Google e quattro con Microsoft. Ricevi `Throttled`, con `RetryAfter` quando c'è.

## Quando una chiamata fallisce

Lettura e pubblicazione lanciano `CalendarException`. Il messaggio indica solo il tipo di
errore.

| `Failure` | Significato | Cosa fare |
| --- | --- | --- |
| `Unavailable` | Il provider, la rete o il tuo store non hanno risposto, la chiamata ha superato 60 secondi, o il tuo snapshot della connessione è più vecchio di uno già usato | Riprova più tardi |
| `Throttled` | Il provider chiede di aspettare, o tutti i posti della cache dei token sono occupati | Aspetta `RetryAfter` quando c'è |
| `AuthenticationRequired` | Il consenso manca, è terminato o non copre la chiamata, o `AddTasselliCalendarTokens` non è registrato | Chiedi alla persona di ricollegare |
| `AccessDenied` | La tua authority non ha restituito nulla o non consente la capability, il calendario non è in `ReadableCalendars`, o il provider ha rifiutato | Controlla connessione e scelta |
| `CalendarNotFound` | L'account non ha quel calendario, o non più. In pubblicazione, anche non ancora creato | Toglilo dalla scelta; in pubblicazione, proponi di crearlo |
| `InvalidConfiguration` | Client secret sbagliato, `AccountId` mancante o sbagliato, o il provider della connessione non è registrato | Correggi l'host |
| `Rejected` | Il provider ha rifiutato la richiesta o ha dato una risposta illeggibile | Guarda `StatusCode`; riprova più tardi |
| `NameTaken` | Microsoft: l'account ha un calendario con questo nome | Scegli un altro nome |
| `Conflict` | Qualcun altro sta cambiando ora lo stesso calendario o evento | Riprova; per una creazione possono servire due minuti |

Un nodo tiene gli access token in memoria. Dopo una cancellazione, o dopo che un consenso è
terminato su un altro nodo, **un token già in memoria può funzionare fino alla scadenza,
circa un'ora.** Fino ad allora solo la tua authority ferma lettura e pubblicazione:
disabilita la connessione o alzane la revisione.

## Quando un consenso termina

Un consenso può terminare senza che nessuno lo chieda: un reset della password, una regola
di accesso dell'organizzazione, un lungo periodo senza uso. La chiamata allora fallisce
con `AuthenticationRequired` e non si legge né si pubblica nulla finché la persona non
ricollega, con lo stesso account.

Per tenere vive le connessioni inutilizzate, il passaggio in background rinnova un consenso
non rinnovato da 30 giorni (`CalendarGrantStoreOptions.RenewIdleAfter`).

Per avvisare la persona registra un `ICalendarGrantObserver`. Viene eseguito nella
transazione che registra la fine, quindi aggiungi solo modifiche tracciate e lascia che
salvi Tasselli:

```csharp
builder.Services.AddScoped<ICalendarGrantObserver, CalendarNotices>();

public sealed class CalendarNotices : ICalendarGrantObserver
{
    public Task OnChangedAsync(
        CalendarGrantChange change, DbContext context, CancellationToken ct)
    {
        if (change.Outcome == CalendarGrantOutcome.Ended)
        {
            context.Add(new ReconnectCalendar { ConnectionId = change.ConnectionId }); // yours
        }
        return Task.CompletedTask;
    }
}
```

Gli altri esiti riportano una revoca dopo uno scollegamento o una cancellazione: `Revoked`,
`RevocationAbandoned` e, per Microsoft, `RevocationUnsupported`. Per gli ultimi due, di'
alla persona di rimuovere l'accesso presso il provider. Non avviene nessuna revoca, e non
ricevi nulla, finché un'altra connessione di calendari dello stesso database usa lo stesso
account.

## Scollegare

Disabilita la tua riga e rimuovi il consenso nella stessa transazione:

```csharp
await using AppDb db = await databases.CreateDbContextAsync(ct);
CalendarAccount account = await db.CalendarAccounts.SingleAsync(
    c => c.Id == id && c.OwnerId == userId, ct);
account.Disable();
await grants.DisconnectAsync(account.Id, db, cancellationToken: ct); // ICalendarGrantWriter
await db.SaveChangesAsync(ct);
```

Il calendario creato da Tasselli resta alla persona, eventi compresi. Se prometti
altrimenti, chiama `DeleteCalendarAsync` prima di `Disable` e dello scollegamento, mentre
il consenso funziona e la tua authority consente ancora `Publish`. Quando un consenso è
terminato, può cancellarlo solo la persona. Lo stesso account ritrova il suo calendario
quando ricollega la stessa connessione.

Un rinnovo del token che capita in mezzo fa fallire il salvataggio con
`DbUpdateConcurrencyException`: ripeti tutta l'operazione. Se tieni una
[history per il recupero](/tasselli-dotnet/0.41.0/en/connecting-calendars#after-a-restore), scrivi prima l'evento.

- **Google:** il passaggio in background revoca il token dopo 15 minuti, solo quando in
  questo database non c'è un altro consenso di calendari attivo dello stesso account.
  `revokeAtProvider: false` salta la revoca. La revoca chiude tutti i consensi dell'account
  nel progetto Google.
- **Microsoft:** non si può revocare nulla. Scrivi nella pagina che il permesso resta finché
  la persona o un amministratore non rimuove l'applicazione presso Microsoft.

La tua copia degli eventi è tua: cancellala qui se è ciò che prometti.

## Metterlo in esercizio

- **Passaggio in background.** `AddTasselliCalendarGrants` lo esegue su ogni nodo, all'avvio
  e ogni cinque minuti: revoche dovute, consensi inutilizzati, righe concluse.
- **Worker.** Un processo senza web server registra gli stessi servizi, senza lo store degli
  intent e il flusso di consenso. Gli servono lo stesso database e le stesse chiavi. Chi
  pubblica chiama anche `AddTasselliCalendarPublishing`.
- **Database per tenant.** Passa l'indice del router come `DatabaseIndex` della richiesta e
  di ogni chiamata, apri quel database nella completion e nell'authority, e impostalo sulla
  connessione. Scegli un router prima che qualcuno colleghi, come per le
  [caselle](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#a-database-for-each-tenant).
- **Cancellazione.** Il partecipante `tasselli.calendar-grants` chiude tutti i consensi dati
  dalla persona (vedi [cancellare un interessato](/tasselli-dotnet/0.41.0/en/subject-erasure)). Ripeti la
  cancellazione finché riporta `Partial`. Disabilita le sue connessioni o alzane la
  revisione, e cancella la tua copia dei suoi eventi. Dimentica anche i suoi calendari in
  `calendar_publications`, ma i calendari restano presso il provider: se prometti di
  rimuoverli, chiama `DeleteCalendarAsync` prima della cancellazione e prima di rendere
  sconosciuta la persona.
- **Metriche** sul meter `Tasselli.Calendars`, che `AddTasselliObservability` sottoscrive.
  L'elenco è in [lavori in background](/tasselli-dotnet/0.41.0/en/background-work#calendar-meter).
- **Uno store tuo.** Implementa `ICalendarGrantStore` al posto di
  `AddTasselliCalendarGrants`, e rinnova e revoca con `CalendarGrants`. Il passaggio in
  background, la cancellazione e il passo di recupero sono allora tuoi. Per pubblicare,
  implementa anche `ICalendarPublicationStore`, e cancella la sua voce quando cancelli la
  persona.

## Dopo un ripristino

Un backup ripristinato può riportare una connessione scollegata dopo di esso. Con una
[history fuori dal database](/tasselli-dotnet/0.41.0/en/recovery-after-restore#keep-a-history-outside-the-database),
scrivi `CalendarDisconnected(connectionId)` per ogni scollegamento. Il recupero chiude
allora i consensi indicati, e il passaggio in background li revoca dopo l'avvio degli host.
Anche la tua riga è tornata indietro: disabilita quelle scollegate in un tuo passo allo
stadio `Product`.

Senza history, **un calendario scollegato dopo il backup risulta di nuovo collegato** e
può essere letto, e usato per pubblicare, appena gli host partono. Prima di avviarli,
confronta il tuo elenco di connessioni con ciò che sai, poi disabilita e scollega quelle
che non dovrebbero esserci.

I calendari scelti sono quelli del punto di ripristino, e nessun evento della history dice
che sono cambiati. Un consenso dato dopo il backup qui è perso ed è ancora valido presso il
provider.

Anche ciò che Tasselli ricorda dei suoi calendari è tornato indietro. Un calendario creato
dopo il punto di ripristino è sconosciuto, e uno ricreato dopo di esso risulta ancora
quello vecchio nella tabella: la pubblicazione risponde `CalendarNotFound` o va nel
calendario vecchio. Gli eventi scritti dopo il punto di ripristino sono ancora presso il
provider.

Se si perdono le chiavi che sigillano i consensi, segui i passaggi delle
[caselle](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#when-the-keys-are-lost) con il passo `calendar-grants` e
le tabelle `calendar_grants` e `calendar_revocations`. Tasselli svuota da sé
`calendar_publications` quando crea la nuova chiave. I calendari restano presso il
provider, quindi crearne uno ne fa un altro, o con Microsoft risponde `NameTaken`.

## Cosa non è stato provato

Il 29 dicembre 2026 è stato collegato, letto e scollegato un account vero per ogni provider:
un account di lavoro Microsoft 365 e uno Google Workspace, entrambi dell'organizzazione che
possiede l'applicazione. La lettura ha coperto 240 giorni di ogni calendario dell'elenco,
con serie, giorni interi, eventi privati e rifiutati, e più di una pagina di eventi con
Microsoft.

La pubblicazione è stata provata con gli stessi due account: un calendario è stato creato e
cancellato, e gli eventi sono stati scritti, cambiati, trasformati in giorni interi, rimossi
e riscritti. Quattro put della stessa chiave nello stesso momento hanno sempre lasciato un
solo evento. Con Microsoft alcune di queste put hanno risposto `Conflict`.

Non ancora provato. Prova questi casi nel tuo tenant e nel tuo progetto:

- un cliente che è un'altra organizzazione, e cosa vede lì un amministratore;
- con Microsoft, un calendario condiviso da un collega: un consenso di sola lettura chiede
  solo `Calendars.Read`, quindi può comparire in elenco ed essere rifiutato in lettura;
- un permesso che la persona toglie nella pagina di Google;
- una finestra Google con più di una pagina di eventi;
- la verifica della tua applicazione presso Google, e account esterni alla tua
  organizzazione;
- un evento che la persona sposta, copia o a cui aggiunge ospiti in Outlook o in Google
  Calendar.
