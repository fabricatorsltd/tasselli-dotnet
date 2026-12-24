# Emettere token opachi e cursori protetti

`OpaqueTokenProtector<T>` in `Tasselli.Security.DataProtection` trasforma un
piccolo record in un testo cifrato, adatto agli URL e con una scadenza. Usalo per
una posizione o un riferimento che il client conserva e rimanda, come un cursore
di paginazione, un cursore di sincronizzazione o il link a un documento. Per
leggerlo non serve il database.

Un token non è monouso e non si può revocare da solo: fino alla scadenza, chi lo
possiede può inviarlo di nuovo. Per un reset della password, un link di accesso o
qualsiasi cosa che debba funzionare una volta sola, usa gli
[intent monouso](/tasselli-dotnet/0.39.2/en/one-time-intents).

## Definire un tipo di token

Dichiara il record e un contesto JSON generato dal compilatore, poi registra un
protector per ogni tipo di token:

```csharp
public sealed record OrderPosition(DateTimeOffset CreatedAt, Guid Id);

[JsonSerializable(typeof(OrderPosition))]
internal sealed partial class OrdersJson : JsonSerializerContext;

services.AddSingleton(provider => new OpaqueTokenProtector<OrderPosition>(
    provider.GetRequiredService<IDataProtectionProvider>(),
    TimeProvider.System,
    purpose: "orders.cursor",
    version: 1,
    OrdersJson.Default.OrderPosition));
```

Tre elementi separano i tipi di token. Un token di un tipo non viene mai letto
come un altro:

- lo scopo, da 1 a 128 lettere ASCII, cifre, punti, trattini e trattini bassi;
- la versione. Aumentala quando cambia la forma o il significato del record. I
  token precedenti risultano allora non validi;
- il tipo .NET del record, con il suo namespace. Anche rinominare o spostare il
  tipo rende non validi i token precedenti.

Se cambi il record e dimentichi la versione, un token il cui JSON non è più
compatibile risulta non valido, ma un campo ancora compatibile può essere letto
con un significato nuovo. Aumentala anche per una validazione più rigida:
un'eccezione generata dal costruttore o da un setter del record arriva a chi
chiama `Read`.

L'host fornisce il [portachiavi](/tasselli-dotnet/0.39.2/en/secret-protection). Tutte le istanze devono
avere lo stesso portachiavi e lo stesso nome dell'applicazione.

## Emettere e leggere

```csharp
OpaqueTokenBinding binding = OpaqueTokenBinding.To(
    tenantId.ToString(),
    subjectId.ToString());

string token = tokens.Issue(position, binding, TimeSpan.FromHours(1));

OpaqueTokenResult<OrderPosition> read = tokens.Read(token, binding);
if (read.IsValid)
{
    Use(read.Value);
}
```

Il binding dice a chi e a che cosa appartiene il token. `Read` lo richiede, quindi
il chiamante non può dimenticare il controllo: un token emesso per un altro tenant
o soggetto risulta non valido. Prendi le parti dalla richiesta autenticata, mai
dal token o da un parametro non controllato. `To` tiene separate le parti:
`("a", "bc")` e `("ab", "c")` sono diversi, e così null e un testo vuoto. Usa
sempre lo stesso ordine delle parti. Usa `OpaqueTokenBinding.None` solo quando
chiunque possieda il token può usarlo.

Un binding non è un'autorizzazione. Controlla i permessi correnti a ogni lettura.
Per far cessare i token quando cambiano i permessi, aggiungi alle parti una
revisione dei permessi.

| Stato | Significato | Che cosa dire al client |
| --- | --- | --- |
| `Valid` | Autentico, di questo tipo e binding, non scaduto | |
| `Expired` | Autentico, di questo tipo e binding, scaduto | Puoi dire che è scaduto |
| `Invalid` | Tutto il resto: malformato, manomesso, di un altro tipo o di un altro binding | Una sola risposta generica; non ipotizzare la causa |

`Value` è null se il token non è valido. La scadenza si controlla dopo
l'autenticazione del token, quindi solo chi ha il binding giusto scopre che un
token è scaduto. Un token scade esattamente all'istante di scadenza. Nessun
testo del token fa generare eccezioni a `Read`; può farlo solo il tuo record, come
detto sopra.

## Limiti

- La durata è obbligatoria, positiva e di al massimo 365 giorni. Tienila breve
  quanto l'uso consente: è l'unica fine di un token.
- Un token ha al massimo 2048 caratteri, circa 1400 byte di JSON. `Issue` genera
  un'eccezione per un record più grande, e `Read` rifiuta un testo più lungo prima
  di ogni altra operazione.
- Chi possiede il token non può leggere il record, ma può vederne la lunghezza.
- Un token è una credenziale per ciò che apre. Non scriverlo nei log.
- Conserva le vecchie chiavi nel portachiavi almeno quanto la durata massima dei
  token. Una normale rotazione delle chiavi mantiene i token. Revocare o eliminare
  una chiave rende non validi tutti i suoi token.
- Se un'istanza non riesce a leggere il portachiavi, `Read` risponde `Invalid`,
  perché Data Protection non distingue i due casi. Controlla il portachiavi con
  l'[health check dedicato](/tasselli-dotnet/0.39.2/en/production).

## Proteggere un cursore di paginazione

`ProtectedCursor<T>` legge e scrive i cursori di una `CursorRequest`. Crealo per
ogni richiesta, con un binding che indica il chiamante, ogni filtro e
l'ordinamento. Escludi il limite, perché può cambiare tra una pagina e l'altra.

```csharp
var cursor = new ProtectedCursor<OrderPosition>(
    tokens,
    OpaqueTokenBinding.To(tenantId.ToString(), subjectId.ToString(), status, "newest"),
    TimeSpan.FromHours(1));

Result read = cursor.Read(request, out OrderPosition? after);
if (read.IsFailure)
{
    return read.ToApiResult();
}

List<Order> window = await ReadOrdersAsync(after, status, request.WindowSize);
return Results.Ok(CursorPage<Order>.FromWindow(
    request,
    window,
    order => cursor.Write(new(order.CreatedAt, order.Id))));
```

`after` è null nella prima pagina. È null anche dopo un errore, quindi controlla
prima il risultato. Un cursore usato con un altro filtro, ordinamento, tenant o
soggetto fallisce con `Pagination.InvalidRequest`, come uno manomesso. Un cursore
scaduto fallisce con `Pagination.CursorExpired`, che dice al client di ripartire
dalla prima pagina. Entrambi sono errori di validazione.

Una policy con `MaximumCursorLength` inferiore a 2048 può rifiutare un cursore più
lungo: `CursorPage<T>` genera allora un'eccezione. Tieni i filtri nel binding e
non nel record, così il cursore resta corto.

Il testo di un cursore cambia a ogni risposta. Un
[feed di modifiche](/tasselli-dotnet/0.39.2/en/pagination#change-feeds) che si ferma prima della testa
deve quindi confrontare da sé le posizioni per sapere se è avanzato.

## Token esistenti

I link di disiscrizione delle notifiche e il cursore delle voci di audit mantengono
i propri formati. Questa API non li legge e non li sostituisce.
