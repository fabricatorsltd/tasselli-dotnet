# Rifiutare le scritture obsolete con If-Match

`ConditionalRequests` in `Tasselli.Kernel.AspNetCore` confronta l'intestazione
`If-Match` di una scrittura con la versione corrente della risorsa (RFC 9110).
Usalo sulle route `PUT`, `PATCH` e `DELETE` delle risorse che hanno una
versione, così due client che hanno letto la stessa versione non si
sovrascrivono a vicenda. Non ha opzioni né registrazione; un endpoint che non lo
chiama non vede nessun cambiamento.

## Inviare l'ETag

L'ETag è il tag opaco della risorsa senza virgolette, per esempio la sua
versione come testo invariante. `SetEntityTag` lo scrive come ETag forte, con le
virgolette richieste dall'intestazione, nella lettura e dopo ogni scrittura.

```csharp
app.MapGet("/notes/{id:guid}", async (Guid id, NotesStore store, HttpContext http) =>
{
    // Scoped to the caller's tenant or owner: another tenant's note is null.
    Note? note = await store.FindAsync(id, http.User, http.RequestAborted);
    if (note is null)
    {
        return Results.NotFound();
    }
    http.Response.SetEntityTag(note.Version.ToString(CultureInfo.InvariantCulture));
    return Results.Ok(note);
});
```

Un tag contiene solo caratteri ASCII visibili diversi dalle virgolette doppie;
qualsiasi altro carattere solleva `ArgumentException`, un errore di
programmazione.

## Controllare la scrittura

Leggi la versione corrente, passala a `CheckIfMatch` e restituisci l'errore
prima di scrivere. Una route che non può creare la risorsa risponde 404 prima
del controllo: RFC 9110 (13.2.1) ignora le precondizioni quando la risposta
senza condizioni non sarebbe né un 2xx né 412. Cerca la risorsa dentro il
tenant o il proprietario del chiamante, così una risorsa che il chiamante non
può raggiungere risponde 404 prima di `CheckIfMatch`. Una route che la cerca
solo per id e controlla la proprietà solo nella scrittura risponde invece 412:
questo dice al chiamante che la risorsa esiste, e i tentativi con `If-Match` gli
dicono la versione corrente.

```csharp
app.MapPut("/notes/{id:guid}", async (Guid id, NoteInput input, NotesStore store, HttpContext http) =>
{
    // Scoped to the caller's tenant or owner: another tenant's note is null.
    Note? note = await store.FindAsync(id, http.User, http.RequestAborted);
    if (note is null)
    {
        return Results.NotFound();
    }
    Result check = http.Request.CheckIfMatch(
        note.Version.ToString(CultureInfo.InvariantCulture));
    if (check.IsFailure)
    {
        return check.ToApiResult();
    }
    Note saved = await store.UpdateAsync(note, input, http.RequestAborted);
    http.Response.SetEntityTag(saved.Version.ToString(CultureInfo.InvariantCulture));
    return Result.Success(saved).ToApiResult();
});
```

Gli esempi usano `System.Globalization`, `Tasselli.Kernel.Common` e
`Tasselli.Kernel.AspNetCore`; `NotesStore`, `Note` e `NoteInput` sono del
prodotto.

Passa `null` solo su un `PUT` che crea la risorsa quando non esiste; la riga
`If-Match: *` e la risorsa non esiste qui sotto vale per queste route. Un
client che vuole creare dovrebbe inviare `If-None-Match: *`, che
`CheckIfMatch` non legge, quindi tieni `required: false` su una route che può
creare: `required: true` risponde 428 a una creazione senza `If-Match`.

| Richiesta | Risposta |
| --- | --- |
| Nessun `If-Match`, `required: true` (il valore predefinito) | 428 `Precondition.Required` |
| Nessun `If-Match`, `required: false` | Successo |
| `If-Match: *` e la risorsa esiste | Successo |
| `If-Match: *` e la risorsa non esiste | 412 `Precondition.Failed` |
| Un tag forte dell'elenco è uguale al tag corrente | Successo |
| Solo tag deboli (`W/"7"`) o altri tag | 412 `Precondition.Failed` |
| `*` insieme ad altri tag, o un'intestazione malformata | 412 `Precondition.Failed` |

Il confronto è quello forte di RFC 9110: i tag devono essere uguali carattere
per carattere e nessuno dei due può essere debole, quindi un tag debole non
consente mai una scrittura. Più righe `If-Match` formano un unico elenco.
Entrambi gli errori usano l'envelope di errore di Tasselli con il `traceId`
della richiesta, e il loro stato viene da `ErrorHttpStatus`, quindi un override
del prodotto può ancora cambiarlo.

`PreconditionRequiredError` e `PreconditionFailedError` in
`Tasselli.Kernel.Common` espongono i codici come `DefaultCode`; restituiscili dai
tuoi handler quando la versione si trova dove `CheckIfMatch` non arriva.

## Il controllo non blocca

`CheckIfMatch` confronta la versione che hai letto; un'altra scrittura può
ancora arrivare tra il controllo e l'aggiornamento. Rendi condizionale sulla
stessa versione anche l'aggiornamento, per esempio con un token di concorrenza o
con un `ExecuteUpdate` filtrato sulla versione, e rispondi con
`PreconditionFailedError` quando non modifica nessuna riga.
